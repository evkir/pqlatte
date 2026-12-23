/*
 * pqlatte-kem-harness/1 for wolfSSL ML-KEM (see src/pqlatte/engines/kem_harness.py).
 *
 * Reads one request per line on stdin, answers one line on stdout:
 *   hello                          -> pqlatte-kem-harness/1 scheme=ml-kem impl=wolfssl-<ver>
 *   keygen <level> <seed:64>       -> ok <ek> <dk>
 *   encaps <level> <ek> <m:32>     -> ok <c> <k>
 *   decaps <level> <dk> <c>        -> ok <k>
 *   bench <count> <request>        -> ok <cpu us> <wall us> <peak KiB> <ns>...
 * Anything it cannot do is answered "err <reason>". Hex is lowercase.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <wolfssl/options.h>
#include <wolfssl/version.h>
/* The header was renamed to wc_mlkem.h in 5.9.2. */
#if __has_include(<wolfssl/wolfcrypt/wc_mlkem.h>)
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#else
#include <wolfssl/wolfcrypt/mlkem.h>
#endif

#define MAX_LINE 16384
#define MAX_BYTES 4096
#define MAX_BATCH 1000

static char line[MAX_LINE];

static int type_of(const char* level)
{
    if (strcmp(level, "512") == 0) return WC_ML_KEM_512;
    if (strcmp(level, "768") == 0) return WC_ML_KEM_768;
    if (strcmp(level, "1024") == 0) return WC_ML_KEM_1024;
    return -1;
}

static int unhex(const char* s, unsigned char* out, size_t cap, size_t* n)
{
    size_t len = s ? strlen(s) : 0;
    if (len == 0 || len % 2 || len / 2 > cap) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        unsigned int b;
        if (sscanf(s + 2 * i, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    *n = len / 2;
    return 0;
}

static void hex(const unsigned char* b, size_t n)
{
    putchar(' ');
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

static void err(const char* why)
{
    printf("err %s\n", why);
}

typedef struct {
    const char* op;
    int type;
    unsigned char in1[MAX_BYTES], in2[MAX_BYTES], out1[MAX_BYTES], out2[MAX_BYTES];
    size_t in1_n, in2_n;
    word32 out1_n, out2_n; /* out2_n is 0 if the answer has one part */
} request;

/* Fills r from the rest of the line; NULL or why not. */
static const char* parse(request* r, const char* op)
{
    char* lvl = strtok(NULL, " \r\n");
    char* a = strtok(NULL, " \r\n");
    char* b = strtok(NULL, " \r\n");

    r->op = op;
    r->type = lvl ? type_of(lvl) : -1;
    if (r->type < 0) return "level";
    if (unhex(a, r->in1, sizeof(r->in1), &r->in1_n) != 0) return "hex";
    if (strcmp(op, "keygen") == 0) return NULL;
    if (strcmp(op, "encaps") != 0 && strcmp(op, "decaps") != 0) return "op";
    return unhex(b, r->in2, sizeof(r->in2), &r->in2_n) != 0 ? "hex" : NULL;
}

/* The library's work, bytes in and bytes out; NULL or why not. */
static const char* run(request* r)
{
    const char* failed = NULL;
    MlKemKey* key = wc_MlKemKey_New(r->type, NULL, INVALID_DEVID);

    if (key == NULL) return "alloc";
    r->out2_n = 0;
    if (strcmp(r->op, "keygen") == 0) {
        if (wc_MlKemKey_MakeKeyWithRandom(key, r->in1, (int)r->in1_n) != 0 ||
            wc_MlKemKey_PublicKeySize(key, &r->out1_n) != 0 ||
            wc_MlKemKey_PrivateKeySize(key, &r->out2_n) != 0 ||
            wc_MlKemKey_EncodePublicKey(key, r->out1, r->out1_n) != 0 ||
            wc_MlKemKey_EncodePrivateKey(key, r->out2, r->out2_n) != 0) {
            failed = "keygen";
        }
    } else if (strcmp(r->op, "encaps") == 0) {
        r->out2_n = WC_ML_KEM_SS_SZ;
        if (wc_MlKemKey_DecodePublicKey(key, r->in1, (word32)r->in1_n) != 0 ||
            wc_MlKemKey_CipherTextSize(key, &r->out1_n) != 0 ||
            wc_MlKemKey_EncapsulateWithRandom(key, r->out1, r->out2, r->in2, (int)r->in2_n) != 0) {
            failed = "encaps";
        }
    } else {
        r->out1_n = WC_ML_KEM_SS_SZ;
        if (wc_MlKemKey_DecodePrivateKey(key, r->in1, (word32)r->in1_n) != 0 ||
            wc_MlKemKey_Decapsulate(key, r->out1, r->in2, (word32)r->in2_n) != 0) {
            failed = "decaps";
        }
    }
    wc_MlKemKey_Delete(key, NULL);
    return failed;
}

static long long now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static long long cpu_us(void)
{
    struct rusage u;
    getrusage(RUSAGE_SELF, &u);
    return (u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000LL + u.ru_utime.tv_usec +
           u.ru_stime.tv_usec;
}

/* Not ru_maxrss: that one starts at the size of the process that launched us. */
static long peak_kib(void)
{
    char row[256];
    long peak = 0;
    FILE* f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(row, sizeof(row), f) != NULL) {
        if (sscanf(row, "VmHWM: %ld", &peak) == 1) break;
    }
    if (f != NULL) fclose(f);
    return peak;
}

static void bench(request* r, int count)
{
    static long long ns[MAX_BATCH];
    long long wall = now_ns(), cpu = cpu_us();

    for (int i = 0; i < count; i++) {
        long long start = now_ns();
        const char* failed = run(r);
        ns[i] = now_ns() - start;
        if (failed) { err(failed); return; }
    }
    cpu = cpu_us() - cpu;
    wall = now_ns() - wall;
    printf("ok %lld %lld %ld", cpu, wall / 1000, peak_kib());
    for (int i = 0; i < count; i++) printf(" %lld", ns[i]);
    putchar('\n');
}

static void handle(char* req)
{
    static request r;
    char* op = strtok(req, " \r\n");
    const char* failed;
    int count = 0;

    if (op == NULL) { err("empty"); return; }
    if (strcmp(op, "hello") == 0) {
        printf("pqlatte-kem-harness/1 scheme=ml-kem impl=wolfssl-%s\n", LIBWOLFSSL_VERSION_STRING);
        return;
    }
    if (strcmp(op, "bench") == 0) {
        char* n = strtok(NULL, " \r\n");
        count = n ? atoi(n) : 0;
        op = strtok(NULL, " \r\n");
        if (count < 1 || count > MAX_BATCH || op == NULL) { err("count"); return; }
    }
    failed = parse(&r, op);
    if (failed) { err(failed); return; }
    if (count) { bench(&r, count); return; }
    failed = run(&r);
    if (failed) { err(failed); return; }
    printf("ok");
    hex(r.out1, r.out1_n);
    if (r.out2_n) hex(r.out2, r.out2_n);
    putchar('\n');
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        handle(line);
        fflush(stdout);
    }
    return 0;
}
