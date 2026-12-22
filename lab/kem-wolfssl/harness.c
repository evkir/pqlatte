/*
 * pqlatte-kem-harness/1 for wolfSSL ML-KEM (see src/pqlatte/engines/kem_harness.py).
 *
 * Reads one request per line on stdin, answers one line on stdout:
 *   hello                          -> pqlatte-kem-harness/1 scheme=ml-kem impl=wolfssl-<ver>
 *   keygen <level> <seed:64>       -> ok <ek> <dk>
 *   encaps <level> <ek> <m:32>     -> ok <c> <k>
 *   decaps <level> <dk> <c>        -> ok <k>
 * Anything it cannot do is answered "err <reason>". Hex is lowercase.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void handle(char* req)
{
    char* op = strtok(req, " \r\n");
    char* lvl = strtok(NULL, " \r\n");
    char* a = strtok(NULL, " \r\n");
    char* b = strtok(NULL, " \r\n");
    static unsigned char x[MAX_BYTES], y[MAX_BYTES], out1[MAX_BYTES], out2[MAX_BYTES];
    size_t xn = 0, yn = 0;
    word32 n1 = 0, n2 = 0;
    int type;
    MlKemKey* key;

    if (op == NULL) { err("empty"); return; }
    if (strcmp(op, "hello") == 0) {
        printf("pqlatte-kem-harness/1 scheme=ml-kem impl=wolfssl-%s\n", LIBWOLFSSL_VERSION_STRING);
        return;
    }
    type = lvl ? type_of(lvl) : -1;
    if (type < 0) { err("level"); return; }
    if (unhex(a, x, sizeof(x), &xn) != 0) { err("hex"); return; }
    key = wc_MlKemKey_New(type, NULL, INVALID_DEVID);
    if (key == NULL) { err("alloc"); return; }

    if (strcmp(op, "keygen") == 0) {
        if (wc_MlKemKey_MakeKeyWithRandom(key, x, (int)xn) != 0 ||
            wc_MlKemKey_PublicKeySize(key, &n1) != 0 ||
            wc_MlKemKey_PrivateKeySize(key, &n2) != 0 ||
            wc_MlKemKey_EncodePublicKey(key, out1, n1) != 0 ||
            wc_MlKemKey_EncodePrivateKey(key, out2, n2) != 0) {
            err("keygen");
        } else {
            printf("ok"); hex(out1, n1); hex(out2, n2); putchar('\n');
        }
    } else if (strcmp(op, "encaps") == 0) {
        if (unhex(b, y, sizeof(y), &yn) != 0) { err("hex"); }
        else if (wc_MlKemKey_DecodePublicKey(key, x, (word32)xn) != 0 ||
                 wc_MlKemKey_CipherTextSize(key, &n1) != 0 ||
                 wc_MlKemKey_EncapsulateWithRandom(key, out1, out2, y, (int)yn) != 0) {
            err("encaps");
        } else {
            printf("ok"); hex(out1, n1); hex(out2, WC_ML_KEM_SS_SZ); putchar('\n');
        }
    } else if (strcmp(op, "decaps") == 0) {
        if (unhex(b, y, sizeof(y), &yn) != 0) { err("hex"); }
        else if (wc_MlKemKey_DecodePrivateKey(key, x, (word32)xn) != 0 ||
                 wc_MlKemKey_Decapsulate(key, out1, y, (word32)yn) != 0) {
            err("decaps");
        } else {
            printf("ok"); hex(out1, WC_ML_KEM_SS_SZ); putchar('\n');
        }
    } else {
        err("op");
    }
    wc_MlKemKey_Delete(key, NULL);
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
