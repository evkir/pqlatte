/*
 * ML-KEM implicit-rejection probe for wolfSSL.
 *
 * For each parameter set: generate a key, encapsulate, then flip one bit in
 * every ciphertext byte in turn and decapsulate. FIPS 203 requires implicit
 * rejection: any modified ciphertext must yield a different (pseudorandom)
 * shared secret. A mutation that still yields the original secret was
 * accepted, which breaks IND-CCA2.
 *
 * Key generation and encapsulation use fixed seeds, so the output is
 * deterministic for a given implementation and code path (a KAT-style
 * ground truth). Whether a tail mutation is accepted also depends on
 * whether it changes the decrypted message, hence counts below 32.
 *
 * Output: one line "cpu avx2=<0|1>", then one line per parameter set:
 *   kem=<n> ct=<bytes> roundtrip=<0|1> accepted=<count> first=<pos|-> last=<pos|->
 */
#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
/* The header was renamed to wc_mlkem.h in 5.9.2. */
#if __has_include(<wolfssl/wolfcrypt/wc_mlkem.h>)
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#else
#include <wolfssl/wolfcrypt/mlkem.h>
#endif

static int probe(int type, int level)
{
    MlKemKey* key = wc_MlKemKey_New(type, NULL, INVALID_DEVID);
    unsigned char ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
    unsigned char ss[WC_ML_KEM_SS_SZ], ss2[WC_ML_KEM_SS_SZ];
    word32 ctSz = 0;
    unsigned char seed_kg[WC_ML_KEM_MAKEKEY_RAND_SZ], seed_enc[WC_ML_KEM_ENC_RAND_SZ];
    int accepted = 0, first = -1, last = -1, roundtrip;

    for (size_t i = 0; i < sizeof(seed_kg); i++) seed_kg[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(seed_enc); i++) seed_enc[i] = (unsigned char)(0xA0 + i);

    if (key == NULL ||
        wc_MlKemKey_MakeKeyWithRandom(key, seed_kg, sizeof(seed_kg)) != 0 ||
        wc_MlKemKey_CipherTextSize(key, &ctSz) != 0 ||
        wc_MlKemKey_EncapsulateWithRandom(key, ct, ss, seed_enc, sizeof(seed_enc)) != 0 ||
        wc_MlKemKey_Decapsulate(key, ss2, ct, ctSz) != 0) {
        printf("kem=%d error=setup\n", level);
        wc_MlKemKey_Delete(key, NULL);
        return 1;
    }
    roundtrip = memcmp(ss, ss2, sizeof(ss)) == 0;

    for (word32 i = 0; i < ctSz; i++) {
        ct[i] ^= 0x01;
        if (wc_MlKemKey_Decapsulate(key, ss2, ct, ctSz) != 0) {
            printf("kem=%d error=decaps pos=%u\n", level, i);
            wc_MlKemKey_Delete(key, NULL);
            return 1;
        }
        if (memcmp(ss, ss2, sizeof(ss)) == 0) {
            accepted++;
            if (first < 0) first = (int)i;
            last = (int)i;
        }
        ct[i] ^= 0x01;
    }
    wc_MlKemKey_Delete(key, NULL);

    printf("kem=%d ct=%u roundtrip=%d accepted=%d", level, ctSz, roundtrip, accepted);
    if (first < 0) printf(" first=- last=-\n");
    else printf(" first=%d last=%d\n", first, last);
    return 0;
}

int main(void)
{
    int rc = 0;
#if defined(__x86_64__) || defined(__i386__)
    printf("cpu avx2=%d\n", __builtin_cpu_supports("avx2") ? 1 : 0);
#else
    printf("cpu avx2=0\n");
#endif
    rc |= probe(WC_ML_KEM_512, 512);
    rc |= probe(WC_ML_KEM_768, 768);
    rc |= probe(WC_ML_KEM_1024, 1024);
    return rc;
}
