/* session.c — v1 key schedule, Finished MACs and AES-256-GCM records. Thejas Rao, NITK. */
#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "session.h"

static int hkdf(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                const char *label, uint8_t *out, size_t out_len)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kc = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    char info[64];
    OSSL_PARAM p[5];
    int ok;

    EVP_KDF_free(kdf);
    if (kc == NULL)
        return -1;
    snprintf(info, sizeof info, "pqt1 %s", label);
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, strlen(info));
    p[4] = OSSL_PARAM_construct_end();
    ok = EVP_KDF_derive(kc, out, out_len, p) == 1;
    EVP_KDF_CTX_free(kc);
    return ok ? 0 : -1;
}

int ks_derive(const uint8_t *ss, size_t ss_len, const uint8_t th1[32], KeySchedule *ks)
{
    if (ss_len == 0)
        return -1;
    if (hkdf(ss, ss_len, th1, 32, "c2s key", ks->c2s_key, SESS_KEY_LEN) ||
        hkdf(ss, ss_len, th1, 32, "s2c key", ks->s2c_key, SESS_KEY_LEN) ||
        hkdf(ss, ss_len, th1, 32, "c2s iv",  ks->c2s_iv,  SESS_IV_LEN)  ||
        hkdf(ss, ss_len, th1, 32, "s2c iv",  ks->s2c_iv,  SESS_IV_LEN)  ||
        hkdf(ss, ss_len, th1, 32, "s fin",   ks->fin_s,   SESS_MAC_LEN) ||
        hkdf(ss, ss_len, th1, 32, "c fin",   ks->fin_c,   SESS_MAC_LEN) ||
        hkdf(ss, ss_len, th1, 32, "c early", ks->fin_e,   SESS_MAC_LEN))
        return -1;
    return 0;
}

void ks_wipe(KeySchedule *ks) { OPENSSL_cleanse(ks, sizeof *ks); }

int hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32])
{
    unsigned int ol = 32;
    return HMAC(EVP_sha256(), key, (int)klen, msg, mlen, out, &ol) != NULL && ol == 32 ? 0 : -1;
}

int mac_equal(const uint8_t *a, const uint8_t *b, size_t n) { return CRYPTO_memcmp(a, b, n) == 0; }

void rec_init(RecordDir *r, const uint8_t key[SESS_KEY_LEN], const uint8_t iv[SESS_IV_LEN])
{
    memcpy(r->key, key, SESS_KEY_LEN);
    memcpy(r->iv, iv, SESS_IV_LEN);
    r->seq = 0;
}

static void nonce_aad(const RecordDir *r, uint8_t nonce[SESS_IV_LEN], uint8_t aad[8])
{
    memcpy(nonce, r->iv, SESS_IV_LEN);
    for (int i = 0; i < 8; i++) {
        aad[i] = (uint8_t)(r->seq >> (56 - 8 * i));
        nonce[SESS_IV_LEN - 8 + i] ^= aad[i];
    }
}

int rec_seal(RecordDir *r, const uint8_t *pt, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t nonce[SESS_IV_LEN], aad[8];
    EVP_CIPHER_CTX *c;
    int l1 = 0, l2 = 0, ok;

    if (len > SESS_MAX_RECORD || cap < len + SESS_TAG_LEN || r->seq == UINT64_MAX)
        return -1;
    nonce_aad(r, nonce, aad);
    c = EVP_CIPHER_CTX_new();
    ok = c != NULL &&
         EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, r->key, nonce) == 1 &&
         EVP_EncryptUpdate(c, NULL, &l1, aad, sizeof aad) == 1 &&
         EVP_EncryptUpdate(c, out, &l1, pt, (int)len) == 1 &&
         EVP_EncryptFinal_ex(c, out + l1, &l2) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, SESS_TAG_LEN, out + l1 + l2) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok)
        return -1;
    *out_len = (size_t)(l1 + l2) + SESS_TAG_LEN;
    r->seq++;
    return 0;
}

int rec_open(RecordDir *r, const uint8_t *in, size_t len, uint8_t *pt, size_t cap, size_t *pt_len)
{
    uint8_t nonce[SESS_IV_LEN], aad[8];
    EVP_CIPHER_CTX *c;
    int l1 = 0, l2 = 0, ok;
    size_t ct_len;

    if (len < SESS_TAG_LEN || len - SESS_TAG_LEN > cap || len - SESS_TAG_LEN > SESS_MAX_RECORD)
        return -1;
    ct_len = len - SESS_TAG_LEN;
    nonce_aad(r, nonce, aad);
    c = EVP_CIPHER_CTX_new();
    ok = c != NULL &&
         EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, r->key, nonce) == 1 &&
         EVP_DecryptUpdate(c, NULL, &l1, aad, sizeof aad) == 1 &&
         EVP_DecryptUpdate(c, pt, &l1, in, (int)ct_len) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, SESS_TAG_LEN, (void *)(in + ct_len)) == 1 &&
         EVP_DecryptFinal_ex(c, pt + l1, &l2) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok)
        return -1;
    *pt_len = (size_t)(l1 + l2);
    r->seq++;
    return 0;
}

void rec_wipe(RecordDir *r) { OPENSSL_cleanse(r, sizeof *r); }
