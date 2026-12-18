/*
 * signature.c — ML-DSA (liboqs) and, from v1, Ed25519 (OpenSSL) signatures.
 * Original API kept; v1 additions (Thejas Rao, NITK):
 *   - Ed25519 for classical peers (fixes B13 for signatures)
 *   - key lengths held in the context, exact-size key-file loading,
 *     no leaks on failure
 *   - identity store: one key pair per algorithm, never generated at run
 *     time (fixes B3 / attack A9)
 *   - trust store and 8-byte key ids for pinning
 *   - entry 022: composite hybrid signature "Ed25519+ML-DSA-65"
 *       pk  = Ed25519 pk (32)  || ML-DSA-65 pk
 *       sk  = Ed25519 sk (32)  || ML-DSA-65 sk
 *       sig = Ed25519 sig (64) || ML-DSA-65 sig
 *     Both components sign  COMPOSITE_LABEL || message , so neither half is
 *     a valid stand-alone signature (non-separability, Bindel et al. 2017);
 *     verification requires BOTH halves. Secure if either scheme is.
 */
#include "signature.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

#define ED25519_LEN     32
#define ED25519_SIG_LEN 64
#define COMPOSITE_LABEL "PQT1-COMPOSITE Ed25519+ML-DSA-65"

struct SignatureContext
{
    OQS_SIG *sig;          /* ML-DSA (also the PQC half of a composite), or NULL */
    int ed25519;           /* pure Ed25519 */
    int composite;         /* Ed25519 + ML-DSA-65 */

    size_t pk_len, sk_len, sig_len;

    uint8_t *public_key;
    uint8_t *private_key;
};

/*---------------------------------------------------------
 * Initialize
 *--------------------------------------------------------*/
int signature_init(
    SignatureContext **ctx,
    const char *algorithm)
{
    *ctx = calloc(1, sizeof(SignatureContext));

    if (*ctx == NULL)
        return -1;

    if (strcmp(algorithm, "ML-DSA-44") == 0)
        (*ctx)->sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    else if (strcmp(algorithm, "ML-DSA-65") == 0)
        (*ctx)->sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    else if (strcmp(algorithm, "ML-DSA-87") == 0)
        (*ctx)->sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_87);
    else if (strcmp(algorithm, "Ed25519+ML-DSA-65") == 0)
    {
        (*ctx)->composite = 1;
        (*ctx)->sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    }
    else if (strcmp(algorithm, "Ed25519") == 0)
    {
        (*ctx)->ed25519 = 1;
        (*ctx)->pk_len = ED25519_LEN;
        (*ctx)->sk_len = ED25519_LEN;
        (*ctx)->sig_len = ED25519_SIG_LEN;
        return 0;
    }
    else
    {
        free(*ctx);
        *ctx = NULL;
        return -1;
    }

    if ((*ctx)->sig == NULL)
    {
        free(*ctx);
        *ctx = NULL;
        return -1;
    }

    (*ctx)->pk_len = (*ctx)->sig->length_public_key;
    (*ctx)->sk_len = (*ctx)->sig->length_secret_key;
    (*ctx)->sig_len = (*ctx)->sig->length_signature;
    if ((*ctx)->composite)
    {
        (*ctx)->pk_len += ED25519_LEN;
        (*ctx)->sk_len += ED25519_LEN;
        (*ctx)->sig_len += ED25519_SIG_LEN;
    }
    return 0;
}

/* ---- Ed25519 helpers (raw keys, OpenSSL EVP) ---- */
static int ed_keygen(uint8_t pk[ED25519_LEN], uint8_t sk[ED25519_LEN])
{
    EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *k = NULL;
    size_t pl = ED25519_LEN, sl = ED25519_LEN;
    int ok = pc != NULL && EVP_PKEY_keygen_init(pc) > 0 && EVP_PKEY_keygen(pc, &k) > 0 &&
             EVP_PKEY_get_raw_public_key(k, pk, &pl) > 0 &&
             EVP_PKEY_get_raw_private_key(k, sk, &sl) > 0;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(pc);
    return ok ? 0 : -1;
}

static int ed_sign(const uint8_t sk[ED25519_LEN], const uint8_t *m, size_t ml, uint8_t out[ED25519_SIG_LEN])
{
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, ED25519_LEN);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t sl = ED25519_SIG_LEN;
    int ok = k != NULL && md != NULL &&
             EVP_DigestSignInit(md, NULL, NULL, NULL, k) == 1 &&
             EVP_DigestSign(md, out, &sl, m, ml) == 1 && sl == ED25519_SIG_LEN;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(k);
    return ok ? 0 : -1;
}

static int ed_verify(const uint8_t pk[ED25519_LEN], const uint8_t *m, size_t ml, const uint8_t sig[ED25519_SIG_LEN])
{
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, ED25519_LEN);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = k != NULL && md != NULL &&
             EVP_DigestVerifyInit(md, NULL, NULL, NULL, k) == 1 &&
             EVP_DigestVerify(md, sig, ED25519_SIG_LEN, m, ml) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(k);
    return ok ? 0 : -1;
}

/* COMPOSITE_LABEL || m, heap-allocated */
static uint8_t *labelled(const uint8_t *m, size_t ml, size_t *outl)
{
    size_t ll = sizeof COMPOSITE_LABEL - 1;
    uint8_t *b = malloc(ll + ml);
    if (b == NULL) return NULL;
    memcpy(b, COMPOSITE_LABEL, ll);
    memcpy(b + ll, m, ml);
    *outl = ll + ml;
    return b;
}

static int alloc_keys(SignatureContext *ctx)
{
    if (ctx->public_key == NULL)
        ctx->public_key = malloc(ctx->pk_len);
    if (ctx->private_key == NULL)
        ctx->private_key = malloc(ctx->sk_len);
    return (ctx->public_key != NULL && ctx->private_key != NULL) ? 0 : -1;
}

/*---------------------------------------------------------
 * Generate key pair (provisioning only — see pqc_keygen)
 *--------------------------------------------------------*/
int signature_generate_keypair(
    SignatureContext *ctx)
{
    if (alloc_keys(ctx) != 0)
        return -1;

    if (ctx->ed25519)
        return ed_keygen(ctx->public_key, ctx->private_key);

    if (ctx->composite)
        return (ed_keygen(ctx->public_key, ctx->private_key) == 0 &&
                OQS_SIG_keypair(ctx->sig, ctx->public_key + ED25519_LEN,
                                ctx->private_key + ED25519_LEN) == OQS_SUCCESS) ? 0 : -1;

    if (OQS_SIG_keypair(ctx->sig, ctx->public_key, ctx->private_key) != OQS_SUCCESS)
        return -1;

    return 0;
}

/*---------------------------------------------------------
 * Key access
 *--------------------------------------------------------*/
const uint8_t *signature_get_public_key(const SignatureContext *ctx) { return ctx->public_key; }
const uint8_t *signature_get_private_key(const SignatureContext *ctx) { return ctx->private_key; }
size_t signature_get_public_key_length(const SignatureContext *ctx) { return ctx->pk_len; }
size_t signature_get_private_key_length(const SignatureContext *ctx) { return ctx->sk_len; }
size_t signature_get_max_signature_length(const SignatureContext *ctx) { return ctx->sig_len; }

/*---------------------------------------------------------
 * Store peer public key
 *--------------------------------------------------------*/
int signature_set_public_key(
    SignatureContext *ctx,
    const uint8_t *public_key,
    size_t public_key_length)
{
    if (ctx == NULL || public_key_length != ctx->pk_len)
        return -1;

    free(ctx->public_key);
    ctx->public_key = malloc(public_key_length);

    if (ctx->public_key == NULL)
        return -1;

    memcpy(ctx->public_key, public_key, public_key_length);
    return 0;
}

/*---------------------------------------------------------
 * Sign / verify
 *--------------------------------------------------------*/
int signature_sign(
    SignatureContext *ctx,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature,
    size_t *signature_len)
{
    if (ctx->private_key == NULL)
        return -1;

    if (ctx->ed25519)
    {
        *signature_len = ED25519_SIG_LEN;
        return ed_sign(ctx->private_key, message, message_len, signature);
    }

    if (ctx->composite)
    {
        size_t ll, pl = 0;
        uint8_t *lm = labelled(message, message_len, &ll);
        int ok = lm != NULL &&
                 ed_sign(ctx->private_key, lm, ll, signature) == 0 &&
                 OQS_SIG_sign(ctx->sig, signature + ED25519_SIG_LEN, &pl, lm, ll,
                              ctx->private_key + ED25519_LEN) == OQS_SUCCESS;
        free(lm);
        *signature_len = ED25519_SIG_LEN + pl;
        return ok ? 0 : -1;
    }

    if (OQS_SIG_sign(ctx->sig, signature, signature_len,
                     message, message_len, ctx->private_key) != OQS_SUCCESS)
        return -1;

    return 0;
}

int signature_verify(
    SignatureContext *ctx,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len)
{
    if (ctx->public_key == NULL || signature_len != ctx->sig_len)
        return -1;

    if (ctx->ed25519)
        return ed_verify(ctx->public_key, message, message_len, signature);

    if (ctx->composite)
    {
        size_t ll;
        uint8_t *lm = labelled(message, message_len, &ll);
        /* both halves are always checked (no early exit on the first failure) */
        int e = lm == NULL ? -1 : ed_verify(ctx->public_key, lm, ll, signature);
        int q = lm == NULL ? -1 :
                (OQS_SIG_verify(ctx->sig, lm, ll, signature + ED25519_SIG_LEN,
                                signature_len - ED25519_SIG_LEN,
                                ctx->public_key + ED25519_LEN) == OQS_SUCCESS ? 0 : -1);
        free(lm);
        return (e == 0 && q == 0) ? 0 : -1;
    }

    if (OQS_SIG_verify(ctx->sig, message, message_len,
                       signature, signature_len, ctx->public_key) != OQS_SUCCESS)
        return -1;

    return 0;
}

/*---------------------------------------------------------
 * Key files (original API, now exact-size and leak-free)
 *--------------------------------------------------------*/
static int write_file(const char *path, const uint8_t *data, size_t len, int private_file)
{
    FILE *fp;
#ifndef _WIN32
    mode_t old = umask(private_file ? 077 : 022);
#endif
    fp = fopen(path, "wb");
#ifndef _WIN32
    umask(old);
#endif
    if (fp == NULL)
        return -1;
    if (fwrite(data, 1, len, fp) != len)
    {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

/* Reads exactly len bytes and requires end-of-file afterwards. */
static int read_exact_file(const char *path, uint8_t *out, size_t len)
{
    FILE *fp = fopen(path, "rb");
    int ok;

    if (fp == NULL)
        return -1;
    ok = fread(out, 1, len, fp) == len && fgetc(fp) == EOF;
    fclose(fp);
    return ok ? 0 : -1;
}

int signature_save_keypair(
    const SignatureContext *ctx,
    const char *public_key_file,
    const char *private_key_file)
{
    if (write_file(public_key_file, ctx->public_key, ctx->pk_len, 0) != 0)
        return -1;
    return write_file(private_key_file, ctx->private_key, ctx->sk_len, 1);
}

int signature_load_keypair(
    SignatureContext *ctx,
    const char *public_key_file,
    const char *private_key_file)
{
    if (alloc_keys(ctx) != 0)
        return -1;

    if (read_exact_file(public_key_file, ctx->public_key, ctx->pk_len) != 0 ||
        read_exact_file(private_key_file, ctx->private_key, ctx->sk_len) != 0)
    {
        OPENSSL_cleanse(ctx->private_key, ctx->sk_len);
        return -1;
    }
    return 0;
}

/*---------------------------------------------------------
 * v1 identity store and trust store
 *   identity: <dir>/<ALG>.pub + <dir>/<ALG>.key   (server)
 *   trust:    <dir>/<ALG>.pub                      (client pins)
 *--------------------------------------------------------*/
static void key_paths(const char *dir, const char *alg, char *pub, char *key, size_t n)
{
    snprintf(pub, n, "%s/%s.pub", dir, alg);
    snprintf(key, n, "%s/%s.key", dir, alg);
}

int signature_load_identity(SignatureContext **ctx, const char *dir, const char *alg)
{
    char pub[512], key[512];

    if (signature_init(ctx, alg) != 0)
        return -1;
    key_paths(dir, alg, pub, key, sizeof pub);
    if (signature_load_keypair(*ctx, pub, key) != 0)
    {
        signature_cleanup(*ctx);
        *ctx = NULL;
        return -1;
    }
    return 0;
}

int signature_has_identity(const char *dir, const char *alg)
{
    SignatureContext *c = NULL;

    if (signature_load_identity(&c, dir, alg) != 0)
        return 0;
    signature_cleanup(c);
    return 1;
}

int signature_load_trusted(SignatureContext **ctx, const char *dir, const char *alg)
{
    char pub[512], key[512];

    if (signature_init(ctx, alg) != 0)
        return -1;
    key_paths(dir, alg, pub, key, sizeof pub);
    (*ctx)->public_key = malloc((*ctx)->pk_len);
    if ((*ctx)->public_key == NULL ||
        read_exact_file(pub, (*ctx)->public_key, (*ctx)->pk_len) != 0)
    {
        signature_cleanup(*ctx);
        *ctx = NULL;
        return -1;
    }
    return 0;
}

int signature_save_identity(const SignatureContext *ctx, const char *dir, const char *alg)
{
    char pub[512], key[512];

    key_paths(dir, alg, pub, key, sizeof pub);
    return signature_save_keypair(ctx, pub, key);
}

void signature_key_id(const SignatureContext *ctx, uint8_t out[8])
{
    uint8_t h[32];
    unsigned int hl = sizeof h;

    EVP_Digest(ctx->public_key, ctx->pk_len, h, &hl, EVP_sha256(), NULL);
    memcpy(out, h, 8);
}

/*---------------------------------------------------------
 * Cleanup
 *--------------------------------------------------------*/
void signature_cleanup(
    SignatureContext *ctx)
{
    if (ctx == NULL)
        return;

    free(ctx->public_key);

    if (ctx->private_key)
    {
        OPENSSL_cleanse(ctx->private_key, ctx->sk_len);
        free(ctx->private_key);
    }

    if (ctx->sig)
        OQS_SIG_free(ctx->sig);

    free(ctx);
}
