#include "pqc_kem.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static OQS_KEM *kem = NULL;

static uint8_t *public_key = NULL;
static uint8_t *secret_key = NULL;
static uint8_t *ciphertext = NULL;

uint8_t *shared_secret = NULL;

/*---------------------------------------------------------
 * Initialize negotiated ML-KEM algorithm
 *--------------------------------------------------------*/
int mlkem_init(const char *kem_name)
{
    if (kem != NULL)
    {
        mlkem_cleanup();
    }

    if (strcmp(kem_name, "ML-KEM-512") == 0)
    {
        kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);
    }
    else if (strcmp(kem_name, "ML-KEM-768") == 0)
    {
        kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    }
    else if (strcmp(kem_name, "ML-KEM-1024") == 0)
    {
        kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    }
    else
    {
        printf("Unsupported negotiated KEM: %s\n", kem_name);
        return -1;
    }

    if (kem == NULL)
    {
        printf("Failed to initialize ML-KEM.\n");
        return -1;
    }

    printf("\nNegotiated KEM : %s\n", kem_name);

    return 0;
}

/*---------------------------------------------------------
 * Generate Key Pair (SERVER ONLY)
 *--------------------------------------------------------*/
int mlkem_keygen(void)
{
    public_key = malloc(kem->length_public_key);
    secret_key = malloc(kem->length_secret_key);
    ciphertext = malloc(kem->length_ciphertext);
    shared_secret = malloc(kem->length_shared_secret);

    if (!public_key ||
        !secret_key ||
        !ciphertext ||
        !shared_secret)
    {
        printf("Memory allocation failed.\n");
        return -1;
    }

    if (OQS_KEM_keypair(
            kem,
            public_key,
            secret_key) != OQS_SUCCESS)
    {
        printf("ML-KEM key generation failed.\n");
        return -1;
    }

    printf("\n========== ML-KEM ==========\n");
    printf("Key Pair Generated Successfully\n");
    printf("Public Key : %zu bytes\n", kem->length_public_key);
    printf("Secret Key : %zu bytes\n", kem->length_secret_key);

    return 0;
}

/*---------------------------------------------------------
 * Encapsulation (CLIENT SIDE - FIX: allocate buffers!)
 *--------------------------------------------------------*/
int mlkem_encapsulate(void)
{
    /* FIX: Allocate ciphertext and shared_secret if not already allocated */
    if (ciphertext == NULL)
    {
        ciphertext = malloc(kem->length_ciphertext);
        if (!ciphertext)
        {
            printf("Memory allocation failed for ciphertext.\n");
            return -1;
        }
    }

    if (shared_secret == NULL)
    {
        shared_secret = malloc(kem->length_shared_secret);
        if (!shared_secret)
        {
            printf("Memory allocation failed for shared secret.\n");
            return -1;
        }
    }

    if (OQS_KEM_encaps(
            kem,
            ciphertext,
            shared_secret,
            public_key) != OQS_SUCCESS)
    {
        printf("Encapsulation failed.\n");
        return -1;
    }

    printf("Encapsulation Successful\n");
    printf("Ciphertext Size : %zu bytes\n",
           kem->length_ciphertext);

    return 0;
}

/*---------------------------------------------------------
 * Decapsulation
 *--------------------------------------------------------*/
int mlkem_decapsulate(void)
{
    uint8_t *recovered_secret = malloc(kem->length_shared_secret);

    if (recovered_secret == NULL)
    {
        return -1;
    }

    if (OQS_KEM_decaps(
            kem,
            recovered_secret,
            ciphertext,
            secret_key) != OQS_SUCCESS)
    {
        free(recovered_secret);
        printf("Decapsulation failed.\n");
        return -1;
    }

    /* FIX: Store recovered secret so get_shared_secret() returns it */
    if (shared_secret == NULL)
    {
        shared_secret = malloc(kem->length_shared_secret);
        if (!shared_secret)
        {
            free(recovered_secret);
            return -1;
        }
    }
    memcpy(shared_secret, recovered_secret, kem->length_shared_secret);

    free(recovered_secret);

    printf("Decapsulation successful.\n");

    return 0;
}
/*---------------------------------------------------------
 * Public Key Access
 *--------------------------------------------------------*/

const uint8_t *mlkem_get_public_key(void)
{
    return public_key;
}

size_t mlkem_get_public_key_length(void)
{
    if (kem == NULL)
        return 0;

    return kem->length_public_key;
}

/*---------------------------------------------------------
 * Ciphertext Access
 *--------------------------------------------------------*/

const uint8_t *mlkem_get_ciphertext(void)
{
    return ciphertext;
}

size_t mlkem_get_ciphertext_length(void)
{
    if (kem == NULL)
        return 0;

    return kem->length_ciphertext;
}

/*---------------------------------------------------------
 * Shared Secret Access
 *--------------------------------------------------------*/

const uint8_t *mlkem_get_shared_secret(void)
{
    return shared_secret;
}

size_t mlkem_get_shared_secret_length(void)
{
    if (kem == NULL)
    {
        return 0;
    }

    return kem->length_shared_secret;
}

/*---------------------------------------------------------
 * Set Public Key
 *--------------------------------------------------------*/

int mlkem_set_public_key(
    const uint8_t *pk,
    size_t length)
{
    if (kem == NULL)
        return -1;

    if (length != kem->length_public_key)
        return -1;

    if (public_key == NULL)
    {
        public_key = malloc(length);

        if (public_key == NULL)
            return -1;
    }

    memcpy(public_key, pk, length);

    return 0;
}

/*---------------------------------------------------------
 * Set Ciphertext
 *--------------------------------------------------------*/
int mlkem_set_ciphertext(
    const uint8_t *ct,
    size_t length)
{
    if (kem == NULL)
        return -1;

    if (length != kem->length_ciphertext)
        return -1;

    if (ciphertext == NULL)
    {
        ciphertext = malloc(length);

        if (ciphertext == NULL)
            return -1;
    }

    memcpy(ciphertext, ct, length);

    return 0;
}

/*---------------------------------------------------------
 * Cleanup
 *--------------------------------------------------------*/
void mlkem_cleanup(void)
{
    if (public_key)
    {
        free(public_key);
        public_key = NULL;
    }

    if (secret_key)
    {
        OQS_MEM_secure_free(
            secret_key,
            kem->length_secret_key);

        secret_key = NULL;
    }

    if (ciphertext)
    {
        free(ciphertext);
        ciphertext = NULL;
    }

    if (shared_secret)
    {
        OQS_MEM_secure_free(
            shared_secret,
            kem->length_shared_secret);

        shared_secret = NULL;
    }

    if (kem)
    {
        OQS_KEM_free(kem);
        kem = NULL;
    }
}
/* =========================================================
 * v1 per-session KEM API (Thejas Rao, NITK) — see pqc_kem.h
 * ========================================================= */
#include "migration.h"
#include <openssl/crypto.h>

int kem_session_init(KemSession *k, const AlgInfo *alg)
{
    memset(k, 0, sizeof *k);
    if (alg == NULL || !alg->is_kem)
        return -1;
    k->alg = alg;
    if (alg->oqs_name != NULL)
    {
        k->oqs = OQS_KEM_new(alg->oqs_name);
        if (k->oqs == NULL)
            return -1;
        if (k->oqs->length_public_key + (alg->has_x25519 ? CLASSICAL_KEY_SIZE : 0) != alg->pk_len ||
            k->oqs->length_ciphertext + (alg->has_x25519 ? CLASSICAL_KEY_SIZE : 0) != alg->ct_len)
            return -1;  /* registry and liboqs disagree: refuse */
    }
    return 0;
}

int kem_server_share(KemSession *k, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t o = 0;

    if (cap < k->alg->pk_len)
        return -1;
    if (k->oqs != NULL)
    {
        k->sk = malloc(k->oqs->length_secret_key);
        if (k->sk == NULL || OQS_KEM_keypair(k->oqs, out, k->sk) != OQS_SUCCESS)
            return -1;
        o += k->oqs->length_public_key;
    }
    if (k->alg->has_x25519)
    {
        size_t plen = CLASSICAL_KEY_SIZE;
        if (classical_keygen(&k->x_kp, out + o, &plen) != 0 || plen != CLASSICAL_KEY_SIZE)
            return -1;
        o += CLASSICAL_KEY_SIZE;
    }
    *out_len = o;
    return o == k->alg->pk_len ? 0 : -1;
}

int kem_client_respond(KemSession *k, const uint8_t *srv, size_t srv_len,
                       uint8_t *out, size_t cap, size_t *out_len)
{
    size_t o = 0, si = 0;

    if (srv_len != k->alg->pk_len || cap < k->alg->ct_len)
        return -1;
    if (k->oqs != NULL)
    {
        if (OQS_KEM_encaps(k->oqs, out, k->ss, srv) != OQS_SUCCESS)
            return -1;
        o += k->oqs->length_ciphertext;
        si += k->oqs->length_public_key;
        k->ss_len = k->oqs->length_shared_secret;
    }
    if (k->alg->has_x25519)
    {
        size_t plen = CLASSICAL_KEY_SIZE, xl = CLASSICAL_KEY_SIZE;
        if (classical_keygen(&k->x_kp, out + o, &plen) != 0 ||
            classical_derive_shared_secret(k->x_kp, srv + si, CLASSICAL_KEY_SIZE,
                                           k->ss + k->ss_len, &xl) != 0)
            return -1;
        o += CLASSICAL_KEY_SIZE;
        k->ss_len += xl;
    }
    *out_len = o;
    return o == k->alg->ct_len ? 0 : -1;
}

int kem_server_finish(KemSession *k, const uint8_t *cli, size_t cli_len)
{
    size_t ci = 0;

    if (cli_len != k->alg->ct_len)
        return -1;
    if (k->oqs != NULL)
    {
        /* ML-KEM decapsulation never "fails" on a bad ciphertext (implicit
         * rejection): it yields an unrelated secret, caught later by Finished. */
        if (OQS_KEM_decaps(k->oqs, k->ss, cli, k->sk) != OQS_SUCCESS)
            return -1;
        ci += k->oqs->length_ciphertext;
        k->ss_len = k->oqs->length_shared_secret;
    }
    if (k->alg->has_x25519)
    {
        size_t xl = CLASSICAL_KEY_SIZE;
        if (classical_derive_shared_secret(k->x_kp, cli + ci, CLASSICAL_KEY_SIZE,
                                           k->ss + k->ss_len, &xl) != 0)
            return -1;
        k->ss_len += xl;
    }
    return 0;
}

void kem_session_free(KemSession *k)
{
    if (k->sk != NULL && k->oqs != NULL)
        OQS_MEM_secure_free(k->sk, k->oqs->length_secret_key);
    if (k->oqs != NULL)
        OQS_KEM_free(k->oqs);
    classical_keypair_free(k->x_kp);
    OPENSSL_cleanse(k->ss, sizeof k->ss);
    memset(k, 0, sizeof *k);
}
