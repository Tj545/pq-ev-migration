#ifndef PQC_KEM_H
#define PQC_KEM_H

#include <oqs/oqs.h>
#include <stdint.h>
#include <stddef.h>

extern uint8_t *shared_secret;

int mlkem_init(const char *kem_name);

int mlkem_keygen(void);

int mlkem_encapsulate(void);

int mlkem_decapsulate(void);

void mlkem_cleanup(void);

/* Public key access */
const uint8_t *mlkem_get_public_key(void);
size_t mlkem_get_public_key_length(void);

/* Ciphertext access */
const uint8_t *mlkem_get_ciphertext(void);
size_t mlkem_get_ciphertext_length(void);

/* Shared secret access */
const uint8_t *mlkem_get_shared_secret(void);
size_t mlkem_get_shared_secret_length(void);

/* Set received data */
int mlkem_set_public_key(
    const uint8_t *pk,
    size_t length);

int mlkem_set_ciphertext(
    const uint8_t *ct,
    size_t length);

/* =========================================================
 * v1 per-session KEM API (Thejas Rao, NITK)
 * ---------------------------------------------------------
 * Replaces the process-global state above for the network handshake
 * (fixes B12). Handles pure ML-KEM, hybrid X25519+ML-KEM-768 and classical
 * X25519 (fixes B13). Shares are exact-length byte strings:
 *   server share = ML-KEM pk [|| X25519 pk]
 *   client share = ML-KEM ct [|| X25519 pk]
 *   shared secret = ML-KEM ss [|| X25519 ss]
 * ========================================================= */
#include "alg.h"

typedef struct
{
    const AlgInfo *alg;
    OQS_KEM *oqs;
    uint8_t *sk;            /* server: ML-KEM secret key */
    void *x_kp;             /* X25519 ephemeral key (EVP_PKEY *) */
    uint8_t ss[64];
    size_t ss_len;
} KemSession;

int  kem_session_init(KemSession *k, const AlgInfo *alg);
int  kem_server_share(KemSession *k, uint8_t *out, size_t cap, size_t *out_len);
int  kem_client_respond(KemSession *k, const uint8_t *srv, size_t srv_len,
                        uint8_t *out, size_t cap, size_t *out_len);
int  kem_server_finish(KemSession *k, const uint8_t *cli, size_t cli_len);
void kem_session_free(KemSession *k);

#endif