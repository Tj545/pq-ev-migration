#ifndef SIGNATURE_H
#define SIGNATURE_H

#include <stddef.h>
#include <stdint.h>

/* Forward declaration */
typedef struct SignatureContext SignatureContext;

/* Initialize signature module */
int signature_init(
    SignatureContext **ctx,
    const char *algorithm);

/* Generate ML-DSA key pair */
int signature_generate_keypair(
    SignatureContext *ctx);

/* Store a received public key */
int signature_set_public_key(
    SignatureContext *ctx,
    const uint8_t *public_key,
    size_t public_key_length);

/* Access generated keys */
const uint8_t *signature_get_public_key(
    const SignatureContext *ctx);

const uint8_t *signature_get_private_key(
    const SignatureContext *ctx);

size_t signature_get_public_key_length(
    const SignatureContext *ctx);

size_t signature_get_private_key_length(
    const SignatureContext *ctx);

size_t signature_get_max_signature_length(
    const SignatureContext *ctx);

/* Sign transcript hash */
int signature_sign(
    SignatureContext *ctx,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature,
    size_t *signature_len);

/* Verify transcript signature */
int signature_verify(
    SignatureContext *ctx,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len);
    int signature_save_keypair(
    const SignatureContext *ctx,
    const char *public_key_file,
    const char *private_key_file);

int signature_load_keypair(
    SignatureContext *ctx,
    const char *public_key_file,
    const char *private_key_file);

/* v1 identity store (server): <dir>/<ALG>.pub + <dir>/<ALG>.key.
 * Never generates keys; missing or wrong-size files fail closed. */
int signature_load_identity(SignatureContext **ctx, const char *dir, const char *alg);
int signature_has_identity(const char *dir, const char *alg);
int signature_save_identity(const SignatureContext *ctx, const char *dir, const char *alg);

/* v1 trust store (client): <dir>/<ALG>.pub, the pinned server key. */
int signature_load_trusted(SignatureContext **ctx, const char *dir, const char *alg);

/* First 8 bytes of SHA-256(public key): identifies the pinned key on the wire. */
void signature_key_id(const SignatureContext *ctx, uint8_t out[8]);

/* Release resources */
void signature_cleanup(
    SignatureContext *ctx);

#endif