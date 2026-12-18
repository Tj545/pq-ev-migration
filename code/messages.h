#ifndef MESSAGES_H
#define MESSAGES_H

#include <stdint.h>
#include "protocol.h"

/*---------------------------------------------------------
 * Size Limits
 *--------------------------------------------------------*/

#define MAX_KEM_PUBLIC_KEY_SIZE       2048
#define MAX_KEM_CIPHERTEXT_SIZE       2048

#define MAX_SIGNATURE_PUBLIC_KEY_SIZE 4096
#define MAX_SIGNATURE_SIZE            5000

/*---------------------------------------------------------
 * ClientHello
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t kem_count;

    char kems[MAX_CAPABILITIES][MAX_NAME_LEN];

    uint32_t sig_count;

    char signatures[MAX_CAPABILITIES][MAX_NAME_LEN];

    uint32_t minimum_security_level;

    uint64_t nonce;

} ClientHello;

/*---------------------------------------------------------
 * ServerHello
 *--------------------------------------------------------*/

typedef struct
{
    char selected_kem[MAX_NAME_LEN];

    char selected_signature[MAX_NAME_LEN];

    uint32_t negotiated_security_level;

    uint64_t nonce;

} ServerHello;

/*---------------------------------------------------------
 * ML-KEM Public Key
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t public_key_length;

    uint8_t public_key[MAX_KEM_PUBLIC_KEY_SIZE];

} KEMPublicKeyMessage;

/*---------------------------------------------------------
 * ML-KEM Ciphertext
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t ciphertext_length;

    uint8_t ciphertext[MAX_KEM_CIPHERTEXT_SIZE];

} KEMCiphertextMessage;

/*---------------------------------------------------------
 * ML-DSA Public Key
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t public_key_length;

    uint8_t public_key[MAX_SIGNATURE_PUBLIC_KEY_SIZE];

} SignaturePublicKeyMessage;

/*---------------------------------------------------------
 * ML-DSA Signature
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t signature_length;

    uint8_t signature[MAX_SIGNATURE_SIZE];

} SignatureMessage;

/*---------------------------------------------------------
 * Classical (X25519) Public Key - HYBRID / CLASSICAL mode only
 *--------------------------------------------------------*/

/* Raw X25519 public keys are always exactly 32 bytes. Must match
 * CLASSICAL_KEY_SIZE in migration.h. */
#define CLASSICAL_PUBLIC_KEY_SIZE 32

typedef struct
{
    uint8_t public_key[CLASSICAL_PUBLIC_KEY_SIZE];

} ClassicalPublicKeyMessage;

/*---------------------------------------------------------
 * Finished Message
 *--------------------------------------------------------*/

typedef struct
{
    uint32_t transcript_length;

    uint8_t transcript_hash[64];

} FinishedMessage;

#endif