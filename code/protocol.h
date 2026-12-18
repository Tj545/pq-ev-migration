#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

#define MAX_PAYLOAD_SIZE 8192
#define MAX_CAPABILITIES 10
#define MAX_NAME_LEN 50

typedef enum
{
    MSG_CLIENT_HELLO    = 1,
    MSG_SERVER_HELLO    = 2,
    MSG_KEM_PUBLIC_KEY  = 3,
    MSG_KEM_CIPHERTEXT  = 4,
    MSG_SIGNATURE_PUBLIC_KEY = 5,
    MSG_SIGNATURE       = 6,
    MSG_FINISHED        = 7,
    MSG_RENEGOTIATE     = 8,
    MSG_ERROR           = 9,

    /* Classical (X25519) public key, sent by both sides only when the
     * negotiated KEM is a HYBRID combo (e.g. "X25519+ML-KEM-768").
     * Carries a real per-session ephemeral key, unlike the local demo
     * simulation in classical_kem_exchange(). */
    MSG_CLASSICAL_PUBLIC_KEY = 10

} MessageType;

typedef struct
{
    uint32_t type;
    uint32_t length;

} MessageHeader;

#endif