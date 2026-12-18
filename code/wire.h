/*
 * wire.h — v1 wire format and running transcript. Thejas Rao, NITK.
 *
 * Frame: 'P' 'Q' | version (u8) | type (u8) | payload length (u32, big-endian) | payload
 * Every byte of every handshake frame (header included) is absorbed into the
 * transcript in the order sent/received, so both sides hash exactly what was
 * on the wire. Payloads are explicit byte layouts, not C structs (fixes B11).
 */
#ifndef WIRE_H
#define WIRE_H

#include <stddef.h>
#include <stdint.h>

#include "socket.h"

#define PQT_VERSION      1
#define PQT_HDR_LEN      8
#define PQT_MAX_PAYLOAD  (16 * 1024 + 64)
#define PQT_RANDOM_LEN   32
#define PQT_HASH_LEN     32
#define PQT_MAX_OFFER    16

enum {
    T_CLIENT_HELLO    = 1,
    T_SERVER_HELLO    = 2,
    T_SERVER_KEX      = 3,   /* KEM public key [|| X25519 share] */
    T_CLIENT_KEX      = 4,   /* KEM ciphertext [|| X25519 share] */
    T_SERVER_AUTH     = 5,   /* key id (8) || signature over TH1 */
    T_SERVER_FINISHED = 6,   /* HMAC(server finished key, TH2) */
    T_CLIENT_FINISHED = 7,   /* HMAC(client finished key, TH3) */
    T_APP_DATA        = 8,   /* AES-256-GCM record */
    T_ALERT           = 9,   /* one byte: alert code */
    T_CLIENT_CONFIRM  = 10   /* entry 028, optional: HMAC(fin_e, TH1), sent with CLIENT_KEX */
};

enum {
    ALERT_HANDSHAKE_FAILURE = 1,  /* no policy-compliant pair */
    ALERT_DECODE_ERROR      = 2,
    ALERT_BAD_AUTH          = 3,  /* signature / finished / key mismatch */
    ALERT_INTERNAL          = 4,
    ALERT_UNEXPECTED        = 5,
    ALERT_POLICY            = 6   /* policy version below client minimum */
};

enum { WIRE_OK = 0, WIRE_EIO = -1, WIRE_EPROTO = -2, WIRE_ALERT = -3 };

/* -------- running transcript (SHAKE-256, 32-byte snapshots) -------- */
typedef struct { void *ctx; } Transcript;
int  th_init(Transcript *th);
void th_update(Transcript *th, const void *data, size_t len);
int  th_peek(const Transcript *th, uint8_t out[PQT_HASH_LEN]);
void th_free(Transcript *th);

/* -------- framing -------- */
int wire_send(socket_t s, uint8_t type, const uint8_t *payload, uint32_t len, Transcript *th);
/* Receives one frame of type `want` into buf (capacity cap). On a peer ALERT
 * returns WIRE_ALERT with the code in *len. Bytes are added to th if non-NULL. */
int wire_recv(socket_t s, uint8_t want, uint8_t *buf, size_t cap, uint32_t *len, Transcript *th);
void wire_alert(socket_t s, uint8_t code);
const char *alert_name(uint32_t code);

/* -------- hello messages -------- */
typedef struct {
    uint8_t  random[PQT_RANDOM_LEN];
    uint8_t  min_level;           /* client's own security floor */
    uint8_t  stage;               /* claimed MigrationStage (informational) */
    uint8_t  nkem, nsig;
    uint16_t kem[PQT_MAX_OFFER];
    uint16_t sig[PQT_MAX_OFFER];
} ClientHelloV1;

typedef struct {
    uint8_t  random[PQT_RANDOM_LEN];
    uint16_t kem, sig;
    uint8_t  level;               /* min(level(kem), level(sig)) actually negotiated */
    uint32_t policy_version;
    uint8_t  policy_hash[PQT_HASH_LEN];
} ServerHelloV1;

#define SH_LEN (PQT_RANDOM_LEN + 2 + 2 + 1 + 4 + PQT_HASH_LEN)

size_t ch_encode(const ClientHelloV1 *ch, uint8_t *out, size_t cap);   /* 0 on error */
int    ch_decode(const uint8_t *p, size_t len, ClientHelloV1 *ch);      /* 0 ok, -1 malformed */
size_t sh_encode(const ServerHelloV1 *sh, uint8_t *out, size_t cap);
int    sh_decode(const uint8_t *p, size_t len, ServerHelloV1 *sh);

#endif
