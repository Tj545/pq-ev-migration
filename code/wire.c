/* wire.c — v1 wire format and running transcript. Thejas Rao, NITK. */
#include <string.h>

#include <openssl/evp.h>

#include "wire.h"

/* ------------------------------------------------------------------ */
/* transcript                                                          */
/* ------------------------------------------------------------------ */

int th_init(Transcript *th)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();

    th->ctx = NULL;
    if (c == NULL)
        return -1;
    if (EVP_DigestInit_ex(c, EVP_shake256(), NULL) != 1) {
        EVP_MD_CTX_free(c);
        return -1;
    }
    th->ctx = c;
    return 0;
}

void th_update(Transcript *th, const void *data, size_t len)
{
    if (th != NULL && th->ctx != NULL && len > 0)
        EVP_DigestUpdate((EVP_MD_CTX *)th->ctx, data, len);
}

int th_peek(const Transcript *th, uint8_t out[PQT_HASH_LEN])
{
    EVP_MD_CTX *copy = EVP_MD_CTX_new();
    int ok;

    if (copy == NULL)
        return -1;
    ok = EVP_MD_CTX_copy_ex(copy, (EVP_MD_CTX *)th->ctx) == 1 &&
         EVP_DigestFinalXOF(copy, out, PQT_HASH_LEN) == 1;
    EVP_MD_CTX_free(copy);
    return ok ? 0 : -1;
}

void th_free(Transcript *th)
{
    if (th != NULL && th->ctx != NULL) {
        EVP_MD_CTX_free((EVP_MD_CTX *)th->ctx);
        th->ctx = NULL;
    }
}

/* ------------------------------------------------------------------ */
/* framing                                                             */
/* ------------------------------------------------------------------ */

static void put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t get_u16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

int wire_send(socket_t s, uint8_t type, const uint8_t *payload, uint32_t len, Transcript *th)
{
    uint8_t hdr[PQT_HDR_LEN];

    if (len > PQT_MAX_PAYLOAD)
        return WIRE_EPROTO;
    hdr[0] = 'P'; hdr[1] = 'Q'; hdr[2] = PQT_VERSION; hdr[3] = type;
    put_u32(hdr + 4, len);
    if (sock_send_all(s, hdr, sizeof hdr) != 0)
        return WIRE_EIO;
    if (len > 0 && sock_send_all(s, payload, len) != 0)
        return WIRE_EIO;
    th_update(th, hdr, sizeof hdr);
    th_update(th, payload, len);
    return WIRE_OK;
}

int wire_recv(socket_t s, uint8_t want, uint8_t *buf, size_t cap, uint32_t *len, Transcript *th)
{
    uint8_t hdr[PQT_HDR_LEN];
    uint32_t n;

    *len = 0;
    if (sock_recv_all(s, hdr, sizeof hdr) != 0)
        return WIRE_EIO;
    if (hdr[0] != 'P' || hdr[1] != 'Q' || hdr[2] != PQT_VERSION)
        return WIRE_EPROTO;
    n = get_u32(hdr + 4);
    if (hdr[3] == T_ALERT) {
        uint8_t code = 0;
        if (n == 1 && sock_recv_all(s, &code, 1) == 0)
            *len = code;
        return WIRE_ALERT;
    }
    if (hdr[3] != want || n > cap || n > PQT_MAX_PAYLOAD)
        return WIRE_EPROTO;
    if (n > 0 && sock_recv_all(s, buf, n) != 0)
        return WIRE_EIO;
    th_update(th, hdr, sizeof hdr);
    th_update(th, buf, n);
    *len = n;
    return WIRE_OK;
}

void wire_alert(socket_t s, uint8_t code)
{
    (void)wire_send(s, T_ALERT, &code, 1, NULL);
}

const char *alert_name(uint32_t code)
{
    switch (code) {
    case ALERT_HANDSHAKE_FAILURE: return "handshake_failure";
    case ALERT_DECODE_ERROR:      return "decode_error";
    case ALERT_BAD_AUTH:          return "bad_auth";
    case ALERT_INTERNAL:          return "internal_error";
    case ALERT_UNEXPECTED:        return "unexpected_message";
    case ALERT_POLICY:            return "policy_rejected";
    default:                      return "unknown_alert";
    }
}

/* ------------------------------------------------------------------ */
/* hello messages                                                      */
/*  ClientHello: random[32] min u8 stage u8 nkem u8 kem u16*nkem       */
/*               nsig u8 sig u16*nsig            (exact length)        */
/*  ServerHello: random[32] kem u16 sig u16 level u8 policy_ver u32    */
/*               policy_hash[32]                 (exactly SH_LEN)      */
/* ------------------------------------------------------------------ */

size_t ch_encode(const ClientHelloV1 *ch, uint8_t *out, size_t cap)
{
    size_t need = PQT_RANDOM_LEN + 3 + 2u * ch->nkem + 1 + 2u * ch->nsig, o = 0;

    if (ch->nkem == 0 || ch->nsig == 0 || ch->nkem > PQT_MAX_OFFER ||
        ch->nsig > PQT_MAX_OFFER || need > cap)
        return 0;
    memcpy(out, ch->random, PQT_RANDOM_LEN); o += PQT_RANDOM_LEN;
    out[o++] = ch->min_level;
    out[o++] = ch->stage;
    out[o++] = ch->nkem;
    for (int i = 0; i < ch->nkem; i++, o += 2) put_u16(out + o, ch->kem[i]);
    out[o++] = ch->nsig;
    for (int i = 0; i < ch->nsig; i++, o += 2) put_u16(out + o, ch->sig[i]);
    return o;
}

int ch_decode(const uint8_t *p, size_t len, ClientHelloV1 *ch)
{
    size_t o = 0;

    memset(ch, 0, sizeof *ch);
    if (len < PQT_RANDOM_LEN + 4)
        return -1;
    memcpy(ch->random, p, PQT_RANDOM_LEN); o += PQT_RANDOM_LEN;
    ch->min_level = p[o++];
    ch->stage = p[o++];
    ch->nkem = p[o++];
    if (ch->nkem == 0 || ch->nkem > PQT_MAX_OFFER || o + 2u * ch->nkem + 1 > len)
        return -1;
    for (int i = 0; i < ch->nkem; i++, o += 2) ch->kem[i] = get_u16(p + o);
    ch->nsig = p[o++];
    if (ch->nsig == 0 || ch->nsig > PQT_MAX_OFFER || o + 2u * ch->nsig != len)
        return -1;
    for (int i = 0; i < ch->nsig; i++, o += 2) ch->sig[i] = get_u16(p + o);
    return 0;
}

size_t sh_encode(const ServerHelloV1 *sh, uint8_t *out, size_t cap)
{
    size_t o = 0;

    if (cap < SH_LEN)
        return 0;
    memcpy(out, sh->random, PQT_RANDOM_LEN); o += PQT_RANDOM_LEN;
    put_u16(out + o, sh->kem); o += 2;
    put_u16(out + o, sh->sig); o += 2;
    out[o++] = sh->level;
    put_u32(out + o, sh->policy_version); o += 4;
    memcpy(out + o, sh->policy_hash, PQT_HASH_LEN); o += PQT_HASH_LEN;
    return o;
}

int sh_decode(const uint8_t *p, size_t len, ServerHelloV1 *sh)
{
    size_t o = 0;

    memset(sh, 0, sizeof *sh);
    if (len != SH_LEN)
        return -1;
    memcpy(sh->random, p, PQT_RANDOM_LEN); o += PQT_RANDOM_LEN;
    sh->kem = get_u16(p + o); o += 2;
    sh->sig = get_u16(p + o); o += 2;
    sh->level = p[o++];
    sh->policy_version = get_u32(p + o); o += 4;
    memcpy(sh->policy_hash, p + o, PQT_HASH_LEN);
    return 0;
}
