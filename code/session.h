/*
 * session.h — v1 key schedule, Finished MACs and AES-256-GCM records.
 * Thejas Rao, NITK.
 *
 *   PRK  = HKDF-Extract(salt = TH1, IKM = shared secret)      (SHA-256)
 *   k_X  = HKDF-Expand(PRK, "pqt1 " || label, L)
 *   ServerFinished = HMAC(fin_s, TH2),  ClientFinished = HMAC(fin_c, TH3)
 * TH1 covers CLIENT_HELLO..CLIENT_KEX; TH2 adds SERVER_AUTH; TH3 adds
 * SERVER_FINISHED. ClientFinished gives the server key confirmation
 * (fixes B10 / attack A4b).
 */
#ifndef SESSION_H
#define SESSION_H

#include <stddef.h>
#include <stdint.h>

#define SESS_KEY_LEN 32
#define SESS_IV_LEN  12
#define SESS_TAG_LEN 16
#define SESS_MAC_LEN 32
#define SESS_MAX_RECORD (16 * 1024)

typedef struct {
    uint8_t c2s_key[SESS_KEY_LEN], s2c_key[SESS_KEY_LEN];
    uint8_t c2s_iv[SESS_IV_LEN],  s2c_iv[SESS_IV_LEN];
    uint8_t fin_s[SESS_MAC_LEN],  fin_c[SESS_MAC_LEN];
    uint8_t fin_e[SESS_MAC_LEN];   /* entry 028: early client confirmation key */
} KeySchedule;

typedef struct {
    uint8_t  key[SESS_KEY_LEN];
    uint8_t  iv[SESS_IV_LEN];
    uint64_t seq;
} RecordDir;

int  ks_derive(const uint8_t *ss, size_t ss_len, const uint8_t th1[32], KeySchedule *ks);
void ks_wipe(KeySchedule *ks);
int  hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]);
int  mac_equal(const uint8_t *a, const uint8_t *b, size_t n);   /* constant time, 1 = equal */

void rec_init(RecordDir *r, const uint8_t key[SESS_KEY_LEN], const uint8_t iv[SESS_IV_LEN]);
/* out = ciphertext || 16-byte tag; AAD = 8-byte big-endian sequence number. */
int  rec_seal(RecordDir *r, const uint8_t *pt, size_t len, uint8_t *out, size_t cap, size_t *out_len);
int  rec_open(RecordDir *r, const uint8_t *in, size_t len, uint8_t *pt, size_t cap, size_t *pt_len);
void rec_wipe(RecordDir *r);

#endif
