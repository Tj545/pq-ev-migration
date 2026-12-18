/*
 * alg.h — algorithm registry (v1). Thejas Rao, NITK.
 *
 * Algorithms travel on the wire as 16-bit code points, never as strings
 * (fixes B1/B2: no attacker-controlled C strings are ever parsed).
 * Security levels are NIST PQC categories; classical algorithms are level 0
 * (no resistance to a quantum adversary). ML-KEM-512 is category 1 and
 * ML-DSA-44 is category 2 (FIPS 203/204); v0 mapped ML-KEM-512 to 2.
 */
#ifndef ALG_H
#define ALG_H

#include <stddef.h>
#include <stdint.h>

#include "migration.h"

enum {
    ALG_NONE              = 0x0000,
    KEM_MLKEM512          = 0x0001,
    KEM_MLKEM768          = 0x0002,
    KEM_MLKEM1024         = 0x0003,
    KEM_X25519_MLKEM768   = 0x0102,   /* hybrid: X25519 || ML-KEM-768 */
    KEM_X25519            = 0x0200,   /* classical */
    SIG_MLDSA44           = 0x0011,
    SIG_MLDSA65           = 0x0012,
    SIG_MLDSA87           = 0x0013,
    SIG_ED25519           = 0x0210,   /* classical */
    SIG_ED25519_MLDSA65   = 0x0212    /* composite hybrid: Ed25519 || ML-DSA-65 (entry 022) */
};

typedef struct {
    uint16_t       id;
    const char    *name;        /* as written in policy.json and logs */
    int            is_kem;      /* 1 = KEM, 0 = signature */
    int            level;       /* NIST category; 0 = classical */
    MigrationStage stage;       /* CLASSICAL_ONLY / HYBRID / PQC_ONLY */
    const char    *oqs_name;    /* liboqs name of the PQC part, or NULL */
    int            has_x25519;  /* KEM uses an X25519 share */
    size_t         pk_len;      /* KEM: server share; SIG: public key */
    size_t         ct_len;      /* KEM: client share */
    size_t         sig_len;     /* SIG: signature */
} AlgInfo;

const AlgInfo *alg_by_id(uint16_t id);
const AlgInfo *alg_by_name(const char *name);
const AlgInfo *alg_at(size_t i);          /* iterate: NULL past the end */

#endif
