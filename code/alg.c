/* alg.c — algorithm registry (v1). Sizes from FIPS 203 / FIPS 204 / RFC 7748 / RFC 8032. */
#include <string.h>

#include "alg.h"

static const AlgInfo REG[] = {
    /* id                  name                  kem lvl stage                     oqs            x  pk    ct    sig */
    { KEM_MLKEM512,        "ML-KEM-512",         1,  1, MIGRATION_PQC_ONLY,       "ML-KEM-512",  0,  800,  768,    0 },
    { KEM_MLKEM768,        "ML-KEM-768",         1,  3, MIGRATION_PQC_ONLY,       "ML-KEM-768",  0, 1184, 1088,    0 },
    { KEM_MLKEM1024,       "ML-KEM-1024",        1,  5, MIGRATION_PQC_ONLY,       "ML-KEM-1024", 0, 1568, 1568,    0 },
    { KEM_X25519_MLKEM768, "X25519+ML-KEM-768",  1,  3, MIGRATION_HYBRID,         "ML-KEM-768",  1, 1184 + 32, 1088 + 32, 0 },
    { KEM_X25519,          "X25519",             1,  0, MIGRATION_CLASSICAL_ONLY, NULL,          1,   32,   32,    0 },
    { SIG_MLDSA44,         "ML-DSA-44",          0,  2, MIGRATION_PQC_ONLY,       "ML-DSA-44",   0, 1312,    0, 2420 },
    { SIG_MLDSA65,         "ML-DSA-65",          0,  3, MIGRATION_PQC_ONLY,       "ML-DSA-65",   0, 1952,    0, 3309 },
    { SIG_MLDSA87,         "ML-DSA-87",          0,  5, MIGRATION_PQC_ONLY,       "ML-DSA-87",   0, 2592,    0, 4627 },
    { SIG_ED25519,         "Ed25519",            0,  0, MIGRATION_CLASSICAL_ONLY, NULL,          0,   32,    0,   64 },
    { SIG_ED25519_MLDSA65, "Ed25519+ML-DSA-65",  0,  3, MIGRATION_HYBRID,         "ML-DSA-65",   0, 32 + 1952, 0, 64 + 3309 },
};

const AlgInfo *alg_by_id(uint16_t id)
{
    for (size_t i = 0; i < sizeof REG / sizeof REG[0]; i++)
        if (REG[i].id == id)
            return &REG[i];
    return NULL;
}

const AlgInfo *alg_by_name(const char *name)
{
    if (name == NULL)
        return NULL;
    for (size_t i = 0; i < sizeof REG / sizeof REG[0]; i++)
        if (strcmp(REG[i].name, name) == 0)
            return &REG[i];
    return NULL;
}

const AlgInfo *alg_at(size_t i)
{
    return i < sizeof REG / sizeof REG[0] ? &REG[i] : NULL;
}
