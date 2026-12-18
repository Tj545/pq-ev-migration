#ifndef CAPABILITIES_H
#define CAPABILITIES_H
#include "protocol.h"
typedef struct
{
    char supported_kems[MAX_CAPABILITIES][MAX_NAME_LEN];
    int kem_count;

    char supported_sigs[MAX_CAPABILITIES][MAX_NAME_LEN];
    int sig_count;

    /* v1: the peer's own security floor (client's min_level); 0 = none */
    int min_level;

} PeerCapabilities;

void initialize_capabilities(
    PeerCapabilities *peer,
    const char *peer_name);

void initialize_test_capabilities(
    PeerCapabilities *peer,
    int type);

/* v1: named profiles used by the network client/server:
 *   "pqc"       ML-KEM-768/1024, ML-DSA-65/87           (fully migrated)
 *   "hybrid"    X25519+ML-KEM-768, ML-KEM-768/1024, X25519,
 *               ML-DSA-65/87, Ed25519                    (mid-migration)
 *   "classical" X25519, Ed25519                          (legacy)
 *   "early"     ML-KEM-512/768, ML-DSA-44/65             (early PQC)
 *   "full"      every registered algorithm
 * Returns 0, or -1 for an unknown profile. */
int capabilities_from_profile(PeerCapabilities *peer, const char *profile);

/* NEW */
int validate_capability_counts(
    int kem_count,
    int sig_count);

#endif