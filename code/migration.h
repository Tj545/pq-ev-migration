#ifndef MIGRATION_H
#define MIGRATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "capabilities.h"

/* =========================
   MIGRATION STAGE MODEL
   =========================
   A peer migrating from classical to post-quantum crypto passes
   through three stages. Peers at different stages must still be able
   to negotiate a working session with each other:

     CLASSICAL_ONLY -> peer has not started migrating (legacy).
     HYBRID         -> peer runs classical + PQC together (in transition).
     PQC_ONLY       -> peer has fully migrated.

   Algorithm names encode which stage they belong to:
     "X25519", "ECDSA-P256"          -> classical
     "ML-KEM-768", "ML-DSA-65", ...  -> PQC
     "X25519+ML-KEM-768", ...        -> hybrid (classical '+' PQC)
*/
typedef enum
{
    MIGRATION_CLASSICAL_ONLY,
    MIGRATION_HYBRID,
    MIGRATION_PQC_ONLY

} MigrationStage;

/* Classify a single algorithm/capability name. */
MigrationStage classify_algorithm(const char *name);

/* Infer the overall migration stage of a peer from everything it
 * advertises. A peer that advertises both a classical and a PQC
 * algorithm (even without an explicit hybrid combo) is treated as
 * HYBRID, since it can bridge to either side. */
MigrationStage detect_peer_stage(const PeerCapabilities *peer);

/* Human readable label, for logging/printing. */
const char *migration_stage_name(MigrationStage stage);

bool is_hybrid_algorithm(const char *name);
bool is_classical_algorithm(const char *name);

/* Split a hybrid name ("X25519+ML-KEM-768") into its two components.
 * If `name` is not a hybrid combo, both extractors just copy `name`
 * through unchanged so callers don't need to special-case it. */
void extract_pqc_component(const char *name, char *out, size_t out_size);
void extract_classical_component(const char *name, char *out, size_t out_size);

/* =========================
   CLASSICAL KEM (X25519)
   =========================
   Minimal classical-side key exchange, used either on its own
   (CLASSICAL_ONLY fallback for peers that have not migrated yet) or
   combined with ML-KEM (HYBRID mode). Both "sides" are generated
   locally, mirroring how pqc_kem.c simulates a full handshake inside
   a single process.
 *
 * Returns 0 on success and allocates *out_secret (caller must free()
 * it); returns -1 on failure.
 */
int classical_kem_exchange(uint8_t **out_secret, size_t *out_secret_len);

/* Combine a PQC shared secret and a classical shared secret into a
 * single hybrid session secret via SHAKE-256. The PQC secret is
 * always mixed in, so the combined output cannot be weaker than the
 * PQC component alone even if the classical component is later
 * broken. */
void combine_hybrid_secret(
    const uint8_t *pqc_secret, size_t pqc_secret_len,
    const uint8_t *classical_secret, size_t classical_secret_len,
    uint8_t *out, size_t out_len);

/* =========================
   TWO-PARTY CLASSICAL (X25519) KEY EXCHANGE
   =========================
   Real network primitives for the classical half of a HYBRID session,
   used by client.c/server.c over the actual socket. Unlike
   classical_kem_exchange() above (which simulates both sides locally
   for the single-process demo in main.c), these operate on one side's
   real ephemeral key and the other side's public key as received over
   the wire.

   The opaque `void *` keypair handle wraps an EVP_PKEY *; it is kept
   opaque here so this header does not need <openssl/evp.h>. Raw
   X25519 public keys and shared secrets are always exactly 32 bytes.
 */
#define CLASSICAL_KEY_SIZE 32

/* Generates a fresh ephemeral X25519 keypair. On success, *out_keypair
 * holds an opaque handle (caller must eventually pass it to
 * classical_keypair_free()), and pub_key_out is filled with the raw
 * 32-byte public key (*pub_key_out_len must be >= 32 on entry, and is
 * set to the actual length written). Returns 0 on success, -1 on
 * failure. */
int classical_keygen(
    void **out_keypair,
    uint8_t *pub_key_out, size_t *pub_key_out_len);

/* Derives the shared secret between a local keypair (from
 * classical_keygen) and a peer's raw public key received over the
 * wire. Returns 0 on success, -1 on failure. */
int classical_derive_shared_secret(
    void *local_keypair,
    const uint8_t *peer_pub_key, size_t peer_pub_key_len,
    uint8_t *out_secret, size_t *out_secret_len);

/* Frees a keypair handle returned by classical_keygen(). Safe to call
 * with NULL. */
void classical_keypair_free(void *keypair);

/* =========================
   MIGRATION MODE NEGOTIATION
   =========================
   Once both peers' migration stages are known, negotiate_migration_mode()
   decides which key-exchange mode the handshake should actually run in.

   Policy:
     - Both PQC_ONLY                -> MODE_PQC
     - HYBRID paired with PQC_ONLY  -> MODE_PQC
     - Both HYBRID                  -> MODE_HYBRID
     - HYBRID paired with CLASSICAL -> MODE_CLASSICAL
     - Both CLASSICAL_ONLY          -> MODE_CLASSICAL
     - CLASSICAL_ONLY paired with
       PQC_ONLY (no bridge)         -> MODE_NO_MATCH
         A fully-migrated PQC-only peer must never silently downgrade
         to talk to a peer that only knows classical algorithms.
*/
typedef enum
{
    MODE_CLASSICAL,
    MODE_HYBRID,
    MODE_PQC,
    MODE_NO_MATCH
} MigrationMode;

MigrationMode negotiate_migration_mode(
    MigrationStage client,
    MigrationStage server);

const char *migration_mode_name(MigrationMode mode);

#endif