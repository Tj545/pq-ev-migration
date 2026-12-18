#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "migration.h"

/* =========================
   ALGORITHM CLASSIFICATION
   ========================= */

bool is_hybrid_algorithm(const char *name)
{
    if (name == NULL)
        return false;

    return strchr(name, '+') != NULL;
}

bool is_classical_algorithm(const char *name)
{
    return classify_algorithm(name) == MIGRATION_CLASSICAL_ONLY;
}

MigrationStage classify_algorithm(const char *name)
{
    if (name == NULL)
        return MIGRATION_CLASSICAL_ONLY;

    if (is_hybrid_algorithm(name))
        return MIGRATION_HYBRID;

    if (strncmp(name, "ML-KEM", 6) == 0 ||
        strncmp(name, "ML-DSA", 6) == 0)
        return MIGRATION_PQC_ONLY;

    /* Everything else (X25519, ECDSA-P256, RSA-xxxx, ...) is treated
     * as a bare classical primitive. */
    return MIGRATION_CLASSICAL_ONLY;
}

MigrationStage detect_peer_stage(const PeerCapabilities *peer)
{
    bool has_classical = false;
    bool has_pqc = false;
    bool has_hybrid = false;

    for (int i = 0; i < peer->kem_count; i++)
    {
        MigrationStage stage = classify_algorithm(peer->supported_kems[i]);

        if (stage == MIGRATION_HYBRID) has_hybrid = true;
        else if (stage == MIGRATION_PQC_ONLY) has_pqc = true;
        else has_classical = true;
    }

    for (int i = 0; i < peer->sig_count; i++)
    {
        MigrationStage stage = classify_algorithm(peer->supported_sigs[i]);

        if (stage == MIGRATION_HYBRID) has_hybrid = true;
        else if (stage == MIGRATION_PQC_ONLY) has_pqc = true;
        else has_classical = true;
    }

    if (has_hybrid)
        return MIGRATION_HYBRID;

    /* A peer that advertises both families separately, without an
     * explicit hybrid combo, is still mid-migration and can bridge
     * to either a legacy peer or a fully-migrated one. */
    if (has_classical && has_pqc)
        return MIGRATION_HYBRID;

    if (has_pqc)
        return MIGRATION_PQC_ONLY;

    return MIGRATION_CLASSICAL_ONLY;
}

const char *migration_stage_name(MigrationStage stage)
{
    switch (stage)
    {
        case MIGRATION_CLASSICAL_ONLY:
            return "CLASSICAL_ONLY (legacy, not yet migrated)";

        case MIGRATION_HYBRID:
            return "HYBRID (mid-migration)";

        case MIGRATION_PQC_ONLY:
            return "PQC_ONLY (fully migrated)";
    }

    return "UNKNOWN";
}

void extract_pqc_component(const char *name, char *out, size_t out_size)
{
    const char *plus = strchr(name, '+');

    if (plus != NULL)
    {
        snprintf(out, out_size, "%s", plus + 1);
    }
    else
    {
        snprintf(out, out_size, "%s", name);
    }
}

void extract_classical_component(const char *name, char *out, size_t out_size)
{
    const char *plus = strchr(name, '+');

    if (plus != NULL)
    {
        size_t prefix_len = (size_t)(plus - name);

        if (prefix_len >= out_size)
            prefix_len = out_size - 1;

        memcpy(out, name, prefix_len);
        out[prefix_len] = '\0';
    }
    else
    {
        snprintf(out, out_size, "%s", name);
    }
}

/* =========================
   CLASSICAL KEM (X25519)
   ========================= */

int classical_kem_exchange(uint8_t **out_secret, size_t *out_secret_len)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey_local = NULL;
    EVP_PKEY *pkey_peer = NULL;

    uint8_t secret_local[64];
    uint8_t secret_peer[64];

    size_t secret_local_len = sizeof(secret_local);
    size_t secret_peer_len = sizeof(secret_peer);

    int status = -1;

    *out_secret = NULL;
    *out_secret_len = 0;

    /* Local ephemeral X25519 keypair. */
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);

    if (pctx == NULL ||
        EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey_local) <= 0)
    {
        printf("Classical KEM: failed to generate local X25519 keypair.\n");
        goto cleanup;
    }

    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* Peer's ephemeral X25519 keypair, simulated locally the same
     * way pqc_kem.c simulates both sides of an ML-KEM exchange in a
     * single process. */
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);

    if (pctx == NULL ||
        EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey_peer) <= 0)
    {
        printf("Classical KEM: failed to generate peer X25519 keypair.\n");
        goto cleanup;
    }

    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* Local side derives using the peer's public key. */
    pctx = EVP_PKEY_CTX_new(pkey_local, NULL);

    if (pctx == NULL ||
        EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_derive_set_peer(pctx, pkey_peer) <= 0 ||
        EVP_PKEY_derive(pctx, secret_local, &secret_local_len) <= 0)
    {
        printf("Classical KEM: local X25519 derive failed.\n");
        goto cleanup;
    }

    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* Peer side derives using the local public key; the two sides
     * must agree. */
    pctx = EVP_PKEY_CTX_new(pkey_peer, NULL);

    if (pctx == NULL ||
        EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_derive_set_peer(pctx, pkey_local) <= 0 ||
        EVP_PKEY_derive(pctx, secret_peer, &secret_peer_len) <= 0)
    {
        printf("Classical KEM: peer X25519 derive failed.\n");
        goto cleanup;
    }

    if (secret_local_len != secret_peer_len ||
        memcmp(secret_local, secret_peer, secret_local_len) != 0)
    {
        printf("Classical KEM: X25519 shared secrets do not match.\n");
        goto cleanup;
    }

    *out_secret = malloc(secret_local_len);

    if (*out_secret == NULL)
    {
        printf("Classical KEM: memory allocation failed.\n");
        goto cleanup;
    }

    memcpy(*out_secret, secret_local, secret_local_len);
    *out_secret_len = secret_local_len;

    printf("Classical X25519 exchange completed successfully (%zu bytes).\n",
           secret_local_len);

    status = 0;

cleanup:

    if (pctx != NULL) EVP_PKEY_CTX_free(pctx);
    if (pkey_local != NULL) EVP_PKEY_free(pkey_local);
    if (pkey_peer != NULL) EVP_PKEY_free(pkey_peer);

    OPENSSL_cleanse(secret_local, sizeof(secret_local));
    OPENSSL_cleanse(secret_peer, sizeof(secret_peer));

    return status;
}

/* =========================
   HYBRID COMBINER
   ========================= */

void combine_hybrid_secret(
    const uint8_t *pqc_secret, size_t pqc_secret_len,
    const uint8_t *classical_secret, size_t classical_secret_len,
    uint8_t *out, size_t out_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
    {
        printf("Hybrid combiner: failed to create digest context.\n");
        memset(out, 0, out_len);
        return;
    }

    if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1)
    {
        printf("Hybrid combiner: failed to initialize SHAKE-256.\n");
        EVP_MD_CTX_free(ctx);
        memset(out, 0, out_len);
        return;
    }

    /* Domain separation label, then both secrets. The PQC secret is
     * always mixed in so the combined session key can never be
     * weaker than the PQC component alone, even if X25519 is later
     * broken by a quantum adversary. */
    EVP_DigestUpdate(ctx, "adaptive-pqc-hybrid-kem-v1", 26);
    EVP_DigestUpdate(ctx, pqc_secret, pqc_secret_len);
    EVP_DigestUpdate(ctx, classical_secret, classical_secret_len);

    if (EVP_DigestFinalXOF(ctx, out, out_len) != 1)
    {
        printf("Hybrid combiner: failed to finalize SHAKE-256.\n");
        memset(out, 0, out_len);
    }

    EVP_MD_CTX_free(ctx);
}

/* =========================
   TWO-PARTY CLASSICAL (X25519) KEY EXCHANGE
   ========================= */

int classical_keygen(
    void **out_keypair,
    uint8_t *pub_key_out, size_t *pub_key_out_len)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;

    *out_keypair = NULL;

    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);

    if (pctx == NULL ||
        EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0)
    {
        printf("Classical keygen: failed to generate X25519 keypair.\n");

        if (pctx != NULL) EVP_PKEY_CTX_free(pctx);

        return -1;
    }

    EVP_PKEY_CTX_free(pctx);

    if (EVP_PKEY_get_raw_public_key(pkey, pub_key_out, pub_key_out_len) <= 0)
    {
        printf("Classical keygen: failed to export raw public key.\n");
        EVP_PKEY_free(pkey);
        return -1;
    }

    *out_keypair = pkey;

    return 0;
}

int classical_derive_shared_secret(
    void *local_keypair,
    const uint8_t *peer_pub_key, size_t peer_pub_key_len,
    uint8_t *out_secret, size_t *out_secret_len)
{
    EVP_PKEY *pkey = (EVP_PKEY *)local_keypair;
    EVP_PKEY *peer_pkey = NULL;
    EVP_PKEY_CTX *dctx = NULL;
    int status = -1;

    peer_pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, NULL, peer_pub_key, peer_pub_key_len);

    if (peer_pkey == NULL)
    {
        printf("Classical derive: failed to import peer's raw public key.\n");
        return -1;
    }

    dctx = EVP_PKEY_CTX_new(pkey, NULL);

    if (dctx == NULL ||
        EVP_PKEY_derive_init(dctx) <= 0 ||
        EVP_PKEY_derive_set_peer(dctx, peer_pkey) <= 0 ||
        EVP_PKEY_derive(dctx, out_secret, out_secret_len) <= 0)
    {
        printf("Classical derive: X25519 shared secret derivation failed.\n");
        goto cleanup;
    }

    status = 0;

cleanup:

    if (dctx != NULL) EVP_PKEY_CTX_free(dctx);
    if (peer_pkey != NULL) EVP_PKEY_free(peer_pkey);

    return status;
}

void classical_keypair_free(void *keypair)
{
    if (keypair != NULL)
        EVP_PKEY_free((EVP_PKEY *)keypair);
}

/* =========================
   MIGRATION MODE NEGOTIATION
   ========================= */

MigrationMode negotiate_migration_mode(
    MigrationStage client,
    MigrationStage server)
{
    /* Both support PQC only */
    if (client == MIGRATION_PQC_ONLY &&
        server == MIGRATION_PQC_ONLY)
    {
        return MODE_PQC;
    }

    /* Any peer supporting Hybrid can communicate with PQC peers */
    if ((client == MIGRATION_HYBRID &&
         server == MIGRATION_PQC_ONLY) ||

        (client == MIGRATION_PQC_ONLY &&
         server == MIGRATION_HYBRID))
    {
        return MODE_PQC;
    }

    /* Both Hybrid */
    if (client == MIGRATION_HYBRID &&
        server == MIGRATION_HYBRID)
    {
        return MODE_HYBRID;
    }

    /* Classical peer talking to Hybrid peer */
    if ((client == MIGRATION_CLASSICAL_ONLY &&
         server == MIGRATION_HYBRID) ||

        (client == MIGRATION_HYBRID &&
         server == MIGRATION_CLASSICAL_ONLY))
    {
        return MODE_CLASSICAL;
    }

    /* Both classical */
    if (client == MIGRATION_CLASSICAL_ONLY &&
        server == MIGRATION_CLASSICAL_ONLY)
    {
        return MODE_CLASSICAL;
    }

    /* PQC peer cannot safely downgrade to Classical-only */
    return MODE_NO_MATCH;
}

const char *migration_mode_name(MigrationMode mode)
{
    switch (mode)
    {
        case MODE_CLASSICAL:
            return "CLASSICAL";

        case MODE_HYBRID:
            return "HYBRID";

        case MODE_PQC:
            return "PQC";

        default:
            return "NO_MATCH";
    }
}