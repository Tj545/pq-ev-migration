#include <stdio.h>
#include <string.h>
#include "capabilities.h"
#include "input_utils.h"

#define MAX_CAPABILITIES 10
#define MAX_NAME_LEN 50

/* =========================
   INITIALIZE FROM USER INPUT
   ========================= */
void initialize_capabilities(
    PeerCapabilities *peer,
    const char *peer_name)
{
    printf("\n%s Configuration\n", peer_name);

    peer->min_level = 0;   /* v1 field */

    peer->kem_count = read_int("Enter number of supported KEMs (1-10): ");

    if (peer->kem_count < 1 || peer->kem_count > MAX_CAPABILITIES)
    {
        printf("Invalid KEM count. Clamping to range [1-10].\n");
        if (peer->kem_count < 1) peer->kem_count = 1;
        if (peer->kem_count > MAX_CAPABILITIES) peer->kem_count = MAX_CAPABILITIES;
    }

    for (int i = 0; i < peer->kem_count && i < MAX_CAPABILITIES; i++)
    {
        printf("Enter KEM %d: ", i + 1);
        if (scanf("%49s", peer->supported_kems[i]) != 1)
            peer->supported_kems[i][0] = '\0';
        peer->supported_kems[i][MAX_NAME_LEN - 1] = '\0';
    }

    peer->sig_count = read_int("Enter number of supported Signatures (1-10): ");

    if (peer->sig_count < 1 || peer->sig_count > MAX_CAPABILITIES)
    {
        printf("Invalid Signature count. Clamping to range [1-10].\n");
        if (peer->sig_count < 1) peer->sig_count = 1;
        if (peer->sig_count > MAX_CAPABILITIES) peer->sig_count = MAX_CAPABILITIES;
    }

    for (int i = 0; i < peer->sig_count && i < MAX_CAPABILITIES; i++)
    {
        printf("Enter Signature %d: ", i + 1);
        if (scanf("%49s", peer->supported_sigs[i]) != 1)
            peer->supported_sigs[i][0] = '\0';
        peer->supported_sigs[i][MAX_NAME_LEN - 1] = '\0';
    }
}

/* =========================
   TEST CONFIGURATIONS
   ========================= */
void initialize_test_capabilities(
    PeerCapabilities *peer,
    int type)
{
    peer->min_level = 0;   /* v1 field */

    if (type == 0)
    {
        /* Fully migrated peer: modern PQC only. */
        peer->kem_count = 2;
        peer->sig_count = 2;

        strcpy(peer->supported_kems[0], "ML-KEM-768");
        strcpy(peer->supported_kems[1], "ML-KEM-1024");

        strcpy(peer->supported_sigs[0], "ML-DSA-65");
        strcpy(peer->supported_sigs[1], "ML-DSA-87");
    }
    else if (type == 2)
    {
        /* Mid-migration peer: runs classical, PQC, and hybrid combos
         * side by side so it can bridge to a peer at any stage. */
        peer->kem_count = 3;
        peer->sig_count = 3;

        strcpy(peer->supported_kems[0], "X25519+ML-KEM-768");
        strcpy(peer->supported_kems[1], "ML-KEM-768");
        strcpy(peer->supported_kems[2], "ML-KEM-1024");

        strcpy(peer->supported_sigs[0], "ECDSA-P256+ML-DSA-65");
        strcpy(peer->supported_sigs[1], "ML-DSA-65");
        strcpy(peer->supported_sigs[2], "ML-DSA-87");
    }
    else if (type == 3)
    {
        /* Legacy peer: has not started migrating yet, classical only. */
        peer->kem_count = 1;
        peer->sig_count = 1;

        strcpy(peer->supported_kems[0], "X25519");
        strcpy(peer->supported_sigs[0], "ECDSA-P256");
    }
    else
    {
        /* Early-migration peer: older, weaker PQC parameter sets. */
        peer->kem_count = 2;
        peer->sig_count = 2;

        strcpy(peer->supported_kems[0], "ML-KEM-512");
        strcpy(peer->supported_kems[1], "ML-KEM-768");

        strcpy(peer->supported_sigs[0], "ML-DSA-44");
        strcpy(peer->supported_sigs[1], "ML-DSA-65");
    }
}
/* =========================
   VALIDATION
   ========================= */

int validate_capability_counts(
    int kem_count,
    int sig_count)
{
    if (kem_count < 1 || kem_count > MAX_CAPABILITIES)
        return 0;

    if (sig_count < 1 || sig_count > MAX_CAPABILITIES)
        return 0;

    return 1;
}
/* =========================
   v1 NAMED PROFILES (Thejas Rao, NITK)
   ========================= */
#include "alg.h"

static void set_list(PeerCapabilities *p, const char *const *kems, const char *const *sigs)
{
    p->kem_count = 0;
    p->sig_count = 0;
    for (int i = 0; kems[i] != NULL && p->kem_count < MAX_CAPABILITIES; i++)
        snprintf(p->supported_kems[p->kem_count++], MAX_NAME_LEN, "%s", kems[i]);
    for (int i = 0; sigs[i] != NULL && p->sig_count < MAX_CAPABILITIES; i++)
        snprintf(p->supported_sigs[p->sig_count++], MAX_NAME_LEN, "%s", sigs[i]);
}

int capabilities_from_profile(PeerCapabilities *peer, const char *profile)
{
    static const char *const pqc_k[] = { "ML-KEM-768", "ML-KEM-1024", NULL };
    static const char *const pqc_s[] = { "ML-DSA-65", "ML-DSA-87", NULL };
    static const char *const hyb_k[] = { "X25519+ML-KEM-768", "ML-KEM-768", "ML-KEM-1024", "X25519", NULL };
    static const char *const hyb_s[] = { "ML-DSA-65", "ML-DSA-87", "Ed25519", NULL };
    static const char *const cls_k[] = { "X25519", NULL };
    static const char *const cls_s[] = { "Ed25519", NULL };
    static const char *const ear_k[] = { "ML-KEM-512", "ML-KEM-768", NULL };
    static const char *const ear_s[] = { "ML-DSA-44", "ML-DSA-65", NULL };
    static const char *const hs_s[]  = { "Ed25519+ML-DSA-65", "ML-DSA-65", "ML-DSA-87", "Ed25519", NULL };

    memset(peer, 0, sizeof *peer);
    if (strcmp(profile, "pqc") == 0)            set_list(peer, pqc_k, pqc_s);
    else if (strcmp(profile, "hybrid") == 0)    set_list(peer, hyb_k, hyb_s);
    else if (strcmp(profile, "classical") == 0) set_list(peer, cls_k, cls_s);
    else if (strcmp(profile, "early") == 0)     set_list(peer, ear_k, ear_s);
    else if (strcmp(profile, "hybsig") == 0)    set_list(peer, hyb_k, hs_s);
    else if (strcmp(profile, "full") == 0 || strcmp(profile, "all") == 0)
    {
        /* "full" = everything except the composite signature, so its
           CLIENT_HELLO is byte-identical to the runs before entry 022;
           "all" adds the composite (use for servers that should offer it). */
        const AlgInfo *a;
        int all = strcmp(profile, "all") == 0;
        for (size_t i = 0; (a = alg_at(i)) != NULL; i++)
        {
            if (!all && a->id == SIG_ED25519_MLDSA65)
                continue;
            if (a->is_kem && peer->kem_count < MAX_CAPABILITIES)
                snprintf(peer->supported_kems[peer->kem_count++], MAX_NAME_LEN, "%s", a->name);
            if (!a->is_kem && peer->sig_count < MAX_CAPABILITIES)
                snprintf(peer->supported_sigs[peer->sig_count++], MAX_NAME_LEN, "%s", a->name);
        }
    }
    else
        return -1;
    return 0;
}
