/*
 * test_ade.c — ADE / policy tests (v1). Thejas Rao, NITK.
 * Deterministic cases + randomised property checks:
 *   P1 floor safety     selection meets max(policy, client) floor (classical only via fallback + client floor 0)
 *   P2 compliance       selection is offered by both peers and allowed by policy
 *   P3 determinism      permuting either peer's list never changes the selection
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ade.h"
#include "alg.h"
#include "capabilities.h"
#include "policy.h"

static int fails = 0, checks = 0;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

static void write_policy(const char *path, const char *json)
{
    FILE *f = fopen(path, "w");
    fputs(json, f);
    fclose(f);
}

static void caps(PeerCapabilities *p, const char *kems, const char *sigs, int min)
{
    char buf[512], *t;
    memset(p, 0, sizeof *p);
    p->min_level = min;
    snprintf(buf, sizeof buf, "%s", kems);
    for (t = strtok(buf, ","); t; t = strtok(NULL, ","))
        snprintf(p->supported_kems[p->kem_count++], MAX_NAME_LEN, "%s", t);
    snprintf(buf, sizeof buf, "%s", sigs);
    for (t = strtok(buf, ","); t; t = strtok(NULL, ","))
        snprintf(p->supported_sigs[p->sig_count++], MAX_NAME_LEN, "%s", t);
}

static ADE_Result ade(Policy *pol, PeerCapabilities *c, PeerCapabilities *s)
{
    SystemContext ctx = { THREAT_MEDIUM, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, 0, 0 };
    ADE_Result r;
    run_ADE(pol, c, s, &ctx, &r);
    return r;
}

static const char *ORIGINAL_POLICY =
    "{ \"organization\": \"Adaptive PQC Framework\", \"policy_version\": \"1.0\","
    "  \"allowed_kems\": [\"ML-KEM-768\", \"ML-KEM-1024\"],"
    "  \"allowed_signatures\": [\"ML-DSA-65\", \"ML-DSA-87\"],"
    "  \"minimum_security_level\": 3, \"allow_classical_fallback\": false,"
    "  \"preferred_kem\": \"ML-KEM-1024\", \"preferred_signature\": \"ML-DSA-87\" }";

static const char *MIGRATION_POLICY =
    "{ \"policy_version\": \"2.0\", \"prefer_hybrid\": true,"
    "  \"allowed_kems\": [\"X25519+ML-KEM-768\", \"ML-KEM-768\", \"ML-KEM-1024\", \"X25519\"],"
    "  \"allowed_signatures\": [\"ML-DSA-65\", \"ML-DSA-87\", \"Ed25519\"],"
    "  \"minimum_security_level\": 3, \"allow_classical_fallback\": true,"
    "  \"preferred_kem\": \"X25519+ML-KEM-768\", \"preferred_signature\": \"ML-DSA-65\" }";

static void shuffle(char (*a)[MAX_NAME_LEN], int n)
{
    for (int i = n - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        char t[MAX_NAME_LEN];
        memcpy(t, a[i], MAX_NAME_LEN); memcpy(a[i], a[j], MAX_NAME_LEN); memcpy(a[j], t, MAX_NAME_LEN);
    }
}

static int listed(const char *n, char (*l)[MAX_NAME_LEN], int c)
{
    for (int i = 0; i < c; i++) if (!strcmp(n, l[i])) return 1;
    return 0;
}

int main(void)
{
    Policy orig, mig;
    PeerCapabilities c, s;
    ADE_Result r;

    write_policy("/tmp/pqt_test_policy_orig.json", ORIGINAL_POLICY);
    write_policy("/tmp/pqt_test_policy_mig.json", MIGRATION_POLICY);
    CHECK(load_policy_file(&orig, "/tmp/pqt_test_policy_orig.json") == 0, "load original policy");
    CHECK(load_policy_file(&mig, "/tmp/pqt_test_policy_mig.json") == 0, "load migration policy");
    CHECK(orig.policy_version == 100 && mig.policy_version == 200, "policy versions %u %u", orig.policy_version, mig.policy_version);

    /* T1: v0 picked X25519+ML-KEM-768 / ECDSA+ML-DSA-65 here; the policy says 1024/87 */
    capabilities_from_profile(&c, "hybrid"); c.min_level = 3;
    capabilities_from_profile(&s, "hybrid");
    r = ade(&orig, &c, &s);
    CHECK(!strcmp(r.selected_kem, "ML-KEM-1024") && !strcmp(r.selected_sig, "ML-DSA-87"),
          "T1 original policy -> %s/%s", r.selected_kem, r.selected_sig);

    /* T2: migration policy prefers hybrid. Signature: with the original
     * scoring (THREAT_MEDIUM, PRIORITY_SECURITY) ML-DSA-65 = 30+30+10 (preferred)
     * and ML-DSA-87 = 20+50 tie at 70; since entry 028 the tie goes to the
     * policy's preferred algorithm (before: the higher level, ML-DSA-87). */
    r = ade(&mig, &c, &s);
    CHECK(!strcmp(r.selected_kem, "X25519+ML-KEM-768") && !strcmp(r.selected_sig, "ML-DSA-65"),
          "T2 migration policy -> %s/%s", r.selected_kem, r.selected_sig);

    /* T3: client floor 5 lifts the selection */
    c.min_level = 5;
    r = ade(&mig, &c, &s);
    CHECK(!strcmp(r.selected_kem, "ML-KEM-1024") && !strcmp(r.selected_sig, "ML-DSA-87"),
          "T3 client floor 5 -> %s/%s", r.selected_kem, r.selected_sig);

    /* T4: client floor 5 but only level-3 offers -> no match */
    caps(&c, "ML-KEM-768", "ML-DSA-65", 5);
    r = ade(&mig, &c, &s);
    CHECK(r.kem_id == 0, "T4 floor 5 with only level 3 -> %s", r.selected_kem);

    /* T5: classical client, fallback off -> no match */
    capabilities_from_profile(&c, "classical"); c.min_level = 0;
    r = ade(&orig, &c, &s);
    CHECK(r.kem_id == 0, "T5 classical, fallback off -> %s", r.selected_kem);

    /* T6: classical client, fallback on, client floor 0 -> X25519/Ed25519 */
    r = ade(&mig, &c, &s);
    CHECK(r.kem_id == KEM_X25519 && r.sig_id == SIG_ED25519, "T6 classical fallback -> %s/%s",
          r.selected_kem, r.selected_sig);

    /* T7: classical client that demands floor 3 -> no match even with fallback */
    c.min_level = 3;
    r = ade(&mig, &c, &s);
    CHECK(r.kem_id == 0, "T7 classical with floor 3 -> %s", r.selected_kem);

    /* T8: fallback is only a last resort: hybrid client never gets X25519 */
    capabilities_from_profile(&c, "hybrid"); c.min_level = 0;
    r = ade(&mig, &c, &s);
    CHECK(r.kem_id != KEM_X25519 && r.sig_id != SIG_ED25519, "T8 last resort -> %s/%s",
          r.selected_kem, r.selected_sig);

    /* T9: allowed list enforced: hybrid not in original policy */
    caps(&c, "X25519+ML-KEM-768", "ML-DSA-65", 3);
    r = ade(&orig, &c, &s);
    CHECK(r.kem_id == 0, "T9 hybrid not allowed by original policy -> %s", r.selected_kem);

    /* T10: unknown / v0 names ignored */
    caps(&c, "FOO-KEM,ML-KEM-768", "ECDSA-P256+ML-DSA-65,ML-DSA-65", 3);
    r = ade(&orig, &c, &s);
    CHECK(r.kem_id == KEM_MLKEM768 && r.sig_id == SIG_MLDSA65, "T10 unknown names -> %s/%s",
          r.selected_kem, r.selected_sig);

    /* T11: ML-KEM-512 is category 1, below floor 2 */
    {
        Policy p = orig;
        p.allowed_kem_count = 0; p.allowed_signature_count = 0; p.min_security_level = 2;
        caps(&c, "ML-KEM-512", "ML-DSA-44", 0);
        capabilities_from_profile(&s, "early");
        r = ade(&p, &c, &s);
        CHECK(r.kem_id == 0, "T11 ML-KEM-512 at floor 2 -> %s", r.selected_kem);
    }

    /* P3 determinism over permutations */
    srand(7);
    capabilities_from_profile(&c, "full"); c.min_level = 0;
    capabilities_from_profile(&s, "full");
    {
        ADE_Result base = ade(&mig, &c, &s);
        for (int i = 0; i < 1000; i++) {
            shuffle(c.supported_kems, c.kem_count); shuffle(c.supported_sigs, c.sig_count);
            shuffle(s.supported_kems, s.kem_count); shuffle(s.supported_sigs, s.sig_count);
            r = ade(&mig, &c, &s);
            CHECK(r.kem_id == base.kem_id && r.sig_id == base.sig_id, "P3 permutation %d changed result", i);
        }
    }

    /* P1 + P2 randomised */
    for (int it = 0; it < 20000; it++) {
        Policy p = (it & 1) ? mig : orig;
        const AlgInfo *a;
        memset(&c, 0, sizeof c); memset(&s, 0, sizeof s);
        c.min_level = rand() % 6;
        p.min_security_level = rand() % 6;
        p.allow_classical_fallback = rand() & 1;
        for (size_t i = 0; (a = alg_at(i)) != NULL; i++) {
            if (rand() & 1) { if (a->is_kem) snprintf(c.supported_kems[c.kem_count++], MAX_NAME_LEN, "%s", a->name);
                              else snprintf(c.supported_sigs[c.sig_count++], MAX_NAME_LEN, "%s", a->name); }
            if (rand() & 1) { if (a->is_kem) snprintf(s.supported_kems[s.kem_count++], MAX_NAME_LEN, "%s", a->name);
                              else snprintf(s.supported_sigs[s.sig_count++], MAX_NAME_LEN, "%s", a->name); }
        }
        if (!c.kem_count || !c.sig_count || !s.kem_count || !s.sig_count) continue;
        r = ade(&p, &c, &s);
        if (r.kem_id == 0) continue;
        {
            const AlgInfo *k = alg_by_id(r.kem_id), *g = alg_by_id(r.sig_id);
            int floor = p.min_security_level > c.min_level ? p.min_security_level : c.min_level;
            int k_ok = k->stage == MIGRATION_CLASSICAL_ONLY ? (p.allow_classical_fallback && c.min_level == 0) : k->level >= floor;
            int g_ok = g->stage == MIGRATION_CLASSICAL_ONLY ? (p.allow_classical_fallback && c.min_level == 0) : g->level >= floor;
            CHECK(k_ok && g_ok, "P1 floor violated: %s/%s floor %d", k->name, g->name, floor);
            CHECK(listed(k->name, c.supported_kems, c.kem_count) && listed(k->name, s.supported_kems, s.kem_count) &&
                  listed(g->name, c.supported_sigs, c.sig_count) && listed(g->name, s.supported_sigs, s.sig_count),
                  "P2 not offered by both");
            CHECK((p.allowed_kem_count == 0 || listed(k->name, p.allowed_kems, p.allowed_kem_count)) &&
                  (p.allowed_signature_count == 0 || listed(g->name, p.allowed_signatures, p.allowed_signature_count)),
                  "P2 not allowed by policy");
        }
    }

    /* entry 037 (N13): transport-aware ADE */
    {
        int nfit = 0, nover = 0, nchg = 0;
        for (int it = 0; it < 20000; it++) {
            Policy p = (it & 1) ? mig : orig;
            const AlgInfo *a;
            ADE_Result r0, rb, rh;
            SystemContext ctx = { THREAT_MEDIUM, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, 0, 0 };
            static const unsigned KB[] = { 26, 64, 256, 300, 1000, 4920, 100000 };
            memset(&c, 0, sizeof c); memset(&s, 0, sizeof s);
            c.min_level = rand() % 6;
            p.min_security_level = rand() % 6;
            p.allow_classical_fallback = rand() & 1;
            p.prefer_hybrid = rand() & 1;
            for (size_t i = 0; (a = alg_at(i)) != NULL; i++) {
                if (rand() & 1) { if (a->is_kem) snprintf(c.supported_kems[c.kem_count++], MAX_NAME_LEN, "%s", a->name);
                                  else snprintf(c.supported_sigs[c.sig_count++], MAX_NAME_LEN, "%s", a->name); }
                if (rand() & 1) { if (a->is_kem) snprintf(s.supported_kems[s.kem_count++], MAX_NAME_LEN, "%s", a->name);
                                  else snprintf(s.supported_sigs[s.sig_count++], MAX_NAME_LEN, "%s", a->name); }
            }
            if (!c.kem_count || !c.sig_count || !s.kem_count || !s.sig_count) continue;
            run_ADE(&p, &c, &s, &ctx, &r0);                       /* no budget */
            ctx.link_kbps = KB[rand() % 7];
            ctx.link_rtt_ms = (unsigned)(rand() % 1200);
            p.handshake_budget_ms = 0xFFFFFFF0u;                    /* budget never binds */
            run_ADE(&p, &c, &s, &ctx, &rh);
            CHECK(rh.kem_id == r0.kem_id && rh.sig_id == r0.sig_id,
                  "B1 non-binding budget changed result %s/%s -> %s/%s", r0.selected_kem, r0.selected_sig,
                  rh.selected_kem, rh.selected_sig);
            p.handshake_budget_ms = 100 + (unsigned)(rand() % 6000);
            run_ADE(&p, &c, &s, &ctx, &rb);
            CHECK((rb.kem_id == 0) == (r0.kem_id == 0), "B2 budget changed feasibility");
            if (rb.kem_id == 0) continue;
            {
                const AlgInfo *k = alg_by_id(rb.kem_id), *g = alg_by_id(rb.sig_id);
                int floor = p.min_security_level > c.min_level ? p.min_security_level : c.min_level;
                int k_ok = k->stage == MIGRATION_CLASSICAL_ONLY ? (p.allow_classical_fallback && c.min_level == 0) : k->level >= floor;
                int g_ok = g->stage == MIGRATION_CLASSICAL_ONLY ? (p.allow_classical_fallback && c.min_level == 0) : g->level >= floor;
                CHECK(k_ok && g_ok, "B3 budget broke the floor: %s/%s floor %d", k->name, g->name, floor);
                CHECK((k->stage == MIGRATION_CLASSICAL_ONLY) == (r0.kem_stage == MIGRATION_CLASSICAL_ONLY) &&
                      (g->stage == MIGRATION_CLASSICAL_ONLY) == (r0.sig_stage == MIGRATION_CLASSICAL_ONLY),
                      "B4 budget moved a kind to/from the classical tier: %s/%s vs %s/%s",
                      k->name, g->name, r0.selected_kem, r0.selected_sig);
                CHECK(rb.predicted_bytes == ade_pair_bytes(k, g), "B5 bytes");
                CHECK(rb.over_budget || rb.predicted_ms <= p.handshake_budget_ms, "B6 over budget not flagged");
                CHECK(ade_pair_bytes(k, g) <= ade_pair_bytes(alg_by_id(r0.kem_id), alg_by_id(r0.sig_id)) || !rb.over_budget,
                      "B7 over-budget pick is not the smallest");
                if (rb.over_budget) nover++; else nfit++;
                if (rb.kem_id != r0.kem_id || rb.sig_id != r0.sig_id) nchg++;
            }
        }
        printf("N13 randomised: %d fit, %d over budget, %d changed by the budget\n", nfit, nover, nchg);

        /* concrete cases on the measured link profiles (entry 037 table) */
        {
            Policy p = mig;
            SystemContext ctx = { THREAT_MEDIUM, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, 26, 1000 };
            caps(&c, "ML-KEM-512,ML-KEM-768,ML-KEM-1024,X25519+ML-KEM-768", "ML-DSA-44,ML-DSA-65,ML-DSA-87", 1);
            caps(&s, "ML-KEM-512,ML-KEM-768,ML-KEM-1024,X25519+ML-KEM-768", "ML-DSA-44,ML-DSA-65,ML-DSA-87", 0);
            p.min_security_level = 1;
            p.allowed_kem_count = p.allowed_signature_count = 0;
            p.handshake_budget_ms = 5000;
            run_ADE(&p, &c, &s, &ctx, &r);
            printf("N13 NB-IoT 26kbit RTT1000 budget5000 floor1 -> %s/%s %uB %ums%s\n", r.selected_kem, r.selected_sig,
                   r.predicted_bytes, r.predicted_ms, r.over_budget ? " OVER" : "");
            CHECK(!r.over_budget && r.predicted_ms <= 5000, "C1 NB-IoT budget");
            p.min_security_level = 3;
            run_ADE(&p, &c, &s, &ctx, &r);
            printf("N13 NB-IoT budget5000 floor3 -> %s/%s %uB %ums%s\n", r.selected_kem, r.selected_sig,
                   r.predicted_bytes, r.predicted_ms, r.over_budget ? " OVER" : "");
            CHECK(r.kem_level >= 3 && r.sig_level >= 3, "C2 floor 3 kept under an impossible budget");
            CHECK(r.over_budget && r.kem_id == KEM_MLKEM768 && r.sig_id == SIG_MLDSA65,
                  "C2 over budget -> smallest level-3 pair");
            p.min_security_level = 1; p.handshake_budget_ms = 15000;   /* ISO 15118 TLS budget */
            run_ADE(&p, &c, &s, &ctx, &r);
            printf("N13 NB-IoT budget15000 floor1 -> %s/%s %uB %ums\n", r.selected_kem, r.selected_sig,
                   r.predicted_bytes, r.predicted_ms);
            CHECK(!r.over_budget, "C3 15 s budget fits");
        }
    }

    printf("test_ade: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
