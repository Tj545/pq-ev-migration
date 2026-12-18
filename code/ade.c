#include <stdio.h>
#include <string.h>
#include "ade.h"
#include "alg.h"



/* =========================
   SECURITY LEVEL MAP  (v1: from the algorithm registry)
   =========================
   NIST categories: ML-KEM-512 = 1, ML-KEM-768 = 3, ML-KEM-1024 = 5,
   ML-DSA-44 = 2, ML-DSA-65 = 3, ML-DSA-87 = 5. A hybrid inherits its PQC
   half. Classical algorithms are 0. Unknown names are -1. */
static int get_security_level(const char *algorithm)
{
    const AlgInfo *a = alg_by_name(algorithm);

    return a ? a->level : -1;
}

/* Name used by the scoring tables: a hybrid is scored like its PQC half. */
static const char *scoring_name(const char *algorithm, char *buf, size_t n)
{
    extract_pqc_component(algorithm, buf, n);
    return buf;
}

static int in_list(const char *name, char list[][MAX_NAME_LEN], int count)
{
    for (int i = 0; i < count; i++)
        if (strcmp(list[i], name) == 0)
            return 1;
    return 0;
}

/* Deterministic total order (v1): higher score, then higher level, then
 * lower code point. Two runs on the same inputs always pick the same pair. */
/* Total order: tier, score, then (entry 028) the policy's preferred algorithm,
   then higher level, then lower code point. Before entry 028 a score tie went
   straight to the higher level, so ML-DSA-87 beat the preferred ML-DSA-65. */
static int better(int tier, int score, int pref, const AlgInfo *a,
                  int best_tier, int best_score, int best_pref, const AlgInfo *best)
{
    if (best == NULL || tier < best_tier) return 1;
    if (tier > best_tier) return 0;
    if (score != best_score) return score > best_score;
    if (pref != best_pref) return pref > best_pref;
    if (a->level != best->level) return a->level > best->level;
    return a->id < best->id;
}

/* =========================
   SCORING FUNCTIONS
   ========================= */

static int score_kem(const char *algorithm, Policy *policy, SystemContext *context)
{
    int score = 0;

    switch (context->threat)
    {
        case THREAT_LOW:
            score += (strcmp(algorithm, "ML-KEM-512") == 0) ? 30 :
                     (strcmp(algorithm, "ML-KEM-768") == 0) ? 20 : 10;
            break;

        case THREAT_MEDIUM:
            score += (strcmp(algorithm, "ML-KEM-512") == 0) ? 20 :
                     (strcmp(algorithm, "ML-KEM-768") == 0) ? 30 : 20;
            break;

        case THREAT_HIGH:
            score += (strcmp(algorithm, "ML-KEM-512") == 0) ? 10 :
                     (strcmp(algorithm, "ML-KEM-768") == 0) ? 30 : 40;
            break;

        case THREAT_CRITICAL:
            score += (strcmp(algorithm, "ML-KEM-512") == 0) ? 0 :
                     (strcmp(algorithm, "ML-KEM-768") == 0) ? 20 : 50;
            break;
    }

    switch (policy->priority)
    {
        case PRIORITY_SECURITY:
            score += get_security_level(algorithm) * 10;
            break;

        case PRIORITY_PERFORMANCE:
            score += (strcmp(algorithm, "ML-KEM-512") == 0) ? 30 :
                     (strcmp(algorithm, "ML-KEM-768") == 0) ? 20 : 10;
            break;

        case PRIORITY_BALANCED:
            score += 20;
            break;
    }

    return score;
}

static int score_signature(const char *algorithm, Policy *policy, SystemContext *context)
{
    int score = 0;

    switch (context->threat)
    {
        case THREAT_LOW:
            score += (strcmp(algorithm, "ML-DSA-44") == 0) ? 30 :
                     (strcmp(algorithm, "ML-DSA-65") == 0) ? 20 : 10;
            break;

        case THREAT_MEDIUM:
            score += (strcmp(algorithm, "ML-DSA-44") == 0) ? 20 :
                     (strcmp(algorithm, "ML-DSA-65") == 0) ? 30 : 20;
            break;

        case THREAT_HIGH:
            score += (strcmp(algorithm, "ML-DSA-44") == 0) ? 10 :
                     (strcmp(algorithm, "ML-DSA-65") == 0) ? 30 : 40;
            break;

        case THREAT_CRITICAL:
            score += (strcmp(algorithm, "ML-DSA-44") == 0) ? 0 :
                     (strcmp(algorithm, "ML-DSA-65") == 0) ? 20 : 50;
            break;
    }

    switch (policy->priority)
    {
        case PRIORITY_SECURITY:
            score += get_security_level(algorithm) * 10;
            break;

        case PRIORITY_PERFORMANCE:
            score += (strcmp(algorithm, "ML-DSA-44") == 0) ? 30 :
                     (strcmp(algorithm, "ML-DSA-65") == 0) ? 20 : 10;
            break;

        case PRIORITY_BALANCED:
            score += 20;
            break;
    }

    return score;
}

/* =========================
   ADE CORE ENGINE  (v1, Thejas Rao, NITK)
   =========================
   A candidate is ELIGIBLE only if all hold (fixes B6, B8):
     1. offered by the client AND supported by the server (exact names);
     2. a known algorithm of the right kind (KEM / signature);
     3. listed in policy.allowed_* (when the policy has a list);
     4. PQC/hybrid: level >= floor, floor = max(policy minimum, client minimum);
        classical: only if policy.allow_classical_fallback AND the client's
        own floor is 0 — and only when no PQC/hybrid candidate exists (tier 1).
   Among eligible candidates the original scoring is kept (threat context,
   priority, preferred-algorithm bonus), plus a hybrid bonus only when
   policy.prefer_hybrid is set (v0 always ranked hybrid first, overriding the
   policy's preferred algorithm). Ties are broken deterministically.
   The server must pass only signature algorithms it holds an identity for
   (fixes B3 / A9). */

typedef struct { const AlgInfo *a; int tier, score, pref; } Cand;
#define MAX_CANDS (MAX_CAPABILITIES)

/* All eligible candidates of one kind (rules 1-4) with their score. */
static int collect(int want_kem, Policy *policy,
                   PeerCapabilities *client, PeerCapabilities *server,
                   SystemContext *context, int floor, Cand *out)
{
    char (*cl)[MAX_NAME_LEN] = want_kem ? client->supported_kems : client->supported_sigs;
    char (*sv)[MAX_NAME_LEN] = want_kem ? server->supported_kems : server->supported_sigs;
    int ncl = want_kem ? client->kem_count : client->sig_count;
    int nsv = want_kem ? server->kem_count : server->sig_count;
    char (*allowed)[MAX_NAME_LEN] = want_kem ? policy->allowed_kems : policy->allowed_signatures;
    int nallowed = want_kem ? policy->allowed_kem_count : policy->allowed_signature_count;
    const char *preferred = want_kem ? policy->preferred_kem : policy->preferred_sig;
    int n = 0;

    for (int i = 0; i < ncl && i < MAX_CAPABILITIES; i++)
    {
        for (int j = 0; j < nsv && j < MAX_CAPABILITIES; j++)
        {
            const AlgInfo *a;
            char sname[MAX_NAME_LEN];
            int classical, tier, score, pref, dup = 0;

            if (strcmp(cl[i], sv[j]) != 0)
                continue;
            a = alg_by_name(cl[i]);
            if (a == NULL || a->is_kem != want_kem)
                continue;                                       /* rule 2 */
            if (nallowed > 0 && !in_list(a->name, allowed, nallowed))
                continue;                                       /* rule 3 */

            classical = (a->stage == MIGRATION_CLASSICAL_ONLY);
            if (classical) {
                if (!policy->allow_classical_fallback || client->min_level > 0)
                    continue;                                   /* rule 4 */
            } else if (a->level < floor) {
                continue;                                       /* rule 4 */
            }
            tier = classical ? 1 : 0;

            score = want_kem ? score_kem(scoring_name(a->name, sname, sizeof sname), policy, context)
                             : score_signature(scoring_name(a->name, sname, sizeof sname), policy, context);
            pref = (strcmp(a->name, preferred) == 0);
            if (pref)
                score += (policy->priority == PRIORITY_SECURITY) ? 10 :
                         (policy->priority == PRIORITY_BALANCED) ? 20 : 30;
            if (a->stage == MIGRATION_HYBRID && policy->prefer_hybrid)
                score += 25;   /* entry 022: also composite signatures (only if the policy allows them) */

            for (int k = 0; k < n; k++) if (out[k].a == a) dup = 1;
            if (!dup && n < MAX_CANDS) {
                out[n].a = a; out[n].tier = tier; out[n].score = score; out[n].pref = pref; n++;
            }
        }
    }
    return n;
}

static void pick(int want_kem, Policy *policy,
                 PeerCapabilities *client, PeerCapabilities *server,
                 SystemContext *context, int floor, const AlgInfo **best_out)
{
    Cand c[MAX_CANDS];
    int n = collect(want_kem, policy, client, server, context, floor, c);
    const AlgInfo *best = NULL;
    int best_tier = 2, best_score = -1, best_pref = 0;

    for (int i = 0; i < n; i++)
        if (better(c[i].tier, c[i].score, c[i].pref, c[i].a, best_tier, best_score, best_pref, best)) {
            best = c[i].a; best_tier = c[i].tier; best_score = c[i].score; best_pref = c[i].pref;
        }
    *best_out = best;
}

static int keep_best_tier(Cand *c, int n)
{
    int best = 2, m = 0;
    for (int i = 0; i < n; i++) if (c[i].tier < best) best = c[i].tier;
    for (int i = 0; i < n; i++) if (c[i].tier == best) c[m++] = c[i];
    return m;
}

/* v1 wire: 223 B fixed framing (CH, SH, SFIN, CFIN, record headers)
   + KEM public key + KEM ciphertext + 32 B key id/auth header + signature.
   Checked against the measured bytes_tx+bytes_rx: L3 5836 B, CLS 383 B. */
unsigned ade_pair_bytes(const AlgInfo *k, const AlgInfo *s)
{
    return (unsigned)(255 + k->pk_len + k->ct_len + s->sig_len);
}

/* TCP/IP framing of one handshake connection (SYN/ACK/FIN, segment and ACK
   headers), calibrated ONCE from the classical (X25519/Ed25519) runs on the
   NB-IoT and LTE-M profiles (A7.11): both give 1,300 B. The PQC configurations
   are not used for the calibration, so they are an out-of-sample check. */
#define ADE_TCP_OVERHEAD_B 1300u

static unsigned predict_ms(const AlgInfo *k, const AlgInfo *s, unsigned kbps, unsigned rtt)
{
    /* 1 RTT TCP connect + 2 RTT handshake flights + serialisation of every byte */
    unsigned bits = (ade_pair_bytes(k, s) + ADE_TCP_OVERHEAD_B) * 8;
    return 3 * rtt + (bits + kbps - 1) / kbps;
}

/* N13 (entry 037): the best-ranked (KEM, signature) pair whose predicted
 * handshake time fits the budget. The floor is applied before (rules 1-4),
 * so the budget can only choose among floor-compliant pairs. If none fits,
 * the compliant pair with the fewest bytes is taken and over_budget is set
 * (the handshake is never weakened below the floor to meet a deadline).
 * Pairs rank by (tier sum, score sum, preferred count, min level, code
 * points); with nothing excluded this equals the per-kind choice. */
static void pick_budget(Policy *policy, PeerCapabilities *client, PeerCapabilities *server,
                        SystemContext *context, int floor, unsigned kbps, unsigned rtt,
                        const AlgInfo **kem, const AlgInfo **sig, ADE_Result *r)
{
    Cand ck[MAX_CANDS], cs[MAX_CANDS];
    int nk = collect(1, policy, client, server, context, floor, ck);
    int ns = collect(0, policy, client, server, context, floor, cs);
    /* The classical fallback tier is never used to save bytes: if a kind has
       any PQC/hybrid candidate, its classical candidates are dropped here,
       exactly as in the per-kind choice (tier 0 always beats tier 1). */
    nk = keep_best_tier(ck, nk);
    ns = keep_best_tier(cs, ns);
    int bi = -1, bj = -1, si = -1, sj = -1;
    unsigned smallest = ~0u;

    for (int i = 0; i < nk; i++)
        for (int j = 0; j < ns; j++) {
            unsigned by = ade_pair_bytes(ck[i].a, cs[j].a);
            if (by < smallest) { smallest = by; si = i; sj = j; }
            if (predict_ms(ck[i].a, cs[j].a, kbps, rtt) > policy->handshake_budget_ms) continue;
            if (bi < 0) { bi = i; bj = j; continue; }
            {
                int ti = ck[i].tier + cs[j].tier, tb = ck[bi].tier + cs[bj].tier;
                int sc = ck[i].score + cs[j].score, sb = ck[bi].score + cs[bj].score;
                int pr = ck[i].pref + cs[j].pref, pb = ck[bi].pref + cs[bj].pref;
                int lv = ck[i].a->level < cs[j].a->level ? ck[i].a->level : cs[j].a->level;
                int lb = ck[bi].a->level < cs[bj].a->level ? ck[bi].a->level : cs[bj].a->level;
                int win = ti != tb ? ti < tb : sc != sb ? sc > sb : pr != pb ? pr > pb :
                          lv != lb ? lv > lb :
                          ck[i].a->id != ck[bi].a->id ? ck[i].a->id < ck[bi].a->id
                                                      : cs[j].a->id < cs[bj].a->id;
                if (win) { bi = i; bj = j; }
            }
        }
    if (bi < 0 && si >= 0) { bi = si; bj = sj; r->over_budget = 1; }
    *kem = bi >= 0 ? ck[bi].a : NULL;
    *sig = bi >= 0 ? cs[bj].a : NULL;
    if (*kem && *sig) {
        r->predicted_bytes = ade_pair_bytes(*kem, *sig);
        r->predicted_ms = predict_ms(*kem, *sig, kbps, rtt);
    }
}

void run_ADE(
    Policy *policy,
    PeerCapabilities *client,
    PeerCapabilities *server,
    SystemContext *context,
    ADE_Result *result)
{
    const AlgInfo *kem = NULL, *sig = NULL;
    int floor = policy->min_security_level > client->min_level
              ? policy->min_security_level : client->min_level;

    memset(result, 0, sizeof *result);
    result->kem_stage = MIGRATION_CLASSICAL_ONLY;
    result->sig_stage = MIGRATION_CLASSICAL_ONLY;
    snprintf(result->selected_kem, sizeof result->selected_kem, "NO_SECURE_MATCH");
    snprintf(result->selected_sig, sizeof result->selected_sig, "NO_SECURE_MATCH");

    if (!validate_capability_counts(client->kem_count, client->sig_count) ||
        !validate_capability_counts(server->kem_count, server->sig_count))
    {
        snprintf(result->selected_kem, sizeof result->selected_kem, "INVALID_INPUT");
        snprintf(result->selected_sig, sizeof result->selected_sig, "INVALID_INPUT");
        return;
    }

    {
        unsigned kbps = context->link_kbps ? context->link_kbps : policy->link_kbps;
        unsigned rtt  = context->link_rtt_ms ? context->link_rtt_ms : policy->link_rtt_ms;
        if (policy->handshake_budget_ms > 0 && kbps > 0) {
            result->budget_active = 1;
            pick_budget(policy, client, server, context, floor, kbps, rtt, &kem, &sig, result);
        } else {
            pick(1, policy, client, server, context, floor, &kem);
            pick(0, policy, client, server, context, floor, &sig);
        }
    }

    if (kem != NULL) {
        snprintf(result->selected_kem, sizeof result->selected_kem, "%s", kem->name);
        result->kem_stage = kem->stage;
        result->kem_id = kem->id;
        result->kem_level = kem->level;
    }
    if (sig != NULL) {
        snprintf(result->selected_sig, sizeof result->selected_sig, "%s", sig->name);
        result->sig_stage = sig->stage;
        result->sig_id = sig->id;
        result->sig_level = sig->level;
    }
    if (kem == NULL || sig == NULL) {
        snprintf(result->selected_kem, sizeof result->selected_kem, "NO_SECURE_MATCH");
        snprintf(result->selected_sig, sizeof result->selected_sig, "NO_SECURE_MATCH");
        result->kem_id = result->sig_id = 0;
    }
}
