#ifndef POLICY_H
#define POLICY_H

#include <stdbool.h>
#include <stdint.h>

#define MAX_NAME_LEN 50
#define MAX_ALGORITHMS 10

typedef enum
{
    PRIORITY_SECURITY,
    PRIORITY_PERFORMANCE,
    PRIORITY_BALANCED
} PolicyPriority;

typedef struct
{
    char preferred_kem[MAX_NAME_LEN];
    char preferred_sig[MAX_NAME_LEN];

    int min_security_level;

    bool allow_classical_fallback;

    char allowed_kems[MAX_ALGORITHMS][MAX_NAME_LEN];
    int allowed_kem_count;

    char allowed_signatures[MAX_ALGORITHMS][MAX_NAME_LEN];
    int allowed_signature_count;

    PolicyPriority priority;

    /* v1 (Thejas Rao, NITK) */
    bool prefer_hybrid;               /* bonus for hybrid KEMs; default false */
    uint32_t policy_version;          /* "1.0" -> 100, "2.3" -> 203 */
    unsigned char policy_hash[32];    /* SHA-256 of the policy file bytes */
    /* entry 037 (N13): handshake time budget; 0 = off. If set, the ADE
     * only picks a pair whose predicted handshake time
     * 3*RTT + (bytes + 1300 B TCP framing)*8/rate fits the budget
     * (never below the floor). */
    uint32_t handshake_budget_ms;
    uint32_t link_kbps, link_rtt_ms;  /* optional static link description */

} Policy;

int load_policy(Policy *p);                            /* ./policy.json */
int load_policy_file(Policy *p, const char *path);     /* v1: strict, hashed */

#endif