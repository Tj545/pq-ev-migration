#ifndef ADE_H
#define ADE_H

#include "policy.h"
#include "capabilities.h"
#include "context.h"
#include "migration.h"
#include <stdint.h>
#include "alg.h"

typedef struct
{
    char selected_kem[50];
    char selected_sig[50];

    /* Which migration tier the negotiated KEM / signature actually
     * landed on: HYBRID and PQC_ONLY are healthy outcomes,
     * CLASSICAL_ONLY means the session fell all the way back to a
     * legacy-compatible algorithm (only reachable when the policy
     * explicitly allows it). */
    MigrationStage kem_stage;
    MigrationStage sig_stage;

    /* v1: registry code points and NIST levels of the selection */
    uint16_t kem_id, sig_id;
    int kem_level, sig_level;

    /* entry 037 (N13): transport-aware selection */
    int budget_active;          /* a budget and a link description were present */
    int over_budget;            /* no compliant pair fits: smallest compliant pair taken */
    unsigned predicted_ms;      /* 3*RTT + (bytes+1300)*8/rate for the chosen pair */
    unsigned predicted_bytes;
} ADE_Result;

/* handshake bytes of a (KEM, signature) pair on the v1 wire */
unsigned ade_pair_bytes(const AlgInfo *kem, const AlgInfo *sig);

void run_ADE(
    Policy *policy,
    PeerCapabilities *client,
    PeerCapabilities *server,
    SystemContext *context,
    ADE_Result *result);
    
#endif