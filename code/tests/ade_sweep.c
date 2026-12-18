/* entry 037/039 (N13, N14): what the transport-aware ADE picks as the RTT
 * grows, for a policy file. Pure ADE, no network: the same function the
 * server calls. Usage: ade_sweep POLICY.json [kbps] [rtt_from] [rtt_to] [step] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ade.h"
#include "alg.h"
#include "policy.h"
#include "capabilities.h"

int main(int argc, char **argv)
{
    Policy p;
    PeerCapabilities c, s;
    ADE_Result r;
    unsigned kbps, from, to, step;
    if (argc < 2 || load_policy_file(&p, argv[1]) != 0) { fprintf(stderr, "usage: ade_sweep POLICY [kbps] [from] [to] [step]\n"); return 2; }
    kbps = argc > 2 ? (unsigned)atoi(argv[2]) : p.link_kbps;
    from = argc > 3 ? (unsigned)atoi(argv[3]) : 0;
    to   = argc > 4 ? (unsigned)atoi(argv[4]) : 400;
    step = argc > 5 ? (unsigned)atoi(argv[5]) : 10;
    capabilities_from_profile(&c, "all");
    capabilities_from_profile(&s, "all");
    c.min_level = 1;
    printf("policy %s floor=%d budget=%ums rate=%ukbps\n", argv[1], p.min_security_level, p.handshake_budget_ms, kbps);
    printf("rtt_ms,kem,sig,level,bytes,predicted_ms,over_budget\n");
    for (unsigned rtt = from; rtt <= to; rtt += step) {
        SystemContext x = { THREAT_MEDIUM, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, kbps, rtt ? rtt : 1 };
        run_ADE(&p, &c, &s, &x, &r);
        printf("%u,%s,%s,%d,%u,%u,%d\n", rtt, r.selected_kem, r.selected_sig,
               r.kem_level < r.sig_level ? r.kem_level : r.sig_level, r.predicted_bytes, r.predicted_ms, r.over_budget);
    }
    return 0;
}
