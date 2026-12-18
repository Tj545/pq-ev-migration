/*
 * bench_primitives.c — E1 primitive costs and E4 ADE decision time (v1).
 * Thejas Rao, NITK.
 *
 *   bench_primitives [iterations=1000] > e1_e4.csv
 *
 * Wall-clock (CLOCK_MONOTONIC) per operation; prints median and p95 in
 * microseconds. Run with real liboqs only; pin the CPU frequency or note the
 * governor; repeat on x86 (nitk), Graviton and QEMU.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ade.h"
#include "alg.h"
#include "capabilities.h"
#include "pqc_kem.h"
#include "policy.h"
#include "signature.h"

static double us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}
static int cmp(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void report(const char *alg, const char *op, double *v, int n)
{
    qsort(v, (size_t)n, sizeof *v, cmp);
    printf("%s,%s,%d,%.2f,%.2f,%.2f\n", alg, op, n, v[n / 2], v[(int)(n * 0.95)], v[0]);
}

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    double *t1 = malloc(sizeof(double) * n), *t2 = malloc(sizeof(double) * n), *t3 = malloc(sizeof(double) * n);
    const AlgInfo *a;

    printf("algorithm,operation,iterations,median_us,p95_us,min_us\n");
    for (size_t i = 0; (a = alg_at(i)) != NULL; i++) {
        if (a->is_kem) {
            for (int k = 0; k < n; k++) {
                KemSession s, c;
                uint8_t sp[4096], cp[4096];
                size_t sl, cl;
                double x;
                kem_session_init(&s, a); kem_session_init(&c, a);
                x = us(); kem_server_share(&s, sp, sizeof sp, &sl); t1[k] = us() - x;
                x = us(); kem_client_respond(&c, sp, sl, cp, sizeof cp, &cl); t2[k] = us() - x;
                x = us(); kem_server_finish(&s, cp, cl); t3[k] = us() - x;
                kem_session_free(&s); kem_session_free(&c);
            }
            report(a->name, "keygen(server_share)", t1, n);
            report(a->name, "encaps(client_respond)", t2, n);
            report(a->name, "decaps(server_finish)", t3, n);
        } else {
            SignatureContext *g = NULL;
            uint8_t m[48] = {0}, sig[5000];
            size_t sl;
            for (int k = 0; k < n; k++) {
                double x;
                signature_init(&g, a->name);
                x = us(); signature_generate_keypair(g); t1[k] = us() - x;
                x = us(); signature_sign(g, m, sizeof m, sig, &sl); t2[k] = us() - x;
                x = us(); signature_verify(g, m, sizeof m, sig, sl); t3[k] = us() - x;
                signature_cleanup(g); g = NULL;
            }
            report(a->name, "keygen", t1, n);
            report(a->name, "sign", t2, n);
            report(a->name, "verify", t3, n);
        }
    }

    /* E4: ADE decision time vs number of offered algorithms (full profiles, permuted) */
    {
        Policy p;
        PeerCapabilities c, s;
        SystemContext ctx = { THREAT_MEDIUM, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, 0, 0 };
        ADE_Result r;
        memset(&p, 0, sizeof p);
        p.min_security_level = 3; p.allow_classical_fallback = 1; p.priority = PRIORITY_SECURITY;
        capabilities_from_profile(&s, "full");
        for (int offers = 1; offers <= 5; offers++) {
            capabilities_from_profile(&c, "full");
            c.kem_count = offers; c.sig_count = offers > 4 ? 4 : offers; c.min_level = 0;
            for (int k = 0; k < n; k++) {
                double x = us();
                for (int rep = 0; rep < 100; rep++) run_ADE(&p, &c, &s, &ctx, &r);
                t1[k] = (us() - x) / 100.0;
            }
            {
                char name[32];
                snprintf(name, sizeof name, "ADE offers=%d+%d", c.kem_count, c.sig_count);
                report(name, "decision", t1, n);
            }
        }
    }
    free(t1); free(t2); free(t3);
    return 0;
}
