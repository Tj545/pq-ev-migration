#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "policy.h"
#include "capabilities.h"
#include "ade.h"

#define NUM_SERVERS 1000
#define ITERATIONS 10000

int main(void)
{
    Policy policy;
    PeerCapabilities client;
    ADE_Result result;

SystemContext context;

context.threat = THREAT_MEDIUM;
context.cpu = CPU_MEDIUM;
context.network = NETWORK_GOOD;
context.device = DEVICE_SERVER;
    /* Allocate server capabilities on the heap */
    PeerCapabilities *servers =
        (PeerCapabilities *)malloc(NUM_SERVERS * sizeof(PeerCapabilities));

    if (servers == NULL)
    {
        printf("Memory allocation failed.\n");
        return 1;
    }

    load_policy(&policy);

    /* Client capabilities */

    client.min_level = 0;   /* v1 field */
    client.kem_count = 2;

    strcpy(client.supported_kems[0],
           "ML-KEM-768");

    strcpy(client.supported_kems[1],
           "ML-KEM-1024");

    client.sig_count = 2;

    strcpy(client.supported_sigs[0],
           "ML-DSA-65");

    strcpy(client.supported_sigs[1],
           "ML-DSA-87");

    /* Server capabilities */

    for (int i = 0; i < NUM_SERVERS; i++)
    {
        servers[i].kem_count = 2;

        strcpy(servers[i].supported_kems[0],
               "ML-KEM-512");

        strcpy(servers[i].supported_kems[1],
               "ML-KEM-768");

        servers[i].sig_count = 2;

        strcpy(servers[i].supported_sigs[0],
               "ML-DSA-44");

        strcpy(servers[i].supported_sigs[1],
               "ML-DSA-65");
    }

    printf("Adaptive PQC Benchmark\n");
    printf("======================\n");

    /* One-to-One */

    clock_t start_1 = clock();

    for (int i = 0; i < ITERATIONS; i++)
    {
        run_ADE(
    &policy,
    &client,
    &servers[0],
    &context,
    &result);
    }

    clock_t end_1 = clock();

    double one_to_one_time =
        ((double)(end_1 - start_1))
        / CLOCKS_PER_SEC;

    /* One-to-Many */

    clock_t start_n = clock();

    for (int repeat = 0;
         repeat < ITERATIONS;
         repeat++)
    {
        for (int i = 0;
             i < NUM_SERVERS;
             i++)
        {
            run_ADE(
    &policy,
    &client,
    &servers[i],
    &context,
    &result);
        }
    }

    clock_t end_n = clock();

    double one_to_many_time =
        ((double)(end_n - start_n))
        / CLOCKS_PER_SEC;

    printf("\nBenchmark Results\n");
    printf("-----------------\n");

    printf("One-to-One Time : %f seconds\n",
           one_to_one_time);

    printf("One-to-%d Time : %f seconds\n",
           NUM_SERVERS,
           one_to_many_time);

    printf("\nSelected KEM : %s\n",
           result.selected_kem);

    printf("Selected SIG : %s\n",
           result.selected_sig);

    /* Free allocated memory */
    free(servers);

    return 0;
}