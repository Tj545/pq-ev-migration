#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>

#include "policy.h"
#include "capabilities.h"
#include "ade.h"
#include "negotiation.h"
#include "pqc_kem.h"
#include "context.h"
#include "transcript.h"
#include "signature.h"
#include "migration.h"

int main(void)
{
    Policy policy;
    PeerCapabilities client;
    PeerCapabilities server;
    ADE_Result result;
    SystemContext context;

    int choice;

    /* ---------------- Threat ---------------- */

    printf("\nThreat Level\n");
    printf("1. Low\n");
    printf("2. Medium\n");
    printf("3. High\n");
    printf("4. Critical\n");
    printf("Enter Choice: ");
    if (scanf("%d", &choice) != 1)  /* B16 */
        choice = 0;

    switch (choice)
    {
        case 1:
            context.threat = THREAT_LOW;
            break;

        case 2:
            context.threat = THREAT_MEDIUM;
            break;

        case 3:
            context.threat = THREAT_HIGH;
            break;

        case 4:
            context.threat = THREAT_CRITICAL;
            break;

        default:
            context.threat = THREAT_MEDIUM;
    }

    /* ---------------- Network ---------------- */

    printf("\nNetwork Condition\n");
    printf("1. Good\n");
    printf("2. Moderate\n");
    printf("3. Poor\n");
    printf("Enter Choice: ");
    if (scanf("%d", &choice) != 1)  /* B16 */
        choice = 0;

    switch (choice)
    {
        case 1:
            context.network = NETWORK_GOOD;
            break;

        case 2:
            context.network = NETWORK_MODERATE;
            break;

        case 3:
            context.network = NETWORK_POOR;
            break;

        default:
            context.network = NETWORK_MODERATE;
    }

    /* ---------------- CPU ---------------- */

    printf("\nCPU Load\n");
    printf("1. Low\n");
    printf("2. Medium\n");
    printf("3. High\n");
    printf("Enter Choice: ");
    if (scanf("%d", &choice) != 1)  /* B16 */
        choice = 0;

    switch (choice)
    {
        case 1:
            context.cpu = CPU_LOW;
            break;

        case 2:
            context.cpu = CPU_MEDIUM;
            break;

        case 3:
            context.cpu = CPU_HIGH;
            break;

        default:
            context.cpu = CPU_MEDIUM;
    }

    /* ---------------- Device ---------------- */

    printf("\nDevice Type\n");
    printf("1. Server\n");
    printf("2. Desktop\n");
    printf("3. Laptop\n");
    printf("4. Mobile\n");
    printf("5. IoT\n");
    printf("Enter Choice: ");
    if (scanf("%d", &choice) != 1)  /* B16 */
        choice = 0;

    switch (choice)
    {
        case 1:
            context.device = DEVICE_SERVER;
            break;

        case 2:
            context.device = DEVICE_DESKTOP;
            break;

        case 3:
            context.device = DEVICE_LAPTOP;
            break;

        case 4:
            context.device = DEVICE_MOBILE;
            break;

        case 5:
            context.device = DEVICE_IOT;
            break;

        default:
            context.device = DEVICE_DESKTOP;
    }

    /* ---------------- Policy ---------------- */

    clock_t policy_start = clock();

    load_policy(&policy);

    clock_t policy_end = clock();

    double policy_time =
        ((double)(policy_end - policy_start))
        / CLOCKS_PER_SEC;

    printf("\nAdaptive PQC Framework\n");

    printf("\nPolicy Configuration\n");
    printf("Preferred KEM: %s\n", policy.preferred_kem);
    printf("Preferred Signature: %s\n", policy.preferred_sig);
    printf("Minimum Security Level: %d\n",
           policy.min_security_level);

    /* ---------------- Context ---------------- */

    printf("\nSystem Context\n");

    printf("Threat Level: ");

    switch (context.threat)
    {
        case THREAT_LOW:
            printf("LOW\n");
            break;

        case THREAT_MEDIUM:
            printf("MEDIUM\n");
            break;

        case THREAT_HIGH:
            printf("HIGH\n");
            break;

        case THREAT_CRITICAL:
            printf("CRITICAL\n");
            break;
    }

    printf("Network: ");

    switch (context.network)
    {
        case NETWORK_GOOD:
            printf("GOOD\n");
            break;

        case NETWORK_MODERATE:
            printf("MODERATE\n");
            break;

        case NETWORK_POOR:
            printf("POOR\n");
            break;
    }

    printf("CPU Load: ");

    switch (context.cpu)
    {
        case CPU_LOW:
            printf("LOW\n");
            break;

        case CPU_MEDIUM:
            printf("MEDIUM\n");
            break;

        case CPU_HIGH:
            printf("HIGH\n");
            break;
    }

    printf("Device: ");

    switch (context.device)
    {
        case DEVICE_SERVER:
            printf("SERVER\n");
            break;

        case DEVICE_DESKTOP:
            printf("DESKTOP\n");
            break;

        case DEVICE_LAPTOP:
            printf("LAPTOP\n");
            break;

        case DEVICE_MOBILE:
            printf("MOBILE\n");
            break;

        case DEVICE_IOT:
            printf("IOT\n");
            break;
    }

    /* ---------------- Capabilities ---------------- */

    clock_t capability_start = clock();

    initialize_capabilities(&client, "Client");
    initialize_capabilities(&server, "Server");

    MigrationStage client_stage = detect_peer_stage(&client);
    MigrationStage server_stage = detect_peer_stage(&server);

    printf("\nMigration Stage Detected\n");
    printf("Client: %s\n", migration_stage_name(client_stage));
    printf("Server: %s\n", migration_stage_name(server_stage));

    MigrationMode mode = negotiate_migration_mode(client_stage, server_stage);

    printf("Negotiated Migration Mode: %s\n", migration_mode_name(mode));

    if (mode == MODE_NO_MATCH)
    {
        printf("Handshake aborted: client and server migration stages "
               "are not compatible.\n");
        return EXIT_FAILURE;
    }

    clock_t capability_end = clock();

    double capability_time =
    ((double)(capability_end - capability_start))
    / CLOCKS_PER_SEC;
    /* ---------------- ADE ---------------- */

    clock_t ade_start = clock();

    run_ADE(
        &policy,
        &client,
        &server,
        &context,
        &result);

    clock_t ade_end = clock();

    double ade_time =
        ((double)(ade_end - ade_start))
        / CLOCKS_PER_SEC;


    /* ---------------- Negotiation ---------------- */

    clock_t negotiation_start = clock();

    negotiate_algorithm(&result);

    if (strcmp(result.selected_kem, "NO_SECURE_MATCH") == 0 ||
        strcmp(result.selected_sig, "NO_SECURE_MATCH") == 0)
    {
        printf("\nHandshake Aborted: Policy requirements not satisfied.\n");
        return EXIT_FAILURE;
    }

    printf("\n===== Key Exchange (%s) =====\n",
           migration_stage_name(result.kem_stage));

    char pqc_kem_name[MAX_NAME_LEN];

    uint8_t *classical_kem_secret = NULL;
    size_t classical_kem_secret_len = 0;

    unsigned char hybrid_session_secret[TRANSCRIPT_HASH_SIZE];
    int hybrid_secret_ready = 0;

    if (result.kem_stage == MIGRATION_CLASSICAL_ONLY)
    {
        /* Peer has not migrated to PQC yet. Policy explicitly allowed
         * this fallback (see run_ADE), so bridge the session using
         * classical X25519 only. */
        printf("Peer has not migrated to PQC yet; falling back to a "
               "classical-only X25519 exchange.\n");
        printf("WARNING: this session has NO post-quantum protection.\n");

        if (classical_kem_exchange(&classical_kem_secret, &classical_kem_secret_len) != 0)
        {
            return EXIT_FAILURE;
        }
    }
    else
    {
        extract_pqc_component(result.selected_kem, pqc_kem_name, sizeof(pqc_kem_name));

        if (mlkem_init(pqc_kem_name) != 0)
        {
            return EXIT_FAILURE;
        }

        if (mlkem_keygen() != 0)
        {
            mlkem_cleanup();
            return EXIT_FAILURE;
        }

        if (mlkem_encapsulate() != 0)
        {
            mlkem_cleanup();
            return EXIT_FAILURE;
        }

        if (mlkem_decapsulate() != 0)
        {
            mlkem_cleanup();
            return EXIT_FAILURE;
        }

        printf("ML-KEM handshake completed successfully.\n\n");

        if (result.kem_stage == MIGRATION_HYBRID)
        {
            /* Staged rollout: this peer pairs the PQC exchange with a
             * classical one, so it stays interoperable (and safe)
             * whether the other side has fully migrated or not. */
            printf("Hybrid mode: pairing with a classical X25519 exchange "
                   "so this session works with peers on either side of "
                   "the migration.\n");

            if (classical_kem_exchange(&classical_kem_secret, &classical_kem_secret_len) != 0)
            {
                mlkem_cleanup();
                return EXIT_FAILURE;
            }

            combine_hybrid_secret(
                mlkem_get_shared_secret(),
                mlkem_get_shared_secret_length(),
                classical_kem_secret,
                classical_kem_secret_len,
                hybrid_session_secret,
                sizeof(hybrid_session_secret));

            hybrid_secret_ready = 1;

            printf("Hybrid shared secret combined (%zu bytes).\n\n",
                   sizeof(hybrid_session_secret));
        }
    }

    unsigned char transcript_hash[TRANSCRIPT_HASH_SIZE];

    compute_transcript_hash(
        &client,
        &server,
        &policy,
        &result,
        transcript_hash);

    print_transcript_hash(transcript_hash);

    clock_t negotiation_end = clock();

    double negotiation_time =
        ((double)(negotiation_end - negotiation_start))
        / CLOCKS_PER_SEC;

    SignatureContext *sig_ctx = NULL;
    uint8_t *signature = NULL;
    size_t signature_length = 0;

    printf("Negotiated Signature: %s (%s)\n",
           result.selected_sig,
           migration_stage_name(result.sig_stage));

    if (result.sig_stage == MIGRATION_CLASSICAL_ONLY)
    {
        /* Peer has not migrated its signature algorithm either. This
         * demo focuses the hybrid combiner on the KEM side (per
         * common TLS 1.3 hybrid key-exchange practice); a production
         * deployment would run the peer's classical signature scheme
         * (e.g. ECDSA-P256) here instead. */
        printf("Peer has not migrated to a PQC signature yet; skipping "
               "the ML-DSA signing step for this classical-only "
               "fallback session.\n");
    }
    else
    {
        char pqc_sig_name[MAX_NAME_LEN];

        extract_pqc_component(result.selected_sig, pqc_sig_name, sizeof(pqc_sig_name));

        if (signature_init(&sig_ctx, pqc_sig_name) != 0)
        {
            printf("Signature initialization failed.\n");
            mlkem_cleanup();
            free(classical_kem_secret);
            return EXIT_FAILURE;
        }

        printf("Signature module initialized successfully.\n");
        if (signature_generate_keypair(sig_ctx) != 0)
        {
            printf("ML-DSA key pair generation failed.\n");
            mlkem_cleanup();
            signature_cleanup(sig_ctx);
            free(classical_kem_secret);
            return EXIT_FAILURE;
        }

        printf("ML-DSA key pair generated successfully.\n");

        /* Allocate memory for the ML-DSA signature */
        size_t max_signature_length =
            signature_get_max_signature_length(sig_ctx);

        signature = malloc(max_signature_length);

        if (signature == NULL)
        {
            printf("Failed to allocate signature buffer.\n");
            mlkem_cleanup();
            signature_cleanup(sig_ctx);
            free(classical_kem_secret);
            return EXIT_FAILURE;
        }

        if (signature_sign(
                sig_ctx,
                transcript_hash,
                sizeof(transcript_hash),
                signature,
                &signature_length) != 0)
        {
            printf("Transcript signing failed.\n");

            free(signature);
            mlkem_cleanup();
            signature_cleanup(sig_ctx);
            free(classical_kem_secret);

            return EXIT_FAILURE;
        }

        printf("Transcript signed successfully.\n");
        printf("Signature Length: %zu bytes\n", signature_length);

        if (signature_verify(
                sig_ctx,
                transcript_hash,
                TRANSCRIPT_HASH_SIZE,
                signature,
                signature_length) != 0)
        {
            printf("Signature verification FAILED.\n");

            free(signature);
            mlkem_cleanup();
            signature_cleanup(sig_ctx);
            free(classical_kem_secret);

            return EXIT_FAILURE;
        }

        printf("Signature verification SUCCESSFUL.\n");
    }

    /* ---------------- Cleanup ---------------- */


    mlkem_cleanup();
    free(signature);
    signature_cleanup(sig_ctx);
    free(classical_kem_secret);

    if (hybrid_secret_ready)
    {
        memset(hybrid_session_secret, 0, sizeof(hybrid_session_secret));
    }

    /* ---------------- Benchmark ---------------- */

    printf("\n----- Benchmark Results -----\n");

    printf("Policy Time: %f seconds\n", policy_time);

    printf("ADE Time: %f seconds\n",
           ade_time);

    printf("Negotiation Time: %f seconds\n",
           negotiation_time);

    printf("Capability Time: %f seconds\n",
       capability_time);

    printf("------------------------------\n");

    return 0;
}