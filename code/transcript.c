#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <openssl/evp.h>

#include "transcript.h"

static void update_string(
    EVP_MD_CTX *ctx,
    const char *str)
{
    uint32_t length = (uint32_t)strlen(str);

    /* Hash the string length */
    EVP_DigestUpdate(
        ctx,
        &length,
        sizeof(length));

    /* Hash the string bytes */
    EVP_DigestUpdate(
        ctx,
        str,
        length);
}

void compute_transcript_hash(
    const PeerCapabilities *client,
    const PeerCapabilities *server,
    const Policy *policy,
    const ADE_Result *result,
    unsigned char hash[TRANSCRIPT_HASH_SIZE])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
    {
        printf("Failed to create SHAKE-256 context.\n");
        return;
    }

    if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1)
    {
        printf("Failed to initialize SHAKE-256.\n");
        EVP_MD_CTX_free(ctx);
        return;
    }

    /* Client KEM Count */

    EVP_DigestUpdate(
        ctx,
        &client->kem_count,
        sizeof(client->kem_count));

    /* Client KEMs */

    for (int i = 0; i < client->kem_count; i++)
    {
        update_string(
            ctx,
            client->supported_kems[i]);
    }

    /* Client Signature Count */

    EVP_DigestUpdate(
        ctx,
        &client->sig_count,
        sizeof(client->sig_count));

    /* Client Signatures */

    for (int i = 0; i < client->sig_count; i++)
    {
        update_string(
            ctx,
            client->supported_sigs[i]);
    }

    /* Server KEM Count */

    EVP_DigestUpdate(
        ctx,
        &server->kem_count,
        sizeof(server->kem_count));

    /* Server KEMs */

    for (int i = 0; i < server->kem_count; i++)
    {
        update_string(
            ctx,
            server->supported_kems[i]);
    }

    /* Server Signature Count */

    EVP_DigestUpdate(
        ctx,
        &server->sig_count,
        sizeof(server->sig_count));

    /* Server Signatures */

    for (int i = 0; i < server->sig_count; i++)
    {
        update_string(
            ctx,
            server->supported_sigs[i]);
    }

    /* Minimum Security Level */

    EVP_DigestUpdate(
        ctx,
        &policy->min_security_level,
        sizeof(policy->min_security_level));

    /* Negotiated KEM */

    update_string(
        ctx,
        result->selected_kem);

    /* Negotiated Signature */

    update_string(
        ctx,
        result->selected_sig);

    if (EVP_DigestFinalXOF(
            ctx,
            hash,
            TRANSCRIPT_HASH_SIZE) != 1)
    {
        printf("Failed to finalize SHAKE-256.\n");
    }

    EVP_MD_CTX_free(ctx);
}

void compute_network_transcript_hash(
    const unsigned char *transcript,
    size_t transcript_len,
    unsigned char hash[TRANSCRIPT_HASH_SIZE])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
    {
        printf("Failed to create SHAKE-256 context.\n");
        memset(hash, 0, TRANSCRIPT_HASH_SIZE);
        return;
    }

    if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1)
    {
        printf("Failed to initialize SHAKE-256.\n");
        EVP_MD_CTX_free(ctx);
        memset(hash, 0, TRANSCRIPT_HASH_SIZE);
        return;
    }

    EVP_DigestUpdate(
        ctx,
        transcript,
        transcript_len);

    if (EVP_DigestFinalXOF(
            ctx,
            hash,
            TRANSCRIPT_HASH_SIZE) != 1)
    {
        printf("Failed to finalize SHAKE-256.\n");
        memset(hash, 0, TRANSCRIPT_HASH_SIZE);
    }

    EVP_MD_CTX_free(ctx);
}

void print_transcript_hash(
    const unsigned char hash[TRANSCRIPT_HASH_SIZE])
{
    printf("\nTranscript SHAKE-256:\n");

    for (int i = 0; i < TRANSCRIPT_HASH_SIZE; i++)
    {
        printf("%02X", hash[i]);
    }

    printf("\n");
}