#ifndef TRANSCRIPT_H
#define TRANSCRIPT_H

#include "capabilities.h"
#include "policy.h"
#include "ade.h"

#define TRANSCRIPT_HASH_SIZE 32

/* Original function for ADE framework */
void compute_transcript_hash(
    const PeerCapabilities *client,
    const PeerCapabilities *server,
    const Policy *policy,
    const ADE_Result *result,
    unsigned char hash[TRANSCRIPT_HASH_SIZE]);

/* New function for network protocol handshake */
void compute_network_transcript_hash(
    const unsigned char *transcript,
    size_t transcript_len,
    unsigned char hash[TRANSCRIPT_HASH_SIZE]);

void print_transcript_hash(
    const unsigned char hash[TRANSCRIPT_HASH_SIZE]);

#endif