/*
 * policy.c — organisational security policy (policy.json).
 * v1 (Thejas Rao, NITK): strict loading (size limit, checked reads), unknown
 * algorithm names rejected, numeric policy version, SHA-256 policy hash for
 * the transcript (novelty N3: policy-rollback protection), prefer_hybrid flag.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "policy.h"
#include "cJSON.h"
#include "alg.h"

#define POLICY_MAX_BYTES (64 * 1024)

static int parse_version(const cJSON *item, uint32_t *out)
{
    if (cJSON_IsNumber(item) && item->valuedouble >= 0) {
        *out = (uint32_t)(item->valuedouble * 100.0 + 0.5);
        return 0;
    }
    if (cJSON_IsString(item)) {
        unsigned major = 0, minor = 0;
        if (sscanf(item->valuestring, "%u.%u", &major, &minor) >= 1 && minor < 100) {
            *out = major * 100u + minor;
            return 0;
        }
    }
    return -1;
}

static int load_list(cJSON *json, const char *key, int want_kem,
                     char out[MAX_ALGORITHMS][MAX_NAME_LEN], int *count)
{
    cJSON *array = cJSON_GetObjectItem(json, key);

    *count = 0;
    if (array == NULL)
        return 0;                       /* absent: no restriction */
    if (!cJSON_IsArray(array))
        return -1;
    for (int i = 0; i < cJSON_GetArraySize(array); i++) {
        cJSON *alg = cJSON_GetArrayItem(array, i);
        const AlgInfo *a;
        if (!cJSON_IsString(alg) || *count >= MAX_ALGORITHMS)
            return -1;
        a = alg_by_name(alg->valuestring);
        if (a == NULL || a->is_kem != want_kem) {
            printf("Policy error: unknown %s '%s'\n", want_kem ? "KEM" : "signature", alg->valuestring);
            return -1;
        }
        snprintf(out[(*count)++], MAX_NAME_LEN, "%s", a->name);
    }
    return 0;
}

int load_policy_file(Policy *p, const char *path)
{
    FILE *fp;
    long length;
    char *buffer;
    cJSON *json, *item;
    unsigned int hl = 32;
    int rc = -1;

    memset(p, 0, sizeof(Policy));

    fp = fopen(path, "rb");
    if (!fp) {
        printf("Failed to open %s\n", path);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (length = ftell(fp)) < 0 || length > POLICY_MAX_BYTES ||
        fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        printf("Policy file unreadable or too large.\n");
        return -1;
    }
    buffer = malloc((size_t)length + 1);
    if (!buffer || fread(buffer, 1, (size_t)length, fp) != (size_t)length) {
        free(buffer);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    buffer[length] = '\0';

    /* N3: hash of the exact bytes the server enforces */
    EVP_Digest(buffer, (size_t)length, p->policy_hash, &hl, EVP_sha256(), NULL);

    json = cJSON_Parse(buffer);
    free(buffer);
    if (!json) {
        printf("Invalid JSON.\n");
        return -1;
    }

    item = cJSON_GetObjectItem(json, "preferred_kem");
    if (cJSON_IsString(item))
        snprintf(p->preferred_kem, MAX_NAME_LEN, "%s", item->valuestring);

    item = cJSON_GetObjectItem(json, "preferred_signature");
    if (cJSON_IsString(item))
        snprintf(p->preferred_sig, MAX_NAME_LEN, "%s", item->valuestring);

    item = cJSON_GetObjectItem(json, "minimum_security_level");
    if (!cJSON_IsNumber(item) || item->valueint < 0 || item->valueint > 5) {
        printf("Policy error: minimum_security_level must be 0..5\n");
        goto out;
    }
    p->min_security_level = item->valueint;

    item = cJSON_GetObjectItem(json, "allow_classical_fallback");
    p->allow_classical_fallback = cJSON_IsBool(item) && cJSON_IsTrue(item);

    item = cJSON_GetObjectItem(json, "prefer_hybrid");
    p->prefer_hybrid = cJSON_IsBool(item) && cJSON_IsTrue(item);

    item = cJSON_GetObjectItem(json, "handshake_budget_ms");
    p->handshake_budget_ms = cJSON_IsNumber(item) && item->valuedouble > 0 ? (uint32_t)item->valuedouble : 0;
    item = cJSON_GetObjectItem(json, "link_kbps");
    p->link_kbps = cJSON_IsNumber(item) && item->valuedouble > 0 ? (uint32_t)item->valuedouble : 0;
    item = cJSON_GetObjectItem(json, "link_rtt_ms");
    p->link_rtt_ms = cJSON_IsNumber(item) && item->valuedouble > 0 ? (uint32_t)item->valuedouble : 0;

    item = cJSON_GetObjectItem(json, "policy_version");
    if (item != NULL && parse_version(item, &p->policy_version) != 0) {
        printf("Policy error: bad policy_version\n");
        goto out;
    }

    if (load_list(json, "allowed_kems", 1, p->allowed_kems, &p->allowed_kem_count) != 0 ||
        load_list(json, "allowed_signatures", 0, p->allowed_signatures, &p->allowed_signature_count) != 0)
        goto out;

    p->priority = PRIORITY_SECURITY;
    item = cJSON_GetObjectItem(json, "priority");
    if (cJSON_IsString(item)) {
        if (strcmp(item->valuestring, "performance") == 0) p->priority = PRIORITY_PERFORMANCE;
        else if (strcmp(item->valuestring, "balanced") == 0) p->priority = PRIORITY_BALANCED;
    }

    rc = 0;
out:
    cJSON_Delete(json);
    return rc;
}

int load_policy(Policy *p)
{
    int rc = load_policy_file(p, "policy.json");

    if (rc == 0) {
        printf("\n========== Policy Loaded ==========\n");
        printf("Preferred KEM       : %s\n", p->preferred_kem);
        printf("Preferred Signature : %s\n", p->preferred_sig);
        printf("Minimum Level       : %d\n", p->min_security_level);
        printf("Fallback Allowed    : %s\n", p->allow_classical_fallback ? "Yes" : "No");
    }
    return rc;
}
