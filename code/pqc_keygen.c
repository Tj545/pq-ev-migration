/*
 * pqc_keygen.c — provision server identities and client trust stores (v1).
 * Thejas Rao, NITK.
 *
 *   pqc_keygen --id DIR [--trust DIR] [--alg NAME]...
 *
 * Writes DIR/<ALG>.pub (0644) and DIR/<ALG>.key (0600) for each signature
 * algorithm (default: ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519), refuses to
 * overwrite an existing identity, and optionally copies each public key into
 * a client trust directory. The server never creates keys itself (B3/A9).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "alg.h"
#include "signature.h"

static int ensure_dir(const char *d, int mode)
{
    if (mkdir(d, (mode_t)mode) == 0 || errno == EEXIST)
        return 0;
    perror(d);
    return -1;
}

int main(int argc, char **argv)
{
    const char *id = NULL, *trust = NULL, *algs[16];
    int nalg = 0, rc = 0;

    for (int i = 1; i < argc; i++) {
        if (i + 1 < argc && !strcmp(argv[i], "--id")) id = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--trust")) trust = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--alg") && nalg < 16) algs[nalg++] = argv[++i];
        else { fprintf(stderr, "pqc_keygen --id DIR [--trust DIR] [--alg NAME]...\n"); return 2; }
    }
    if (id == NULL) { fprintf(stderr, "--id is required\n"); return 2; }
    if (nalg == 0) {
        static const char *const def[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519",
                                           "Ed25519+ML-DSA-65" };
        for (int i = 0; i < 5; i++) algs[nalg++] = def[i];
    }
    if (ensure_dir(id, 0700) != 0 || (trust && ensure_dir(trust, 0755) != 0))
        return 1;

    for (int i = 0; i < nalg; i++) {
        const AlgInfo *a = alg_by_name(algs[i]);
        SignatureContext *c = NULL;
        uint8_t kid[8];

        if (a == NULL || a->is_kem) { fprintf(stderr, "unknown signature algorithm %s\n", algs[i]); rc = 1; continue; }
        if (signature_has_identity(id, a->name)) {
            printf("%-10s exists, kept (delete %s/%s.* to rotate deliberately)\n", a->name, id, a->name);
            if (signature_load_identity(&c, id, a->name) != 0) { rc = 1; continue; }
        } else {
            if (signature_init(&c, a->name) != 0 || signature_generate_keypair(c) != 0 ||
                signature_save_identity(c, id, a->name) != 0) {
                fprintf(stderr, "%s: generation failed\n", a->name);
                signature_cleanup(c);
                rc = 1;
                continue;
            }
            printf("%-10s generated\n", a->name);
        }
        signature_key_id(c, kid);
        printf("           key id ");
        for (int k = 0; k < 8; k++) printf("%02x", kid[k]);
        printf("  (%zu-byte public key)\n", signature_get_public_key_length(c));
        if (trust) {
            char path[512];
            FILE *fp;
            snprintf(path, sizeof path, "%s/%s.pub", trust, a->name);
            fp = fopen(path, "wb");
            if (!fp || fwrite(signature_get_public_key(c), 1, signature_get_public_key_length(c), fp)
                       != signature_get_public_key_length(c)) {
                fprintf(stderr, "cannot write %s\n", path);
                rc = 1;
            }
            if (fp) fclose(fp);
        }
        signature_cleanup(c);
    }
    return rc;
}
