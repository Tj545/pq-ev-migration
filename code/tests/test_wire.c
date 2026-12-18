/*
 * test_wire.c — codec, record layer, key schedule, KEM and identity tests (v1).
 * Thejas Rao, NITK.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <openssl/rand.h>

#include "alg.h"
#include "pqc_kem.h"
#include "session.h"
#include "signature.h"
#include "wire.h"

static int fails = 0, checks = 0;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

int main(void)
{
    uint8_t buf[4096], pt[SESS_MAX_RECORD];
    size_t n;

    /* ---- ClientHello round trip and strictness ---- */
    {
        ClientHelloV1 a, b;
        memset(&a, 0, sizeof a);
        RAND_bytes(a.random, 32);
        a.min_level = 3; a.stage = 1; a.nkem = 3; a.nsig = 2;
        a.kem[0] = KEM_X25519_MLKEM768; a.kem[1] = KEM_MLKEM768; a.kem[2] = 0xBEEF;
        a.sig[0] = SIG_MLDSA65; a.sig[1] = SIG_ED25519;
        n = ch_encode(&a, buf, sizeof buf);
        CHECK(n == 32 + 3 + 6 + 1 + 4, "ch length %zu", n);
        CHECK(ch_decode(buf, n, &b) == 0 && !memcmp(&a, &b, sizeof a), "ch round trip");
        CHECK(ch_decode(buf, n - 1, &b) != 0, "ch truncated accepted");
        buf[n] = 0; CHECK(ch_decode(buf, n + 1, &b) != 0, "ch trailing byte accepted");
        buf[34] = 0; CHECK(ch_decode(buf, n, &b) != 0, "ch nkem=0 accepted");
        buf[34] = 17; CHECK(ch_decode(buf, n, &b) != 0, "ch nkem=17 accepted");
        buf[34] = 255; CHECK(ch_decode(buf, n, &b) != 0, "ch nkem=255 accepted");
        a.nkem = 0; CHECK(ch_encode(&a, buf, sizeof buf) == 0, "encode with nkem=0");
    }
    /* ---- random inputs never crash the decoders (run under ASan) ---- */
    for (int i = 0; i < 200000; i++) {
        ClientHelloV1 c; ServerHelloV1 s;
        size_t len = (size_t)(rand() % 120);
        RAND_bytes(buf, (int)len + 1);
        if (rand() % 4 == 0 && len > 34) buf[34] = (uint8_t)(rand() % 18);
        (void)ch_decode(buf, len, &c);
        (void)sh_decode(buf, len, &s);
    }
    /* ---- ServerHello exact length ---- */
    {
        ServerHelloV1 a, b;
        memset(&a, 0, sizeof a);
        RAND_bytes(a.random, 32); RAND_bytes(a.policy_hash, 32);
        a.kem = KEM_MLKEM1024; a.sig = SIG_MLDSA87; a.level = 5; a.policy_version = 203;
        n = sh_encode(&a, buf, sizeof buf);
        CHECK(n == SH_LEN && sh_decode(buf, n, &b) == 0 && !memcmp(&a, &b, sizeof a), "sh round trip");
        CHECK(sh_decode(buf, n - 1, &b) != 0 && sh_decode(buf, n + 1, &b) != 0, "sh length not exact");
    }
    /* ---- key schedule and records ---- */
    {
        KeySchedule k1, k2;
        RecordDir tx, rx, rx2;
        uint8_t ss[32], th[32], ct[SESS_MAX_RECORD + 16], msg[1000];
        size_t cl, pl;
        RAND_bytes(ss, 32); RAND_bytes(th, 32); RAND_bytes(msg, sizeof msg);
        CHECK(ks_derive(ss, 32, th, &k1) == 0 && ks_derive(ss, 32, th, &k2) == 0 && !memcmp(&k1, &k2, sizeof k1),
              "key schedule deterministic");
        th[0] ^= 1; ks_derive(ss, 32, th, &k2);
        CHECK(memcmp(k1.c2s_key, k2.c2s_key, 32) != 0, "key schedule bound to transcript");
        CHECK(memcmp(k1.c2s_key, k1.s2c_key, 32) != 0 && memcmp(k1.fin_s, k1.fin_c, 32) != 0, "labels separate keys");
        rec_init(&tx, k1.c2s_key, k1.c2s_iv); rec_init(&rx, k1.c2s_key, k1.c2s_iv); rec_init(&rx2, k1.c2s_key, k1.c2s_iv);
        CHECK(rec_seal(&tx, msg, sizeof msg, ct, sizeof ct, &cl) == 0 && cl == sizeof msg + 16, "seal");
        CHECK(rec_open(&rx, ct, cl, pt, sizeof pt, &pl) == 0 && pl == sizeof msg && !memcmp(pt, msg, pl), "open");
        CHECK(rec_open(&rx, ct, cl, pt, sizeof pt, &pl) != 0, "replayed record accepted");
        ct[5] ^= 1; CHECK(rec_open(&rx2, ct, cl, pt, sizeof pt, &pl) != 0, "tampered record accepted");
    }
    /* ---- every KEM: both sides agree; wrong lengths refused ---- */
    {
        const AlgInfo *a;
        for (size_t i = 0; (a = alg_at(i)) != NULL; i++) {
            KemSession s, c;
            uint8_t sp[4096], cp[4096];
            size_t sl, cl;
            if (!a->is_kem) continue;
            CHECK(kem_session_init(&s, a) == 0 && kem_session_init(&c, a) == 0, "%s init", a->name);
            CHECK(kem_server_share(&s, sp, sizeof sp, &sl) == 0 && sl == a->pk_len, "%s share", a->name);
            CHECK(kem_client_respond(&c, sp, sl - 1, cp, sizeof cp, &cl) != 0, "%s short share accepted", a->name);
            CHECK(kem_client_respond(&c, sp, sl, cp, sizeof cp, &cl) == 0 && cl == a->ct_len, "%s respond", a->name);
            CHECK(kem_server_finish(&s, cp, cl + 1) != 0, "%s long response accepted", a->name);
            CHECK(kem_server_finish(&s, cp, cl) == 0, "%s finish", a->name);
            CHECK(s.ss_len == c.ss_len && s.ss_len > 0 && !memcmp(s.ss, c.ss, s.ss_len), "%s secrets differ", a->name);
            kem_session_free(&s); kem_session_free(&c);
        }
    }
    /* ---- identity store: exact sizes, no regeneration, stable key ids ---- */
    {
        const char *dir = "/tmp/pqt_test_id";
        const AlgInfo *a;
        mkdir(dir, 0700);
        for (size_t i = 0; (a = alg_at(i)) != NULL; i++) {
            SignatureContext *g = NULL, *l = NULL, *t = NULL;
            uint8_t k1[8], k2[8], m[40], sig[5000];
            size_t sl = 0;
            char p[256];
            if (a->is_kem) continue;
            CHECK(signature_init(&g, a->name) == 0 && signature_generate_keypair(g) == 0 &&
                  signature_save_identity(g, dir, a->name) == 0, "%s provision", a->name);
            CHECK(signature_load_identity(&l, dir, a->name) == 0, "%s load", a->name);
            CHECK(signature_load_trusted(&t, dir, a->name) == 0, "%s trust", a->name);
            signature_key_id(g, k1); signature_key_id(t, k2);
            CHECK(!memcmp(k1, k2, 8), "%s key id", a->name);
            RAND_bytes(m, sizeof m);
            CHECK(signature_sign(l, m, sizeof m, sig, &sl) == 0 && sl == a->sig_len, "%s sign", a->name);
            CHECK(signature_verify(t, m, sizeof m, sig, sl) == 0, "%s verify", a->name);
            signature_cleanup(g); signature_cleanup(l); signature_cleanup(t);
            snprintf(p, sizeof p, "%s/%s.pub", dir, a->name);
            { FILE *f = fopen(p, "ab"); fputc(0, f); fclose(f); }      /* now one byte too long */
            l = NULL;
            CHECK(signature_load_identity(&l, dir, a->name) != 0, "%s oversize key file accepted", a->name);
        }
    }

    printf("test_wire: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
