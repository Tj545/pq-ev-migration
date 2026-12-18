/*
 * client.c — v1 Adaptive PQC Migration client. Thejas Rao, NITK.
 *
 *   client [--host H] [--port P] [--trust DIR] [--offer pqc|hybrid|hybsig|classical|early|full|all]
 *          [--min-level N] [--min-policy-version V] [--repeat N]
 *          [--send FILE | --send-bytes N] [--csv FILE] [--timeout S] [--quiet]
 *   client HOST PORT          (v0-compatible positional form)
 *
 * Checks before accepting (fixes B8): the selected KEM and signature were in
 * our offer; both meet our floor (classical only if our floor is 0); the
 * advertised level matches; the server's policy version is not below our
 * minimum (N3, policy rollback); the signing key is the one pinned in
 * DIR/<ALG>.pub; the signature over TH1 and ServerFinished verify.
 *
 * Output: "HANDSHAKE OK ..." / "REJECT: <reason>", one CSV row per run with
 * --csv: run,kem,sig,level,hs_ms,bytes_tx,bytes_rx,xfer_bytes,xfer_ms,mbps,ok,
 *        t_conn,t_sh,t_skex,t_auth,t_ver (phase marks, ms from start)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "socket.h"
#include "wire.h"
#include "alg.h"
#include "pqc_kem.h"
#include "signature.h"
#include "session.h"
#include "capabilities.h"
#include "migration.h"

static const char AUTH_LABEL[] = "PQT1 server auth";

typedef struct {
    const char *host, *trust, *offer, *send_file, *csv;
    int port, min_level, repeat, timeout, quiet, early_confirm;
    uint32_t min_policy;
    unsigned long long send_bytes;
} ClientConfig;

typedef struct {
    char kem[MAX_NAME_LEN], sig[MAX_NAME_LEN];
    int level, ok;
    double hs_ms, xfer_ms;
    /* phase marks, ms since start: connected, SERVER_HELLO in, SERVER_KEX in,
       SERVER_AUTH in, signature verified (entry 022: attributes the latency) */
    double t_conn, t_sh, t_skex, t_auth, t_ver;
    unsigned long long tx, rx, xfer;
} RunResult;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static int offered(uint16_t id, const uint16_t *list, int n)
{
    for (int i = 0; i < n; i++) {
        if (list[i] == id)
            return 1;
    }
    return 0;
}

/* Counting wrappers: bytes on the wire including 8-byte headers. */
static int csend(socket_t s, uint8_t t, const uint8_t *p, uint32_t n, Transcript *th, RunResult *r)
{
    int w = wire_send(s, t, p, n, th);
    if (w == WIRE_OK) r->tx += PQT_HDR_LEN + n;
    return w;
}
static int crecv(socket_t s, uint8_t t, uint8_t *b, size_t cap, uint32_t *n, Transcript *th, RunResult *r)
{
    int w = wire_recv(s, t, b, cap, n, th);
    if (w == WIRE_OK) r->rx += PQT_HDR_LEN + *n;
    return w;
}

#define REJECT(code, ...) do {                                          \
        printf("REJECT: " __VA_ARGS__);                                     \
        printf("\n");                                                       \
        if ((code) > 0) {                                                   \
            wire_alert(s, (uint8_t)(code));                                 \
        }                                                                   \
        goto done;                                                          \
    } while (0)

static int one_run(const ClientConfig *cfg, int run, RunResult *r)
{
    static uint8_t buf[PQT_MAX_PAYLOAD], out[PQT_MAX_PAYLOAD], chunk[SESS_MAX_RECORD];
    socket_t s;
    Transcript th = {0};
    ClientHelloV1 ch;
    ServerHelloV1 sh;
    PeerCapabilities me;
    KemSession kem;
    KeySchedule ks;
    SignatureContext *sig = NULL;
    RecordDir tx, rx;
    uint8_t th1[32], th2[32], th3[32], mac[32], kid[8];
    uint32_t n;
    size_t olen;
    int w, ok = 0;
    const AlgInfo *ka = NULL, *sa = NULL;
    double t0 = now_ms();

    memset(r, 0, sizeof *r);
    memset(&kem, 0, sizeof kem);
    memset(&ks, 0, sizeof ks);
    memset(&tx, 0, sizeof tx);
    memset(&rx, 0, sizeof rx);

    s = connect_server(cfg->host, cfg->port);
    if (s == INVALID_SOCKET) {
        printf("REJECT: connection failed\n");
        return 0;
    }
    r->t_conn = now_ms() - t0;
    sock_set_timeouts(s, cfg->timeout);
    if (th_init(&th) != 0) REJECT(0, "transcript init");

    /* ---- CLIENT_HELLO ---- */
    if (capabilities_from_profile(&me, cfg->offer) != 0) REJECT(0, "unknown offer profile %s", cfg->offer);
    memset(&ch, 0, sizeof ch);
    RAND_bytes(ch.random, sizeof ch.random);                /* fixes B9 */
    ch.min_level = (uint8_t)cfg->min_level;
    ch.stage = (uint8_t)detect_peer_stage(&me);
    for (int i = 0; i < me.kem_count; i++) ch.kem[ch.nkem++] = alg_by_name(me.supported_kems[i])->id;
    for (int i = 0; i < me.sig_count; i++) ch.sig[ch.nsig++] = alg_by_name(me.supported_sigs[i])->id;
    olen = ch_encode(&ch, out, sizeof out);
    if (olen == 0 || csend(s, T_CLIENT_HELLO, out, (uint32_t)olen, &th, r) != WIRE_OK) REJECT(0, "send client hello");

    /* ---- SERVER_HELLO and our checks ---- */
    w = crecv(s, T_SERVER_HELLO, buf, sizeof buf, &n, &th, r);
    r->t_sh = now_ms() - t0;
    if (w == WIRE_ALERT) REJECT(0, "server alert %s", alert_name(n));
    if (w != WIRE_OK || sh_decode(buf, n, &sh) != 0) REJECT(ALERT_DECODE_ERROR, "bad server hello (%d)", w);
    ka = alg_by_id(sh.kem);
    sa = alg_by_id(sh.sig);
    if (!ka || !sa || !ka->is_kem || sa->is_kem) REJECT(ALERT_DECODE_ERROR, "unknown algorithm in server hello");
    if (!offered(sh.kem, ch.kem, ch.nkem) || !offered(sh.sig, ch.sig, ch.nsig))
        REJECT(ALERT_HANDSHAKE_FAILURE, "server selected an algorithm we did not offer");
    {
        int floor_ok_k = ka->stage == MIGRATION_CLASSICAL_ONLY ? cfg->min_level == 0 : ka->level >= cfg->min_level;
        int floor_ok_s = sa->stage == MIGRATION_CLASSICAL_ONLY ? cfg->min_level == 0 : sa->level >= cfg->min_level;
        int lvl = ka->level < sa->level ? ka->level : sa->level;
        if (!floor_ok_k || !floor_ok_s) REJECT(ALERT_HANDSHAKE_FAILURE, "selection below our floor %d", cfg->min_level);
        if (sh.level != lvl) REJECT(ALERT_DECODE_ERROR, "advertised level %u != actual %d", sh.level, lvl);
    }
    if (sh.policy_version < cfg->min_policy)
        REJECT(ALERT_POLICY, "server policy v%u.%02u below required v%u.%02u (policy rollback)",
               sh.policy_version / 100, sh.policy_version % 100, cfg->min_policy / 100, cfg->min_policy % 100);
    snprintf(r->kem, sizeof r->kem, "%s", ka->name);
    snprintf(r->sig, sizeof r->sig, "%s", sa->name);
    r->level = sh.level;

    /* ---- SERVER_KEX / CLIENT_KEX ---- */
    w = crecv(s, T_SERVER_KEX, buf, sizeof buf, &n, &th, r);
    r->t_skex = now_ms() - t0;
    if (w != WIRE_OK) REJECT(ALERT_DECODE_ERROR, "server kex not received (%d)", w);
    if (kem_session_init(&kem, ka) != 0 || kem_client_respond(&kem, buf, n, out, sizeof out, &olen) != 0)
        REJECT(ALERT_DECODE_ERROR, "bad server kex for %s (%u bytes)", ka->name, n);
    if (csend(s, T_CLIENT_KEX, out, (uint32_t)olen, &th, r) != WIRE_OK) REJECT(0, "send client kex");
    if (th_peek(&th, th1) != 0 || ks_derive(kem.ss, kem.ss_len, th1, &ks) != 0) REJECT(ALERT_INTERNAL, "key schedule");
    if (cfg->early_confirm) {       /* entry 028: prove key possession before the server signs */
        uint8_t ec[32];
        hmac_sha256(ks.fin_e, sizeof ks.fin_e, th1, 32, ec);
        if (csend(s, T_CLIENT_CONFIRM, ec, 32, &th, r) != WIRE_OK) REJECT(0, "send client confirm");
    }

    /* ---- SERVER_AUTH: pinned key + signature over TH1 ---- */
    w = crecv(s, T_SERVER_AUTH, buf, sizeof buf, &n, &th, r);
    r->t_auth = now_ms() - t0;
    if (w == WIRE_ALERT) REJECT(0, "server alert %s", alert_name(n));
    if (w != WIRE_OK) REJECT(0, "server auth not received (%d)", w);
    if (signature_load_trusted(&sig, cfg->trust, sa->name) != 0)
        REJECT(ALERT_BAD_AUTH, "no pinned key for %s in %s", sa->name, cfg->trust);
    signature_key_id(sig, kid);
    if (n < 8 || CRYPTO_memcmp(buf, kid, 8) != 0) REJECT(ALERT_BAD_AUTH, "pinned-key mismatch");
    {
        uint8_t msg[sizeof AUTH_LABEL - 1 + 32];
        memcpy(msg, AUTH_LABEL, sizeof AUTH_LABEL - 1);
        memcpy(msg + sizeof AUTH_LABEL - 1, th1, 32);
        if (signature_verify(sig, msg, sizeof msg, buf + 8, n - 8) != 0)
            REJECT(ALERT_BAD_AUTH, "bad signature (transcript mismatch or forgery)");
    }
    r->t_ver = now_ms() - t0;

    /* ---- Finished both ways ---- */
    th_peek(&th, th2);
    w = crecv(s, T_SERVER_FINISHED, buf, sizeof buf, &n, &th, r);
    if (w != WIRE_OK) REJECT(0, "server finished not received (%d)", w);
    hmac_sha256(ks.fin_s, sizeof ks.fin_s, th2, 32, mac);
    if (n != 32 || !mac_equal(mac, buf, 32)) REJECT(ALERT_BAD_AUTH, "bad server finished");
    th_peek(&th, th3);
    hmac_sha256(ks.fin_c, sizeof ks.fin_c, th3, 32, mac);
    if (csend(s, T_CLIENT_FINISHED, mac, 32, &th, r) != WIRE_OK) REJECT(0, "send client finished");
    r->hs_ms = now_ms() - t0;
    if (!cfg->quiet || run == 0)
        printf("HANDSHAKE OK kem=%s sig=%s level=%u policy=%u.%02u hs_ms=%.3f tx=%llu rx=%llu\n",
               ka->name, sa->name, sh.level, sh.policy_version / 100, sh.policy_version % 100,
               r->hs_ms, r->tx, r->rx);

    /* ---- application data: upload, then check the server's digest ---- */
    rec_init(&tx, ks.c2s_key, ks.c2s_iv);
    rec_init(&rx, ks.s2c_key, ks.s2c_iv);
    {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        uint8_t digest[32], ack[40];
        unsigned int hl = 32;
        unsigned long long left = cfg->send_bytes, total = 0, srv_total = 0;
        FILE *fp = NULL;
        size_t pl;
        double x0 = now_ms();

        EVP_DigestInit_ex(md, EVP_sha256(), NULL);
        if (cfg->send_file && !(fp = fopen(cfg->send_file, "rb"))) {
            EVP_MD_CTX_free(md);
            REJECT(0, "cannot open %s", cfg->send_file);
        }
        for (;;) {
            size_t k;
            if (fp) k = fread(chunk, 1, sizeof chunk, fp);
            else { k = left > sizeof chunk ? sizeof chunk : (size_t)left; RAND_bytes(chunk, (int)k); left -= k; }
            if (k == 0) break;
            EVP_DigestUpdate(md, chunk, k);
            total += k;
            if (rec_seal(&tx, chunk, k, out, sizeof out, &olen) != 0 ||
                csend(s, T_APP_DATA, out, (uint32_t)olen, NULL, r) != WIRE_OK) {
                if (fp) fclose(fp);
                EVP_MD_CTX_free(md);
                REJECT(0, "send app data");
            }
        }
        if (fp) fclose(fp);
        EVP_DigestFinal_ex(md, digest, &hl);
        EVP_MD_CTX_free(md);
        if (rec_seal(&tx, chunk, 0, out, sizeof out, &olen) != 0 ||
            csend(s, T_APP_DATA, out, (uint32_t)olen, NULL, r) != WIRE_OK) REJECT(0, "send end of data");
        w = crecv(s, T_APP_DATA, buf, sizeof buf, &n, NULL, r);
        if (w != WIRE_OK || rec_open(&rx, buf, n, ack, sizeof ack, &pl) != 0 || pl != sizeof ack)
            REJECT(0, "no valid acknowledgement from server");
        for (int i = 0; i < 8; i++) srv_total = (srv_total << 8) | ack[32 + i];
        if (srv_total != total || CRYPTO_memcmp(ack, digest, 32) != 0)
            REJECT(0, "TRANSFER FAIL: server digest/length mismatch");
        r->xfer = total;
        r->xfer_ms = now_ms() - x0;
        if (total > 0 && (!cfg->quiet || run == 0))
            printf("TRANSFER OK bytes=%llu ms=%.3f MBps=%.2f sha256_match=yes\n",
                   total, r->xfer_ms, r->xfer_ms > 0 ? total / 1e3 / r->xfer_ms : 0.0);
    }
    ok = 1;

done:
    r->ok = ok;
    signature_cleanup(sig);
    kem_session_free(&kem);
    ks_wipe(&ks);
    rec_wipe(&tx);
    rec_wipe(&rx);
    th_free(&th);
    close_socket(s);
    return ok;
}

static void usage(void)
{
    fprintf(stderr, "client [--host H] [--port P] [--trust DIR] [--offer pqc|hybrid|hybsig|classical|early|full|all]\n"
                    "       [--min-level N] [--min-policy-version V] [--repeat N] [--send FILE|--send-bytes N]\n"
                    "       [--csv FILE] [--timeout S] [--quiet] [--early-confirm]\n"
                    "client HOST PORT\n");
}

int main(int argc, char **argv)
{
    ClientConfig cfg;
    FILE *csv = NULL;
    int okc = 0, pos = 0;

    memset(&cfg, 0, sizeof cfg);
    cfg.host = "127.0.0.1"; cfg.port = 9000; cfg.trust = "trust"; cfg.offer = "hybrid";
    cfg.min_level = 3; cfg.repeat = 1; cfg.timeout = 10;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--quiet")) cfg.quiet = 1;
        else if (!strcmp(a, "--early-confirm")) cfg.early_confirm = 1;
        else if (v && !strcmp(a, "--host")) { cfg.host = v; i++; }
        else if (v && !strcmp(a, "--port")) { cfg.port = atoi(v); i++; }
        else if (v && !strcmp(a, "--trust")) { cfg.trust = v; i++; }
        else if (v && !strcmp(a, "--offer")) { cfg.offer = v; i++; }
        else if (v && !strcmp(a, "--min-level")) { cfg.min_level = atoi(v); i++; }
        else if (v && !strcmp(a, "--min-policy-version")) {
            unsigned ma = 0, mi = 0;
            if (sscanf(v, "%u.%u", &ma, &mi) < 1) { usage(); return 2; }
            cfg.min_policy = ma * 100 + mi; i++;
        }
        else if (v && !strcmp(a, "--repeat")) { cfg.repeat = atoi(v); i++; }
        else if (v && !strcmp(a, "--send")) { cfg.send_file = v; i++; }
        else if (v && !strcmp(a, "--send-bytes")) { cfg.send_bytes = strtoull(v, NULL, 10); i++; }
        else if (v && !strcmp(a, "--csv")) { cfg.csv = v; i++; }
        else if (v && !strcmp(a, "--timeout")) { cfg.timeout = atoi(v); i++; }
        else if (a[0] != '-' && pos == 0) { cfg.host = a; pos++; }
        else if (a[0] != '-' && pos == 1) { cfg.port = atoi(a); pos++; }
        else { usage(); return 2; }
    }
    if (cfg.min_level < 0 || cfg.min_level > 5 || cfg.repeat < 1) { usage(); return 2; }

    if (socket_init() != 0)
        return 1;
    if (cfg.csv) {
        csv = fopen(cfg.csv, "a");
        if (!csv) { perror(cfg.csv); return 1; }
        if (ftell(csv) == 0)
            fprintf(csv, "run,kem,sig,level,hs_ms,bytes_tx,bytes_rx,xfer_bytes,xfer_ms,mbps,ok,t_conn,t_sh,t_skex,t_auth,t_ver\n");
    }
    for (int i = 0; i < cfg.repeat; i++) {
        RunResult r;
        int ok = one_run(&cfg, i, &r);
        okc += ok;
        if (csv)
            fprintf(csv, "%d,%s,%s,%d,%.3f,%llu,%llu,%llu,%.3f,%.3f,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n", i, r.kem, r.sig, r.level,
                    r.hs_ms, r.tx, r.rx, r.xfer, r.xfer_ms,
                    r.xfer_ms > 0 ? r.xfer / 1e3 / r.xfer_ms : 0.0, ok,
                    r.t_conn, r.t_sh, r.t_skex, r.t_auth, r.t_ver);
    }
    if (csv) fclose(csv);
    if (cfg.repeat > 1)
        printf("RUNS ok=%d/%d\n", okc, cfg.repeat);
    socket_cleanup();
    return okc == cfg.repeat ? 0 : 1;
}
