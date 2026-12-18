/*
 * server.c — v1 Adaptive PQC Migration server. Thejas Rao, NITK.
 *
 *   server [--port 9000] [--policy policy.json] [--id id] [--caps hybrid]
 *          [--threat low|medium|high|critical] [--timeout 10]
 *          [--max-conn 64] [--workers N] [--early-confirm] [--once] [--quiet]
 *          [--hello-timeout MS] [--hs-deadline MS]            (entry 038, A8e)
 *          [--link-kbps K] [--link-rtt MS | --link-rtt auto]   (entry 037, N13)
 *
 * One process per connection (fork), a handshake deadline per connection,
 * and a cap on concurrent connections (fixes B5). --once handles a single
 * connection in-process and exits 0/1 (used by the attack driver).
 *
 * Handshake (all frames hashed into the transcript TH):
 *   C->S CLIENT_HELLO  random, min level, stage, KEM codes, SIG codes
 *   S->C SERVER_HELLO  random, kem, sig, level, policy version, policy hash
 *   S->C SERVER_KEX    ML-KEM pk [|| X25519]
 *   C->S CLIENT_KEX    ML-KEM ct [|| X25519]          -> TH1, key schedule
 *   S->C SERVER_AUTH   key id || Sign(sk_sig, "PQT1 server auth" || TH1)  -> TH2
 *   S->C SERVER_FIN    HMAC(fin_s, TH2)                -> TH3
 *   C->S CLIENT_FIN    HMAC(fin_c, TH3)
 *   then AES-256-GCM APP_DATA records; an empty record ends the upload and
 *   the server answers with SHA-256(data) || u64 length.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <sys/wait.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#endif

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
#include "policy.h"
#include "ade.h"
#include "context.h"
#include "migration.h"

static const char AUTH_LABEL[] = "PQT1 server auth";

typedef struct ServerConfigTag {
    int port, timeout, max_conn, once, quiet, workers, early_confirm;
    int hello_ms, deadline_ms;           /* entry 038: 0 = off (v1 behaviour) */
    unsigned link_kbps, link_rtt;        /* entry 037: link description for N13 */
    int link_auto;                       /* RTT from the kernel's TCP_INFO */
    const char *policy_path, *id_dir, *caps;
    ThreatLevel threat;
    Policy policy;
    PeerCapabilities caps_loaded;      /* after filtering by identity store */
} ServerConfig;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static void set_rcv_ms(socket_t c, int ms)
{
#ifndef _WIN32
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
#else
    (void)c; (void)ms;
#endif
}

/* entry 038: hard per-connection deadline. With --hs-deadline the whole
 * connection is bounded in milliseconds (SIGALRM, default action ends the
 * process; the pool replaces it). Without it, the v1 bound of 3x timeout. */
static void arm_deadline(const struct ServerConfigTag *cfgp)
{
#ifndef _WIN32
    if (cfgp->deadline_ms > 0) {
        struct itimerval it;
        memset(&it, 0, sizeof it);
        it.it_value.tv_sec = cfgp->deadline_ms / 1000;
        it.it_value.tv_usec = (cfgp->deadline_ms % 1000) * 1000;
        setitimer(ITIMER_REAL, &it, NULL);
    } else {
        alarm((unsigned)(cfgp->timeout * 3));
    }
#else
    (void)cfgp;
#endif
}

static unsigned tcp_rtt_ms(socket_t c)
{
#if defined(__linux__)
    struct tcp_info ti;
    socklen_t len = sizeof ti;
    if (getsockopt(c, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0 && ti.tcpi_rtt > 0)
        return (ti.tcpi_rtt + 999) / 1000;      /* microseconds -> ms, rounded up */
#endif
    (void)c;
    return 0;
}

static void hex8(const uint8_t *h, char *out)
{
    for (int i = 0; i < 8; i++)
        sprintf(out + 2 * i, "%02x", h[i]);
}

#define REJECT(code, ...) do {                                          \
        printf("REJECT: " __VA_ARGS__);                                     \
        printf("\n");                                                       \
        if ((code) > 0) {                                                   \
            wire_alert(c, (uint8_t)(code));                                 \
        }                                                                   \
        goto done;                                                          \
    } while (0)

static int handle(socket_t c, const ServerConfig *cfg)
{
    static uint8_t buf[PQT_MAX_PAYLOAD], out[PQT_MAX_PAYLOAD];
    uint32_t n;
    int rc = 1, w;
    double t0 = now_ms();
    Transcript th = {0};
    ClientHelloV1 ch;
    ServerHelloV1 sh;
    PeerCapabilities client;
    PeerCapabilities server = cfg->caps_loaded;
    Policy policy = cfg->policy;
    SystemContext sctx = { cfg->threat, NETWORK_GOOD, CPU_LOW, DEVICE_SERVER, 0, 0 };
    ADE_Result res;
    KemSession kem;
    KeySchedule ks;
    SignatureContext *sig = NULL;
    RecordDir rx, tx;
    uint8_t th1[32], th2[32], th3[32], mac[32], kid[8];
    size_t olen;
    const AlgInfo *ka, *sa;

    memset(&kem, 0, sizeof kem);
    memset(&ks, 0, sizeof ks);
    memset(&rx, 0, sizeof rx);
    memset(&tx, 0, sizeof tx);
    sock_set_timeouts(c, cfg->timeout);
    if (th_init(&th) != 0)
        REJECT(ALERT_INTERNAL, "transcript init");

    /* ---- CLIENT_HELLO ---- */
    if (cfg->hello_ms > 0) set_rcv_ms(c, cfg->hello_ms);      /* entry 038 */
    w = wire_recv(c, T_CLIENT_HELLO, buf, sizeof buf, &n, &th);
    if (w != WIRE_OK) REJECT(w == WIRE_EPROTO ? ALERT_DECODE_ERROR : 0, "client hello not received (%d)", w);
    if (cfg->hello_ms > 0) sock_set_timeouts(c, cfg->timeout);
    if (ch_decode(buf, n, &ch) != 0) REJECT(ALERT_DECODE_ERROR, "malformed client hello (%u bytes)", n);

    memset(&client, 0, sizeof client);
    client.min_level = ch.min_level;
    for (int i = 0; i < ch.nkem; i++) {                 /* unknown codes are ignored */
        const AlgInfo *a = alg_by_id(ch.kem[i]);
        if (a && a->is_kem && client.kem_count < MAX_CAPABILITIES)
            snprintf(client.supported_kems[client.kem_count++], MAX_NAME_LEN, "%s", a->name);
    }
    for (int i = 0; i < ch.nsig; i++) {
        const AlgInfo *a = alg_by_id(ch.sig[i]);
        if (a && !a->is_kem && client.sig_count < MAX_CAPABILITIES)
            snprintf(client.supported_sigs[client.sig_count++], MAX_NAME_LEN, "%s", a->name);
    }

    /* ---- ADE ---- */
    sctx.link_kbps = cfg->link_kbps;                             /* entry 037 */
    sctx.link_rtt_ms = cfg->link_auto ? tcp_rtt_ms(c) : cfg->link_rtt;
    run_ADE(&policy, &client, &server, &sctx, &res);
    if (res.budget_active && !cfg->quiet)
        printf("ADE budget=%ums link=%ukbps rtt=%ums -> %s+%s bytes=%u predicted=%ums%s\n",
               policy.handshake_budget_ms, sctx.link_kbps ? sctx.link_kbps : policy.link_kbps,
               sctx.link_rtt_ms ? sctx.link_rtt_ms : policy.link_rtt_ms,
               res.selected_kem, res.selected_sig, res.predicted_bytes, res.predicted_ms,
               res.over_budget ? " OVER_BUDGET" : "");
    if (res.kem_id == 0 || res.sig_id == 0)
        REJECT(ALERT_HANDSHAKE_FAILURE, "no policy-compliant pair (client stage %s, floor %d)",
               migration_stage_name(detect_peer_stage(&client)), ch.min_level);
    ka = alg_by_id(res.kem_id);
    sa = alg_by_id(res.sig_id);

    /* ---- SERVER_HELLO ---- */
    memset(&sh, 0, sizeof sh);
    RAND_bytes(sh.random, sizeof sh.random);
    sh.kem = ka->id;
    sh.sig = sa->id;
    sh.level = (uint8_t)(ka->level < sa->level ? ka->level : sa->level);
    sh.policy_version = policy.policy_version;
    memcpy(sh.policy_hash, policy.policy_hash, 32);
    olen = sh_encode(&sh, out, sizeof out);
    if (wire_send(c, T_SERVER_HELLO, out, (uint32_t)olen, &th) != WIRE_OK) REJECT(0, "send server hello");

    /* ---- SERVER_KEX / CLIENT_KEX ---- */
    if (kem_session_init(&kem, ka) != 0 || kem_server_share(&kem, out, sizeof out, &olen) != 0)
        REJECT(ALERT_INTERNAL, "KEM init/keygen for %s", ka->name);
    if (wire_send(c, T_SERVER_KEX, out, (uint32_t)olen, &th) != WIRE_OK) REJECT(0, "send server kex");
    w = wire_recv(c, T_CLIENT_KEX, buf, sizeof buf, &n, &th);
    if (w == WIRE_ALERT) REJECT(0, "client alert %s", alert_name(n));
    if (w != WIRE_OK) REJECT(w == WIRE_EPROTO ? ALERT_DECODE_ERROR : 0, "client kex not received (%d)", w);
    if (kem_server_finish(&kem, buf, n) != 0) REJECT(ALERT_DECODE_ERROR, "bad client kex (%u bytes)", n);

    /* ---- key schedule, SERVER_AUTH ---- */
    if (th_peek(&th, th1) != 0 || ks_derive(kem.ss, kem.ss_len, th1, &ks) != 0)
        REJECT(ALERT_INTERNAL, "key schedule");
    if (cfg->early_confirm) {
        /* entry 028: a replayed or stale client flight cannot produce this MAC
           (its KEM ciphertext belongs to another SERVER_KEX), so the server
           rejects it BEFORE spending a signature (closes the A4b residual). */
        uint8_t ec[32];
        w = wire_recv(c, T_CLIENT_CONFIRM, buf, sizeof buf, &n, &th);
        if (w == WIRE_ALERT) REJECT(0, "client alert %s", alert_name(n));
        if (w != WIRE_OK) REJECT(w == WIRE_EPROTO ? ALERT_DECODE_ERROR : 0, "client confirm not received (%d)", w);
        hmac_sha256(ks.fin_e, sizeof ks.fin_e, th1, 32, ec);
        if (n != 32 || !mac_equal(ec, buf, 32))
            REJECT(ALERT_BAD_AUTH, "bad early client confirmation (replayed or stale client flight)");
    }
    if (signature_load_identity(&sig, cfg->id_dir, sa->name) != 0)
        REJECT(ALERT_INTERNAL, "identity for %s missing", sa->name);    /* fail closed, never regenerate */
    signature_key_id(sig, kid);
    memcpy(out, kid, 8);
    {
        uint8_t msg[sizeof AUTH_LABEL - 1 + 32];
        size_t sl = 0;
        memcpy(msg, AUTH_LABEL, sizeof AUTH_LABEL - 1);
        memcpy(msg + sizeof AUTH_LABEL - 1, th1, 32);
        if (signature_sign(sig, msg, sizeof msg, out + 8, &sl) != 0) REJECT(ALERT_INTERNAL, "sign");
        olen = 8 + sl;
    }
    if (wire_send(c, T_SERVER_AUTH, out, (uint32_t)olen, &th) != WIRE_OK) REJECT(0, "send server auth");

    /* ---- Finished both ways ---- */
    th_peek(&th, th2);
    hmac_sha256(ks.fin_s, sizeof ks.fin_s, th2, 32, mac);
    if (wire_send(c, T_SERVER_FINISHED, mac, 32, &th) != WIRE_OK) REJECT(0, "send server finished");
    th_peek(&th, th3);
    w = wire_recv(c, T_CLIENT_FINISHED, buf, sizeof buf, &n, &th);
    if (w == WIRE_ALERT) REJECT(0, "client alert %s", alert_name(n));
    if (w != WIRE_OK) REJECT(0, "client finished not received (%d)", w);
    hmac_sha256(ks.fin_c, sizeof ks.fin_c, th3, 32, mac);
    if (n != 32 || !mac_equal(mac, buf, 32)) REJECT(ALERT_BAD_AUTH, "bad client finished (no key confirmation)");

    {
        char k[17];
        hex8(kid, k);
        printf("SESSION OK kem=%s sig=%s level=%u policy=%u.%02u key=%s hs_ms=%.3f\n",
               ka->name, sa->name, sh.level, policy.policy_version / 100,
               policy.policy_version % 100, k, now_ms() - t0);
    }
    fflush(stdout);
#ifndef _WIN32
    /* entry 038: the ms deadline covers the handshake only; the session
       itself keeps the v1 bound of 3x timeout */
    if (cfg->deadline_ms > 0) {
        struct itimerval it;
        memset(&it, 0, sizeof it);
        setitimer(ITIMER_REAL, &it, NULL);
        alarm((unsigned)(cfg->timeout * 3));
    }
#endif
#ifndef _WIN32
    alarm(0);           /* the hard deadline covers the handshake, not bulk transfer */
#endif

    /* ---- application data: receive, hash, acknowledge ---- */
    rec_init(&rx, ks.c2s_key, ks.c2s_iv);
    rec_init(&tx, ks.s2c_key, ks.s2c_iv);
    {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        uint64_t total = 0;
        uint8_t pt[SESS_MAX_RECORD], ack[40];
        size_t pl;
        unsigned int hl = 32;

        EVP_DigestInit_ex(md, EVP_sha256(), NULL);
        for (;;) {
            w = wire_recv(c, T_APP_DATA, buf, sizeof buf, &n, NULL);
            if (w != WIRE_OK) { EVP_MD_CTX_free(md); REJECT(0, "app data stream ended (%d)", w); }
            if (rec_open(&rx, buf, n, pt, sizeof pt, &pl) != 0) {
                EVP_MD_CTX_free(md);
                REJECT(ALERT_BAD_AUTH, "record authentication failed at seq %llu",
                       (unsigned long long)rx.seq);
            }
            if (pl == 0)
                break;
            EVP_DigestUpdate(md, pt, pl);
            total += pl;
        }
        EVP_DigestFinal_ex(md, ack, &hl);
        EVP_MD_CTX_free(md);
        for (int i = 0; i < 8; i++) ack[32 + i] = (uint8_t)(total >> (56 - 8 * i));
        if (rec_seal(&tx, ack, sizeof ack, out, sizeof out, &olen) != 0 ||
            wire_send(c, T_APP_DATA, out, (uint32_t)olen, NULL) != WIRE_OK)
            REJECT(0, "send ack");
        printf("TRANSFER OK bytes=%llu total_ms=%.3f\n", (unsigned long long)total, now_ms() - t0);
    }
    rc = 0;

done:
    fflush(stdout);
    signature_cleanup(sig);
    kem_session_free(&kem);
    ks_wipe(&ks);
    rec_wipe(&rx);
    rec_wipe(&tx);
    th_free(&th);
    OPENSSL_cleanse(buf, sizeof buf);
    return rc;
}

static void usage(void)
{
    fprintf(stderr, "server [--port N] [--policy FILE] [--id DIR] [--caps pqc|hybrid|hybsig|classical|early|full|all]\n"
                    "       [--threat low|medium|high|critical] [--timeout S] [--max-conn N] [--workers N] [--early-confirm] [--once] [--quiet]\n"
                    "       [--hello-timeout MS] [--hs-deadline MS] [--link-kbps K] [--link-rtt MS|auto]\n");
}

int main(int argc, char **argv)
{
    ServerConfig cfg;
    socket_t ls;
    int active = 0;

    memset(&cfg, 0, sizeof cfg);
    cfg.port = 9000; cfg.timeout = 10; cfg.max_conn = 64;
    cfg.policy_path = "policy.json"; cfg.id_dir = "id"; cfg.caps = "hybrid";
    cfg.threat = THREAT_MEDIUM;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--once")) cfg.once = 1;
        else if (v && !strcmp(a, "--workers")) { cfg.workers = atoi(v); i++; }
        else if (!strcmp(a, "--early-confirm")) cfg.early_confirm = 1;
        else if (v && !strcmp(a, "--hello-timeout")) { cfg.hello_ms = atoi(v); i++; }
        else if (v && !strcmp(a, "--hs-deadline")) { cfg.deadline_ms = atoi(v); i++; }
        else if (v && !strcmp(a, "--link-kbps")) { cfg.link_kbps = (unsigned)atoi(v); i++; }
        else if (v && !strcmp(a, "--link-rtt")) {
            if (!strcmp(v, "auto")) cfg.link_auto = 1; else cfg.link_rtt = (unsigned)atoi(v);
            i++;
        }
        else if (!strcmp(a, "--quiet")) cfg.quiet = 1;
        else if (v && !strcmp(a, "--port")) { cfg.port = atoi(v); i++; }
        else if (v && !strcmp(a, "--policy")) { cfg.policy_path = v; i++; }
        else if (v && !strcmp(a, "--id")) { cfg.id_dir = v; i++; }
        else if (v && !strcmp(a, "--caps")) { cfg.caps = v; i++; }
        else if (v && !strcmp(a, "--timeout")) { cfg.timeout = atoi(v); i++; }
        else if (v && !strcmp(a, "--max-conn")) { cfg.max_conn = atoi(v); i++; }
        else if (v && !strcmp(a, "--threat")) {
            cfg.threat = !strcmp(v, "low") ? THREAT_LOW : !strcmp(v, "high") ? THREAT_HIGH :
                         !strcmp(v, "critical") ? THREAT_CRITICAL : THREAT_MEDIUM;
            i++;
        }
        else if (a[0] != '-') cfg.port = atoi(a);        /* v0 compatibility: server PORT */
        else { usage(); return 2; }
    }

    if (socket_init() != 0)
        return 1;
    if (load_policy_file(&cfg.policy, cfg.policy_path) != 0) {
        printf("REJECT: cannot load policy %s\n", cfg.policy_path);
        return 1;
    }
    if (capabilities_from_profile(&cfg.caps_loaded, cfg.caps) != 0) {
        printf("REJECT: unknown caps profile %s\n", cfg.caps);
        return 1;
    }
    /* Advertise only signature algorithms we hold an identity for (B3/A9). */
    {
        PeerCapabilities *p = &cfg.caps_loaded;
        int k = 0;
        for (int i = 0; i < p->sig_count; i++)
            if (signature_has_identity(cfg.id_dir, p->supported_sigs[i]))
                memmove(p->supported_sigs[k++], p->supported_sigs[i], MAX_NAME_LEN);
        p->sig_count = k;
        if (k == 0) {
            printf("REJECT: no identity keys in %s (run pqc_keygen)\n", cfg.id_dir);
            return 1;
        }
    }
    if (!cfg.quiet)
        printf("policy v%u.%02u floor=%d fallback=%s prefer_hybrid=%s caps=%s identities=%d\n",
               cfg.policy.policy_version / 100, cfg.policy.policy_version % 100,
               cfg.policy.min_security_level, cfg.policy.allow_classical_fallback ? "yes" : "no",
               cfg.policy.prefer_hybrid ? "yes" : "no", cfg.caps, cfg.caps_loaded.sig_count);

    ls = start_server(cfg.port);
    if (ls == INVALID_SOCKET)
        return 1;
    fflush(stdout);

#ifndef _WIN32
    /* entry 022: --workers N = pre-forked pool. N long-lived processes
     * accept() on the shared socket, so fork() is off the handshake's
     * critical path; a worker that hits the deadline is replaced. */
    if (cfg.workers > 0 && !cfg.once) {
        for (;;) {
            while (active < cfg.workers) {
                pid_t pid = fork();
                if (pid == 0) {
                    for (;;) {
                        socket_t c = accept_client(ls);
                        if (c == INVALID_SOCKET) { if (errno == EINTR) continue; _exit(1); }
                        arm_deadline(&cfg);
                        handle(c, &cfg);
                        alarm(0);   /* also cancels an ITIMER_REAL deadline */
                        close_socket(c);
                    }
                }
                if (pid < 0) { sleep(1); break; }
                active++;
            }
            if (waitpid(-1, NULL, 0) > 0) active--;
        }
    }
#endif

    for (;;) {
        socket_t c = accept_client(ls);
        if (c == INVALID_SOCKET) {
            if (errno == EINTR) continue;
            return 1;
        }
        if (cfg.once) {
            int rc = handle(c, &cfg);
            close_socket(c);
            close_socket(ls);
            return rc;
        }
#ifdef _WIN32
        handle(c, &cfg);
        close_socket(c);
#else
        while (waitpid(-1, NULL, WNOHANG) > 0) active--;
        if (active >= cfg.max_conn) {          /* shed load instead of queueing forever */
            close_socket(c);
            continue;
        }
        {
            pid_t pid = fork();
            if (pid == 0) {
                close_socket(ls);
                arm_deadline(&cfg);                   /* hard handshake deadline (B5, entry 038) */
                _exit(handle(c, &cfg));
            }
            if (pid > 0) active++;
            close_socket(c);
        }
#endif
    }
}
