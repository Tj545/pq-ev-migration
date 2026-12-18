/* fuzz_hello.c — libFuzzer target for the hello decoders (v1). Thejas Rao, NITK.
 *   cmake -S code -B build-fuzz -DCMAKE_C_COMPILER=clang -DFUZZ=ON && cmake --build build-fuzz --target fuzz_hello
 *   ./build-fuzz/fuzz_hello -max_total_time=300
 */
#include <stdint.h>
#include <string.h>

#include "wire.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ClientHelloV1 c, c2;
    ServerHelloV1 s, s2;
    uint8_t out[1024];
    size_t n;

    if (ch_decode(data, size, &c) == 0) {
        n = ch_encode(&c, out, sizeof out);
        if (n != size || memcmp(out, data, size) != 0) __builtin_trap();   /* canonical encoding */
        if (ch_decode(out, n, &c2) != 0 || memcmp(&c, &c2, sizeof c) != 0) __builtin_trap();
    }
    if (sh_decode(data, size, &s) == 0) {
        n = sh_encode(&s, out, sizeof out);
        if (n != size || memcmp(out, data, size) != 0) __builtin_trap();
        if (sh_decode(out, n, &s2) != 0 || memcmp(&s, &s2, sizeof s) != 0) __builtin_trap();
    }
    return 0;
}

#ifdef STANDALONE_FUZZ
/* Mutation driver for systems without the libFuzzer runtime:
 *   gcc -DSTANDALONE_FUZZ -fsanitize=address,undefined -I code code/tests/fuzz_hello.c \
 *       code/wire.c code/socket.c -lcrypto -o fuzz_hello_sa && ./fuzz_hello_sa 2000000 */
#include <stdio.h>
#include <stdlib.h>
#include <openssl/rand.h>

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 1000000;
    uint8_t seeds[2][1024], in[1200];
    size_t seed_len[2];
    ClientHelloV1 c;
    ServerHelloV1 s;

    memset(&c, 0, sizeof c);
    c.min_level = 3; c.nkem = 4; c.nsig = 3;
    c.kem[0] = 0x0102; c.kem[1] = 2; c.kem[2] = 3; c.kem[3] = 0x0200;
    c.sig[0] = 0x12; c.sig[1] = 0x13; c.sig[2] = 0x210;
    seed_len[0] = ch_encode(&c, seeds[0], sizeof seeds[0]);
    memset(&s, 0, sizeof s);
    s.kem = 3; s.sig = 0x13; s.level = 5; s.policy_version = 100;
    seed_len[1] = sh_encode(&s, seeds[1], sizeof seeds[1]);

    srand(12345);
    for (long i = 0; i < iters; i++) {
        int k = rand() & 1, m = 1 + rand() % 6;
        size_t len = seed_len[k];
        memcpy(in, seeds[k], len);
        while (m--) {
            switch (rand() % 5) {
            case 0: if (len) in[rand() % len] ^= (uint8_t)(1 << (rand() % 8)); break;
            case 1: if (len) in[rand() % len] = (uint8_t)rand(); break;
            case 2: if (len) len = (size_t)(rand() % len); break;               /* truncate */
            case 3: if (len < sizeof in - 64) { size_t e = 1 + rand() % 64; RAND_bytes(in + len, (int)e); len += e; } break;
            case 4: if (len > 34) in[34] = (uint8_t)(rand() % 20); break;      /* nkem near the bounds */
            }
        }
        LLVMFuzzerTestOneInput(in, len);
    }
    printf("fuzz_hello standalone: %ld inputs, no crash, no sanitizer report\n", iters);
    return 0;
}
#endif
