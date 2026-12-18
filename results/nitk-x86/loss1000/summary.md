| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| loss1 | L1 | ML-KEM-512 + ML-DSA-44 | 2041/2042 | 62.141 | 106.440 | 87.411 | 878 | 3365 | 4243 | 1.6 |
| loss1 | L3 | ML-KEM-768 + ML-DSA-65 | 2000/2000 | 62.371 | 106.856 | 89.326 | 1198 | 4638 | 5836 | 1.6 |
| loss1 | L5 | ML-KEM-1024 + ML-DSA-87 | 2000/2000 | 62.488 | 110.509 | 95.388 | 1678 | 6340 | 8018 | 1.6 |
| loss1 | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 1594/1595 | 62.570 | 105.315 | 95.165 | 1230 | 4670 | 5900 | 1.6 |
| loss1 | CLS | X25519 + Ed25519 | 1000/1000 | 62.489 | 106.020 | 94.259 | 142 | 241 | 383 | 1.6 |
| loss1 | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 1000/1000 | 62.837 | 306.551 | 99.051 | 1232 | 4734 | 5966 | 1.6 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| loss1 | L1 | 20.188 | 21.230 | 0.015 | 20.535 | 0.065 | 0.019 |
| loss1 | L3 | 20.283 | 21.301 | 0.019 | 20.583 | 0.080 | 0.017 |
| loss1 | L5 | 20.289 | 21.323 | 0.023 | 20.653 | 0.097 | 0.017 |
| loss1 | HYB | 20.317 | 21.343 | 0.092 | 20.684 | 0.079 | 0.017 |
| loss1 | CLS | 20.346 | 21.389 | 0.010 | 20.549 | 0.132 | 0.017 |
| loss1 | HYBS | 20.357 | 21.389 | 0.061 | 20.779 | 0.176 | 0.015 |

Phase medians in ms (client clock).
