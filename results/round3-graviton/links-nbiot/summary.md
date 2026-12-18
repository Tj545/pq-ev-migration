| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| nbiot | L1 | ML-KEM-512 + ML-DSA-44 | 20/20 | 4704.775 | 4704.841 | 4703.925 | 878 | 3365 | 4243 | nan |
| nbiot | L3 | ML-KEM-768 + ML-DSA-65 | 20/20 | 5194.906 | 5194.945 | 5192.907 | 1198 | 4638 | 5836 | nan |
| nbiot | L5 | ML-KEM-1024 + ML-DSA-87 | 20/20 | 5866.287 | 5866.325 | 5864.834 | 1678 | 6340 | 8018 | nan |
| nbiot | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 20/20 | 5214.575 | 5214.641 | 5212.559 | 1230 | 4670 | 5900 | nan |
| nbiot | CLS | X25519 + Ed25519 | 20/20 | 3517.133 | 3517.199 | 3517.390 | 142 | 241 | 383 | nan |
| nbiot | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 20/20 | 5234.914 | 5234.973 | 5232.924 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| nbiot | L1 | 1086.253 | 1166.004 | 289.232 | 2110.324 | 0.202 | 52.758 |
| nbiot | L3 | 1086.242 | 1165.994 | 407.391 | 2482.318 | 0.270 | 52.693 |
| nbiot | L5 | 1086.246 | 1166.001 | 525.549 | 3035.556 | 0.422 | 52.530 |
| nbiot | HYB | 1086.233 | 1165.998 | 417.237 | 2492.163 | 0.268 | 52.677 |
| nbiot | CLS | 1086.278 | 1166.007 | 52.920 | 1158.951 | 0.279 | 52.699 |
| nbiot | HYBS | 1086.242 | 1166.620 | 417.238 | 2511.865 | 0.481 | 52.459 |

Phase medians in ms (client clock).
