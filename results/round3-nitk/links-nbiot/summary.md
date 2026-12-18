| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| nbiot | L1 | ML-KEM-512 + ML-DSA-44 | 20/20 | 4705.265 | 5241.409 | 4788.733 | 878 | 3365 | 4243 | nan |
| nbiot | L3 | ML-KEM-768 + ML-DSA-65 | 20/20 | 5195.129 | 5345.629 | 5232.251 | 1198 | 4638 | 5836 | nan |
| nbiot | L5 | ML-KEM-1024 + ML-DSA-87 | 20/20 | 5866.590 | 6072.966 | 5908.614 | 1678 | 6340 | 8018 | nan |
| nbiot | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 20/20 | 5215.118 | 5233.852 | 5218.553 | 1230 | 4670 | 5900 | nan |
| nbiot | CLS | X25519 + Ed25519 | 20/20 | 3517.860 | 3518.291 | 3516.028 | 142 | 241 | 383 | nan |
| nbiot | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 20/20 | 5235.530 | 5275.303 | 5242.145 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| nbiot | L1 | 1086.390 | 1166.129 | 289.236 | 2110.474 | 0.082 | 52.880 |
| nbiot | L3 | 1086.237 | 1166.150 | 407.397 | 2482.378 | 0.096 | 52.856 |
| nbiot | L5 | 1086.258 | 1166.059 | 525.552 | 3035.668 | 0.113 | 52.812 |
| nbiot | HYB | 1086.425 | 1166.167 | 417.248 | 2492.382 | 0.089 | 52.818 |
| nbiot | CLS | 1086.624 | 1166.192 | 52.910 | 1159.237 | 0.150 | 52.813 |
| nbiot | HYBS | 1086.451 | 1166.800 | 417.243 | 2512.081 | 0.188 | 52.748 |

Phase medians in ms (client clock).
