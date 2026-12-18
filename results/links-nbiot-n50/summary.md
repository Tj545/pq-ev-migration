| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| nbiot | L1 | ML-KEM-512 + ML-DSA-44 | 50/50 | 4705.116 | 4712.565 | 4705.949 | 878 | 3365 | 4243 | nan |
| nbiot | L3 | ML-KEM-768 + ML-DSA-65 | 50/50 | 5195.511 | 5195.732 | 5198.621 | 1198 | 4638 | 5836 | nan |
| nbiot | L5 | ML-KEM-1024 + ML-DSA-87 | 50/50 | 5866.889 | 5916.698 | 5871.184 | 1678 | 6340 | 8018 | nan |
| nbiot | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 50/50 | 5215.142 | 5215.375 | 5214.729 | 1230 | 4670 | 5900 | nan |
| nbiot | CLS | X25519 + Ed25519 | 50/50 | 3518.057 | 3518.369 | 3519.293 | 142 | 241 | 383 | nan |
| nbiot | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 50/50 | 5235.408 | 5235.714 | 5235.971 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| nbiot | L1 | 1086.360 | 1166.164 | 289.236 | 2110.468 | 0.074 | 52.859 |
| nbiot | L3 | 1086.462 | 1166.214 | 407.387 | 2482.529 | 0.089 | 52.855 |
| nbiot | L5 | 1086.457 | 1166.226 | 525.546 | 3035.789 | 0.111 | 52.818 |
| nbiot | HYB | 1086.421 | 1166.217 | 417.246 | 2492.374 | 0.089 | 52.843 |
| nbiot | CLS | 1086.646 | 1166.238 | 52.914 | 1159.324 | 0.151 | 52.802 |
| nbiot | HYBS | 1086.437 | 1166.822 | 417.245 | 2512.051 | 0.188 | 52.742 |

Phase medians in ms (client clock).
