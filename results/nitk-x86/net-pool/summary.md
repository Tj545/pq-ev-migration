| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 0.176 | 0.266 | 0.209 | 878 | 3365 | 4243 | 871.0 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 0.220 | 0.525 | 0.270 | 1198 | 4638 | 5836 | 862.3 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 0.286 | 0.458 | 0.322 | 1678 | 6340 | 8018 | 863.9 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 0.381 | 0.938 | 0.468 | 1230 | 4670 | 5900 | 881.2 |
| none | CLS | X25519 + Ed25519 | 200/200 | 0.332 | 0.415 | 0.373 | 142 | 241 | 383 | 873.0 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 0.513 | 0.687 | 0.548 | 1232 | 4734 | 5966 | 620.4 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 0.007 | 0.017 | 0.013 | 0.092 | 0.022 | 0.008 |
| none | L3 | 0.007 | 0.016 | 0.017 | 0.123 | 0.034 | 0.008 |
| none | L5 | 0.007 | 0.018 | 0.022 | 0.158 | 0.052 | 0.008 |
| none | HYB | 0.008 | 0.045 | 0.051 | 0.233 | 0.035 | 0.008 |
| none | CLS | 0.007 | 0.016 | 0.037 | 0.180 | 0.083 | 0.008 |
| none | HYBS | 0.009 | 0.017 | 0.050 | 0.293 | 0.117 | 0.008 |

Phase medians in ms (client clock).
