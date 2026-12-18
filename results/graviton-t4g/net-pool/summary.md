| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 1.117 | 2.388 | 1.319 | 878 | 3365 | 4243 | 320.6 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 1.526 | 2.977 | 1.726 | 1198 | 4638 | 5836 | 319.5 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 1.856 | 3.830 | 2.117 | 1678 | 6340 | 8018 | 304.8 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 2.397 | 4.170 | 2.590 | 1230 | 4670 | 5900 | 313.2 |
| none | CLS | X25519 + Ed25519 | 200/200 | 1.239 | 1.341 | 1.284 | 142 | 241 | 383 | 320.3 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 2.410 | 4.073 | 2.638 | 1232 | 4734 | 5966 | 321.4 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 0.043 | 0.081 | 0.050 | 0.738 | 0.147 | 0.044 |
| none | L3 | 0.048 | 0.084 | 0.064 | 1.035 | 0.227 | 0.050 |
| none | L5 | 0.051 | 0.090 | 0.083 | 1.188 | 0.350 | 0.053 |
| none | HYB | 0.056 | 0.142 | 0.163 | 1.671 | 0.247 | 0.054 |
| none | CLS | 0.046 | 0.082 | 0.111 | 0.750 | 0.199 | 0.041 |
| none | HYBS | 0.048 | 0.087 | 0.167 | 1.610 | 0.423 | 0.048 |

Phase medians in ms (client clock).
