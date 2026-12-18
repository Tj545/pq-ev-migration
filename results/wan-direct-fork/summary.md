| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 103.920 | 113.282 | 109.702 | 878 | 3365 | 4243 | 3.6 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 105.019 | 114.465 | 110.801 | 1198 | 4638 | 5836 | 3.7 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 105.150 | 114.441 | 113.650 | 1678 | 6340 | 8018 | 3.3 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 105.503 | 212.387 | 125.176 | 1230 | 4670 | 5900 | 3.4 |
| none | CLS | X25519 + Ed25519 | 200/200 | 103.727 | 322.969 | 134.552 | 142 | 241 | 383 | 2.9 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 107.291 | 120.624 | 113.295 | 1232 | 4734 | 5966 | 3.7 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 33.636 | 34.965 | 0.188 | 34.925 | 0.071 | 0.023 |
| none | L3 | 33.825 | 35.084 | 0.296 | 35.636 | 0.087 | 0.022 |
| none | L5 | 33.691 | 35.004 | 0.356 | 35.918 | 0.104 | 0.021 |
| none | HYB | 33.654 | 34.968 | 0.569 | 36.043 | 0.085 | 0.022 |
| none | CLS | 33.641 | 35.028 | 0.200 | 34.309 | 0.143 | 0.023 |
| none | HYBS | 34.110 | 35.626 | 0.499 | 36.585 | 0.190 | 0.022 |

Phase medians in ms (client clock).
