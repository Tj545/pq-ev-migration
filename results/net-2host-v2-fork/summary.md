| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 4.106 | 4.639 | 4.074 | 878 | 3365 | 4243 | 11.7 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 4.809 | 5.232 | 4.826 | 1198 | 4638 | 5836 | 11.7 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 4.870 | 5.330 | 4.878 | 1678 | 6340 | 8018 | 11.7 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 4.856 | 5.224 | 4.873 | 1230 | 4670 | 5900 | 11.7 |
| none | CLS | X25519 + Ed25519 | 200/200 | 3.423 | 3.916 | 3.455 | 142 | 241 | 383 | 11.7 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 5.100 | 5.499 | 5.083 | 1232 | 4734 | 5966 | 11.7 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 0.691 | 1.329 | 0.248 | 1.743 | 0.061 | 0.013 |
| none | L3 | 0.676 | 1.316 | 0.663 | 2.073 | 0.058 | 0.007 |
| none | L5 | 0.688 | 1.302 | 0.653 | 2.145 | 0.055 | 0.007 |
| none | HYB | 0.681 | 1.290 | 0.686 | 2.115 | 0.053 | 0.007 |
| none | CLS | 0.685 | 1.315 | 0.004 | 1.043 | 0.120 | 0.203 |
| none | HYBS | 0.692 | 1.277 | 0.705 | 2.283 | 0.126 | 0.007 |

Phase medians in ms (client clock).
