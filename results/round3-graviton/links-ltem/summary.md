| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| ltem | L1 | ML-KEM-512 + ML-DSA-44 | 100/100 | 448.087 | 448.140 | 448.049 | 878 | 3365 | 4243 | nan |
| ltem | L3 | ML-KEM-768 + ML-DSA-65 | 100/100 | 490.550 | 491.362 | 490.627 | 1198 | 4638 | 5836 | nan |
| ltem | L5 | ML-KEM-1024 + ML-DSA-87 | 100/100 | 548.734 | 549.824 | 548.840 | 1678 | 6340 | 8018 | nan |
| ltem | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 100/100 | 492.234 | 492.662 | 492.263 | 1230 | 4670 | 5900 | nan |
| ltem | CLS | X25519 + Ed25519 | 100/100 | 345.096 | 345.159 | 345.059 | 142 | 241 | 383 | nan |
| ltem | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 100/100 | 494.048 | 495.141 | 494.217 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| ltem | L1 | 107.533 | 114.460 | 25.100 | 196.409 | 0.197 | 4.381 |
| ltem | L3 | 107.545 | 114.459 | 35.345 | 228.613 | 0.269 | 4.299 |
| ltem | L5 | 107.543 | 114.458 | 45.589 | 276.563 | 0.405 | 4.156 |
| ltem | HYB | 107.531 | 114.456 | 36.197 | 229.466 | 0.271 | 4.294 |
| ltem | CLS | 107.543 | 114.472 | 4.571 | 113.897 | 0.273 | 4.337 |
| ltem | HYBS | 107.550 | 114.513 | 36.201 | 231.185 | 0.498 | 4.079 |

Phase medians in ms (client clock).
