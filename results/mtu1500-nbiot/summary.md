| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| nbiot | L1 | ML-KEM-512 + ML-DSA-44 | 50/50 | 4725.832 | 4834.910 | 4942.431 | 878 | 3365 | 4243 | nan |
| nbiot | L3 | ML-KEM-768 + ML-DSA-65 | 50/50 | 5235.610 | 5592.427 | 5269.670 | 1198 | 4638 | 5836 | nan |
| nbiot | L5 | ML-KEM-1024 + ML-DSA-87 | 50/50 | 6008.645 | 6011.048 | 6011.365 | 1678 | 6340 | 8018 | nan |
| nbiot | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 50/50 | 5255.447 | 5350.553 | 5267.483 | 1230 | 4670 | 5900 | nan |
| nbiot | CLS | X25519 + Ed25519 | 50/50 | 3517.363 | 3578.918 | 3525.521 | 142 | 241 | 383 | nan |
| nbiot | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 50/50 | 5275.637 | 5313.399 | 5283.686 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| nbiot | L1 | 1086.515 | 1166.251 | 289.232 | 2130.868 | 0.073 | 52.854 |
| nbiot | L3 | 1086.269 | 1166.025 | 407.391 | 2522.970 | 0.090 | 52.850 |
| nbiot | L5 | 1086.311 | 1166.045 | 545.855 | 3157.472 | 0.104 | 52.833 |
| nbiot | HYB | 1086.356 | 1166.068 | 417.237 | 2532.842 | 0.090 | 52.849 |
| nbiot | CLS | 1086.383 | 1166.035 | 52.908 | 1159.101 | 0.155 | 52.802 |
| nbiot | HYBS | 1086.265 | 1166.640 | 417.241 | 2552.486 | 0.189 | 52.776 |

Phase medians in ms (client clock).
