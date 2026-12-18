| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 102.708 | 129.660 | 112.158 | 878 | 3365 | 4243 | 3.6 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 103.165 | 130.053 | 113.391 | 1198 | 4638 | 5836 | 3.9 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 103.407 | 116.216 | 117.616 | 1678 | 6340 | 8018 | 3.2 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 103.302 | 113.377 | 114.164 | 1230 | 4670 | 5900 | 3.8 |
| none | CLS | X25519 + Ed25519 | 200/200 | 102.102 | 110.695 | 107.656 | 142 | 241 | 383 | 3.8 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 103.692 | 112.229 | 107.712 | 1232 | 4734 | 5966 | 3.7 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 33.654 | 33.768 | 0.203 | 34.805 | 0.077 | 0.024 |
| none | L3 | 33.620 | 33.772 | 0.252 | 35.152 | 0.084 | 0.022 |
| none | L5 | 33.580 | 33.697 | 0.263 | 35.699 | 0.104 | 0.021 |
| none | HYB | 33.577 | 33.644 | 0.290 | 35.474 | 0.087 | 0.022 |
| none | CLS | 33.781 | 33.890 | 0.003 | 34.273 | 0.146 | 0.023 |
| none | HYBS | 33.578 | 33.720 | 0.279 | 35.754 | 0.197 | 0.023 |

Phase medians in ms (client clock).
