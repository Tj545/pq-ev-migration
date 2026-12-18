| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| loss1 | L1 | ML-KEM-512 + ML-DSA-44 | 1000/1000 | 63.029 | 307.699 | 99.275 | 878 | 3365 | 4243 | 1.6 |
| loss1 | L3 | ML-KEM-768 + ML-DSA-65 | 1000/1000 | 63.517 | 307.076 | 101.871 | 1198 | 4638 | 5836 | 1.6 |
| loss1 | L5 | ML-KEM-1024 + ML-DSA-87 | 1000/1000 | 63.804 | 107.385 | 88.081 | 1678 | 6340 | 8018 | 1.6 |
| loss1 | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 1000/1000 | 64.303 | 94.608 | 86.738 | 1230 | 4670 | 5900 | 1.6 |
| loss1 | CLS | X25519 + Ed25519 | 1000/1000 | 63.307 | 92.151 | 85.572 | 142 | 241 | 383 | 1.6 |
| loss1 | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 1000/1000 | 64.586 | 109.069 | 92.971 | 1232 | 4734 | 5966 | 1.6 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| loss1 | L1 | 20.142 | 21.490 | 0.061 | 21.023 | 0.191 | 0.039 |
| loss1 | L3 | 20.148 | 21.511 | 0.072 | 21.368 | 0.262 | 0.041 |
| loss1 | L5 | 20.149 | 21.520 | 0.093 | 21.514 | 0.385 | 0.041 |
| loss1 | HYB | 20.150 | 21.509 | 0.262 | 21.956 | 0.263 | 0.041 |
| loss1 | CLS | 20.149 | 21.508 | 0.156 | 21.163 | 0.269 | 0.044 |
| loss1 | HYBS | 20.147 | 21.489 | 0.257 | 22.081 | 0.473 | 0.040 |

Phase medians in ms (client clock).
