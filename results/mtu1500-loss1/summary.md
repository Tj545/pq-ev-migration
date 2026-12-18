| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| loss1 | L1 | ML-KEM-512 + ML-DSA-44 | 1000/1000 | 62.230 | 125.421 | 90.222 | 878 | 3365 | 4243 | nan |
| loss1 | L3 | ML-KEM-768 + ML-DSA-65 | 1000/1000 | 62.229 | 304.009 | 92.881 | 1198 | 4638 | 5836 | nan |
| loss1 | L5 | ML-KEM-1024 + ML-DSA-87 | 1000/1000 | 62.364 | 145.906 | 92.966 | 1678 | 6340 | 8018 | nan |
| loss1 | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 1000/1000 | 62.611 | 110.539 | 94.213 | 1230 | 4670 | 5900 | nan |
| loss1 | CLS | X25519 + Ed25519 | 1000/1000 | 62.389 | 303.935 | 95.818 | 142 | 241 | 383 | nan |
| loss1 | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 1000/1000 | 62.872 | 306.855 | 101.820 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| loss1 | L1 | 20.155 | 21.289 | 0.019 | 20.557 | 0.072 | 0.025 |
| loss1 | L3 | 20.141 | 21.225 | 0.045 | 20.602 | 0.077 | 0.018 |
| loss1 | L5 | 20.133 | 21.211 | 0.071 | 20.691 | 0.104 | 0.021 |
| loss1 | HYB | 20.137 | 21.252 | 0.165 | 20.837 | 0.088 | 0.023 |
| loss1 | CLS | 20.149 | 21.273 | 0.044 | 20.630 | 0.153 | 0.027 |
| loss1 | HYBS | 20.143 | 21.250 | 0.159 | 20.945 | 0.195 | 0.022 |

Phase medians in ms (client clock).
