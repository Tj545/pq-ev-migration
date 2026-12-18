| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| ltem | L1 | ML-KEM-512 + ML-DSA-44 | 100/100 | 450.813 | 451.215 | 450.758 | 878 | 3365 | 4243 | nan |
| ltem | L3 | ML-KEM-768 + ML-DSA-65 | 100/100 | 495.303 | 495.411 | 495.227 | 1198 | 4638 | 5836 | nan |
| ltem | L5 | ML-KEM-1024 + ML-DSA-87 | 100/100 | 562.315 | 562.426 | 562.322 | 1678 | 6340 | 8018 | nan |
| ltem | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 100/100 | 496.623 | 496.783 | 496.728 | 1230 | 4670 | 5900 | nan |
| ltem | CLS | X25519 + Ed25519 | 100/100 | 346.147 | 346.577 | 346.133 | 142 | 241 | 383 | nan |
| ltem | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 100/100 | 498.180 | 498.493 | 498.152 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| ltem | L1 | 107.891 | 114.720 | 25.079 | 198.506 | 0.072 | 4.532 |
| ltem | L3 | 108.040 | 114.852 | 35.334 | 232.508 | 0.087 | 4.515 |
| ltem | L5 | 108.042 | 114.854 | 47.326 | 287.520 | 0.109 | 4.481 |
| ltem | HYB | 107.924 | 114.712 | 36.183 | 233.243 | 0.087 | 4.519 |
| ltem | CLS | 107.957 | 114.724 | 4.589 | 114.324 | 0.137 | 4.475 |
| ltem | HYBS | 107.843 | 114.680 | 36.186 | 234.921 | 0.183 | 4.399 |

Phase medians in ms (client clock).
