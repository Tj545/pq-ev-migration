| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L1 | ML-KEM-512 + ML-DSA-44 | 200/200 | 3.460 | 3.891 | 3.508 | 878 | 3365 | 4243 | 11.7 |
| none | L3 | ML-KEM-768 + ML-DSA-65 | 200/200 | 3.689 | 4.279 | 3.736 | 1198 | 4638 | 5836 | 11.7 |
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 200/200 | 3.800 | 4.252 | 3.894 | 1678 | 6340 | 8018 | 11.7 |
| none | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 200/200 | 3.817 | 4.207 | 3.876 | 1230 | 4670 | 5900 | 11.7 |
| none | CLS | X25519 + Ed25519 | 200/200 | 2.754 | 3.028 | 2.736 | 142 | 241 | 383 | 11.7 |
| none | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 200/200 | 3.869 | 4.317 | 3.946 | 1232 | 4734 | 5966 | 11.7 |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L1 | 0.685 | 0.725 | 0.641 | 1.486 | 0.054 | 0.008 |
| none | L3 | 0.683 | 0.710 | 0.308 | 1.865 | 0.083 | 0.008 |
| none | L5 | 0.684 | 0.722 | 0.328 | 1.925 | 0.052 | 0.007 |
| none | HYB | 0.679 | 0.716 | 0.327 | 1.955 | 0.075 | 0.007 |
| none | CLS | 0.670 | 0.723 | 0.316 | 0.982 | 0.119 | 0.008 |
| none | HYBS | 0.677 | 0.716 | 0.325 | 1.985 | 0.138 | 0.007 |

Phase medians in ms (client clock).
