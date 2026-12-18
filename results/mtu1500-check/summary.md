| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| none | L5 | ML-KEM-1024 + ML-DSA-87 | 5/5 | 1.857 | 8.227 | 3.077 | 1678 | 6340 | 8018 | nan |
| none | CLS | X25519 + Ed25519 | 5/5 | 1.846 | 3.274 | 2.130 | 142 | 241 | 383 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| none | L5 | 0.054 | 0.966 | 0.111 | 0.641 | 0.137 | 0.030 |
| none | CLS | 0.044 | 0.960 | 0.128 | 0.556 | 0.132 | 0.030 |

Phase medians in ms (client clock).
