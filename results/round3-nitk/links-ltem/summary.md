| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |
|---|---|---|---|---|---|---|---|---|---|---|
| ltem | L1 | ML-KEM-512 + ML-DSA-44 | 100/100 | 448.618 | 449.161 | 448.555 | 878 | 3365 | 4243 | nan |
| ltem | L3 | ML-KEM-768 + ML-DSA-65 | 100/100 | 491.226 | 491.734 | 492.087 | 1198 | 4638 | 5836 | nan |
| ltem | L5 | ML-KEM-1024 + ML-DSA-87 | 100/100 | 549.258 | 549.872 | 549.326 | 1678 | 6340 | 8018 | nan |
| ltem | HYB | X25519+ML-KEM-768 + ML-DSA-65 | 100/100 | 492.914 | 493.372 | 493.161 | 1230 | 4670 | 5900 | nan |
| ltem | CLS | X25519 + Ed25519 | 100/100 | 345.451 | 346.177 | 345.692 | 142 | 241 | 383 | nan |
| ltem | HYBS | X25519+ML-KEM-768 + Ed25519+ML-DSA-65 | 100/100 | 494.511 | 494.784 | 496.746 | 1232 | 4734 | 5966 | nan |

Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.

| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |
|---|---|---|---|---|---|---|---|
| ltem | L1 | 107.747 | 114.584 | 25.082 | 196.572 | 0.099 | 4.507 |
| ltem | L3 | 107.875 | 114.663 | 35.332 | 228.851 | 0.138 | 4.469 |
| ltem | L5 | 107.791 | 114.668 | 45.555 | 276.707 | 0.177 | 4.422 |
| ltem | HYB | 107.806 | 114.705 | 36.175 | 229.653 | 0.132 | 4.481 |
| ltem | CLS | 107.671 | 114.529 | 4.578 | 114.027 | 0.147 | 4.430 |
| ltem | HYBS | 107.776 | 114.677 | 36.191 | 231.302 | 0.184 | 4.400 |

Phase medians in ms (client clock).
