# Benchmark summary

```text
Run: 2026-12-14_i5-10300H_30r
CPU: Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz (8 logical CPUs), Ubuntu 26.04.1 LTS, WSL2
liboqs 0.16.0, OpenSSL 3.5.5 27 Jan 2026, g++ 15.2.0

Time per operation (microseconds)
Scheme          Op  Rounds    Calls    Mean   95% CI of mean  Median      p95  CV %
----------  ------  ------  -------  ------  ---------------  ------  -------  ----
ML-KEM-512  KeyGen      30  600,000   10.77    10.26 - 11.29    9.65    12.80  12.8
ML-KEM-512  Encaps      30  600,000   11.69    11.23 - 12.15   10.60    13.95  10.6
ML-KEM-512  Decaps      30  600,000   13.49    12.82 - 14.17   11.75    16.35  13.3
RSA-2048    KeyGen      30      600  59,401  55,493 - 63,309  48,638  111,814  17.6
RSA-2048    Encaps      30  150,000   29.53    27.68 - 31.39   24.40    43.25  16.8
RSA-2048    Decaps      30   15,000  734.51  692.81 - 776.20  650.83   975.40  15.2
X25519      KeyGen      30  150,000   55.99    53.10 - 58.87   48.00    74.90  13.8
X25519      Encaps      30  150,000   99.43   95.13 - 103.74   89.30   132.30  11.6
X25519      Decaps      30  150,000   46.02    43.39 - 48.65   40.55    61.75  15.3

Speed-up of ML-KEM-512 (ratio of times, >1 means ML-KEM-512 is faster)
Op                      Ratio     Value              95% CI
------  ---------------------  --------  ------------------
KeyGen  RSA-2048 / ML-KEM-512  5.47e+03  5.08e+03 - 5.9e+03
KeyGen    X25519 / ML-KEM-512      5.19         4.88 - 5.51
Encaps  RSA-2048 / ML-KEM-512      2.51         2.39 - 2.63
Encaps    X25519 / ML-KEM-512      8.49          8.1 - 8.91
Decaps  RSA-2048 / ML-KEM-512      54.3         50.9 - 57.9
Decaps    X25519 / ML-KEM-512       3.4         3.18 - 3.64

Sizes (bytes)
Scheme      Public key        Secret key  Ciphertext  pk + ct
----------  ----------  ----------------  ----------  -------
ML-KEM-512         800              1632         768     1568
RSA-2048           294  1191 (1188-1193)         256      550
X25519              32                32          32       64

Peak RSS above the empty process (KB, median of rounds; baseline 5,760 KB)
Scheme         KB
----------  -----
ML-KEM-512  3,584
RSA-2048    3,712
X25519      3,328

Cross-check against `openssl speed` (microseconds per operation)
Scheme               openssl speed      us   this harness  ratio
--------  ------------------------  ------  -------------  -----
RSA-2048   public-key op (encrypt)   20.66   encaps 29.53   1.43
RSA-2048  private-key op (decrypt)  778.21  decaps 734.51   0.94
X25519                 ECDH derive   42.19   decaps 46.02   1.09
```
