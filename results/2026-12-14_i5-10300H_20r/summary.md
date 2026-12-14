# Benchmark summary

```text
Run: 2026-12-14_i5-10300H_20r
CPU: Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz (8 logical CPUs), Ubuntu 26.04.1 LTS, WSL2
liboqs 0.16.0, OpenSSL 3.5.5 27 Jan 2026, g++ 15.2.0

Time per operation (microseconds)
Scheme          Op  Rounds    Calls    Mean   95% CI of mean  Median      p95  CV %
----------  ------  ------  -------  ------  ---------------  ------  -------  ----
ML-KEM-512  KeyGen      20  400,000   10.93    10.44 - 11.42   10.30    13.60   9.6
ML-KEM-512  Encaps      20  400,000   12.28    11.64 - 12.92   10.75    15.60  11.1
ML-KEM-512  Decaps      20  400,000   14.71    13.50 - 15.92   12.50    19.50  17.5
RSA-2048    KeyGen      20      400  62,592  56,268 - 68,916  53,059  120,838  21.6
RSA-2048    Encaps      20  100,000   31.68    28.84 - 34.51   27.05    44.80  19.1
RSA-2048    Decaps      20   10,000  738.15  694.82 - 781.47  674.40   976.20  12.5
X25519      KeyGen      20  100,000   60.97    56.71 - 65.22   56.75    83.60  14.9
X25519      Encaps      20  100,000  104.29   99.38 - 109.20   96.30   154.55  10.1
X25519      Decaps      20  100,000   49.69    45.40 - 53.98   44.10    71.65  18.4

Speed-up of ML-KEM-512 (ratio of times, >1 means ML-KEM-512 is faster)
Op                      Ratio     Value               95% CI
------  ---------------------  --------  -------------------
KeyGen  RSA-2048 / ML-KEM-512  5.63e+03  4.98e+03 - 6.36e+03
KeyGen    X25519 / ML-KEM-512      5.55          5.15 - 5.98
Encaps  RSA-2048 / ML-KEM-512      2.55          2.39 - 2.73
Encaps    X25519 / ML-KEM-512       8.5          8.09 - 8.92
Decaps  RSA-2048 / ML-KEM-512      50.5          47.4 - 53.8
Decaps    X25519 / ML-KEM-512      3.37           3.1 - 3.67

Sizes (bytes)
Scheme      Public key        Secret key  Ciphertext  pk + ct
----------  ----------  ----------------  ----------  -------
ML-KEM-512         800              1632         768     1568
RSA-2048           294  1191 (1189-1193)         256      550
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
RSA-2048   public-key op (encrypt)   20.59   encaps 31.68   1.54
RSA-2048  private-key op (decrypt)  696.86  decaps 738.15   1.06
X25519                 ECDH derive   37.21   decaps 49.69   1.33
```
