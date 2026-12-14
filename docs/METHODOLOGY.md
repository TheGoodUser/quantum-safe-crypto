# Methodology

This file defines every figure that `qsbench` reports. Section IV of the paper says the
same in prose.

## What is timed

| Scheme | KeyGen | Encaps | Decaps |
|---|---|---|---|
| ML-KEM-512 | `OQS_KEM_keypair` | `OQS_KEM_encaps` | `OQS_KEM_decaps` |
| RSA-2048 | `EVP_PKEY_Q_keygen("RSA", 2048)` (e = 65537) | random 32-byte secret + RSA-OAEP(SHA-256) encryption | RSA-OAEP decryption |
| X25519 | `EVP_PKEY_Q_keygen("X25519")` | ephemeral key pair + ECDH with the receiver's key | ECDH of the receiver's key with the ephemeral public key |

RSA and X25519 go through OpenSSL's EVP interface and create a new context for every call,
as typical application code does. All three schemes implement the `Kem` class in
`src/kem.hpp`, and the timing loop in `src/benchmark.cpp` is the same for all of them.

## Within one round

For each operation:

1. one full encapsulation/decapsulation round trip is checked (the program aborts if the
   secrets differ);
2. `N/10` warm-up calls are made and discarded;
3. `N` calls are timed one by one with `std::chrono::steady_clock`.

From the `N` samples the program prints the mean, the median (average of the two middle
values when `N` is even), the 95th percentile by the nearest-rank rule (the
`ceil(0.95 N)`-th smallest value), the sample standard deviation (divisor `N - 1`), and the
minimum and maximum.

## Rounds

One round runs `kembench bench <scheme>` for `baseline`, `mlkem512`, `rsa2048` and
`x25519`, each in a new process, in an order shuffled with a seed stored in
`environment.json`. Rounds follow each other without a pause.

## Combining the rounds (`summary.csv`)

With `R` rounds and round means `m_1 ... m_R`:

| Column | Definition |
|---|---|
| `mean_us` | mean over all calls (equal to the mean of the `m_j`, since every round makes the same number of calls) |
| `ci95_low_us`, `ci95_high_us` | `mean ± t(0.975, R-1) · s / sqrt(R)`, where `s` is the sample standard deviation of the `m_j` |
| `median_us` | median of the per-round medians |
| `p95_us` | median of the per-round 95th percentiles |
| `within_round_sd_us` | pooled within-round standard deviation, `sqrt(Σ (N_j - 1) sd_j² / Σ (N_j - 1))` |
| `between_round_sd_us` | `s` above |
| `between_round_cv_percent` | `100 · s / mean` |

Calls within one process share cache state, clock frequency and scheduler state, so they
are not independent; treating all calls as one sample would give intervals that are far
too narrow. Each round counts as one observation instead.

The t quantile is computed in `python/qsbench/stats.py` (regularized incomplete beta
function, inverted by bisection) and tested against table values in `tests/`.

## Speed-ups (`speedups.csv`)

For an operation and a classical scheme B, the ratio `r_j = m_B,j / m_ML-KEM,j` is computed
inside each round `j`. The reported ratio is `exp(mean(ln r_j))`, and its interval is the
t interval of the `ln r_j`, exponentiated. Values above 1 mean ML-KEM-512 is faster.

## Sizes (`sizes.csv`)

ML-KEM sizes come from liboqs. RSA public and private keys are DER encodings
(`i2d_PUBKEY`, `i2d_PrivateKey`), and the ciphertext is the modulus size. A DER private
key is a byte or two shorter when one of its integers starts with a zero byte, so the
private key size varies slightly between keys; the median and the range are stored.
X25519 values are raw 32-byte strings.

## Memory (`memory.csv`)

Each process prints its peak resident set size (`VmHWM` from `/proc/self/status`) before
exiting. `above_baseline_kb` subtracts the empty baseline process. The value is dominated
by the shared libraries and says little about the algorithms; it is reported as
supplementary information only. (`getrusage` is not used because on Linux its peak value
survives `execve` and would report the Python parent's memory.)

## Cross-check (`crosscheck.csv`)

`openssl speed -seconds 3 rsa2048 ecdhx25519` on the same machine. OpenSSL 3.0's tool
times RSA signing and verification (the same private- and public-key exponentiations as
OAEP decryption and encryption, without padding) and X25519 derivation. The ratio column
is our mean divided by OpenSSL's time per operation.

## Recorded environment (`environment.json`)

CPU model and logical CPU count, memory, GPU (recorded only; the benchmark does not use
it), OS, kernel, whether it is WSL, CPU frequency governor if visible, compiler, Python,
liboqs and OpenSSL versions and CPU features as seen by liboqs (AVX2, BMI2, AES), the git
commit if available, core pinning, number of rounds, iteration scale, shuffle seed, run
time and your `--note`.
