# Quantum-Safe Crypto Benchmarks

A small C++ benchmark comparing ML-KEM-512 (Kyber-512), RSA-2048 with OAEP/SHA-256, and X25519. It measures key generation, encapsulation, decapsulation, key/ciphertext sizes, and peak resident memory. The benchmark checks each algorithm's shared-secret round trip before timing it.

## Why use this project?

- Compare a post-quantum KEM with two widely used classical public-key approaches.
- Re-run the measurements locally and inspect the raw output and CSV files.
- Generate charts from the CSV data.

These are microbenchmarks, not a security evaluation. ML-KEM is the post-quantum algorithm in this comparison; RSA-2048 and X25519 are not considered quantum-resistant.

## Requirements

- Linux, a C++17 compiler (`g++`), and CMake.
- OpenSSL 3.x development files.
- [liboqs](https://github.com/open-quantum-safe/liboqs) built with ML-KEM-512 enabled and installed under `$HOME/oqs` (the build script expects `$HOME/oqs/include` and `$HOME/oqs/lib`).
- For charts: Python 3 with pandas and matplotlib.
- The `column` utility to display the generated CSV files at the end of the run script.

On Debian or Ubuntu, install the system tools with:

```sh
sudo apt-get update
sudo apt-get install build-essential cmake libssl-dev python3 python3-pip bsdextrautils
```

Build and install liboqs from its source directory (see the upstream project for current build options):

```sh
git clone https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build \
  -DCMAKE_INSTALL_PREFIX="$HOME/oqs" \
  -DBUILD_SHARED_LIBS=ON
cmake --build liboqs/build --parallel
cmake --install liboqs/build
```

## Run the benchmarks

From the repository root:

```sh
./run.sh
```

The script compiles [`bench.cpp`](bench.cpp), then runs the baseline and all three algorithms. It overwrites `bench`, `raw.txt`, `results.csv`, `sizes.csv`, and `memory.csv`.

To run one case directly after building:

```sh
./bench kyber    # ML-KEM-512
./bench rsa      # RSA-2048
./bench x25519   # X25519
./bench baseline # process memory baseline
```

The executable prints comma-separated records: `T` for timings, `S` for sizes, and `M` for peak RSS. The CSV files are the processed results. To regenerate the charts after running the benchmark:

```sh
python3 -m pip install pandas matplotlib
python3 plot.py
```

This creates `fig_timing.png`, `fig_sizes.png`, and `fig_memory.png`.

## Sample results

The checked-in CSV data contains a sample run. Times below are mean microseconds per operation; actual results depend on the machine, compiler, and library versions.

| Algorithm | Key generation | Encapsulation | Decapsulation | Public key (bytes) | Secret key (bytes) | Ciphertext (bytes) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 8.409 | 14.337 | 13.727 | 800 | 1,632 | 768 |
| RSA-2048 | 171,251.441 | 23.300 | 581.089 | 294 | 1,193 | 256 |
| X25519 | 39.840 | 77.372 | 40.191 | 32 | 32 | 32 |

## Interpreting the measurements

- RSA is used as a KEM-like comparison by encrypting a 32-byte secret with OAEP; it is not a standardized KEM.
- X25519 uses ephemeral ECDH, with the ephemeral public key treated as the ciphertext; the benchmark does not include a KDF.
- The operations are therefore useful implementation comparisons, not identical protocols or complete application-level key exchanges.
- Memory is process peak RSS, and the memory chart subtracts the baseline process's peak RSS. Treat this figure as a rough process-level comparison, not per-operation allocation.

## Help and contributions

Report problems or ask questions in the [GitHub issue tracker](https://github.com/TheGoodUser/quantum-safe-crypto/issues). Contributions are welcome: open an issue to discuss larger changes, then submit a pull request with a clear description and any relevant measurement details. Please rerun the benchmark when changing benchmark code and note the environment used for results.

The project is maintained by [TheGoodUser](https://github.com/TheGoodUser).
