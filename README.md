# Quantum-Safe Crypto Benchmarks

A small C++ project that compares ML-KEM-512 (Kyber-512), RSA-2048 with OAEP/SHA-256, and X25519. It has three parts:

1. **Benchmark** – measures key generation, encapsulation, decapsulation, key/ciphertext sizes, and peak resident memory. Each algorithm's shared-secret round trip is checked before it is timed.
2. **Demo** – a terminal walkthrough that encrypts and decrypts a text message with all three algorithms, step by step, so the whole workflow can be shown visually.
3. **Web UI** – a browser page where you paste text, see the full encrypted data for all three algorithms, press **Decrypt**, and then see the benchmark comparison charts in the same window. No terminal interaction is needed after starting it.

## Why use this project?

- Compare a post-quantum KEM with two widely used classical public-key approaches.
- Re-run the measurements locally and inspect the raw output and CSV files.
- Generate charts from the CSV data.
- Show a complete encrypt → transmit → decrypt flow for ML-KEM-512, RSA-2048 and X25519 in one run, in the terminal or in a browser window.

These are microbenchmarks, not a security evaluation. ML-KEM is the post-quantum algorithm in this comparison; RSA-2048 and X25519 are not considered quantum-resistant.

## Project files

| File | Purpose |
|---|---|
| `bench.cpp` | Benchmark code and the demo mode |
| `run.sh` | Builds `bench`, runs the benchmark, writes `raw.txt`, `results.csv`, `sizes.csv`, `memory.csv` |
| `demo.sh` | Builds `bench` if needed and runs the visual encrypt/decrypt demo in the terminal |
| `ui.sh` | Builds `bench` if needed and starts the browser UI |
| `app.py` | Small local web server (Python standard library only) behind the UI |
| `ui.html` | The browser page: input, encrypted blocks, Decrypt button, benchmark charts |
| `plot.py` | Creates charts from the CSV files |

## Requirements

- Linux, a C++17 compiler (`g++`), and CMake.
- OpenSSL 3.x development files.
- [liboqs](https://github.com/open-quantum-safe/liboqs) built with ML-KEM-512 enabled and installed under `$HOME/oqs` (the build scripts expect `$HOME/oqs/include` and `$HOME/oqs/lib`).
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

## Run the encrypt/decrypt demo

```sh
./demo.sh                        # prompts for text; press Enter to use the default
./demo.sh "meet me at 5 pm"      # use your own text, no prompt
./demo.sh --pause                # wait for Enter after each algorithm (good for presenting)
./demo.sh --no-color "text"      # plain output without colours
```

If no text is entered, the default message is `I AM PLAIN TEXT`. You can also call the binary directly: `./bench demo [--pause] [--no-color] [text...]`. Colours are turned off automatically when the output is not a terminal or when `NO_COLOR` is set.

For each of ML-KEM-512, RSA-2048 and X25519 the demo shows four steps:

1. **Key generation** (receiver): public key preview, secret key size, time.
2. **Encryption** (sender): the plaintext, the KEM step (shared secret and KEM ciphertext), the derived AES-256 key, and the AES-256-GCM nonce, ciphertext and tag.
3. **Transmission**: what travels from sender to receiver and the total number of bytes.
4. **Decryption** (receiver): the KEM step again, tag verification, the recovered plaintext, and a success/failure check.

A summary table at the end compares ciphertext sizes and the single-run timings of the three algorithms.

### How the demo encrypts text

A KEM only agrees on a 32-byte shared secret; it does not encrypt arbitrary text. The demo therefore uses the standard hybrid approach for all three algorithms:

- **ML-KEM-512:** `Encapsulate` / `Decapsulate` produce the shared secret.
- **RSA-2048:** a random 32-byte secret is encrypted with RSA-OAEP (SHA-256) and decrypted again.
- **X25519:** an ephemeral key pair is generated and combined with the receiver's public key (ECDH); the ephemeral public key is the "ciphertext".

Then, for every algorithm, the AES-256 key is `SHA-256("PQC-DEMO-AES256-KEY" || shared secret)` and the text is encrypted with AES-256-GCM using a random 12-byte nonce. The receiver recomputes the secret, re-derives the key, verifies the authentication tag and decrypts. The secret key is never printed.

The demo is for illustration. Its timings are single runs, so they include cold-start effects and should not be compared with the averaged benchmark results. The simple SHA-256 key derivation is a demo simplification; a production system would use a standard KDF such as HKDF.

## Run the web UI

```sh
./ui.sh
```

This builds `bench` if needed, starts a local server and opens <http://127.0.0.1:8000> in your browser (if it does not open by itself, for example under WSL, open that address manually). Keep the terminal window running while you use the page; press `Ctrl+C` to stop it. The server only listens on your own computer. It needs Python 3 but no extra packages.

In the page:

1. **Enter your text** (leave it empty to use `I AM PLAIN TEXT`) and press **Encrypt**.
2. For ML-KEM-512, RSA-2048 and X25519 you see the exact encrypted packet as a large colour-coded hex block (KEM ciphertext, nonce, AES-256-GCM encrypted text, authentication tag), plus sizes and timings. You can copy each packet, and open "Keys and secrets" for the public key, shared secret and derived AES key. The secret keys stay on the server and are never sent to the browser.
3. Press **Decrypt**. Each packet is decrypted by the C++ program with the receiver's secret key, and the recovered text and the checks (KEM secret matches, GCM tag verified) are shown.
4. Only after decrypting, a **Benchmark analysis** section appears with charts for time per operation, key/ciphertext sizes and memory, a table comparing this run with the benchmark averages, and a short summary computed from your CSV data.

The analysis reads `results.csv`, `sizes.csv` and `memory.csv`, so run `./run.sh` first if they are missing (`./ui.sh` does this automatically). The page draws the charts itself, so it works offline.

Under the hood the server calls `./bench encrypt-json` and `./bench decrypt-json`, which exchange hex-encoded data as JSON. The encryption method is the same hybrid scheme as in the terminal demo, described above.

## Sample results

The checked-in CSV data contains a sample run. Times below are mean microseconds per operation; actual results depend on the machine, compiler, and library versions.

| Algorithm | Key generation | Encapsulation | Decapsulation | Public key (bytes) | Secret key (bytes) | Ciphertext (bytes) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 8.409 | 14.337 | 13.727 | 800 | 1,632 | 768 |
| RSA-2048 | 171,251.441 | 23.300 | 581.089 | 294 | 1,193 | 256 |
| X25519 | 39.840 | 77.372 | 40.191 | 32 | 32 | 32 |

## Interpreting the measurements

- RSA is used as a KEM-like comparison by encrypting a 32-byte secret with OAEP; it is not a standardized KEM.
- X25519 uses ephemeral ECDH, with the ephemeral public key treated as the ciphertext; the benchmark does not include a KDF (the demo adds a simple SHA-256 one).
- The operations are therefore useful implementation comparisons, not identical protocols or complete application-level key exchanges.
- Memory is process peak RSS, and the memory chart subtracts the baseline process's peak RSS. Treat this figure as a rough process-level comparison, not per-operation allocation.

## Help and contributions

Report problems or ask questions in the [GitHub issue tracker](https://github.com/TheGoodUser/quantum-safe-crypto/issues). Contributions are welcome: open an issue to discuss larger changes, then submit a pull request with a clear description and any relevant measurement details. Please rerun the benchmark when changing benchmark code and note the environment used for results.

The project is maintained by [TheGoodUser](https://github.com/TheGoodUser).
