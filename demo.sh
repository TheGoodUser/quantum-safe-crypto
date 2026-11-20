#!/bin/bash
# Visual encrypt/decrypt walkthrough for ML-KEM-512, RSA-2048 and X25519.
# Usage:
#   ./demo.sh                      # asks for text (Enter = "I AM PLAIN TEXT")
#   ./demo.sh "my secret text"     # use this text, no prompt
#   ./demo.sh --pause              # stop after each algorithm (good for presenting)
#   ./demo.sh --no-color "text"    # plain output (e.g. to save in a file)
set -e
cd "$(dirname "$0")"
if [ ! -x bench ] || [ bench.cpp -nt bench ]; then
    echo "Building bench ..."
    g++ -O2 -std=c++17 bench.cpp -I$HOME/oqs/include -L$HOME/oqs/lib -loqs -lssl -lcrypto \
        -Wl,-rpath,$HOME/oqs/lib -o bench
fi
./bench demo "$@"
