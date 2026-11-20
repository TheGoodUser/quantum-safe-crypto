#!/bin/bash
# Start the browser UI (http://127.0.0.1:8000).
# Builds ./bench if needed and creates the benchmark CSVs if they are missing.
set -e
cd "$(dirname "$0")"
if [ ! -x bench ] || [ bench.cpp -nt bench ]; then
    echo "Building bench ..."
    g++ -O2 -std=c++17 bench.cpp -I$HOME/oqs/include -L$HOME/oqs/lib -loqs -lssl -lcrypto \
        -Wl,-rpath,$HOME/oqs/lib -o bench
fi
if [ ! -f results.csv ] || [ ! -f sizes.csv ] || [ ! -f memory.csv ]; then
    echo "Benchmark CSV files not found - running ./run.sh once ..."
    ./run.sh
fi
python3 app.py
