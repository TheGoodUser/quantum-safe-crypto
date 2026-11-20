#!/bin/bash
set -e
g++ -O2 -std=c++17 bench.cpp -I$HOME/oqs/include -L$HOME/oqs/lib -loqs -lssl -lcrypto \
    -Wl,-rpath,$HOME/oqs/lib -o bench
for a in baseline kyber rsa x25519; do ./bench $a; done > raw.txt
echo "algorithm,operation,iterations,mean_us,median_us,p95_us,stddev_us" > results.csv
grep '^T,' raw.txt | cut -d, -f2- >> results.csv
echo "algorithm,public_key_bytes,secret_key_bytes,ciphertext_bytes,shared_secret_bytes" > sizes.csv
grep '^S,' raw.txt | cut -d, -f2- >> sizes.csv
echo "algorithm,peak_rss_kb" > memory.csv
grep '^M,' raw.txt | cut -d, -f2- >> memory.csv
echo "--- results.csv ---"; column -s, -t results.csv
echo "--- sizes.csv ---";   column -s, -t sizes.csv
echo "--- memory.csv ---";  column -s, -t memory.csv
echo
echo "Tip: run ./demo.sh for the visual encrypt/decrypt walkthrough."
