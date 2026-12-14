#!/usr/bin/env bash
# One-time set-up on Ubuntu / Debian / WSL2 (Ubuntu).
#
#   ./setup.sh               install everything needed to build and run
#   ./setup.sh --with-latex  also install LaTeX, to rebuild the paper PDF
#
# What it does, step by step:
#   1. installs the compiler, OpenSSL headers, CMake and Python tools (apt)
#   2. downloads liboqs 0.16.0 and builds it into third_party/oqs
#   3. creates a Python environment in .venv with matplotlib (for figures)
#   4. builds build/kembench and runs its self-test
# Running it again is safe; finished steps are skipped.
set -euo pipefail

LIBOQS_VERSION="0.16.0"
cd "$(dirname "$0")"
ROOT="$PWD"
OQS_PREFIX="$ROOT/third_party/oqs"
WITH_LATEX=0
for arg in "$@"; do
    case "$arg" in
        --with-latex) WITH_LATEX=1 ;;
        -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "unknown option: $arg"; exit 2 ;;
    esac
done

chmod +x qsbench setup.sh 2>/dev/null || true  # lost when unzipped on Windows

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[1;31mSet-up stopped: %s\033[0m\n' "$*"; exit 1; }

if [ "$(uname -s)" != "Linux" ]; then
    fail "this needs Linux. On Windows, open an Ubuntu (WSL) terminal and run ./setup.sh there."
fi
if ! command -v apt-get >/dev/null; then
    fail "apt-get not found. On other distributions install g++, make, cmake, libssl-dev, git and python3 yourself, then run this script again."
fi
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
    echo "Some steps need administrator rights; enter your Ubuntu password if asked."
fi

step "1/4  Installing system packages"
PACKAGES=(build-essential cmake ninja-build git libssl-dev python3 python3-venv python3-pip util-linux)
if [ "$WITH_LATEX" = 1 ]; then
    PACKAGES+=(texlive-latex-base texlive-latex-recommended texlive-latex-extra texlive-fonts-recommended texlive-publishers)
fi
$SUDO apt-get update -q
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${PACKAGES[@]}"

step "2/4  Building liboqs $LIBOQS_VERSION (one to three minutes)"
if [ -f "$OQS_PREFIX/include/oqs/oqs.h" ] && grep -q "\"$LIBOQS_VERSION\"" "$OQS_PREFIX/include/oqs/oqsconfig.h" 2>/dev/null; then
    echo "liboqs $LIBOQS_VERSION is already installed in third_party/oqs - skipping."
else
    SRC="$ROOT/third_party/liboqs-src"
    rm -rf "$SRC"
    git clone --quiet --depth 1 --branch "$LIBOQS_VERSION" https://github.com/open-quantum-safe/liboqs.git "$SRC" \
        || fail "could not download liboqs. Check your internet connection and try again."
    # Only the ML-KEM parameter sets are built, which keeps the build short.
    # The ML-KEM code itself is the same as in a full build.
    cmake -S "$SRC" -B "$SRC/build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$OQS_PREFIX" \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" >/dev/null
    cmake --build "$SRC/build" --parallel
    cmake --install "$SRC/build" >/dev/null
    rm -rf "$SRC"
    echo "liboqs installed in third_party/oqs"
fi

step "3/4  Setting up Python (for the figures)"
if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv || fail "python3 -m venv failed (is python3-venv installed?)"
fi
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.txt
echo "Python environment ready in .venv"

step "4/4  Building and testing"
make -s OQS_PREFIX="$OQS_PREFIX"
./build/kembench selftest | tail -n 1

printf '\n\033[1;32mSet-up finished.\033[0m Next steps:\n'
cat <<'EOF'
  ./qsbench doctor     check the installation
  ./qsbench demo       encrypt and decrypt a message in the terminal
  ./qsbench run        measure (20 rounds, about 3 minutes)
  ./qsbench ui         open the browser interface
EOF
