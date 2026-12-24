#!/bin/sh
# Host E2E (Linux/WSL): build, unit tests, then E1-E5 against the real daemons.
#   original/workflows/e2e-host.sh [--keep]
# Env: BUILD (default build), SQ_OPENSSL_ROOT (default /opt/openssl-3.5, else ~/openssl-3.5)
set -eu
cd "$(dirname "$0")/../.."
BUILD=${BUILD:-build}
if [ -z "${SQ_OPENSSL_ROOT:-}" ]; then
  SQ_OPENSSL_ROOT=/opt/openssl-3.5
  [ -f "$SQ_OPENSSL_ROOT/include/openssl/opensslv.h" ] || SQ_OPENSSL_ROOT=$HOME/openssl-3.5
fi
cmake -B "$BUILD" -DCMAKE_BUILD_TYPE=Debug -DSQ_OPENSSL_ROOT="$SQ_OPENSSL_ROOT" >/dev/null
cmake --build "$BUILD" -j
ctest --test-dir "$BUILD" --output-on-failure
python3 original/tests/test_prompt_sync.py        # the benchmark must measure the prompt the advisor really sends
python3 -m unittest discover -s original/sim/tests
python3 -m unittest discover -s original/tests/http
python3 original/workflows/e2e_host.py --build "$BUILD" "$@"
exec python3 original/workflows/e2e_pqc.py --build "$BUILD" "$@"
