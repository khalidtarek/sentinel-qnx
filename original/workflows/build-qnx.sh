#!/bin/bash
# Cross-build Sentinel-QNX for QNX SDP 8.0.
#   original/workflows/build-qnx.sh x86_64|aarch64le [openssl_prefix]
# openssl_prefix holds include/ and lib/libcrypto.a for that arch
# (default: $SQ_OPENSSL_QNX/<arch>, else the output of build-qnx-openssl-wsl.sh if present,
# else the qnx-ports layout in $QNX_TARGET/usr/local).
# On Linux with a Linux SDP: source ~/qnx800/qnxsdp-env.sh first.
set -euo pipefail
cd "$(dirname "$0")/../.."
ARCH=${1:?usage: build-qnx.sh x86_64|aarch64le [openssl_prefix]}
case $ARCH in x86_64|aarch64le) ;; *) echo "bad arch $ARCH" >&2; exit 2;; esac
if [ -z "${QNX_HOST:-}" ]; then echo "QNX SDP not sourced: run  source ~/qnx800/qnxsdp-env.sh" >&2; exit 2; fi
: "${QNX_HOST:?source qnxsdp-env.sh (Linux SDP) or run in WSL with the Windows SDP}"
OSSL=${2:-${SQ_OPENSSL_QNX:+$SQ_OPENSSL_QNX/$ARCH}}
WSL_OSSL=${SQ_QNX_SRC:-$HOME/qnx_tmp/qnx-src}/ossl-install/$ARCH
[ -z "$OSSL" ] && [ -f "$WSL_OSSL/lib/libcrypto.a" ] && OSSL=$WSL_OSSL
B=build-qnx-$ARCH
cmake -S . -B "$B" -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/qnx-$ARCH.cmake -DCMAKE_BUILD_TYPE=Release \
      ${OSSL:+-DSQ_OPENSSL_ROOT="$OSSL"}
cmake --build "$B" -j
secpolcompile -o "$B/secpol.bin" original/config/secpol.policy
echo "built: $B"
file "$B"/sentineld | sed 's/,.*//'
