#!/bin/sh
# Build OpenSSL 3.5.10 (the same pinned sources as the QNX build) into /opt/openssl-3.5 for host unit tests.
set -e
PREFIX=${PREFIX:-/opt/openssl-3.5}
SRC=${SRC:-$HOME/openssl-src-3.5.10}
[ -d "$SRC" ] || git clone --depth 1 -b openssl-3.5.10 https://github.com/openssl/openssl.git "$SRC"
[ "$(git -C "$SRC" rev-parse HEAD)" = "938b2b47eb2a7c2d12fd0f23aa14b560249883ca" ] || { echo "$SRC is not at the pinned 3.5.10 commit" >&2; exit 1; }
B=$(mktemp -d)
cd "$B"
"$SRC/Configure" linux-x86_64 --prefix="$PREFIX" --libdir=lib no-tests no-docs shared
make -j"$(nproc)"
mkdir -p "$PREFIX" 2>/dev/null || true
if [ -w "$PREFIX" ]; then make install_sw; else sudo make install_sw; fi      # sudo only for a system prefix such as /opt
LD_LIBRARY_PATH="$PREFIX/lib" "$PREFIX/bin/openssl" list -kem-algorithms | grep -i ml-kem-768
