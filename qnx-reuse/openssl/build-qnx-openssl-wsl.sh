#!/bin/bash
# Build static libcrypto 3.5.10 for QNX with the Linux SDP (source ~/qnx800/qnxsdp-env.sh first). This is the route the
# project uses: official OpenSSL sources, pinned by commit, plus the QNX build targets of the qnx-ports port
# (qnx-reuse/openssl/50-qnx.conf). It leaves the SDP untouched; original/workflows/build-qnx.sh finds the result.
# $1 = aarch64le | x86_64
# Sources, build tree and output live in $SQ_QNX_SRC (default $HOME/qnx_tmp/qnx-src).
set -e
SQ_QNX_SRC=${SQ_QNX_SRC:-$HOME/qnx_tmp/qnx-src}
A=$1; : "${QNX_HOST:?source ~/qnx800/qnxsdp-env.sh first}"
[ "$A" = aarch64le ] && A=aarch64
case $A in aarch64) CC="qcc -Vgcc_ntoaarch64le"; AR=ntoaarch64-ar; RL=ntoaarch64-ranlib; CPU=aarch64le;;
           x86_64)  CC="qcc -Vgcc_ntox86_64"; AR=ntox86_64-ar; RL=ntox86_64-ranlib; CPU=x86_64;; esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VER=$(cat "$ROOT/qnx-reuse/openssl/VERSION"); PIN=938b2b47eb2a7c2d12fd0f23aa14b560249883ca
SRC=$SQ_QNX_SRC/openssl-$VER
[ -d "$SRC" ] || git clone -q --depth 1 -b openssl-$VER https://github.com/openssl/openssl.git "$SRC"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$PIN" ] || { echo "$SRC is not at the pinned commit $PIN" >&2; exit 1; }
B=$SQ_QNX_SRC/ossl-$A
OUT=$SQ_QNX_SRC/ossl-install/$CPU
rm -rf $B; mkdir -p $B; cd $SRC; git ls-files -z | (cd $SRC && tar --null -T - -cf -) | (cd $B && tar xf -)
cd $B
cp "$ROOT/qnx-reuse/openssl/50-qnx.conf" Configurations/
EXTRA=; [ "$A" = x86_64 ] && EXTRA=no-asm   # x86_64 perlasm objects were missing symbols at link time
./Configure qnx-$A $EXTRA no-async no-shared no-tests no-docs no-apps no-makedepend no-engine no-dso no-module \
   CC="$CC" AR=$AR RANLIB=$RL --prefix=/usr/local
make -j"${JOBS:-$(nproc)}" build_generated >/dev/null
make -j"${JOBS:-$(nproc)}" libcrypto.a libssl.a >/dev/null      # libssl: the dashboard's TLS
mkdir -p $OUT/lib $OUT/include
cp libcrypto.a libssl.a $OUT/lib/
cp -r include/openssl $OUT/include/
ls -l $OUT/lib/libcrypto.a
