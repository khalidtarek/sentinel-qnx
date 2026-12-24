#!/bin/bash
# Cross-compile llama.cpp (llama-server, llama-cli) for QNX SDP 8.0.
#   ports/llama.cpp/build.sh aarch64le|x86_64 [src]
# Needs the Linux SDP sourced: source ~/qnx800/qnxsdp-env.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
ARCH=${1:?usage: build.sh aarch64le|x86_64 [src]}
SRC=${2:-$HOME/qnx-ports/llama.cpp}
if [ -z "${QNX_HOST:-}" ]; then echo "QNX SDP not sourced: run  source ~/qnx800/qnxsdp-env.sh" >&2; exit 2; fi
# the commit this project was built and measured with (2026-12-11). LLAMA_COMMIT=master tries the newest.
LLAMA_COMMIT=${LLAMA_COMMIT:-2fff9e6bad31c9f8aaa1473424705a5ee62fd831}
if [ ! -d "$SRC" ]; then
  git init -q "$SRC"; git -C "$SRC" remote add origin https://github.com/ggml-org/llama.cpp
  git -C "$SRC" fetch -q --depth 1 origin "$LLAMA_COMMIT"; git -C "$SRC" checkout -q FETCH_HEAD
fi
echo "llama.cpp at $(git -C "$SRC" rev-parse --short HEAD)"
for p in "$ROOT"/ports/llama.cpp/patches/*.patch; do
  [ -f "$p" ] || continue
  git -C "$SRC" apply --check "$p" 2>/dev/null && git -C "$SRC" apply "$p" && echo "applied $(basename "$p")"
done
ARM=; [ "$ARCH" = aarch64le ] && ARM="-DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod+fp16"
# x86_64 (QEMU): GGML_NATIVE=OFF leaves every SIMD option off = scalar code, about 20x slower (measured 2026-12-12). Enable the AVX2 set explicitly.
[ "$ARCH" = x86_64 ] && ARM="-DGGML_SSE42=ON -DGGML_AVX=ON -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON -DGGML_BMI2=ON"
# VULKAN=1: the Vulkan backend (the Pi 5's V3D chip runs it, but about 100 times slower than the CPU: docs/gpu.md section 6). Needs
# glslc and the SPIR-V headers on the build machine; both come from Ubuntu packages that can be unpacked without root:
#   apt-get download glslc libshaderc1 spirv-headers; dpkg-deb -x <each>.deb ~/vk-tools
#   VULKAN=1 GLSLC=~/vk-tools/usr/bin/glslc VK_TOOLS=~/vk-tools ports/llama.cpp/build.sh aarch64le
VK=; SUFFIX=
if [ "${VULKAN:-0}" = 1 ]; then
  : "${GLSLC:?VULKAN=1 needs GLSLC=<path of glslc>}"; : "${VK_TOOLS:?VULKAN=1 needs VK_TOOLS=<folder the packages were unpacked into>}"
  export LD_LIBRARY_PATH="$VK_TOOLS/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
  VK="-DGGML_VULKAN=ON -DVulkan_GLSLC_EXECUTABLE=$GLSLC -DVulkan_LIBRARY=$QNX_TARGET/$ARCH/usr/lib/libvulkan.so -DVulkan_INCLUDE_DIR=$QNX_TARGET/usr/include -DSPIRV-Headers_DIR=$VK_TOOLS/usr/share/cmake/SPIRV-Headers -DCMAKE_PREFIX_PATH=$VK_TOOLS/usr"
  SUFFIX=-vk
fi
B=${BUILD:-$ROOT/build-llama$SUFFIX-$ARCH}
cmake -S "$SRC" -B "$B" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$ROOT/cmake/qnx-$ARCH.cmake" -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_SUBPROCESS=OFF $ARM \
  $VK -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_TOOLS=ON -DLLAMA_BUILD_SERVER=ON \
  `# no subprocess (the AI may not spawn: sandbox-run -S), no TLS: localhost HTTP only, and never pick up the SDP OpenSSL 3.0 (it also breaks libc++ include order)` \
  -DCMAKE_C_FLAGS="-D_QNX_SOURCE" -DCMAKE_CXX_FLAGS="-D_QNX_SOURCE" -DCMAKE_C_STANDARD_LIBRARIES=-lsocket -DCMAKE_CXX_STANDARD_LIBRARIES=-lsocket
cmake --build "$B" -j --target llama-server llama-cli llama-bench
ls -l "$B"/bin/llama-server "$B"/bin/llama-cli "$B"/bin/llama-bench
