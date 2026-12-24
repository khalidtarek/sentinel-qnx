#!/bin/bash
# Cross-compile the GPU examples for the Raspberry Pi 5 (aarch64le) with the Linux SDP.   examples/gpu/build.sh [aarch64le|x86_64]
set -euo pipefail
source "${SQ_SDP_ENV:-$HOME/qnx800/qnxsdp-env.sh}" >/dev/null; unset NAME
A=${1:-aarch64le}; case $A in aarch64le) V=gcc_ntoaarch64le ;; x86_64) V=gcc_ntox86_64 ;; *) echo "aarch64le or x86_64" >&2; exit 2 ;; esac
H=$(cd "$(dirname "$0")" && pwd); O=$H/../../build-gpu/$A; mkdir -p "$O"
qcc -V$V -Wall -Wextra -O2 -o "$O/cl_vecadd" "$H/cl_vecadd.c" -lOpenCL
qcc -V$V -Wall -Wextra -O2 -o "$O/vk_info" "$H/vk_info.c" -lvulkan
ls -l "$O/cl_vecadd" "$O/vk_info"
