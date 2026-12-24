# llama.cpp on QNX SDP 8.0: a working build and what broke

A guide from the Sentinel-QNX project. It builds `llama-server`, `llama-cli` and `llama-bench` for QNX 8.0 on x86_64 (QEMU) and aarch64le (Raspberry Pi 5) from upstream llama.cpp, with one small patch (and a second, optional one for the Vulkan backend).

## Build

```bash
source ~/qnx800/qnxsdp-env.sh
unset NAME                          # only on WSL: it exports NAME=<hostname>, which confuses QNX makefiles
git clone https://github.com/ggml-org/llama.cpp ~/qnx-ports/llama.cpp
ports/llama.cpp/build.sh x86_64     # or aarch64le
```

`ports/llama.cpp/build.sh` applies `ports/llama.cpp/patches/` and configures CMake with the toolchain files in `cmake/`. The flags that matter:

| Flag | Why |
|---|---|
| `-D_QNX_SOURCE` (C and C++) | exposes the POSIX and QNX declarations llama.cpp expects |
| `-DCMAKE_C_STANDARD_LIBRARIES=-lsocket` (and CXX) | sockets are a separate library on QNX |
| `-DGGML_OPENMP=OFF`, `-DBUILD_SHARED_LIBS=OFF` | static server binary, plain threads |
| `-DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF` | the server only listens on localhost; this also keeps the SDP's OpenSSL out |
| `-DLLAMA_SUBPROCESS=OFF` | our server runs with spawn denied |
| x86_64: `-DGGML_SSE42=ON -DGGML_AVX=ON -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON -DGGML_BMI2=ON` | see below |
| aarch64le: `-DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod+fp16` | the Pi 5's Cortex-A76 |

## The patches

* `patches/0001-qnx-path-max.patch`: `common/download.cpp` includes `<sys/syslimits.h>` for `PATH_MAX`; QNX has it in `<limits.h>`. The only one the CPU build needs.
* `patches/0002-vulkan-small-shared-memory.patch` (only matters with `VULKAN=1`): the Vulkan backend threw for the whole device when the
  smallest matrix tile did not fit the shared memory for *any* quantisation type, and on the Pi 5's V3D chip (16 KB) one type nobody
  uses (`IQ2_S`) does not fit. The patch leaves that type to the CPU. With it the models run on the GPU under QNX, about 100 times
  slower than on the CPU, so the shipped `llama-server` is the CPU build. Build: `VULKAN=1 GLSLC=... VK_TOOLS=... ports/llama.cpp/build.sh aarch64le`;
  figures and the rest of the GPU: [gpu.md](gpu.md) section 6.

## What cost us time

1. **`GGML_NATIVE=OFF` means scalar code.** Cross-compiling needs `NATIVE=OFF`, and that leaves every SIMD option off. The first QNX x86_64 build read prompts at 5.8 tokens/s; with AVX2 switched on explicitly the same model on the same machine read them at 116 tokens/s.
2. **`--no-mmap` is gone.** This version uses `--load-mode` / `-lm`: `-lm none` reads the model into memory, `-lm mmap` maps it.
3. **Auto-fit can refuse a model that fits.** With the default `-fit on`, an 8B model in an 8 GB VM aborted with "unable to fit model into system memory". `-fit off -np 1` (one request slot, which is all a single client needs) loaded it.
4. **Reasoning models answer with nothing.** Gemma 4 thinks by default and spends the whole `max_tokens` budget before writing an answer. Send `"chat_template_kwargs": {"enable_thinking": false}` with each request.
5. **SIGTERM waits for the load.** A server that is still reading a multi-gigabyte model does not exit until the load ends, so a restart can find the port still taken. Wait for the old process, and force it if needed.
6. **CPU masks need a cluster.** `ThreadCtl` runmasks for several CPUs return `EINVAL` unless the boot image defines that cluster (`startup -c name:mask`). Single CPUs are always allowed.
7. **Killing a wrapper is not killing the server** if your launcher spawns it as a child: forward signals, and do not `SIGKILL` the parent.

## Measured

QNX 8.0 x86_64 under QEMU/KVM on a laptop, 4 threads, about 900 prompt tokens. These are not Raspberry Pi numbers.

| Model (Q4) | prefill tok/s | decode tok/s | first word, cold |
|---|---|---|---|
| Llama 3.2 1B | 116 | 22.7 | 6.5 s |
| Gemma 4 E2B | 157 | 13.9 | 8.4 s |
| Llama 3.2 3B | 44 | 8.4 | 22.6 s |
| Qwen3-4B | 31 | 6.3 | 39 s |

Raspberry Pi 5 (Cortex-A76, 3 threads, model on NVMe), same build:

| Model | prefill tok/s | decode tok/s | first word, cold |
|---|---|---|---|
| Gemma 4 E2B (Q4_0) | 103 | 4.9 | 10 s |
| Gemma 4 E4B (Q4_0) | 35 | 2.7 | 30 s |
| Foundation-sec 8B (Q4_K_M) | 5.5 | 1.6 | 133 s |

Full tables: [benchmarks.md](benchmarks.md), [kpis.md](kpis.md). Method: [models.md](models.md).

## Running it safely

We start the server under `sandbox-run`: an unprivileged uid, spawn and fork denied, an address-space limit, a low priority, listening on 127.0.0.1 only, and only after the model file matches a pinned SHA-256.
