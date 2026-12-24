# ports/: open-source software we build for QNX

## llama.cpp (`llama-server`, `llama-cli`, `llama-bench`)

| | |
|---|---|
| Source | [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp), pinned commit `2fff9e6bad31c9f8aaa1473424705a5ee62fd831` |
| Adaptations | `patches/`: one include for `PATH_MAX` on QNX; and an optional patch for the Vulkan backend on the Pi 5's small graphics chip (`VULKAN=1`, [docs/gpu.md](../docs/gpu.md)). Toolchain files in `cmake/`. Build settings in `build.sh`: static libraries, no OpenMP, no curl, no TLS, **no subprocess support** (the model may not start programs), `libsocket`, `_QNX_SOURCE` |
| Verified | QEMU x86_64 and Raspberry Pi 5 (aarch64) |
| Write-up | [docs/llama-cpp-on-qnx.md](../docs/llama-cpp-on-qnx.md) |

**This is not the first port of llama.cpp to QNX**, and we do not claim it is: see the community port
[xtang2010/llama.cpp-qnx](https://github.com/xtang2010/llama.cpp-qnx) and the work proposed to
[qnx-ports](https://github.com/qnx-ports) listed in [docs/provenance.md](../docs/provenance.md). Ours is a minimal build
of upstream with a one-line patch (plus the optional GPU one).

`docker/` holds notes on the QNX ports build container. Other third-party code used unchanged is in `third_party/`.
