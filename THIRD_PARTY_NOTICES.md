# Third-party software and models

Sentinel-QNX itself is MIT licensed ([LICENSE](LICENSE)).

## In this repository

| Component | Where | Licence |
|---|---|---|
| cJSON, by Dave Gamble and contributors | `third_party/cjson/` | MIT (see the file headers and `third_party/cjson/LICENSE`) |

`original/workflows/llm-bench.py` follows the measurement protocol of [wici-ai/inferssd](https://github.com/wici-ai/inferssd) (Apache-2.0); no code of theirs is included.

## Used to build, not included

| Component | Source | Licence | How it is used |
|---|---|---|---|
| OpenSSL 3.5.10 | [openssl/openssl](https://github.com/openssl/openssl) | Apache-2.0 | `libcrypto` linked statically into the binaries; `libssl` too, in the dashboard (HTTPS) |
| OpenSSL QNX build targets | [qnx-ports/openssl](https://github.com/qnx-ports/openssl) | Apache-2.0 | `qnx-reuse/openssl/50-qnx.conf`, copied unchanged |
| llama.cpp | [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) | MIT | built as `llama-server`, with a one-line patch (and an optional Vulkan one) in `ports/llama.cpp/patches/` |
| `glslc` / `libshaderc`, SPIR-V headers (Ubuntu packages) | [google/shaderc](https://github.com/google/shaderc), [KhronosGroup/SPIRV-Headers](https://github.com/KhronosGroup/SPIRV-Headers) | Apache-2.0 | only to compile llama.cpp's Vulkan shaders on the build machine (`VULKAN=1`); not in the repository, not on the vehicle |
| QNX SDP 8.0, BSP and quickstart images | QNX | QNX licence, not redistributable here | toolchain and operating system |

Anyone distributing built binaries must include the OpenSSL and llama.cpp licence texts.

## Models (downloaded separately, never committed)

| Model | Publisher | Licence |
|---|---|---|
| Gemma 4 E2B and E4B | Google | Apache 2.0 |
| Qwen3-4B, Qwen3-30B-A3B | Alibaba (30B quantisation by ByteShape) | Apache 2.0 |
| Llama 3.2 1B and 3B | Meta | Llama 3.2 Community License ("Built with Llama"; acceptable use policy) |
| Foundation-sec-1.1-8B | Cisco (fdtn-ai) | Cisco's own terms: read its notice before any use beyond evaluation |
| bge-small-en-v1.5 | BAAI | MIT |

Check each licence at its source before relying on this table.
