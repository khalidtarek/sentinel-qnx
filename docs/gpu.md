# The GPU on the Raspberry Pi 5 under QNX 8.0

The Pi 5's graphics chip (Broadcom **V3D 7.1.10.2**, one compute unit) is usable from programs on this image, and the project keeps
it that way for any application that wants it: drawing (EGL, OpenGL ES), compute (OpenCL, Vulkan), displays (`screen`). Our own
services do not use it; the language models run on the CPU because the GPU is far slower for them (section 6).

Everything in this page was seen on the board (2026-12-21/22); "not tested" is written where it is not.

## 1. What is in the image, and why it stays

| Part | Where it comes from | What it does |
|---|---|---|
| `drm-rpi5` (started with `-u 36:36`) | the BSP's `drm-rpi5` in the kernel image, built by `qnx-reuse/pi-image/make-latest-ifs.sh` from QNX's own build file | the display and render driver: `/dev/dri/card0`, `card1`, `renderD128` |
| `screen`, `fullscreen-winmgr` | QNX's graphics service, started with `/usr/share/screen/graphics-rpi5-hdmi1.conf` | EGL, OpenGL ES, windows on HDMI |
| `graphics-rpi5-hdmi1.conf` | package `qnx-screen-rpi` | names the user-space drivers: `egl-dlls`, `glesv2-dlls`, `gpu-dlls`, `cl-dlls = v3d_opencl.so`, `vk-icds = broadcom_icd.json` |
| `libvulkan.so.1`, `vulkaninfo` | package `qnx-vulkan` | the Vulkan loader; the driver is `vulkan_broadcom.so` (Mesa V3DV 25.1.9, Vulkan 1.3) from `qnx-screen-rpi` |
| `libOpenCL.so.1`, `v3d_opencl.so`, `clinfo` | image userland; the driver is Mesa "rusticl" (OpenCL 3.0) | OpenCL on the V3D |
| `libEGL`, `libGLESv2`, `v3d_dri.so`, demos (`gles2-gears`, `vkcube`) | `qnx-gles`, `qnx-screen-rpi`, `qnx-screen-demos` | graphics |

None of this is removed or switched off: `start-vehicle.sh` only stops `qconn`, `vncserv` and `mdnsd`, and the image builders take QNX's
kernel image and package set as they are (`qnx-reuse/pi-image/verified-packages.txt` lists `qnx-gles`, `qnx-vulkan`,
`qnx-screen-rpi`). The board check `original/workflows/target-check.sh` has a row, "GPU stack kept", that fails if the driver is not
running, the render node is missing or one of the loaders or V3D drivers is gone, so a later change to an image cannot lose it unnoticed.
The BSP (`~/bsp-rpi5`) is not changed by this project; its `drm-rpi5` and the device tree of the firmware set are used as delivered.

## 2. Who may use it

`/dev/dri/*` is `crw-rw---- 36:36`. A program needs **group 36**: run it as root, or with `sandbox-run -u <uid> -g 36 -- <program>`, or put
the user's primary group at 36. Tested: root works; uid 1150 with group 36 works (Vulkan and OpenCL); the same uid with the service group
1100 fails with "Opening /dev/dri/renderD128 failed: Permission denied".

The vehicle's security policy (`original/config/secpol.policy`) has no type for a GPU program. A root program started in an existing type
ran OpenCL fine (tested in `sq_intcheck_t`). An unprivileged program in its own type needs the usual rules (`setuid`, `setgid:36`,
`nonroot`); what the GPU drivers additionally need in a type was **not tested**. If a program is refused, `secpolmonitor -p` names the path.
Note that anything that uses the GPU shares the chip with `screen`.

## 3. Build and run the examples

```bash
examples/gpu/build.sh            # needs the Linux SDP sourced; writes build-gpu/aarch64le/{cl_vecadd,vk_info}
scp build-gpu/aarch64le/{cl_vecadd,vk_info} root@10.0.0.2:/tmp/
ssh root@10.0.0.2 'export LD_LIBRARY_PATH=/usr/lib:/proc/boot:/system/lib; cd /tmp; ./vk_info; ./cl_vecadd 1048576'
```

Seen on the board: `vk_info` prints `V3D 7.1.10.2 (Vulkan 1.3.311)`, compute shared memory 16384 bytes, 256 invocations per workgroup,
and creates a device on the compute queue; `cl_vecadd 1048576` adds a million floats on the GPU in about 25 ms, 0 wrong.

* `examples/gpu/cl_vecadd.c`: OpenCL. The kernel is compiled by the driver at run time, so the host needs no shader compiler.
  Compile with `-lOpenCL` (headers: `$QNX_TARGET/usr/include/CL`).
* `examples/gpu/vk_info.c`: Vulkan loader, device, limits, compute queue. Compile with `-lvulkan` (headers in `$QNX_TARGET/usr/include/vulkan`).
  A real compute shader needs SPIR-V: compile GLSL with `glslc` on the build machine (not in the SDP; the Ubuntu package `glslc` plus
  `libshaderc1` work when unpacked without root) and load the `.spv` at run time.
* Graphics: `gles2-gears`, `gles3-gears`, `vkcube` are on the board; `egl-configs` lists what EGL offers. Windows go through `screen`
  (QNX's own API: `/usr/include/screen/screen.h`, library `-lscreen`); not tested by this project.

## 4. What the chip can and cannot do

One compute unit; 16 KB of shared memory per workgroup; subgroup size 16; no 16-bit or 8-bit float or integer arithmetic in shaders
(`shaderFloat16`, `shaderInt8`, `shaderInt16` false); no integer dot product; no matrix cores; unified memory (14.75 GiB visible to OpenCL).
`maxStorageBufferRange` 1 GiB. 16-bit storage access is supported. A program written for a desktop GPU may therefore need smaller tiles
and `float` arithmetic.

## 5. Checking it

`vulkaninfo --summary`, `clinfo`, `ls -l /dev/dri`, `pidin -F "%a %N" | grep -E "drm-rpi5|screen"` on the board, and the "GPU stack kept" row of
`target-check.sh`.

## 6. llama.cpp on the GPU (tried; not used)

The Vulkan backend of llama.cpp builds for QNX and finds the chip, but stopped with "Shared memory size too small for matrix multiplication".
Cause: the backend checks **every** quantisation type in a loop and throws for the whole device if the smallest matrix tile does not fit
for any; for `IQ2_S` the lookup table (8 KB) plus the tile (8.4 KB) is 16,640 bytes, over the chip's 16,384. Our models are Q4_0 and Q8_0.
`ports/llama.cpp/patches/0002-vulkan-small-shared-memory.patch` marks such a type as CPU-only instead of throwing; with it the models load
and run on the V3D. Measured: the 33 M-parameter embedding model 8.9 tokens/s on the GPU against 1,624 on the four CPU cores;
Gemma E2B (Q4_0, all layers) 0.07 tokens/s prompt processing against about 5 on the CPU. So the shipped `llama-server` is the CPU build.
To build the Vulkan variant anyway: `VULKAN=1 GLSLC=<glslc> VK_TOOLS=<unpacked packages> ports/llama.cpp/build.sh aarch64le`
(comments in the script); output in `build-llama-vk-aarch64le/`. Details: [findings.md](findings.md).
