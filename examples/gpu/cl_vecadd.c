/* OpenCL on the Raspberry Pi 5's V3D graphics chip (QNX 8.0, Mesa "rusticl"): c[i] = a[i] + b[i] on the GPU, checked on the CPU.
 * The kernel is compiled by the driver at run time, so no shader compiler is needed on the host.
 *   examples/gpu/build.sh                      -> build-gpu/cl_vecadd (aarch64le)
 *   run on the Pi as root, or as a user in group 36:  ./cl_vecadd [n]      (see docs/gpu.md) */
#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CK(x) do { cl_int e_ = (x); if (e_ != CL_SUCCESS) { fprintf(stderr, "%s:%d: %s = %d\n", __FILE__, __LINE__, #x, e_); return 1; } } while (0)

static const char *SRC = "__kernel void vecadd(__global const float *a, __global const float *b, __global float *c) {"
                         "  size_t i = get_global_id(0); c[i] = a[i] + b[i]; }";

int main(int argc, char **argv) {
    size_t n = argc > 1 ? (size_t)atol(argv[1]) : 1u << 20;
    cl_platform_id plat; cl_uint np = 0; CK(clGetPlatformIDs(1, &plat, &np));
    if (!np) { fprintf(stderr, "no OpenCL platform\n"); return 1; }
    cl_device_id dev; cl_uint nd = 0; CK(clGetDeviceIDs(plat, CL_DEVICE_TYPE_GPU, 1, &dev, &nd));
    char name[128] = ""; CK(clGetDeviceInfo(dev, CL_DEVICE_NAME, sizeof name, name, NULL));
    printf("device: %s\n", name);
    cl_int e; cl_context ctx = clCreateContext(NULL, 1, &dev, NULL, NULL, &e); CK(e);
    cl_command_queue q = clCreateCommandQueue(ctx, dev, 0, &e); CK(e);
    cl_program prog = clCreateProgramWithSource(ctx, 1, &SRC, NULL, &e); CK(e);
    if (clBuildProgram(prog, 1, &dev, NULL, NULL, NULL) != CL_SUCCESS) {
        char log[2048] = ""; clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG, sizeof log, log, NULL); fprintf(stderr, "build failed:\n%s\n", log); return 1; }
    cl_kernel k = clCreateKernel(prog, "vecadd", &e); CK(e);
    float *a = malloc(n * 4), *b = malloc(n * 4), *c = malloc(n * 4);
    for (size_t i = 0; i < n; i++) { a[i] = (float)i; b[i] = 2.0f * (float)i; }
    cl_mem da = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, n * 4, a, &e); CK(e);
    cl_mem db = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, n * 4, b, &e); CK(e);
    cl_mem dc = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, n * 4, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof da, &da)); CK(clSetKernelArg(k, 1, sizeof db, &db)); CK(clSetKernelArg(k, 2, sizeof dc, &dc));
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &n, NULL, 0, NULL, NULL)); CK(clFinish(q));
    CK(clEnqueueReadBuffer(q, dc, CL_TRUE, 0, n * 4, c, 0, NULL, NULL));
    clock_gettime(CLOCK_MONOTONIC, &t1);
    size_t bad = 0; for (size_t i = 0; i < n; i++) if (c[i] != 3.0f * (float)i) bad++;
    printf("%zu elements added on the GPU in %.1f ms, %zu wrong\n", n, (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6, bad);
    return bad != 0;
}
