/* Vulkan on the Raspberry Pi 5's V3D graphics chip (QNX 8.0, Mesa V3DV): list the devices and the limits that decide what a
 * compute workload can do. It creates a device and a compute queue but runs no shader: a first check that an application
 * (any user in group 36) can use the GPU through the loader.
 *   examples/gpu/build.sh   ->  build-gpu/vk_info     run on the Pi:  ./vk_info */
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    VkApplicationInfo ai = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "vk_info", .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &ai };
    VkInstance inst; VkResult r = vkCreateInstance(&ici, NULL, &inst);
    if (r != VK_SUCCESS) { fprintf(stderr, "vkCreateInstance failed: %d\n", r); return 1; }
    uint32_t n = 0; vkEnumeratePhysicalDevices(inst, &n, NULL);
    if (!n) { fprintf(stderr, "no Vulkan device (is the user in group 36? see docs/gpu.md)\n"); return 1; }
    VkPhysicalDevice *d = malloc(n * sizeof *d); vkEnumeratePhysicalDevices(inst, &n, d);
    for (uint32_t i = 0; i < n; i++) {
        VkPhysicalDeviceProperties p; vkGetPhysicalDeviceProperties(d[i], &p);
        printf("device %u: %s (Vulkan %u.%u.%u, driver %u)\n", i, p.deviceName, VK_VERSION_MAJOR(p.apiVersion), VK_VERSION_MINOR(p.apiVersion), VK_VERSION_PATCH(p.apiVersion), p.driverVersion);
        printf("  compute shared memory %u bytes, workgroup invocations %u, storage buffer range %u\n",
               p.limits.maxComputeSharedMemorySize, p.limits.maxComputeWorkGroupInvocations, p.limits.maxStorageBufferRange);
        uint32_t nq = 0; vkGetPhysicalDeviceQueueFamilyProperties(d[i], &nq, NULL);
        VkQueueFamilyProperties *qf = malloc(nq * sizeof *qf); vkGetPhysicalDeviceQueueFamilyProperties(d[i], &nq, qf);
        for (uint32_t q = 0; q < nq; q++) if (qf[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
            float prio = 1.0f; VkDeviceQueueCreateInfo qi = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = q, .queueCount = 1, .pQueuePriorities = &prio };
            VkDeviceCreateInfo di = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qi };
            VkDevice dev; r = vkCreateDevice(d[i], &di, NULL, &dev);
            printf("  compute queue family %u: device creation %s\n", q, r == VK_SUCCESS ? "ok" : "FAILED");
            if (r == VK_SUCCESS) vkDestroyDevice(dev, NULL);
            break;
        }
        free(qf);
    }
    free(d); vkDestroyInstance(inst, NULL);
    return 0;
}
