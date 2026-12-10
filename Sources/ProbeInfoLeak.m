#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <mach/task_info.h>
#import <IOKit/IOKitLib.h>
#import <string.h>
#import "ProbeLog.h"
#import "Probes.h"

static BOOL IsKernelPointer(uint64_t v) {
    // Kernel VA ranges seen on iOS 27: 0xfffffff0..., 0xfffffe..., zone map 0xffffffdc...
    return (v >= 0xfffffe0000000000ULL) || ((v & 0xfffffff000000000ULL) == 0xfffffff000000000ULL);
}

static void ScanBytes(const char *tag, const uint8_t *p, size_t n) {
    int hits = 0;
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint64_t v = 0;
        memcpy(&v, p + i, 8);
        if (IsKernelPointer(v)) {
            [[ProbeLog shared] log:@"LEAK %s off=0x%zx val=0x%llx", tag, i, (unsigned long long)v];
            if (++hits >= 8) break;
        }
    }
}

static void ScanCF(CFTypeRef obj, int depth);

static void DictApplier(const void *key, const void *value, void *ctx) {
    ScanCF((CFTypeRef)key, 0);
    ScanCF((CFTypeRef)value, 0);
}

static void ScanCF(CFTypeRef obj, int depth) {
    if (!obj || depth > 5) return;
    CFTypeID t = CFGetTypeID(obj);
    if (t == CFNumberGetTypeID()) {
        int64_t v = 0;
        if (CFNumberGetValue((CFNumberRef)obj, kCFNumberSInt64Type, &v) && IsKernelPointer((uint64_t)v)) {
            [[ProbeLog shared] log:@"LEAK CFNumber val=0x%llx", (unsigned long long)v];
        }
    } else if (t == CFDictionaryGetTypeID()) {
        CFDictionaryApplyFunction((CFDictionaryRef)obj, DictApplier, NULL);
    } else if (t == CFArrayGetTypeID()) {
        CFArrayRef arr = (CFArrayRef)obj;
        CFIndex n = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < n && i < 256; i++) ScanCF(CFArrayGetValueAtIndex(arr, i), depth + 1);
    }
}

void ProbeInfoLeak(void) {
    [[ProbeLog shared] log:@"infoleak: sysctl/task_info/IORegistry scan"];

    size_t size = 0;
    if (sysctlbyname("kern.proc.all", NULL, &size, NULL, 0) == 0 && size > 0 && size < (1 << 22)) {
        void *buf = malloc(size);
        if (buf && sysctlbyname("kern.proc.all", buf, &size, NULL, 0) == 0) {
            ScanBytes("kern.proc.all", buf, size);
        }
        free(buf);
    } else {
        [[ProbeLog shared] log:@"infoleak: kern.proc.all unavailable"];
    }

    task_dyld_info_data_t dyld;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyld, &count) == KERN_SUCCESS) {
        ScanBytes("TASK_DYLD_INFO", (const uint8_t *)&dyld, sizeof(dyld));
    }

    task_vm_info_data_t vm;
    count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count) == KERN_SUCCESS) {
        ScanBytes("TASK_VM_INFO", (const uint8_t *)&vm, sizeof(vm));
    }

    for (mach_port_t p = 1; p < 4096; p++) {
        natural_t type = 0;
        mach_vm_address_t addr = 0;
        if (mach_port_kobject(mach_task_self(), p, &type, &addr) == KERN_SUCCESS && addr) {
            if (IsKernelPointer(addr)) {
                [[ProbeLog shared] log:@"LEAK mach_port_kobject port=0x%x type=%u addr=0x%llx",
                    p, (unsigned)type, (unsigned long long)addr];
            }
        }
    }

    io_registry_entry_t root = IORegistryGetRootEntry(kIOMainPortDefault);
    if (root) {
        CFMutableDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(root, &props, NULL, 0) == KERN_SUCCESS && props) {
            ScanCF(props, 0);
            CFRelease(props);
        }
        IOObjectRelease(root);
    }

    [[ProbeLog shared] log:@"infoleak: done"];
}

