#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <IOKit/IOKitLib.h>
#import <unistd.h>
#import "ProbeLog.h"
#import "Probes.h"

static NSUInteger CountServices(NSString *name) {
    CFMutableDictionaryRef matching = IOServiceMatching(name.UTF8String);
    if (!matching) return 0;
    io_iterator_t iter = 0;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iter);
    if (kr != KERN_SUCCESS || !iter) return 0;
    NSUInteger count = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(iter))) {
        if (count < 3) {
            io_name_t cls;
            if (IOObjectGetClass(svc, cls) == KERN_SUCCESS) {
                [[ProbeLog shared] log:@"  service %@[%lu] class=%s", name, (unsigned long)count, cls];
            }
        }
        count++;
        IOObjectRelease(svc);
    }
    IOObjectRelease(iter);
    return count;
}

void ProbeEnv(void) {
    UIDevice *dev = [UIDevice currentDevice];
    [[ProbeLog shared] log:@"device=%@ system=%@ %@", dev.model, dev.systemName, dev.systemVersion];
    [[ProbeLog shared] log:@"process=%@ pid=%d uid=%d gid=%d",
        NSProcessInfo.processInfo.processName, getpid(), getuid(), getgid()];
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    [[ProbeLog shared] log:@"documents=%@", dirs.firstObject ?: @"?"];
    [[ProbeLog shared] log:@"IOSurfaceRoot services=%lu", (unsigned long)CountServices(@"IOSurfaceRoot")];
    [[ProbeLog shared] log:@"AGXAccelerator services=%lu", (unsigned long)CountServices(@"AGXAccelerator")];
    [[ProbeLog shared] log:@"AppleAVE2Driver services=%lu", (unsigned long)CountServices(@"AppleAVE2Driver")];
    [[ProbeLog shared] log:@"AppleAVE2 services=%lu", (unsigned long)CountServices(@"AppleAVE2")];
    [[ProbeLog shared] log:@"AppleM2ScalerCSCDriver services=%lu", (unsigned long)CountServices(@"AppleM2ScalerCSCDriver")];
}
