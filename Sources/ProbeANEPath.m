// ProbeANEPath.m
//
// The app sandbox profile is authoritative, not our guesses. `ipsw sb dec` on
// the 27.0.1 kernelcache, profile "container", lists exactly which user-client
// classes an app may open, and two of them live in com.apple.driver.AppleH11ANEInterface:
//
//     H11ANEInDirectPathClient
//     H1xANELoadBalancerDirectPathClient
//
// That kext is also the single largest diff between 27.0.1 and 27.3: +849
// strings, 54 validation, 34 lifecycle, all around shared-memory message
// parsing ("Shared memory message too small for command header: offset:0x%llx
// size:0x%llx", "Invalid offset[0x%llx] and size[0x%llx] for endpoint[%ld]
// bufferSize[0x%zx]. Out of bounds message").
//
// The class logs every external method call itself:
//   "H11ANEInDirectPathClient(%p): External Method Call with selector %u
//    result %u [Client: %s, PID: %d]"
// so a successful open is independently confirmable in the log.
//
// Phase 1 only opens. No selector is called, nothing is written, nothing can
// fault: the whole point is to find the (service, open type) pair that
// instantiates that class.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import "ProbeLog.h"
#import "Probes.h"

void ProbeANEPath(void) {
    const char *services[] = { "H11ANEIn", "H11ANE", "H11ANE0", "H11ANE1", "H11ANE2", "H11ANE3" };
    int found = 0, opened = 0;

    for (size_t s = 0; s < sizeof(services) / sizeof(services[0]); s++) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(services[s]));
        if (!svc) {
            [[ProbeLog shared] log:@"anepath: %-10s absent", services[s]];
            continue;
        }
        found++;

        for (uint32_t type = 0; type < 16; type++) {
            io_connect_t conn = 0;
            kern_return_t kr = IOServiceOpen(svc, mach_task_self(), type, &conn);
            if (kr == KERN_SUCCESS && conn) {
                opened++;
                [[ProbeLog shared] log:@"anepath: %s type=%u OPEN kr=0x0 conn=0x%x",
                    services[s], type, conn];
                IOServiceClose(conn);
            } else if (kr != kIOReturnUnsupported) {
                [[ProbeLog shared] log:@"anepath: %s type=%u kr=0x%08x", services[s], type, kr];
            }
        }
        IOObjectRelease(svc);
    }

    [[ProbeLog shared] log:@"anepath: services=%d opened=%d", found, opened];
    if (opened == 0) {
        [[ProbeLog shared] log:@"anepath: no (service,type) pair opened — the direct-path client is not instantiable from this sandbox"];
    }
}
