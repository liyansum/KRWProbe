// ProbeReach.m
//
// Capability gate. Every other probe depends on a handle this one either
// returns or refuses to return.
//
// On iOS the set of IOKit services a sandboxed app may open is fixed by the
// app's sandbox profile (com.apple.security.iokit-user-client-class), not by
// the driver. A driver with zero entitlement strings can still answer
// kIOReturnNotPermitted, and a driver with several can still be open for the
// methods you actually need. Static reading of the kernelcache therefore
// cannot decide reachability — only IOServiceOpen can.
//
// Result is written to Documents/reach.json, one object per service:
//   { "service": "...", "found": 1, "open": 1, "kr": 0, "kr_hex": "0x0" }
//
// Read it before queueing anything else. A service with open=0 must not be
// probed further; every downstream run against it is wasted.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import "ProbeLog.h"
#import "Probes.h"

typedef struct {
    const char *service;     // IOService name
    const char *owner;       // kext, for the log
    const char *note;        // what we expect
} ReachEntry;

static const ReachEntry kReach[] = {
    { "IOSurfaceRoot",                      "com.apple.iokit.IOSurface",              "sandbox allowlist, historically open" },
    { "IOSurfaceAccelerator",               "com.apple.driver.AppleM2ScalerCSCDriver", "absent on 27.0.1; scaler reached via driver node" },
    { "AppleM2ScalerCSCDriver",             "com.apple.driver.AppleM2ScalerCSCDriver", "driver node itself" },
    { "AGXAccelerator",                    "com.apple.AGXG15P",                       "Metal render device (env: class AGXAcceleratorG15P_B0)" },
    { "IOGPUDevice",                        "com.apple.iokit.IOGPUFamily",             "Metal 3 residency sets" },
    { "AppleJPEGDriver",                    "com.apple.driver.AppleJPEGDriver",        "0 entitlement strings static" },
    { "AppleProResHW",                      "com.apple.driver.AppleProResHW",          "entitlement-gated static" },
    { "VideoProcessing",                    "com.apple.driver.VideoProcessing",        "0 entitlement strings static" },
    { "AppleAVE2Driver",                    "com.apple.driver.AppleAVE2",              "observed NotPermitted" },
    { "AppleH11ANEInterface",               "com.apple.driver.AppleH11ANEInterface",   "4 ane entitlements static" },
    { "H11ANEIn",                           "com.apple.driver.AppleH11ANEInterface",   "alternate ANE node name" },
    { "AppleAVD",                           "com.apple.driver.AppleAVD",               "0 entitlement strings static" },
    { "AppleH13CameraInterface",            "com.apple.driver.AppleH13CameraInterface","camera path" },
    { "AppleMultitouchDriver",              "com.apple.driver.AppleMultitouchDriver",  "HID path" },
    { "IOHIDEventService",                  "com.apple.iokit.IOHIDFamily",             "HID path" },
    { "IOResources",                        "com.apple.kernel",                        "sanity control, always present" },
};

void ProbeReach(void) {
    NSMutableArray *out = [NSMutableArray array];
    int opened = 0, found = 0;
    int noPerm = 0, noMem = 0;

    for (size_t i = 0; i < sizeof(kReach) / sizeof(kReach[0]); i++) {
        @autoreleasepool {
            io_iterator_t iter = 0;
            CFMutableDictionaryRef match = IOServiceMatching(kReach[i].service);
            if (!match) {
                [[ProbeLog shared] log:@"reach: %-28s no matching dict", kReach[i].service];
                continue;
            }

            kern_return_t mkr = IOServiceGetMatchingServices(0, match, &iter);
            io_service_t svc = (mkr == KERN_SUCCESS) ? IOIteratorNext(iter) : 0;
            if (iter) IOObjectRelease(iter);

            if (!svc) {
                [[ProbeLog shared] log:@"reach: %-28s absent", kReach[i].service];
                [out addObject:@{ @"service": [NSString stringWithUTF8String:kReach[i].service], @"found": @0,
                                  @"open": @0, @"kr": @0, @"kr_hex": @"0x0" }];
                continue;
            }
            found++;

            io_connect_t conn = 0;
            kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
            if (kr == kIOReturnSuccess && conn) {
                opened++;
                IOServiceClose(conn);
            } else if (kr == kIOReturnNotPermitted) {
                noPerm++;
            } else if (kr == kIOReturnNoMemory) {
                noMem++;
            }

            [[ProbeLog shared] log:@"reach: %-28s found=1 open=%d kr=0x%x (%s) [%s]",
                kReach[i].service, (kr == kIOReturnSuccess) ? 1 : 0, kr,
                kr == kIOReturnSuccess ? "ok" :
                kr == kIOReturnNotPermitted ? "not-permitted" :
                kr == kIOReturnNoMemory ? "no-memory" :
                kr == kIOReturnUnsupported ? "unsupported" :
                kr == kIOReturnBadArgument ? "bad-argument" :
                kr == (kern_return_t)0xE00002C1 ? "not-privileged" : "other",
                kReach[i].note];

            [out addObject:@{ @"service": [NSString stringWithUTF8String:kReach[i].service],
                              @"owner": [NSString stringWithUTF8String:kReach[i].owner],
                              @"found": @1,
                              @"open": @(kr == kIOReturnSuccess ? 1 : 0),
                              @"kr": @(kr),
                              @"kr_hex": [NSString stringWithFormat:@"0x%x", kr] }];
            IOObjectRelease(svc);
        }
    }

    [[ProbeLog shared] log:@"reach: summary found=%d opened=%d notPermitted=%d noMemory=%d",
        found, opened, noPerm, noMem];

    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count) {
        NSString *path = [docs[0] stringByAppendingPathComponent:@"reach.json"];
        NSData *json = [NSJSONSerialization dataWithJSONObject:out
                                                       options:NSJSONWritingPrettyPrinted
                                                         error:nil];
        [json writeToFile:path atomically:YES];
        [[ProbeLog shared] log:@"reach: wrote %@", path];
    }

    if (opened == 0) {
        [[ProbeLog shared] log:@"reach: NOTHING OPEN — every kernel probe below is wasted until this changes"];
    }
}
