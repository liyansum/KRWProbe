// ProbeReach.m
//
// Capability gate. Every other probe depends on a handle this one either
// returns or refuses to return.
//
// Two things this probe learned the hard way on 27.0.1:
//
//  1. IOServiceOpen() returns kIOReturnUnsupported (0xE00002C7) for a service
//     that exists but does not implement newUserClient for open type 0.
//     AGXAccelerator and H11ANEIn both answer that way. It is NOT a denial —
//     it means the type is wrong. So every service is opened with types 0..4
//     and the first success is recorded.
//
//  2. A driver with zero entitlement strings can still answer
//     kIOReturnNotPermitted, because the gate is the app's sandbox profile
//     (com.apple.security.iokit-user-client-class), not the driver. Static
//     reading of the kernelcache cannot decide reachability.
//
// Result goes to Documents/reach.json — one object per service, with the
// per-type return codes.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import "ProbeLog.h"
#import "Probes.h"

typedef struct {
    const char *service;
    const char *owner;
    const char *note;
} ReachEntry;

static const ReachEntry kReach[] = {
    { "IOSurfaceRoot",            "com.apple.iokit.IOSurface",              "sandbox allowlist" },
    { "AppleM2ScalerCSCDriver",   "com.apple.driver.AppleM2ScalerCSCDriver", "proven open" },
    { "AGXAccelerator",           "com.apple.AGXG15P",                       "type 0 = unsupported, sweep types" },
    { "IOGPUDevice",              "com.apple.iokit.IOGPUFamily",             "absent on iOS 27.0.1" },
    { "AppleJPEGDriver",          "com.apple.driver.AppleJPEGDriver",        "proven open" },
    { "AppleProResHW",            "com.apple.driver.AppleProResHW",          "0xE00002BC" },
    { "VideoProcessing",          "com.apple.driver.VideoProcessing",        "absent" },
    { "AppleAVE2Driver",          "com.apple.driver.AppleAVE2",              "0xE00002BD at type 0" },
    { "AppleH11ANEInterface",     "com.apple.driver.AppleH11ANEInterface",   "absent" },
    { "H11ANEIn",                 "com.apple.driver.AppleH11ANEInterface",   "type 0 = unsupported" },
    { "AppleAVD",                 "com.apple.driver.AppleAVD",               "0xE00002C1" },
    { "AppleH13CameraInterface",  "com.apple.driver.AppleH13CameraInterface","absent" },
    { "AppleMultitouchDriver",    "com.apple.driver.AppleMultitouchDriver",  "absent" },
    { "IOHIDEventService",        "com.apple.iokit.IOHIDFamily",             "nub, needs a real service" },
    { "IOResources",              "com.apple.kernel",                        "control" },
};

static const char *kr_name(kern_return_t kr) {
    switch (kr) {
        case kIOReturnSuccess:          return "ok";
        case (kern_return_t)0xE00002BC: return "error";
        case kIOReturnNoMemory:         return "no-memory";
        case kIOReturnBadArgument:      return "bad-argument";
        case (kern_return_t)0xE00002C1: return "not-privileged";
        case (kern_return_t)0xE00002C7: return "unsupported-type";
        case kIOReturnNotPermitted:     return "not-permitted";
        default:                        return "other";
    }
}

void ProbeReach(void) {
    NSMutableArray *out = [NSMutableArray array];
    int opened = 0, found = 0, typeWrong = 0;

    for (size_t i = 0; i < sizeof(kReach) / sizeof(kReach[0]); i++) {
        @autoreleasepool {
            CFMutableDictionaryRef match = IOServiceMatching(kReach[i].service);
            if (!match) continue;

            io_iterator_t iter = 0;
            kern_return_t mkr = IOServiceGetMatchingServices(0, match, &iter);
            io_service_t svc = (mkr == KERN_SUCCESS) ? IOIteratorNext(iter) : 0;
            if (iter) IOObjectRelease(iter);

            NSString *name = [NSString stringWithUTF8String:kReach[i].service];
            NSString *owner = [NSString stringWithUTF8String:kReach[i].owner];

            if (!svc) {
                [[ProbeLog shared] log:@"reach: %-24s absent", kReach[i].service];
                [out addObject:@{ @"service": name, @"owner": owner, @"found": @0,
                                  @"open": @0, @"types": @{} }];
                continue;
            }
            found++;

            NSMutableDictionary *byType = [NSMutableDictionary dictionary];
            int winner = -1;
            kern_return_t winKr = kIOReturnSuccess;
            kern_return_t lastKr = kIOReturnSuccess;

            for (uint32_t t = 0; t <= 4; t++) {
                io_connect_t conn = 0;
                kern_return_t kr = IOServiceOpen(svc, mach_task_self(), t, &conn);
                byType[@(t)] = @(kr);
                lastKr = kr;
                if (kr == KERN_SUCCESS) {
                    winner = (int)t;
                    if (conn) IOServiceClose(conn);
                    break;
                }
            }

            if (winner >= 0) {
                opened++;
                winKr = kIOReturnSuccess;
                [[ProbeLog shared] log:@"reach: %-24s found=1 open=1 type=%d [%s]",
                    kReach[i].service, winner, kReach[i].note];
            } else {
                if (lastKr == (kern_return_t)0xE00002C7) typeWrong++;
                [[ProbeLog shared] log:@"reach: %-24s found=1 open=0 last=0x%x (%s) [%s]",
                    kReach[i].service, lastKr, kr_name(lastKr), kReach[i].note];
            }

            [out addObject:@{ @"service": name,
                              @"owner": owner,
                              @"found": @1,
                              @"open": @(winner >= 0 ? 1 : 0),
                              @"type": @(winner),
                              @"kr": @(winKr),
                              @"types": byType }];
            IOObjectRelease(svc);
        }
    }

    [[ProbeLog shared] log:@"reach: summary found=%d opened=%d unsupported-type=%d",
        found, opened, typeWrong];

    // Hand-rolled JSON. NSJSONSerialization raised and killed the process at
    // this exact point on 27.0.1 (the log stops right after the summary line),
    // and a probe harness cannot afford an exception in its reporting path.
    NSMutableString *js = [NSMutableString stringWithString:@"[\n"];
    for (NSUInteger k = 0; k < out.count; k++) {
        NSDictionary *o = out[k];
        NSMutableString *types = [NSMutableString string];
        NSDictionary *byType = o[@"types"];
        NSArray *keys = [[byType allKeys] sortedArrayUsingSelector:@selector(compare:)];
        for (NSUInteger j = 0; j < keys.count; j++) {
            [types appendFormat:@"%@\"%@\":%@%@", j ? @"," : @"", keys[j], byType[keys[j]]];
        }
        [js appendFormat:@"  {\"service\":\"%@\",\"owner\":\"%@\",\"found\":%@,"
                          "\"open\":%@,\"type\":%@,\"types\":{%@}}%@\n",
            o[@"service"], o[@"owner"], o[@"found"], o[@"open"], o[@"type"], types,
            (k + 1 < out.count) ? @"," : @""];
    }
    [js appendString:@"]\n"];
    [[ProbeLog shared] log:@"reach: json %lu bytes", (unsigned long)js.length];

    NSString *path = nil;
    @try {
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                            NSUserDomainMask, YES);
        if (docs.count) path = [docs[0] stringByAppendingPathComponent:@"reach.json"];
        if (path) {
            NSError *werr = nil;
            BOOL ok = [js writeToFile:path atomically:YES
                             encoding:NSUTF8StringEncoding error:&werr];
            [[ProbeLog shared] log:@"reach: write=%@ path=%@ err=%@",
                ok ? @"ok" : @"FAILED", path, werr.localizedDescription ?: @"-"];
        } else {
            [[ProbeLog shared] log:@"reach: no Documents dir"];
        }
    } @catch (NSException *e) {
        [[ProbeLog shared] log:@"reach: write exception %@", e.reason];
    }
}
