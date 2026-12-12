// ProbeJPEG.m
//
// AppleJPEGDriver external-method surface.
//
// The driver has six decode/encode entry points (startDecoder / startEncoder,
// the Ext variants, and the 2024 variants), three generations of IO struct,
// and Apple keeps the legacy ones alive for compatibility. Before touching any
// of them you need the selector numbers, and those only exist in the private
// dispatch table.
//
// This probe calls every selector 0..63 with a zeroed 64-byte input and a
// 256-byte output. Zeroed arguments mean no pointer is ever taken from user
// memory, so the worst case is a rejected call, not a wild dereference.
//
// Return codes:
//   0x0            selector exists and accepted the all-zero struct
//   0xE00002C2     exists, rejected the arguments (bad argument)  <- useful
//   0xE00002C6     bad message id — no such selector
//   0xE00002D8     unsupported
//   0xE00002E2     not permitted for this client type
//
// Output: Documents/jpeg_sel.jsonl, one line per selector.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import <string.h>
#import "ProbeLog.h"
#import "Probes.h"

#define JPEG_IN_MAX  64
#define JPEG_OUT_MAX 256

static io_connect_t jpeg_open(void) {
    io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching("AppleJPEGDriver"));
    if (!svc) return 0;

    io_connect_t conn = 0;
    for (uint32_t t = 0; t <= 2; t++) {
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), t, &conn);
        if (kr == KERN_SUCCESS && conn) {
            IOObjectRelease(svc);
            [[ProbeLog shared] log:@"jpeg: opened type=%u conn=0x%x", t, conn];
            return conn;
        }
    }
    IOObjectRelease(svc);
    return 0;
}

static void jpeg_write(NSDictionary *o) {
    @autoreleasepool {
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                            NSUserDomainMask, YES);
        if (!docs.count) return;
        NSString *path = [docs[0] stringByAppendingPathComponent:@"jpeg_sel.jsonl"];
        NSMutableString *line = [NSMutableString stringWithString:@"{"];
        [line appendFormat:@"\"selector\":%@,", o[@"selector"]];
        [line appendFormat:@"\"kr\":\"%@\",", o[@"kr"]];
        [line appendFormat:@"\"kr_dec\":%@", o[@"kr_dec"]];
        [line appendString:@"}\n"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        NSData *d = [line dataUsingEncoding:NSUTF8StringEncoding];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:d];
            [fh closeFile];
        } else {
            [d writeToFile:path atomically:YES];
        }
    }
}

static const char *jpeg_kr_name(kern_return_t kr) {
    switch (kr) {
        case kIOReturnSuccess:          return "ok";
        case kIOReturnBadArgument:      return "bad-argument";
        case (kern_return_t)0xE00002C6: return "bad-message-id";
        case kIOReturnUnsupported:      return "unsupported";
        case kIOReturnNotPermitted:     return "not-permitted";
        case kIOReturnNoMemory:         return "no-memory";
        default:                        return "other";
    }
}

void ProbeJPEG_Selectors(void) {
    io_connect_t conn = jpeg_open();
    if (!conn) {
        [[ProbeLog shared] log:@"jpeg sel: not openable"];
        return;
    }

    uint8_t in[JPEG_IN_MAX];
    uint8_t out[JPEG_OUT_MAX];
    memset(in, 0, sizeof in);

    int exists = 0, rejected = 0, missing = 0, other = 0;

    for (uint32_t sel = 0; sel < 64; sel++) {
        memset(out, 0, sizeof out);
        size_t outSize = sizeof out;
        kern_return_t kr = IOConnectCallStructMethod(conn, sel, in, sizeof in, out, &outSize);

        if (kr == kIOReturnSuccess) exists++;
        else if (kr == kIOReturnBadArgument) { exists++; rejected++; }
        else if (kr == (kern_return_t)0xE00002C6) missing++;
        else other++;

        [[ProbeLog shared] log:@"jpeg sel %2u -> 0x%08x (%s) out=%zu",
            sel, kr, jpeg_kr_name(kr), outSize];

        jpeg_write(@{ @"selector": @(sel),
                      @"kr": [NSString stringWithFormat:@"0x%08x", kr],
                      @"kr_dec": @(kr) });
    }

    [[ProbeLog shared] log:@"jpeg sel: exists=%d rejected=%d missing=%d other=%d",
        exists, rejected, missing, other];
    IOServiceClose(conn);
}
