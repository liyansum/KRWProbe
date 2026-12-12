// KRWAgent — a resident IOKit probe endpoint injected into the host app.
//
// The point: stop rebuilding and reinstalling an app for every question. This
// dylib loads once, then polls a queue directory for one-line commands and
// writes one-line results back. The shell side writes the command file and
// reads the answer, so the round trip is a file write, not a CI run.
//
//   queue/0001.cmd   ->   open AppleJPEGDriver 0
//   queue/0001.out        kr=0x0 handle=0
//
// Commands (first token, rest space separated):
//   ping
//   open NAME TYPE              IOServiceOpen, keeps the handle in a slot
//   call SEL N s0 s1 ...        IOConnectCallScalarMethod
//   callstruct SEL HEX          IOConnectCallStructMethod, prints output hex
//   close SLOT
//   list NAME                   how many services match
//   prop NAME KEY               IORegistry property description
//   dumpfw PATH TAG             write __TEXT / __TEXT_EXEC of a loaded image
//
// Everything is best-effort and wrapped: a bad command must not take the host
// app down with it.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>

#define AGENT_MAX_HANDLES 16

static io_connect_t g_handles[AGENT_MAX_HANDLES];
static char g_queue[1024];
static volatile int g_stop = 0;

static void agent_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [s stringByAppendingString:@"\n"];
    NSString *path = [NSString stringWithFormat:@"%s/agent.log", g_queue];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

static NSString *hex_encode(const uint8_t *p, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

static NSData *hex_decode(NSString *hex) {
    NSMutableData *d = [NSMutableData data];
    const char *c = hex.UTF8String;
    size_t n = strlen(c) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(c + i * 2, "%2x", &v);
        uint8_t b = (uint8_t)v;
        [d appendBytes:&b length:1];
    }
    return d;
}

static NSString *do_dumpfw(NSString *path, NSString *tag) {
    void *h = dlopen(path.UTF8String, RTLD_NOW);
    if (!h) return [NSString stringWithFormat:@"dlopen-failed %s", dlerror()];

    const struct mach_header_64 *mh = NULL;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, tag.UTF8String)) {
            mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            break;
        }
    }
    if (!mh || mh->magic != MH_MAGIC_64) { dlclose(h); return @"image-not-found"; }

    const char *base = (const char *)mh;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    NSMutableString *out = [NSMutableString string];
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            char seg[17] = {0};
            memcpy(seg, sg->segname, 16);
            if ((strcmp(seg, "__TEXT") == 0 || strcmp(seg, "__TEXT_EXEC") == 0 ||
                 strcmp(seg, "__cstring") == 0) && sg->filesize) {
                NSString *fn = [NSString stringWithFormat:@"%s/%s.%s.bin", g_queue, tag.UTF8String, seg];
                NSData *d = [NSData dataWithBytesNoCopy:(void *)(base + sg->fileoff)
                                                 length:(NSUInteger)sg->filesize
                                           freeWhenDone:NO];
                BOOL ok = [d writeToFile:fn atomically:YES];
                [out appendFormat:@"%@ %s size=%llu %@\n", tag, seg,
                                  sg->filesize, ok ? @"ok" : @"FAILED"];
            }
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
    dlclose(h);
    return out.length ? out : @"no-segments";
}

static NSString *handle_command(NSString *line) {
    NSArray<NSString *> *tok = [line componentsSeparatedByString:@" "];
    if (tok.count == 0) return @"empty";
    NSString *op = tok[0];

    if ([op isEqualToString:@"ping"]) return @"pong";

    if ([op isEqualToString:@"open"] && tok.count >= 3) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(tok[1].UTF8String));
        if (!svc) return [NSString stringWithFormat:@"absent %@", tok[1]];
        uint32_t type = (uint32_t)strtoul(tok[2].UTF8String, NULL, 0);
        io_connect_t conn = 0;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), type, &conn);
        IOObjectRelease(svc);
        if (kr != KERN_SUCCESS || !conn)
            return [NSString stringWithFormat:@"kr=0x%x open-failed", kr];
        for (int i = 0; i < AGENT_MAX_HANDLES; i++) {
            if (!g_handles[i]) {
                g_handles[i] = conn;
                return [NSString stringWithFormat:@"kr=0x0 handle=%d", i];
            }
        }
        IOServiceClose(conn);
        return @"no-free-slot";
    }

    if ([op isEqualToString:@"close"] && tok.count >= 2) {
        int slot = atoi(tok[1].UTF8String);
        if (slot < 0 || slot >= AGENT_MAX_HANDLES || !g_handles[slot]) return @"bad-slot";
        IOServiceClose(g_handles[slot]);
        g_handles[slot] = 0;
        return @"closed";
    }

    if (([op isEqualToString:@"call"] || [op isEqualToString:@"callstruct"]) && tok.count >= 4) {
        int slot = atoi(tok[1].UTF8String);
        if (slot < 0 || slot >= AGENT_MAX_HANDLES || !g_handles[slot]) return @"bad-handle";
        uint32_t sel = (uint32_t)strtoul(tok[2].UTF8String, NULL, 0);

        if ([op isEqualToString:@"call"]) {
            uint32_t cnt = (uint32_t)strtoul(tok[3].UTF8String, NULL, 0);
            if (cnt > 8) cnt = 8;
            uint64_t in[8] = {0}, outv[16] = {0};
            for (uint32_t i = 0; i < cnt && 4 + i < tok.count; i++)
                in[i] = strtoull(tok[4 + i].UTF8String, NULL, 0);
            uint32_t outc = 16;
            kern_return_t kr = IOConnectCallScalarMethod(g_handles[slot], sel, in, cnt, outv, &outc);
            NSMutableString *s = [NSMutableString stringWithFormat:@"kr=0x%x outc=%u", kr, outc];
            for (uint32_t i = 0; i < outc && i < 4; i++)
                [s appendFormat:@" %llu", outv[i]];
            return s;
        }

        NSData *in = hex_decode(tok[3]);
        uint8_t out[512];
        size_t outSize = sizeof out;
        kern_return_t kr = IOConnectCallStructMethod(g_handles[slot], sel,
                                                     in.bytes, in.length, out, &outSize);
        return [NSString stringWithFormat:@"kr=0x%x out=%s",
                kr, hex_encode(out, outSize).UTF8String];
    }

    if ([op isEqualToString:@"list"] && tok.count >= 2) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(0, IOServiceMatching(tok[1].UTF8String), &it) != KERN_SUCCESS)
            return @"matching-failed";
        int n = 0;
        while (IOIteratorNext(it)) n++;
        IOObjectRelease(it);
        return [NSString stringWithFormat:@"count=%d", n];
    }

    if ([op isEqualToString:@"prop"] && tok.count >= 3) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(tok[1].UTF8String));
        if (!svc) return @"absent";
        CFTypeRef v = IORegistryEntryCreateCFProperty(svc, (__bridge CFStringRef)tok[2],
                                                      kCFAllocatorDefault, 0);
        IOObjectRelease(svc);
        if (!v) return @"no-property";
        NSString *s = [NSString stringWithFormat:@"%@", (__bridge id)v];
        CFRelease(v);
        return s;
    }

    if ([op isEqualToString:@"dumpfw"] && tok.count >= 3) {
        return do_dumpfw(tok[1], tok[2]);
    }

    return [NSString stringWithFormat:@"unknown-op %@", op];
}

static void agent_loop(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:[NSString stringWithFormat:@"%s", g_queue]
  withIntermediateDirectories:YES attributes:nil error:nil];

    while (!g_stop) {
        @autoreleasepool {
            NSArray *files = [[fm contentsOfDirectoryAtPath:[NSString stringWithFormat:@"%s", g_queue]
                                                      error:nil]
                              sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *f in files) {
                if (![f hasSuffix:@".cmd"]) continue;
                NSString *inPath = [NSString stringWithFormat:@"%s/%@", g_queue, f];
                NSString *body = [NSString stringWithContentsOfFile:inPath
                                                           encoding:NSUTF8StringEncoding
                                                              error:nil];
                NSString *result = @"no-input";
                if (body.length) {
                    result = handle_command([body stringByTrimmingCharactersInSet:
                                             [NSCharacterSet whitespaceAndNewlineCharacterSet]]);
                }
                NSString *outPath = [inPath stringByReplacingOccurrencesOfString:@".cmd"
                                                                      withString:@".out"];
                [result writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
                [fm removeItemAtPath:inPath error:nil];
            }
        }
        usleep(150 * 1000);
    }
}

__attribute__((constructor))
static void krw_agent_init(void) {
    // We cannot know in advance which spelling of the container the host app
    // sees, so probe every candidate, drop a heartbeat in each writable one,
    // and use the first that accepts the queue directory.
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES)[0];
    NSArray<NSString *> *cands = @[
        @"/var/minis/workspace/agent/queue",
        @"/var/minis/attachments/agent/queue",
        [docs stringByAppendingPathComponent:@"workspace/agent/queue"],
        [docs stringByAppendingPathComponent:@"agent/queue"],
        [NSTemporaryDirectory() stringByAppendingPathComponent:@"agent/queue"],
    ];

    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableString *report = [NSMutableString string];
    [report appendFormat:@"pid=%d name=%@\n", getpid(), NSProcessInfo.processInfo.processName];

    NSString *chosen = nil;
    for (NSString *c in cands) {
        NSError *e = nil;
        BOOL ok = [fm createDirectoryAtPath:c withIntermediateDirectories:YES attributes:nil error:&e];
        BOOL wrote = NO;
        if (ok) {
            NSString *hb = [c stringByAppendingPathComponent:@"agent-hello.txt"];
            wrote = [@"alive\n" writeToFile:hb atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        [report appendFormat:@"%@ mkdir=%d write=%d err=%@\n", c, ok, wrote, e.localizedDescription ?: @"-"];
        if (ok && wrote && !chosen) chosen = c;
    }

    // Heartbeat at every candidate's parent, so at least one is visible from iSH.
    for (NSString *c in cands) {
        NSString *dir = [c stringByDeletingLastPathComponent];
        NSString *hb = [dir stringByAppendingPathComponent:@"agent-load.txt"];
        [report writeToFile:hb atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }

    if (!chosen) return;
    strlcpy(g_queue, chosen.UTF8String, sizeof g_queue);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        agent_loop();
    });
}
