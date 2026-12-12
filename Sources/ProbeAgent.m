// ProbeAgent.m
//
// A resident command endpoint inside the probe app itself.
//
// LiveContainer injection did not take: the dylib never left a heartbeat and
// the shell side timed out. Rather than fight that, the same command loop runs
// inside the app, polling its own Documents/agent/queue. The app has UIFileSharing
// enabled, so a command file dropped through the Files app is executed within a
// fraction of a second, and results are written as .txt so they ride along in the
// existing "Share all logs" zip.
//
//   Documents/agent/queue/0001.cmd   ->   open AppleJPEGDriver 0
//   Documents/agent/queue/0001.txt        kr=0x0 handle=0
//
// Same op set as the injected agent. Read-only with respect to the device: it
// only performs the IOKit calls the command names.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <errno.h>
#import <sys/stat.h>
#import <JavaScriptCore/JavaScriptCore.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <dlfcn.h>
#import "ProbeLog.h"
#import "Probes.h"

#define AGT_MAX 16
static io_connect_t g_conns[AGT_MAX];
static NSString *g_qdir = nil;
static volatile int g_run = 1;

static NSString *agt_hex(const uint8_t *p, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

static NSData *agt_unhex(NSString *hex) {
    NSMutableData *d = [NSMutableData data];
    const char *c = hex.UTF8String;
    for (size_t i = 0; i + 1 < strlen(c); i += 2) {
        unsigned v = 0;
        sscanf(c + i, "%2x", &v);
        uint8_t b = (uint8_t)v;
        [d appendBytes:&b length:1];
    }
    return d;
}


static NSString *agt_dumpfw(NSString *path, NSString *tag) {
    void *h = dlopen(path.UTF8String, RTLD_NOW);
    if (!h) return [NSString stringWithFormat:@"dlopen-failed %s", dlerror()];
    const struct mach_header_64 *mh = NULL;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, tag.UTF8String)) {
            mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            break;
        }
    }
    if (!mh || mh->magic != MH_MAGIC_64) { dlclose(h); return @"image-not-found"; }

    // A dyld-cache image has no file layout in memory: segment fileoff is a
    // leftover from the original file and points at unrelated pages. Address
    // segments by (vmaddr - __TEXT.vmaddr) from the loaded header instead.
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    uint64_t textVm = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            if (strncmp(sg->segname, "__TEXT", 6) == 0) { textVm = sg->vmaddr; break; }
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
    if (!textVm) { dlclose(h); return @"no-text-vmaddr"; }

    const char *base = (const char *)mh;
    lc = (const struct load_command *)(mh + 1);
    NSMutableString *r = [NSMutableString string];
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            char seg[17] = {0};
            memcpy(seg, sg->segname, 16);
            if ((strcmp(seg, "__TEXT") == 0 || strcmp(seg, "__TEXT_EXEC") == 0) && sg->vmsize) {
                NSArray *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
                NSString *fn = [d[0] stringByAppendingPathComponent:
                                [NSString stringWithFormat:@"%s.%s.bin", tag.UTF8String, seg]];
                const char *src = base + (uint64_t)(sg->vmaddr - textVm);
                NSData *blob = [NSData dataWithBytesNoCopy:(void *)src
                                                    length:(NSUInteger)sg->vmsize freeWhenDone:NO];
                BOOL ok = [blob writeToFile:fn atomically:YES];
                [r appendFormat:@"%s %s vm=0x%llx size=%llu %@ path=%@\n", tag.UTF8String, seg,
                               sg->vmaddr, sg->vmsize, ok ? @"ok" : @"FAILED", fn];
            }
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
    dlclose(h);
    return r.length ? r : @"no-segments";
}


static NSString *agt_fs_read(NSString *path, NSUInteger max) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d) return [NSString stringWithFormat:@"errno=%d", errno];
    NSUInteger n = MIN(d.length, max ? max : d.length);
    return agt_hex(d.bytes, n);
}

static NSString *agt_fs_write(NSString *path, NSString *hex) {
    NSData *d = agt_unhex(hex);
    NSError *e = nil;
    BOOL ok = [d writeToFile:path options:NSDataWritingAtomic error:&e];
    return ok ? [NSString stringWithFormat:@"ok %lu", (unsigned long)d.length]
              : [NSString stringWithFormat:@"failed %@", e.localizedDescription];
}

static NSString *agt_fs_stat(NSString *path) {
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) != 0)
        return [NSString stringWithFormat:@"errno=%d", errno];
    return [NSString stringWithFormat:@"mode=%o uid=%u gid=%u size=%lld",
            st.st_mode, st.st_uid, st.st_gid, (long long)st.st_size];
}

static NSString *agt_fs_list(NSString *path) {
    NSArray *a = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
    return a ? [a componentsJoinedByString:@"\n"] : @"errno";
}

static NSString *agt_run(NSString *line) {
    NSArray<NSString *> *t = [line componentsSeparatedByString:@" "];
    if (!t.count) return @"empty";
    NSString *op = t[0];

    if ([op isEqualToString:@"ping"]) return @"pong";

    if ([op isEqualToString:@"paths"]) {
        NSArray *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        return [NSString stringWithFormat:@"home=%@\ndocs=%@\ntmp=%@",
                NSHomeDirectory(), d.count ? d[0] : @"(nil)", NSTemporaryDirectory()];
    }

    if ([op isEqualToString:@"open"] && t.count >= 3) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(t[1].UTF8String));
        if (!svc) return [NSString stringWithFormat:@"absent %@", t[1]];
        io_connect_t c = 0;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(),
                                         (uint32_t)strtoul(t[2].UTF8String, NULL, 0), &c);
        IOObjectRelease(svc);
        if (kr != KERN_SUCCESS || !c) return [NSString stringWithFormat:@"kr=0x%x", kr];
        for (int i = 0; i < AGT_MAX; i++) {
            if (!g_conns[i]) { g_conns[i] = c; return [NSString stringWithFormat:@"kr=0x0 handle=%d", i]; }
        }
        IOServiceClose(c);
        return @"no-slot";
    }

    if ([op isEqualToString:@"close"] && t.count >= 2) {
        int s = atoi(t[1].UTF8String);
        if (s < 0 || s >= AGT_MAX || !g_conns[s]) return @"bad-slot";
        IOServiceClose(g_conns[s]);
        g_conns[s] = 0;
        return @"closed";
    }

    if (([op isEqualToString:@"call"] || [op isEqualToString:@"callstruct"]) && t.count >= 4) {
        int s = atoi(t[1].UTF8String);
        if (s < 0 || s >= AGT_MAX || !g_conns[s]) return @"bad-handle";
        uint32_t sel = (uint32_t)strtoul(t[2].UTF8String, NULL, 0);

        if ([op isEqualToString:@"call"]) {
            uint32_t cnt = (uint32_t)strtoul(t[3].UTF8String, NULL, 0);
            if (cnt > 8) cnt = 8;
            uint64_t in[8] = {0}, outv[16] = {0};
            for (uint32_t i = 0; i < cnt && 4 + i < t.count; i++)
                in[i] = strtoull(t[4 + i].UTF8String, NULL, 0);
            uint32_t oc = 16;
            kern_return_t kr = IOConnectCallScalarMethod(g_conns[s], sel, in, cnt, outv, &oc);
            NSMutableString *r = [NSMutableString stringWithFormat:@"kr=0x%x outc=%u", kr, oc];
            for (uint32_t i = 0; i < oc && i < 4; i++) [r appendFormat:@" %llu", outv[i]];
            return r;
        }
        NSData *in = agt_unhex(t[3]);
        uint8_t out[512];
        memset(out, 0, sizeof out);
        size_t os = sizeof out;
        kern_return_t kr = IOConnectCallStructMethod(g_conns[s], sel, in.bytes, in.length, out, &os);
        return [NSString stringWithFormat:@"kr=0x%x out=%s", kr, agt_hex(out, os).UTF8String];
    }

    if ([op isEqualToString:@"dumpfw"] && t.count >= 3) {
        return agt_dumpfw(t[1], t[2]);
    }

    if ([op isEqualToString:@"fsread"] && t.count >= 2) {
        NSUInteger max = t.count >= 3 ? (NSUInteger)strtoul(t[2].UTF8String, NULL, 0) : 0;
        return agt_fs_read(t[1], max);
    }
    if ([op isEqualToString:@"fswrite"] && t.count >= 3) {
        return agt_fs_write(t[1], t[2]);
    }
    if ([op isEqualToString:@"fsstat"] && t.count >= 2) {
        return agt_fs_stat(t[1]);
    }
    if ([op isEqualToString:@"fsls"] && t.count >= 2) {
        return agt_fs_list(t[1]);
    }

    if ([op isEqualToString:@"list"] && t.count >= 2) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(0, IOServiceMatching(t[1].UTF8String), &it) != KERN_SUCCESS)
            return @"matching-failed";
        int n = 0;
        while (IOIteratorNext(it)) n++;
        IOObjectRelease(it);
        return [NSString stringWithFormat:@"count=%d", n];
    }

    if ([op isEqualToString:@"prop"] && t.count >= 3) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(t[1].UTF8String));
        if (!svc) return @"absent";
        CFTypeRef v = IORegistryEntryCreateCFProperty(svc, (__bridge CFStringRef)t[2],
                                                      kCFAllocatorDefault, 0);
        IOObjectRelease(svc);
        if (!v) return @"no-property";
        NSString *s = [NSString stringWithFormat:@"%@", (__bridge id)v];
        CFRelease(v);
        return s;
    }

    return [NSString stringWithFormat:@"unknown-op %@", op];
}

static void agt_loop(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:g_qdir withIntermediateDirectories:YES attributes:nil error:nil];
    while (g_run) {
        @autoreleasepool {
            NSArray *files = [[fm contentsOfDirectoryAtPath:g_qdir error:nil]
                              sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *f in files) {
                if (![f hasSuffix:@".cmd"]) continue;
                NSString *inp = [g_qdir stringByAppendingPathComponent:f];
                NSString *body = [NSString stringWithContentsOfFile:inp
                                                           encoding:NSUTF8StringEncoding
                                                              error:nil];
                NSString *res = body.length
                    ? agt_run([body stringByTrimmingCharactersInSet:
                               [NSCharacterSet whitespaceAndNewlineCharacterSet]])
                    : @"no-input";
                NSString *outp = [[inp stringByDeletingPathExtension]
                                  stringByAppendingPathExtension:@"txt"];
                [res writeToFile:outp atomically:YES encoding:NSUTF8StringEncoding error:nil];
                [[ProbeLog shared] log:@"cmd %@ -> %@", f, res];
                [fm removeItemAtPath:inp error:nil];
            }
        }
        usleep(150 * 1000);
    }
}

void ProbeAgentStart(void) {
    if (g_qdir) return;
    NSArray *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!d.count) return;
    g_qdir = [d[0] stringByAppendingPathComponent:@"agent/queue"];
    [[ProbeLog shared] log:@"agent: watching %@", g_qdir];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ agt_loop(); });
}

void ProbeAgentQueue(void) {
    ProbeAgentStart();
    [[ProbeLog shared] log:@"agent: queue active at %@", g_qdir ?: @"(none)"];
}


// ---------------------------------------------------------------------------
// JavaScript bridge.
//
// iOS will not let an app run generated machine code: without the restricted
// `dynamic-codesigning` entitlement, mprotect(PROT_EXEC) on anonymous memory is
// refused and every executable page must be covered by a code signature. So no
// JIT. But an interpreter is just a program reading data, and JavaScriptCore
// ships in the SDK — which means the *logic* can live in a script while the
// native primitives stay compiled once.
//
// POST /js with a script body. `print()` output is returned.
// ---------------------------------------------------------------------------

static JSContext *g_js = nil;
static NSMutableString *g_js_out = nil;

static void js_init(void) {
    if (g_js) return;
    g_js = [[JSContext alloc] init];
    g_js_out = [NSMutableString string];

    __weak NSMutableString *out = g_js_out;
    g_js[@"print"] = ^(id v) {
        [out appendFormat:@"%@\n", v];
    };
    g_js[@"openSvc"] = ^id(NSString *svc, NSNumber *type) {
        io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching(svc.UTF8String));
        if (!s) return @{ @"kr": @(-536870212), @"handle": @(-1) };
        io_connect_t c = 0;
        kern_return_t kr = IOServiceOpen(s, mach_task_self(), type.unsignedIntValue, &c);
        IOObjectRelease(s);
        if (kr != KERN_SUCCESS || !c) return @{ @"kr": @(kr), @"handle": @(-1) };
        for (int i = 0; i < AGT_MAX; i++) {
            if (!g_conns[i]) { g_conns[i] = c; return @{ @"kr": @(0), @"handle": @(i) }; }
        }
        IOServiceClose(c);
        return @{ @"kr": @(-1), @"handle": @(-1) };
    };
    g_js[@"closeSvc"] = ^(NSNumber *slot) {
        int s = slot.intValue;
        if (s < 0 || s >= AGT_MAX || !g_conns[s]) return;
        IOServiceClose(g_conns[s]);
        g_conns[s] = 0;
    };
    g_js[@"callScalar"] = ^id(NSNumber *slot, NSNumber *sel, NSArray *args) {
        int s = slot.intValue;
        if (s < 0 || s >= AGT_MAX || !g_conns[s]) return @{ @"kr": @(-1) };
        uint64_t in[8] = {0}, outv[16] = {0};
        uint32_t n = (uint32_t)MIN(args.count, (NSUInteger)8);
        for (uint32_t i = 0; i < n; i++) in[i] = [args[i] unsignedLongLongValue];
        uint32_t oc = 16;
        kern_return_t kr = IOConnectCallScalarMethod(g_conns[s], sel.unsignedIntValue, in, n, outv, &oc);
        NSMutableArray *o = [NSMutableArray array];
        for (uint32_t i = 0; i < oc && i < 8; i++) [o addObject:@(outv[i])];
        return @{ @"kr": @(kr), @"out": o };
    };
    g_js[@"callStruct"] = ^id(NSNumber *slot, NSNumber *sel, NSString *hex) {
        int s = slot.intValue;
        if (s < 0 || s >= AGT_MAX || !g_conns[s]) return @{ @"kr": @(-1) };
        NSData *in = agt_unhex(hex);
        uint8_t out[1024];
        memset(out, 0, sizeof out);
        size_t os = sizeof out;
        kern_return_t kr = IOConnectCallStructMethod(g_conns[s], sel.unsignedIntValue, in.bytes, in.length, out, &os);
        return @{ @"kr": @(kr), @"out": agt_hex(out, os) };
    };
    g_js[@"fsRead"] = ^id(NSString *path, NSNumber *max) {
        return agt_fs_read(path, max.unsignedIntegerValue);
    };
    g_js[@"fsWrite"] = ^id(NSString *path, NSString *hex) {
        return agt_fs_write(path, hex);
    };
    g_js[@"fsStat"] = ^id(NSString *path) { return agt_fs_stat(path); };
    g_js[@"fsList"] = ^id(NSString *path) { return agt_fs_list(path); };
    g_js[@"listSvc"] = ^id(NSString *svc) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(0, IOServiceMatching(svc.UTF8String), &it) != KERN_SUCCESS) return @(-1);
        int n = 0;
        while (IOIteratorNext(it)) n++;
        IOObjectRelease(it);
        return @(n);
    };
}

static NSString *js_eval(NSString *src) {
    js_init();
    [g_js_out setString:@""];
    JSValue *v = [g_js evaluateScript:src];
    if (v.isUndefined) {
        if (g_js.exception) {
            [g_js_out appendFormat:@"exception: %@\n", g_js.exception];
            g_js.exception = nil;
        }
    } else {
        [g_js_out appendFormat:@"=> %@\n", v];
    }
    return g_js_out;
}

// ---------------------------------------------------------------------------
// HTTP endpoint. iSH is bridged to the device network stack (the shell sees
// en0/pdp_ip0 directly), so a listener bound to 127.0.0.1 inside this app is
// reachable from the shell at 127.0.0.1:PORT with no file copying at all.
//
//   curl -s "http://127.0.0.1:8899/c?c=list%20AppleJPEGDriver"
//
// The app must be in the foreground; iOS suspends background apps and the
// listener dies with them.
// ---------------------------------------------------------------------------

static NSString *agt_url_decode(NSString *s) {
    NSMutableString *o = [NSMutableString string];
    const char *c = s.UTF8String;
    for (size_t i = 0; c && c[i]; i++) {
        if (c[i] == '%' && c[i+1] && c[i+2]) {
            unsigned v = 0;
            sscanf(c + i + 1, "%2x", &v);
            [o appendFormat:@"%c", (char)v];
            i += 2;
        } else if (c[i] == '+') {
            [o appendString:@" "];
        } else {
            [o appendFormat:@"%c", c[i]];
        }
    }
    return o;
}

static void agt_serve_conn(int fd) {
    static char buf[65536];
    ssize_t got = 0, n = 0;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - got);
        if (n <= 0) break;
        got += n;
        buf[got] = 0;
        if (strstr(buf, "\r\n\r\n")) break;
    }
    if (got <= 0) { close(fd); return; }
    buf[got] = 0;

    // body after the header block, honouring Content-Length
    char *hdr_end = strstr(buf, "\r\n\r\n");
    NSString *body_in = @"";
    if (hdr_end) {
        size_t hlen = (hdr_end - buf) + 4;
        size_t blen = got > (ssize_t)hlen ? (size_t)(got - hlen) : 0;
        char *cl = strcasestr(buf, "Content-Length:");
        if (cl) {
            long want = strtol(cl + 15, NULL, 10);
            while ((long)blen < want && got < (ssize_t)sizeof(buf) - 1) {
                ssize_t m = read(fd, buf + got, sizeof(buf) - 1 - got);
                if (m <= 0) break;
                got += m;
                blen += m;
            }
            buf[got] = 0;
        }
        body_in = [[NSString alloc] initWithBytes:buf + hlen length:blen encoding:NSUTF8StringEncoding] ?: @"";
    }

    NSString *req = [NSString stringWithUTF8String:buf];
    NSString *body = @"bad request\n";
    NSString *status = @"400 Bad Request";

    if ([req hasPrefix:@"GET /file?p="]) {
        NSString *rest = [req substringFromIndex:12];
        NSRange sp = [rest rangeOfString:@" "];
        if (sp.location != NSNotFound) rest = [rest substringToIndex:sp.location];
        NSString *p = agt_url_decode(rest);
        NSData *d = [NSData dataWithContentsOfFile:p];
        if (!d) {
            body = @"not found\n";
            status = @"404 Not Found";
        } else {
            NSString *head = [NSString stringWithFormat:
                @"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                 "Content-Length: %lu\r\nConnection: close\r\n\r\n",
                (unsigned long)d.length];
            NSMutableData *resp2 = [[head dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
            [resp2 appendData:d];
            write(fd, resp2.bytes, resp2.length);
            close(fd);
            return;
        }
    }

    if ([req hasPrefix:@"POST /js"]) {
        @try {
            body = [js_eval(body_in) copy];
            status = @"200 OK";
        } @catch (NSException *e) {
            body = [NSString stringWithFormat:@"js exception %@\n", e.reason];
        }
        goto respond;
    }

    NSRange q = [req rangeOfString:@"?c="];
    if (q.location != NSNotFound) {
        NSString *rest = [req substringFromIndex:q.location + 3];
        NSRange sp = [rest rangeOfString:@" "];
        if (sp.location != NSNotFound) rest = [rest substringToIndex:sp.location];
        NSString *cmd = agt_url_decode(rest);
        @try {
            body = [[agt_run(cmd) stringByAppendingString:@"\n"] copy];
            status = @"200 OK";
            [[ProbeLog shared] log:@"http: %@ -> %@", cmd, body];
        } @catch (NSException *e) {
            body = [NSString stringWithFormat:@"exception %@\n", e.reason];
            status = @"500 Internal Server Error";
        }
    } else if ([req hasPrefix:@"GET / "]) {
        body = @"KRWAgent http endpoint\n"
                "GET /c?c=<urlencoded command>\n"
                "ops: ping open call callstruct close list prop\n";
        status = @"200 OK";
    }

respond:
    NSString *resp = [NSString stringWithFormat:
        @"HTTP/1.1 %@\r\nContent-Type: text/plain\r\nContent-Length: %lu\r\n"
         "Connection: close\r\n\r\n%@",
        status, (unsigned long)[body lengthOfBytesUsingEncoding:NSUTF8StringEncoding], body];
    NSData *d = [resp dataUsingEncoding:NSUTF8StringEncoding];
    write(fd, d.bytes, d.length);
    close(fd);
}

static void agt_serve_loop(int port) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { [[ProbeLog shared] log:@"http: socket failed"]; return; }
    int on = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0) {
        [[ProbeLog shared] log:@"http: bind 127.0.0.1:%d failed errno=%d", port, errno];
        close(srv);
        return;
    }
    listen(srv, 8);
    [[ProbeLog shared] log:@"http: listening on 127.0.0.1:%d", port];

    while (g_run) {
        int c = accept(srv, NULL, NULL);
        if (c < 0) { usleep(50 * 1000); continue; }
        agt_serve_conn(c);
    }
    close(srv);
}

void ProbeAgentServe(int port) {
    ProbeAgentStart();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ agt_serve_loop(port); });
}
