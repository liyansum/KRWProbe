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

static NSString *agt_run(NSString *line) {
    NSArray<NSString *> *t = [line componentsSeparatedByString:@" "];
    if (!t.count) return @"empty";
    NSString *op = t[0];

    if ([op isEqualToString:@"ping"]) return @"pong";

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
        size_t os = sizeof out;
        kern_return_t kr = IOConnectCallStructMethod(g_conns[s], sel, in.bytes, in.length, out, &os);
        return [NSString stringWithFormat:@"kr=0x%x out=%s", kr, agt_hex(out, os).UTF8String];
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
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) { close(fd); return; }
    buf[n] = 0;

    NSString *req = [NSString stringWithUTF8String:buf];
    NSString *body = @"bad request\n";
    NSString *status = @"400 Bad Request";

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
