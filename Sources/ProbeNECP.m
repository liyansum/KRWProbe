// ProbeNECP.m
//
// NECP client lifecycle, capability check.
//
// 27.3 changed the NECP client teardown path: it now decrements a refcount on
// the object held at client+0x98, releases it at zero, and clears the field
// (x24C65 kernel, 0xfffffff00a515090). The 27.0.1 counterpart at
// 0xfffffff00a49dfb4 never touches +0x98 at all.
//
// The two syscalls behind that path are reachable from an app: necp_open is 501,
// necp_client_action is 502, and the container sandbox profile carries
// unconditional (allow necp-client-open) and (allow system-necp-client-action)
// rules. So the first question is not "is it exploitable" but "does an app
// really get a working necp fd" — that is what this probe measures.
//
// Nothing is written to kernel memory here: the action calls pass a NULL buffer
// and size 0 on purpose, so a parser reject is the expected result and a crash
// would itself be the finding.

#import <Foundation/Foundation.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <dlfcn.h>
#import "ProbeLog.h"
#import "Probes.h"

#define SYS_NECP_OPEN          501
#define SYS_NECP_CLIENT_ACTION 502

typedef long (*necpsys_fn)(long, ...);
static necpsys_fn g_sys = NULL;

void ProbeNECP(void) {
    if (!g_sys) g_sys = (necpsys_fn)dlsym(RTLD_DEFAULT, "syscall");
    if (!g_sys) { [[ProbeLog shared] log:@"necp: syscall() unresolved"]; return; }
    errno = 0;
    long fd = g_sys(SYS_NECP_OPEN, 0);
    [[ProbeLog shared] log:@"necp: open(0) -> fd=%ld errno=%d (%s)",
        fd, errno, strerror(errno)];

    if (fd < 0) {
        [[ProbeLog shared] log:@"necp: sandbox or policy refused necp_open"];
        return;
    }

    // Action numbers are not documented; sweep a small range with a NULL buffer
    // so each call can only fail at the argument check.
    static const uint32_t actions[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t uuid[16] = { 0 };
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        errno = 0;
        long r = g_sys(SYS_NECP_CLIENT_ACTION, fd, actions[i], uuid,
                         (size_t)16, NULL, (size_t)0);
        [[ProbeLog shared] log:@"necp: action %u (NULL buf) -> %ld errno=%d (%s)",
            actions[i], r, errno, strerror(errno)];
    }

    close((int)fd);

    // Churn the open/close path: if the teardown leaves the held object
    // dangling, repetition is where it shows up.
    int ok = 0, failed = 0;
    for (int i = 0; i < 64; i++) {
        errno = 0;
        long f = g_sys(SYS_NECP_OPEN, 0);
        if (f < 0) { failed++; continue; }
        ok++;
        close((int)f);
    }
    [[ProbeLog shared] log:@"necp: churn 64 -> open_ok=%d open_failed=%d", ok, failed];
    [[ProbeLog shared] log:@"necp: done (surviving the churn means the teardown path is at least stable)"];
}
