// ProbeVNLink.m
//
// vnode_link_lock stress. Hypothesis under test: the 27.3 kernel reworked the
// link-lock ownership protocol (owner thread pointer at +0x68, "suspended"
// state, vnode_link_lock_wait / vnode_drain_with_timeout helpers) because the
// 27.0.1 version had a lifetime bug around concurrent hard-link operations.
//
// This probe does the only thing a sandboxed app can do about it: hammer
// link(2) / rename(2) / unlink(2) from many threads at once, mixed with threads
// that exit mid-flight, and watch for the two failure modes that a vnode lock
// bug produces — a hang (lock never released) or a panic.
//
// Everything happens inside the app's own container; nothing outside is
// touched. A watchdog turns a silent deadlock into a log line instead of a
// frozen app.

#import <Foundation/Foundation.h>
#import <pthread.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <sys/stat.h>
#import <string.h>
#import <stdatomic.h>
#import "ProbeLog.h"
#import "Probes.h"

#define VNL_THREADS   8
#define VNL_ROUNDS    4000

static NSString *g_vnl_dir;
static atomic_int g_vnl_progress;
static atomic_int g_vnl_stop;
static atomic_int g_vnl_errno_other;

static void vnl_marker(const char *phase, int tid, int round) {
    @autoreleasepool {
        NSString *p = [g_vnl_dir stringByAppendingPathComponent:@"marker.txt"];
        NSString *s = [NSString stringWithFormat:@"%s tid=%d round=%d\n", phase, tid, round];
        [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

static void *vnl_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    char dirpath[PATH_MAX];
    strncpy(dirpath, g_vnl_dir.UTF8String, sizeof dirpath - 1);
    dirpath[sizeof dirpath - 1] = 0;

    for (int r = 0; r < VNL_ROUNDS && !atomic_load(&g_vnl_stop); r++) {
        char a[PATH_MAX], b[PATH_MAX], c[PATH_MAX];
        snprintf(a, sizeof a, "%s/a_%d_%d", dirpath, tid, r);
        snprintf(b, sizeof b, "%s/b_%d_%d", dirpath, tid, r);
        snprintf(c, sizeof c, "%s/c_%d_%d", dirpath, tid, r);

        int fd = open(a, O_CREAT | O_RDWR | O_TRUNC, 0600);
        if (fd < 0) { atomic_fetch_add(&g_vnl_errno_other, 1); continue; }
        close(fd);

        vnl_marker("link", tid, r);
        if (link(a, b) != 0) atomic_fetch_add(&g_vnl_errno_other, 1);

        vnl_marker("rename", tid, r);
        rename(b, c);

        vnl_marker("unlink", tid, r);
        unlink(c);
        unlink(a);

        atomic_fetch_add(&g_vnl_progress, 1);
    }
    return NULL;
}

// Short-lived threads: create, do one link round, exit. Exercises the path
// where the thread that held the link lock goes away.
static void *vnl_ephemeral(void *arg) {
    int tid = (int)(intptr_t)arg;
    char a[PATH_MAX], b[PATH_MAX];
    snprintf(a, sizeof a, "%s/e_%d", g_vnl_dir.UTF8String, tid);
    snprintf(b, sizeof b, "%s/f_%d", g_vnl_dir.UTF8String, tid);
    int fd = open(a, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    link(a, b);
    unlink(b);
    unlink(a);
    return NULL;
}

void ProbeVNLink(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) { [[ProbeLog shared] log:@"vnlink: no Documents"]; return; }
    g_vnl_dir = [docs[0] stringByAppendingPathComponent:@"vnlink_stress"];
    [[NSFileManager defaultManager] createDirectoryAtPath:g_vnl_dir
                              withIntermediateDirectories:YES attributes:nil error:nil];

    atomic_store(&g_vnl_progress, 0);
    atomic_store(&g_vnl_stop, 0);
    atomic_store(&g_vnl_errno_other, 0);

    [[ProbeLog shared] log:@"vnlink: start %d threads x %d rounds in %@",
        VNL_THREADS, VNL_ROUNDS, g_vnl_dir];

    pthread_t th[VNL_THREADS];
    int started = 0;
    for (int i = 0; i < VNL_THREADS; i++) {
        if (pthread_create(&th[i], NULL, vnl_worker, (void *)(intptr_t)i) == 0) started++;
    }
    [[ProbeLog shared] log:@"vnlink: %d threads created", started];

    // Watchdog: if the counter does not move for 5 s, record a stall.
    int last = 0, stall = 0;
    for (int s = 0; s < 60; s++) {
        sleep(1);
        int now = atomic_load(&g_vnl_progress);
        if (now == last) stall++; else stall = 0;
        last = now;
        if (s % 5 == 0 || stall >= 5)
            [[ProbeLog shared] log:@"vnlink: t=%ds progress=%d stall=%d", s + 1, now, stall];
        if (stall >= 5) {
            [[ProbeLog shared] log:@"vnlink: STALL — no progress for 5s (possible lock hang)"];
            break;
        }
    }
    atomic_store(&g_vnl_stop, 1);
    for (int i = 0; i < started; i++) pthread_join(th[i], NULL);
    [[ProbeLog shared] log:@"vnlink: done progress=%d other_errno=%d",
        atomic_load(&g_vnl_progress), atomic_load(&g_vnl_errno_other)];

    // Ephemeral-thread round.
    int eok = 0;
    for (int i = 0; i < 2000; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, vnl_ephemeral, (void *)(intptr_t)i) == 0) {
            pthread_join(t, NULL);
            eok++;
        }
    }
    [[ProbeLog shared] log:@"vnlink: ephemeral threads=%d", eok];
}
