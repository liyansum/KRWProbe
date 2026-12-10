#import <Foundation/Foundation.h>
#import <sys/ioctl.h>
#import <termios.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>
#import <errno.h>
#import <pthread.h>
#import <dlfcn.h>
#import "ProbeLog.h"
#import "Probes.h"

typedef struct {
    int fd;
    volatile int stop;
} SpecCtx;

static void *SpecIoctlThread(void *arg) {
    SpecCtx *ctx = (SpecCtx *)arg;
    struct winsize ws;
    while (!ctx->stop) {
        ioctl(ctx->fd, TIOCGWINSZ, &ws);
    }
    return NULL;
}

static int OpenPTY(char *slaveOut, size_t slaveOutSize) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) return -1;
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return -1;
    }
    char *name = ptsname(master);
    if (!name) {
        close(master);
        return -1;
    }
    strlcpy(slaveOut, name, slaveOutSize);
    return master;
}

void ProbeSpec_Open(void) {
    char slave[128] = {0};
    int master = OpenPTY(slave, sizeof(slave));
    if (master < 0) {
        [[ProbeLog shared] log:@"spec: posix_openpt/grantpt failed errno=%d", errno];
        return;
    }
    int sfd = open(slave, O_RDWR | O_NOCTTY);
    [[ProbeLog shared] log:@"spec: master=%d slave=%s sfd=%d errno=%d",
        master, slave, sfd, errno];
    if (sfd >= 0) close(sfd);
    close(master);
}

void ProbeSpec_Revoke(void) {
    typedef int (*revoke_fn)(const char *);
    revoke_fn rev = (revoke_fn)dlsym(RTLD_DEFAULT, "revoke");
    if (!rev) {
        [[ProbeLog shared] log:@"spec revoke: revoke() not available; skipping"];
        return;
    }

    char slave[128] = {0};
    int master = OpenPTY(slave, sizeof(slave));
    if (master < 0) {
        [[ProbeLog shared] log:@"spec revoke: pty open failed errno=%d", errno];
        return;
    }
    int sfd = open(slave, O_RDWR | O_NOCTTY);
    if (sfd < 0) {
        [[ProbeLog shared] log:@"spec revoke: slave open failed errno=%d", errno];
        close(master);
        return;
    }

    SpecCtx ctx = { .fd = master, .stop = 0 };
    pthread_t th;
    pthread_create(&th, NULL, SpecIoctlThread, &ctx);

    int lastErr = 0;
    for (int i = 0; i < 200; i++) {
        if (rev(slave) != 0) lastErr = errno;
        usleep(1000);
    }

    ctx.stop = 1;
    pthread_join(th, NULL);
    [[ProbeLog shared] log:@"spec revoke: 200 calls done lastErrno=%d (ENXIO=6 is expected after revoke)", lastErr];
    close(sfd);
    close(master);
}
