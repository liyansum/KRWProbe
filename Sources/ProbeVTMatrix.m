#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#import <CoreVideo/CoreVideo.h>
#import <CoreMedia/CoreMedia.h>
#import <dispatch/dispatch.h>
#include <stdlib.h>
#include <unistd.h>
#import "ProbeLog.h"
#import "Probes.h"

// Batch AVE/VT configuration matrix. Every case gets a fresh session so a
// partially-applied property set cannot contaminate the next case. The case
// name is written to last_case.txt before the session is created, so a kernel
// panic still identifies the exact property/value that was being tested.

static dispatch_semaphore_t gMxSem = NULL;
static NSString *gMxLabel = nil;

static void MxCallback(void *refcon, void *sf, OSStatus status, VTEncodeInfoFlags flags, CMSampleBufferRef sb) {
    size_t bytes = 0;
    if (sb) {
        CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sb);
        if (bb) bytes = CMBlockBufferGetDataLength(bb);
    }
    [[ProbeLog shared] log:@"VT mx [%@] cb st=%d flags=%u bytes=%zu",
        gMxLabel ?: @"?", (int)status, (unsigned)flags, bytes];
    if (gMxSem) dispatch_semaphore_signal(gMxSem);
}

static void MxWriteCase(NSString *name) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs) return;
    NSString *path = [docs stringByAppendingPathComponent:@"last_case.txt"];
    [name writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL];
}

static NSString *MxShort(id v) {
    if ([v isKindOfClass:[NSArray class]]) {
        NSArray *a = (NSArray *)v;
        if (a.count <= 8) return [a description];
        return [NSString stringWithFormat:@"<array %lu: %@ ... %@>",
            (unsigned long)a.count, a.firstObject, a.lastObject];
    }
    return [v description];
}

static NSArray *P(NSString *k, id v) {
    return @[ @[ k, v ] ];
}

static NSArray *P2(NSString *k1, id v1, NSString *k2, id v2) {
    return @[ @[ k1, v1 ], @[ k2, v2 ] ];
}

static NSMutableArray *NumRange(int n, int mod) {
    NSMutableArray *a = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) [a addObject:@(mod > 0 ? (i % mod) : i)];
    return a;
}

static VTCompressionSessionRef MxCreate(int codec, int w, int h) {
    NSDictionary *spec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    CMVideoCodecType ct = codec ? kCMVideoCodecType_H264 : kCMVideoCodecType_HEVC;
    VTCompressionSessionRef s = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h, ct,
                                             (__bridge CFDictionaryRef)spec, NULL, NULL,
                                             MxCallback, NULL, &s);
    if (st != noErr || !s) {
        [[ProbeLog shared] log:@"VT mx create %s %dx%d st=%d",
            codec ? "H264" : "HEVC", w, h, (int)st];
        return NULL;
    }
    return s;
}

static void MxEncode(VTCompressionSessionRef s, int w, int h, int frames, NSString *label) {
    NSDictionary *attrs = @{ (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{} };
    CVPixelBufferRef pb = NULL;
    CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, w, h,
                                      kCVPixelFormatType_32BGRA,
                                      (__bridge CFDictionaryRef)attrs, &pb);
    if (cv != kCVReturnSuccess || !pb) {
        [[ProbeLog shared] log:@"VT mx [%@] pixelbuffer=%d", label, (int)cv];
        return;
    }

    for (int i = 0; i < frames; i++) {
        gMxSem = dispatch_semaphore_create(0);
        gMxLabel = label;
        CMTime pts = CMTimeMake(i, 30);
        CMTime dur = CMTimeMake(1, 30);
        NSDictionary *fp = (i == 0)
            ? @{ (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES }
            : nil;
        VTEncodeInfoFlags flags = 0;
        OSStatus st = VTCompressionSessionEncodeFrame(s, pb, pts, dur,
                                                      (__bridge CFDictionaryRef)fp,
                                                      NULL, &flags);
        [[ProbeLog shared] log:@"VT mx [%@] enc %d st=%d flags=%u", label, i, (int)st, (unsigned)flags];
        if (st == noErr) {
            dispatch_semaphore_wait(gMxSem, dispatch_time(DISPATCH_TIME_NOW, 1500 * NSEC_PER_MSEC));
        }
    }
    VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
    CVPixelBufferRelease(pb);
}

static void MxRunCase(NSString *name, NSArray *pairs, int codec, int w, int h) {
    MxWriteCase(name);
    [[ProbeLog shared] log:@"VT mx === %@ (%s %dx%d) ===",
        name, codec ? "H264" : "HEVC", w, h];

    VTCompressionSessionRef s = MxCreate(codec, w, h);
    if (!s) return;

    for (NSArray *pair in pairs) {
        NSString *key = pair[0];
        id val = pair[1];
        OSStatus st = VTSessionSetProperty((VTSessionRef)s,
                                           (__bridge CFStringRef)key,
                                           (__bridge CFTypeRef)val);
        [[ProbeLog shared] log:@"VT mx [%@] set %@ = %@ -> %d",
            name, key, MxShort(val), (int)st];
    }

    OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
    [[ProbeLog shared] log:@"VT mx [%@] prepare=%d", name, (int)prep];

    if (prep == noErr) {
        MxEncode(s, w, h, 1, name);
    }

    VTCompressionSessionInvalidate(s);
    CFRelease(s);
}

static void MxRunCases(NSArray *cases) {
    for (NSDictionary *c in cases) {
        int codec = c[@"c"] ? [c[@"c"] intValue] : 0;
        int w = c[@"w"] ? [c[@"w"] intValue] : 64;
        int h = c[@"h"] ? [c[@"h"] intValue] : 64;
        MxRunCase(c[@"n"], c[@"p"], codec, w, h);
    }
}

// ---------------------------------------------------------------------------
// ProbeVT_PS: AVE_PSInfo_Make iNum boundary (27.2 adds 0 <= iNum < 21).
// UserParameterSetsIds is the only VT property that appears to feed a list of
// parameter sets into the AVE PS-info array. Sweep the array length through
// the 21-entry boundary first, then the Required*ParameterSetID fields.
// ---------------------------------------------------------------------------
void ProbeVT_PS(void) {
    [[ProbeLog shared] log:@"VT ps: AVE PSInfo iNum boundary sweep"];
    NSMutableArray *cases = [NSMutableArray array];

    NSArray *counts = @[ @1, @2, @3, @10, @11, @12, @15, @20, @21, @22, @23, @24,
                         @32, @48, @64, @128, @256 ];
    for (NSNumber *cn in counts) {
        int n = cn.intValue;
        NSMutableArray *ids = NumRange(n, 64);
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"UPS_HEVC_%d", n],
                            @"p": P(@"UserParameterSetsIds", ids) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"UPS_H264_%d", n],
                            @"p": P(@"UserParameterSetsIds", ids),
                            @"c": @1 }];
    }

    // All-zero / all-63 IDs at the boundary.
    [cases addObject:@{ @"n": @"UPS_HEVC_22_zeros",
                        @"p": P(@"UserParameterSetsIds", NumRange(22, 1)) }];
    NSMutableArray *all63 = [NSMutableArray array];
    for (int i = 0; i < 22; i++) [all63 addObject:@63];
    [cases addObject:@{ @"n": @"UPS_HEVC_22_63",
                        @"p": P(@"UserParameterSetsIds", all63) }];
    [cases addObject:@{ @"n": @"UPS_H264_22_63",
                        @"p": P(@"UserParameterSetsIds", all63),
                        @"c": @1 }];

    // Singular HEVC parameter-set IDs.
    NSArray *ids = @[ @0, @1, @63, @64, @255, @0xFFFFFFFF ];
    for (NSNumber *v in ids) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REQ_SPS_%@", v],
                            @"p": P(@"RequiredHEVCSequenceParameterSetID", v) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REQ_PPS_%@", v],
                            @"p": P(@"RequiredHEVCPictureParameterSetID", v) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REQ_ALPHA_LAYER_%@", v],
                            @"p": P(@"RequiredHEVCVideoParameterSetAlphaLayerID", v) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REQ_REP_IDX_%@", v],
                            @"p": P(@"RequiredHEVCSequenceParameterSetRepFormatIndex", v) }];
    }

    // RepFormat arrays: 27.2 checks vps_num_rep_formats_minus1 < 2.
    NSArray *repCounts = @[ @1, @2, @3, @4, @8, @16 ];
    for (NSNumber *rn in repCounts) {
        int n = rn.intValue;
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REP_CHROMA_%d", n],
                            @"p": P(@"RequiredHEVCVideoParameterSetRepFormatChromaFormatIdcs", NumRange(n, 4)) }];
        NSMutableArray *depths = [NSMutableArray array];
        for (int i = 0; i < n; i++) [depths addObject:@8];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"REP_DEPTH_%d", n],
                            @"p": P(@"RequiredHEVCVideoParameterSetRepFormatBitDepths", depths) }];
    }

    // ChromaQPIndexOffsetMultiPPS: a multi-PPS path that can inflate the
    // parameter-set list without touching UserParameterSetsIds.
    NSArray *ppsCounts = @[ @1, @2, @3, @10, @20, @21, @22, @32, @64 ];
    for (NSNumber *pn in ppsCounts) {
        int n = pn.intValue;
        NSMutableArray *zeros = [NSMutableArray array];
        NSMutableArray *ones = [NSMutableArray array];
        for (int i = 0; i < n; i++) {
            [zeros addObject:@0];
            [ones addObject:@1];
        }
        NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)n];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MULTIPPS_%d", n],
                            @"p": P(@"ChromaQPIndexOffsetMultiPPS", zeros) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MULTIPPS_%d_ones", n],
                            @"p": P(@"ChromaQPIndexOffsetMultiPPS", ones) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MULTIPPS_%d_data", n],
                            @"p": P(@"ChromaQPIndexOffsetMultiPPS", data) }];
    }

    MxRunCases(cases);
}

// ---------------------------------------------------------------------------
// Focused UserParameterSetsIds repro. 11 IDs on HEVC produced a 120-second
// kVTSessionMalfunctionErr callback, a multi-minute CompleteFrames block, and
// then a dart-ave PTE-invalid panic on the next AVE session create. Each probe
// runs exactly one count so the panic (and its DVA) can be attributed.
// ---------------------------------------------------------------------------
static void MxEncodeLong(VTCompressionSessionRef s, int w, int h, NSString *label, int timeoutSec) {
    NSDictionary *attrs = @{ (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{} };
    CVPixelBufferRef pb = NULL;
    CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, w, h,
                                      kCVPixelFormatType_32BGRA,
                                      (__bridge CFDictionaryRef)attrs, &pb);
    if (cv != kCVReturnSuccess || !pb) {
        [[ProbeLog shared] log:@"VT ps2 [%@] pixelbuffer=%d", label, (int)cv];
        return;
    }
    gMxSem = dispatch_semaphore_create(0);
    gMxLabel = label;
    CMTime pts = CMTimeMake(0, 30);
    CMTime dur = CMTimeMake(1, 30);
    NSDictionary *fp = @{ (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES };
    VTEncodeInfoFlags flags = 0;
    OSStatus st = VTCompressionSessionEncodeFrame(s, pb, pts, dur,
                                                  (__bridge CFDictionaryRef)fp, NULL, &flags);
    [[ProbeLog shared] log:@"VT ps2 [%@] enc st=%d flags=%u (wait %ds)",
        label, (int)st, (unsigned)flags, timeoutSec];
    if (st == noErr) {
        dispatch_semaphore_wait(gMxSem, dispatch_time(DISPATCH_TIME_NOW,
                                                      (int64_t)timeoutSec * NSEC_PER_SEC));
    }
    CVPixelBufferRelease(pb);
}

// Fast path: one UPS count, one encode, wait at most 125s for the AVE
// callback (11/12 IDs return -17691 at exactly 120s). No dummy session, no
// CompleteFrames, no invalidate: those are the expensive parts and are only
// needed by the dedicated teardown probe below.
static void PSFast(NSString *tag, int count, int idval, int w, int h) {
    NSMutableArray *ids = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (int i = 0; i < count; i++) [ids addObject:@(idval < 0 ? i : idval)];

    NSString *encName = [tag stringByAppendingString:@"_ENC"];
    MxWriteCase(encName);
    [[ProbeLog shared] log:@"VT ps2 === %@ count=%d ids=%@ %dx%d",
        tag, count, idval < 0 ? @"0..N-1" : [NSString stringWithFormat:@"all %d", idval], w, h];

    VTCompressionSessionRef s = MxCreate(0, w, h);
    if (s) {
        OSStatus st = VTSessionSetProperty((VTSessionRef)s,
            CFSTR("UserParameterSetsIds"), (__bridge CFTypeRef)ids);
        [[ProbeLog shared] log:@"VT ps2 [%@] set UPS=%d", tag, (int)st];
        OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
        [[ProbeLog shared] log:@"VT ps2 [%@] prepare=%d", tag, (int)prep];
        if (prep == noErr) {
            MxEncodeLong(s, w, h, encName, 125);
        }
        // Leak the session; invalidating a malfunctioning AVE session blocks
        // for minutes and is handled by vt_ps11_teardown instead.
    }
    [[ProbeLog shared] log:@"VT ps2 === %@ done", tag];
}

static void PSPrep(NSString *tag, int count, int idval, int w, int h) {
    NSMutableArray *ids = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (int i = 0; i < count; i++) [ids addObject:@(idval < 0 ? i : idval)];

    MxWriteCase([tag stringByAppendingString:@"_PREP"]);
    [[ProbeLog shared] log:@"VT ps2 === %@ prepare-only count=%d %dx%d", tag, count, w, h];
    VTCompressionSessionRef s = MxCreate(0, w, h);
    if (s) {
        OSStatus st = VTSessionSetProperty((VTSessionRef)s,
            CFSTR("UserParameterSetsIds"), (__bridge CFTypeRef)ids);
        [[ProbeLog shared] log:@"VT ps2 [%@] set UPS=%d", tag, (int)st];
        OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
        [[ProbeLog shared] log:@"VT ps2 [%@] prepare=%d", tag, (int)prep];
        // leak
    }
    [[ProbeLog shared] log:@"VT ps2 === %@ done", tag];
}

// Exact v1.5 sequence: UPS11 encode -> 120s malfunction callback ->
// CompleteFrames (long block) -> invalidate/release -> new H264 session.
// The H264 session is deliberately a fresh AVE client, matching the H264_11
// case that was running when the dart-ave PTE-invalid panic fired.
static void PSTeardown(NSString *tag, int count, int idval, int w, int h) {
    NSMutableArray *ids = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (int i = 0; i < count; i++) [ids addObject:@(idval < 0 ? i : idval)];

    MxWriteCase([tag stringByAppendingString:@"_ENC"]);
    [[ProbeLog shared] log:@"VT ps2 === %@ teardown count=%d %dx%d", tag, count, w, h];

    VTCompressionSessionRef s = MxCreate(0, w, h);
    if (!s) return;

    OSStatus st = VTSessionSetProperty((VTSessionRef)s,
        CFSTR("UserParameterSetsIds"), (__bridge CFTypeRef)ids);
    [[ProbeLog shared] log:@"VT ps2 [%@] set UPS=%d", tag, (int)st];
    OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
    [[ProbeLog shared] log:@"VT ps2 [%@] prepare=%d", tag, (int)prep];
    if (prep == noErr) {
        MxEncodeLong(s, w, h, [tag stringByAppendingString:@"_ENC"], 125);
    }

    MxWriteCase([tag stringByAppendingString:@"_CF"]);
    [[ProbeLog shared] log:@"VT ps2 [%@] CompleteFrames begin", tag];
    VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
    [[ProbeLog shared] log:@"VT ps2 [%@] CompleteFrames done", tag];

    MxWriteCase([tag stringByAppendingString:@"_RELEASE"]);
    VTCompressionSessionInvalidate(s);
    CFRelease(s);
    [[ProbeLog shared] log:@"VT ps2 [%@] released", tag];

    MxWriteCase([tag stringByAppendingString:@"_DUMMY"]);
    VTCompressionSessionRef d = MxCreate(1, 64, 64);  // H264, like the v1.5 H264_11 case
    if (d) {
        OSStatus dp = VTCompressionSessionPrepareToEncodeFrames(d);
        [[ProbeLog shared] log:@"VT ps2 [%@] dummy prepare=%d", tag, (int)dp];
        if (dp == noErr) {
            MxEncodeLong(d, 64, 64, [tag stringByAppendingString:@"_DUMMY"], 40);
        }
        // leak the dummy; don't block in invalidate
    }
    [[ProbeLog shared] log:@"VT ps2 === %@ done", tag];
}

void ProbeVT_PS10(void)      { PSFast(@"UPS10", 10, -1, 64, 64); }
void ProbeVT_PS11(void)      { PSFast(@"UPS11", 11, -1, 64, 64); }
void ProbeVT_PS11_63(void)   { PSFast(@"UPS11_63", 11, 63, 64, 64); }
void ProbeVT_PS12(void)      { PSFast(@"UPS12", 12, -1, 64, 64); }
void ProbeVT_PS11_HD(void)   { PSFast(@"UPS11_HD", 11, -1, 1920, 1080); }
void ProbeVT_PS11_Prep(void) { PSPrep(@"UPS11_PREP", 11, -1, 64, 64); }
void ProbeVT_PS11_Teardown(void) { PSTeardown(@"UPS11_TD", 11, -1, 64, 64); }

// Exit/keepalive: leak the malfunctioning UPS session, then either keep the
// process alive (fault while session is alive) or exit(0) (kernel closes the
// AVE user client, the deferred teardown path seen after the v1.7 run).
static void PSExitProps(NSString *tag, int count, int idval, int w, int h, int keepSec, NSArray *extra) {
    NSMutableArray *ids = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (int i = 0; i < count; i++) [ids addObject:@(idval < 0 ? i : idval)];

    MxWriteCase([tag stringByAppendingString:@"_ENC"]);
    [[ProbeLog shared] log:@"VT ps2 === %@ exit-probe count=%d %dx%d extra=%lu",
        tag, count, w, h, (unsigned long)extra.count];

    VTCompressionSessionRef s = MxCreate(0, w, h);
    if (s) {
        for (NSArray *pair in extra) {
            OSStatus es = VTSessionSetProperty((VTSessionRef)s,
                (__bridge CFStringRef)pair[0], (__bridge CFTypeRef)pair[1]);
            [[ProbeLog shared] log:@"VT ps2 [%@] set %@ = %@ -> %d",
                tag, pair[0], pair[1], (int)es];
        }
        OSStatus st = VTSessionSetProperty((VTSessionRef)s,
            CFSTR("UserParameterSetsIds"), (__bridge CFTypeRef)ids);
        [[ProbeLog shared] log:@"VT ps2 [%@] set UPS=%d", tag, (int)st];
        OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
        [[ProbeLog shared] log:@"VT ps2 [%@] prepare=%d", tag, (int)prep];
        if (prep == noErr) {
            MxEncodeLong(s, w, h, [tag stringByAppendingString:@"_ENC"], 125);
        }
        // leak
    }

    MxWriteCase([tag stringByAppendingString:@"_KEEP"]);
    [[ProbeLog shared] log:@"VT ps2 [%@] keepalive %ds (session leaked)", tag, keepSec];
    sleep(keepSec);

    MxWriteCase([tag stringByAppendingString:@"_EXIT"]);
    [[ProbeLog shared] log:@"VT ps2 [%@] exit(0)", tag];
    exit(0);
}

static void PSExit(NSString *tag, int count, int idval, int w, int h, int keepSec) {
    PSExitProps(tag, count, idval, w, h, keepSec, @[]);
}

void ProbeVT_PS11_HD_Exit(void) { PSExit(@"UPS11_HD_EXIT", 11, -1, 1920, 1080, 5); }
void ProbeVT_PS11_64_Exit(void) { PSExit(@"UPS11_64_EXIT", 11, -1, 64, 64, 5); }
void ProbeVT_PS11_HD_Keep(void) { PSExit(@"UPS11_HD_KEEP", 11, -1, 1920, 1080, 300); }
void ProbeVT_PS11_64_Keep(void) { PSExit(@"UPS11_64_KEEP", 11, -1, 64, 64, 300); }

// DVA-shaping sweep: resolution / UPS count / extra AVE properties. Each probe
// leaks one 1080p session and exits; the delayed dart-ave panic's DVA maps the
// offset as a function of the session configuration.
void ProbeVT_PS11_720_Exit(void) {
    PSExit(@"UPS11_720_EXIT", 11, -1, 1280, 720, 5);
}
void ProbeVT_PS11_1080_12_Exit(void) {
    PSExit(@"UPS11_1080_12_EXIT", 12, -1, 1920, 1080, 5);
}
void ProbeVT_PS11_1080_21_Exit(void) {
    PSExit(@"UPS11_1080_21_EXIT", 21, -1, 1920, 1080, 5);
}
void ProbeVT_PS11_1080_NTL8_Exit(void) {
    PSExitProps(@"UPS11_1080_NTL8_EXIT", 11, -1, 1920, 1080, 5,
                @[ @[ @"NumberOfTemporalLayers", @8 ] ]);
}
void ProbeVT_PS11_1080_Odd_Exit(void) {
    PSExit(@"UPS11_1080_ODD_EXIT", 11, -1, 1918, 1080, 5);
}
void ProbeVT_PS11_1080_Odd2_Exit(void) {
    PSExit(@"UPS11_1080_ODD2_EXIT", 11, -1, 1916, 1080, 5);
}
void ProbeVT_PS11_1080_Odd3_Exit(void) {
    PSExit(@"UPS11_1080_ODD3_EXIT", 11, -1, 1914, 1080, 5);
}
void ProbeVT_PS11_1080_Odd4_Exit(void) {
    PSExit(@"UPS11_1080_ODD4_EXIT", 11, -1, 1920, 1078, 5);
}
void ProbeVT_PS11_1080_Odd5_Exit(void) {
    PSExit(@"UPS11_1080_ODD5_EXIT", 11, -1, 1912, 1080, 5);
}
static void MxEncodePB(VTCompressionSessionRef s, CVPixelBufferRef pb, NSString *label, int timeoutSec) {
    gMxSem = dispatch_semaphore_create(0);
    gMxLabel = label;
    CMTime pts = CMTimeMake(0, 30);
    CMTime dur = CMTimeMake(1, 30);
    NSDictionary *fp = @{ (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES };
    VTEncodeInfoFlags flags = 0;
    OSStatus st = VTCompressionSessionEncodeFrame(s, pb, pts, dur,
                                                  (__bridge CFDictionaryRef)fp, NULL, &flags);
    [[ProbeLog shared] log:@"VT ps2 [%@] enc st=%d flags=%u (wait %ds)",
        label, (int)st, (unsigned)flags, timeoutSec];
    if (st == noErr) {
        dispatch_semaphore_wait(gMxSem, dispatch_time(DISPATCH_TIME_NOW,
                                                      (int64_t)timeoutSec * NSEC_PER_SEC));
    }
}

// No-panic check: fill the input IOSurface with 0xAB, encode, then count how
// many bytes changed. If the OOB DMA write lands in the input surface, the
// count is nonzero. A 10-ID control distinguishes encoder-side writes.
static void PSCheck(NSString *tag, int count, int w, int h) {
    NSMutableArray *ids = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (int i = 0; i < count; i++) [ids addObject:@(i)];

    MxWriteCase([tag stringByAppendingString:@"_ENC"]);
    [[ProbeLog shared] log:@"VT ps2 === %@ input-check count=%d %dx%d", tag, count, w, h];

    VTCompressionSessionRef s = MxCreate(0, w, h);
    if (!s) { exit(0); }

    OSStatus st = VTSessionSetProperty((VTSessionRef)s,
        CFSTR("UserParameterSetsIds"), (__bridge CFTypeRef)ids);
    [[ProbeLog shared] log:@"VT ps2 [%@] set UPS=%d", tag, (int)st];
    OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
    [[ProbeLog shared] log:@"VT ps2 [%@] prepare=%d", tag, (int)prep];

    NSDictionary *attrs = @{ (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{} };
    CVPixelBufferRef pb = NULL;
    CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, w, h,
                                      kCVPixelFormatType_32BGRA,
                                      (__bridge CFDictionaryRef)attrs, &pb);
    if (cv != kCVReturnSuccess || !pb) {
        [[ProbeLog shared] log:@"VT ps2 [%@] pixelbuffer=%d", tag, (int)cv];
        exit(0);
    }

    CVPixelBufferLockBaseAddress(pb, 0);
    uint8_t *base = CVPixelBufferGetBaseAddress(pb);
    size_t bpr = CVPixelBufferGetBytesPerRow(pb);
    size_t height = CVPixelBufferGetHeight(pb);
    if (base) memset(base, 0xAB, bpr * height);
    CVPixelBufferUnlockBaseAddress(pb, 0);

    if (prep == noErr) {
        MxEncodePB(s, pb, [tag stringByAppendingString:@"_ENC"], 125);
    }

    CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
    base = CVPixelBufferGetBaseAddress(pb);
    size_t changed = 0;
    size_t first = (size_t)-1;
    if (base) {
        for (size_t y = 0; y < height; y++) {
            const uint8_t *row = base + y * bpr;
            for (size_t x = 0; x < bpr; x++) {
                if (row[x] != 0xAB) {
                    if (first == (size_t)-1) first = y * bpr + x;
                    changed++;
                }
            }
        }
    }
    CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);

    [[ProbeLog shared] log:@"VT ps2 [%@] input changed=%zu first=0x%zx bpr=%zu h=%zu",
        tag, changed, first, bpr, height];

    CVPixelBufferRelease(pb);
    exit(0);
}

void ProbeVT_PS11_1080_10_Check(void) { PSCheck(@"UPS11_1080_10_CHECK", 10, 1920, 1080); }
void ProbeVT_PS11_1080_21_Check(void) { PSCheck(@"UPS11_1080_21_CHECK", 21, 1920, 1080); }

void ProbeVT_PS11_1080_20_Exit(void) {
    PSExit(@"UPS11_1080_20_EXIT", 20, -1, 1920, 1080, 5);
}

// ---------------------------------------------------------------------------
// ProbeVT_LayerCfg: temporal layers, slices, base layer rate, temporal-level
// combinations and the H.264 log2_max field. These map to the 27.2
// iNumOfTemporalLayer / sSliceMap.iNum / VPS sub-layer checks.
// ---------------------------------------------------------------------------
void ProbeVT_LayerCfg(void) {
    [[ProbeLog shared] log:@"VT layercfg: temporal/slice/base-layer sweep"];
    NSMutableArray *cases = [NSMutableArray array];

    NSArray *ntl = @[ @0, @1, @2, @7, @8, @9, @15, @31, @63, @255, @(-1), @0x7fffffff ];
    for (NSNumber *v in ntl) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"NTL_HEVC_%@", v],
                            @"p": P(@"NumberOfTemporalLayers", v) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"NTL_H264_%@", v],
                            @"p": P(@"NumberOfTemporalLayers", v),
                            @"c": @1 }];
    }

    NSArray *nos = @[ @0, @1, @2, @31, @32, @33, @63, @64, @255, @4096, @0xFFFFFFFF ];
    for (NSNumber *v in nos) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"NOS_HEVC_%@", v],
                            @"p": P(@"NumberOfSlices", v) }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"NOS_H264_%@", v],
                            @"p": P(@"NumberOfSlices", v),
                            @"c": @1 }];
    }

    NSArray *blfr = @[ @0, @1, @15, @30, @60, @120, @0x7fffffff, @(-1) ];
    for (NSNumber *v in blfr) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"BLFR_%@", v],
                            @"p": P(@"BaseLayerFrameRate", v) }];
    }

    NSArray *tlcombos = @[
        @[ @0 ], @[ @0, @1 ], @[ @0, @1, @2 ], @[ @0, @1, @2, @3 ],
        @[ @0, @1, @2, @3, @4, @5, @6, @7 ],
        @[ @0, @1, @2, @3, @4, @5, @6, @7, @8, @9, @10, @11, @12, @13, @14, @15 ],
    ];
    for (NSArray *v in tlcombos) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"TLCOMBO_%lu", (unsigned long)v.count],
                            @"p": P(@"HEVCTemporalLevelInfoCombinations", v) }];
    }

    [cases addObject:@{ @"n": @"TIDNEST_YES", @"p": P(@"TemporalIDNestingFlag", @YES) }];
    [cases addObject:@{ @"n": @"TIDNEST_NO",  @"p": P(@"TemporalIDNestingFlag", @NO) }];
    [cases addObject:@{ @"n": @"ATC_YES", @"p": P(@"AllowTemporalCompression", @YES) }];
    [cases addObject:@{ @"n": @"ATC_NO",  @"p": P(@"AllowTemporalCompression", @NO) }];
    [cases addObject:@{ @"n": @"OPEN_GOP", @"p": P(@"AllowOpenGOP", @YES) }];
    [cases addObject:@{ @"n": @"WEIGHTED_PRED", @"p": P(@"EnableWeightedPrediction", @YES) }];
    [cases addObject:@{ @"n": @"FORCE_REF_UNCOMP", @"p": P(@"ForceRefUncompressed", @YES) }];

    NSArray *spacing = @[ @0, @1, @0x7fffffff ];
    for (NSNumber *v in spacing) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MULTIREF_%@", v],
                            @"p": P2(@"EnableMultiReferenceP", @YES, @"MultiReferencePSpacing", v) }];
    }

    NSArray *log2v = @[ @0, @1, @2, @8, @12, @16, @255, @(-1) ];
    for (NSNumber *v in log2v) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"LOG2MAX_%@", v],
                            @"p": P(@"log2_max_minus4", v),
                            @"c": @1 }];
    }

    MxRunCases(cases);
}

// ---------------------------------------------------------------------------
// ProbeVT_MCTF: EnableMCTF is the feature whose validation function is new in
// 27.2 (AVE_Client_CheckMCTFInfo). Combine it with the layer/slice/rate fields.
// ---------------------------------------------------------------------------
void ProbeVT_MCTF(void) {
    [[ProbeLog shared] log:@"VT mctf: EnableMCTF combinations"];
    NSMutableArray *cases = [NSMutableArray array];

    [cases addObject:@{ @"n": @"MCTF_HEVC", @"p": P(@"EnableMCTF", @YES) }];
    [cases addObject:@{ @"n": @"MCTF_H264", @"p": P(@"EnableMCTF", @YES), @"c": @1 }];

    NSArray *ntl = @[ @0, @8, @9, @255, @0x7fffffff ];
    for (NSNumber *v in ntl) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MCTF_NTL_%@", v],
                            @"p": P2(@"EnableMCTF", @YES, @"NumberOfTemporalLayers", v) }];
    }

    NSArray *nos = @[ @0, @32, @33, @0xFFFFFFFF ];
    for (NSNumber *v in nos) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MCTF_NOS_%@", v],
                            @"p": P2(@"EnableMCTF", @YES, @"NumberOfSlices", v) }];
    }

    NSArray *blfr = @[ @0, @1, @0x7fffffff ];
    for (NSNumber *v in blfr) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MCTF_BLFR_%@", v],
                            @"p": P2(@"EnableMCTF", @YES, @"BaseLayerFrameRate", v) }];
    }

    NSArray *lat = @[ @0, @1, @2, @3, @0xFFFFFFFF ];
    for (NSNumber *v in lat) {
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MCTF_LAT_%@", v],
                            @"p": P2(@"EnableMCTF", @YES, @"MCTFLatencyMode", v) }];
    }

    NSArray *combo = @[ @0, @1, @2, @3, @4, @5, @6, @7 ];
    [cases addObject:@{ @"n": @"MCTF_TLCOMBO_8",
                        @"p": @[ @[ @"EnableMCTF", @YES ],
                                 @[ @"HEVCTemporalLevelInfoCombinations", combo ] ] }];
    [cases addObject:@{ @"n": @"MCTF_NTL8_NOS33",
                        @"p": @[ @[ @"EnableMCTF", @YES ],
                                 @[ @"NumberOfTemporalLayers", @8 ],
                                 @[ @"NumberOfSlices", @33 ] ] }];

    MxRunCases(cases);
}

// ---------------------------------------------------------------------------
// ProbeVT_Aux: auxiliary (alpha/depth) layers and MV-HEVC parameter-set ID
// arrays. 27.2 adds iLayerNum <= 2 and MVHEVC VPS checks, so these arrays are
// the remaining route to inflate the layer/PS counts after VT clamps
// MVHEVCVideoLayerIDs itself.
// ---------------------------------------------------------------------------
void ProbeVT_Aux(void) {
    [[ProbeLog shared] log:@"VT aux: alpha/depth/aux-layer ID sweeps"];
    NSMutableArray *cases = [NSMutableArray array];

    [cases addObject:@{ @"n": @"AUX_ALPHA", @"p": P(@"EncodesAlpha", @YES), @"w": @1920, @"h": @1080 }];
    [cases addObject:@{ @"n": @"AUX_DEPTH", @"p": P(@"EncodesDepth", @YES), @"w": @1920, @"h": @1080 }];
    [cases addObject:@{ @"n": @"AUX_BOTH",
                        @"p": P2(@"EncodesAlpha", @YES, @"EncodesDepth", @YES),
                        @"w": @1920, @"h": @1080 }];

    NSArray *counts = @[ @1, @2, @3, @8, @16 ];
    for (NSNumber *cn in counts) {
        int n = cn.intValue;
        NSMutableArray *ids = NumRange(n, 64);
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"AUX_ALPHA_LAYERIDS_%d", n],
                            @"p": P2(@"EncodesAlpha", @YES, @"HEVCAuxiliaryLayerIDs", ids),
                            @"w": @1920, @"h": @1080 }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"AUX_DEPTH_IDS_%d", n],
                            @"p": P2(@"EncodesDepth", @YES, @"HEVCAuxiliaryIDs", ids),
                            @"w": @1920, @"h": @1080 }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"AUX_BOTH_LAYERIDS_%d", n],
                            @"p": @[ @[ @"EncodesAlpha", @YES ],
                                     @[ @"EncodesDepth", @YES ],
                                     @[ @"HEVCAuxiliaryLayerIDs", ids ] ],
                            @"w": @1920, @"h": @1080 }];
    }

    // AuxiliaryLayerProperties: try both lower-case and capitalized key styles.
    NSArray *propStyles = @[
        @{ @"profile": @0, @"width": @1920, @"height": @1080 },
        @{ @"Profile": @0, @"Width": @1920, @"Height": @1080 },
    ];
    for (NSUInteger si = 0; si < propStyles.count; si++) {
        for (NSNumber *cn in @[ @1, @2, @4, @8 ]) {
            int n = cn.intValue;
            NSMutableArray *arr = [NSMutableArray array];
            for (int i = 0; i < n; i++) [arr addObject:propStyles[si]];
            [cases addObject:@{ @"n": [NSString stringWithFormat:@"AUX_PROPS_%lu_%d",
                                        (unsigned long)si, n],
                                @"p": P2(@"EncodesAlpha", @YES, @"AuxiliaryLayerProperties", arr),
                                @"w": @1920, @"h": @1080 }];
        }
    }

    // MV-HEVC parameter-set ID arrays.
    NSArray *mvCounts = @[ @1, @2, @3, @8, @16 ];
    for (NSNumber *cn in mvCounts) {
        int n = cn.intValue;
        NSMutableArray *ids = NumRange(n, 64);
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MV_SPSIDS_%d", n],
                            @"p": P(@"RequiredMVHEVCSequenceParameterSetIDs", ids),
                            @"w": @1920, @"h": @1080 }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MV_PPSIDS_%d", n],
                            @"p": P(@"RequiredMVHEVCPictureParameterSetIDs", ids),
                            @"w": @1920, @"h": @1080 }];
        [cases addObject:@{ @"n": [NSString stringWithFormat:@"MV_ALPHAIDS_%d", n],
                            @"p": P(@"RequiredMVHEVCVideoParameterSetAlphaVideoLayerIDs", ids),
                            @"w": @1920, @"h": @1080 }];
    }

    // 63-filled arrays at the VPS max_layer_id boundary.
    NSMutableArray *ids63 = [NSMutableArray array];
    for (int i = 0; i < 16; i++) [ids63 addObject:@63];
    [cases addObject:@{ @"n": @"MV_SPSIDS_16_63",
                        @"p": P(@"RequiredMVHEVCSequenceParameterSetIDs", ids63),
                        @"w": @1920, @"h": @1080 }];
    [cases addObject:@{ @"n": @"MV_ALPHAIDS_16_63",
                        @"p": P(@"RequiredMVHEVCVideoParameterSetAlphaVideoLayerIDs", ids63),
                        @"w": @1920, @"h": @1080 }];

    MxRunCases(cases);
}
