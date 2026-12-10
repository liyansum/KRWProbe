#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#import <CoreVideo/CoreVideo.h>
#import <CoreMedia/CoreMedia.h>
#import <dispatch/dispatch.h>
#import "ProbeLog.h"
#import "Probes.h"

static dispatch_semaphore_t gVTSem = NULL;

static void VTEncoderCallback(void *refcon, void *sourceFrameRefCon, OSStatus status, VTEncodeInfoFlags flags, CMSampleBufferRef sampleBuffer) {
    size_t bytes = 0;
    if (sampleBuffer) {
        CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sampleBuffer);
        if (bb) bytes = CMBlockBufferGetDataLength(bb);
    }
    [[ProbeLog shared] log:@"VT: callback status=%d flags=%u sample=%p bytes=%zu",
        (int)status, (unsigned)flags, sampleBuffer, bytes];
    if (gVTSem) dispatch_semaphore_signal(gVTSem);
}

static void TryCodec(CMVideoCodecType codec, const char *name) {
    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, 64, 64, codec,
                                             NULL, NULL, NULL,
                                             VTEncoderCallback, NULL, &session);
    [[ProbeLog shared] log:@"VT: %s create status=%d session=%p", name, (int)st, session];
    if (st != noErr || !session) return;

    CVPixelBufferRef pb = NULL;
    NSDictionary *attrs = @{ (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{} };
    CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, 64, 64,
                                      kCVPixelFormatType_32BGRA,
                                      (__bridge CFDictionaryRef)attrs, &pb);
    if (cv != kCVReturnSuccess || !pb) {
        [[ProbeLog shared] log:@"VT: %s pixel buffer failed cv=%d", name, (int)cv];
        VTCompressionSessionInvalidate(session);
        CFRelease(session);
        return;
    }

    gVTSem = dispatch_semaphore_create(0);
    CMTime pts = CMTimeMake(0, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags flags = 0;
    st = VTCompressionSessionEncodeFrame(session, pb, pts, dur, NULL, NULL, &flags);
    [[ProbeLog shared] log:@"VT: %s encode status=%d flags=%u", name, (int)st, (unsigned)flags];
    if (st == noErr) {
        dispatch_semaphore_wait(gVTSem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
    }
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    CVPixelBufferRelease(pb);
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
}

void ProbeVT_Encode(void) {
    [[ProbeLog shared] log:@"VT: H.264/HEVC encode reachability test"];
    TryCodec(kCMVideoCodecType_H264, "H264");
    TryCodec(kCMVideoCodecType_HEVC, "HEVC");
}

void ProbeVT_Dims(void) {
    NSDictionary *spec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    struct { int32_t w, h; const char *name; } dims[] = {
        { 64, 64, "64x64" },
        { 0, 0, "0x0" },
        { 1, 1, "1x1" },
        { 0x4000, 0x4000, "16k^2" },
        { 0x8000, 0x8000, "32k^2" },
        { 0xFFFF, 0xFFFF, "65535^2" },
        { 0x10000, 0x10000, "64k^2" },
        { 0x7fffffff, 2, "INT_MAXx2" },
    };
    for (int c = 0; c < 2; c++) {
        CMVideoCodecType codec = c ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
        const char *cn = c ? "HEVC" : "H264";
        for (size_t i = 0; i < sizeof(dims) / sizeof(dims[0]); i++) {
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, dims[i].w, dims[i].h,
                                                     codec, (__bridge CFDictionaryRef)spec,
                                                     NULL, NULL, VTEncoderCallback, NULL, &s);
            [[ProbeLog shared] log:@"VT dims: %s %s (%dx%d) create=%d session=%p",
                cn, dims[i].name, dims[i].w, dims[i].h, (int)st, s];
            if (s) {
                VTCompressionSessionInvalidate(s);
                CFRelease(s);
            }
        }
    }
}

void ProbeVT_Prepare(void) {
    NSDictionary *spec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    struct { int32_t w, h; const char *name; } dims[] = {
        { 0x4000, 0x4000, "16k^2" },
        { 0x8000, 0x8000, "32k^2" },
        { 0xFFFF, 0xFFFF, "65535^2" },
        { 0x10000, 0x10000, "64k^2" },
        { 0x7fffffff, 2, "INT_MAXx2" },
    };
    for (int c = 0; c < 2; c++) {
        CMVideoCodecType codec = c ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
        const char *cn = c ? "HEVC" : "H264";
        for (size_t i = 0; i < sizeof(dims) / sizeof(dims[0]); i++) {
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, dims[i].w, dims[i].h,
                                                     codec, (__bridge CFDictionaryRef)spec,
                                                     NULL, NULL, VTEncoderCallback, NULL, &s);
            [[ProbeLog shared] log:@"VT prep: %s %s create=%d session=%p",
                cn, dims[i].name, (int)st, s];
            if (!s) continue;

            OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
            [[ProbeLog shared] log:@"VT prep: %s %s prepare=%d",
                cn, dims[i].name, (int)prep];

            if (prep == noErr) {
                CVPixelBufferRef pb = NULL;
                NSDictionary *attrs = @{ (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{} };
                CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, 64, 64,
                                                  kCVPixelFormatType_32BGRA,
                                                  (__bridge CFDictionaryRef)attrs, &pb);
                if (cv == kCVReturnSuccess && pb) {
                    gVTSem = dispatch_semaphore_create(0);
                    CMTime pts = CMTimeMake(0, 30);
                    CMTime dur = CMTimeMake(1, 30);
                    VTEncodeInfoFlags flags = 0;
                    OSStatus enc = VTCompressionSessionEncodeFrame(s, pb, pts, dur, NULL, NULL, &flags);
                    [[ProbeLog shared] log:@"VT prep: %s %s small-frame encode=%d flags=%u",
                        cn, dims[i].name, (int)enc, (unsigned)flags];
                    if (enc == noErr) {
                        dispatch_semaphore_wait(gVTSem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
                    }
                    CVPixelBufferRelease(pb);
                }
                VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
            }

            VTCompressionSessionInvalidate(s);
            CFRelease(s);
        }
    }
}

void ProbeVT_BigFrame(void) {
    NSDictionary *spec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    struct { size_t w, h, bpr; const char *name; } dims[] = {
        { 0x4000, 0x4000, 0x10000, "16k^2" },
        { 0x8000, 0x8000, 0x20000, "32k^2" },
        { 0xFFFF, 0xFFFF, 0x3FFFC, "65535^2" },
        { 0x10000, 0x10000, 0x40000, "64k^2" },
    };

    static uint8_t backing[0x10000];
    memset(backing, 0x41, sizeof(backing));

    for (int c = 0; c < 2; c++) {
        CMVideoCodecType codec = c ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
        const char *cn = c ? "HEVC" : "H264";
        for (size_t i = 0; i < sizeof(dims) / sizeof(dims[0]); i++) {
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, (int32_t)dims[i].w,
                                                     (int32_t)dims[i].h, codec,
                                                     (__bridge CFDictionaryRef)spec,
                                                     NULL, NULL, VTEncoderCallback, NULL, &s);
            [[ProbeLog shared] log:@"VT big: %s %s create=%d session=%p",
                cn, dims[i].name, (int)st, s];
            if (!s) continue;

            OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
            [[ProbeLog shared] log:@"VT big: %s %s prepare=%d", cn, dims[i].name, (int)prep];

            CVPixelBufferRef pb = NULL;
            CVReturn cv = CVPixelBufferCreateWithBytes(kCFAllocatorDefault,
                                                       dims[i].w, dims[i].h,
                                                       kCVPixelFormatType_32BGRA,
                                                       backing, dims[i].bpr,
                                                       NULL, NULL, NULL, &pb);
            [[ProbeLog shared] log:@"VT big: %s %s pixelbuffer=%d pb=%p",
                cn, dims[i].name, (int)cv, pb];

            if (prep == noErr && cv == kCVReturnSuccess && pb) {
                gVTSem = dispatch_semaphore_create(0);
                CMTime pts = CMTimeMake(0, 30);
                CMTime dur = CMTimeMake(1, 30);
                VTEncodeInfoFlags flags = 0;
                OSStatus enc = VTCompressionSessionEncodeFrame(s, pb, pts, dur, NULL, NULL, &flags);
                [[ProbeLog shared] log:@"VT big: %s %s encode=%d flags=%u",
                    cn, dims[i].name, (int)enc, (unsigned)flags];
                if (enc == noErr) {
                    dispatch_semaphore_wait(gVTSem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
                }
                VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
            }

            if (pb) CVPixelBufferRelease(pb);
            VTCompressionSessionInvalidate(s);
            CFRelease(s);
        }
    }
}

// Dump the encoder's supported-property dictionary. This lists both public and
// private VT keys, which tells us which AVE session-config fields are reachable.
void ProbeVT_Props(void) {
    NSDictionary *spec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    CMVideoCodecType codecs[] = { kCMVideoCodecType_HEVC, kCMVideoCodecType_H264 };
    const char *names[] = { "HEVC", "H264" };

    for (int c = 0; c < 2; c++) {
        VTCompressionSessionRef s = NULL;
        OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, 1920, 1080, codecs[c],
                                                 (__bridge CFDictionaryRef)spec, NULL, NULL,
                                                 VTEncoderCallback, NULL, &s);
        [[ProbeLog shared] log:@"VT props: %s create=%d session=%p", names[c], (int)st, s];
        if (!s) continue;

        CFDictionaryRef dict = NULL;
        OSStatus ps = VTSessionCopySupportedPropertyDictionary((VTSessionRef)s, &dict);
        [[ProbeLog shared] log:@"VT props: %s supported status=%d count=%ld",
            names[c], (int)ps, dict ? (long)CFDictionaryGetCount(dict) : -1];

        if (dict) {
            CFIndex n = CFDictionaryGetCount(dict);
            if (n > 0) {
                const void **keys = malloc(sizeof(void *) * (size_t)n);
                if (keys) {
                    CFDictionaryGetKeysAndValues(dict, keys, NULL);
                    for (CFIndex i = 0; i < n; i++) {
                        NSString *key = (__bridge NSString *)keys[i];
                        if (![key isKindOfClass:[NSString class]]) continue;
                        NSString *low = key.lowercaseString;
                        BOOL interesting = [low containsString:@"layer"] ||
                                           [low containsString:@"slice"] ||
                                           [low containsString:@"temporal"] ||
                                           [low containsString:@"mvhevc"] ||
                                           [low containsString:@"vps"] ||
                                           [low containsString:@"gop"] ||
                                           [low containsString:@"multiview"] ||
                                           [low containsString:@"view"];
                        [[ProbeLog shared] log:@"VT prop %s: %@%@", names[c], key,
                            interesting ? @"  <--" : @""];
                    }
                    free(keys);
                }
            }
            CFRelease(dict);
        }

        VTCompressionSessionInvalidate(s);
        CFRelease(s);
    }
}

// MV-HEVC layer-id probe: RequestedMVHEVC layer lists with >2 entries and
// layer IDs at the VPS limit (63). AVE_Client_CheckInfo in 27.2 adds
// 0 < iLayerNum <= 2 and vps_max_layer_id < 63, so these values are exactly
// the fields the old kernel trusted.
void ProbeVT_MVHEVC(void) {
    if (@available(iOS 17.0, *)) {
        NSDictionary *spec = @{
            (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
            (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
        };
        NSArray<NSArray<NSNumber *> *> *cases = @[
            @[ @0, @1 ],
            @[ @0, @1, @2 ],
            @[ @0, @1, @2, @3 ],
            @[ @0, @1, @2, @3, @4, @5, @6, @7 ],
            @[ @0, @1, @2, @3, @4, @5, @6, @7, @8, @9, @10, @11, @12, @13, @14, @15 ],
            @[ @62, @63 ],
            @[ @63 ],
        ];

        for (NSUInteger ci = 0; ci < cases.count; ci++) {
            NSArray<NSNumber *> *layers = cases[ci];
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, 1920, 1080,
                                                     kCMVideoCodecType_HEVC,
                                                     (__bridge CFDictionaryRef)spec,
                                                     NULL, NULL, VTEncoderCallback, NULL, &s);
            [[ProbeLog shared] log:@"VT mvhevc[%lu]: layers=%lu create=%d session=%p",
                (unsigned long)ci, (unsigned long)layers.count, (int)st, s];
            if (!s) continue;

            OSStatus ls = VTSessionSetProperty((VTSessionRef)s,
                kVTCompressionPropertyKey_MVHEVCVideoLayerIDs, (__bridge CFTypeRef)layers);
            NSMutableArray<NSNumber *> *views = [NSMutableArray arrayWithCapacity:layers.count];
            for (NSUInteger i = 0; i < layers.count; i++) [views addObject:@(i)];
            OSStatus vs = VTSessionSetProperty((VTSessionRef)s,
                kVTCompressionPropertyKey_MVHEVCViewIDs, (__bridge CFTypeRef)views);
            [[ProbeLog shared] log:@"VT mvhevc[%lu]: setLayerIDs=%d setViewIDs=%d layers=%@",
                (unsigned long)ci, (int)ls, (int)vs, layers];

            OSStatus prep = VTCompressionSessionPrepareToEncodeFrames(s);
            [[ProbeLog shared] log:@"VT mvhevc[%lu]: prepare=%d", (unsigned long)ci, (int)prep];

            VTCompressionSessionInvalidate(s);
            CFRelease(s);
        }
    } else {
        [[ProbeLog shared] log:@"VT mvhevc: requires iOS 17"];
    }
}
