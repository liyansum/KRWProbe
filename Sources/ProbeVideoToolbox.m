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
