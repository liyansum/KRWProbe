#import "ProbeRunner.h"
#import "ProbeLog.h"
#import "Probes.h"

@interface ProbeRunner ()
@property (nonatomic, assign) BOOL running;
@end

@implementation ProbeRunner

+ (instancetype)shared {
    static ProbeRunner *obj = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ obj = [[ProbeRunner alloc] init]; });
    return obj;
}

- (NSArray<NSString *> *)safeNames {
    return @[ @"env", @"reach", @"gpu_env", @"metal_env", @"vt_encode", @"vt_prepare", @"vt_props", @"vt_mvhevc", @"vt_dims", @"infoleak", @"ave_open", @"iosurface_smoke", @"igmp_open", @"spec_open", @"scaler_safe", @"jpeg_sel", @"ane_path", @"dump_fw", @"necp", @"vnlink" ];
}

- (NSArray<NSString *> *)riskyNames {
    return @[ @"avd_decode", @"iosurface_uaf", @"f1oob", @"iogpu_race",
              @"jpeg_sweep", @"gpu_pressure", @"gpu_uaf_churn", @"gpu_purge_evict", @"scaler_sync", @"scaler_ovf_a", @"scaler_tileext", @"scaler_compressed",
              @"scaler_shape", @"scaler_alias_a", @"scaler_alias_b",
              @"vt_ps11_1080_10_check", @"vt_ps11_1080_21_check",
              @"vnlink_race" ];
}

- (NSArray<NSString *> *)aneNames {
    return @[ @"ane_load", @"ane_text_kernel", @"ane_text_ane",
              @"ane_fvmlib_kernel", @"ane_all_kernel" ];
}

- (void)runSafeQueue {
    [self runQueue:self.safeNames key:@"safeIndexV11"];
}

- (void)runRiskyQueue {
    [self runQueue:self.riskyNames key:@"riskyIndexV26"];
}

- (void)runANEQueue {
    [self runQueue:self.aneNames key:@"aneIndexV1"];
}

- (void)skipRisky {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger i = [d integerForKey:@"riskyIndexV26"];
    NSInteger n = (NSInteger)self.riskyNames.count;
    if (i < 0) i = 0;
    if (i < n) i++;
    [d setInteger:i forKey:@"riskyIndexV26"];
    [d removeObjectForKey:@"riskyIndexV26.last"];
    [d synchronize];
    [[ProbeLog shared] log:@"skip: risky queue -> %ld/%lu", (long)i, (unsigned long)n];
}

- (void)skipANE {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger i = [d integerForKey:@"aneIndexV1"];
    NSInteger n = (NSInteger)self.aneNames.count;
    if (i < 0) i = 0;
    if (i < n) i++;
    [d setInteger:i forKey:@"aneIndexV1"];
    [d removeObjectForKey:@"aneIndexV1.last"];
    [d synchronize];
    [[ProbeLog shared] log:@"skip: ane queue -> %ld/%lu", (long)i, (unsigned long)n];
}

static NSString *QueueResetPath(void) {
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = dirs.firstObject ?: NSTemporaryDirectory();
    return [docs stringByAppendingPathComponent:@"queue_reset.txt"];
}

static NSString *QueueStamp(void) {
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyy-MM-dd HH:mm:ss";
    return [fmt stringFromDate:[NSDate date]];
}

// Scan probes.jsonl for the highest risky index that has actually started.
// This is independent of UserDefaults, so an exit(0)/panic probe still advances
// the queue on the next launch. Begins before the last Reset are ignored.
- (NSInteger)logResumeIndexForNames:(NSArray<NSString *> *)names {
    NSString *text = [NSString stringWithContentsOfFile:[[ProbeLog shared] jsonlPath]
                                               encoding:NSUTF8StringEncoding error:NULL];
    if (!text.length) return -1;
    NSString *reset = [NSString stringWithContentsOfFile:QueueResetPath()
                                                encoding:NSUTF8StringEncoding error:NULL];
    NSInteger maxIdx = -1;
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        if (!line.length) continue;
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if (![obj isKindOfClass:[NSDictionary class]]) continue;
        if (![obj[@"event"] isEqualToString:@"begin"]) continue;
        NSString *name = obj[@"name"];
        NSNumber *idx = obj[@"index"];
        NSString *ts = obj[@"ts"];
        if (![name isKindOfClass:[NSString class]] || ![idx isKindOfClass:[NSNumber class]]) continue;
        if (![names containsObject:name]) continue;
        if (reset.length && [ts isKindOfClass:[NSString class]] &&
            [ts compare:reset] != NSOrderedDescending) continue;
        if (idx.integerValue > maxIdx) maxIdx = idx.integerValue;
    }
    // Old logs may contain a same-named probe at an index beyond this shorter
    // queue; ignore that rather than marking the queue complete.
    if (maxIdx >= (NSInteger)names.count) maxIdx = -1;
    return maxIdx;
}

- (void)runQueue:(NSArray<NSString *> *)names key:(NSString *)key {
    @synchronized (self) {
        if (self.running) {
            [[ProbeLog shared] log:@"queue %@ already running", key];
            return;
        }
        self.running = YES;
    }

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
        NSInteger stored = [d integerForKey:key];
        NSInteger logMax = [self logResumeIndexForNames:names];
        NSInteger start = stored;
        if (logMax + 1 > start) start = logMax + 1;
        if (start < 0) start = 0;

        if (start >= (NSInteger)names.count) {
            [[ProbeLog shared] log:@"queue %@ already complete (%ld/%lu) — Reset to rerun",
                key, (long)start, (unsigned long)names.count];
            @synchronized (self) { self.running = NO; }
            return;
        }

        NSString *lastKey = [key stringByAppendingString:@".last"];
        NSString *last = [d stringForKey:lastKey];
        if (last.length && start < (NSInteger)names.count && [names[start] isEqualToString:last]) {
            [[ProbeLog shared] log:@"resume: previous probe %@ did not finish (panic/exit) — skipping", last];
            start++;
            [d setInteger:start forKey:key];
            [d removeObjectForKey:lastKey];
            [d synchronize];
        }
        if (start >= (NSInteger)names.count) {
            [[ProbeLog shared] log:@"queue %@ complete after skip", key];
            @synchronized (self) { self.running = NO; }
            return;
        }

        [[ProbeLog shared] log:@"queue %@ start at %ld/%lu", key, (long)start, (unsigned long)names.count];

        for (NSInteger i = start; i < (NSInteger)names.count; i++) {
            NSString *name = names[i];
            // Reserve the next index before running. exit(0)/panic probes never
            // reach the end of the loop, so this is what makes resume advance.
            [d setInteger:i + 1 forKey:key];
            [d setObject:name forKey:lastKey];
            [d synchronize];
            [[ProbeLog shared] begin:name index:i];
            @autoreleasepool {
                [self runProbeNamed:name];
            }
            [[ProbeLog shared] end:name result:@"ok"];
            [d removeObjectForKey:lastKey];
            [d synchronize];
        }

        [[ProbeLog shared] log:@"queue %@ complete", key];
        @synchronized (self) {
            self.running = NO;
        }
    });
}

- (void)runProbeNamed:(NSString *)name {
    if ([name isEqualToString:@"env"])                 { ProbeEnv(); return; }
    if ([name isEqualToString:@"reach"])               { ProbeReach(); return; }
    if ([name isEqualToString:@"jpeg_sel"])            { ProbeJPEG_Selectors(); return; }
    if ([name isEqualToString:@"ane_path"])            { ProbeANEPath(); return; }
    if ([name isEqualToString:@"dump_fw"])             { ProbeDumpFrameworks(); return; }
    if ([name isEqualToString:@"necp"])                { ProbeNECP(); return; }
    if ([name isEqualToString:@"vnlink"])              { ProbeVNLink(); return; }
    if ([name isEqualToString:@"vnlink_race"])         { ProbeVNLinkRace(); return; }
    if ([name isEqualToString:@"jpeg_sweep"])          { ProbeJPEG_Sweep(); return; }
    if ([name isEqualToString:@"gpu_env"])             { ProbeGPUEnv(); return; }
    if ([name isEqualToString:@"gpu_pressure"])        { ProbeGPUPressure(); return; }
    if ([name isEqualToString:@"gpu_uaf_churn"])       { ProbeGPUUAFChurn(); return; }
    if ([name isEqualToString:@"gpu_purge_evict"])     { ProbeGPUPurgeEvict(); return; }
    if ([name isEqualToString:@"scaler_sync"])         { ProbeScaler_Sync(); return; }
    if ([name isEqualToString:@"scaler_ovf_a"])         { ProbeScaler_OvfA(); return; }
    if ([name isEqualToString:@"scaler_tileext"])       { ProbeScaler_TileExt(); return; }
    if ([name isEqualToString:@"scaler_shape"])        { ProbeScaler_Shape(); return; }
    if ([name isEqualToString:@"metal_env"])           { ProbeMetal_Env(); return; }
    if ([name isEqualToString:@"f1oob"])               { ProbeF1OOB(); return; }
    if ([name isEqualToString:@"iogpu_race"])          { ProbeIOGPU_Race(); return; }
    if ([name isEqualToString:@"vt_encode"])           { ProbeVT_Encode(); return; }
    if ([name isEqualToString:@"vt_dims"])             { ProbeVT_Dims(); return; }
    if ([name isEqualToString:@"vt_prepare"])          { ProbeVT_Prepare(); return; }
    if ([name isEqualToString:@"vt_bigframe"])         { ProbeVT_BigFrame(); return; }
    if ([name isEqualToString:@"vt_props"])            { ProbeVT_Props(); return; }
    if ([name isEqualToString:@"vt_mvhevc"])           { ProbeVT_MVHEVC(); return; }
    if ([name isEqualToString:@"vt_ps"])               { ProbeVT_PS(); return; }
    if ([name isEqualToString:@"vt_ps10"])             { ProbeVT_PS10(); return; }
    if ([name isEqualToString:@"vt_ps11"])             { ProbeVT_PS11(); return; }
    if ([name isEqualToString:@"vt_ps11_63"])          { ProbeVT_PS11_63(); return; }
    if ([name isEqualToString:@"vt_ps12"])             { ProbeVT_PS12(); return; }
    if ([name isEqualToString:@"vt_ps11_hd"])          { ProbeVT_PS11_HD(); return; }
    if ([name isEqualToString:@"vt_ps11_prep"])        { ProbeVT_PS11_Prep(); return; }
    if ([name isEqualToString:@"vt_ps11_teardown"])    { ProbeVT_PS11_Teardown(); return; }
    if ([name isEqualToString:@"vt_ps11_hd_exit"])     { ProbeVT_PS11_HD_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_64_exit"])     { ProbeVT_PS11_64_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_hd_keep"])     { ProbeVT_PS11_HD_Keep(); return; }
    if ([name isEqualToString:@"vt_ps11_64_keep"])     { ProbeVT_PS11_64_Keep(); return; }
    if ([name isEqualToString:@"vt_ps11_720_exit"])    { ProbeVT_PS11_720_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_12_exit"]){ ProbeVT_PS11_1080_12_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_21_exit"]){ ProbeVT_PS11_1080_21_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_20_exit"]){ ProbeVT_PS11_1080_20_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_ntl8_exit"]){ ProbeVT_PS11_1080_NTL8_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_odd_exit"]){ ProbeVT_PS11_1080_Odd_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_odd2_exit"]){ ProbeVT_PS11_1080_Odd2_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_odd3_exit"]){ ProbeVT_PS11_1080_Odd3_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_odd4_exit"]){ ProbeVT_PS11_1080_Odd4_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_odd5_exit"]){ ProbeVT_PS11_1080_Odd5_Exit(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_10_check"]){ ProbeVT_PS11_1080_10_Check(); return; }
    if ([name isEqualToString:@"vt_ps11_1080_21_check"]){ ProbeVT_PS11_1080_21_Check(); return; }
    if ([name isEqualToString:@"vt_layercfg"])         { ProbeVT_LayerCfg(); return; }
    if ([name isEqualToString:@"vt_mctf"])             { ProbeVT_MCTF(); return; }
    if ([name isEqualToString:@"vt_aux"])              { ProbeVT_Aux(); return; }
    if ([name isEqualToString:@"infoleak"])            { ProbeInfoLeak(); return; }
    if ([name isEqualToString:@"avd_decode"])          { ProbeAVD_Decode(); return; }
    if ([name isEqualToString:@"ave_open"])            { ProbeAVE_Open(); return; }
    if ([name isEqualToString:@"ave_params"])          { ProbeAVE_Params(); return; }
    if ([name isEqualToString:@"ane_load"])            { ProbeANE_Load(); return; }
    if ([name isEqualToString:@"ane_text_kernel"])     { ProbeANE_TextKernel(); return; }
    if ([name isEqualToString:@"ane_text_ane"])        { ProbeANE_TextANE(); return; }
    if ([name isEqualToString:@"ane_fvmlib_kernel"])   { ProbeANE_FVMLibKernel(); return; }
    if ([name isEqualToString:@"ane_all_kernel"])      { ProbeANE_AllKernel(); return; }
    if ([name isEqualToString:@"iosurface_smoke"])     { ProbeIOSurface_Smoke(); return; }
    if ([name isEqualToString:@"iosurface_uaf"])       { ProbeIOSurface_UAF(); return; }
    if ([name isEqualToString:@"iosurface_spray"])     { ProbeIOSurface_Spray(); return; }
    if ([name isEqualToString:@"igmp_open"])           { ProbeIGMP_Open(); return; }
    if ([name isEqualToString:@"igmp_uaf"])            { ProbeIGMP_UAF(); return; }
    if ([name isEqualToString:@"spec_open"])           { ProbeSpec_Open(); return; }
    if ([name isEqualToString:@"spec_revoke"])         { ProbeSpec_Revoke(); return; }
    if ([name isEqualToString:@"scaler_safe"])         { ProbeScaler_Safe(); return; }
    if ([name isEqualToString:@"scaler_tile"])         { ProbeScaler_Tile(); return; }
    if ([name isEqualToString:@"scaler_full"])         { ProbeScaler_Full(); return; }
    if ([name isEqualToString:@"scaler_repro"])        { ProbeScaler_Repro(); return; }
    if ([name isEqualToString:@"scaler_crop"])         { ProbeScaler_Crop(); return; }
    if ([name isEqualToString:@"scaler_oob"])          { ProbeScaler_OOB(); return; }
    if ([name isEqualToString:@"scaler_compressed"])   { ProbeScaler_Compressed(); return; }
    if ([name isEqualToString:@"scaler_alias_a"])      { ProbeScaler_AliasA(); return; }
    if ([name isEqualToString:@"scaler_alias_b"])      { ProbeScaler_AliasB(); return; }
    [[ProbeLog shared] log:@"unknown probe %@", name];
}

- (void)reset {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    for (NSString *key in @[ @"safeIndex", @"safeIndexV3", @"safeIndexV4", @"safeIndexV5", @"safeIndexV11", @"riskyIndex", @"riskyIndexV9", @"riskyIndexV10", @"riskyIndexV11", @"riskyIndexV12", @"riskyIndexV13", @"riskyIndexV14", @"riskyIndexV15", @"riskyIndexV16", @"riskyIndexV17", @"riskyIndexV26", @"safeIndex.last", @"safeIndexV3.last", @"safeIndexV4.last", @"safeIndexV5.last", @"safeIndexV11.last", @"riskyIndex.last", @"riskyIndexV9.last", @"riskyIndexV10.last", @"riskyIndexV11.last", @"riskyIndexV12.last", @"riskyIndexV13.last", @"riskyIndexV14.last", @"riskyIndexV15.last", @"riskyIndexV16.last", @"riskyIndexV17.last", @"riskyIndexV26.last", @"aneIndexV1", @"aneIndexV1.last", @"aneLoadOK" ]) {
        [d removeObjectForKey:key];
    }
    [d synchronize];
    [QueueStamp() writeToFile:QueueResetPath() atomically:YES
                     encoding:NSUTF8StringEncoding error:NULL];
    [[ProbeLog shared] log:@"queue state reset"];
}

- (NSString *)status {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger s = [d integerForKey:@"safeIndexV11"];
    NSInteger r = [d integerForKey:@"riskyIndexV26"];
    NSString *sl = [d stringForKey:@"safeIndexV11.last"];
    NSString *rl = [d stringForKey:@"riskyIndexV26.last"];
    NSInteger a = [d integerForKey:@"aneIndexV1"];
    NSString *al = [d stringForKey:@"aneIndexV1.last"];
    return [NSString stringWithFormat:@"safe=%ld/%lu last=%@  risky=%ld/%lu last=%@  ane=%ld/%lu last=%@",
            (long)s, (unsigned long)self.safeNames.count, sl ?: @"-",
            (long)r, (unsigned long)self.riskyNames.count, rl ?: @"-",
            (long)a, (unsigned long)self.aneNames.count, al ?: @"-"];
}

@end
