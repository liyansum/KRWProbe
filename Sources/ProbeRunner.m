#import "ProbeRunner.h"
#import "ProbeLog.h"
#import "Probes.h"

// Minimal build: only the vnode_link_lock / vnode_suspend protocol probe.
//   safe queue : env, vnlink      (single-threaded capability check)
//   risky queue: probe40          (batch 6 attempts with 1-2 burst workers and durs 2.2-2.8s; D1-only read 11.4s with +2 immediate protection flows; candidate goes through independent second detector/confirmation window at K=2 with +2 protection flows; unconfirmed/non-D1 HARDEN +4 and continue; confirmed D1 rebuilds 133 lower flows and closes with faster sleep_us=20 burst + promotion/reclaim/MATCH; queue riskyIndexV65)
// All legacy probes (ANE, AVE, AVD, VT matrix, Scaler, GPU, JPEG, IGMP, spec,
// IOSurface, NECP, fw dump, reach) were removed from this build.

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
    return @[ @"env", @"vnlink" ];
}

- (NSArray<NSString *> *)riskyNames {
    return @[ @"probe40" ];
}

- (NSArray<NSString *> *)aneNames {
    return @[];
}

- (void)runSafeQueue {
    [self runQueue:self.safeNames key:@"safeIndexV12"];
}

- (void)runRiskyQueue {
    [self runQueue:self.riskyNames key:@"riskyIndexV65"];
}

- (void)runANEQueue {
    [self runQueue:self.aneNames key:@"aneIndexV2"];
}

- (void)skipRisky {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger i = [d integerForKey:@"riskyIndexV65"];
    NSInteger n = (NSInteger)self.riskyNames.count;
    if (i < 0) i = 0;
    if (i < n) i++;
    [d setInteger:i forKey:@"riskyIndexV65"];
    [d removeObjectForKey:@"riskyIndexV65.last"];
    [d synchronize];
    [[ProbeLog shared] log:@"skip: risky queue -> %ld/%lu", (long)i, (unsigned long)n];
}

- (void)skipANE {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger i = [d integerForKey:@"aneIndexV2"];
    NSInteger n = (NSInteger)self.aneNames.count;
    if (i < 0) i = 0;
    if (i < n) i++;
    [d setInteger:i forKey:@"aneIndexV2"];
    [d removeObjectForKey:@"aneIndexV2.last"];
    [d synchronize];
    [[ProbeLog shared] log:@"skip: ane queue -> %ld/%lu", (long)i, (unsigned long)n];
}

static NSString *QueueResetPath(void) {
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = dirs.firstObject ?: NSTemporaryDirectory();
    return [docs stringByAppendingPathComponent:@"queue_reset.txt"];
}

// Scan probes.jsonl for the highest index that has actually started.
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
            [[ProbeLog shared] log:@"queue %@ already complete (%ld/%lu) - Reset to rerun",
                key, (long)start, (unsigned long)names.count];
            @synchronized (self) { self.running = NO; }
            return;
        }

        NSString *lastKey = [key stringByAppendingString:@".last"];
        NSString *last = [d stringForKey:lastKey];
        if (last.length && start < (NSInteger)names.count && [names[start] isEqualToString:last]) {
            [[ProbeLog shared] log:@"resume: previous probe %@ did not finish (panic/exit) - skipping", last];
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
    if ([name isEqualToString:@"env"])         { ProbeEnv(); return; }
    if ([name isEqualToString:@"vnlink"])      { ProbeVNLink(); return; }
    if ([name isEqualToString:@"probe40"]) { ProbeVNLinkRace(); return; }
    if ([name isEqualToString:@"probe29"]) { ProbeVNLinkRace(); return; }
    if ([name isEqualToString:@"probe28"]) { ProbeVNLinkRace(); return; }
    if ([name isEqualToString:@"probe27"]) { ProbeVNLinkRace(); return; }
    [[ProbeLog shared] log:@"unknown probe %@", name];
}

- (void)reset {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    for (NSString *key in @[ @"safeIndex", @"safeIndexV3", @"safeIndexV4", @"safeIndexV5", @"safeIndexV10", @"safeIndexV11",
                             @"safeIndexV12", @"safeIndexV12.last", @"safeIndexV10.last", @"safeIndexV11.last",
                             @"riskyIndex", @"riskyIndexV9", @"riskyIndexV10", @"riskyIndexV11", @"riskyIndexV12",
                             @"riskyIndexV13", @"riskyIndexV14", @"riskyIndexV15", @"riskyIndexV16", @"riskyIndexV17",
                             @"riskyIndexV26", @"riskyIndexV27", @"riskyIndexV33", @"riskyIndexV50", @"riskyIndexV51", @"riskyIndexV65", @"riskyIndexV26.last", @"riskyIndexV27.last", @"riskyIndexV33.last", @"riskyIndexV50.last", @"riskyIndexV51.last", @"riskyIndexV65.last",
                             @"aneIndexV1", @"aneIndexV2", @"aneIndexV1.last", @"aneIndexV2.last", @"aneLoadOK" ]) {
        [d removeObjectForKey:key];
    }
    // Write a reset stamp so logResumeIndexForNames ignores older begin records.
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyy-MM-dd HH:mm:ss";
    [[fmt stringFromDate:[NSDate date]] writeToFile:QueueResetPath() atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [d synchronize];
    [[ProbeLog shared] log:@"queue state reset"];
}

- (NSString *)status {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSInteger s = [d integerForKey:@"safeIndexV12"];
    NSInteger r = [d integerForKey:@"riskyIndexV65"];
    NSString *sl = [d stringForKey:@"safeIndexV12.last"];
    NSString *rl = [d stringForKey:@"riskyIndexV65.last"];
    return [NSString stringWithFormat:@"safe=%ld/%lu last=%@  risky=%ld/%lu last=%@",
            (long)s, (unsigned long)self.safeNames.count, sl ?: @"-",
            (long)r, (unsigned long)self.riskyNames.count, rl ?: @"-"];
}

@end
