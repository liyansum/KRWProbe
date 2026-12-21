#import "ProbeLog.h"
#import "ZipWriter.h"
#import <unistd.h>
#import <time.h>
#import <stdarg.h>
#import <fcntl.h>

NSString * const ProbeLogDidUpdateNotification = @"ProbeLogDidUpdateNotification";

static NSString *DocsPath(void) {
    static NSString *path = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        path = dirs.firstObject ?: NSTemporaryDirectory();
    });
    return path;
}

static NSString *Timestamp(void) {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return [NSString stringWithUTF8String:buf];
}

static void AppendFile(NSString *path, NSString *line) {
    FILE *f = fopen(path.fileSystemRepresentation, "a");
    if (!f) return;
    fprintf(f, "%s\n", line.UTF8String);
    fflush(f);
    fsync(fileno(f));
    (void)fcntl(fileno(f), F_FULLFSYNC, 0);
    fclose(f);
}

static void WriteFile(NSString *path, NSString *text) {
    FILE *f = fopen(path.fileSystemRepresentation, "w");
    if (!f) return;
    fprintf(f, "%s\n", text.UTF8String);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
}

@interface ProbeLog ()
@property (nonatomic, strong) NSMutableArray<NSString *> *lines;
@property (nonatomic, copy) NSString *activeName;
- (NSString *)lastPath;
@end

@implementation ProbeLog

+ (instancetype)shared {
    static ProbeLog *obj = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ obj = [[ProbeLog alloc] init]; });
    return obj;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _lines = [NSMutableArray array];
        _activeName = @"";
    }
    return self;
}

- (NSString *)logPath  { return [DocsPath() stringByAppendingPathComponent:@"probe.log"]; }
- (NSString *)jsonlPath { return [DocsPath() stringByAppendingPathComponent:@"probes.jsonl"]; }
- (NSString *)lastPath { return [DocsPath() stringByAppendingPathComponent:@"last_probe.txt"]; }

- (void)notify {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] postNotificationName:ProbeLogDidUpdateNotification object:nil];
    });
}

- (void)log:(NSString *)fmt, ... {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSString *line = [NSString stringWithFormat:@"[%@] %@", Timestamp(), msg];
    @synchronized (self) {
        [self.lines addObject:line];
        if (self.lines.count > 2000) [self.lines removeObjectsInRange:NSMakeRange(0, 500)];
        AppendFile(self.logPath, line);
    }
    NSLog(@"[KRWProbe] %@", msg);
    [self notify];
}

- (void)begin:(NSString *)name index:(NSInteger)index {
    @synchronized (self) {
        self.activeName = name;
        AppendFile(self.jsonlPath, [NSString stringWithFormat:
            @"{\"event\":\"begin\",\"name\":\"%@\",\"index\":%ld,\"ts\":\"%@\"}",
            name, (long)index, Timestamp()]);
        WriteFile(self.lastPath, [NSString stringWithFormat:@"%@|%ld|%@", name, (long)index, Timestamp()]);
    }
    [self log:@"BEGIN %@ (index %ld)", name, (long)index];
}

- (void)end:(NSString *)name result:(NSString *)result {
    @synchronized (self) {
        self.activeName = @"";
        AppendFile(self.jsonlPath, [NSString stringWithFormat:
            @"{\"event\":\"end\",\"name\":\"%@\",\"result\":\"%@\",\"ts\":\"%@\"}",
            name, result, Timestamp()]);
        WriteFile(self.lastPath, @"none");
    }
    [self log:@"END %@ -> %@", name, result];
}

- (NSString *)tail:(NSUInteger)lines {
    @synchronized (self) {
        NSUInteger n = MIN(lines, self.lines.count);
        NSArray *slice = [self.lines subarrayWithRange:NSMakeRange(self.lines.count - n, n)];
        return [slice componentsJoinedByString:@"\n"];
    }
}

- (NSString *)exportZipWithInfo:(NSString *)info {
    NSString *dir = DocsPath();
    NSString *infoPath = [dir stringByAppendingPathComponent:@"run-info.txt"];
    NSString *stamp = Timestamp();
    NSString *text = [NSString stringWithFormat:@"KRWProbe log bundle\n%@\n%@\n", stamp, info ?: @""];
    WriteFile(infoPath, text);

    NSString *safe = [stamp stringByReplacingOccurrencesOfString:@":" withString:@"-"];
    safe = [safe stringByReplacingOccurrencesOfString:@" " withString:@"_"];
    NSString *zipPath = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"KRWProbe-logs-%@.zip", safe]];

    BOOL ok = [ZipWriter zipDirectory:dir
                               toPath:zipPath
                    includeExtensions:@[ @"log", @"jsonl", @"json", @"txt", @"bin" ]];
    if (!ok) {
        [self log:@"export: zip failed for %@", dir];
        return nil;
    }
    [self log:@"export: wrote %@", zipPath];
    return zipPath;
}

@end
