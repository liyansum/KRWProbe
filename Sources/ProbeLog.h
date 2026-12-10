#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString * const ProbeLogDidUpdateNotification;

@interface ProbeLog : NSObject

+ (instancetype)shared;

- (void)log:(NSString *)fmt, ... NS_FORMAT_FUNCTION(1, 2);
- (void)begin:(NSString *)name index:(NSInteger)index;
- (void)end:(NSString *)name result:(NSString *)result;

- (NSString *)tail:(NSUInteger)lines;
- (NSString *)logPath;
- (NSString *)jsonlPath;
- (NSString *)exportZipWithInfo:(NSString *)info;

@end

NS_ASSUME_NONNULL_END
