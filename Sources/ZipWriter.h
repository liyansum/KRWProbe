#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface ZipWriter : NSObject
// Store-only ZIP (no compression), suitable for small log bundles.
+ (BOOL)zipDirectory:(NSString *)directory
              toPath:(NSString *)zipPath
    includeExtensions:(NSArray<NSString *> *)extensions;
@end

NS_ASSUME_NONNULL_END
