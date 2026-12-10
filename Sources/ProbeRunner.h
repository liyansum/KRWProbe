#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface ProbeRunner : NSObject

+ (instancetype)shared;

- (void)runSafeQueue;
- (void)runRiskyQueue;
- (void)runANEQueue;
- (void)skipRisky;
- (void)skipANE;
- (void)runQueue:(NSArray<NSString *> *)names key:(NSString *)key;
- (void)reset;

- (NSString *)status;

@end

NS_ASSUME_NONNULL_END
