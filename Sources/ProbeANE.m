#import "Probes.h"
#import "ProbeLog.h"

#import <dlfcn.h>
#ifndef OBJC_OLD_DISPATCH_PROTOTYPES
#define OBJC_OLD_DISPATCH_PROTOTYPES 1
#endif
#import <objc/message.h>
#import <objc/runtime.h>

// Private AppleNeuralEngine API probe.
//
// This loads a precompiled BEEFFACE (.hwx) ANE program through
// _ANEModel/_ANEClient.  The .hwx variants have their section virtual
// addresses patched; the kernel AppleH11ANEInterface getMachoSectionInfo()
// bug is reached while the model is loaded/prepared.

static NSString *ANE_PathForBase(NSString *base) {
    NSBundle *b = [NSBundle mainBundle];
    // New layout: each variant is a folder reference containing
    // model.espresso.net / model.H15.espresso.hwx.
    NSString *p = [b pathForResource:base ofType:nil inDirectory:@"ane_models"];
    if (!p) p = [b pathForResource:base ofType:nil];
    if (!p) {
        // Old flat layout fallback.
        NSString *hwx = [b pathForResource:base ofType:@"hwx"];
        if (hwx) p = [hwx stringByDeletingLastPathComponent];
    }
    return p;
}

static BOOL ANE_LoadBase(NSString *base, NSString *tag) {
    ProbeLog *log = [ProbeLog shared];
    void *h = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW);
    if (!h) {
        [log log:@"ANE %@: dlopen failed: %s", base, dlerror() ?: "?"];
        return NO;
    }

    Class modelClass = NSClassFromString(@"_ANEModel");
    Class clientClass = NSClassFromString(@"_ANEClient");
    if (!modelClass || !clientClass) {
        [log log:@"ANE %@: classes missing model=%p client=%p", base, (__bridge void *)modelClass, (__bridge void *)clientClass];
        return NO;
    }

    NSString *path = ANE_PathForBase(base);
    if (!path) {
        [log log:@"ANE %@: resource not found", base];
        return NO;
    }
    NSURL *url = [NSURL fileURLWithPath:path isDirectory:YES];
    [log log:@"ANE %@: model dir=%@", base, path];

    SEL modelSel = sel_registerName("modelAtURL:key:");
    if (![modelClass respondsToSelector:modelSel]) {
        [log log:@"ANE %@: _ANEModel lacks modelAtURL:key:", base];
        return NO;
    }
    id model = ((id (*)(id, SEL, id, id))objc_msgSend)(modelClass, modelSel, url, tag);
    if (!model) {
        [log log:@"ANE %@: modelAtURL returned nil", base];
        return NO;
    }

    // -[_ANEClient init] is a stub that always returns nil in this build.
    // The designated initializer is initWithRestrictedAccessAllowed:.
    SEL initSel = sel_registerName("initWithRestrictedAccessAllowed:");
    id client = nil;
    if ([clientClass instancesRespondToSelector:initSel]) {
        id alloc = ((id (*)(id, SEL))objc_msgSend)(clientClass, sel_registerName("alloc"));
        client = ((id (*)(id, SEL, BOOL))objc_msgSend)(alloc, initSel, NO);
        [log log:@"ANE %@: initWithRestrictedAccessAllowed:NO -> %p", base, (__bridge void *)client];
        if (!client) {
            alloc = ((id (*)(id, SEL))objc_msgSend)(clientClass, sel_registerName("alloc"));
            client = ((id (*)(id, SEL, BOOL))objc_msgSend)(alloc, initSel, YES);
            [log log:@"ANE %@: initWithRestrictedAccessAllowed:YES -> %p", base, (__bridge void *)client];
        }
    } else {
        client = ((id (*)(id, SEL))objc_msgSend)(
            ((id (*)(id, SEL))objc_msgSend)(clientClass, sel_registerName("alloc")),
            sel_registerName("init"));
    }
    if (!client) {
        [log log:@"ANE %@: _ANEClient initialization returned nil", base];
        return NO;
    }

    SEL loadSel = sel_registerName("loadModel:options:qos:error:");
    Method m = class_getInstanceMethod(clientClass, loadSel);
    if (!m) {
        [log log:@"ANE %@: _ANEClient lacks loadModel:options:qos:error:", base];
        return NO;
    }
    const char *enc = method_getTypeEncoding(m);
    [log log:@"ANE %@: loadModel encoding=%s", base, enc ?: "?"];

    NSDictionary *opts = @{ @"kANEFModelPreCompiledValue": @YES };
    NSError *err = nil;
    BOOL ok = NO;
    if (enc && enc[0] == 'B') {
        ok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(
            client, loadSel, model, opts, 0x19, &err);
    } else if (enc && enc[0] == 'v') {
        ((void (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(
            client, loadSel, model, opts, 0x19, &err);
        ok = (err == nil);
    } else {
        [log log:@"ANE %@: unsupported return encoding, skip call", base];
        return NO;
    }

    [log log:@"ANE %@: loadModel ok=%d err=%@", base, ok, err.localizedDescription ?: @"nil"];
    return ok;
}

static BOOL ANE_LoadGate(NSString *base, NSString *tag) {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    if (![d boolForKey:@"aneLoadOK"]) {
        [[ProbeLog shared] log:@"ANE %@: skipped (ane_original load failed)", base];
        return NO;
    }
    return ANE_LoadBase(base, tag);
}

void ProbeANE_Load(void) {
    BOOL ok = ANE_LoadBase(@"ane_original", @"ane_original");
    [[NSUserDefaults standardUserDefaults] setBool:ok forKey:@"aneLoadOK"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [[ProbeLog shared] log:@"ANE original gate=%d", ok];
}

void ProbeANE_TextKernel(void)   { ANE_LoadGate(@"ane_text_kernel", @"ane_text_kernel"); }
void ProbeANE_TextANE(void)      { ANE_LoadGate(@"ane_text_ane", @"ane_text_ane"); }
void ProbeANE_FVMLibKernel(void) { ANE_LoadGate(@"ane_fvmlib_kernel", @"ane_fvmlib_kernel"); }
void ProbeANE_AllKernel(void)    { ANE_LoadGate(@"ane_all_kernel", @"ane_all_kernel"); }
