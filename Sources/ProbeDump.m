// ProbeDump.m
//
// Font parsing on iOS is entirely userland: FontParser.framework (private),
// CoreText and CoreGraphics. Nothing in the kernel touches a font file.
//
// That matters because the app sandbox reaches two font daemons by name:
//     com.apple.fontservicesd
//     com.apple.FontServices.FontProviderLoader
// and ~/Library/Fonts is writable. A font dropped there is parsed outside the
// app's own process, which is the only way a font bug becomes an escalation
// rather than a self-inflicted crash.
//
// The blocker is that those frameworks live in the dyld shared cache, which we
// cannot extract (no apfs-fuse). They are, however, dlopen-able by our own app,
// and once mapped we can walk the Mach-O header and copy the segments out.
//
// This probe does exactly that and nothing else: read-only, in-process, no
// privileged service is contacted.

#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <dlfcn.h>
#import <string.h>
#import "ProbeLog.h"
#import "Probes.h"

static NSString *dump_docs(void) {
    NSArray *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return d.count ? d[0] : nil;
}

static BOOL dump_image(const char *path, const char *tag) {
    void *h = dlopen(path, RTLD_NOW);
    if (!h) {
        [[ProbeLog shared] log:@"dump: %s dlopen failed: %s", tag, dlerror()];
        return NO;
    }

    const struct mach_header_64 *mh = NULL;
    const char *base = NULL;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, tag)) {
            mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            base = (const char *)mh;
            break;
        }
    }
    if (!mh || mh->magic != MH_MAGIC_64) {
        [[ProbeLog shared] log:@"dump: %s image header not found", tag];
        dlclose(h);
        return NO;
    }

    NSString *dir = dump_docs();
    if (!dir) { dlclose(h); return NO; }

    const struct load_command *lc = (const struct load_command *)(mh + 1);
    int wrote = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            char seg[17] = {0};
            memcpy(seg, sg->segname, 16);
            if ((strcmp(seg, "__TEXT") == 0 || strcmp(seg, "__TEXT_EXEC") == 0) && sg->filesize) {
                NSString *out = [dir stringByAppendingPathComponent:
                                 [NSString stringWithFormat:@"%s.%s.bin", tag, seg]];
                NSData *d = [NSData dataWithBytesNoCopy:(void *)(base + sg->fileoff)
                                                 length:(NSUInteger)sg->filesize
                                           freeWhenDone:NO];
                BOOL ok = [d writeToFile:out atomically:YES];
                [[ProbeLog shared] log:@"dump: %s %s vm=0x%llx size=%llu -> %@",
                    tag, seg, sg->vmaddr, sg->filesize, ok ? @"ok" : @"FAILED"];
                if (ok) wrote++;
            }
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }

    [[ProbeLog shared] log:@"dump: %s wrote %d segment(s)", tag, wrote];
    dlclose(h);
    return wrote > 0;
}

void ProbeDumpFrameworks(void) {
    // Font stack first; CoreText is the public loader that pulls FontParser in.
    dump_image("/System/Library/Frameworks/CoreText.framework/CoreText", "CoreText");
    dump_image("/System/Library/PrivateFrameworks/FontParser.framework/FontParser", "FontParser");

    [[ProbeLog shared] log:@"dump: done — pull the .bin files from Documents"];
}
