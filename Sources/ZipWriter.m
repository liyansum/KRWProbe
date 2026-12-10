#import "ZipWriter.h"
#import <zlib.h>

static void AppendU16(NSMutableData *d, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff) };
    [d appendBytes:b length:2];
}

static void AppendU32(NSMutableData *d, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff),
                     (uint8_t)((v >> 16) & 0xff), (uint8_t)((v >> 24) & 0xff) };
    [d appendBytes:b length:4];
}

static uint32_t CRC32OfData(NSData *data) {
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, data.bytes, (uInt)data.length);
    return (uint32_t)crc;
}

@implementation ZipWriter

+ (BOOL)zipDirectory:(NSString *)directory
              toPath:(NSString *)zipPath
    includeExtensions:(NSArray<NSString *> *)extensions {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *all = [fm subpathsAtPath:directory];
    if (!all) return NO;

    NSMutableData *out = [NSMutableData data];
    NSMutableArray<NSDictionary *> *central = [NSMutableArray array];

    for (NSString *rel in all) {
        NSString *full = [directory stringByAppendingPathComponent:rel];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) continue;
        if ([full isEqualToString:zipPath]) continue;

        NSString *ext = rel.pathExtension.lowercaseString;
        if (extensions.count > 0 && ![extensions containsObject:ext]) continue;

        NSData *data = [NSData dataWithContentsOfFile:full];
        if (!data) continue;

        NSString *arc = [rel stringByReplacingOccurrencesOfString:@"\\" withString:@"/"];
        NSData *nameData = [arc dataUsingEncoding:NSUTF8StringEncoding];
        if (!nameData || nameData.length > 0xffff) continue;

        uint32_t crc = CRC32OfData(data);
        uint32_t offset = (uint32_t)out.length;

        AppendU32(out, 0x04034b50);       // local file header
        AppendU16(out, 20);               // version needed
        AppendU16(out, 0);                // flags
        AppendU16(out, 0);                // method: store
        AppendU16(out, 0);                // mod time
        AppendU16(out, 0);                // mod date
        AppendU32(out, crc);
        AppendU32(out, (uint32_t)data.length);
        AppendU32(out, (uint32_t)data.length);
        AppendU16(out, (uint16_t)nameData.length);
        AppendU16(out, 0);                // extra len
        [out appendData:nameData];
        [out appendData:data];

        [central addObject:@{
            @"name": nameData,
            @"crc": @(crc),
            @"size": @(data.length),
            @"offset": @(offset),
        }];
    }

    uint32_t cdOffset = (uint32_t)out.length;
    for (NSDictionary *e in central) {
        NSData *nameData = e[@"name"];
        AppendU32(out, 0x02014b50);       // central directory header
        AppendU16(out, 20);               // version made by
        AppendU16(out, 20);               // version needed
        AppendU16(out, 0);                // flags
        AppendU16(out, 0);                // method
        AppendU16(out, 0);                // time
        AppendU16(out, 0);                // date
        AppendU32(out, [e[@"crc"] unsignedIntValue]);
        AppendU32(out, [e[@"size"] unsignedIntValue]);
        AppendU32(out, [e[@"size"] unsignedIntValue]);
        AppendU16(out, (uint16_t)nameData.length);
        AppendU16(out, 0);                // extra
        AppendU16(out, 0);                // comment
        AppendU16(out, 0);                // disk start
        AppendU16(out, 0);                // internal attrs
        AppendU32(out, 0);                // external attrs
        AppendU32(out, [e[@"offset"] unsignedIntValue]);
        [out appendData:nameData];
    }
    uint32_t cdSize = (uint32_t)out.length - cdOffset;

    AppendU32(out, 0x06054b50);           // EOCD
    AppendU16(out, 0);
    AppendU16(out, 0);
    AppendU16(out, (uint16_t)central.count);
    AppendU16(out, (uint16_t)central.count);
    AppendU32(out, cdSize);
    AppendU32(out, cdOffset);
    AppendU16(out, 0);

    return [out writeToFile:zipPath atomically:YES];
}

@end
