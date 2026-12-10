#import <Foundation/Foundation.h>
#import "ProbeLog.h"
#import "Probes.h"
#import "scaler_trigger.h"

void ProbeScaler_Safe(void) {
    [[ProbeLog shared] log:@"scaler: safe transform start"];
    int r = run_scaler_probe(0);
    [[ProbeLog shared] log:@"scaler: safe transform returned %d", r];
}

void ProbeScaler_Tile(void) {
    [[ProbeLog shared] log:@"scaler: tile targeted start (may panic)"];
    int r = run_scaler_probe(3);
    [[ProbeLog shared] log:@"scaler: tile targeted returned %d", r];
}

void ProbeScaler_Full(void) {
    [[ProbeLog shared] log:@"scaler: full matrix start (high panic risk)"];
    int r = run_scaler_probe(2);
    [[ProbeLog shared] log:@"scaler: full matrix returned %d", r];
}

void ProbeScaler_Repro(void) {
    [[ProbeLog shared] log:@"scaler repro: targeted cases around the full-matrix crash"];
    struct { uint32_t alloc; uint64_t off; uint32_t bpr; uint32_t rows; } cases[] = {
        { 0x1000, 0xc00, 0x40, 32 },
        { 0x1000, 0xe00, 0x40, 32 },
        { 0x1000, 0xf00, 0x40, 32 },
        { 0x1000, 0xc00, 0x100, 32 },
        { 0x2000, 0x1c00, 0x40, 32 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int extra = 0; extra < 3; extra++) {
            [[ProbeLog shared] log:@"scaler repro: case=%zu off=0x%llx alloc=0x%x bpr=0x%x rows=%u extra=%d",
                i, (unsigned long long)cases[i].off, cases[i].alloc, cases[i].bpr, cases[i].rows, extra];
            int r = run_scaler_case(cases[i].alloc, cases[i].off, cases[i].bpr, cases[i].rows, extra);
            [[ProbeLog shared] log:@"scaler repro: case=%zu extra=%d returned %d", i, extra, r];
        }
    }
}

void ProbeScaler_Crop(void) {
    [[ProbeLog shared] log:@"scaler crop: targeted crop/region cases (panic DVA family)"];
    const int64_t offsets[] = { 0x40, 0x100, 0x1000, 0x10000, 0x100000 };
    for (int layout = 0; layout < 4; layout++) {
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            [[ProbeLog shared] log:@"scaler crop: layout=%d off=0x%llx",
                layout, (unsigned long long)offsets[i]];
            int r = run_scaler_crop_case(offsets[i], layout);
            [[ProbeLog shared] log:@"scaler crop: layout=%d off=0x%llx returned %d",
                layout, (unsigned long long)offsets[i], r];
        }
    }
}
