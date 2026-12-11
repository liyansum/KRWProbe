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
    [[ProbeLog shared] log:@"scaler crop: exact probe_crop_offsets order (panic DVA family)"];
    const int64_t offsets[] = { 0, 0x40, 0x100, 0x1000, 0x100000, 0x7fffffff };
    int r = run_scaler_crop_sweep(offsets, (int)(sizeof(offsets) / sizeof(offsets[0])));
    [[ProbeLog shared] log:@"scaler crop: sweep returned %d", r];
}

void ProbeScaler_OOB(void) {
    [[ProbeLog shared] log:@"scaler oob: offset+extent sweep with canaries (skip extra=5 panic)"];
    int r = run_scaler_tile_oob();
    [[ProbeLog shared] log:@"scaler oob: sweep returned %d", r];
}

void ProbeScaler_Compressed(void) {
    [[ProbeLog shared] log:@"scaler compressed: real compressed-tile region keys"];
    int r = run_scaler_compressed_oob();
    [[ProbeLog shared] log:@"scaler compressed: sweep returned %d", r];
}

void ProbeScaler_AliasA(void) {
    [[ProbeLog shared] log:@"scaler alias A: neighbours before victim (mapped OOB target)"];
    int r = run_scaler_iova_alias(0);
    [[ProbeLog shared] log:@"scaler alias A: hits=%d", r];
    if (r > 0) [[ProbeLog shared] log:@"scaler alias A: ALIAS PRIMITIVE — see alias_hit.txt"];
}

void ProbeScaler_AliasB(void) {
    [[ProbeLog shared] log:@"scaler alias B: victim before neighbours"];
    int r = run_scaler_iova_alias(1);
    [[ProbeLog shared] log:@"scaler alias B: hits=%d", r];
    if (r > 0) [[ProbeLog shared] log:@"scaler alias B: ALIAS PRIMITIVE — see alias_hit.txt"];
}

void ProbeScaler_Shape(void) {
    [[ProbeLog shared] log:@"scaler shape: transform-rect layout sweep (all calls returned 0xE00002C2)"];
    int w = run_scaler_shape();
    [[ProbeLog shared] log:@"scaler shape: winner=%d", w];
}

void ProbeScaler_Sync(void) {
    [[ProbeLog shared] log:@"scaler sync: does the transform repaint dst at all?"];
    int w = run_scaler_sync();
    [[ProbeLog shared] log:@"scaler sync: winner=%d", w];
}

void ProbeScaler_OvfA(void) {
    [[ProbeLog shared] log:@"scaler ovf A: dst rect taller than the surface"];
    int h = run_scaler_overflow(0);
    [[ProbeLog shared] log:@"scaler ovf A: hits=%d", h];
}

void ProbeScaler_TileExt(void) {
    [[ProbeLog shared] log:@"scaler tileext: stride x rows vs plane tile-data size"];
    int h = run_scaler_tile_extent();
    [[ProbeLog shared] log:@"scaler tileext: hits=%d", h];
}
