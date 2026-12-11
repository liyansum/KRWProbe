#ifndef SCALER_TRIGGER_H
#define SCALER_TRIGGER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// full == 0: run one normal transform only (safe path check)
// full == 1: run the full crop/tile offset matrix
int run_scaler_probe(int full);

// Targeted single case; returns IOReturn or -1 on setup failure.
int run_scaler_case(uint32_t alloc, uint64_t off, uint32_t bpr, uint32_t rows, int extra);
int run_scaler_crop_case(int64_t off, int layout);
int run_scaler_crop_sweep(const int64_t *offsets, int count);
int run_scaler_tile_oob(void);
int run_scaler_compressed_oob(void);

// IOVA adjacency probe: force the unchecked tiled write into a mapped
// neighbour surface instead of an unmapped IOVA. phase 0 = neighbours created
// before the victim, phase 1 = after. Returns the number of hits.
int run_scaler_iova_alias(int phase);

// Try each plausible transform-rect layout; returns the winning index or -1.
int run_scaler_shape(void);

// Returns the index of the variant that actually repainted dst, or -1.
int run_scaler_sync(void);

// Oversized dst rect against a legal surface; returns neighbour hits.
int run_scaler_overflow(int phase);

// Tiled surface whose stride x rows exceeds its plane tile-data size.
int run_scaler_tile_extent(void);

#ifdef __cplusplus
}
#endif

#endif
