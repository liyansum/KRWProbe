#ifndef SCALER_TRIGGER_H
#define SCALER_TRIGGER_H

#ifdef __cplusplus
extern "C" {
#endif

// full == 0: run one normal transform only (safe path check)
// full == 1: run the full crop/tile offset matrix
int run_scaler_probe(int full);

#ifdef __cplusplus
}
#endif

#endif
