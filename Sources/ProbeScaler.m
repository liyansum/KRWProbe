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
