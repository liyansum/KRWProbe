# Probe catalog — every axis worth one device run

One build, every path. Each row is one probe (one button) unless marked
`[batch]`, in which case the parameters are swept inside one probe and the
result line carries the winning parameter.

Rule that governs the whole table: **a probe that cannot name its failure mode
does not get built.** The "fail" column is the expected non-hit outcome, so a
run that ends without a hit still tells you which way to move.

Reachability is assumed from the sandbox allowlist and must be confirmed by
`reach` before anything else runs. Surfaces whose `reach` entry is `open=0` are
skipped, not retried.

---

## A. IOSurfaceRoot — creation-time geometry

`IOSurfaceRootUserClient` is on every app allowlist; it is the only surface here
that has been continuously reachable since iOS 12.

| ID | axis | values | what a hit looks like | expected fail |
|---|---|---|---|---|
| A1 | `IOSurfaceAllocSize` | `bpr*height-1`, `bpr*height/2`, `0`, `1` | kernel writes past the surface mapping, neighbour canary changes | `IOSurfaceCreate` returns NULL (kIOReturnBadArgument) |
| A2 | `IOSurfaceBytesPerRow` | `0`, `1`, `width*4-1`, `width*4*2` | truncated mapping, row index wraps | NULL, or surface created with corrected bpr |
| A3 | plane count | 2 planes, offsets overlapping by 1 page | write through plane 1 visible in plane 0 | both planes accepted, no alias |
| A4 | plane extent | `offset+size = alloc+1`, `alloc+0x4000` | OOB inside the surface's own mapping | NULL |
| A5 | `IOSurfacePlaneCompressedTileDataRegionOffset` | `planeSize-16`, `planeSize+1`, `0xFFFFFFFF` | tile header written past plane | NULL (IOSurface validates, 27.3 added the scaler check later) |
| A6 | `IOSurfacePlaneCompressedTileWidth/Height` | `0`, `8`, `32`, `16x32` non-square | division by zero, non-square tile indexing | NULL |
| A7 | `IOSurfaceCompressionType` | `AGX`, `Interchange`, `Lossless`, unknown string | different code path taken, log differs | NULL |
| A8 | `IOSurfaceAddressFormat` | `Tiled`, `InterchangeTiled`, `1` (int), `YES` (bool) | type confusion between CFString and CFNumber accepted | NULL |

## B. IOSurfaceRoot — post-creation mutation

This is the axis that is *not* covered by creation-time validation and has no
counterpart in the 27.3 diff.

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| B1 | `IOSurfaceSetValue(kIOSurfacePlaneInfo)` after create | new plane whose `offset+size > alloc`, applied to an existing surface | kernel accepts geometry that `IOSurfaceCreate` would have rejected | key ignored |
| B2 | `IOSurfaceSetValue(kIOSurfaceAllocSize)` after create | larger alloc | mapping resized without re-validating planes | ignored |
| B3 | purgeable transition | `kIOSurfacePurgeableNonVolatile`→`Volatile` while locked by another thread | stale base address still writable | transition blocks until unlock |
| B4 | lock flags | `kIOSurfaceLockReadOnly` while a second thread writes | torn read across a page boundary | coherent read |
| B5 | `IOSurfaceLookup` | ID from a surface created by another process, `kIOSurfaceIsGlobal` set | foreign surface obtained | NULL |
| B6 | value type confusion | `IOSurfaceSetValue(key, @(1))` where a CFString is expected, and the reverse | key accepted and later dereferenced as the wrong type | ignored |

## C. IOGPUDevice — residency set / group memory

Head of the chain: `IOGPUMemory` and `IOGPUGroupMemory` are kernel objects, so a
dangling one is a kernel-heap UAF rather than a DMA window. The 27.3 change
(`disable_partial_evict`, `IOGPUGroupMemory::evict`, "Evicted member not found
in main set") is behaviour, not bounds checking.

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| C1 | commit with 0 allocations | empty residency set, `commit` | `Evicted member not found in main set` in panic log | no-op |
| C2 | double add | same allocation added twice, then commit | refcount imbalance, use after release | dedup |
| C3 | add→commit→remove→commit | 4 commits in 4 ms | pending set bookkeeping desync | serialised correctly |
| C4 | destroy while resident | release allocation, immediately `requestResidency` again | dangling `IOGPUMemory` used | release blocks |
| C5 | wired pressure | N × 512 MB private allocations until `freeToWireSysMemoryStrictLRU` runs | eviction path entered | allocation fails early |
| C6 | residency imbalance | `endResidency` ×2 per `requestResidency` | refcount underflow | clamped |
| C7 | concurrent commit/remove | 2 threads, 10k iterations | race window | lock held |

C5 gates C1–C4, C6, C7: without provable eviction nothing else in this group fires.

## D. AGXAcceleratorG15P — command submission

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| D1 | queue count | create until failure (expected ~32) | over-limit queue leaks its ring | `kIOReturnNoResources` |
| D2 | shared event value | `0`, `0xFFFFFFFF`, `0`→`0xFFFFFFFF` wrap | comparison sign bug, event never signals | correct wrap |
| D3 | concurrent submit | 8 threads × 100 submits on one queue | ring index race | serialised |
| D4 | empty command buffer | 0 commands, submit | index underflow | rejected |

## E. AppleM2ScalerCSCDriver — existing

`scaler_alias_a`, `scaler_alias_b` already built. Ceiling is a cross-surface
write; keep as canary, do not expect a kernel primitive.

## F. Codec clients — open + shape only

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| F1 | JPEG | start decode, width/height `1`, `0`, `65535`, subsampling `4:2:0`/`4:4:4` | OOB in plane copy | `kIOReturnBadArgument` |
| F2 | VideoProcessing | same shape, 1×1 → 8192×8192 | dimension overflow | rejected |
| F3 | AppleAVD | SPS/PPS from a truncated stream | parser over-read | clean error |

These three are only worth building if `reach` says they open. If all three
answer `0xE00002E2`, skip the whole group.

## G. Mach IPC — always reachable, no IOKit

`ipc_kmsg` and OOL port arrays live in `kalloc_var`, the allocator that
`kalloc_type` does not protect.

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| G1 | OOL ports | 1, 16, 255, 256 port descriptors in one message | array size accounting off by one | `MACH_SEND_TOO_LARGE` |
| G2 | msgh_bits vs descriptor count | claims 3 OOL ports, supplies 1 | kernel reads past the descriptor array | `MACH_SEND_INVALID_*` |
| G3 | port name reuse | destroy a port name between send and receive | stale name resolves | `MACH_SEND_INVALID_DEST` |
| G4 | guarded port insert | `mach_port_insert_right` with `MACH_PORT_RIGHT_*` mismatch | rights bookkeeping corruption | `KERN_INVALID_RIGHT` |

## H. BSD — always reachable

| ID | axis | values | hit | fail |
|---|---|---|---|---|
| H1 | `SCM_RIGHTS` | 253 fds in one `sendmsg` | fd array accounting | `EMSGSIZE` |
| H2 | `setsockopt` oversized | `IP_OPTIONS` 40 bytes, `TCP_FASTOPEN` 5, `IPV6_PKTINFO` padded | copy length vs option length | `EINVAL` |
| H3 | pipe capacity | fill 64 KiB, close read end, write | buffer accounting | `EPIPE` |

---

## Build manifest

Queue order. Every entry is one button; `[gated:C5]` means it refuses to run
unless `gpu_evict` recorded a shrink.

```
safe:   reach, gpu_env
risky:  gpu_evict            (C5)
        gpu_uaf_commit0      (C1) [gated:C5]
        gpu_uaf_double_add   (C2) [gated:C5]
        gpu_uaf_churn        (C3) [gated:C5]
        gpu_uaf_destroy      (C4) [gated:C5]
        gpu_uaf_imbalance    (C6) [gated:C5]
        gpu_uaf_race         (C7) [gated:C5]
        ios_setvalue_plane   (B1)
        ios_setvalue_alloc   (B2)
        ios_purgeable_race   (B3)
        ios_lookup_foreign   (B5)
        agx_queue_limit      (D1)
        agx_event_wrap       (D2)
        scaler_alias_a
        scaler_alias_b
        mach_ool_ports       (G1)
        bsd_scm_fds          (H1)
```

A1–A8, B4, B6, D3, D4, F1–F3, G2–G4, H2–H3 stay in the catalog and are built
only after the first wave reports, because each needs its own parameter shape
and building them blind is the "无效测试" the plan is meant to avoid.

## Result object (every probe writes one line)

```
{"probe":"gpu_uaf_churn","status":"ok|blocked|no-hit|hit|panic-before","kr":"0x0",
 "params":{"iterations":4096},"evidence":{"canary_changed":0,"zone":"IOGPUMemory"},
 "gate":"C5=shrink"}
```

`status:"blocked"` means a gate refused it — the run cost nothing. `panic-before`
is detected after reboot from `probes.jsonl` (a `begin` with no `end`) and is
the only way a panic becomes data rather than a lost reboot.
