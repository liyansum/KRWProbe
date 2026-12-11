# 27.0.1 / iPhone15,2 — chain plan before build

Written after the 24A446 → 24B156 → 24C65 diff, before writing any new probe.
Every claim below is tagged with how it was established.

## 1. The gate that decides everything: IOServiceOpen

`com.apple.driver.AppleAVE2` contains **zero** entitlement strings in its
`__cstring` (measured), yet `IOServiceOpen` on `AppleAVE2Driver` returns
`0xE00002E2` kIOReturnNotPermitted on 27.0.1 (measured, v0.1 device run).

That combination proves the gate is the **app's sandbox profile**
(`com.apple.security.iokit-user-client-class`), not the driver. A sideloaded app
signed with a free Apple ID gets the stock app profile, so the reachable set is
a short fixed list — and it can only be enumerated on device.

Consequence: any probe run against a service that is not in that list burns a
device reboot for nothing. `reach` must run first and write `reach.json`;
everything downstream reads it.

Static expectation (to be confirmed by `reach`):

| service | entitlement strings in kext | expected |
|---|---|---|
| `IOSurfaceRoot` | 3 (`protected-access`, `gpu-restricted`, `iosurfaceinfo`) | open (classic allowlist) |
| `AppleM2ScalerCSCDriver` | 0 | open (proven v0.1) |
| `AGXAcceleratorG15P` | 1 (`agx.performance-spi`) | open |
| `IOGPUDevice` | 6 (`gpu-restricted`, …) | open for most methods |
| `AppleJPEGDriver` | 0 | likely open |
| `AppleAVE2` | 0 | **NotPermitted** (proven) |
| `AppleH11ANEInterface` | 4 (`ane.*`) | NotPermitted |

## 2. Target ranking, filtered by *reachable from an app*

Only services that survive `reach` are candidates. Cross-referencing the
27.0.1→27.3 diff against that constraint:

### Rank 1 — IOGPUFamily residency-set eviction

New in 24C65 (`com.apple.iokit.IOGPUFamily`, measured):

```
Disable residency-set reclaim mitigations: demand full-teardown instead of
  partial evict(bytes), and skip the collector's per-group grace
disable_partial_evict                         <- property name
virtual bool IOGPUGroupMemory::evict(uint64_t)      <- function signature string
IOReturn IOGPUScheduler::freeToWireSysMemoryStrictLRU(uint64_t, eIOGPUWiredMemoryType, IOGPUMemory *)
"Evicted member not found in main set" @%s:%d
%s: pending set full at %u members, stopping eviction early
%s: failed to grow pending set to %u, reclaim may have to allocate
%s <%s> (%p) : required > max : descriptorBytes = <%llu> preparedBytes : <%llu> ...
IOGPU::systemPagingOff() timeout. %d threads still stuck. addCommandToTail_slow %u ...
```

Why this is the head of the chain and the Scaler line is not:

- `IOGPUMemory` / `IOGPUGroupMemory` are **kernel objects**, allocated by the
  kernel, not surface pages. A dangling one is a kernel-heap UAF, not a DMA
  window. This is the only reachable line where that is true.
- The 27.3 change is a *behaviour* change (disable a mitigation) not a bounds
  check. `disable_partial_evict` means partial eviction plus the per-group grace
  period existed and was reachable; "Evicted member not found in main set" means
  the main-set bookkeeping can disagree with what was actually evicted.
- Reachable with public API: `MTLResidencySet` (Metal 3) is what drives
  `IOGPUGroupMemory`. No entitlement, no private framework.

Failure physics: a dangling `IOGPUMemory` reused while the GPU still holds its
resource ID gives either a `zone_require` panic (wrong reclaim) or a controlled
read of freed memory (right reclaim). Both are informative; only the second is a
primitive.

### Rank 2 — AppleM2ScalerCSCDriver PIODMA

Reachable (proven). Fixes in both 27.2 and 27.3 (`reclaiming PIODMA command`,
`deferring arena release during flush`, then `validateBufferRegions`). Still a
**DMA** window: DART maps surface pages, never kernel heap. Ceiling is a
cross-surface write. Keep `scaler_alias_a/b` as a canary target, not as the
kernel primitive.

### Rank 3 — AGX

Only +4 strings in 27.3 (`DSF Pause Timeout`, `Sleep Forced Idle Timeout`, a
build date). No validation, no lifecycle churn. Quiet; do not spend runs here.

### Excluded

- `AppleAVE2` — NotPermitted, proven on device. The 57 count checks are real but
  unreachable from an app-signed build. Revisit only if the app is re-signed
  with a platform/enterprise profile that carries `com.apple.private.ave.*`.
- `AppleH11ANEInterface` — 4 `com.apple.private.ane.*` strings. Largest diff of
  any kext (+849 strings, 54 validation, 34 lifetime) and the most interesting
  target in the whole image, but unreachable unless `reach` says otherwise.

## 3. Probe table — one button each, one result object each

| # | button | risk | proves | pass condition | expected failures |
|---|---|---|---|---|---|
| 1 | `reach` | none | which services the profile allows | ≥1 of IOGPU/AGX/Scaler/IOSurface open | all `0xE00002E2` → profile too tight, stop |
| 2 | `gpu_env` | none | Metal 3 + `MTLResidencySet` available, wired limits | `newResidencySet` returns non-nil | `nil` → residency sets unavailable, fall back to `MTLHeap` |
| 3 | `gpu_evict` | low | eviction actually runs and is observable | resident set shrinks after pressure | no shrink → pressure too low, raise allocation |
| 4 | `gpu_uaf` | **panic** | dangling `IOGPUMemory` after evict+use | canary changes / zombie resource readable | `zone_require` panic = wrong reclaim size; no panic+no change = path not taken |
| 5 | `scaler_alias_a` | **panic** | OOB lands in a mapped neighbour | hit line in `alias_hit.txt` | `dart-scaler` PTE panic = left the IOVA window |
| 6 | `scaler_alias_b` | **panic** | same, opposite creation order | same | same |
| 7 | `leak_iokit` | none | uninitialised padding in a returned struct | kernel pointer-looking qword | all zeros → struct zeroed, need another source |

`gpu_uaf` is the only probe that can produce a kernel primitive. 3 gates 4:
if `gpu_evict` cannot show the resident set shrinking, `gpu_uaf` will not fire
and the reboot is wasted.

## 4. Failure taxonomy (decode before retrying)

| kr / symptom | meaning | action |
|---|---|---|
| `0x0` + no observable change | path skipped, wrong selector or wrong surface shape | change one parameter, not five |
| `0xE00002C2` BadArgument | selector exists, arguments rejected | the call shape is wrong; compare against the driver's expected struct |
| `0xE00002D8` Unsupported | wrong type/selector range | enumerate types 0..4 first |
| `0xE00002E2` NotPermitted | sandbox profile or entitlement | stop, no parameter will fix it |
| `0xE00002BD` NoMemory | driver present, resource not ready | warm up with a normal op, then retry |
| panic `dart-*` | DMA left the IOVA window | back off the extent, rebuild the neighbour map |
| panic `zone_require` / `kfree: bad zone` | typed-zone violation — the corruption is real | the bug is real, the reclaim object is wrong; this is progress, not failure |
| panic in `IOGPUGroupMemory::evict` | eviction state machine broke | the target is confirmed; tune the pressure shape |

## 5. Chain

```
S0 reach        -> handle for IOGPUDevice (or fall through to Scaler)
S1 gpu_evict    -> eviction provably runs
S2 gpu_uaf      -> dangling IOGPUMemory; canary or zone_require panic
S3 leak         -> kernel pointer from the dangling object's contents
S4 PAC/SPTM     -> not reachable from S2 without S3; do not start here
```

S4 stays unwritten until S2 produces a controlled read. Writing a PAC bypass
before there is something to sign is the same mistake as testing offsets against
a service you cannot open.

## 6. What would change this plan

- `reach` shows `AppleH11ANEInterface` open → it becomes rank 1 immediately
  (largest diff, kernel-mapped shared memory, 54 validations in one release).
- `gpu_env` shows no residency set → fall back to `MTLHeap` +
  `setPurgeableState`, same `IOGPUGroupMemory` path, weaker control.
- `gpu_evict` cannot move the resident set → the wired-memory pressure model is
  wrong and the whole IOGPU line needs re-derivation from
  `freeToWireSysMemoryStrictLRU` before another device run.
