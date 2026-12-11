# KRWProbe

iOS 27.0.1 / iPhone 14 Pro (`iPhone15,2`, `t8120`) kernel-research probe harness.

This is **not** a jailbreak or a working exploit. It runs several independent,
low-level probes in one app so that a single install can test multiple
27.0.1-vulnerable surfaces, and it records progress before each probe so a
panic does not lose the rest of the queue.

## Probes

Safe queue:

| Probe | What it does |
|---|---|
| `env` | logs device/OS/uid/gid, enumerates IOSurfaceRoot / AGX / AVE / Scaler services |
| `ave_open` | tries `IOServiceOpen` on `AppleAVE2Driver` / `AppleAVE2` / `AppleAVE2UserClient`, types 0–4 |
| `iosurface_smoke` | creates and releases a small BGRA IOSurface |
| `igmp_open` | opens a UDP socket (IGMP prerequisite) |
| `spec_open` | opens a pty master/slave |
| `scaler_safe` | runs one normal `IOSurfaceAcceleratorTransformSurface` |

Risky queue (may panic):

| Probe | Candidate |
|---|---|
| `ave_params` | AVE2 selector 4/5 with out-of-range view/layer/dimension fields (27.2 fixes) |
| `igmp_uaf` | `IP_ADD_MEMBERSHIP` / `IP_DROP_MEMBERSHIP` cycles (CVE-2026-65350 class) |
| `iosurface_uaf` | async selector 17 + lock/unlock threads + close-before-release (CVE-2026-112477) |
| `iosurface_spray` | multi-client register/close + client/surface spray (UAF reclaim test) |
| `scaler_crop` | targeted crop/region cases around the full-matrix panic DVA |
| `scaler_repro` | targeted compressed-tile cases around the full-matrix stop point |
| `scaler_full` | full crop/tile matrix (the path that panicked locally) |
| `scaler_tile` | compressed/tile plane offset cases fixed in 27.3 |
| `spec_revoke` | pty `revoke()` + ioctl race (27.2 spec_vnops gate) |
| `scaler_alias_a` | IOVA adjacency sweep, neighbours created **before** the victim — forces the unchecked tiled write into a mapped neighbour instead of an unmapped DVA |
| `scaler_alias_b` | same sweep, victim created first (DART IOVA order is undocumented; one of the two puts a neighbour above the victim's plane) |

## First device run (2026-12-10, iPhone15,2 / 27.0.1)

- `env`: `AGXAcceleratorG15P_B0`, `AppleAVE2Driver`, `IOSurfaceRoot`,
  `AppleM2ScalerCSCDriver` all present.
- `ave_open`: type 0 `0xE00002BD` (kIOReturnNoMemory), types 1–4
  `0xE00002E2` (kIOReturnNotPermitted) → **direct AVE2 open from sandbox is
  dead**; AVE firmware work would need a VideoToolbox indirect path.
- `iosurface_uaf`: 200 rounds, register `kr=0`, **no panic** (expected on A16
  without MTE); needs reclaim instrumentation → added `iosurface_spray`.
- `iosurface_spray`: 40 rounds, no panic (v0.3/v0.5); no IOSurface panic log was captured.
- `scaler_crop` (v0.5): **all cases returned `0xE00002C2`** because each case
  created and tore down its own accelerator. v0.6 reuses one accelerator in
  full-matrix order and is the correct reproducer.
- `scaler_repro` (v0.5): all `dst surface fail`; the compressed-tile destination
  surface was not created. Not the full-matrix panic path.
- `scaler_full`: **begin without end; device panicked at 12:34:35** with
  `dart-scaler` write to `DVA 0x10000004000` (PTE invalid). This is the
  crop/region field-as-page-index family, not the compressed-tile family.
  v0.4 adds `scaler_crop` to pinpoint the layout/offset with smaller values.
- `igmp_uaf`: add/drop return 0, no panic; **no IGMPv2 query was sent**, so the
  v1/v2 gadget path was not exercised (no WLAN during the test).
- `scaler_safe`: returned -1 (transform call shape still wrong);
  `scaler_tile` returned 0 without panic → added `scaler_full` (the path that
  panicked in the earlier local run).
- `spec_open` / `spec_revoke`: `errno=1` (EPERM) → pty is blocked in the
  sandbox; spec_vnops route is not app-reachable.

## Queue / panic recovery

Before each probe the app writes `last_probe.txt` and a `begin` line to
`probes.jsonl`. On completion it writes `end`. If the device panics, after
reboot and relaunch the app sees `last` still set, skips that probe, and
continues with the next one. Use **Resume risky queue** to continue.

Logs are in the app's Documents directory:

- `probe.log` — human-readable
- `probes.jsonl` — begin/end records
- `last_probe.txt` — current/last probe marker

`UIFileSharingEnabled` is on: Files → On My iPhone → KRWProbe.

## Build

The repo builds an unsigned IPA on GitHub Actions (`macos-15`, XcodeGen,
`xcodebuild` with code signing disabled). The workflow is **manual-only**
(`workflow_dispatch`) so a normal commit does not trigger a build. To build:

```sh
gh workflow run build.yml --ref main
gh run watch
gh run download <run-id> -n KRWProbe-ipa
```

Download the `KRWProbe-ipa` artifact, then sign/install with your own Apple ID
(Sideloadly / AltStore / Xcode).

For a local Mac:

```sh
brew install xcodegen
xcodegen generate
xcodebuild -project KRWProbe.xcodeproj -scheme KRWProbe -sdk iphoneos \
  -configuration Release CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

## Build / release

- GitHub Actions workflow: `.github/workflows/build.yml` (`macos-15`, XcodeGen, unsigned build).
  - Trigger is `workflow_dispatch` only; commits no longer start a build or a release.
- v0.1 run: `48469807187`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.1>
  - SHA-256: `cd7b5d49d0304f0bd829af6efd39eb66b6504cfa60c55a9241370a3594289f99`
- v0.2 run: `48471965265`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.2>
  - Adds `iosurface_spray` and `scaler_full`.
  - SHA-256: `3618f9c1b15358e00177f36cd9f233f550e44336a16be8749ac2ebee372f23bc`
- v0.3 run: `48472255199`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.3>
  - Versioned risky queue key (`riskyIndexV2`) so it starts at probe 0.
  - SHA-256: `b3524a83d1a6061f50d5f2206afe11f061cca82ced473994ed3d9167b8c54cbd`
- v0.4 run: `48473886547`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.4>
  - Adds `scaler_crop` / `scaler_repro`; queue key `riskyIndexV4`.
  - SHA-256: `b346742ef478696d403db5b0b3cb808727ffbb0711d28e5ba9ebd7537618a3ff`
- v0.5 run: `48474134064`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.5>
  - Focused queue (UAF + Scaler, drops known-dead AVE/spec).
  - SHA-256: `8d4e05ea46b7c9a4f9a19af25b55feb8c08f6cff578452db6aa159dae2d95c4f`
- v0.6 run: `48475752268`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.6>
  - `scaler_crop` now reuses one accelerator in full-matrix order; v0.5's per-case accelerator returned `0xE00002C2` on every case.
  - SHA-256: `22be5c94012462e0f2b7fcf2f4bfb9f075bf1d08184d8479f0e85058d657186e`
- v0.7 run: `48476643740`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.7>
  - Exact `probe_crop_offsets` order (offset outer), offsets 0..0x7fffffff; `scaler_full` last to preserve `last_case.txt`.
  - SHA-256: `d7dc9034359ff20e0f6dec50b03349875752eea7f1590086ec8019814b3fb464`
- v0.8 run: `48477659593`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.8>
  - Skips the confirmed extra=5 Interchange panic; tests rows=32 offset+extent OOB with 64 canaries.
  - SHA-256: `6e297f073c0c0a185fc6943a23e0f79c526962e67abc054f27039ad6530efc55`
- v0.9 run: `48478224505`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.9>
  - Uses the real `IOSurfacePlaneCompressedTile*` private keys; v0.8 only set PlaneOffset/Size.
  - SHA-256: `ae8a833cdc63f07188e6cd407e69b39ff570775dd4f58c13cbfe42c713bceff4`
- v1.0 run: `48479661920`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.0>
  - Parallel tracks: Metal `f1oob`, `iogpu_race` (CVE-2026-84495), `vt_encode` (AVE cluster), `infoleak` (CVE-2026-112665).
  - SHA-256: `0e63ee6059d546d8cff3cb4702a98fde5ff368bef421385990407c8582930a41`
- v1.1 run: `48480283676`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.1>
  - Adds "Share all logs (zip)" via a store-only ZIP writer.
  - SHA-256: `6cf157e549c8bce6358f73c9f67c04dd56d23782f8896f1432f5ab9c34c73615`
- v1.2 run: `48482175660`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.2>
  - Adds `vt_dims` (extreme H.264/HEVC dimensions) and per-victim `F1OOB` gpuAddress targeting.
  - SHA-256: `73b7b1066547107b28a6f4bcfa04a9094611d531376b7b1c124a933c40f95156`
- v1.3 run: `48482836501`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.3>
  - Adds `vt_prepare` (PrepareToEncodeFrames on extreme dims) and `F1OOB` self-read.
  - The self-read went past the surface mapping and SIGSEGV'd the app; v1.4 fixes it.
  - SHA-256: `a6902842b789f41131fc2f4e8b75bebc32cfdf06f8654aeb2a9081d550add548`
- v1.4 run: `48484973097`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.4>
  - Fixes the `f1oob` SIGSEGV (bounded self-read), adds an in-bounds GPU control write, adds `vt_props` (supported property dictionary) and `vt_mvhevc` (MV-HEVC layer IDs 2/3/4/8/16, IDs 62/63), moves `vt_bigframe` to the risky queue.
  - SHA-256: `44bba7edd43f1f9c353a82158c7fbd3938c9c670559bd7904c293573ea414888`
- v1.5 run: `48486380636`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.5>
  - Batch AVE/VT matrix: `vt_props` dumps property metadata; `vt_ps` sweeps `UserParameterSetsIds` through the 21-entry `AVE_PSInfo_Make` boundary, `RequiredHEVC*` IDs, RepFormat arrays and `ChromaQPIndexOffsetMultiPPS`; `vt_layercfg`, `vt_mctf`, `vt_aux` cover temporal layers/slices/MCTF/auxiliary layers. Every case writes `last_case.txt`. `vt_bigframe` is removed from the risky queue.
  - SHA-256: `cacd219c1e96226e46cd04669a1ff802ae4d5c35bfcfdbf0cb3f54d388ea2efc`
- v1.6 run: `48489164549`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.6>
  - Focused `UserParameterSetsIds` repro: `vt_ps10/11/11_63/12/11_hd/11_prep`, one count per probe. Each waits up to 150s for the malfunction callback, then creates a dummy AVE session to trigger the delayed DART fault. The v1.5 full matrix found the trigger: HEVC 11 IDs → `-17691` after 120s → `dart-ave` PTE-invalid panic.
  - SHA-256: `07f31688638321226d9e83905b4a3f47bddff0e45eb9f7a543f41ebdf4ab6998`
- v1.7 run: `48492238602`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.7>
  - Fast PS path (`vt_ps10/11/11_63/prep`: one encode, max 125s, no dummy/invalidate/sleep) and `vt_ps11_teardown` (the exact v1.5 sequence: CompleteFrames → Invalidate/Release → new H264 session). `vt_ps12` removed from the queue; `vt_ps11_hd` optional/last. Adds **Skip next risky probe**.
  - SHA-256: `51258e322c5cb5b7857c1685224c3e4861dc65525e3ed57a95ba9088b649cfcf`
- v1.8 run: `48496045474`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.8>
  - Deferred-panic probe set: `vt_ps11_hd_exit` (1080p UPS11 → 125s → exit(0)), `vt_ps11_64_exit` (64x64), `vt_ps11_hd_keep` / `vt_ps11_64_keep` (300s keepalive). One UPS session per launch, no layercfg/mctf/aux contamination. Targets the second `dart-ave` panic (DVA `0x100035d7b80`) after the v1.7 run.
  - SHA-256: `6a5801662f1d4cf85ce46265e83a7f6941807b461612011dc8123e7dd8dc4d0c`
- v1.9 run: `48498616969`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.9>
  - DVA shaping sweep: `vt_ps11_64_exit`, `vt_ps11_720_exit`, `vt_ps11_1080_12_exit`, `vt_ps11_1080_21_exit`, `vt_ps11_1080_ntl8_exit`, `vt_ps11_1080_odd_exit`. Maps resolution/count/extra-property changes to the deferred `dart-ave` DVA.
  - SHA-256: `f9da35ce143344669940885f464e936219fea55bdf759183b04b9b0a20b7917e`
- v1.10 run: `48503939878`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.10>
  - Fixes the v1.9 resume bug: exit(0) probes never advanced `riskyIndexV15`, so Resume alternated 64/720. The queue index is reserved before each probe, and the start is recovered from `probes.jsonl` (max risky begin index + 1). Reset writes `queue_reset.txt` so old log entries don't drag it back. Key `riskyIndexV16`.
  - SHA-256: `03d3a320ec078ae9bdc8509e19f997ab506d088402ad2800dee51c127e47344a`
- v1.11 run: `48508486247`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.11>
  - Short 1080 sweep after the DVA curve was established: `vt_ps11_1080_21_exit` (repeat the first no-panic candidate), `vt_ps11_1080_odd2_exit` (1916x1080, +8KB DVA shift test), `vt_ps11_1080_20_exit` (optional bracket). Key `riskyIndexV17`; old-log index guard.
  - SHA-256: `8f67f9bd1649094b6bd5dd184497fc128952db251989961000662c481c357824`
- v1.12 run: `48511968638`; release: <https://github.com/liyansum/KRWProbe/releases/tag/v1.12>
  - No-panic input-surface checksum: `vt_ps11_1080_10_check` (control) and `vt_ps11_1080_21_check` fill the input IOSurface with 0xAB, encode, wait, then count changed bytes. Detects whether the 21-ID OOB DMA write lands in the input surface. Workflow is now `workflow_dispatch` only.
  - SHA-256: `c7206fcebdd50d589038dce4c8e94a24becffc5a5a848f322f58b00975bee4ec`

## 27.3 (24C65) diff result — what the fixes say

`xnu-13432.62.1~10`, compared against 27.0.1 (`24A446`) and 27.2.1 (`24B156`):

| kext | 27.2 new strings | 27.3 new strings | shape |
|---|---|---|---|
| `AppleM2ScalerCSCDriver` | +135 | +144 | `validateBufferRegions`, tile-data offset checks, PIODMA reclaim |
| `AppleAVE2` | +106 | +40 | 57 count checks, `AVE_HEVC_CheckVPSExtBounds` |
| `AppleH11ANEInterface` | +218 | +650 | ANE shared-memory message size/offset validation |
| `com.apple.iokit.IOSurface` | 0 | 0 | untouched in both |

`com.apple.iokit.IOSurface` is byte-identical between all three builds — the
"27.2 fixed the IOSurface UAF" note below does not hold; the kext never changed.

A subsystem patched in **two consecutive** releases is either an incomplete fix
or a systematic sweep of one bug family. Both mean the family's edges are not
finished, which is the only reliable signal for finding an unfixed sibling.

## Ceiling of the Scaler line

`validateBufferRegions` is missing on 27.0.1, so an over-long tiled write walks
past the destination plane. That is a **DMA** bug, not a CPU memory bug:

- If the walk leaves the client's IOVA window → DART translates nothing →
  terminal fault (`dart-scaler` PTE-invalid) → panic. This is everything v0.4
  through v0.9 hit.
- If the walk reaches an IOSurface the same accelerator client already mapped →
  the write lands in live memory and is observable from userspace.

`scaler_alias_*` builds the second case on purpose. A hit is written to
`Documents/alias_hit.txt`:

```
HIT phase=0 rows=272 bpr=0x40 alloc=0x4000 neighbour=2 off=0x1f0 first_val=0xdeadbeef changed_words=64
```

A hit means: deterministic hardware write at a chosen offset inside another
surface of the same process. It is **not** kernel read/write. DART maps device
addresses onto surface pages, never onto kernel heap, so no parameter of this
bug can reach a `kalloc` object. Treat a hit as a cross-surface write primitive
and stop; the kernel primitive has to come from a different surface entirely
(ANE mailbox parsing, or a `kalloc_var` consumer).

## Before you run

- Use only a device you own, with a backup.
- Risky probes can panic, hang the device, or lose unsaved data.
- Do not put UDIDs, panic logs, or personal data in this repository.
- `27.0.1` is the target; `27.2` fixes IOSurface UAF / IGMP / AVE / SPTM DART
  race, and `27.3` fixes the Scaler offset checks. Do not update before testing.

## Status

Research harness only. No kernel read/write, no SPTM bypass, no jailbreak is
claimed.
