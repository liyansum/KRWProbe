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
| `scaler_tile` | compressed/tile plane offset cases fixed in 27.3 |
| `spec_revoke` | pty `revoke()` + ioctl race (27.2 spec_vnops gate) |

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
`xcodebuild` with code signing disabled). Download the `KRWProbe-ipa` artifact,
then sign/install with your own Apple ID (Sideloadly / AltStore / Xcode).

For a local Mac:

```sh
brew install xcodegen
xcodegen generate
xcodebuild -project KRWProbe.xcodeproj -scheme KRWProbe -sdk iphoneos \
  -configuration Release CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

## Build / release

- GitHub Actions workflow: `.github/workflows/build.yml` (`macos-15`, XcodeGen, unsigned build).
- First successful run: `48469807187`.
- Release: <https://github.com/liyansum/KRWProbe/releases/tag/v0.1>
- Unsigned IPA SHA-256: `cd7b5d49d0304f0bd829af6efd39eb66b6504cfa60c55a9241370a3594289f99`

## Before you run

- Use only a device you own, with a backup.
- Risky probes can panic, hang the device, or lose unsaved data.
- Do not put UDIDs, panic logs, or personal data in this repository.
- `27.0.1` is the target; `27.2` fixes IOSurface UAF / IGMP / AVE / SPTM DART
  race, and `27.3` fixes the Scaler offset checks. Do not update before testing.

## Status

Research harness only. No kernel read/write, no SPTM bypass, no jailbreak is
claimed.
