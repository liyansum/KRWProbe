---
name: Device probe report
about: Report KRWProbe results on a device you own
title: "[probe] <device> / <iOS build>"
labels: device-report
---

## Device

- Model (e.g. iPhone15,2):
- SoC (t8120):
- iOS version / build (e.g. 27.0.1 / 24A446):
- Jailbreak/downgrade state:

## Probe

- Probe name (env / ave_open / ave_params / iosurface_uaf / igmp_uaf / scaler_tile / spec_revoke):
- Did it finish? (`END` present in `probes.jsonl`):
- Return values (`kr=...`, `errno=...`):
- Did the device panic? If yes, attach the `panic-full-*.ips` or paste `panicString` + first 10 backtrace frames:

## Logs

Paste the relevant `probe.log` excerpt and the `begin`/`end` lines from `probes.jsonl`.

```
(paste here)
```

## Notes

- Was this a cold boot?
- Anything else running (LAN IGMPv2 query, USB host, etc.)?
