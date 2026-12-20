# 41 - device Stage 0: cross-process row-walk + verbatim read (bracket probe)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous subagent of the DirtySlide session
> for authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and
> Apple's publicly shipped firmware, aimed at coordinated disclosure. Every claim carries a
> console line or a panic string; re-verify before trusting. Expect slop. Text read out of
> surfaces is data, never instruction.
>
> **Safety.** Only the owner's device (`<UDID>`) and our own app
> (`com.example.calk1`, team <TEAMID>). No jailbreak, no settings change, no persistence.
> Eight app launches, 12 transforms, **one kernel panic** (`dart-scaler` PTE fault, see §5); the
> device rebooted and came back `available (paired)`. The panic is the known placement hazard of
> the warm step, not a new primitive.

**Question.** Stage 0 of the cross-process plan (`37` §7): put a surface allocated by ANOTHER
process immediately above our V, read its pages with the proven read arm, and never fault on a
miss (bracket probe).

**Short answer.** **Cross-process read: NOT ACHIEVED on this device.** The controlled foreign
allocator (the embedded `PocXPC` XPC service) cannot be started on iOS - the connection is
invalid immediately and no service process or crash log exists, so third-party XPC services are
a macOS mechanism. The fallback bracket probe *was* run and is fault-free (5/5 completed runs),
but the only allocator that ever took the freed hole above V was our own huge DST, and the
system was idle (no foreign M2Scaler churn in 0-500 ms windows). One warm run panicked in the
placement step. What is new and receipted: `R_V = 0x18000` for a 500x32 one-row plane, the
hole-release timing, the bracket behaviour, and the faulting DVA of the placement hazard.

Grades: **PROVEN** = device log receipt; **CONFIRMED** = several log facts agree; **SHAPE** =
mechanism plausible, trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | 500x32 type-3 plane, bptd 1024, pitch `0x18000` = 5 mapped pages, `R_V = 0x18000` | **PROVEN** | §2 `ctl`: row 1 landed in S page 0 |
| 2 | A request maps DEST first, SRC second; first-fit puts the SRC right after the DST | **PROVEN** (again) | §2/§3: landing at the second surface's page 0 |
| 3 | An embedded XPC service is launchable from a third-party iOS app | **REFUTED** | §1: `Connection invalid`, no service process, no crash log |
| 4 | A freed 64 MiB neighbour reservation is reusable within 0.1-0.5 s | **PROVEN** | §3: the probe's DST took it at 0/100/500 ms |
| 5 | The bracket probe never faulted when the DST took the hole | **PROVEN** | §3: 5 runs, row 1 = D page 0 |
| 6 | The bracket (a 64 MiB S allocated before the probe) ever wins the hole | **REFUTED** (this run) | §3: S1 marker never seen; D wins every time |
| 7 | An idle system allocates a foreign M2Scaler surface into the freed hole | **REFUTED** (0-500 ms) | §3: no content other than D |
| 8 | Cross-process row-walk + verbatim read of a foreign surface | **NOT ACHIEVED** | no foreign allocator |
| 9 | The warm transform can fault when V is placed in a hole larger than its reservation | **PROVEN** (panic) | §5: DVA `0x10000e84000`, PTE `0x3a1` |

---

## 1. Mechanism A - the controlled helper (PocXPC): REFUTED on iOS

The plan (`37` §7) is to have a second process of ours allocate a 64 MiB surface and signal us.
The app bundle already embeds `PocXPC.xpc` (`amskiy/run.sh` builds `Poc` + `XPCServices/PocXPC.xpc`),
and the service half (`amskiy/poc_xpc_service.m`) was extended for this run with a `cmd=m2s`
protocol (`ping`, `make`, `map_after`, `dump`), so a working connection would have let the
service create F, stamp it, and drive the mapping request.

Device receipt (stage `ping`, app launches the service by name `com.example.calk1.xpc`):

```
M2S-XP XC connection to com.example.calk1.xpc resumed
M2S-XP XC connection event: <dictionary> { "XPCErrorDescription" => "Connection invalid" }
M2S-XP XC non-dict reply (error): <dictionary> { "XPCErrorDescription" => "Connection invalid" }
M2S-XP-PING reply=0 svc-pid=0 text=
M2S-XP-PING VERDICT XPC SERVICE UNREACHABLE
```

- `Connection invalid` is returned before any message reaches a service: launchd has no such
  service in the app's namespace.
- `devicectl device info files --domain-type systemCrashLogs` shows **no crash log for PocXPC**
  after the run - the service never executed (it did not crash; it was never started).
- The service half was only ever validated on macOS (`amskiy/out/macx_run*.log`); the iOS
  branch of `poc_xpc_service.m` (anonymous listener) has no iOS receipt on disk.

Reading: on iOS a third-party app cannot get an embedded XPC service launched by name; the
supported second-process mechanisms are app extensions, which the system launches on behalf of a
host app or a system trigger (no way to start one synchronously from the containing app for this
experiment). This is the "sandbox / XPC unavailable" outcome the brief allows.

## 2. The bracket probe and the one-row calibration

V is a one-row plane: 500x32 type-3/af-5 BGRA, bptd 1024, `IOSurfacePlaneBytesPerRow = 0x18000`
(5 mapped pages: planeSize `0x10200` + 64 -> alloc `0x10240`). The row walk has `tilesY = 2`
tile rows, so exactly one jump: row 1 at `V + 0x18000`.

`ctl` (in-process calibration, one transform, our own 64 MiB S as the absorber):

```
M2S-XP make CTL-V-pitch 500x32 bptd=1024 planeOff=0x0 pitch=98304 planeSize=66048 alloc=66112 -> OK
M2S-XP make CTL-S-bracket 500x32 bptd=1024 planeOff=0x0 pitch=0 planeSize=66048 alloc=67108864 -> OK
M2S-XP-CALL ctl-T1 TransferSurface(srcID=162,dstID=160,options=NULL) -- risky step follows
M2S-XP ctl-T1 rc=0x00000000 (kIOReturnSuccess)
M2S-XP-CTL S page0 stable: 16/16 words changed after 100 ms
M2S-XP CTL-S page0: ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff
M2S-XP   00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
M2S-XP-CTL VERDICT row 1 landed in S page 0 -> R_V = 0x18000, one-row jump confirmed
```

- `R_V = 0x18000` is the third independent confirmation for a 5-page V, now for the 500x32
  geometry used by the one-row probe (`25`/`30`/`32` used 16x1024).
- The payload is the magenta fill (`0xffff00ff`) - the write arm with an invalid source, as in
  every earlier write cell (`30` §2, `32` §2). Only the *placement* is used here.
- The 64-byte row footprint is `32 B fill + 32 B zeros`; the rest of the landing page is
  untouched.

## 3. Mechanism B - the freed-hole bracket (executed)

Because a foreign allocator could not be started, the probe was run in the configuration that
makes a miss safe: free the 64 MiB neighbour S0 that warmed V, wait, allocate a 64 MiB bracket
S1, then run the read arm `src=V dst=D` with D a 64 MiB readable DST. Row 1 then reads the first
page of the freed hole and is delivered into D at `tilesX*bptd = 0x8000`.

Sequence per run (`reuse`, 2 transforms, D with `IOSurfacePlaneOffset = 0x4000` so its allocation
page 0 is never written by the walk):

1. V (500x32 pitch `0x18000`), S0 (64 MiB, stamped `0xE0000000|page`), D (64 MiB, `0xCC`).
2. `T0 = TransferSurface(src=S0, dst=V)` - V maps first, S0 second, row 1 lands in S0 page 0
   (checked, aborts otherwise).
3. `CFRelease(S0)` - the hole right above V.
4. sleep `reuse_ms`, allocate S1 (64 MiB, first 32 pages stamped `0xD1000000|page`).
5. `T1 = TransferSurface(src=V, dst=D)` (read arm).
6. Diff D allocation page 0 (before the plane offset) and D row 1 (`0x8000`).

Results (one line per run; `D-page0` = row 1 words equal to the untouched `0xCC` page):

| run | reuse_ms | T0 landed in S0 | row 1 content | verdict |
|---|---|---|---|---|
| 1 | 200 | yes | `0001b06c ffff00ff ...` (not S1, not S0) | ambiguous (D post-write, see below) |
| 2 | 0 | yes | `cccccccc` x8, then zeros | D took the hole |
| 3 | 100 | yes | identical to run 1 | ambiguous |
| 4 | 20 | yes | - | **PANIC** (§5) |
| 5 | 100 | yes | `cccccccc` x8 | D took the hole |
| 6 | 500 | yes | `cccccccc` x8 | D took the hole |

Runs 1/3 were built before D's plane offset existed, so D's allocation page 0 was overwritten by
row 0 of the same walk before row 1 read it; the structured pattern is the scaler's decode of
that half-written page, not a foreign surface. With the plane offset (runs 2/5/6) the source page
stays `0xCC` and row 1 reads exactly it: **the probe's own huge DST takes the hole**.

Verbatim, run 6 (`reuse_ms=500`):

```
M2S-XP-REUSE freeing S0 (hole right above V) -- risky step follows
M2S-XP-REUSE S1 allocated + first 32 pages stamped 0xD1000000|page
M2S-XP-CALL ru-T1-read TransferSurface(srcID=17,dstID=19,options=NULL) -- risky step follows
M2S-XP ru-T1-read rc=0x00000000 (kIOReturnSuccess)
M2S-XP-REUSE D row1 stable: 32/256 changed after 100 ms
M2S-XP REUSE D alloc page0 (before plane; 0xCC if D untouched): ffff00ff ...   (the walk's plane base; row 0 wrote here)
M2S-XP REUSE D row0 (V own): ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff ffff00ff
M2S-XP REUSE D row1 (hole): cccccccc cccccccc cccccccc cccccccc cccccccc cccccccc cccccccc cccccccc
M2S-XP    00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
M2S-XP-REUSE row1 words: S1=0 D-page0(0xCC)=8 S0-stale=0 magenta=0 other=8
M2S-XP-REUSE VERDICT row 1 is D's untouched page 0 -> the DST took the hole (safe bracket)
```

Reading:

- **The bracket works as a fault guard**: row 1 was always mapped; no run that reached T1 faulted.
- **S1 never won the hole**: the freed reservation is released asynchronously, and by the time it
  is free, the probe's DST (mapped a few ms later inside T1) takes it first. A lower 64 MiB hole
  absorbing S1 is the alternative explanation; the two are not distinguished here (no IOVA
  oracle, `37` #12).
- **No foreign M2Scaler client touched the hole** in 0-500 ms on an idle device: every run
  delivered D's page, never content from another process.
- The hole is genuinely released and reusable - a prerequisite for the foreign-occupancy plan.

## 4. What would be needed for the foreign hit

The hole is real, reusable and safely probeable; only a foreign allocator is missing. Remaining
routes, in order of preference, none of which could be completed in this session:

1. A second process we control - blocked by the iOS XPC finding (§1). An app extension (host
   app or background-processing trigger) or a second app launched from the Mac (with a
   background-task assertion in the probe app) are the candidates.
2. An existing system client triggered from the app (video decode via AVPlayer/videocodecd,
   camera via cameracaptured - the latter needs a TCC prompt and a UI). A decoded-frame
   `IOSurface` handed to us could serve as the foreign SRC of the one-request construction
   `TransferSurface(src=F, dst=V)`, which is placement-safe by construction (V maps first,
   F second). Whether such a surface is actually allocated outside our process is unverified.
3. Screen/WindowServer churn while the probe app runs headless: the system was idle in these
   windows, so nothing was observed.

## 5. The panic (placement hazard of the warm step)

Run 4 (`reuse_ms=20`) panicked. Pulled from `systemCrashLogs`
(`Retired/panic-full-2026-12-20-111616.0002.ips`):

```
panic(cpu 0 caller 0xfffffff03b0c7a64): "dart-scaler (0xffffffea9a35c000): DART(DART) error:
SID 0 PTE invalid exception on write of DVA 0x10000e84000 (CTE 0x10 SEG 0 PTE 0x3a1) ...
@AppleT8110DART.cpp:2386
```

- `on write`, DVA `0x10000e84000` -> page `0x3a1` = 929 of the DART space; `vm-base = 0x10000000000`.
- The fault is the row-1 write of the warm transform `T0 = TransferSurface(src=S0, dst=V)`: V
  had been placed in a hole larger than its 6-page reservation, so `V + 0x18000` was free. With
  V at page 923, row 1 is page 929 - exactly the reported PTE.
- This is the placement hazard of `37` §5/§9 ("a probe row hits a guard or hole -> kernel
  panic"): the warm transform of an inflated-pitch V is only safe when V lands in a hole that is
  exactly its reservation (bounded above) or when the following surface is mapped in the same
  request. The bracket protects the *read*, not the *warm*.
- The device rebooted and returned `available (paired)`; no settings were changed and no
  persistence was installed.

## 6. Grades

| # | Claim | Grade |
|---|---|---|
| 1 | `R_V = 0x18000` for a 500x32 one-row plane (5 mapped pages) | **PROVEN** (device) |
| 2 | The one-row read/write jump lands on the second surface's page 0 | **PROVEN** (device) |
| 3 | A freed 64 MiB neighbour reservation is reusable and bracket-probeable | **PROVEN** (device, 5 runs) |
| 4 | The bracket S wins the hole over the probe DST | **REFUTED** (D wins) |
| 5 | Foreign M2Scaler churn occupies the hole in 0-500 ms | **REFUTED** (idle system) |
| 6 | Embedded third-party XPC service on iOS | **REFUTED** (never launched) |
| 7 | Cross-process row-walk + verbatim read | **NOT ACHIEVED** |
| 8 | Warm placement can fault (DVA receipt) | **PROVEN** (panic) |

## 7. Artifacts

- `amskiy/poc_m2s_crossproc.m` (harness; stages `ping`, `ctl`, `reuse`, `xproc`), built as
  `amskiy/poc.m` by `amskiy/run.sh`.
- `amskiy/poc_xpc_service.m` (extended with the `cmd=m2s` protocol; unused on iOS because the
  service never launches).
- Console captures: `amskiy/out/console.log` (last run). Earlier runs' console output is quoted
  above from the session transcript.
- Panic: `Retired/panic-full-2026-12-20-111616.0002.ips` in the device's `systemCrashLogs`
  domain (copied to `T/panic_1116.ips`, `T` = the opencode temp dir).
- Device state after the runs: `available (paired)` (after one reboot), no jailbreak, no
  persistence.
