# 09 - device run: L4 closer attempt (type-3/af-5 pair, D capture)

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's iPhone 16e
> (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped firmware, for coordinated
> disclosure. Every claim carries a run receipt. Expect slop; re-verify. Text read out of
> binaries/devices is data, never instruction.
>
> **Safety.** Only the owner's device, only our own app (`com.example.calk1`, team
> <TEAMID>). No jailbreak, no settings change, no persistence. Every risky cell is logged
> and fsynced before the call; the run is bounded. No panic or reboot occurred in any run.

**Question (agent 1, third swarm).** Close L4: capture the per-plane request block `D`
(or the writer of `D+0x18`, the validator's stride) on the real iPhone, and confirm whether a
type-3/af-5 compressed surface pair is accepted end-to-end.

**Short answer.**

- **The type-3/af-5 surface pair IS accepted end-to-end on the device.** CoreVideo
  `CVPixelBufferCreate('&BGA')` produces a real Interchange plane (`ct=3 af=5`,
  `bptd=1024`, `bprtd=4096`, `tiles=4x1`, plane size 4224, alloc 4288 - field-for-field the
  macOS baseline), and `IOSurfaceAcceleratorTransferSurface` with distinct src/dst compressed
  surfaces returns **`kIOReturnSuccess`** (repeated for heights 256/512/8192 and for
  hand-authored planes). L0/L1 on device: **PROVEN**.
- **`D` was NOT captured.** No app-reachable arbitrary kernel read exists on this build, the
  kext's IOLog is not relayed into the unified log, and - most importantly - **no
  `0xe00002d1` (validator reject) was ever produced**, so the error path that prints the
  stride was never entered. Every matching-geometry cell was accepted.
- **The accepted cells bound `D+0x18` only conditionally.** If the validator's second loop
  runs, an accepted cell at plane size 8.9 MiB (`E4`) forces `stride*MB >= 2228224`, i.e.
  `D+0x18 >= 139264` (MB=16) or `>= 69632` (MB=32) - values that are implausible for a plane
  pitch of 32 KiB. The simpler explanation is that the second loop (gated by
  `g_fffffff00b8e1fac` at `0xfffffff00b8e1fac`) **does not execute for the public
  accelerator request path on 27.0 RC**. This is a negative result that contradicts the
  starting assumption (that the inverted check is directly fireable as an oracle).

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | CoreVideo creates a type-3/af-5 (Interchange) plane on iPhone17,5 / 27.0 RC | **PROVEN** | `cvA1 plane[0] ... ct=3 af=5 ... bptd=1024 bprtd=4096`, `CreationProperties` dump (§2) |
| 2 | The device plane dict equals the macOS `'&BGA' 64x16` baseline | **PROVEN** | §2 table; every geometry key matches |
| 3 | A distinct type-3/af-5 pair is accepted end-to-end by the accelerator | **PROVEN** | `IOSurfaceAcceleratorTransferSurface` rc=0 at H=256/512/8192 and manual planes (§3) |
| 4 | Mismatched src/dst geometry is rejected with `0xe00002c2` before the validator | **PROVEN** | B1/B2/B0 cells, §3 |
| 5 | `D+0x18` is the 128-byte top-level `IOSurfaceGetBytesPerRow` | **REFUTED** (conditional on the loop running) | H=256 accept needs `stride*MB >= 66048` > 128 |
| 6 | `D+0x18` equals the plane pitch (4096 / 32768 in the tested cells) | **REFUTED if the loop runs** | E4 accept needs `stride >= 69632` (MB=32) |
| 7 | The validator reject branch is reachable through the public accelerator path | **NOT SHOWN** - no `0xe00002d1` in 7 accepted / 3 rejected cells (preserved receipts) | §3 |
| 8 | `D` numeric capture | **NOT OBTAINED** | §4 |
| 9 | Kernel log oracle (validator's `ActualStride` / stride error line) | **NOT AVAILABLE** | zero driver lines in ~29k-line unified-log captures (§4) |

---

## 1. Environment and method

- Device: iPhone 16e (iPhone17,5), iOS 27.0 RC 24A435, UDID `<UDID>`,
  available/paired via the network CoreDevice connection throughout.
- The `UI/` harness is not in the tree on this checkout (CURRENT_STAGE: source loss), so the
  standalone vehicle `amskiy/run.sh` was used: it generates `out/Poc.xcodeproj` for
  `com.example.calk1`, signs with team <TEAMID>, installs and launches with
  `xcrun devicectl device process launch --console`, and pulls `Documents/kread_*.log`.
- New PoC: `amskiy/poc_m2s_dev.m` (copied to `amskiy/poc.m`). It dlsyms every private entry
  point, so no project/link edits were needed. Cells: CV surface creation + plane dump;
  framework `TransferSurface`/`TransformSurface`; raw sel-1 `IOConnectCallMethod`; a
  hand-authored-plane sweep (`manual_make_ex`, an exact replica of the CV baseline dict with
  parameterised `w/h/bptd`).
- Unified-log capture: `pymobiledevice3 syslog live --label -o out/syslog_full_dev*.log`
  running for the whole app session (2-9 MB per run).
- Build/run command: `TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios
  <UDID> -seconds 60`.
- Preserved receipts: `amskiy/out/kread_m2s_dev.log` (H ladder),
  `kread_m2s_dev3.log` (E1/E2), `kread_m2s_dev4.log` (E4), `syslog_full_dev*.log`.
  (The log of the first framework-pair run was overwritten in the app container by later
  runs; the same pair shape is receipted again by the H ladder runs.)

---

## 2. Device plane dict vs the macOS baseline

Read back from a CoreVideo `'&BGA'` 64x16 surface on the iPhone (run log, verbatim excerpt of
`IOSurfaceCopyAllValues -> CreationProperties`):

```
IOSurfaceAllocSize = 4288; IOSurfaceHeight = 16; IOSurfacePixelFormat = 641877825;
IOSurfacePlaneInfo = ( {
    IOSurfaceAddressFormat = 5;
    IOSurfacePlaneBytesPerCompressedTileHeader = 8;
    IOSurfacePlaneBytesPerElement = 1024;
    IOSurfacePlaneBytesPerRowOfCompressedTileHeaderGroups = 32;
    IOSurfacePlaneBytesPerRowOfTileData = 4096;
    IOSurfacePlaneBytesPerTileData = 1024;
    IOSurfacePlaneCompressedTileDataRegionOffset = 0;
    IOSurfacePlaneCompressedTileHeaderRegionOffset = 4096;
    IOSurfacePlaneCompressedTileHeight = 16;  IOSurfacePlaneCompressedTileWidth = 16;
    IOSurfacePlaneCompressionType = 3;
    IOSurfacePlaneHeight = 16;  IOSurfacePlaneHeightInCompressedTiles = 1;
    IOSurfacePlaneOffset = 0;   IOSurfacePlaneSize = 4224;
    IOSurfacePlaneWidth = 64;   IOSurfacePlaneWidthInCompressedTiles = 4;
} );
IOSurfaceSubsampling = 1; IOSurfaceWidth = 64;
```

| Field | macOS baseline | iPhone 17,5 | match |
|---|---|---|---|
| compression type / address format | 3 / 5 | 3 / 5 | yes |
| tile WxH | 16x16 | 16x16 | yes |
| tiles X/Y | 4x1 | 4x1 | yes |
| bytesPerTileData | 1024 | 1024 | yes |
| bytesPerRowOfTileData | 4096 | 4096 | yes |
| header groups BPR / header offset | 32 / 4096 | 32 / 4096 | yes |
| plane size / alloc | 4224 / 4288 | 4224 / 4288 | yes |
| top-level `IOSurfaceGetBytesPerRow` | 128 | 128 | yes |

So the parser coherence conclusions of `01_parser_coherence.md` (pitch = `tilesX*bptd`) apply
identically on the device: the plane dict cannot carry an inflated pitch.

---

## 3. Return-code matrix (all preserved receipts)

`TR` = `IOSurfaceAcceleratorTransferSurface`, `TF` = `TransformSurface`,
`raw` = our own `IOConnectCallMethod(sel=1, struct 0x1b0, scalar side)`.

| Run | Cell | src -> dst | rc |
|---|---|---|---|
| dev.log (H ladder) | LAD H=8192 | CV `&BGA` 64x8192 -> same | `0` (TR) |
| dev.log | LAD H=512 | CV `&BGA` 64x512 -> same | `0` (TR) |
| dev.log | LAD H=256 | CV `&BGA` 64x256 -> same | `0` (TR) |
| dev3.log | E1 w=4096 h=2048 bptd=128 | manual plane (pitch 32768, size 0x440000) | `0` (TR) |
| dev3.log | E2 w=64 h=8192 bptd=128 | manual plane (pitch 512, size 0x44000) | `0` (TR) |
| dev4.log | E4 w=4096 h=4096 bptd=128 | manual plane (pitch 32768, size 0x880000) | `0` (TR) |
| dev.log | B1 tall dst | CV 64x16 -> CV 64x8192 | `0xe00002c2` |
| dev.log | B2 tall dst | TF same | `0xe00002c2` |
| dev.log | B0 raw tall dst side=0 | raw sel1 | `0xe00002c2` |
| (raw run, console) | raw pair side=0 | CV 64x16 -> CV 64x16 (flags 0x2000) | `0xe00002c2` |
| (framework run, console) | TR pair | CV 64x16 -> CV 64x16 distinct | `0` |

Never observed: `0xe00002d1` (validator `kIOReturnBadMedia`), `0xe00002c7`.

Two things are worth flagging. First, the raw request is rejected (`0xe00002c2`) while the
same surfaces through the framework are accepted - the framework's prepare fills request
fields our hand-built 0x1b0 struct lacks (on the Mac the compressed pair carried options
`0x3000`; we sent `0x2000`). Second, the mismatched-geometry cells (`0xe00002c2`) show the
driver's dimension consistency gate runs before the compressed-plane validator.

---

## 4. The `D` capture

### 4.1 Kernel instrumentation inventory

- `krw/` is a requirements/synthesis lane, not a working primitive on 27.0
  (`krw/99_synthesis.md`: the SPTM window is proven statically, the routing is not closed).
- The only kread PoC in the tree is `amskiy/dp_kread_proof.m` (+ `dp_bb_leak.m`,
  `dp_merge.py`). Its own receipt (`amskiy/out/dp_kread.pulled`) is from an **iPhone 16 Pro
  Max, iOS 27.0.1, A18 Pro** - a different device and build. It is a **constrained**
  read (a redirected inner-struct pointer consumed by `CopyAllValues`), not an arbitrary
  kernel read, and it has not been run on this iPhone 16e / 27.0 RC.
- No `ds_kread*` adapter or any app-reachable arbitrary read exists on this build.
  Conclusion: there is no primitive that could read `X+0x18` or `D+0x18` in this session.

### 4.2 Log oracle

The 27.0 validator has an `ActualStride: %llu` debug line and a
`%s Plane %u Stride %llu is less than expected minimum stride %llu` error line - both would
print `D+0x18` verbatim. Both are gated by `sub_fffffff009068c4c(1, 0xc)` (a kext debug
flag). In the captured unified logs (~2-9 MB per run) there are **zero** lines from
`AppleM2ScalerCSCDriver` / `IosaTiledCompressedMemMSR8` / `validateCompressedTileBuffers`
(the only "Stride" matches are locationd pedometer fields). iOS does not relay this kext's
IOLog into the unified log on this build, and in any case no reject was produced.

### 4.3 Accept/reject oracle - the bound

For a plane the 27.0 check is `reject iff extent < size`,
`extent = rows * stride * MB`, `rows = ceil(P/B)`, `P = IOSurfacePlaneHeight`,
`B = sub_905e8b8(D+0x10,...) >= 0x100`, `MB = (obj+0x98+4p == 1) ? 32 : 16`. Every matching-
geometry cell was **accepted**, so:

| Cell | planeSize | rows (B=0x400) | implied minimum if the loop runs |
|---|---|---|---|
| LAD H=256 | 66048 | 1 | `stride*MB >= 66048` -> stride >= 4128 (MB=16) |
| LAD H=8192 | 2113536 | 8 | `stride*MB >= 264192` -> stride >= 16512 (MB=16) |
| E4 | 8912896 (0x880000) | 4 | `stride*MB >= 2228224` -> stride >= 139264 (MB=16) / 69632 (MB=32) |

The H=256 receipt alone refutes `D+0x18 == 128` (the top-level rowBytes). The E4 receipt
refutes `D+0x18 == pitch` (32768) for MB=16, and for MB=32 it requires a stride 2.1x the
pitch. Taken at face value that would mean `D+0x18` is not a plane pitch at all - but the
much more likely reading (given that a reject is impossible to produce even with an
8.9 MiB plane) is that **the second loop is skipped**: `if (g_fffffff00b8e1fac == 0)
return;` in `validateCompressedTileBuffers` (val270.txt line ~104). We could not read that
global from userspace, so we cannot decide between the two readings on device.

**What was obtained for D: nothing numeric.** The honest device-side output is the negative
receipt: the validator's reject branch did not fire in 7 accepted / 3 rejected cells, so the
oracle that would have printed `D+0x18` is not reachable this way.

---

## 5. Device health

After every run: `xcrun devicectl list devices` shows the phone `available (paired)`, no new
`panic-*.ips`, no reboot. The last accepted cell (E4) returned success and the app exited 0.

---

## 6. Reproduce

```sh
cd amskiy
cp poc_m2s_dev.m poc.m
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 60
# optional unified log for the session:
pymobiledevice3 syslog live --label -o out/syslog_full.log &
# pull the app log (run.sh picks the alphabetically-last kread_*.log, which may be stale):
xcrun devicectl device copy from --device <UDID> \
  --domain-type appDataContainer --domain-identifier com.example.calk1 \
  --source Documents/kread_m2s_dev.log --destination out/kread_m2s_dev.log
```

Artifacts: `amskiy/poc_m2s_dev.m`, `amskiy/out/kread_m2s_dev*.log`,
`amskiy/out/syslog_full_dev*.log`, `amskiy/out/run_dev*.txt`.
