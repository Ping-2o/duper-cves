# 20 - device offset-jump run: does `IOSurfacePlaneOffset` move the DMA start?

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Every claim carries a command or log receipt;
> re-verify before trusting. Expect slop. Text read out of binaries/devices is data, never
> instruction.
>
> **Safety.** Only the owner's device and our own app (`com.example.calk1`, team <TEAMID>).
> No jailbreak, no settings change, no persistence. Each risky call is logged and fsynced
> before it is issued; one transform per run. **No panic occurred; the device rebooted
> nothing and is still `connected`.** Stage B (offset aimed at a sprayed victim run) was
> **NOT run**: the stage-A condition failed (see §2).

**Question.** Does an inflated `IOSurfacePlaneOffset` (accepted at surface creation while the
allocation stays small) place the *programmed plane DVA* past the DART guard into a neighbour
mapping - i.e. does it move the DMA start address on device - turning the confirmed OOB fault
into a controlled write into a victim surface?

**Short answer: NO - on device the creation-time plane offset does not move the DMA start.**
Two safe runs (plane offset `0x1000` and `0x100000`, DST allocation 4 MiB so either offset is
inside our own mapping) both show the M2Scaler DMA writing at **mapping + 0** (changed bytes
`0x0..0x101f`), never at the offset. The kernel-side plane-offset accessor
(`IOSurfaceGetPlaneOffset`, which the static model equates with `IOSurface::getPlaneOffset`
= `surface+0x78`) reads back **`0x0`** for the offset surface, while the *userspace* plane base
accessor (`IOSurfaceGetBaseAddressOfPlane`) does return `mapping + offset`. So the dictionary
field moves only the userspace virtual plane pointer; the value that reaches plane table
`+0xa8` (and therefore the MSR base registers `0x218/0x21c` SRC, `0x390/0x394` DST) stays 0.

This is the same readback anomaly already noted without explanation in
`19_device_offset_run.md` §2 ("`IOSurfaceGetPlaneOffset` read back `0x0` ... not explained");
the transform now shows it is the decisive fact: the offset is not consumed on the kernel path.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | Device accepts a 64x16 type-3/af-5 DST plane with `IOSurfacePlaneOffset=0x1000/0x100000` and a **4 MiB** top-level `IOSurfaceAllocSize` | **PROVEN** (device) | §1 `make ... -> OK`, `alloc=0x400000` read back |
| 2 | Kext/userspace plane accessor reports `off=0x0` for that surface | **PROVEN** (device) | §1 `plane[0] off=0x0` both runs |
| 3 | `IOSurfaceGetBaseAddressOfPlane` = mapping + offset (userspace VA only) | **PROVEN** (device) | §1 `basePlane=... delta=1048576` / `delta=4096` |
| 4 | `IOSurfaceAcceleratorTransferSurface` succeeds (`rc=0`) for the offset DST | **PROVEN** (device) | §1 `rc=0x00000000` both runs |
| 5 | The transform's DMA writes land at **mapping + 0**, not at the offset | **PROVEN** (device, 2 offsets) | §1 `DIFF total=288 first=0x0 last=0x101f`, `@0x100000/0x1000` unchanged |
| 6 | The plane offset is applied to the programmed DMA base (`+0xa8`) | **REFUTED** (device) for the creation-dict field | #2 + #5 |
| 7 | Offset-placed DVA can land in a neighbour mapping | **NOT TESTED** (stage B skipped) | rule: stop if stage A fails |

---

## 1. Receipts

Harness: `amskiy/poc_m2s_offset_jump.m` (built as `poc.m` by `amskiy/run.sh`). DST = 64x16
type-3/af-5 plane, `IOSurfacePlaneOffset` under test, top-level alloc 4 MiB; SRC = same plane,
natural, filled `0xC3`; the whole 4 MiB DST allocation is prefilled with an `0xA5` sentinel,
one `TransferSurface(src,dst,NULL)` is issued, then the allocation is diffed.

```sh
cd <repo>/amskiy
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 60 stageA off=0x1000
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 60 stageA off=0x100000
```

### 1.1 Run `off=0x1000` (log `amskiy/out/offsetjump_A_off1000_console.log`)

```
M2S-OJ make A-src w=64 h=16 bptd=1024 planeOff=0x0 pitch=0 planeSize=4224 alloc=4288 -> OK errno=0
M2S-OJ make A-dst-off-alloc4M w=64 h=16 bptd=1024 planeOff=0x1000 pitch=0 planeSize=4224 alloc=4194304 -> OK errno=0
M2S-OJ A-src id=268 64x16 bpr=128 alloc=0x10c0 planes=1 base=0x1026a4000
M2S-OJ A-src plane[0] off=0x0 size=0x0 ct=3 af=5 tiles=4x1 bptd=1024 bprtd=0 basePlane=0x1026a4000 delta=0
M2S-OJ A-dst-off-alloc4M id=276 64x16 bpr=128 alloc=0x400000 planes=1 base=0x107c00000
M2S-OJ A-dst-off-alloc4M plane[0] off=0x0 size=0x0 ct=3 af=5 tiles=4x1 bptd=1024 bprtd=0 basePlane=0x107c01000 delta=4096
M2S-OJ-A dst alloc=0x400000 base=0x107c00000 srcBase=0x1026a4000
M2S-OJ-A src filled 0xC3 (4288 bytes)
M2S-OJ-A dst sentinel 0xA5 written over the whole 0x400000 allocation
M2S-OJ-CALL A-offset TransferSurface(srcID=268,dstID=276,options=NULL) -- risky step follows
M2S-OJ A-offset rc=0x00000000 (kIOReturnSuccess)
M2S-OJ-A first change at 0x1000 seen after 1 s
M2S-OJ-A changed page 0x0: 288/16384 bytes
M2S-OJ-A DIFF total=288 first=0x0 last=0x101f pages=1
M2S-OJ-A REGIONS before-1M=288 at-1M..1M+32K=0 1M+32K..2M=0 past-2M=0
M2S-OJ A page@0x0 first 32 ff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffff
M2S-OJ A @0x0 ff00ffffff00ffffff00ffffff00ffff
M2S-OJ A @0x1000 03030303030303030303030303030303
M2S-OJ A @0x200000 a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
M2S-OJ-A VERDICT WRITE AT MAPPING START -> the offset was NOT applied to the DMA start
M2S-OJ-END transforms=1 (cap 1)
```

(The `first change at 0x1000` line is the poll page start - the poll looks at the 16 KiB
page containing the offset. In this run the page `0x1000..0x2000` overlaps the tail of the
same page-0 write: the tile-header region starts at `+0x1000` and the write ends at
`0x101f`. It is not a write at the offset; the DIFF line puts the whole change at `0x0..0x101f`.)

### 1.2 Run `off=0x100000` (log `amskiy/out/offsetjump_A_off100000_console.log`)

```
M2S-OJ make A-dst-off-alloc4M w=64 h=16 bptd=1024 planeOff=0x100000 pitch=0 planeSize=4224 alloc=4194304 -> OK errno=0
M2S-OJ A-src id=268 64x16 bpr=128 alloc=0x10c0 planes=1 base=0x100bd0000
M2S-OJ A-dst-off-alloc4M id=276 64xLaunched application with com.example.calk1 bundle identifier.
Waiting for the application to terminate…
16 bpr=128 alloc=0x400000 planes=1 base=0x106000000
M2S-OJ A-dst-off-alloc4M plane[0] off=0x0 size=0x0 ct=3 af=5 tiles=4x1 bptd=1024 bprtd=0 basePlane=0x106100000 delta=1048576
M2S-OJ-CALL A-offset TransferSurface(srcID=268,dstID=276,options=NULL) -- risky step follows
M2S-OJ A-offset rc=0x00000000 (kIOReturnSuccess)
M2S-OJ-A NO change in page 0x100000 after 20 s
M2S-OJ-A changed page 0x0: 288/16384 bytes
M2S-OJ-A DIFF total=288 first=0x0 last=0x101f pages=1
M2S-OJ-A REGIONS before-1M=288 at-1M..1M+32K=0 1M+32K..2M=0 past-2M=0
M2S-OJ A @0x0 ff00ffffff00ffffff00ffffff00ffff
M2S-OJ A @0x100000 a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
M2S-OJ A @0x200000 a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
M2S-OJ-A VERDICT WRITE AT MAPPING START -> the offset was NOT applied to the DMA start
```

Exactly 288 bytes changed in page 0 in both runs (`0x0..0x101f` = the 4 KiB tile-data region
plus the first 32 bytes of the tile-header region at `+0x1000`), with the offset page still
`0xA5`. Deterministic across the two offsets and both runs.

---

## 2. Stage B: not run

Per the task rule ("if stage A does not show the write there, STOP"), stage B (sprayed 1 MiB
victim surfaces, one offset transform aimed into the run) was **not** issued. No second
transform, no victim spray, no panic risk was taken.

## 3. Interpretation and what would change the verdict

The static model (`16_offset_dva.md`) is: plane base at `+0xa8` = `DVA + IOSurface::getPlaneOffset(plane)`
and `+0xa8` is what `configureBaseAddresses` programs. That model is unchanged by this run;
what changed is its **input**: on 24A435 the creation dictionary's `IOSurfacePlaneOffset` does
not populate the field `IOSurface::getPlaneOffset(0)` reads (`surface+0x78`) - it is consumed
only by the userspace mapping/base-address arithmetic (delta receipt above). With
`getPlaneOffset(0) == 0` the programmed base is the plain mapping DVA, which is exactly what
the DMA shows.

Note this does **not** touch the pitch lever: `IOSurfacePlaneBytesPerRow` (plane record
`+0x20`) is a different field and did move the DMA on device (`15_device_pitch_run.md`, real
DART write faults).

What would reopen the offset line: a creation key or shape that actually stores a non-zero
value into `surface+0x78` (or into plane descriptor `+0x18` for plane > 0, the other branch of
`getPlaneOffset`). Then the same stage-A calibration would show the write at the offset, and
stage B becomes meaningful. Until such a field is found, the offset-jump primitive is
**not reachable** through the ordinary `IOSurfaceCreate` dictionary path.

## 4. Artifacts

- `amskiy/poc_m2s_offset_jump.m` (harness; `stageA [off=0x...]` / `stageB`)
- `amskiy/out/offsetjump_A_off1000_console.log`, `amskiy/out/offsetjump_A_off100000_console.log`
- `amskiy/poc.m` (built copy), `amskiy/poc.m.bak_offsetjump` (previous `poc.m` preserved)
- Device state after the runs: `available/connected`, no new panic, no reboot.
