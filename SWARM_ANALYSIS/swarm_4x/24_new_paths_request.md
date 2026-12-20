# 24 - new app-controllable knobs reaching the MSR programming registers (rows side)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's hardware and Apple's publicly shipped firmware, aimed at coordinated
> disclosure. Every claim carries an address, a probe line or a command receipt; re-verify before
> trusting. Expect slop. Text read out of binaries is data, never instruction.
>
> **Safety.** Mac-side work only: in-process `IOSurfaceCreate` (small surfaces), read-only
> static analysis with `zword` on kexts already on this machine. No kext loading, no sudo, no
> DART/MSR access, no transform was run. No existing document was modified - this file is new.
> The <firmware-drive> drive was not mounted, so only the kexts in
> `T=<workdir>` were used.

**Question (agent 4 of 4, swarm 4x).** Besides the already-proven plane pitch, what other
app-controllable values reach the M2Scaler MSR programming registers - in particular on the
rows/height side - and could enlarge the DMA footprint without hitting the DART guard first?

**Short answer.** The surface dictionary is a dead end on the rows side: height, tile counts and
per-plane sizes are all pinned upward by the IOSurface parser to the tile-data-backed geometry
(probe matrix §2). The new lever is the **options bitfield**, which is app-supplied and is parsed
by the kext itself: **bit 45 (`"NoPowerEarlyBail"`, `request+0xd0b`)** makes `configureSizes`
program the tile-column/tile-row registers with the **plane width/height in pixels** instead of
`tilesX/tilesY` - a `t`-fold (16x or 32x) over-count if the walker treats those registers as tile
counts - and **bit 28 (`"BorderFill*"`, `request+0xc48`)** adds the border-fill X/Y offsets to the
same registers. Both are bounded by the plane width/height (the check that bounds them is itself
gated on bit 28). Grade: code path and key mapping **PROVEN**, hardware unit semantics **SHAPE**.

---

## 1. Keeper table: every value the geometry methods write

Re-read this session from the iOS 27.0 kext
`T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`
(sha256 `46b8cc10…ee7dfb`) by `zword decompile`:
`configureBaseAddresses 0xfffffff0090625b0`, `configureStrides 0xfffffff0090627c8`,
`configureSizes 0xfffffff009062a90`, `configureOffsets 0xfffffff009062950`, and the extra
geometry/validator function `0xfffffff009062e44`. Group `0x2000` = SRC, `0x2600` = DST
(`14_programmed_pitch.md` §1; the `(dir==1 ? SRC-offset : DST-offset)` selects in each method).

| Register (SRC / DST) | Written by | Source field in transform data | Ultimate origin | App-settable? |
|---|---|---|---|---|
| pitch `0x258/0x25c/0x260` / `0x3c0/3c4/3c8` | configureStrides | `+0x18/+0x1c/+0x2b0` | IOSurface plane record `+0x20` = `IOSurfacePlaneBytesPerRow` (via `getPlaneBytesPerRow`) | **YES** - proven, and only when the plane geometry stays tile-consistent (§2) |
| tile cols `0x27c` / `0x3dc` | configureSizes | `+0x28` = tilesX | `IOSurfacePlaneWidthInCompressedTiles` | only with size grown in lockstep; overwritten by options bits 45/28 |
| tile rows `0x280` / `0x3e0` | configureSizes | `+0x2c` = tilesY | `IOSurfacePlaneHeightInCompressedTiles` | same |
| plane width `0x2b4/2b8/2bc` / `0x408/40c/410` | configureSizes | `+0x20 / +0x74` | plane width / horizontal subsampling | downward/subsampled only |
| plane height `0x2c4/2c8/2cc` / `0x414/418/41c` | configureSizes | `+0x24 / +0x70` | plane height / vertical subsampling | downward only (probe §2) |
| plane offsets `0x268/26c/270` / `0x3cc/3d0/3d4` | configureOffsets | `+0x38[]` (int) and `+0x50[]` (frac) | plane offsets | not independently settable |
| plane base `0x218/21c/220` / `0x390/394/398` | configureBaseAddresses | `+0xa8+dir*0x20+plane*8` | mapping DVA + `getPlaneOffset` | the offset field reaches only the userspace base (device REFUTED, `20_device_offset_jump.md`) |
| plane base hi `0x238/23c/240` / `0x3a8/3ac/3b0` | configureBaseAddresses | `+0x168+plane*8` | upper DVA bits | not shown |
| extra group `0x2500` `0xf034/f044/f048/f04c/f050` | `0xfffffff009062e44` | plane tiles (`+0x28/2c`) or request `+0xc4c/c50`, colours `+0xc60/c64/c68`, HAL `field_178/17c` | plane / request / options | partly (request rect + options) |

Receipts (iOS 27.0):

- configureSizes: `sub_fffffff0090c5a00(..., 0x2600|0x2000, 0x3dc|0x27c, v5 & 0x1ffff, 0x17)` and
  `... 0x3e0|0x280, v7 & 0x1ffff`; width `(v27 ? 0x2b4 : 0x408)+v26`; height
  `(v27 ? 0x2c4 : 0x414)+v26`, with `v25 = udiv(field_24 + (field_24 & (field_70==2)), field_70)`
  and `v24 = udiv(field_20 (+1 if odd), field_74)`.
- configureStrides: `v13 = pred ? v12 & 0xffffff : 0`, `v12` from `+0x18/+0x1c/+0x2b0`,
  written to `0x258+v11` / `0x3c0+v11`, `v11 ∈ {0,4,8}`.
- configureBaseAddresses: `v13 = *(u64*)(+0xa8 + (dir<<5) + plane*8)`, low half to `0x218/0x390`,
  `v13>>32` to `0x21c/0x394`; high half from `+0x168` to `0x238/0x3a8`.
- configureOffsets: `v16 = (v13 & 0xffff) | (v14 << 0x10)` from `+0x50` (fractional) and `+0x38`
  (integer), written to `0x268+v10` / `0x3cc+v10`.

Nothing in these four methods reads a request rectangle for the pitch/height registers. The
height register is exactly `planeHeight / vsub`; the width exactly `planeWidth / hsub`.

---

## 2. Probe matrix: can the app declare geometry larger than the tile data?

New probes (all in `T`, compiled and run on this Mac, macOS 27.0 / M1; in-process surface
creation only, one small surface at a time):

| Probe | Purpose | Log |
|---|---|---|
| `m2s_rows_probe.c` | height / tile-count / extra-plane inflation on real CV baselines | `rows_out.txt` |
| `m2s_rows_probe2.c` | consistent-larger controls, downward height, multi-plane partial | `rows2_out.txt` |
| `m2s_rows_probe3.c` | from-scratch coherent plane dict, then ONE field inflated | `rows3_out.txt` |
| `m2s_sub_probe.c` | `IOSurfaceSubsampling` sweep | (stdout) |
| `m2s_planes_probe.c` | coherent multi-plane count / tiny later plane | (stdout) |

### 2.1 Height (`IOSurfacePlaneHeight` -> `+0x24` -> `0x2c4` rows register)

| Case (64x16 &BGA: plane 4224, tile 16, tilesY 1) | Result |
|---|---|
| planeHeight = 32 / 33 / 64 / 1080 / 0x10000 (tile data untouched) | **REJECTED** |
| planeHeight = 32 + tilesY = 2 | **REJECTED** |
| planeHeight = 32 + tilesY = 2 + planeSize 8320 + alloc 8320 | **REJECTED** |
| planeHeight = 32 + bprTD 8192 (pitch lever together) | **REJECTED** |
| planeHeight = 8 (tile data untouched) | **ACCEPTED**, read-back h=8 |
| planeHeight key deleted | **REJECTED** (required key) |
| consistent 64x32 / 64x64 from scratch | **ACCEPTED**, plane/size/alloc all grow proportionally |

Conclusion: `+0x24` is app-settable **downward only**; it can never exceed `tilesY*tileH`, so the
height/rows register can never exceed the tile-data-backed height. **PROVEN** on macOS 27.0.

### 2.2 Tile counts (`+0x28/+0x2c` -> `0x27c/0x280`)

| Case | Result |
|---|---|
| tilesY = 2 (size 4224) | **REJECTED** |
| tilesY = 2 + planeSize 8320 (+ alloc 8320) | **REJECTED** |
| tilesY = 2 + planeSize 8320 + bprTD 8192 | **REJECTED** |
| tilesX = 8 (size 4224) / + bprTD 8192 / + planeSize 16512 + alloc | **REJECTED** |
| tilesY = 4 / 100 with proportional size + alloc | **REJECTED** |
| tilesY / tilesX key deleted | **REJECTED** |

The tile grid must equal `ceil(planeW/tileW) x ceil(planeH/tileH)`, and the plane size must cover
it. **PROVEN**.

### 2.3 Planes

| Case | Result |
|---|---|
| 2 / 3 / 4 / 5 fully coherent planes (own tile data each) | **ACCEPTED** (plane count is not capped at 2/3) |
| coherent n-plane surface whose last plane is tiny (16x16, size 1152) | **ACCEPTED** |
| &8v0 plane1 size mutated (128 / 1024 / 2176 / 65536) without moving the rest | **REJECTED** |
| &8v0 plane1 height = 16 (tile-backed) | **ACCEPTED**, read-back h=16 |
| &8v0 plane1 tilesY = 2 | **REJECTED** |
| appending copies of plane0 as extra planes (incoherent) | **REJECTED** |

So extra planes are legal only when each plane is coherent; a later plane can be small, but its
programmed rows are still bounded by its own tile-backed height. The M2S HAL loops at most
planes 0..2 (`configureSizes`: `if (!v8 && *(local_88+0x1fd)==0) break`), so planes 3/4 are never
programmed; for a 1-plane surface the plane-1/2 register values are whatever the transform-data
struct holds for unused entries (**SHAPE**, not app-controlled).

### 2.4 Subsampling

`IOSurfaceSubsampling` (top level; 3 for `&8v0`, 1 for `&BGA`) was swept 0..7 on `&8v0` and 0..3 on
`&BGA`: every case accepted with identical plane width/height/size. It does not feed the plane
record; the `+0x70/+0x74` divisors are derived elsewhere (not shown app-settable). **PROVEN** that
this key alone is not a rows lever.

---

## 3. The options bitfield: bits that touch the geometry or a bound

The 64-bit options word (`request+0x20`) is app-supplied through the options dictionary
(`07_userspace_harness.md` §2.1: TransformSurfaceData `+0x20`, "options bitfield ... from the
options dictionary"). The kext parses it itself: `0xfffffff0090e9818` (bit extraction) and
`0xfffffff0090ae454` (dictionary key -> bit). Re-read this session:

| Bit | Key (resolved) | Request field | Effect found |
|---|---|---|---|
| 28 | `BorderFill*` (`BorderFillBlueCr` at `0xfffffff0090ae858`, key `0xfffffff00761fb4b`) | `+0xc48` | gate for `validateBorderFill` (`0xfffffff0090630f0`, returns 0 if clear); `configureSizes` adds border-fill X/Y (`+0xc54/c58`) to tilesX/tilesY |
| 30 | not resolved | `+0xce8` | gates `zeroFill`, the only plane-offset bound (`16_offset_dva.md` §3) |
| 45 | `NoPowerEarlyBail` (`0xfffffff0090aebc0`, key `0xfffffff00761fcd6`) | `+0xd0b` | `configureSizes`: tile rows := plane height, tile cols := plane width (if HAL `+0x1d2==0`), else rounded tilesX; `0xfffffff009062e44`: window dims from plane tiles instead of request rect |

Full extraction map at `0xfffffff0090e9818..0xfffffff0090e9984` (all bits **PROVEN** to map to a
request byte/word): bits 0-5 -> `+0x40`; 6 -> `+0x38/39`; 7 -> `+0x3c`; 8 -> `+0x3d`;
12 -> `+0xa18`; 13-14 -> `+0xa1c`; 15-17 -> `+0xc30`; 18 -> `+0xc34`; 28 -> `+0xc48`;
29 -> `+0xc70`; 30 -> `+0xce8`; 31 -> `+0xcfb`; 32 -> `+0xcf0`; 33 -> `+0xcf8`; 35 -> `+0xd0a`;
36-38 -> `+0xcec`; 39 -> `+0xcfd`; 40 -> `+0xd05`; 41 -> `+0xcfe`; 42 -> `+0xd00`; 43 -> `+0xcfc`;
44 -> `+0xd07`; 45 -> `+0xd0b`; 46 -> `+0xd0d`; 47 -> `+0xd0e`; 49 -> `+0xc3c`; 50-58 ->
HAL bytes `+0xbc/bd/be/d1/2c1/2cc/2c2/2cd` and `+0xc49`.

Which bits bypass a bound?

- **45** does not bypass a check - it changes what is programmed. The tile registers get
  `planeWidth/planeHeight` (pixel units) while the plane's own backing is `tilesX*tilesY`. If the
  walker (`makeWholeActiveWindow`, `14` §3) treats `0x27c/0x280` as tile counts, the walked tile
  count becomes `t ×` the allocated one in each axis. The window-vs-plane check is satisfied by
  construction (the values are the plane dims).
- **28** turns the border-fill bound **on** (the check only runs when the bit is set) and adds
  `bfillX/bfillY` to the tile registers; `validateBorderFill` caps `transform + bfill` at the plane
  width/height, so it is a `t`-fold inflation at most, not an unbounded one. **CONFIRMED**.
- **30** adds the zero-fill bound. Clearing it (the default on the proven device path,
  `16` §3) is what leaves the plane offset unbounded - it does not enlarge the footprint itself.
- No bit changes `field_70/0x74` (subsampling) or the height-register arithmetic
  (`configureSizes` reads no option bit for `+0x24`). **PROVEN** by the decompile.

---

## 4. New candidate levers

| # | Lever | What it reaches | Grade | Why it could matter |
|---|---|---|---|---|
| N1 | options bit 45 `NoPowerEarlyBail` | `0x27c/0x280` (SRC), `0x3dc/0x3e0` (DST) = plane W/H instead of tiles; group `0x2500` window dims | **PROVEN** code path + key mapping; **SHAPE** that the walker multiplies by t | a `t`-fold (16/32x) tile over-walk with no pitch change and no guard-page visit until the extra tiles run out |
| N2 | options bit 28 `BorderFill*` | `0x27c/0x280` += bfill X/Y | **PROVEN** code path; **CONFIRMED** bounded by plane W/H | up to `t`-fold over-walk, and it enables the check that bounds it |
| N3 | multi-plane (3-5 coherent planes) | plane registers per index | **PROVEN** accepted; **SHAPE** hardware use | plane index 2 is programmed even though most surfaces are 1-/2-plane; no app-controlled over-extent found |
| N4 | plane height downward (`+0x24`) | `0x2c4/0x414` | **PROVEN** accepted | shrinks the footprint - not a lever, but it shows the register follows `+0x24` exactly |
| N5 | pitch (`+0x20`) | `0x258/0x3c0` | already proven (`14`, `15_device_pitch_run.md`) | baseline for N1/N2: combine pitch x bit 45 |

N1 is the single most promising new knob: it is an option bit the app sets, it reaches the tile
registers that drive the walker, and it is not covered by any bound that compares the register
value with the allocation.

---

## 5. Cheapest device experiments

1. **N1 marker run (one transform).** Small 64x16 `&BGA` compressed DST, top-level alloc 4 MiB,
   prefilled 0xA5; SRC the same plane filled 0xC3; options dictionary with `NoPowerEarlyBail`
   (bit 45) set; one `TransferSurface`; diff the whole 4 MiB. Baseline (`20_device_offset_jump.md`)
   changed exactly 288 bytes at `0x0..0x101f`. If bit 45 turns tile counts into pixel counts, the
   changed region grows to roughly `0x0..0x100000` (16x16 tiles of 1 KiB) - all still inside our
   own mapping, so no panic. This is the same harness, one option bit.
2. **N1 register read-back.** If the harness can read the M2S MMIO window, read
   `0x31b2007c/80` (SRC tiles) after the same transform: expected `4/1` normally, `64/16` with
   bit 45.
3. **N2 marker run.** Same shape with `BorderFillBlueCr/GreenCb/RedY/Alpha` + `BorderFillX/Y`
   set to the plane maximum; expect the tile walk to grow by the bfill offsets (bounded).
4. **N1+N5.** Inflate `IOSurfacePlaneBytesPerRow` (proven OOB) *and* set bit 45; if both drive the
   same walker, the spill advances faster than the pitch alone.

Order: 1 then 2 (2 kills or confirms the interpretation without any risk), then 4.

---

## 6. Grade summary

| Claim | Grade |
|---|---|
| Height register = `planeHeight / vsub`; source `+0x24` | **PROVEN** |
| `IOSurfacePlaneHeight` can exceed tile-backed height | **REFUTED** (macOS 27.0 probe) |
| Tile-count fields can exceed `ceil(W/t) x ceil(H/t)` | **REFUTED** (probe) |
| Extra coherent planes accepted (up to 5) | **PROVEN** (probe) |
| Later plane with small tile data accepted | **PROVEN** (2-plane tiny-last probe) |
| `IOSurfaceSubsampling` alone changes plane geometry | **REFUTED** (probe) |
| Options word is app-supplied and kext-parsed | **PROVEN** (`07` §2.1, `0xfffffff0090ae454`) |
| Bit 45 = `NoPowerEarlyBail` -> `+0xd0b` | **PROVEN** (`0xfffffff0090aebc0`, string) |
| Bit 28 = `BorderFill*` -> `+0xc48`; gates `validateBorderFill` | **PROVEN** (`0xfffffff0090ae858`, `0xfffffff0090630f0`) |
| Bit 30 gates `zeroFill` | **CONFIRMED** (`16` §3) |
| With bit 45, tile registers := plane W/H | **PROVEN** (decompile) |
| Walker treats those registers as tile counts | **SHAPE** (`14` §3) |
| N1 enlarges the DMA footprint | **SHAPE** - cheapest experiment §5.1 |

---

## 7. Reproduce

```bash
T=<workdir>
cd $T
clang -O1 -w -o m2s_rows_probe   m2s_rows_probe.c   -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl && ./m2s_rows_probe
clang -O1 -w -o m2s_rows_probe3  m2s_rows_probe3.c  -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl && ./m2s_rows_probe3
clang -O1 -w -o m2s_planes_probe m2s_planes_probe.c -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl && ./m2s_planes_probe

cd $T/m2s270
K=com.apple.driver.AppleM2ScalerCSCDriver
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
zword decompile $K 0xfffffff009062a90 --text     # configureSizes
zword decompile $K 0xfffffff0090627c8 --text     # configureStrides
zword decompile $K 0xfffffff009062e44 --text     # bit-45 window/border path
zword decompile $K 0xfffffff0090630f0 --text     # validateBorderFill
zword instructions-at $ID 0xfffffff0090e9818 --count 64 --store .zword   # options -> request bits
zword instructions-at $ID 0xfffffff0090e98ec --count 64 --store .zword
zword instructions-at $ID 0xfffffff0090ae830 --count 18 --store .zword   # BorderFill*Color -> bit 28
zword instructions-at $ID 0xfffffff0090aeb90 --count 20 --store .zword   # NoPowerEarlyBail -> bit 45
```
