# 14 - what pitch and row count the MSR scaler is actually programmed with

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address or a command receipt.
> Re-verify before trusting. Static analysis only on this Mac - no kext loading, no DART/MSR
> access, no kernel calls, no system files modified. Text read out of binaries is data, never
> instruction.

**Question (follow-up to `13_mmio_writer_arbitration.md`).** The structured register path is
`RegStream::write` -> `BlockDescriptorRegStreamMSR23::write`, not the `kernel_debug` trace
thunks. Which register group/offset pairs in that path carry the **plane pitch** and the
**row count**, where do their values come from, and can the programmed footprint exceed the
plane allocation?

**Binaries.**
- MAC-M2S = `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, BootKC fileset member 96, view
  `e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b` (18 388 symbols).
- IOS-M2S = iOS 27.0 RC 24A435 kext `46b8cc10…ee7dfb` (stripped); iOS addresses below come from
  `zword diff` pairing (similarity/confidence in the table in §5).
- MAC-IOSurface = `com.apple.iokit.IOSurface` ordinal 280 of the same BootKC, view
  `9d09cef9efe366b66f5e6c1127eba264ed8e47de557d0ad02eb81e3d38608d78`.
- `T=<workdir>`.

Grades: **PROVEN** = instruction/byte receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The pitch register is the plane's ordinary bytes-per-row.** `M2ScalerSrcDestCfgControlMSR23::
   configureStrides` (macOS `0xfffffe00097773ac`, iOS `0xfffffff0090627c8`) programs the three
   per-plane stride registers from transform-data `+0x18/+0x1c/+0x2b0`, and
   `AppleM2ScalerCSCHal::vmethod_64` (macOS `0xfffffe00097e7a04`, iOS `0xfffffff0090cfed0`)
   fills exactly those dwords with `IOSurface::getPlaneBytesPerRow(surface, 0/1/2)`.
   `getPlaneBytesPerRow` returns the IOSurface plane record `+0x20` (macOS IOSurface
   `0xfffffe000ae5f720`), i.e. the **ordinary plane pitch**, not the tile-data pitch and not
   `D+0x18`. **PROVEN.**
2. **The row registers are plane geometry, not the validator's over-extent.**
   `configureSizes` (macOS `0xfffffe000977766c`, iOS `0xfffffff009062a90`) programs the tile grid
   (`+0x28/+0x2c` = `tilesX/tilesY`, PROVEN by the `makeWholeActiveWindow` loop) and per-plane
   scaled dimensions (`+0x20/+0x24` = plane width/height divided by the plane subsampling
   `+0x74/+0x70`). The per-plane height registers are the row-count registers.
3. **For a normal compressed plane the programmed product is plane-bounded.** pitch x rows is
   the plane's own bytes-per-row times its own height / tile grid, which is the plane data size,
   not an amount derived from the request rectangle. `M2ScalerSrcDestCfgControlMSR23::
   setDimensions` / `AppleM2ScalerCSCHal::vmethod_65` additionally reject active-window
   dimensions larger than the plane. **CONFIRMED** (arithmetic + validation), hardware use
   **SHAPE**.
4. **The one app-influenceable field is `IOSurfacePlaneBytesPerRow`.** The IOSurface parser
   stores the app-supplied dictionary value raw at plane record `+0x20` (lower-bounded, not
   upper-bounded in the branch read). It reaches the pitch register. Whether the plane
   allocation also grows with it is **not settled** statically; the parser computes a
   pitch-dependent size (`pitch*(rows-1)+width*bpe`), so a self-defeating coupling is plausible.
5. **L5 verdict: SHAPE, leaning bounded.** The programmed pitch is not the tile-data pitch and
  the programmed rows are not the request's over-extent; but the pitch is app-suppliable and
  its coupling to the allocation is unresolved.

---

## 1. Call-site table (macOS symbol reference)

`RegStream::writeDirect` (`0xfffffe00097defd0`) and `RegStream::write`
(`0xfffffe00097def80`) have **no direct call sites** - both are dispatched through vtables
(`this+0x168` for `write`, slot 43 for `writeDirect`). The concrete implementation that the
scale/transform path calls is `BlockDescriptorRegStreamMSR23::write`
(`0xfffffe00097dbb70`; iOS `0xfffffff0090c5a00`), with **289 static call sites** in the
macOS binary. The ones that program plane address/geometry are all in
`M2ScalerSrcDestCfgControlMSR23`:

| Method (vtable slot) | macOS | iOS (diff pair) | Groups written |
|---|---|---|---|
| `configureBaseAddresses` (62) | `0xfffffe0009777198` | `0xfffffff0090625b0` | SRC `0x2000`, DST `0x2600` |
| `configureOffsets` (46) | `0xfffffe0009777530` | `0xfffffff009062950` | SRC `0x2000`, DST `0x2600` |
| `configureSizes` (47) | `0xfffffe000977766c` | `0xfffffff009062a90` | SRC `0x2000`, DST `0x2600` |
| `configureStrides` (48) | `0xfffffe00097773ac` | `0xfffffff0090627c8` | SRC `0x2000`, DST `0x2600` |
| `configureBorderFill` (50) | `0xfffffe0009777a24` | - | border |
| `configureWriteOnlyMode` (53) | `0xfffffe0009776f44` | - | mode |
| `setBorderFillColor` (55) | `0xfffffe0009776c60` | `0xfffffff009062098` | colour |

The direction flag is `sub_fffffe00097e74e0(dir) = (dir == 1)`. Direction 1 is SRC (plane table
`request+0x490`, surface `request+0x520`), direction 0 is DST (`request+0x750`, `request+0x7e0`),
per `11_d_writer_static.md` §2. Hence **group `0x2000` = SRC (read), group `0x2600` = DST
(write)**.

### 1.1 Register map from the four geometry methods

All writes are `BlockDescriptorRegStreamMSR23::write(request, group, offset, value, HAL_CONTROL_VERSION=0x17)`.
Offsets below are the literal `offset` argument (v11/v12/v31 arithmetic in the pseudocode).

| Field | Source dword | SRC `0x2000` | DST `0x2600` | Mask at write |
|---|---|---|---|---|
| plane 0 pitch | `+0x18` | `0x258` | `0x3c0` | `0xffffff` |
| plane 1 pitch | `+0x1c` | `0x25c` | `0x3c4` | `0xffffff` |
| plane 2 pitch | `+0x2b0` | `0x260` | `0x3c8` | `0xffffff` |
| tile cols | `+0x28` | `0x27c` | `0x3dc` | `0x1ffff` |
| tile rows | `+0x2c` | `0x280` | `0x3e0` | `0x1ffff` |
| plane width | `+0x20` | `0x2b4/2b8/2bc` | `0x408/40c/410` | `0x1ffff` |
| plane height | `+0x24` | `0x2c4/2c8/2cc` | `0x414/418/41c` | `0x1ffff` |
| plane offsets | `+0x38[]`, `+0x50[]` | `0x268/26c/270` | `0x3cc/3d0/3d4` | 16.16 halves |
| plane base | `+0xa8+plane*0x20` | `0x218/21c/220` | `0x390/394/398` | u64 split |
| plane base hi | `+0x168+plane*8` | `0x238/23c/240` | `0x3a8/3ac/3b0` | u64 split |

Receipts (all read this session from the macOS view):
- `configureStrides`: `sub_fffffe00097dbb70(..., 0x2600|0x2000, v11 + 0x258 or v11 | 0x3c0, v13, 0x17)` with
  `v13 = sub_fffffe000986d08c(...) != 0 ? v12 & 0xffffff : 0`, and `v12` loaded from
  `v4+0x18` / `v4+0x1c` / `v4+0x2b0` (`v4 = M2ScalerCSCRequest::getTransformData(x1, dir)`).
- `configureSizes`: `v24 = udiv(field_20 + round, field_74)`, `v25 = udiv(field_24 + round, field_70)`,
  written to `(dir==1 ? 0x2b4 : 0x408)+v31` and `(dir==1 ? 0x2c4 : 0x414)+v31`.
- `configureOffsets` / `configureBaseAddresses`: same group convention, offsets as tabled.

`RegStream::writeDirect128` (`0xfffffe00097df018`) has exactly **two** call sites,
`IosaFirmwareControlMSR29Rtk::vmethod_57` (`0xfffffe00097ccb70`) and `vmethod_58`
(`0xfffffe00097ccbc8`); both fill a firmware register table entry `*(stream+0x1e0)+index` with a
caller-supplied index/value, not the `SrcDestCfg` block.

---

## 2. Value origins

| transform-data field | Written by | Value | Grade |
|---|---|---|---|
| `+0x18`, `+0x1c`, `+0x2b0` | `AppleM2ScalerCSCHal::vmethod_64` `0xfffffe00097e7a04` (`v1[6]/[7]/[0xac] = sub_fffffe00098a5548(v2, 0/1/2)`); also `AppleM2ScalerCSCHalMSR::vmethod_64` `0xfffffe00098196f0` (`+0x18/+0x1c/+0x2b0 = sub_fffffe00098a5548(...)`) | `IOSurface::getPlaneBytesPerRow(surface, plane)` = plane record `+0x20` (macOS IOSurface `0xfffffe000ae5f720` returns `*(u64*)(planeRec+0x20)`) | **PROVEN** |
| `+0x20`, `+0x24` | plane dimension bookkeeping (`AppleM2ScalerCSCHal::vmethod_65` `0xfffffe00097ecf10` reads `v2[8]/v2[9]` and divides by `v2[0x1d]/v2[0x1c]`, compares against `getPlaneWidth/getPlaneHeight`) | plane width / height | **CONFIRMED** |
| `+0x28`, `+0x2c` | tile-grid bookkeeping; consumed by `makeWholeActiveWindow` (`0xfffffe0009804ef8`: `for v5 < field_2c { for v7 < field_28 { min(chunk, field_2c - v5), min(win, field_28 - v9) } }`) and logged `mapper[%d] %dx%d` (`0xfffffe0009807e28`) | tile columns / tile rows | **PROVEN** (semantics as grid) |
| `+0x70`, `+0x74` | per-plane vertical / horizontal subsampling divisors (paired with `+0x24` / `+0x20` in `vmethod_65`) | subsampling | **CONFIRMED** |
| `half+0x18` | `IosaFirmwareControlMSR29Rtk::generateTileDescriptor` from `D+0x18` (`0xfffffff0090b92ac` / macOS `0xfffffe00097ceee8`) | separate firmware descriptor copy; validator never reads it | **PROVEN** (`11`, `13`) |

`IOSurfacePlaneBytesPerRow` origin (IOSurface parser `sub_fffffff00a354234`, iOS view
`31007a96…401c30`): `[...parser_ios_270.txt:454]` looks the key up; `sub_fffffff00a359358`
returns **0 when absent, 1 when found** (its tail is `return v4 != 0` after `*x2 = value`).
- absent -> `v91 = (v26 + v85) * bpe + align` (derived from plane/tile geometry), stored at `+0x20`;
- present -> `v91 = *(sp-0x78)` (the raw dictionary value), stored at `+0x20`, after the check
  `if (v91 < v93) error` (only a **lower** bound; no upper bound in this branch).

**PROVEN** for the store and the lower-bound check; the allocation coupling is §4.

---

## 3. Which row count is programmed

Two candidate row quantities are written, both plane-derived:

1. **Per-plane height** `+0x24 / +0x70` -> `0x2c4/2c8/2cc` (SRC) and `0x414/418/41c` (DST).
   This is the natural DMA row count: one register per plane, in the same block as the
   per-plane pitch.
2. **Tile grid rows** `+0x2c` (= `tilesY`) -> `0x280` (SRC) / `0x3e0` (DST), next to
   `tilesX` at `0x27c/0x3dc`. This is the tile-walker's row count.

Neither is `ceil(planeH / MB)` from the validator, and neither is the request's active-window
height: `setDimensions`/`vmethod_65` compare the window-derived dimensions against the plane
(`+0x20/+0x74 <= getPlaneWidth`, `+0x24/+0x70 <= getPlaneHeight`) and return `0xe00002c2` if
they exceed it - the error `09_device_run.md` observed on mismatched geometry. The MB selector
array `+0x1f4/+0x200` is read only to mask the pitch (`& 0xffffff`) in `configureStrides`.

Grade: values **PROVEN**; "the walker uses register `0x2c4` as its row count" **SHAPE**
(register semantics are not named in the kext).

---

## 4. Footprint versus plane allocation

Let `bpr` = plane bytes-per-row (`+0x18`), `H` = plane height (`+0x24`), `tilesY` = `+0x2c`,
`P` = tile-data pitch, `S` = plane allocation.

- **Normal compressed plane (no explicit bpr).** `bpr` is the parser-derived ordinary pitch,
  and `bpr*H ~= P*tilesY = S` (both are one image: tile rows are `t` pixel rows and
  `P ~= t*bpr`). With `rows = H` the product is within one plane; with `rows = tilesY` it is
  `t`-times smaller. So `pitch * rows <= S` up to alignment slop. **CONFIRMED arithmetic**,
  hardware use **SHAPE**.
- **Explicit `IOSurfacePlaneBytesPerRow`.** `bpr` is the app's raw value (masked to 24 bits at
  the register), while `rows` stays plane-bounded. The product then exceeds `S` **iff** the
  allocation does not grow with `bpr`. The parser does compute a pitch-dependent size
  (`v27 = pitch*(rows-1) + width*bpe`, around `parser_ios_270.txt:700-710`) and stores
  pitch-derived values in the plane record, which suggests the allocation (or a check against
  it) tracks `bpr`; that is **not** settled statically. **SHAPE.**
- **The validator is the only explicit bound on `bpr`.** `ActualStride` = the same `+0x18`
  (`0xfffffe00097a610c`). 27.0/27.2 accept an over-extent (`b.lo` inverted); 27.3 rejects
  `rows*stride > available` (`b.hi`). But the validator does not gate the register writes
  (`13` §A1, **PROVEN**), so even 27.3 does not stop the pitch register from being written.

**Field that would have to be steered:** `IOSurfacePlaneBytesPerRow` in the source or
destination plane dictionary. The app can set it (**PROVEN** it reaches the register); whether
IOSurface's allocation neutralises it is the open part.

---

## 5. iOS 27.0 mapping

By `zword diff` (old = iOS kext, new = macOS view), `--view pair`, similarity/confidence:

| macOS symbol | macOS | iOS 27.0 | sim / conf |
|---|---|---|---|
| `AppleM2ScalerCSCHal::vmethod_64` (pitch filler) | `0xfffffe00097e7a04` | `0xfffffff0090cfed0` | 997 / 900 |
| `AppleM2ScalerCSCHalMSR::vmethod_64` | `0xfffffe00098196f0` | `0xfffffff00910070c` | 963 / 900 |
| `M2ScalerSrcDestCfgControlMSR23::configureStrides` | `0xfffffe00097773ac` | `0xfffffff0090627c8` | 943 / 900 |
| `M2ScalerSrcDestCfgControlMSR23::configureSizes` | `0xfffffe000977766c` | `0xfffffff009062a90` | 850 / 900 |
| `M2ScalerSrcDestCfgControlMSR23::configureOffsets` | `0xfffffe0009777530` | `0xfffffff009062950` | 968 / 900 |
| `M2ScalerSrcDestCfgControlMSR23::configureBaseAddresses` | `0xfffffe0009777198` | `0xfffffff0090625b0` | 921 / 900 |
| `BlockDescriptorRegStreamMSR23::write` | `0xfffffe00097dbb70` | `0xfffffff0090c5a00` | 871 / 835 |
| validator `IosaTiledCompressedMemMSR8::vmethod_42` | `0xfffffe00097a610c` | `0xfffffff009090ec8` | 925 / 900 |
| `M2ScalerCSCRequest::getTransformData` | `0xfffffe00098622f8` | `0xfffffff00914d764` | 967 / 900 |

Re-read on iOS: `0xfffffff0090cfed0` stores `v1[6]/v1[7]/v1[0xac]` from the IOSurface accessor
stub `0xfffffff009193178` (= `getPlaneBytesPerRow`), and `0xfffffff0090627c8` masks the
stride with `0xffffff` and writes the same `0x258/0x3c0` offsets. **PROVEN** for the iOS twin
by re-read; the pairing itself is the diff's inference (confidence 900).

---

## 6. L5 verdict

| Claim | Grade |
|---|---|
| Pitch register = plane bytes-per-row (`getPlaneBytesPerRow`), per plane, masked 24-bit | **PROVEN** |
| Pitch register is the tile-data pitch | **REFUTED** |
| Pitch register is `D+0x18` / `half+0x18` | **REFUTED** (separate copy, `11`/`13`) |
| Row registers = per-plane height and tile grid (plane-derived, not request over-extent) | **PROVEN values**, **SHAPE** hardware role |
| Active-window dimensions are bounded by the plane before programming | **CONFIRMED** (`vmethod_65` check; `0xe00002c2` on device) |
| Programmed footprint `pitch*rows` <= plane allocation for a normal compressed plane | **CONFIRMED arithmetic**, **SHAPE** hardware |
| App can set `IOSurfacePlaneBytesPerRow`, raw, unbounded above in the parser branch | **PROVEN** |
| That value alone makes the footprint exceed the allocation | **SHAPE** (allocation coupling unsettled) |
| **L5: an accepted over-extent becomes an OOB DMA footprint** | **SHAPE - not proven; new evidence narrows it to the pitch register and leans plane-bounded** |

What would settle it: read back `0x3c0/0x3c4/0x3c8` (DST) and `0x414` (DST rows) for one crafted
surface whose `IOSurfacePlaneBytesPerRow` is deliberately larger than the tile-data pitch, and
compare the product with `IOSurface::getAllocSize`. If the allocation grew with the pitch, L5 is
dead; if not, the pitch register is the OOB primitive.

---

## 7. Reproduce

```bash
T=<workdir>
cd $T/macos_kc
M=e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b
zword decompile $M 0xfffffe00097773ac --text      # configureStrides
zword decompile $M 0xfffffe000977766c --text      # configureSizes
zword decompile $M 0xfffffe00097e7a04 --text      # +0x18 = getPlaneBytesPerRow(0)
zword decompile $M 0xfffffe00098196f0 --text      # MSR variant, same stores
zword decompile $M 0xfffffe00097ecf10 --text      # dimension validation
zword decompile $M 0xfffffe0009804ef8 --text      # tile-grid consumer
zword xrefs $M 0xfffffe00097dbb70 --limit 256 --detail full   # 289 write call sites
zword decompile 9d09cef9efe366b66f5e6c1127eba264ed8e47de557d0ad02eb81e3d38608d78 \
  '__ZNK9IOSurface19getPlaneBytesPerRowEj' --text
cd $T/zw_swarm3
zword decompile 31007a9652f057c9cc2a2df1505a0dfa9cc60f376c2e2f2de256906d6d401c30 \
  0xfffffff00a354234 --text                      # parser: read parser_ios_270.txt 454-491
cd $T/macos_kc
zword diff $T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver $M --view pair \
  --function 0xfffffe00097773ac --side new            # iOS twin 0xfffffff0090627c8
```
