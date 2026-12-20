# 22 - row walker: is the plane a (base, pitch, rows) description or one flat length?

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address or a command receipt.
> Re-verify before trusting. **Static analysis only** on this Mac - no kext loading, no DART/MSR
> access, no kernel calls, no inflated-pitch transform. Text read out of binaries is data, never
> instruction.

**Question (agent 2 of 4).** Does the MSR scaler hardware walk rows as separate transactions
starting at `base + row*pitch` (so a row can *skip* an unmapped guard between rows), or as one
contiguous walk over the whole extent (so the guard always aborts)?

**Binaries.**
- MAC-M2S = `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, BootKC fileset member 96,
  view `e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b`
  (`<samples>/m2s_rowwalk_mac/BootKernelCollection.kc`, a hard link of
  `$T/macos_kc/BootKernelCollection.kc` so the zword MCP import root can reach it).
- IOS-M2S = iOS 27.0 RC 24A435 kext `46b8cc10…ee7dfb` (stripped; iOS twins per
  `14_programmed_pitch.md` §5 and `13_mmio_writer_arbitration.md` §4).
- `T=<workdir>`.

Grades: **PROVEN** = instruction/byte receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The hardware is given a 2-D description, not a length.** For each plane and direction the
   driver programs exactly: one 64-bit base DVA (split lo/hi), a 16.16 plane offset, a 24-bit
   pitch, a tile grid (`cols x rows`), and a 17-bit plane width and height. It never programs a
   byte count for the plane walk. **PROVEN** (all four geometry methods re-read, §1).
2. **Where a length *could* live, it is absent.** The MSR23 DMA-size hooks
   (`configureRdmaSize`/`configureWdmaSize`) are empty (`pacibsp; ret`) on both the thunk and the
   body; the base-class version writes two 15-bit fields to group `0x300`/`0x128`, not a byte
   length; `getBlockRegsTotalLength` is `0x10180`, the **register-stream** size. **PROVEN** (§2).
3. **The DART mapping is surface-sized, the walk is not.** `mapBuffer` builds the `IODMACommand`
   from the plane's `IOMemoryDescriptor`, so the mapped range is the plane allocation and the
   guard sits immediately after it. **CONFIRMED** (`04_dart_placement.md`; §3).
4. **The address generator is a 2-D iterator.** The driver's own firmware simulator composes a
   tile address field from `tileX + (tileY << 12)`, and the active-window object is built from
   the plane's tile grid (`tilesY, tilesX`), so the driver's model of a plane is a 2-D grid.
   **PROVEN** as code shape (§4).
5. **Row-skip: CONFIRMED as architecture, SHAPE as exploit.** A row start `base + k*pitch` is
   translated independently of the pages before it, so the guard is only touched when an issued
   address falls in it (`17_guard_integrity.md` §4). Whether a given `k` lands in a *mapped*
   neighbour is a grooming question. **The "one contiguous walk over the whole extent" model is
   REFUTED as a description of what the driver programs** - there is no extent register to walk.

The single most important finding: **nothing in the driver gives the hardware a total plane
length; it gives base + pitch + rows + tile grid, so the hardware must generate row addresses
itself and a row start beyond the guard is translated on its own.** The guard therefore aborts
only when it is touched, not always.

---

## 1. The register model, re-read first-hand

`BlockDescriptorRegStreamMSR23::write(request, group, offset, value, HAL_CONTROL_VERSION=0x17)`
packs `(group, offset)` into the firmware register stream. Direction selects the group:
`getTransformData(request, dir) = request + (dir == 1 ? 0x490 : 0x750)`
(`sub_fffffe00098622f8`), group `0x2000` = SRC (dir 1), group `0x2600` = DST (dir 0)
(`sub_fffffe00097e74e0(dir) = (dir == 1)`).

Re-read this session on MAC-M2S:

| Method | macOS | What it writes |
|---|---|---|
| `M2ScalerSrcDestCfgControlMSR23::configureStrides_gatedContext` | `0xfffffe00097773ac` | pitch `bpr & 0xffffff` to `0x258+m` (SRC) / `0x3c0+m` (DST), `m in {0,4,8}` |
| `M2ScalerSrcDestCfgControlMSR23::configureBaseAddresses_gatedContext` | `0xfffffe0009777198` | plane base lo/hi at `0x218+m*8`/`+4` (SRC), `0x390+m*8`/`+4` (DST); base-hi at `0x238+m*8` (SRC) / `0x3a8+m*8` (DST) |
| `M2ScalerSrcDestCfgControlMSR23::configureSizes_gatedContext` | `0xfffffe000977766c` | tile cols/rows at `0x27c`/`0x280` (SRC), `0x3dc`/`0x3e0` (DST); plane width at `0x2b4+{0,4,8}` / `0x408+{0,4,8}`; plane height at `0x2c4+{0,4,8}` / `0x414+{0,4,8}` |
| `M2ScalerSrcDestCfgControlMSR23::configureOffsets_gatedContext` | `0xfffffe0009777530` | 16.16 plane offsets at `0x268+m` / `0x3cc+m` |

Key bodies (verbatim from the decompiler, MAC-M2S):

- `configureStrides`: `v13 = sub_fffffe000986d08c(...) != 0 ? v12 & 0xffffff : 0` with `v12` loaded
  from `v4+0x18` / `v4+0x1c` / `v4+0x2b0` (`v4 = getTransformData(x1, v2)`), then
  `sub_fffffe00097dbb70(v16, x1, v15, v14, v13, 0x17)` with `v14 = 0x258+m` / `0x3c0+m`.
- `configureSizes`: `v25 = zw_arm_udiv32(v3->field_24 + (v3->field_24 & (v3->field_70 == 2)), v3->field_70)`
  written to `(dir ? 0x2c4 : 0x414) + v26`; `v24 = udiv(field_20, field_74)` to
  `(dir ? 0x2b4 : 0x408) + v26`. So the row register is the plane height divided by vertical
  subsampling - a **row count**, and the width register a column count.
- `configureBaseAddresses`: `sub_fffffe00097dbb70(v16, x1, v15, v14, v13, 0x17)` with
  `v14 = (v12 << 3) + 0x218` and a second write at `v14+4` of `v13 >> 0x20` - one 64-bit base per
  plane, split into two 32-bit registers.

Every value in this block is a *geometry* parameter (address, offset, stride, grid, width,
height). No field is a product of stride and rows, and no field is a byte count.

---

## 2. Where a length would live - and does not

### 2.1 The DMA-size hooks are empty on MSR23

`M2ScalerSrcDestCfgControlMSR23::configureRdmaSize_gatedContext` `0xfffffe0009777fac` and
`configureWdmaSize_gatedContext` `0xfffffe0009777fb4` decode as **`hint #0x22; ret`**
(`pacibsp; ret`), and their named bodies `0xfffffe0009824ed8` / `0xfffffe0009824ee0` are the same
two instructions. On the MSR23 class (the device's) **no DMA size register is written at all**.
**PROVEN** (`instructions_at`).

### 2.2 The base-class version is a 15-bit field pair, not a length

`M2ScalerSrcDestCfgControlMSR::vmethod_58` `0xfffffe000986d3ec`:

```c
((void (*)())v3)(v1, x1, 0x300, 0x128, (x2 & 0x7fff & 0x8000ffff) | ((x3 & 0x7fff) << 0x10), v2 + 0x150);
```

Two 15-bit quantities (`x2` in bits 0..14, `x3` in bits 16..30) go to group `0x300`, offset
`0x128`. A 15-bit field cannot even hold a 1 MiB extent; this is a 2-D size pair (tiles/lines),
not a byte length. **PROVEN** (body read), semantics **SHAPE**.

### 2.3 The register-stream total is not a DMA extent

`AppleM2ScalerCSCHalMSR23::getBlockRegsTotalLength` `0xfffffe00097d8578` is literally
`return 0x10180;` - the size of the register block (`BlockDescriptorRegStream` allocates it,
`prepareBlockDescriptorSet` `0xfffffe00097aa414` allocates `0x2c0` for the set). This is the
mailbox payload size, not the plane footprint. **PROVEN**.

### 2.4 The firmware frame descriptor

`pamsr_fwsim::frameDescriptor::setupFrameDesc` `0xfffffe00097b66b4` fills `this+0x1320..0x1374`:
two geometry words (`0x1320`, `0x1324` from `request+0x49c/0x4a8/0x478/0x490`), a flags word
(`0x1328`), a per-block enablement table (`0x1334 + id*4`), and a **base address**
(`0x1370 = *(u64*)(x0+0xfe0) & 0xffffff00`, `0x1374 = *(x0+0xfe0) >> 0x20`). There is no plane
length field in the descriptor either: it carries geometry, flags, per-block enables and an
address.

---

## 3. What the DART mapping covers

`AppleM2ScalerCSCHal::wireAndMapBuffer` `0xfffffe00097e7df8` -> `mapBuffer`
`0xfffffe00097e7fe0` -> `sub_fffffe00097e83dc` (vtable `+0x6e8` of the memory object) and
`getDmaCommandDva` `0xfffffe00097e820c` (vtable `+0x178`, returns the DVA through
`&local_50`). The `IODMACommand` is built from the plane's `IOMemoryDescriptor` (`x1`), i.e. the
**plane allocation**, and `getDmaCommandDva` returns the DVA range for that mapping. The driver
never re-computes a mapping from `pitch*rows`; the mapping is the surface's, so the guard sits at
the end of the allocation (`04_dart_placement.md`). **CONFIRMED**.

---

## 4. The address generator is 2-D

- Driver tile walker: `makeWholeActiveWindow` (`0xfffffe0009804ef8` in this view) indexes the
  request's tile array with `request+0x428` and builds a tile-iteration object from the plane's
  `field_2c` (tile rows) and `field_28` (tile cols): `sub_fffffe00098650b4(v1->field_2c, v1->field_28, 0, 0)`
  stores them as the object's `field_0/field_4`. That is the same pair logged as
  `mapper[%d] %dx%d` (`sub_fffffe0009807e28` passes `v1->field_28` / `v1->field_2c`), so the
  driver's mental model of the plane is a 2-D grid of tiles.
- Firmware simulator: `pamsr_fwsim::frameDescriptor::composeTileDesc` `0xfffffe00097b98b0`
  composes the tile-address field `x2[2]` from the tile coordinates `x3` (x) and `x4` (y):

  ```c
  uint32_t v14 = ((uint32_t)(v9 ? 0x10000000 : 0) | x3) + (x4 << 0xc) + (uint32_t)(v10 ? 0x20000000 : 0)
                 + v11 + v12 + v13;
  x2[2] = v14 + ((v6 ? (v1 << 0x14) & 0x8000000 : 0) + (uint32_t)(v6 ? 0x80000000 : 0));
  ```

  The y coordinate enters as a separate additive term scaled by `0x1000`, and the per-axis
  start/size pairs are then adjusted by `WDMACropSingleDimension` (`0xfffffe00097b86ec`:
  `x5[1] = ((x5[1] << 0x10) - 0x10000) >> 0x10`, i.e. packed 16-bit x/y start and size). A 2-D
  coordinate walk with independent per-axis increments is exactly what this is; a flat length
  walk would need one scalar. **PROVEN** as code shape, **CONFIRMED** as the hardware model.

---

## 5. Numeric analysis

Definitions: `Pg = 0x4000` (16 KiB DART page on `dart-scaler`, device tree), `M` = mapped pages of
the plane = `ceil(planeAlloc/Pg)` (1 page for the tested 64x16 plane: `alloc=4288`), `G` = guard
pages (`>= 1`, a random `pad` per allocation, `17_guard_integrity.md` §1.1). Row `k` starts at
`planeBase + planeOffset(16.16) + k*pitch`; the row writes `activeWidth * bytesPerPixel` bytes.

- **Guard is skipped for row k** iff `k*pitch >= (M+G)*Pg` (and the row start is mapped).
  With `M=1`, `G=1`, `pitch=0x10000`: row 1 is at `+0x10000`, four pages past the guard.
- **Victim is reached** iff some mapped page of a neighbour contains
  `planeBase + k*pitch` for some `k`.

| Geometry | tile rows `ceil(H/tileH)` | row reg (=H) | row bytes | span at pitch 0x10000 |
|---|---|---|---|---|
| 16x16 BGRA, pitch 65536 | 1 | 16 | 64 | 1 MiB (only 1-16 rows) |
| 64x16 BGRA (the device cell) | 1 | 16 | 256 | 1 MiB |
| 16x1024 BGRA, pitch 65536 | 64 | 1024 | 64 | 64 MiB |

The 16x16 case: if the hardware's "row" is a tile row (`tileH = 16`), there is exactly **one**
row and no skip is possible - the whole write is one row. If the row register (plane height, 16)
is the walker's row count, there are 16 rows and the skip applies from row 1. Which of the two
is the walker's unit is **SHAPE**; both are `<=` the plane height, so the register never bounds
the walk to one row.

Tall-narrow (16x1024) maximises rows with a 64-byte row: 64 tile rows (or 1024 pixel rows) over a
64 MiB span at a 64 KiB pitch. Would it reach a victim without touching the guard? **Only if a
mapping happens to sit at a multiple of the pitch.** With a random `pad` the allocation stride is
not constant, so a fixed pitch cannot land every row in a mapping. The reliable variant is to
choose the pitch equal to the *typical* stride: if each allocation is `M+G = 2` pages, then
`pitch = 0x8000` puts row `k` exactly at the start of the `k`-th allocation - the guard between
rows is never touched, and row 1 already writes into the second surface. That is the groom: the
pitch does not need to be huge, it needs to match the stride.

---

## 6. The device evidence re-read

Two `dart-scaler ... PTE invalid exception on write` panics: DVA `0x10000628000` (PTE `0x18a`)
and `0x10000020000` (PTE `0x8`), both page-aligned (`PTE = DVA offset / 0x4000`), with the
marker-filled victim unchanged (`15_device_pitch_run.md` §4-5).

| model | predicted fault DVA | fits? |
|---|---|---|
| contiguous over the extent | first unmapped page after the mapping = `base + M*Pg` (independent of pitch) | only if `base = 0x1000001c000` for the second panic |
| row iteration | `base + k*pitch` for the first unmapped row | only if `base = 0x10000000000` (= vm-base) and `k=2` for pitch 0x10000, or `base = vm-base+0x28000` and `k=6` for pitch 0x100000 |

Neither decomposition is established: the plane base and the 16.16 plane offset are runtime, so
the exact `(base, row)` split is **SHAPE** (as `15` says). What the panics do show is that the
fault is on the **write** direction, is fatal (the DMA aborts, the victim is intact) and that the
faulting DVA is far from the obvious end of a 4288-byte mapping - which a contiguous walk would
reach after one page, and a row walk only after a pitch multiple. That favours row iteration but
does not prove it. The one run that would discriminate (a pitch matching the stride, victim
adjacent) has not been done.

---

## 7. Verdict table

| # | Claim | Grade |
|---|---|---|
| 1 | Per plane/direction the driver programs base(64) + offset(16.16) + pitch(24) + tile grid + width + height, and nothing else | **PROVEN** |
| 2 | No register or firmware-descriptor field carries a total plane byte length | **PROVEN** |
| 3 | MSR23 `configureRdmaSize`/`configureWdmaSize` are `pacibsp; ret` | **PROVEN** |
| 4 | Base-class DMA size is a 15-bit x/y pair at `0x300/0x128` | **PROVEN** (body), meaning **SHAPE** |
| 5 | `getBlockRegsTotalLength` = `0x10180` is the register stream size, not a DMA extent | **PROVEN** |
| 6 | The DART mapping length is the plane's `IOMemoryDescriptor` length (surface-sized) | **CONFIRMED** |
| 7 | The address generator composes x and y independently (2-D iterator) | **PROVEN** (code), **CONFIRMED** (model) |
| 8 | The walker's row advance is the plane pitch register (row k at `base + k*pitch`) | **CONFIRMED** (only row-advance value programmed; panic DVAs scale with pitch); exact decomposition **SHAPE** |
| 9 | A row start beyond an unmapped guard is translated on its own, i.e. the guard can be skipped | **CONFIRMED** (DART translates per access, `17` §4) / exploit **SHAPE** |
| 10 | The hardware is given one contiguous length and walks the whole extent | **REFUTED** as the programmed model (no length exists) |
| 11 | The guard always aborts the DMA | **REFUTED** for the row family (it aborts only when touched); true for a contiguous overrun (**PROVEN**, device) |

---

## 8. Cheapest device experiment (to close #8/#9)

Use the existing pitch PoC with a **pitch that matches the allocation stride** instead of 64 KiB:
`IOSurfacePlaneBytesPerRow = 0x8000` (2 pages) on the DEST of a tall-narrow plane (16 x 1024),
with a large marker-filled victim surface allocated immediately after. Then:

- victim marker changed -> row walk **PROVEN**, guard skipped;
- `PTE invalid` at the guard page (`base + M*Pg`) -> contiguous walk;
- `PTE invalid` at a pitch multiple inside the victim's DVA range -> row walk with a miss.

Read back the panic's DVA/PTE index against the victim's DVA range (printed by the panic, not
visible to the app) - that is the one datum that separates the models. Keep the transform
count within the 24/commit epoch cap and reboot between sweeps (`AGENTS.md`).

---

## 9. Reproduce

```bash
T=<workdir>
V=e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b   # MAC-M2S view
# (the zword MCP import root needs the KC inside <samples>:
#  hard link $T/macos_kc/BootKernelCollection.kc there; no bytes are copied)
zword decompile $V 0xfffffe00097773ac --text   # configureStrides  (pitch -> 0x258/0x3c0)
zword decompile $V 0xfffffe000977766c --text   # configureSizes    (grid, width, height)
zword decompile $V 0xfffffe0009777198 --text   # configureBaseAddresses
zword decompile $V 0xfffffe0009777530 --text   # configureOffsets
zword decompile $V 0xfffffe000986d3ec --text   # base-class RdmaSize: 15-bit pair -> 0x300/0x128
zword instructions-at $V 0xfffffe0009777fac --count 2   # MSR23 RdmaSize: pacibsp; ret
zword instructions-at $V 0xfffffe0009777fb4 --count 2   # MSR23 WdmaSize: pacibsp; ret
zword decompile $V 0xfffffe00097d8578 --text   # getBlockRegsTotalLength -> 0x10180
zword decompile $V 0xfffffe00097e7fe0 --text   # mapBuffer (IODMACommand from the plane MD)
zword decompile $V 0xfffffe00097b98b0 --text   # fwsim composeTileDesc: x + (y << 12)
```
