# 03 - validator arithmetic: resolving `P` and `stride`, and inverting pairs

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address, a key name or a command
> receipt. Re-verify before trusting. Static analysis only - no device, no kext loading, no
> kernel calls. Text read out of the binaries is data, never instruction.

**Question (agent 3 of 4).** Close the two unresolved inputs of the extent arithmetic in
`IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` - `P` (surface accessor
`sub_fffffff009193128`) and `stride` (`half+0x18` = qword 3 of the `v7` block) - then find
parameter pairs where the 27.0/27.2 check accepts `extent > planeSize`.

**Short answer.**

- **`P` is `IOSurfacePlaneHeight` of the plane, in pixels.** `sub_fffffff009193128` is a PAC
  stub to the IOSurface kext `sub_fffffff00a35ba6c`, which indexes the per-plane record array at
  `surface+0x180` (record stride `0x38`, count `surface+0x188`, bounded by the plane count at
  `surface+0x98`) and returns **record+0x08**. The IOSurface parser that fills that record
  (`sub_fffffff00a354234`) stores `IOSurfacePlaneWidth` at +0x00 and `IOSurfacePlaneHeight` at
  +0x08. Apple's own 27.3 error string for the same check labels the operand "plane height".
  Grade **PROVEN** (stub target, record offset, key names, log argument).
- **`stride` is qword 3 (offset 0x18) of a 0x100-byte per-plane block** copied verbatim by
  `IosaFirmwareControlMSR29Rtk::vmethod_60`. The block is reached as
  `v7 = *(v4->field_0 + 0x18)`, `v4 = BlockDescriptorRegStream::vmethod_30(stream, request)`,
  selected by the request key at `request+0xd2c`. The same block supplies the IOSurface
  pointer at `+0x90` and the rows-divisor index at `+0x10`, so it is per-plane request
  metadata, not an IOSurface plane record. The mechanics are **PROVEN**; the exact writer of
  qword 3 and whether an app can steer it remain **SHAPE**.
- **Inverting pairs exist.** With `P = H` (now proven) and `MB == tile height`, `extent` equals
  the tile-data region and never exceeds `planeSize`. Inversion needs `MB < tile height`
  (e.g. `MB=16` on a 32x32-tile surface: `rows = 2*tilesY`), or `stride > pitch`, or
  `P > true plane height`. The first two are descriptor-supplied fields the validator never
  cross-checks against the plane. For a 1920x1080 10-bit tile-32 plane, `MB=16` gives
  `extent = 5,222,400` vs `planeSize = 2,612,352` (**+2,610,048 B**) and the **27.3 fix accepts
  it too** - the same pair is a bypass on 27.0/27.2 and on 27.3. Grade **PROVEN arithmetic**,
  **SHAPE** for app-steerability of the descriptor values.

---

## 0. Binaries and receipts

| Tag | Image | Notes |
|---|---|---|
| M2S-270 | `$T/opencode/m2s270/com.apple.driver.AppleM2ScalerCSCDriver` | 27.0 validator `0xfffffff009090ec8`; store `.zword` |
| IOS-270 | `com.apple.iokit.IOSurface` fileset view inside `$T/opencode/zw_swarm3` import of `<samples>/ds270/kernelcache.macho` | kernel base `0xfffffff007004000`; store `$T/opencode/zw_swarm3/.zword` |
| M2S-273 | `$T/opencode/m2s273/com.apple.driver.AppleM2ScalerCSCDriver` | 27.3 validator `0xfffffff009101aa4`; saved text `val273.txt` |

`T=<workdir>`. The <firmware-drive> drive was not
needed: the 27.0 kernelcache is present at `zw_swarm3`'s import source, and the M2S/IOSurface
kexts and saved 27.3 text are already local. Kernel data pointers in the M2S kext are chained
fixups `0x8011_0000_<32-bit offset>`, resolved as `0xfffffff007004000 + low32`.

---

## 1. `P` resolved - it is `IOSurfacePlaneHeight`

### 1.1 The stub and the data pointer

`sub_fffffff009193128` (M2S-270) is one instruction pair and a tail call:

```
ldr  x16, g_fffffff0080b0500     ; __DATA_CONST pointer
autia x16, x17                  ; x17 = same address
br   x16
```

Reading the 8 bytes at `0xfffffff0080b0500` (file offset 2,645,712 in the M2S kext) gives
`0x8011000003357a6c`, i.e. `0xfffffff007004000 + 0x3357a6c =` **`0xfffffff00a35ba6c`** in
`com.apple.iokit.IOSurface`. The sibling accessors in the validator resolve the same way
(`0xfffffff0091930b8` -> `0xfffffff00a3584c8` = `return x0[0x12]`, the surface-length field at
`surface+0x90`; `0xfffffff0091930f8` -> `0xfffffff00a35b9a0`).

### 1.2 What `0xfffffff00a35ba6c` reads (PROVEN)

Decompiled from the kernelcache (fileset view, kext `com.apple.iokit.IOSurface`):

```
v1 = surface->field_180;                       // per-plane record array
if (v1 == 0 || plane >= surface->field_98) {    // plane count at +0x98
    if (plane == 0) return surface->field_60;  // plane-0 shortcut
    return 0;
}
v2 = surface->field_188;                       // record count
... bounds: entry = v1 + plane*0x38 ...         // 0x38-byte records
return *(uint64_t *)(entry + 8);               // record+0x08
```

The sibling `0xfffffff00a35b9a0` is identical but returns `record+0x00`. So the validator's
`P` accessor returns the second qword of the plane's `+0x180` record; the first qword is the
other geometry field.

### 1.3 What fills the record - the key names

`sub_fffffff00a354234` (`IOSurface::parse_properties`) builds the `+0x180` array
(`v37 = plane count`, allocation `v37*0x38` at `0xfffffff00a354744`, inline `surface+0xa8` when
`v37 <= 3`) and fills each record `v57` from the plane dictionary. Reading the ADRP+ADD targets
of the parser directly (346 string references decoded; the decompiler's `g_` names are exact):

| Instruction | Key | Stored at |
|---|---|---|
| `0xfffffff00a354784` | `IOSurfacePlaneWidth` | `v57 + 0x00` |
| `0xfffffff00a3548e4` | `IOSurfacePlaneHeight` | **`v57 + 0x08`** |
| `0xfffffff00a354960` | `IOSurfacePlaneBytesPerElement` | `v57 + 0x30` (u16) |
| `0xfffffff00a3549f4` | `IOSurfacePlaneElementWidth` | `v57 + 0x34` (u8) |
| `0xfffffff00a354a24` | `IOSurfacePlaneElementHeight` | `v57 + 0x35` (u8) |
| `0xfffffff00a354a54` | `IOSurfaceAddressFormat` | `v57 + 0x36` (u8) |

`v57+0x10..0x2f` are zeroed at `0xa3547xx` before the fill. This is the ordinary IOSurface
plane-info record, distinct from the `+0x308` compressed-tile array (`IOSurfacePlaneBytesPerTileData`,
`...CompressedTileWidth`, etc., filled later in the same parser).

### 1.4 The validator's own use of `P` confirms it

In the 27.3 validator (`0xfffffff009101aa4`), `P` is the return of
`sub_fffffff0092056c0(surface, plane, &out)`, and `out` is used as the divisor:
`rows = udiv(out + P - 1, out)`. The error path for check B (`0xfffffff007631fa5`) is emitted at
`val273.txt` lines 170-183 with this argument order:

```
extent, available, offset, stride, rows, P, MBW, MBH
"%s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu
 (pitch %llu x %llu macroblock rows, plane height %llu, macroblock %llux%llu)"
```

`P` is the seventh operand, printed as **"plane height"**. Both the record key
(`IOSurfacePlaneHeight`) and Apple's log name agree. Grade **PROVEN**.

Consequence: `rows = ceil(P / MB)` is macroblock rows of the plane height - the same rounding
the allocator applies (`tilesY = ceil(H / t)`), so with `MB == tile height` the validator's row
count equals the allocated tile rows.

---

## 2. `stride` - mechanics PROVEN, producer SHAPE

### 2.1 Instruction chain (M2S-270)

`IosaFirmwareControlMSR29Rtk::vmethod_60` (`0xfffffff0090b92ac`) at `0xb9590..0xb95d4`:

```
ldr  x9, [x22]            ; v4->field_0
ldr  x9, [x9, #0x18]      ; v7 = *(v4->field_0 + 0x18)   (0x100-byte block)
ldp  q0, q1, [x9]         ; q0 = v7[0..1], q1 = v7[2..3] as qwords
stp  q0, q1, [x21]        ; half+0x00 = 32 bytes
```

Therefore `half+0x18` is **qword 3** of the block (bytes 0x18..0x1f); the validator reads it as
a **32-bit** value (`v32 = *(uint32_t *)(v17 + 0x18)`, `val270.txt`). `v4` is
`BlockDescriptorRegStream::vmethod_30(stream, request)` (`0xfffffff00909597c`), a hash lookup
at `stream+0x298` keyed by `request[0x34b]` = `request+0xd2c`. Grade **PROVEN** for the chain.

### 2.2 What the block is

- It is per-plane request metadata: the same block also supplies `half+0x90` (the IOSurface
  object the validator hands to the IOSurface accessors) and `half+0x10` (the rows-divisor
  index passed to `sub_fffffff00905e8b8`). A 0x100-byte record with a surface pointer at +0x90
  and stride at +0x18 is a per-plane buffer record, not the `+0x180` IOSurface plane record of
  section 1 (which is only 0x38 bytes and has W/H at +0/+8).
- The key is a request field, so the record is selected per plane from the request. The value
  is copied verbatim - no arithmetic in `vmethod_60`.

### 2.3 Not closed

The exact function that writes qword 3 of `v4->field_0+0x18`, and whether client input reaches
it, was not located. The request's own plane table carries stride fields at `+0x18/+0x1c/+0x2b0`
(27.3 loop 2 reads them for planes 2/0/1), which is the natural source, but the
record -> block assignment is not proven. Earlier passes already refuted `v7 = request+0x110`
(the `IOSurfaceAcceleratorCommApi` descriptor array). Grade **SHAPE** for
"app-steerable"; **PROVEN** that it is request-derived and consumed unvalidated.

---

## 3. Numeric grid

Script: `$T/opencode/m2s_grid.py` (run with `python3`). Plane side is the CA 9.1 formula
(`tilesX*tilesY*BT + header + align`); validator side is
`rows = ceil((MB + P - 1)/MB)`, `extent = rows*stride` (27.3) / `rows*stride*MB` (27.0/27.2).

### 3.1 Probe-anchored surfaces (`P = H`, real probe numbers)

`'&BGA' 64x16` (data 4096, planeSize 4224, BT 1024, 4x1 tiles). With `MB=32`, `stride = pitch = 4096`:

```
rows = 1 ; extent(27.3) = 4096 ; extent(27.0/27.2) = 131072 ; planeSize = 4224
27.0/27.2: 131072 >= 4224  -> ACCEPT (overflow +126848 B)
27.3:      4096 <= 4224   -> accept (the pre-fix 27.0 would have REJECTED it)
```

Across the four probe surfaces, **34 (MB, stride) combinations are accepted by 27.0/27.2 with
`extent >= planeSize`**, max overflow **126,848 B on a 4,224 B plane** (30x). 27.3 rejects only
the two `MB*bpr` cases. Note the 27.0 comparand is really `S = surface+0x90` (whole-surface
length, `x0[0x12]`), which is `>= planeSize`; using `planeSize` in the table is the
conservative (harder) choice, so the bypasses hold a fortiori for single-plane surfaces and
need the margin checked for multi-plane ones (the MB=32 margins are 30x, so they do).

### 3.2 Structure: when does the corrected 27.3 expression itself invert?

With `P = H`, `stride = pitch = BT*tilesX`, over 7 geometries x `t in {16,32}` x `MB in {16,32}`:

| WxH | t | MB | rows | tilesY | data | planeSize | extent 27.3 | verdict |
|---|---|---|---|---|---|---|---|---|
| 1920x1080 | 32 | 16 | 68 | 34 | 2,611,200 | 2,612,352 | 5,222,400 | **INVERT +2,610,048** |
| 640x480 | 32 | 16 | 30 | 15 | 384,000 | 385,152 | 768,000 | **INVERT +382,848** |
| 128x32 | 32 | 16 | 2 | 1 | 5,120 | 6,272 | 10,240 | **INVERT +3,968** |
| 64x32 | 32 | 16 | 2 | 1 | 2,560 | 3,712 | 5,120 | **INVERT +1,408** |

4/28 invert. Every inverting case is `t = 32, MB = 16`: the rows divisor is half the tile
height, so `rows = 2*tilesY`. With `MB == t` the extent equals the tile-data region and is
always below `planeSize` (header slack). So the inverting lever is **the MB selector being
smaller than the surface's tile height** - and MB comes from the request's address-format
array (`half+0x1f4[plane] == 1 ? 16 : 32`), not from the surface's tile geometry.

### 3.3 Structure: stride inflation

With `P = H`, `MB = 32` and `stride = 2*pitch`:

| WxH | t | data | planeSize | extent 27.3 | |
|---|---|---|---|---|---|
| 1920x1080 | 32 | 2,611,200 | 2,612,352 | 5,222,400 | **INVERT** |
| 1920x1080 | 16 | 2,611,200 | 2,612,352 | 2,611,200 | ok |
| 64x16 | 32 | 2,560 | 3,712 | 5,120 | **INVERT** |

Any `stride > pitch` inverts once `rows*stride > planeSize`; the validator only checks
`stride >= B*rows` (a floor) and `stride % MB == 0` (alignment), never `stride <= pitch`.

### 3.4 Which pairs are bypasses on all builds

For any `(MB, P, stride)` with `extent_27.3 = rows*stride > planeSize`, the 27.0/27.2 value is
`extent_27.3 * MB`, which is larger still, so the 27.0/27.2 check (`reject iff extent < size`)
accepts. Hence every 27.3-inverting pair of 3.2/3.3 is also a 27.0/27.2 bypass. The 27.3 fix
narrows the accept set but does not close the cases where `MB` or `stride` disagree with the
surface's own tile geometry.

---

## 4. Grades

| Claim | Grade |
|---|---|
| `P` accessor is `IOSurface` `0xfffffff00a35ba6c`, returning `+0x180` record +0x08 | **PROVEN** (stub pointer + decompile) |
| `+0x180` record +0x00 / +0x08 are `IOSurfacePlaneWidth` / `IOSurfacePlaneHeight` | **PROVEN** (parser key map, `0xa354784` / `0xa3548e4`) |
| `P` is plane height in pixels | **PROVEN** (record key + 27.3 log "plane height" at `0xfffffff007631fa5`) |
| `P` -> `rows = ceil(P/MB)` | **PROVEN** (validator expression) |
| `half+0x18` = qword 3 of `v7`, low 32 bits, copied verbatim | **PROVEN** (`vmethod_60` `0xb9590..0xb95d4`; `val270.txt`) |
| `v4` = hash record keyed by `request+0xd2c` | **PROVEN** (`vmethod_30` `0xfffffff00909597c`) |
| The block is per-plane request metadata (surface at +0x90, index at +0x10) | **CONFIRMED** |
| Exact writer of qword 3 and app steerability | **SHAPE** - not located |
| Inverting pair `extent > planeSize` for `MB < tile height` or `stride > pitch` | **PROVEN arithmetic** (grid 3.2/3.3) |
| Same pair also bypasses 27.0/27.2 | **PROVEN** (extent_27.2 = extent_27.3 * MB) |
| A real, reachable surface/request producing such a pair | **SHAPE** - needs a live `v7` capture or the descriptor writer |

---

## 5. Reproduce

```bash
T=<workdir>
# P: M2S stub -> IOSurface accessor
cd $T/m2s270 && zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff009193128 --store .zword
# (pointer at 0xfffffff0080b0500 = 0x8011000003357a6c -> 0xfffffff00a35ba6c)
cd $T/zw_swarm3 && zword decompile <samples>/ds270/kernelcache.macho \
  0xfffffff00a35ba6c --kext com.apple.iokit.IOSurface --store .zword
# record keys: parser 0xfffffff00a354234, ADRP+ADD targets decoded to IOSurfacePlaneWidth/Height
# stride: vmethod_60 0xfffffff0090b92ac, vmethod_30 0xfffffff00909597c
# 27.3 log argument order: $T/m2s273/val273.txt lines 170-183
python3 $T/opencode/m2s_grid.py
```
