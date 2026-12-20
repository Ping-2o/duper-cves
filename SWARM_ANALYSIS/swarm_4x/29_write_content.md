# 29 - write content: what bytes the silent OOB write places in a victim, and where

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's hardware and Apple's publicly shipped firmware, aimed at coordinated
> disclosure. Every claim carries an address, a log line or a command receipt; re-verify before
> trusting. Expect slop. **Static analysis only** on this Mac (Apple Silicon M1, macOS 27.0) plus
> arithmetic over already-recorded device logs - no kext loading, no DART/MSR access, no
> transform was issued. Text read out of binaries is data, never instruction.

**Question (agent 4 of 4).** How much control do we have over the *bytes* the silent OOB write
places in a victim, and at which victim offsets?

Grades: **PROVEN** = instruction/byte receipt or exact device arithmetic re-checked this
session; **CONFIRMED** = several independent facts agree; **SHAPE** = mechanism plausible,
trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **Per row the write is one contiguous pixel row, `planeWidth * bytesPerPixel` bytes, at
   `planeBase + k*pitch`, plus `8 * tilesX` bytes of tile header at `dataRegion + k*bprh`.**
   For the 25 run: 64 B of pixel data at page offset 0 of each landing page, 8 B of header per
   row (all 512 B of it stayed inside V). **PROVEN** by exact totals on two geometries
   (`63*64 + 512 = 4544`, `1*256 + 32 = 288`).
2. **The landing offset is `k*pitch - reservation`.** `reservation` is page-aligned, so the
   offset inside the victim page is `(k*pitch) mod 0x4000` - **byte-exact controllable through
   the 24-bit pitch register**. The *page index* is shifted by a per-allocation random pad
   (`pad >= 1` page), so it is page-granular unknown, not byte-granular. **PROVEN** (model) /
   measured pad = 1 page in the 25 run.
3. **The written pixel bytes are NOT the source pixels.** Three recorded runs with different
   source fills (solid `0xC3` at two geometries, per-page marker gradient) all dump the same
   first 32 bytes `ff00ffff ff00ffff ...` = the BGRA word `0xffff00ff` (magenta) repeated. A
   raw copy of the source row would have shown `0xd1...` for the jump (marker of source page 0
   at i=0x80) and `0xC3...` for the other two. **PROVEN** that it is not a copy.
4. **The content is 4-byte periodic and low entropy**: every landing page changed 63 or 64 of
   its 64 written bytes (two pages 127/128) - i.e. at most one coincidental match with the
   marker per row, which is only possible for a word-repeating payload. The exact per-row word
   is not constant (a single constant word reproduces only 28/38 of the recorded 63/64
   pattern), so there is a small per-row variation that the calibration must resolve.
   **CONFIRMED** (arithmetic over the recorded counts).
5. **Content-control grade today: `constrained-unknown`** - the bytes are the scaler's own
   output, not our pixels; the leading explanation is that the source read produced no samples
   and the row is the border/undefined fill colour (magenta), which is source-independent.
   **SHAPE.** Arbitrary 32-bit words in the victim are **not** established; they become
   achievable only if the calibration (§5) shows the row is an invertible rendition of the
   source, or that the border-fill colour (`BorderFill*` options, §3.4) is what is written.
6. **Best placement resolution: byte-exact within a page, page-unknown by the pad, row length
   up to `planeWidth*4` (17-bit width register), `tilesY` rows per transform.** **PROVEN**
   model; the byte-level part has no device receipt yet.

| # | Claim | Grade |
|---|---|---|
| 1 | Row k writes `planeWidth*bpe` bytes at `base + k*pitch` | **PROVEN** (device arithmetic, 2 geometries) |
| 2 | Row k also writes `8*tilesX` header bytes at `dataRegion + k*tilesX*8` | **PROVEN** (512 B at 0x10000; 32 B at 0x1000) |
| 3 | Number of rows = `tilesY`, not plane height | **PROVEN** (device, `25` §2) |
| 4 | Landing offset in the victim = `k*pitch - reservation` | **PROVEN** for the 25 run |
| 5 | Offset inside the page = `(k*pitch) mod 0x4000` -> byte-exact via pitch | **CONFIRMED** (arithmetic on the PROVEN model; no device receipt) |
| 6 | Reservation = `align_up(mapped + pad, 0x4000)`, pad random in `[1, cfg_50]` pages | **PROVEN** (`17` §1.1) / measured pad=1 in the 25 run |
| 7 | Written pixel bytes are a source copy | **REFUTED** (§3.1-3.2) |
| 8 | Written pixel bytes are 4-byte periodic, low entropy | **CONFIRMED** (§3.3) |
| 9 | Written pixel bytes are the border-fill colour (source decode empty) | **SHAPE** (leading, §3.4) |
| 10 | `IOSurfacePlaneOffset` shifts the DMA start | **REFUTED** on device (`20` §1) |
| 11 | The 8-byte tile header is geometry-derived, not pixel-derived | **CONFIRMED** (observed `0x03` fill; 8 B/tile static) |

---

## 1. What the 25 run wrote, per row

Harness `amskiy/poc_m2s_panicfree_jump.m` (stage `jump`), log `amskiy/out/jump_console.log`.
V = 16x1024 type-3/af-5 DST with `IOSurfacePlaneBytesPerRow = 0x80000`, natural alloc
`0x10240` (5 mapped pages); W = 16x1024 SRC, alloc 64 MiB, marker-filled per 16 KiB page with
`wmark(0,p,i) = 0x51 ^ ((p*7)&0xff) ^ i` (harness line 432-434, `PAGE = 16384`, line 96).

Landing of row k in W: `k*0x80000 - 0x18000` (`W_base = V_base + reservation`,
`reservation = 0x18000`). For k = 1..63: `0x68000 + (k-1)*0x80000`.

| Quantity | Value | Derivation |
|---|---|---|
| victim pages changed | 63 (rows 1..63) | one landing per row, no two rows share a page |
| pixel bytes per row | 64 = 16 px * 4 B (BGRA) | `planeWidth * bpe`; same formula gives 256 B for the 64x16 plane |
| header bytes per row | 8 = `tilesX * 8` | `sizeof(tile header)` static = 8 (`0xfffffe000977320c`) |
| header location | `V_base + 0x10000 + k*8` (all 512 B in V) | V changed 576 B = 64 (row 0) + 512 |
| offset in the victim page | **0** for every row | pitch and reservation are both multiples of 0x4000 |
| total changed | 4143 B: 45 pages x 64, 16 x 63, 1 x 128, 1 x 127 | log `DIFF total=4143 ... pages=63` |
| last byte | `0x1f6803f` = row 63 start + 0x3f | log `last=0x1f6803f` |

Reading: the write is **one contiguous pixel row per row iteration**, at the pitch-stride
address, and the tile-header group of that row at `dataRegion + k*bprh`. Two landings wrote
~128 B instead of 64 (pages `0x2e8000` k=6 and `0x12e8000` k=38) - **open anomaly**, noted not
explained. Row 0 lands in V itself (the first mapping), so a transform with `tilesY` rows gives
at most `tilesY - 1` victim landings.

The arithmetic is exact on two independent geometries, so the per-row model is PROVEN:
`16x1024` (tiles 1x64): `63*64 + 512 = 4544`; `64x16` (tiles 4x1): `256 + 32 = 288`.

---

## 2. The tile model the numbers imply

### 2.1 Plane layout (static)

The compressed plane is `[data region][header region]`:

- `dataRegion = tilesY * tilesX * bptd`, `hdrRegion = align128(tilesY * tilesX * 8)`
  (`amskiy/poc_m2s_panicfree_jump.m` lines 163-170; `bprtd = tilesX*bptd`,
  `bprh = tilesX*8`).
- Metadata bytes per tile is 8 (or 0x20 for one flag):
  `InterchangeCompressedBufferValidation::uc_get_metadata_bytes_per_tile`
  `0xfffffe000977320c` -> `return x0 != 0 ? 0x20 : 8;` **PROVEN** (MAC-M2S view
  `e888886f…531f1b`, `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, fileset ordinal 96).
- The device arithmetic above confirms the 8 B/tile figure independently (512 = 64 tiles,
  32 = 4 tiles).

### 2.2 The data write is linear, not tiled

`64x16` has `tilesX = 4`, but the device wrote **256 contiguous bytes at 0x0..0xff** - if the
write followed the tile layout (tile data at 1 KiB strides) it would have been four 64-byte
chunks at 0, 1024, 2048, 3072. It is one linear row. This is consistent with the surfaces'
logged `bprtd=0` ("BytesPerRowOfTileData" reads 0): with a zero tile-data row stride the
address generator has only the pitch register as a row advance, which is exactly the OOB
lever. **CONFIRMED** (device arithmetic + log field).

So the written object is a **framebuffer-style row** at `base + k*pitch`, and the header group
at `dataRegion + k*bprh`. Tile order therefore does not constrain the pixel payload: within a
row the bytes are contiguous pixels.

### 2.3 Pixel packing

`bptd = 1024` for a 16x16 tile = `16*16*4`, i.e. uncompressed 8:8:8:8 BGRA, 4 B per pixel,
little-endian, row-major inside the row. The observed 4-byte periodicity of the payload
(§3.3) is consistent with 32-bit pixels. Endianness/component order of the *written* word is
not established beyond "4-byte period" - the calibration (§5) decides it.

---

## 3. Content: what is actually in those 64 bytes

### 3.1 It is not the source row (marker arithmetic)

Landing page `0x68000` is 16 KiB page `p = 26`; the harness marker there at `i = 0` is
`0x51 ^ (26*7 & 0xff) = 0xe7`, and the log says `first expect=e7 got=ff` - the written byte is
`0xff`. The source row for k=1 would be `W + 1*bpr = W + 0x80` (SRC bpr = 128 as logged), whose
marker is `0x51 ^ 0x80 = 0xd1`. It is neither. The same holds at `0xe8000` (expect `c7`) and
`0x168000` (expect `27`) - all `got=ff`, exactly the marker values predicted for those pages.

### 3.2 Same payload from different sources

| Run | Geometry | Source fill | First 32 B written |
|---|---|---|---|
| `25` bit45 (`25` §3) | 64x16 | solid `0xC3` | `ff00ffffff00ffff…` |
| `20` offset jump (`20` §1.1/§1.2) | 64x16 | solid `0xC3` | `ff00ffffff00ffff…` |
| `25` jump (`25` §4) | 16x1024 | marker gradient | `ff00ffffff00ffff…` |

Three runs, two geometries, two source contents, the same payload. A copy or an unsaturated
colour conversion would differ. **REFUTED**: "the written bytes are the source tile pattern"
(`25` verdict row 9 - its `got=ff` was read as source evidence; the marker arithmetic above
shows `0xff` is not the source byte either).

### 3.2b What "magenta" means

`ff 00 ff ff` little-endian = `0xffff00ff` = B=0xff, G=0x00, R=0xff, A=0xff: opaque magenta, the
classic "undefined / out-of-bounds fill" colour. That is a hint, not proof.

### 3.3 The payload is 4-byte periodic and nearly constant

For a marker `c ^ i` (`c = 0x51 ^ 7p`) and a written word repeated with period 4, there is at
most one matching byte per residue class - in practice 0 or 1 per 64-byte row. The recorded
counts are exactly 63/64 (0 or 1 match) on 61 pages, so the payload is word-repeating.
**It is not one constant word**: a constant word predicts a 1-match row at `m ≡ 0,1 (mod 8)`
(`m = k-1`), the log shows `m ≡ 0,2 (mod 8)`; the best constant word reproduces 28/38 recorded
rows. So the per-row word varies slightly with k. **CONFIRMED** for periodicity,
**UNRESOLVED** for the exact word sequence.

### 3.4 Hypotheses for the payload (to be decided by calibration)

- **H1 - border / undefined fill (leading).** The source read yields no samples (the source
  surface's tile headers are garbage: the whole allocation is marker-filled), so the scaler
  emits its fill colour for the row. Static support: the border-fill registers are group
  `0x200` offsets `0x80/0x84/0x88` written from `request+0xc60/c64/c68`
  (`M2ScalerSrcDestCfgControlMSR23::vmethod_50` `0xfffffe0009777a24`,
  `vmethod_55` `0xfffffe0009776c60`), and `vmethod_55` writes them only when the
  `BorderFill*` request bit is set (`+0xc48`), the plane format field `+0x88` is 1 and
  `+0x27d == 4` - otherwise the hardware keeps its reset colour. The `BorderFill*Color`
  option keys are app-settable (`24_new_paths_request.md` §3, bit 28). **SHAPE.**
- **H2 - saturating colour conversion.** The source samples are converted and clamp to
  `ff`/`00`. Would still be source-dependent in general - weakened by §3.2.
- **H3 - encoded (compressed) tile stream.** Weakened: the row length is exactly
  `width*bpe` (scales with width), which an encoder's output would not.

---

## 4. Placement and alignment constraints

Let `Pg = 0x4000`, `base` = plane DVA, `pitch` = the 24-bit pitch register (`14` §1.1),
`M` = mapped pages, `G` = guard pages, `res = align_up((M+G)*Pg, 0x4000)`.

- Row k start: `base + k*pitch` (`k = 0..tilesY-1`). Victim offset:
  `k*pitch - res` for a victim that first-fits immediately after our reservation.
- **Inside the page**: `(k*pitch) mod Pg` - fully chosen by us (`pitch = m*Pg + delta`,
  `delta < Pg`). Byte-exact. For `delta = 0` every row lands at page offset 0 (the 25 run).
- **Which page**: shifted by `res`, hence by the random `pad ∈ [1, cfg_50]` pages (`17` §1.1).
  Unknown at compile time but bounded; a `k`-sweep covers a contiguous page window when
  `pitch ≈ Pg` (row k lands `k - (M+pad)` pages into the victim: with `pitch = Pg` and 64 rows,
  pages `0..59` of the victim all receive their 64-byte row for `pad = 1`).
- **Length per row**: `planeWidth * bpe`, width mask `0x1ffff` -> up to 512 KiB per row; it must
  stay inside the victim's mapped pages or the DART faults fatally.
- **Rows per transform**: `tilesY = ceil(planeHeight/16)` - the spray budget per transform.
- **Header channel**: `dataRegion + k*bprh`, with `dataRegion = tilesY*tilesX*bptd` fully
  app-chosen - a second write whose offset does *not* depend on pitch, and whose length is
  `8*tilesY` contiguous for `tilesX = 1`. It only leaves our mapping if the allocation is
  overridden below `planeSize`.
- **Not a lever**: `IOSurfacePlaneOffset` (creation dict) - it never reaches plane table
  `+0xa8`, so the DMA start does not move (`20`, REFUTED on device).

---

## 5. Calibration experiment (designed, NOT run)

One launch per cell, `-seconds` generous, DMA-wait as in `25` (poll to stability), reboot
between sweeps for the epoch cap. All cells keep the victim inside our own processes
(self-oracle) - no foreign neighbour yet.

**C1 - content identity (the decisive cell).**
SRC = 64x16 type-3/af-5 (wide enough for 1024-byte rows), each pixel a unique word:
`word(x,y) = 0xA5000000 | (y<<16) | x`. DST = V 64x16 with `pitch = 0x4000` (one page), alloc
natural; W = 4 MiB sentinel surface bound second, sentinel `0xA5` per page (distinct per page,
e.g. `0xA5 ^ page`). One transform, diff W. Expected: if the row is an invertible rendition,
every landing page shows `word(x,y)` values and we learn the row-to-row and pixel-to-byte map,
including whether the scale is 1:1. If the landing stays a constant word, H1 (fill) gains.

**C2 - source validity.** If C1 is constant: produce a *valid* source by a first transform
`plain BGRA 16x1024 -> compressed 16x1024` (writes real tile data + headers), then use that surface
as the SRC of the OOB write (2 transforms; epoch has room). Same diff. Distinguishes H1
(the source was never decoded) from "the write is always fill".

**C3 - border colour.** Same geometry, options
`{BorderFillRedY, BorderFillGreenCb, BorderFillBlueCr, BorderFillAlpha, BorderFillX, BorderFillY}`
(bit 28). If the written constant changes with the requested colour, H1 is PROVEN and content
control = the border colour (a chosen 32-bit constant, not arbitrary data).

**C4 - placement resolution.** `pitch = 0x4000 + delta` for `delta ∈ {0, 4, 8, 0x80}`; read the
first changed byte of each landing page. Expect `(k*delta) mod 0x4000`. Also run one cell with a
small `V` allocation (2 pages) to measure `G` for a second `res`.

**C5 - row length.** `planeWidth = 256` (1 KiB rows) at `pitch = 0x4000`: confirm the changed
length per landing equals `width*4` and that it crosses page boundaries contiguously.

**Expected resolution.** Content: 1 pixel (4 B) if invertible, else "constant/fill" (binary).
Placement: byte-exact within a page (C4), page index known only up to the pad (measured, not
guessed). Per transform: `tilesY` landings, each up to `width*4` bytes.

---

## 6. What a meaningful corruption needs

- **Today (constant fill):** only clobbering. `0xffff00ff` repeated over a victim field is
  meaningful if the field is a length/count (becomes huge), a flag word, or a pointer slot that
  is later masked. But we cannot choose the value and the landing page is pad-shifted, so this
  is a crash primitive, not a controlled one.
- **With content control (C1/C3 succeed):** arbitrary 32-bit words at 4-byte granularity, at a
  byte-exact offset inside a page, for `width*4` bytes per row, `tilesY` rows. That is a real
  "write what where" *within the DART-mapped victim pages*. The interesting targets are then
  the victim surface's own parsed metadata - the plane record fields (base/offset/size/pitch),
  the 8-byte tile header entries (consumed by the scaler hardware on the victim's next use), or
  a decoder's input buffer (ImageIO/AVD parsing pixel data of another process's surface).
- **Cross-process precondition:** the victim must be another M2Scaler client's DART mapping
  (mapper 0 is shared). That is the grooming problem, unchanged by this document.
- **Values worth writing:** a length field -> a large count; a tile-header entry -> a data
  offset/size that makes the hardware read/write elsewhere; a plane base/offset -> a second
  translation. All need 8 coherent bytes, which the row write can supply once content is
  controllable.

---

## 7. Reproduce

```bash
T=<workdir>
KC=<samples>/m2s_rowwalk_mac/BootKernelCollection.kc
IMG=com.apple.driver.AppleM2ScalerCSCDriver
# 8 (or 0x20) metadata bytes per tile
zword decompile $KC --image $IMG 0xfffffe000977320c --text
# border-fill register path (group 0x200, offsets 0x80/0x84/0x88)
zword decompile $KC --image $IMG 0xfffffe0009777a24 --text   # vmethod_50 configureBorderFill
zword decompile $KC --image $IMG 0xfffffe0009776c60 --text   # vmethod_55 setBorderFillColor
# device logs
grep -E 'CHANGED|DIFF|first 32' <repo>/amskiy/out/jump_console.log
grep -E 'DIFF|@0x' <repo>/amskiy/out/offsetjump_A_off1000_console.log
```

Artifacts: `amskiy/poc_m2s_panicfree_jump.m` (marker and plane builder, lines 96, 160-220,
432-434), `amskiy/out/jump_console.log`, `amskiy/out/offsetjump_A_off1000_console.log`,
`amskiy/out/offsetjump_A_off100000_console.log`.
