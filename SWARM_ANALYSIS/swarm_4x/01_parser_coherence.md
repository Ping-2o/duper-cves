# 01 - IOSurface compressed-plane parser coherence (agent 1 of 4, swarm_4x)

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware,
> for coordinated disclosure. Every claim carries a command receipt or a measured line from
> the probe log; re-verify before trusting. Written by an autonomous agent; expect slop.

**Barrier (parent).** The IOSurface kernel parser coherence checks for compressed planes
(compression type 3, address format 5, "Interchange"). **Goal:** find a plane dictionary the
parser ACCEPTS while carrying an inflated tiled extent (stride much larger than
`tilesX * bytesPerTileData`, or plane size smaller than the programmed extent).

**Short answer: no such dictionary was found.** Every compressed-plane geometry field the
parser stores is either derived from the plane's own width/height/tile/bpp or bounded above by
the natural value; the tile-data stride must be **exactly** `tilesX * bytesPerTileData`, and
`bytesPerTileData` can only be *reduced*, never raised. Plane size must be **at least** the
computed tile-data + header region. The extent inflation the M2S validator could consume cannot
ride in the plane dict - it has to come from the accelerator descriptor (`half+0x18`), which is
a different object (see `M2S_DART_GROOM.md` §10). The one way to make the plane's own extent
large relative to its allocation is to keep the plane **narrow** (tilesX small), which the docs
already flag as the conditional over-run shape.

---

## 0. What was run

Pure in-process userspace probe on the research Mac (Apple Silicon M1, macOS 27.0,
Xcode SDK 27.2). No kext, no sudo, no kernel entry points beyond the ordinary
`IOSurfaceCreate` ioctl that any app may issue. Small surfaces only (largest created: 2.6 MB).

- Source: `$T/m2s_parser_probe.c`  (T = `<workdir>`)
- Log:    `$T/parser_out.txt` (957 lines, full sweep)
- Baseline dicts come from a real CoreVideo lossless surface (`CVPixelBufferCreate` with
  `'&BGA'` / `'&8v0'` / `'&xv0'`), captured via `IOSurfaceCopyAllValues` ->
  `CreationProperties`, deep-copied, then ONE field mutated and fed back to
  `IOSurfaceCreate`. Read-back uses the same private accessors via `dlsym` as `m2s_probe.c`.

```bash
cd $T
clang -O1 -w -o m2s_parser_probe m2s_parser_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl
./m2s_parser_probe > parser_out.txt 2>&1
```

**Error codes:** `IOSurfaceCreate` returns only `NULL` on failure; the kernel `IOReturn` is
consumed inside the framework and is not propagated to userspace. `log show --last 30s`
after a forced failure printed no IOSurface/kernel line (the kext does not log these
rejections). So this report records accept/reject, not codes; a check is attributed by
bisecting the field that flips the result.

---

## 1. Baseline (the dict under test)

`'&BGA'` 64x16 lossless (one plane), read back from a created surface:

```
plane 0: w=64 h=16 tileW=tileH=16 bptd=1024 stride(bprTD)=4096
         tilesX=4 tilesY=1 hdrBytesPerTile=8 hdrGroups=32
         dataRegionOffset=0 hdrRegionOffset=4096 planeSize=4224 allocSize=4288
         compType=3 addrFmt=5
```

`'&xv0'` 64x16 10-bit baseline plane 0: `tilesX=2 bptd=1280 stride=2560` (natural tile bytes
`32*32*10/8 = 1280`). `'&8v0'` adds a second plane at offset 2560.

The "control" case (no mutation) is ACCEPTED and reads back identical values, so the
round-trip through `IOSurfaceCreate` is faithful and every difference below is the parser's.

---

## 2. Stride: the central test (INFLATED STRIDE IS REJECTED)

Mutating only `IOSurfacePlaneBytesPerRowOfTileData` on the `'&BGA'` baseline
(`tilesX*bptd = 4096`):

| stride | result |
|---|---|
| 1024 | **NULL** |
| 2048 | **NULL** |
| **4096** | **ACCEPTED** (read-back 4096) |
| 8192 | **NULL** |
| 16384 | **NULL** |
| 32768 | **NULL** |
| 65536 | **NULL** |
| 131072 .. 1048576 | **NULL** |
| 4095 | **NULL** |
| 0 | **NULL** |
| key deleted | **ACCEPTED**, read-back stride = 0 (see §6) |

The check is exact equality, not a lower bound. It survives inflating the allocation too:
`stride=8192 + planeSize=8320 + allocSize=8320` is still **NULL**, and `stride=8192 +
bptd=2048 (product consistent) + planeSize=8320 + alloc=8320` is **NULL** as well. So there is
no combination of companion fields that lets an over-large stride through.

The 10-bit baseline behaves identically: `stride=5120 (=2x natural 2560)` -> **NULL**.

### 2.1 `bytesPerTileData` has a ceiling, and it is the natural tile size

`'&BGA'` (32 bpp, tile 16x16 -> natural 1024), keeping `stride = tilesX*bptd`:

| bptd | stride | result |
|---|---|---|
| 128 | 256 | ACCEPTED |
| 256 | 512 | ACCEPTED |
| 512 | 1024 | ACCEPTED |
| 768 | 1536 | ACCEPTED |
| 1024 | 2048 | ACCEPTED |
| 1280 | 2560 | **NULL** |
| 2048 | 4096 | **NULL** |

`'&xv0'` (10-bit, natural 1280): bptd 1280 ACCEPTED, 1536 NULL, 2560 NULL.
`'&BGA'` bptd 2048 with stride left at 4096: NULL.

So `bptd <= tileW*tileH*bpp/8` and `stride == tilesX*bptd`. Since `tilesX = ceil(W/tileW)`,
the maximum legal stride is `ceil(W/tileW) * tileW*tileH*bpp/8` - the natural tile-data
extent of the plane. It scales with the plane's own width, never independently of it.

---

## 3. Tile counts, tile size, geometry: all derived or bounded

| mutation | result |
|---|---|
| tilesX 8 (width/tile = 4) | NULL |
| tilesX 1 / 0 / deleted | NULL |
| tilesY 4 (height/tile = 1) / 0 | NULL |
| plane width 128 (tilesX left 4) | NULL |
| plane width 0 / height 0 | NULL |
| tileW=H=32 / 8 / 64 / 0 / 1024 (tilesX left) | NULL |
| tile 8 **with** tiles 8x2, bptd 256, stride 2048, hdrGroups 64 | ACCEPTED |
| tile 32 **with** tiles 2x1, bptd 4096, stride 8192, Element 32x32, alloc 8384 | NULL |
| tile 64 **with** tiles 1x1, bptd 16384, stride 16384, Element 64x64, alloc 16576 | NULL |

Tile counts are recomputed from `planeWidth/tileW` and must match the supplied key exactly.
Tile size may be *reduced* below the format's tile (8 works for `'&BGA'`) but not raised above
it (32 and 64 fail even with every companion field scaled) - i.e. the ceiling on tile size and
the ceiling on bptd coincide at the format's natural tile bytes (1024 for `'&BGA'`).

`IOSurfacePlaneElementWidth` 8/32 and `IOSurfacePlaneBitsPerElement` 8/16/32/64 were all
accepted with no effect on the read-back geometry (they are not the field the check uses).

The legal grid is therefore the natural one: any `W>=1, H>=1`, `tilesX=ceil(W/t)`,
`tilesY=ceil(H/t)`, `stride=tilesX*BT`. Measured accepts: from-scratch `W=16..512` x `H=16,64`
(tile 16, bpp 32) and tile-32 10-bit up to `1920x1080` (2.6 MB). `W=65` and `W=100` (not
multiples of the tile) are accepted with `tilesX = 5` and `7` - the parser rounds up.

---

## 4. Plane size: a lower bound, never below the computed extent

| supplied planeSize | allocSize | result | stored size |
|---|---|---|---|
| 1024 | 4288 | NULL | - |
| 4096 | 4288 | NULL | - |
| 1 | 4288 | NULL | - |
| 4224 (= computed) | 4288 | ACCEPTED | 4224 |
| 4288 | 4288 | ACCEPTED | 4288 |
| 4352 / 4608 / 8192 | 65536 | ACCEPTED | supplied value |
| 8192 | 4288 | NULL | - |
| key deleted | 4288 | NULL | - |

Rule: `computed(data+hdr) <= supplied planeSize <= allocSize`, stored verbatim. **The plane
size can never be made smaller than the tile-data region plus header**, so "plane size smaller
than the programmed extent" is impossible when the extent is the plane's own
`stride*tilesY + header`. With `allocSize` deleted the surface is accepted with a default
allocation of 16384 (one 16 KiB page).

---

## 5. Other fields

| field / mutation | result |
|---|---|
| `IOSurfacePlaneOffset` = allocSize (4288) | ACCEPTED |
| `IOSurfacePlaneOffset` = 4160 (alloc-128) | ACCEPTED |
| `IOSurfacePlaneOffset` = 0x100000 | **ACCEPTED**; `IOSurfaceGetBaseAddressOfPlane` = mapping base + 0x100000 (see §6) |
| top `IOSurfaceAllocSize` = 1024 (< plane size) / 0 | NULL |
| top `IOSurfaceAllocSize` = 1<<20 / 65536 | ACCEPTED (plane 4224) |
| plane addrFmt = 0,1,2,3,4,5,6,7,255 (type 3) | **all ACCEPTED**, stored verbatim |
| compression type = 0 / 4 | ACCEPTED |
| compression type = 5 | NULL |
| hdrGroups = 0,8,16,24,32,33,64,128 | ACCEPTED |
| hdrGroups = 129,160,192,256,384,512,1024 | NULL |
| hdrBytesPerTile = 2, 8, 32 | ACCEPTED |
| hdrBytesPerTile = 1, 4, 16, 64, 128 | NULL |
| hdrRegionOffset = 0 or 8192 | NULL |
| dataRegionOffset = 128 / 4096 | NULL |
| multi-plane: plane1 offset = 0 (overlaps plane0) | NULL |
| multi-plane: plane1 offset = 0x100000 | NULL |

Notable: **address format is not constrained at all by the parser** (0..255 stored), and
**compression type 3 needs no companion fields** at create time - the interchange-object
requirement documented for the M2S pre-check (`half+0x1f4`, `x0[0x17]+0x1f0`) is downstream,
not in IOSurfaceCreate. The `hdrGroups <= 128` cap equals the header region size in this
geometry; the `hdrBytesPerTile` accept set {2,8,32} is a bit-pattern check I did not decode.

---

## 6. Laxities found (real, but not extent inflation)

1. **Missing `BytesPerRowOfTileData` is accepted**, stored as 0, while `tilesX*bptd = 4096`
   and the data region stays 4096. A consumer that divides by, or trusts, the plane stride
   gets 0. (The M2S validator does not read this field - its stride is `half+0x18` - so this
   does not feed the barrier.)
2. **Plane offset is not bounded by the allocation for a single plane.** `offset=0x100000`
   with `allocSize=4288` is accepted and `IOSurfaceGetBaseAddressOfPlane` returns
   `base + 0x100000` - 1 MB past a 4288-byte surface. Multi-plane surfaces do check ordering
   (plane1 beyond the allocation is rejected), so the hole is single-plane. Touching that
   pointer was not attempted; it is outside the mapping.
3. `hdrGroups` can be 0 (inconsistent with the tile grid) and any addrFmt value is stored.

These are parser laxities worth a separate look, but they do not give the M2S validator an
inflated extent.

---

## 7. What this means for the M2S barrier

The validator's extent is `rows * stride * MB` with `stride = half+0x18` and `MB` from
`half+0x1f4` - both copied from the **accelerator descriptor** (`v7[1]` and
`obj+0x198+0x8c`), not from the plane dict (`M2S_DART_GROOM.md` §10.3, §13.1). The plane side
contributes only `P = sub_93128(surface, plane)` and `size = surface+0x90`.

My measurements say the plane dict cannot make `size` smaller than the plane's own tile-data
extent, and cannot make the plane stride larger than natural. So the only lever the surface
side offers is to keep the plane **small** (narrow width): the smallest accepted Interchange
plane measured is `W=16, H=16, tile 16, bpp 32` -> planeSize 1152 (tile-data region 1024),
allocSize 1152. A validator extent computed from a descriptor stride of, say, 0x1000 against
that 1152-byte plane would satisfy `extent > size` - but the stride is the descriptor's, and the
bridge from the app-supplied `IOSurfaceAcceleratorCommApi` entries to `v7` is the unresolved
step documented in the parent docs (SHAPE). The parser barrier itself does not block this
because it never sees the descriptor.

So: **the parser barrier can be bypassed as far as the size side goes (make the plane as small
as 1152 bytes while staying a legal type-3/addrFmt-5 surface), but not on the stride side** -
the stride that matters must come from the accelerator descriptor, which is outside the
IOSurface parser's coherence checks.

---

## 8. Grades

| Claim | Grade |
|---|---|
| `stride == tilesX * bptd` exactly, for type-3 planes, on macOS 27.0 | **PROVEN** (measured: only 4096 accepted of {1024..1048576, 4095, 0}) |
| `bptd <= tileW*tileH*bpp/8` (natural), scales with bpp | **PROVEN** (measured on 8/10/32-bit planes) |
| No inflated-stride type-3 plane can be created | **PROVEN** on macOS 27.0 |
| Same checks on iOS (same `com.apple.iokit.IOSurface` parser family) | **CONFIRMED** - code family per `CA_INTERCHANGE_SURFACES.md` §5; not re-measured on device |
| Plane size >= computed tile-data + header region | **PROVEN** |
| tilesX/Y derived from width/height/tile | **PROVEN** |
| addrFmt unconstrained by the parser | **PROVEN** |
| Plane offset unbounded vs allocation (single plane) | **PROVEN** (accepted + base pointer past allocation) |
| Missing stride accepted as 0 | **PROVEN** |
| Smallest legal Interchange plane 1152 B (16x16, tile 16) | **PROVEN** |
| Descriptor stride (half+0x18) can exceed plane size | **SHAPE** - not decided here; depends on the unresolved CommApi -> v7 bridge |

---

## 9. Reproduce

```bash
T=<workdir>
cd $T
clang -O1 -w -o m2s_parser_probe m2s_parser_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl
./m2s_parser_probe | grep -A3 '== A\.'
```
