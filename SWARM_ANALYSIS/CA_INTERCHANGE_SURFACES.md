# CA_INTERCHANGE_SURFACES - does QuartzCore/CA itself create Interchange (type 3 / address format 5) IOSurfaces in the HDR tonemap path?

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim carries an
> address or a command receipt; re-verify before trusting. Static analysis only - nothing was
> run on a device.

**Question (parent session).** In the HDR tonemap path
(`CA::HDRProcessorInternal::tonemap_surface_internal` -> `IOSurfaceAcceleratorTransformSurface`
-> M2Scaler sel 1 -> `validateCompressedTileBuffers`), does QuartzCore/CoreAnimation itself
create the Interchange-compressed IOSurface (plane compression type 3, address format 5), so
that the M2Scaler validator runs on a CA-owned surface without the app creating one? And if so,
can the app's source surface or the RPU still steer the extent compare?

**Binaries (iOS 27.0 RC 24A435 unless noted):**

| Tag | Path |
|---|---|
| QC-270 | `.../T/opencode/qc_ext/QuartzCore` (Mach-O arm64e, base `0x1843e7000`, binary_id `23d734e1...5977a3e`) |
| IOSAcc-270 | `IOSurfaceAccelerator.framework/IOSurfaceAccelerator`, dyld cache image 2974, base `0x286c30000`, binary_id `f4a7cf45...1871f859` |
| Kernel-270 | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` (fileset; M2Scaler kext ordinal 101) |
| Cache | `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*` |

Tools: `zword` 0.2.3, own store at `.../T/opencode/zword_ca_int` (store paths must be
user-private; a store under `~/.cache` is refused by the macOS path-trust check).

Grades: **PROVEN** = instruction-level receipt for the exact edge; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Verdict

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Does CA create Interchange surfaces? | **YES (static).** `CA::SurfaceUtil::create_universal_plane_dict` builds a 20-key plane dictionary containing **`IOSurfaceAddressFormat = 5`** and **`IOSurfacePlaneCompressionType = 3`** (when its footprint argument is 0, else 4), plus the full tiled geometry. `CA::SurfaceUtil::CAIOSurfaceCreate` hands it to **`IOSurfaceCreate`**. | **PROVEN** (keys + values) |
| 2 | Is that the HDR destination surface? | **YES.** `create_surface_with_forward_dm` -> `CA::Render::create_iosurface_with_pixel_format` (`0x184539488`) -> `CA::SurfaceUtil::CAIOSurfaceCreate` (`0x18453960c`) -> `IOSurfaceCreate`; the returned surface is passed to `tonemap_surface_internal` and used as the accelerator **destination** (`x2`/`x24`). | **PROVEN** (call path, inherited + re-read) |
| 3 | Does the HDR path request compression? | For a typical source fourcc the texture flags contain bit 1 (`v1 = 2`), and `create_iosurface_with_pixel_format` then calls `fourcc_compressed_of_type(..., type, ...)` with type 3 when `CADeviceUseCompression()` and `CADeviceSupportsUniversalCompression()`. Those are runtime capability bytes, not statically decidable. | **CONFIRMED** (code), runtime **UNKNOWN** |
| 4 | Do IOMFBDisplay / CA::IOSAManager create the surface? | **NO.** `CA::IOSAManager::create_new_iosa_manager` only creates an `IOSurfaceAccelerator` client (`IOSurfaceAcceleratorCreate`); the `CA::WindowServer::IOMFBDisplay` methods are display timing/chromaticity/preset code. Neither is the HDR tonemap output allocation. | **PROVEN** (decompiled) |
| 5 | Can the RPU steer the plane type / extent? | **NO** for plane metadata (post-creation attachment never re-enters the plane parser). | **REFUTED** (inherited, re-checked) |
| 6 | Can the app's source surface steer the extent compare? | Each validator invocation uses **its own side's** half: stride `half+0x18`, size accessor on `half+0x90`'s IOSurface. The userspace framework fills source fields from the source surface and destination fields from the destination surface (`req+0x00/+0x48/+0x4c` vs `+0x04/+0x70/+0x74`); no cross-side bytes-per-row copy exists. The one coupling is that CA derives the destination dimensions from the source dimensions - but CA allocates the destination from those same numbers. | **CONFIRMED** (per-side), cross-steer **REFUTED** |
| 7 | Must the app create the Interchange surface itself? | For the **source** side, yes (or obtain a CA-created source). The kernel parser accepts compression type 3 (dispatch 0..4) with no entitlement gate, but enforces tile/region coherence. | **CONFIRMED** (parser) |
| 8 | Why did the device reject every rung? | Not determinable from static data alone; the parser has no gate that rejects type 3 by itself. The rejection is one of the coherence checks listed in §5 (and/or the M2 pre-check's interchange-object requirement). No device log is in the repo to pin which rung/check. | **OPEN** |
| 9 | End-to-end reachability of the OOB write | Entering the type-3 body is plausible. The OOB needs the tiled extent **>** plane size (`v42*v32*local_70 > v31`). For a normally allocated CA surface extent <= size, so 27.0's inverted check returns `0xe00002d1` and writes nothing. No static proof that the app can make a CA-owned destination over-allocate its extent. | **SHAPE** |

**CA-CREATES-INTERCHANGE: YES (static code fact; runtime depends on the universal-compression
capability bytes).**

Short version: CA's own surface factory does build exactly the plane metadata the validator
selects on (type 3 + address format 5), and the HDR tonemap output is such a surface, so the
validator can run on a CA-owned surface. But the validator compares each side against its
own stride and size, and a correctly sized CA surface makes the inverted 27.0 check *fail*
(no OOB). The remaining gap is making the tiled write extent exceed the plane size, which is
not shown statically.

---

## 1. HDR destination surface creation (QC-270)

`CA::HDRProcessorInternal::create_surface_with_forward_dm` (`0x1845ef74c`) computes the
output dimensions from the incoming content surface and then:

```
0x1845efd04  ...  v48 = *(u32*)(sp-0x1ac)                  ; source-derived width/format word
0x1845efdxx  v49 = *(u32*)(sp-0x2e0) >> 0x18                ; source pixel-format high byte
             v50 = 0x2d->0, 0x7c->2, 0x2f->1, else 0xffffffff
             v51 = (*(u32*)(sp-0x1ac) != 0x70343434) ? v50 : 0xffffffff
             v1  = (v51 > 2) ? 2 : table[v51]               ; table @0x184807820 = {0x40,0x80,0x100}
0x1845efd??  v52 = (u32)v1 | ((g_fffffc020 >> 9) & 4)
0x1845efdb8  v53 = CA::Render::create_iosurface_with_pixel_format(v48, *(u32*)(sp-0x1b8),
                                                                 *(u32*)(sp-0x1c0), v52,
                                                                 *(u64*)(sp-0x2c8), &g_1e901a5e0)
0x1845efeb8  (second call for the accelerator-switching variant, same v52)
...
0x1845ef??   v87 = CA::HDRProcessorInternal::tonemap_surface_internal(x0, v53, *(u64*)(sp-0x1a8), ...)
```

For a typical fourcc `v51 = 0xffffffff`, so `v1 = 2` and **bit 1** of the texture flags is set.
`v53` is the surface handed to tonemap; in `tonemap_surface_internal` it becomes `x2`/`x24`,
the accelerator destination (see `HDR_TO_M2S_PATH.md` §1 and §5).

### `create_iosurface_with_pixel_format` (`0x184539488`)

```
0x1845395xx  v14 = CADeviceUseCompression(0)
             if (((x3 >> 1) & 1) == 0 || (u32)v14 == 0) {           ; not the compressed case
                 ... lossy branch ...
             } else {
                 v18 = CADeviceSupportsUniversalCompression(v14) == 0 ? 2 : 3;
                 v17 = 0;
                 v6  = CA::Render::fourcc_compressed_of_type(x0, v18, v17);
             }
             v11 = CA::SurfaceUtil::CAIOSurfaceCreate(x1, x2, v6, v4, ..., sp-0x90)
```

So when compression is requested and supported, `v6` is a compressed fourcc made for
compression type 3 (Interchange) or 2, and it is passed to `CAIOSurfaceCreate`.

### `CA::SurfaceUtil::CAIOSurfaceCreate` (`0x18453960c`)

```
0x18453960c  v2 = CADeviceSupportsUniversalCompression(...)     ; stored on stack
             ... per-format switch ...
             (v2 != 0) -> create_universal_plane_dict(...)       ; universal plane dicts
             (v2 == 0) -> create_plane_dict(...)                 ; legacy
             ...
0x18453c...  CA_CFDictionarySetInt(dict, kIOSurfaceWidth,  ...)
             ...
             v111 = sub_188150710(dict)                          ; = IOSurface!_IOSurfaceCreate
             sub_188141450(dict)
```

`0x188150710` resolves in the dyld cache to **`IOSurface!_IOSurfaceCreate`**
(`zword dyld-cache <cache> resolve --address 0x188150710`). The dictionary carries the plane
array under `IOSurfacePlaneInfo`.

## 2. What the plane dictionary contains (PROVEN key/value mapping)

`CA::SurfaceUtil::create_universal_plane_dict` (`0x18453e2f0`) builds 20 key/value pairs and
calls `CFDictionaryCreate` (`0x188140e00`) with `CFNumberCreate` (`0x188141180`, type `0xe` =
`kCFNumberSInt64Type`). The key slots were resolved through the dyld cache GOT entries
(`resolve_keys2.py`, three hops per slot: slot -> GOT -> CFString -> cstring):

| # | Key (resolved CFString) | Value expression | Meaning |
|---|---|---|---|
| 1 | **IOSurfaceAddressFormat** | `5` | **Interchange-tiled address format** |
| 2 | **IOSurfacePlaneCompressionType** | `x0 == 0 ? 3 : 4` | **3 = Interchange** (4 = lossy) |
| 3 | IOSurfacePlaneOffset | `*x5` | running plane offset |
| 4 | IOSurfacePlaneSize | `v19` (aligned) | plane allocation size |
| 5 | IOSurfacePlaneBytesPerCompressedTileHeader | `x1 ? 0x20 : 8` | tile header bytes |
| 6 | IOSurfacePlaneBytesPerElement | `v8` | bytes per element |
| 7 | IOSurfacePlaneBytesPerRow | `v8` | row bytes |
| 8 | IOSurfacePlaneBytesPerTileData | `v9 = v8 * v6` | tile-data row |
| 9 | IOSurfacePlaneBytesPerRowOfTileData | `v9` | tile-data row |
| 10 | IOSurfacePlaneCompressedTileDataRegionOffset | `v1` | data region |
| 11 | IOSurfacePlaneCompressedTileHeaderRegionOffset | `v1 + v10` | header region |
| 12 | IOSurfacePlaneCompressedTileHeight | `v4 = x1 ? 0x20 : 0x10` | tile height |
| 13 | IOSurfacePlaneCompressedTileWidth | `v4` | tile width |
| 14 | IOSurfacePlaneElementWidth | `v4` | element width |
| 15 | IOSurfacePlaneElementHeight | `v4` | element height |
| 16 | IOSurfacePlaneWidth | `x2` | plane width |
| 17 | IOSurfacePlaneHeight | `x3` | plane height |
| 18 | IOSurfacePlaneWidthInCompressedTiles | `v6 = align(x2) >> (x1?5:4)` | tiles X |
| 19 | IOSurfacePlaneHeightInCompressedTiles | `v7 = align(x3) >> (x1?5:4)` | tiles Y |
| 20 | IOSurfacePlaneCompressionFootprint | `x0` | footprint |

Consequences:

- The two keys the M2Scaler validator selects on are set explicitly: **address format 5**
  and **compression type 3** (footprint 0). For footprint != 0 the type is 4
  (InterchangeLossy), which the validator's `== 3` test does **not** select.
- The dictionary sets the *top-level* `IOSurfaceAddressFormat`, not the per-plane
  `IOSurfacePlaneAddressFormat` (the p0c PoC ladder adds that separately). It also does not
  set the per-slice region keys (`IOSurfacePlaneHeaderRegionBytesPerSlice`,
  `IOSurfacePlaneDataRegionBytesPerSlice`) - the parser may derive those from the tile
  counts / region offsets.
- Whether a given `CAIOSurfaceCreate` call takes this universal branch is gated only by
  `CADeviceSupportsUniversalCompression` in the code (the three `if (v2 == 0)` fallbacks),
  not by a per-surface "is compressed" test visible at the dict-building site. The
  compression type in the dict is driven by the *footprint* argument (from the fourcc high
  byte), not by the texture-flag compression bit.

## 3. IOMFBDisplay and CA::IOSAManager

- `CA::IOSAManager::create_new_iosa_manager` (`0x1845f22f4`) allocates a 0x20-byte manager,
  builds an options dictionary (`g_1e01309b8`, `g_1e0130950`, timeout `0x30d40`) and calls
  `IOSurfaceAcceleratorCreate` (`0x188150690`). **It creates no IOSurface.**
- The HDR output surface in §1 is created by `create_iosurface_with_pixel_format`, not by an
  `IOMFBDisplay` method. The `CA::WindowServer::IOMFBDisplay` functions found by name
  (`add_timing`, `can_update`, `set_preset`, `update_chromaticity`, `begin_update`, ...) are
  display-server timing/color code. They are not on the tonemap call path proved in
  `HDR_TO_M2S_PATH.md` §1.

So the surface-creation site that matters for the HDR tonemap request is the
`CA::Render::create_iosurface_with_pixel_format` -> `CAIOSurfaceCreate` path.

## 4. Which side the validator checks, and what steers the extent compare

From `M2S_VALIDATOR_CONDITIONS` (FINDINGS_03, re-verified addresses):

- `validateCompressedTileBuffers` (slot 18, `0xfffffff009090ec8`) is called **once per side**:
  selector `1` = SOURCE (`DS_Source`), selector `0` = DESTINATION (`DS_Destination`).
  The source side is never skipped; the destination side is skipped only when request `+0x08`
  bit `0x2b` sets `ctx+0xcfc` (`0xfffffff0090ec2d0`).
- Inside, `v17 = sub_fffffff00914d764(ctx, side)` is the side half
  (`ctx + (side==1 ? 0x490 : 0x750)`); `v17[0x12]` = `half+0x90` is **that side's IOSurface**.
- The final compare (`0xfffffff009090ec8`, line 232):

```
v42 = ceil(local_88 + local_7c - 1, local_88)     ; macroblock rows from plane geometry
v32 = *(u32*)(v17 + 0x18)                          ; STRIDE, this side's half
v31 = sub_fffffff0091930b8(v17[0x12])              ; SIZE accessor on this side's IOSurface
if (v42 * v32 * local_70 < v31) -> 0xe00002d1      ; INVERTED: errors when extent < size
```

`v32` is loaded from the same half as the surface (`v17`), and `v31` is an accessor on that
half's IOSurface. Neither is read from the other side.

### Userspace request construction (IOSAcc-270)

`prepareTransformBuffersAndOptions` (`0x286c308e4`), x0 = source IOSurface, x1 = destination:

```
x4+0x00 = surfaceID(x0)            ; source id
x4+0x04 = surfaceID(x1)            ; destination id
x4+0x48 = accessor(x0)             ; source
x4+0x4c = accessor(x0)             ; source
x4+0x70 = accessor(x1)             ; destination
x4+0x74 = accessor(x1)             ; destination
```

The per-side fields are filled from the matching surface only. There is no copy of the
source's bytes-per-row into the destination fields (or vice versa) in this function.

### CA-level coupling

The destination dimensions are derived from the source dimensions in
`create_surface_with_forward_dm` (§1: `v48`, `sp-0x1b8`, `sp-0x1c0` all come from the source
descriptor). So an app-chosen source width/height reaches the CA destination's geometry. But
`create_universal_plane_dict` computes the destination plane size, stride, tile counts and
allocation from those same numbers, so this does not by itself produce `extent > size`.

### RPU

The Dolby-Vision RPU is an IOSurface attachment (`kHDRProcessingDolbyVisionRPUDataKey`) read
with `IOSurfaceCopyAllValues` + `CFDictionaryGetValue` and passed to
`CMGetDMVersionLevelFromRPU`. Plane compression type / address format are plane-dictionary
properties consumed at surface creation; the attachment path never re-parses them. Even the
stack-corruption primitive that can rewrite the saved source pointer does not change the
plane metadata of the surface the kernel looks up by ID. **RPU cannot steer this compare.**

## 5. App-created Interchange surface and the kernel parser

In the IOSurface kext parser `0xfffffff00a354234`:

- `IOSurfacePlaneCompressionType` is read at `0xfffffff007a10568` and dispatched:
  `<=1` (0/1), `2`, `3`, `4` are all accepted (`parser270.txt` lines 1258-1294). There is no
  entitlement check on the key. Type 3 sets the "interchange" flags (`v22 = 1`).
- The value is stored at plane entry `+0x20` (`0xfffffff00a3549xx`, `*(u8*)(v348+0x20) = v28`).
- `IOSurfaceAddressFormat` is read at `0xfffffff007a1071f` and stored at plane entry `+0x36`.

The parser then enforces coherence on the compressed plane (PoC `poc_m2s_tile.m` comment list,
matching the parser's checks): non-zero power-of-two tile width/height `< 0x400`,
`BytesPerRowOfTileData >= WidthInCompressedTiles * BytesPerTileData`, header group row covering
the tile rows, header/data region offsets and per-slice region sizes consistent with the tile
grid, and plane offset+size inside the allocation. A type-3 plane with missing/inconsistent
companion fields is dropped (the surface create fails).

Before the validator, the M2Scaler pre-check `0xfffffff0090a52e4` adds:

- `half+0x1f4[i]` must be `0` or `5` (`0xe00002c7` otherwise);
- address format 5 + compression type 3 requires the **interchange object**
  `x0[0x17]+0x1f0 != 0` and its `+0x1f1/+0x1f2` fields non-zero, else `0xe00002c7`.

The device run created type-3 surfaces with address format 5 and 3 and all rungs were
rejected. Static analysis cannot say which check fired without the device log; what it can
say is that the parser has **no gate that rejects type 3 as such** - the rejection is a
coherence/interchange-object condition, not an entitlement. (The PoC ladder's own comments
already note that the first device run failed earlier, with `0xe00002f0`, on surface
registration, which is a different stage.)

## 6. Reachability of the OOB

For the CA-owned destination:

1. It can be Interchange (type 3) with address format 5 (§2), so the validator's type-3 body
   can run on it - provided the destination side is not skipped (`req+8` bit `0x2b`) and the
   pre-check's interchange object exists.
2. The body's final check is `extent < size -> error`. For a normal CA allocation
   `extent <= size`, so 27.0 returns `0xe00002d1` (failure, no MSR programming of an
   oversized extent). That is a functional failure, not a memory-safety bug.
3. The OOB direction is `extent > size`. This requires a surface whose programmed tiled
   write extent exceeds its plane allocation. No static evidence shows CA produces that from
   source-controlled dimensions; the tile math and the allocation both come from the same
   `create_universal_plane_dict` inputs.

For the app-owned source: the app controls both stride and plane size, so an inconsistent
pair could satisfy `extent > size` - but creating a type-3 surface on the device was rejected
(§5), and the pre-check's interchange object is an additional gate.

Hence **SHAPE**: the validator can run on CA-created Interchange surfaces, but the
over-extent condition that turns the inverted check into an OOB write is not established.

## 7. Reproduce

```bash
S=<workdir>/zword_ca_int
QC=<workdir>/qc_ext/QuartzCore
KC="<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5"
ID=23d734e1de1a748adeb10f07bd909a3d08a3a6fb33f46e9007138693b5977a3e

# HDR dest creation and flags
zword decompile --store $S $QC 0x1845ef74c --text
# plane dictionary builder (20 keys)
zword decompile --store $S $QC 0x18453e2f0 --text
# CAIOSurfaceCreate -> IOSurfaceCreate
zword decompile --store $S $QC 0x18453960c --text
# validator (27.0)
zword decompile --store $S "$KC" --kext com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff009090ec8 --text
# pre-check
zword decompile --store $S "$KC" --kext com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090a52e4 --text
# IOSurface plane parser
zword decompile --store $S "$KC" --kext com.apple.iokit.IOSurface 0xfffffff00a354234 --text
```

Key resolution helper: `.../ca_out/resolve_keys2.py` (three-hop slot -> GOT -> CFString ->
cstring through the dyld cache).

## 8. Open items

1. **Runtime capability bytes** (`CADeviceUseCompression`, `CADeviceSupportsUniversalCompression`)
   decide whether the HDR destination is actually type 3. A device breakpoint on the plane
   dict / `validateCompressedTileBuffers` with a type-3 dest would settle it.
2. **Destination skip flag**: whether CA's tonemap request sets `+0x08` bit `0x2b`. If it does,
   the CA destination is never validated and item 1 is moot for reachability.
3. **Exact device rejection** for the app-created type-3 surface: needs the rung log from the
   PoC (which rung was the last success) to name the parser check.
4. **Extent > size construction**: the tile math helpers (`0xfffffff00905e8xx`) and the origin
   of `half+0x18` were not fully reversed; a proof would need to show the stride/height used by
   the validator can exceed the allocation CA (or the app) made.

---

## 9. Follow-up - the decisive arithmetic: can a NORMAL surface make extent > plane size?

This section re-derives the two formulas with zword on the same 27.0 binaries. The plane-size
side is recovered exactly; the validator side is recovered as an expression, but two of its
inputs (the format-table value and the stride's origin) are IOSurface accessors whose semantic
names could not be pinned, so the numeric inequality is not decided. Grades at the end.

### 9.1 Plane size and stride in `create_universal_plane_dict` (`0x18453e2f0`) - PROVEN

Let:

```
t     = x1 ? 0x20 : 0x10        ; compressed tile width = height (32 or 16)
s     = x1 ? 5 : 4              ; log2(t)
W     = x2                     ; plane width
H     = x3                     ; plane height
bpp   = x4                     ; bits per pixel-ish value from the format case
```

Then the exact stores (matching the key table of §2) are:

```
tilesX      = ceil(W / t) = ((t-1 + W) & ~(t-1)) >> s       ; IOSurfacePlaneWidthInCompressedTiles
tilesY      = ceil(H / t) = ((t-1 + H) & ~(t-1)) >> s       ; IOSurfacePlaneHeightInCompressedTiles
BT          = ((bpp << (x1 ? 10 : 8)) >> 3) & 0x1fffffe0    ; IOSurfacePlaneBytesPerRow
                                                          ;   = IOSurfacePlaneBytesPerTileData
bprTD       = BT * tilesX                                  ; IOSurfacePlaneBytesPerRowOfTileData
dataRegion  = align128(bprTD * tilesY)                     ; tile-data region bytes
hdrRegion   = align128((1 << k1) << k2 << (x1 ? 5 : 3))    ; from sub_188146020 (format helper)
planeSize   = align( dataRegion + hdrRegion + align,
                     CADeviceNeeds2kPlaneAlignment ? 0x800 : 0x80 )   ; IOSurfacePlaneSize
```

`BT` is `t*t*bpp/8` for the tile (e.g. `t=32, bpp=10` -> `32*32*10/8 = 1280`; `t=16, bpp=20` ->
`16*16*20/8 = 640`). So `dataRegion` is the full tile grid in bytes and `planeSize` is
`dataRegion + header + padding`.

Important correction to §0/§2: `create_universal_plane_dict` is **not** reached for every
pixel format. In the CAIOSurfaceCreate switch, `'ARGB'` (`0x42475241`), `'420f'`/`'420v'`
(`0x34323066/76`) and `'RGhA'` (`0x52476841`) go through the legacy `create_plane_dict` path
(e.g. `ca_surf_create.txt` lines 1420, 1565, 1691), while the universal dict is used by a
narrower set of (mostly compressed / 10-bit) fourccs. The switch runs on the fourcc after
`fourcc_compressed_of_type`, so the uncompressed-format cases do not settle the compressed
case; but "CA always creates Interchange planes" is too strong. It is format-dependent.

### 9.2 Validator extent expression (`0xfffffff009090ec8`) - expression PROVEN, inputs UNKNOWN

```
v21        = (h+0x1f4[plane] == 1)                     ; address-format-array entry == 1
MB, f      = sub_905e8c0(v21): 16 or 32               ; both outputs = MB
B          = sub_905e8b8(half+0x10, plane, 0, v21)    ; jump-table on half+0x10, 0x42 cases
P          = sub_93128(surface, plane)                ; local_7c, IOSurface accessor
rows       = ceil((B + P - 1) / B)                    ; v42
extent     = rows * stride * MB                        ; stride = half+0x18, f = MB
size       = *(u64*)(surface + 0x90)                   ; sub_9310b8 = x0[0x12]
error iff extent < size                               ; INVERTED on 27.0/27.2
OOB accepted iff extent > size
```

Receipts: `sub_fffffff00905e8c0` is literally `*x1 = *x2 = (x0 ? 0x20 : 0x10)`;
`sub_fffffff00905e8f8` is `(x4*x3) << (x0 ? 5 : 3)`; `sub_fffffff00a3584c8` is `return x0[0x12]`.

`v32 = half+0x18` is in the same per-side half as the surface (`v17[0x12] = half+0x90`), and
`size` is an accessor on that same surface. The per-side structure proven in §4 stands.

### 9.3 Rounding: where an odd dimension could matter

Both sides round H **up** to a whole tile/macroblock: `tilesY = ceil(H/t)` and
`rows ~ ceil(H/MB)`. If the allocation's tile-data region is exactly `BT*tilesX*tilesY` and the
validator's stride is `BT`, then

```
extent / dataRegion = MB / tilesX
```

so the extent exceeds the tile-data region when `tilesX < MB` (width < MB*t = 256 px for
16x16/16, 512 px for 32x32/32), **independently of height parity**. The header region and the
128-byte/2 KiB alignment add slack, so the true threshold is somewhat below that width. Odd
heights do not create a new term: both formulas already round H to the same tile grid.

This is the only structural mechanism found that can make a normal, consistently allocated
surface over-run. It predicts over-run for *narrow* planes, not for ordinary HDR frame sizes
(>= 640 px wide). It is conditional on three unproven equalities: `stride == BT`,
`rows == tilesY`, and `f == MB`.

### 9.4 Result of the numeric search

- No legal dimension pair with `extent > planeSize` was **proven**. The smallest *candidate*
  under the assumptions of §9.3 is a plane just under `MB*t` wide (e.g. width `240`, tile 16,
  MB 16, any height), with the OOB magnitude growing as `MB/tilesX - 1` times the tile-data
  region - but this is a conditional derivation, not a measured or instruction-proven trigger.
- A proof of `extent <= size` for all legal inputs was **not** obtained either: the format
  jump table (`sub_905e8b8`) and the origin of `half+0x18` remain unresolved, so the
  assumptions cannot be discharged.
- Cross-check against shipping behavior: 27.2 shipped with HDR working and the inverted
  check. That implies ordinary HDR surfaces do **not** satisfy `extent > size` (otherwise every
  HDR playback would over-run). So whatever the exact constants are, the normal path sits on
  the `extent <= size` side - which on 27.0 means the validator returns `0xe00002d1` for those
  surfaces rather than programming an over-extent. This supports "no normal-HDR OOB", but it is
  an inference from product behavior, not a static proof.

### 9.5 Grade

| Claim | Grade |
|---|---|
| Plane size/stride formula in `create_universal_plane_dict` (§9.1) | **PROVEN** |
| Validator extent expression and inverted direction (§9.2) | **PROVEN** |
| Universal plane dict is format-dependent, not universal | **CONFIRMED** |
| Each side uses its own half's stride and surface size | **CONFIRMED** |
| Odd height / non-multiple-of-16 inverts the check on a normal surface | **SHAPE** - the rounding term exists, but the numeric inequality is not decided |
| Smallest trigger dimension pair | **UNKNOWN** - no proven pair; conditional candidate ~`W < MB*t` (240 px for 16x16/16) |
| `extent <= size` for all legal inputs (no OOB) | **NOT PROVEN** |

Bottom line: the arithmetic is *not* decided. The plane side is exact; the validator side is
symbolic with two unmapped accessors. The structural evidence points to the over-run being a
narrow-plane / crafted-geometry condition rather than something an ordinary HDR frame triggers,
but I cannot prove it, and the smallest trigger cannot be named without resolving
`sub_905e8b8` and `half+0x18`.

---

## 10. Follow-up 2 - resolving the inputs and attempting the numeric decision

### 10.1 IOSurface plane-entry layout (PROVEN, parser `0xfffffff00a354234`)

The plane-info array is at `surface+0x308`, element stride `0x3c`, count `surface+0x310`.
Each entry (fields written by the parser, key names read from the kernel's own CFStrings):

| Off | Type | Key |
|---|---|---|
| +0x00 | u32 | IOSurfacePlaneCompressedTileWidth |
| +0x04 | u32 | IOSurfacePlaneCompressedTileHeight |
| +0x08 | u32 | IOSurfacePlaneCompressedTileHeaderRegionOffset |
| +0x0c | u32 | IOSurfacePlaneCompressedTileDataRegionOffset |
| +0x10 | u32 | IOSurfacePlaneBytesPerCompressedTileHeader |
| +0x14 | u32 | IOSurfacePlaneWidthInCompressedTiles |
| +0x18 | u32 | IOSurfacePlaneHeightInCompressedTiles |
| +0x1c | u32 | IOSurfacePlaneBytesPerRowOfCompressedTileHeaderGroups |
| +0x20 | u8 | IOSurfacePlaneCompressionType |
| +0x21 | u8 | (derived; header-group exponent) |
| +0x22 | u8 | (HTPC/footprint shift) |
| +0x24 | u16 | IOSurfacePlaneHorizontalPixelOffsetWithinCompressedTileArray |
| +0x26 | u16 | IOSurfacePlaneVerticalPixelOffsetWithinCompressedTileArray |
| +0x28 | u8 | IOSurfacePlaneCompressionFootprint |
| +0x2c | u32 | IOSurfacePlaneBytesPerTileData |
| +0x30 | u32 | IOSurfacePlaneBytesPerRowOfTileData |
| +0x34 | u32 | (plane header field) |
| +0x36 | u8 | IOSurfaceAddressFormat |
| +0x38 | u32 | (plane header field) |

### 10.2 Format jump table `sub_905e8b8` (emulated values)

`zword emulate` was run for every index `0..0x41` with `x1=x2=1`. The results are in
`{0x80, 0x100, 0x180, 0x200, 0x280, 0x300, 0x380, 0x1000000012}` - i.e. the function is not a
plain constant table; it is a per-index computation that also depends on `x1`/`x2` (running it
with `x1=x2=0` gives `{0x100, 0x200, 0x400, 0x800}` for the first indices). It behaves like a
per-format geometry helper, but its exact semantics (bytes per pixel? bytes per row? element
size?) are still not pinned, because the index `half+0x10` is not identified with a documented
surface field.

### 10.3 What remains unresolved

| Unknown | Status |
|---|---|
| `half+0x18` (stride) writer | **UNRESOLVED.** It is a field of the per-side half, written outside the validator; no writer was located. |
| `B = sub_905e8b8(half+0x10)` | **PARTIAL.** Jump-table values emulated (§10.2), index semantics unknown. |
| `P = sub_93128(surface, plane)` | **PARTIAL.** Reads fields of the `+0x180`/`+0x58` descriptor family (`+0x8/+0x34/+0x35/+0x72/+0x73`), not the `+0x308` plane array. Name unknown. |
| `MB` at runtime | **UNRESOLVED.** `MB = addressFormat[i]==1 ? 16 : 32`; depends on the live address-format array. |
| Universal-plane fourcc set | **PARTIAL.** Universal dicts are reached from compressed-fourcc cases; uncompressed `'420f'/'420v'/'ARGB'/'RGhA'/'l10r'` take the legacy `create_plane_dict` path. |

### 10.4 Numeric search result

No numeric search could be *decided*: `extent` depends on three unresolved inputs (`stride`,
`B`/`P`, `MB`), and any grid run over assumed values would only restate the assumptions. So:

- **No inverting pair (`extent > planeSize`) is proven.**
- **No proof that `extent <= planeSize` for all legal inputs is obtained either.**
- Under the one structural observation that survives (§9.3), the over-run term is
  `MB / tilesX`-like, i.e. it grows only for very narrow planes - not for ordinary HDR frame
  dimensions. Product evidence (27.2 shipped with HDR working and the inverted check) also
  implies ordinary HDR surfaces do not over-run.
- The smallest trigger is therefore **UNKNOWN**; the conditional candidate remains a plane
  narrower than `MB * tile` (e.g. < 256 px for 16x16/16), which is not normal HDR content.

### 10.5 Grade

| Claim | Grade |
|---|---|
| Plane-entry layout and plane-size formula | **PROVEN** |
| Validator extent expression and inverted direction | **PROVEN** |
| Inverting pair exists for a normal HDR surface | **SHAPE** (not established) |
| No OOB on CA-owned surfaces for all legal inputs | **NOT PROVEN** |
| Overall M2S OOB reachability | **SHAPE** |

Closing the path as unreachable would be dishonest with the current evidence; so would claiming
a trigger. What is needed to decide it is a single dynamic receipt (breakpoint on
`0xfffffff009090ec8` with a real CA-created HDR destination and the values of `half+0x18`,
`half+0x10`, the plane entry and `surface+0x90`), or an emulation fed with a real captured
`TransformSurfaceData` and IOSurface pair.

---

## 11. Follow-up 3 - emulating the validator

The M2Scaler validator was run in zword's emulator (`emulate` / MCP `emulate_function`) on the
27.0 M2Scaler kext (binary_id `48a0362e...d8716`) at `0xfffffff009090ec8`.

### 11.1 First attempt, zeroed object graph

With two zeroed buffers as `x0` and `x2`:

```
stop: memory_fault at 0xfffffff009090f2c
      0xfffffff009090f2c  ldrb w8, [x24, #0x1fd]     ; x24 = *(u8**)(x0+0x18) = 0
```

The validator dereferences `*(x0+0x18)` (the object whose `+0x1fd` byte gates the pre-loop).
With `max_depth 0` it instead stops at the first callee:
`call_depth_limit at 0xfffffff009090f00 -> 0xfffffff00914d764`.

### 11.2 Constructed input + stubbed IOSurface accessors

A driver (`.../ca_out/emu_validator.py`) builds the object graph in emulator memory
(`x0+0x18 -> v1`, context half at `ctx+0x490`, plane count 1, plane array entry, surface
buffer) and stubs the IOSurface accessor thunks that the single-kext view cannot resolve:
size, plane fields, compression type. The validator then runs to completion.

| Configuration | stride (`half+0x18`) | size stub | extent (from the executed arithmetic) | result |
|---|---|---|---|---|
| A | 0x100 | 0x1000 | 0x1000 | returns **0xe00002d1** (error path) |
| B | 0x1000 | 0x1000 | 0x10000 | returns **0** (accepted) |

Configuration B is the instruction-level receipt that the 27.0 inverted check **accepts**
`extent > size` and continues down the MSR-programming path (`b.lo` not taken). That is the
arithmetic direction already established in §9, now executed rather than hand-evaluated.

### 11.3 Why this does not decide the real-surface question

The accessor values in 11.2 are **stubs** chosen by the driver, not values read from an
IOSurface. In a single-kext fileset view the IOSurface kext is not mapped, so
`sub_9310b8/930f8/93128/9311f8/931208/932a8/932d8/931228` cannot be executed; feeding them
fixed returns means the sweep only restates the chosen inputs. The mapping from a CA-created
surface (plane entry fields, `surface+0x90`, `half+0x18`) to those returns - the actual
unknown - is not supplied by the emulator.

A sweep over the stub grid therefore finds "accepting" pairs only by construction (any pair
with `extent > size`, e.g. stride 0x1000 vs size 0x1000). No pair is tied to a legal CA
surface, and no smallest real trigger can be named.

### 11.4 Grade

| Claim | Grade |
|---|---|
| Emulator executes the validator and the inverted compare accepts `extent > size` | **PROVEN** (config B) |
| IOSurface accessor semantics / real surface mapping | **UNRESOLVED** |
| An inverting pair exists for a normal HDR surface | **SHAPE** (not established) |
| Overall M2S OOB reachability | **SHAPE** |

To turn this into a decision the emulation must be given the real accessor returns - either by
emulating a view that includes `com.apple.iokit.IOSurface`, or by capturing one real
`TransformSurfaceData`/IOSurface pair from the device and replaying it here.

---

## 12. Follow-up 4 - raising the emulation to the caller (`0xfffffff0090ec2d0`)

Goal: let real M2Scaler code compute the validator's arguments instead of stubbing them.

Driver: `.../ca_out/emu_caller.py`. It builds a minimal graph in emulator memory - `x0` client
buffer, `x1` object with `+0xf0 ->` a fake IosaTiledCompressedMem object whose `+0x90` is the
validator, `x3` context with a half at `+0x490` - and stubs only the gate and IOSurface
accessors (`sub_90efb10`, `sub_90cf908`, `sub_931408`, the plane getters).

### 12.1 Result: it does not reach the validator

What the executed code did:

- `sub_914d764(x3, 1)` -> `sub_90cf918` resolved the side half correctly (`half = x3 + 0x490`).
- the gate stub `0xfffffff0090efb10` was reached at `0xfffffff0090ec398`;
- then at the vtable dispatch:

```
0xfffffff0090ec468  ldr x8, [x16, #0x90]!
stop: memory_fault, address 0x90, "no region is mapped there"
```

`x16` is the PAC-authenticated vtable pointer. The emulator models the `autia`/`autib`
authentication, so a plain pointer written into the fake object does not survive it and
`x16` becomes 0. The dispatch is the same slot-18 call (`0x449f` diversity) documented in
`HDR_TO_M2S_PATH.md`.

### 12.2 What this means

- The full caller -> validator path **did not emulate**. It fails at the PAC-protected virtual
  dispatch, which needs a genuinely signed vtable pointer (a real kernel object), not a
  constructed one.
- Consequently the stride/P/B/MB sources were **not** resolved by real code. They remain the
  constructed half/plane values of §11.
- No real accepting pair was produced. The only accepting pair remains the stub-driven
  configuration B of §11.2, which is an arithmetic receipt, not a surface.

### 12.3 What would be needed

1. A view that includes both `AppleM2ScalerCSCDriver` and `com.apple.iokit.IOSurface` so the
   accessors execute (and a way to satisfy the PAC dispatch, e.g. the real signed object), or
2. one captured `TransformSurfaceData` + IOSurface pair from the device, replayed with the real
   plane entry and `surface+0x90`, which would make the extent/size values real.

### 12.4 Grade

| Claim | Grade |
|---|---|
| Caller resolves the side half correctly before dispatch | **PROVEN** (emulated `sub_90cf918`) |
| Full caller -> validator path emulates | **REFUTED** (fails at `0xfffffff0090ec468`, PAC vtable) |
| Stride/P/B/MB resolved from real code | **UNRESOLVED** |
| Real accepting pair / normal-HDR OOB | **SHAPE** (not established) |
| Overall M2S OOB reachability | **SHAPE** |

---

## 13. Follow-up 5 - static data flow of the validator's inputs

No emulator. Decompiled with zword on the 27.0 M2Scaler kext
(`0xfffffff009090ec8` validator, `0xfffffff0090ec2d0` side worker, `0xfffffff0090ea094`
outer walk, `0xfffffff0090b92ac` = `IosaFirmwareControlMSR29Rtk::vmethod_60`, plane parser
`0xfffffff00a354234`).

### 13.1 The side half and its fields

`sub_fffffff00914d764(ctx, side)` returns `ctx + (side == 1 ? 0x490 : 0x750)`. The validator
reads, from that half:

| Validator use | Half offset | Written by |
|---|---|---|
| plane count | +0x0c | request ingest |
| `B` lookup index | +0x10 | `vmethod_60` (see 13.2) |
| stride `v32` | +0x18 | `vmethod_60` (see 13.2) |
| IOSurface | +0x90 | request ingest (`req+0x50/0x58`) |
| address-format / MB selector | +0x1f4 | `vmethod_60` from `*(obj+0x198)+0x8c` |
| plane descriptor array | +0x200 | request ingest |

`vmethod_60` is `0xfffffff0090b92ac`. It writes the half (`v5`) with 16-byte stores taken
from `v7 = *(*(v4->field_0) + 0x18)`, where `v4` is an object obtained by a virtual call on
`x0[2]`. The mapping is `half[byte 0x10..0x1f] = v7[1]` and `half[byte 0x60..0x6f] = v7[6]`
(`v5` is a `uint32_t *`, so `v5+4` is byte 0x10 and `v5+0x18` is byte 0x60 - an earlier draft
misread the latter as half+0x18). Therefore:

```
half+0x10 (u64) = v7[1] high qword     ; B index
half+0x18 (u32) = low 32 bits of the high qword of v7[1]
half+0x1f4      = *(obj+0x198)+0x8c    ; address-format array (MB selector)
```

The values are **copied verbatim from a descriptor array owned by an accelerator object**;
the caller does no arithmetic on them. They are not read out of the destination IOSurface's
plane entry.

### 13.2 `P` and `B`

- `P = sub_fffffff009193128(surface, plane)` -> IOSurface kext `0xfffffff00a35ba6c`, which
  walks the `surface+0x180` descriptor array (stride `0x38`, plane-0 shortcut `surface+0x60`)
  and returns one of `+0x8 / +0x34 / +0x35 / +0x72 / +0x73`. This is a plane/row descriptor
  field, not a `+0x308` plane-info field.
- `B = sub_905e8b8(half+0x10, plane, 0, MB)`. Emulating the jump table (§10.2) gives
  `{0x80,0x100,0x180,0x200,0x280,0x300,0x380}` (and format-dependent values when `x1/x2`
  change), i.e. a per-format geometry constant, but the meaning of index `half+0x10` is still
  not identified with a documented field.
- `MB = (half+0x1f4[plane] == 1) ? 16 : 32` (`sub_905e8c0`). For an Interchange-tiled plane
  (address format 5) the entry is not 1, so `MB = 16` under that path; this is a static
  consequence of the selector, though the live array value is what decides.

### 13.3 The extent expression

```
rows   = ceil((B + P - 1) / B)        ; udiv at 0xfffffff0090910xx
extent = rows * stride * MB          ; mul x9, x19, x28 ; mul x9, x9, x10
size   = *(u64*)(surface + 0x90)      ; sub_fffffff00a3584c8 = return x0[0x12]
error iff extent < size              ; cmp x9, x25 ; b.lo  (27.0/27.2)
```

The 27.3 message names the operands: `stride %llu x %llu macroblock rows`, and "plane
tile-data size" for `size`.

### 13.4 Grid result

The grid cannot be computed faithfully: `extent` depends on `B`, `P`, `MB` and `stride`, and
`stride`/`B` come from a descriptor array whose contents are not resolved to surface
properties. Computing a grid over assumed values would only restate the assumptions.

- **No pair with `extent > planeSize` is proven.**
- **No proof of `extent <= planeSize` over the legal grid is obtained.**
- The plane side is exact (§9.1); the validator side still has unresolved inputs.

### 13.5 Grade

| Claim | Grade |
|---|---|
| Half fields are copied from the accelerator descriptor array, not computed from the destination plane | **PROVEN** (0xfffffff0090b92ac) |
| `P` reads the `surface+0x180` descriptor family | **PROVEN** (0xfffffff00a35ba6c) |
| `MB` selector is `half+0x1f4[plane] == 1` | **PROVEN** (`sub_905e8c0`) |
| `B` index meaning / descriptor array contents | **UNRESOLVED** |
| Inverting pair for a normal HDR surface | **SHAPE** |
| Overall M2S OOB reachability | **SHAPE** |

The static route is exhausted at the descriptor array: its producer (`v4->field_0`) is an
accelerator object reached through a PAC virtual call, and its contents are not tied to the
IOSurface plane entry in the code read. A captured `TransformSurfaceData` (or the framework's
descriptor dump) is needed to name the values.

---

## 14. Follow-up 6 - the PAC dispatch: signing is the wrong tool

### 14.1 Auth parameters at the dispatch (PROVEN, disassembly)

`0xfffffff0090ec450`:

```
0xfffffff0090ec450  ldr  x0,  [x21, #0xf0]        ; object
0xfffffff0090ec458  ldr  x16, [x0]                ; data pointer
0xfffffff0090ec45c  mov  x17, x0
0xfffffff0090ec460  movk x17, #0xcda1, lsl #48    ; key DA, address diversity over x0
0xfffffff0090ec464  autda x16, x17
0xfffffff0090ec468  ldr  x8, [x16, #0x90]!
0xfffffff0090ec474  movk x16, #0x449f, lsl #48    ; key IA, constant diversity 0x449f
0xfffffff0090ec478  blraa x8, x16
```

So the dispatch authenticates (1) the data pointer with `autda` (key **DA**, modifier
`x0 | 0xcda1<<48`, i.e. address-diversified), then (2) the slot value with `blraa`
(key **IA**, modifier `(x16+0x90) | 0x449f<<48`, constant diversity **0x449f**).

### 14.2 The earlier fault was not PAC

Re-running with the fake object's **qword 0** set to the vtable holder (`0x10025000`) and the
holder's `+0x90` set to the validator, using **plain unsigned pointers**, the dispatch
resolved and the emulator entered the real function:

```
IosaTiledCompressedMemMSR8::vmethod_18 -> 0xfffffff009090ec8   (emulated, depth 1)
```

The previous `ldr x8,[x16,#0x90]!` fault at address 0x90 happened because `x16 = autda(*(u64*)obj)`
and `*(u64*)obj` was zero - not because the PAC model rejected an unsigned pointer. The
emulator's auth is effectively a no-op for unsigned pointers.

### 14.3 Why a signing helper does not help

A later thunk in the same run (`sub_fffffff009193228`, the compression-type accessor) does:

```
0xfffffff009193228  adrp x17, 0xfffffff0080b0000
0xfffffff00919322c  add  x17, x17, #0x580
0xfffffff009193230  ldr  x16, [x17]
0xfffffff009193234  braa x16, x17
```

The slot `0xfffffff0080b0580` holds the **real signed** import pointer loaded by the emulator's
fixups. `braa` does not strip the signature in the emulator's model, so execution jumped to the
signed value:

```
memory_fault (execute) at 0x8011000003357584
```

i.e. a PAC-signed pointer with its signature bits intact. Producing an even "more valid"
signature with `paciza`/`ptrauth_sign_unauthenticated` cannot fix this: the emulator does not
remove signature bits at all, so any signed pointer jumps to a bogus address. What the
emulator needs is an **unsigned** slot value (patch `0xfffffff0080b0580` to a stub/gadget), not
a signed one. No arm64e signing helper was therefore built.

### 14.4 Where it stands

- The caller -> validator dispatch **does emulate** with a correct object layout and plain
  pointers (§14.2). This corrects the earlier claim that PAC blocked it.
- Continuing past the import thunk requires patching the import slot or the thunk code
  (`0xfffffff009193234`) in the emulator.
- Even then, the validator's `half+0x10/0x18/0x1f4` and plane entry are still the constructed
  values of §11-§13, not values derived from a real IOSurface. The inequality over real
  surfaces remains undecided.

### 14.5 Grade

| Claim | Grade |
|---|---|
| Dispatch uses `autda` (DA, address-diversified) then `blraa` (IA, diversity 0x449f) | **PROVEN** |
| Unsigned pointers pass the emulator's auth model for the vtable dispatch | **PROVEN** (validator entered) |
| A signed pointer is required (the §12 premise) | **REFUTED** |
| Emulator auth strips signatures on `braa` | **REFUTED** (jump to 0x8011000003357584) |
| Resolved stride/P/B/MB from real code | **UNRESOLVED** |
| Inverting pair / normal-HDR OOB | **SHAPE** |
| Overall M2S OOB reachability | **SHAPE** |
