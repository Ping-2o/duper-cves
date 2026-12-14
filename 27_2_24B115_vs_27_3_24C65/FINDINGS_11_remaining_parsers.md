# FINDINGS - remaining parsers

Group source: `11_remaining_parsers`. One file per category; each section below is one agent report.


---

## REMAINING_PARSERS.md

# Remaining file-parser CVEs — iOS 27.2 (24B115) → 27.3 (24C65) fix-diff localization

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent. Every claim
> cites a checkable artifact (image, version, vmaddr, both-build pseudocode or instruction
> bytes). Nothing here is a weapon; no seed files are included. Re-verify before trusting.
> Target device: the project owner's iPhone17,5. Purpose: coordinated disclosure.

Advisory: https://support.apple.com/en-us/150141 (iOS 27.3). Group 11 of the
`fixdiff_27_2_vs_27_3` campaign: SceneKit, RealityKit, CoreUI, Bom.

## Scope and inputs

| Input | Value |
|---|---|
| Old build | iOS 27.2 RC, `24B115`, iPhone17,5 |
| New build | iOS 27.3, `24C65`, iPhone17,5 |
| Userspace caches | 27.2: `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*`; 27.3: `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e*` |
| CStrings diff source | `Ping-2o/ipsw-diffs`, `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/DYLIBS/` |
| Tooling | `ipsw` 3.1.748 (`dyld info/extract`), `zword` 0.2.2 (`diff`, `find-string`, `instructions-at`), own `--store` |

These are all userspace dyld-cache images; no kernelcache was needed for this window.

## Fix carriers (the version oracle)

| Image | 27.2 | 27.3 | Role |
|---|---|---|---|
| `/System/Library/Frameworks/SceneKit.framework/SceneKit` | **612.101.0.0.0** | **612.200.0.0.0** | primary SceneKit fix carrier (mesh element + particle count) |
| `/System/Library/Frameworks/RealityKit.framework/RealityKit` | **453.42.1.0.1** | **453.60.2.0.2** | ARView rotation churn only — no parser fix |
| `/System/Library/Frameworks/_USDKit_RealityKit.framework/_USDKit_RealityKit` | **106.40.4.0.1** | **106.60.2.0.0** | **RealityKit's deformation/blend-shape carrier** (USD) |
| `/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI` | **1011.4.0.0.0** | **1011.5.0.0.0** | ATE texture decode + CSI rendition bounds |
| `/System/Library/PrivateFrameworks/Bom.framework/Bom` | **280.0.0.0.0** | **282.0.0.0.0** | BOM storage block bounds, HL index key bounds, PKZip name handling |

`zword diff` census (old → new):

| Binary | matched | changed | added | removed | ambiguous |
|---|---|---|---|---|---|
| SceneKit | 19625 | **65** | 2 | 3 | 2 groups |
| RealityKit | 2657 | **124** | 14 | 12 | 24 groups |
| _USDKit_RealityKit | 3966 | **92** | 1 | 0 | 2 groups |
| CoreUI | 5801 | **297** | 2 | 0 | 4 groups |
| Bom | 1100 | **229** | 2 | 0 | 0 |

Function indexes were reported **partial** by zword for SceneKit / RealityKit / CoreUI /
_USDKit; functions it missed are in neither list, so "changed" is a lower bound.

## CVE → candidate table

Exact CVE-to-fix assignment is **not recoverable from a binary diff alone**. Apple's advisory
groups lines; several lines share one fix family. The mapping below is shape-matched
(impact class + parser + both-side evidence) and each row says so.

| CVE | Advisory impact | Candidate fix site | Parser entry | Grade |
|---|---|---|---|---|
| **CVE-2026-113973** | OOB write, crafted 3D model → memory corruption | `C3DMeshElementGetContent` — 32-bit stride×count product, unchecked slice | SceneKit mesh element (3D model) | fix **PROVEN**; CVE mapping SHAPE-STRONG |
| **CVE-2026-113975** | OOB write | `C3DMeshElementGetContent` (same 64-bit multiply + `v5 >= v10` gate) | SceneKit mesh element | fix **PROVEN**; CVE mapping SHAPE |
| **CVE-2026-132386** | buffer overflow → DoS | `C3DMeshElementSetPrimitiveRanges` — count > 0xffff now rejected instead of truncated | SceneKit primitive ranges | **CONFIRMED** |
| **CVE-2026-113977** | integer overflow | `C3DParticleSystemInstanceCheckParticlesCount` — growth loop saturates, float count capped at 2^32 | SceneKit particle system | fix **PROVEN**; CVE mapping SHAPE-STRONG |
| **CVE-2026-132305** | integer overflow, USD file | `HydraDeferredTasks.writeBlendShapeOffsets` — capacity check against the destination buffer + vertex-count check | RealityKit decomposition (USD blend shapes) | fix **PROVEN**; CVE mapping SHAPE-STRONG |
| **CVE-2026-113962** | OOB write, web content | `writeBlendShapeOffsets` capacity gate (best candidate; no parser change in RealityKit.framework itself) | RealityKit USD deformation | fix **PROVEN**; CVE mapping SHAPE |
| **CVE-2026-132403** | OOB write, crafted file | `CUIExpandATECompressedDataIntoBuffer` / `CUIATECompressedDataFromBuffer` — buffer-size parameter + header/declared-size gates | CoreUI ATE texture (`.car` rendition) | fix **PROVEN**; CVE mapping SHAPE-STRONG |
| **CVE-2026-132511** | (CoreUI line) | same ATE size-gate family | CoreUI ATE texture | SHAPE |
| **CVE-2026-132401** | OOB read | `-[_CUIThemePixelRendition _initWithCSIHeader:version:]` + `__CSIBitmapIsInsideData` | CoreUI CSI rendition | **CONFIRMED** |
| **CVE-2026-132400** | OOB read | `-[_CUIThemeTextureImageRendition _initWithCSIHeader:version:]` (same CSI index/data bounds family) | CoreUI CSI rendition | **CONFIRMED** |
| **CVE-2026-132524** | memory corruption, crafted file | `BOMStorageCopyFromBlock` / `BOMStorageCopyFromBlockRange` (block-id bound), `BOMBomHLIndexGet` (key size bound), `_parse_entry_pkzip` (embedded NUL) | BOM / PKZip / BomHLIndex | fix **PROVEN** (storage); others **CONFIRMED** |
| **CVE-2026-132549** | permissions issue | `_path_is_within_root` / `__verifyPathIsEncapsulated` (new in 27.3) | BOM archive extraction | **CONFIRMED** |

Grades: **PROVEN** = both-side instruction-level receipt of the missing check and the fix;
**CONFIRMED** = fixed-side guard + refusal string plus changed function and old-side absence;
**SHAPE** = fix family identified, exact CVE/function assignment not instruction-proven;
**UNMAPPED** = no candidate.

## Findings

### 1. SceneKit `C3DMeshElementGetContent` — 32-bit stride×count wrap, unchecked slice [PROVEN]

`_C3DMeshElementGetContent` old `0x24f754d80` → new `0x2547aadc4` (SceneKit 612.101 → 612.200).

27.2 computes the content slice with a **32-bit** multiply and stores `begin + n` / `end - n`
without comparing the length:

```
0x24f754e24  mul  w10, w8, w9        ; count(32) * stride(8) -> 32-bit wrap
0x24f754e2c  sub  x11, x24, x10      ; end - n   (no length check)
0x24f754e30  add  x12, x23, x10      ; begin + n
0x24f754e34  stp  x12, x11, [x20]    ; store the resulting range
```

27.3 widens the product and gates the slice on the source length:

```
0x2547aae6c  cbz  x23, 0x2547aae98       ; require a non-NULL base
0x2547aae70  umull x11, w8, w9           ; 64-bit widening multiply
0x2547aae74  subs x24, x24, x11          ; end - n, flags
0x2547aae78  b.hs 0x2547aae8c            ; only proceed when end >= n
0x2547aae7c  movi v0.2d, #0             ; else zero the whole output struct
0x2547aae80  stp  q0, q0, [x19, #0x20]
0x2547aae84  stp  q0, q0, [x19]
```

The pseudocode confirms it: 27.2 `v11 = (uint64_t)(v8 * v9)` then `*(x8) = v5 + v11;
*(x8+8) = v6 - v11;`; 27.3 `v10 = v8 * (uint64_t)v7; if (v5 >= v10) { … } else { zero }`.
This is the classic integer-overflow-to-OOB shape and is the strongest SceneKit match for
CVE-2026-113973 / 113975.

### 2. SceneKit `C3DParticleSystemInstanceCheckParticlesCount` — overflow in the growth loop [PROVEN]

`_C3DParticleSystemInstanceCheckParticlesCount` old `0x24f73e8c4` → new `0x25479491c`.

27.2 converts the float count, adds 8 and grows the request by `n + n/2` with no saturation
check, so the loop can wrap past the requested count:

```
0x24f73e920  fcvtzu w8, s0
0x24f73e924  add    w2, w8, #0x8      ; can wrap
0x24f73e928  cmp    w20, w2
0x24f73e930  add    w2, w2, w2, lsr #1  ; can overflow
0x24f73e934  b      -0xc
```

27.3 first rejects counts ≥ 2^32 (`0x4f800000`) on the float, then saturates the loop on
carry:

```
0x254794980  fmov  s1, w8             ; w8 = 0x4f800000 (2^32)
0x254794984  fccmp s0, s1, #0x0, ge
0x254794988  b.lt  0x2547949b4        ; s0 < 2^32 required
0x2547949cc  adds  w8, w8, w8, lsr #1 ; carry stops the loop
0x2547949d0  b.lo  0x2547949c4
```

### 3. SceneKit `C3DMeshElementSetPrimitiveRanges` — count > 0xffff truncated [CONFIRMED]

`___C3DMeshElementSetPrimitiveRanges` old `0x24f9a41a8` → new `0x2549fa240`.

27.2 only tests the low 16 bits and allocates `(count & 0xffff) << 4`, silently truncating
any count above 0xffff:

```
0x24f9a41d4  tst  x0, #0xffff
0x24f9a41d8  b.eq 0x24f9a4250
0x24f9a41dc  ubfiz x0, x20, #4, #0x10   ; 16-bit truncated allocation
```

27.3 rejects the full count when the high half is non-zero:

```
0x2549fa264  bl   0x258002310
0x2549fa268  cbz  x0, 0x2549fa2f4
0x2549fa274  lsr  x8, x0, #0x10
0x2549fa278  cbnz x8, 0x2549fa2f4       ; count > 0xffff -> no allocation, no copy
```

The old path passed the truncated count to `C3DMeshElementSetPrimitiveRangesNoCopy`; the new
path refuses the whole request. Buffer-overflow/DoS shape (CVE-2026-132386 candidate).

### 4. RealityKit blend-shape offsets — destination capacity gate [PROVEN]

Carrier: `_USDKit_RealityKit` 106.40.4.0.1 → 106.60.2.0.0, not `RealityKit.framework`.
`writeBlendShapeOffsets` old `0x252877644` → new `0x257578b14` (similarity 186; 304 → 1196
bytes), plus a new helper `blendShapeOffsetsBufferLength(forPrimPath:)` at `0x2575353f4`.

New refusal strings (27.3 only):

```
"[Deformation] Blend shape offsets(size: %ld) exceed vertex count(size: %ld for target %ld"
"[Deformation] Blend shape offsets exceed buffer capacity; dropping target %ld and later"
```

The 27.3 pseudocode adds, per target:
- `if (v17 != x2)` → log the vertex-count message and return (drop the target and later ones);
- `if ((int64_t)(bufferLength >> 2) < (int64_t)(v30 + v12))` → log the capacity message and
  return, where `v10 = sub_258002b80(x0)` is the destination MTLBuffer length.

27.2 wrote `*(uint32_t*)(v2 + v13 * 4) = v14;` after only a multiply-overflow trap, with no
comparison against the destination buffer length. This is an OOB write from a USD blend-shape
stream; the advisory's RealityKit "integer overflow, USD file" line (CVE-2026-132305) is the
best shape match, with CVE-2026-113962 as the alternative.

`RealityKit.framework` itself (453.42.1.0.1 → 453.60.2.0.2) contains **no parser change**:
all 124 changed functions are ARView window-rotation plumbing
(`windowWillRotate`/`windowDidRotate`/`cameraOrientation`) and Swift array-growth
instantiations; the USD/geometry import lives in `_USDKit_RealityKit` + `libusd_ms`.

### 5. CoreUI ATE texture decode — buffer size now a parameter [PROVEN]

`_CUIExpandATECompressedDataIntoBuffer` old `0x1bbc18268` → new `0x1bc771440`;
`_CUIATECompressedDataFromBuffer` old `0x1bbbf7c44` → new `0x1bc750da0`.

27.3 changes both signatures to take the destination buffer size (the CStrings diff shows the
signature strings gaining a trailing `u_int32_t`) and adds:

```
"CoreUI: %s buffer (%u bytes) is too small for the ATE data header"
"CoreUI: %s declared sizes (compressed %u, uncompressed %u) do not fit in the buffer (%zu bytes)"
"CoreUI: %s embedded image width (%u) exceeds allocated buffer (%zu rowbytes)"
```

New-side pseudocode:

```
if ((uint32_t)x6 <= 0xb) { ... "too small for the ATE data header" ... return 0; }
uint64_t v2 = (uint32_t)x6 + 0xfffffffffffffff4;   // size - 0xc
uint32_t v3 = x0[2];
if (v3 < 0x10) goto L1;                            // header sanity
if (v4 ? v2 < v3 : 0) goto L1;                     // declared compressed size vs buffer
...
if (v2 < x0[1]) goto L1;                           // uncompressed size vs buffer
```

27.2 had no size parameter at all and decompressed `x0[2]` bytes from `x0+0xc` after only
checking `*x0 == 0`. The ATE path is reached from a `.car` rendition (`CGSG`/`ATE` texture),
i.e. a crafted asset catalog. This is the OOB-write family for CVE-2026-132403 / 132511.

### 6. CoreUI CSI rendition index/data bounds [CONFIRMED]

New symbol `___CSIBitmapIsInsideData`; new strings:

```
"CoreUI: CSI image index %u or its data is outside the rendition data: '%@'"
"CoreUI: CSI image index %u (offset %u) is outside the rendition data: '%@'"
"CoreUI: CSI image index %u (offset %u) or its data is outside the rendition data: '%@'"
```

`zword find-string` attributes them to `-[_CUIThemePixelRendition _initWithCSIHeader:version:]`
(old `0x1bbbc9ca4` → new `0x1bc722ce4`) and
`-[_CUIThemeTextureImageRendition _initWithCSIHeader:version:]`
(old `0x1bbbce8cc` → new `0x1bc727934`). The pixel-rendition pair adds the offset-span check
`(*(sp-0x398) - v11) <= 0xf` on the new side before indexing the rendition data. These are
the OOB-read lines (CVE-2026-132401 / 132400).

### 7. BOM storage block-id bounds [PROVEN]

`Bom` 280.0 → 282.0.

`_BOMStorageCopyFromBlock` old `0x25a7575e8` → new `0x25f6c9b90`; new check at `0x25f6c9c7c`:

```
if ((uint32_t)x1 >= x0->field_42c) {
    _BOMExceptionHandlerCall("BOMStorageCopyFromBlock: bid >= storage->blockTableCount", ... 0x430 ...);
    return 1;
}
```

`_BOMStorageCopyFromBlockRange` old `0x25a7576d8` → new `0x25f6c9cb0`; new check at
`0x25f6c9ddc` with `"BOMStorageCopyRangeFromBlockRange: bad block (bid >= storage->blockTableCount)"`.
27.2 indexed `x0->field_430 + ((bid*3) << 2)` with no upper bound on `bid`. Both strings are
new in 27.3 (ipsw-diffs CStrings diff).

### 8. BOM `BOMBomHLIndexGet` — key size and NUL terminator [PROVEN]

`_BOMBomHLIndexGet` old `0x25a73d240` → new `0x25f6af464`; added block at `0x25f6af4f4`.
27.2 copied the iterator key with `*x4 = keySize; memcpy(x3, key, *x4);`. 27.3:

```
uint64_t v6 = BOMTreeIteratorKeySize(v3);
uint64_t v7 = BOMTreeIteratorKey(v3);
if (x3 == 0 || v7 == 0 || v6 - 1 >= v6 - 0x401 || *(uint8_t*)(v7 + (v6 - 1)) != 0) {
    v1 = 1;                       // reject
} else {
    *x4 = v6;                     // 1 <= v6 <= 0x400, NUL-terminated
    memcpy(x3, v7, v6);
    v1 = 0;
}
```

### 9. BOM PKZip name NUL + path containment [CONFIRMED]

New string `"PKZip file name contains an embedded NUL"`; `_parse_entry_pkzip`
old `0x25a726914` → new `0x25f69892c` gains five added blocks around the name copy
(`0x25f699b9c`..`0x25f699bf4`). Two new functions appear in 27.3:
`_path_is_within_root` at `0x25f6ad550` and `__verifyPathIsEncapsulated` at `0x25f6b8f68`,
wired into `_BOMCopierCopySourceEntryToDestinationSet` / `__copyFile` /
`__checkForDestinationConflict`. This is the archive-extraction containment work
(CVE-2026-132549 permissions line, with the PKZip NUL as a CVE-2026-132524 candidate).

## Negatives and checked surface

- **RealityKit.framework**: all 124 changed pairs inspected by name/change-class; none touch
  USD, mesh, material or geometry parsing. The only functional delta is ARView window-rotation
  handling. No fix for CVE-2026-113962 in this binary.
- **SceneKit churn**: `-[SCNMaterialProperty _didDecodeSCNMaterialProperty:]`,
  `C3DMorphCreateCopy`, `C3DImageGetSize`, `-[SCNGeometrySource initWithCoder:]`,
  `C3DCreateCStringFromStringWithEncoding`, `btConvexHullInternal::compute`,
  `C3DConvexPolyhedronComputeBoxInSpace` were read pair-by-pair: the diffs are allocator
  address churn, the `C3DIsRunningInSCNTool`/`C3DIsRunningInXcode` → `C3DIsPlatformBinary`
  refactor, or a moved global. No added bounds check.
- **SceneKit `.cold.2` assert**: `C3DMeshElementGetChannelsDefineSameTopology` assert string
  moved from `C3DMeshElement.c:0x44a` to `0x468`; the assert itself
  (`indicesDataLength > topologyIndicesLength`) is unchanged — the line shift is explained by
  the added code in `C3DMeshElementGetContent` / `SetPrimitiveRanges` in the same file.
- **CoreUI coverage**: name-filtered sweeps over `ATE`, `CSI`, `Bitmap`, `rendition`
  (the security-relevant surfaces). The remaining CoreUI changed pairs were not individually
  read; they are dominated by `CSIGenerator`/`CSIBVGWriter` churn. This is an honest partial
  coverage statement, not a claim that no other CoreUI fix exists.
- **BOM**: 229 changed pairs; the storage, PKZip, CPIO, HLIndex and path families were
  triaged. `_BOMCPIOReadHeader` (`0x25a761758` → `0x25f6d3d60`, 564 → 576 bytes) changed
  with no new string; left as SHAPE with no CVE assignment.

## Tooling receipts

All receipts are reproducible with the commands below (own store per agent):

```
zword diff 272/SceneKit 273/SceneKit --store $STORE --view pair --function 0x2547aadc4 --side new
zword diff 272/SceneKit 273/SceneKit --store $STORE --view pair --function 0x25479491c --side new
zword diff 272/SceneKit 273/SceneKit --store $STORE --view pair --function 0x2549fa240 --side new
zword diff 272/_USDKit_RealityKit 273/_USDKit_RealityKit --store $STORE --view pair --function 0x257578b14 --side new
zword diff 272/CoreUI 273/CoreUI --store $STORE --view pair --function 0x1bc771440 --side new
zword diff 272/Bom 273/Bom --store $STORE --view pair --function 0x25f6c9b90 --side new
zword instructions-at d163769f52a96c310132116e019e4221a28525dec9b8364ee279e6985f81fc15 0x24f754e0c --count 12
zword instructions-at 2edcd88569a211907480e89df703c34f9604e14f62a8eb234e7cff18d88b50c8 0x2547aae50 --count 12
```

Binary IDs: SceneKit 27.2 `d163769f…f81fc15`, 27.3 `2edcd885…8b50c8`; CoreUI 27.3
`e0fa3d28…78208e3`.
