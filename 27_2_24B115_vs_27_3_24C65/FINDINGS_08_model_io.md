# FINDINGS - model io

Group source: `08_model_io`. One file per category; each section below is one agent report.


---

## MODEL_IO.md

# Model I/O — iOS 27.2 (24B115) → 27.3 (24C65) fix-diff localization

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent. Every claim
> cites a checkable artifact (image, version, vmaddr, both-build pseudocode or instruction
> bytes). Nothing here is a weapon; no seed files are included. Re-verify before trusting.
> Target device: the project owner's iPhone17,5. Purpose: coordinated disclosure.

## Scope and inputs

| Input | Value |
|---|---|
| Old build | iOS 27.2 RC, `24B115`, iPhone17,5 |
| New build | iOS 27.3, `24C65`, iPhone17,5 |
| Userspace caches | 27.2: `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*`; 27.3: `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e*` |
| CStrings diff source | `Ping-2o/ipsw-diffs`, `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/DYLIBS/` |
| Tooling | `ipsw` 3.1.748 (`dyld info/extract`), `zword` 0.2.2 (`diff`, `find-string`, `instructions-at`), own `--store` |

No Model I/O component is a kernel kext in this window: the kernelcaches were not needed.
Model I/O is a userspace framework backed by the USD stack in the dyld cache.

## Fix carriers (the version oracle)

| Image | 27.2 | 27.3 | Role |
|---|---|---|---|
| `/usr/lib/usd/libusd_ms.dylib` | **24.1.32** | **24.3.3** | primary fix carrier (Ptex, OpenEXR, glTF, PLY, USDZ, USDA, blend shapes) |
| `/System/Library/Frameworks/ModelIO.framework/ModelIO` | **270.1.3** | **270.3.2** | index-into-authored-array validation |
| `USDKit.framework/USDKit` | 106.40.4 | 106.60.2 | Swift stdlib array-growth churn only (no security-shaped change found) |
| `USDObjCKit`, `USDLib_FormatLoaderProxy`, `_USDKit_RealityKit` | — | — | SDK-path string churn only |

`libusd_ms` diff summary from zword (`diff 272/libusd_ms.dylib 273/libusd_ms.dylib`): 195064
matched, **2494 changed**, 142 added, 45 removed; 31375 → 31476 CStrings. Most changed pairs
are build churn; the security-relevant ones are the ones whose new strings are refusal
messages, listed below.

## CVE → candidate table

Exact CVE-to-fix assignment is **not recoverable from a binary diff alone**. Apple's advisory
groups lines; several lines share one fix family. The mapping below is shape-matched
(impact class + parser + both-side evidence) and each row says so.

| CVE | Advisory impact | Candidate fix site | Parser entry | Grade |
|---|---|---|---|---|
| **CVE-2026-132436** | OOB write → termination or **ACE** | `HdStPtexMipmapTextureLoader::generateBuffers` — 32-bit truncating atlas allocation | Ptex `.ptx` (via USD) | **PROVEN** (fix); CVE mapping SHAPE-STRONG |
| CVE-2026-132323 + CVE-2026-113959 | OOB write; memory corruption | `Hio_OpenEXRImage::ReadCropped` — crop/channel validation before write | OpenEXR `.exr` (via USD) | **CONFIRMED** (fix); CVE mapping SHAPE |
| CVE-2026-113893 + CVE-2026-113999 | USD file OOB write → termination | USDZ entry validation (`SdfZipFile` iterator path, size/compression fields) | USDZ `.usdz` | **CONFIRMED** (fix); CVE mapping SHAPE |
| CVE-2026-132313 | integer overflow → termination / corrupt memory | `adobe::usd::getAccessorElementCount` + `UsdSkelBlendShapeQuery::ComputePackedShapeTable` | glTF `.gltf/.glb`, USD blend shapes | **PROVEN** (glTF overflow); blend-shape SHAPE |
| CVE-2026-132314 | OOB read → termination / memory disclosure | ModelIO authored-array index validation (`fn_940`) + PLY element/list parser | ModelIO mesh API, PLY `.ply` | **PROVEN** (ModelIO); PLY CONFIRMED |
| CVE-2026-132330 | OOB read; web content → termination | PLY parser element/list bounds (`happly`) | PLY `.ply` | **CONFIRMED** |
| CVE-2026-132553 | integer overflow → DoS | `PtexReader` face-count cap (`v1 < 0x6666667`) | Ptex `.ptx` | **CONFIRMED** |
| CVE-2026-132552 | OOB write → remote DoS | Ptex atlas allocation (same site as 132436) | Ptex `.ptx` | **SHAPE** |
| CVE-2026-132551 | memory corruption → remote DoS | blend-shape packed offset table | USD blend shapes | **SHAPE** |

Grades: **PROVEN** = both-side instruction-level receipt of the missing check and the fix;
**CONFIRMED** = fixed-side guard + refusal string plus changed function and old-side absence;
**SHAPE** = fix family identified, exact CVE/function assignment not instruction-proven;
**UNMAPPED** = no candidate.

## Findings

### 1. Ptex atlas allocation overflow → OOB write (CVE-2026-132436 candidate)  [PROVEN]

- Image: `libusd_ms.dylib` 24.1.32 → 24.3.3
- Function: `__ZN32pxrInternal__aapl__pxrReserved__27HdStPtexMipmapTextureLoader15generateBuffersEv`
- 27.2 vmaddr **0x2cd0db70c** → 27.3 vmaddr **0x2d3c8793c** (similarity 356; 302 lines added, 77 removed)
- Parser entry: Ptex texture (`.ptx`) loaded through USD / Model I/O.

**27.2 (vulnerable) instructions at 0x2cd0db748:**
```
ldpsw  x8, x9, [x0, #0x3c]   ; w8 = texels-x, w9 = texels-y
smull  x8, w9, w8            ; 32-bit signed product
ldrsw  x9, [x0, #0x44]       ; bytes per texel
mul    x8, x8, x9
str    x8, [sp, #0x18]
mul    w8, w8, w22           ; <-- 32-bit truncating multiply by page count
```
The allocation size is computed in 32 bits (`mul w8, ...`) from file-controlled page/texel
dimensions, then `malloc`ed and filled by the page loop. A crafted header makes the product
wrap to a small value → undersized heap buffer → attacker-shaped OOB write while filling.

**27.3 (fixed) pseudocode (0x2d3c8793c):**
```
if ((int32_t)pages < 1) ... ; if ((int32_t)tx < 1) ... ; if ((int32_t)ty < 1) ...
v21 = tx * (uint64_t)pages
if (__multiply_high_64(v21, ty) != 0)  -> reject      // 64-bit overflow check
v4  = v21 * ty
if ((v4 >> 0x1f) != 0)                 -> reject      // must fit 31 bits
if (__multiply_high_64(v4, bytesPerTexel) != 0) -> reject
v5  = v4 * bytesPerTexel
if ((v5 >> 0x1f) != 0)                 -> reject
v23 = operator new(v5); if (v23 == 0) -> "Unable to allocate %zu bytes for the Ptex texture atlas."
```
New refusal strings: `"Ptex texture atlas is too large (%d pages of %d x %d texels, %d bytes per texel); rejecting texture."`,
`"Unable to allocate %zu bytes for the Ptex texture atlas."`, `"Unable to allocate %zu bytes for the Ptex layout buffer."`.
Also guarded in `HdStPtexMipmapTextureLoader::Block::SetSize` (0x2cd0dab84 → 0x2d3c86db4).

### 2. OpenEXR crop/channel validation (CVE-2026-132323 / CVE-2026-113959 candidate)  [CONFIRMED]

- Function: `__ZN32pxrInternal__aapl__pxrReserved__16Hio_OpenEXRImage11ReadCroppedEiiiiRKNS_8HioImage11StorageSpecE`
- 27.2 **0x2cd17c654** → 27.3 **0x2d3d28e00** (similarity 365; 370 added / 270 removed)
- Parser entry: OpenEXR `.exr` (Hio image reader).

**27.2** computed the destination size with 32-bit math and did not compare the requested
channels against the file's channels before copying:
```
uint32_t v9 = local_104 * v8;                       // componentCount * bytesPerComponent
sub_2d00202a0(x5->field_18, (int32_t)(local_110 * local_10c * v9));   // 32-bit memset size
...
uint32_t v19 = local_118 > local_104 ? local_118 : local_104;
...
sub_2d0020370(x5->field_18, local_90.field_0, (int32_t)(local_110 * local_10c * local_120), ...)
```
**27.3** adds an explicit range check against the image dimensions and channel count before
the copy, plus two refusal strings:
`"Corrupt or unsupported OpenEXR image \"%s\": %d x %d with %d channels cannot be read into %d x %d with %d channels"`
and `"Cannot open image \"%s\" for reading, invalid or too large dimensions %lld x %lld"`.
Added guard (pseudocode): `if (x3 + width >= dstWidth || x1 + x2 >= dstHeight || (v12 = dstHeight - (x2+x1)) < 1 || (v13 = dstWidth - (x3+...)) <= 0) ...`.
Also changed: `Hio_OpenEXRImage::_OpenForReading` (0x2cd17e69c → 0x2d3d2b1d8).

### 3. glTF accessor validation (CVE-2026-132313 / 132314 / 132323 candidates)  [PROVEN]

- Function: `__ZN5adobe3usd23getAccessorElementCountERKN8tinygltf5ModelEi`
- 27.2 **0x2ccb4c828** → 27.3 **0x2d36eebb8** (similarity 63; 636 added / 6 removed)
- Parser entry: glTF `.gltf` / `.glb` (tinygltf → USD importer).

**27.2 (entire function):**
```
uint64_t adobe::usd::getAccessorElementCount(struct s *x0, uint64_t x1) {
    if ((x1 >> 31) & 1 || accessorsCount <= (uint32_t)x1) return 0;
    return *(uint64_t*)(accessorBase + (uint32_t)x1 * 0x398 + 0x30);   // trusts accessor->count
}
```
**27.3** validates the whole accessor chain: accessor index < accessors; bufferView index <
bufferViews; buffer index < buffers; `bufferView.byteOffset + accessor.byteOffset + count*stride`
within the buffer; stride multiple-of-component-size; element layout; and the source-size
multiplication via `__multiply_high_64`. Refusal strings added:
`"Accessor %d references out-of-range bufferView %d (%zu bufferViews); treating the accessor as empty"`,
`"Accessor %d's bufferView %d references out-of-range buffer %d (%zu buffers); treating the accessor as empty"`,
`"Accessor count %zu exceeds what its buffer view can hold (%zu elements); treating the accessor as empty"`,
`"Accessor count %zu cannot be satisfied by the backing buffer (%zu bytes remaining, %zu bytes per element)"`,
`"Accessor offset out of bounds: bufferView.byteOffset=%zu, accessor.byteOffset=%zu, buffer.size=%zu"`,
`"Integer overflow in accessor source size calculation (count=%zu, stride=%zu, elementSize=%zu)"`,
`"Invalid accessor byte stride (%d); bufferView.byteStride=%zu is not a multiple of the accessor component size or the accessor type is invalid"`,
`"Invalid accessor element layout: componentSize=%zu, componentCount=%zu"`,
`"Destination buffer too small (%zu bytes) for %zu elements of %zu bytes"`.
Consumers also changed: `importNodeAnimations`, `importSkeletons`, `importMeshes`.

### 4. ModelIO index-into-authored-array validation (CVE-2026-132314 candidate)  [PROVEN]

- Image: `ModelIO.framework/ModelIO` 270.1.3 → 270.3.2
- Function: `fn_940` (no symbol) at 27.2 **0x24ecaba28** → 27.3 **0x253cf9a28**
  (second site: 0x253cf9f40; both reference the new strings)
- Parser entry: any Model I/O mesh/attribute load that supplies index arrays.

**27.3 instructions at 0x253cf9a58:**
```
cmp  w2, #0x0
b.le ...            ; elementSize <= 0 -> "Invalid element size %i; must be a positive value."
ldr  x8, [x1]
umulh x9, x26, x8
cmp  xzr, x9
b.ne ...            ; elementSize*count overflows 64-bit
cbz  x8, ...
ldr  x9, [x23]
cmp  x9, x26
b.hs ...            ; authored array size < elementSize -> reject
...
ldr  w9, [v6+0x20 + i*4]
if ((int32_t)w9 < 0 || count <= w9)  -> collect invalid index
```
New strings: `"Found %ld invalid indices into authored array of size %ld with element size of %i."`
and `"Invalid element size %i; must be a positive value."`. In 27.2 the same function had no
element-size positivity check, no multiply-overflow check and no per-index bounds check before
copying the selected indices.

### 5. PLY parser element/list bounds (CVE-2026-132330 candidate)  [CONFIRMED]

- Function: `happly` PLY reader instantiation at 27.2 **0x2ccb713cc** → 27.3 **0x2d3716b44**
  (similarity 908; 8 PLY functions reference the new strings, e.g. 0x2d3717f28 … 0x2d371f518)
- Parser entry: PLY `.ply` (via `adobe::usd::importPly` 0x2ccb7a1a0 → 0x2d3720d10).

**27.3 added guards:**
```
if (*x2 >= elementCount) ...                 // element index bound
if (remaining > totalValues - offset) ...    // list count vs values on the line
```
New strings: `"PLY parser: Invalid element count"`, `"PLY parser: list count exceeds values on data line"`,
`"PLY parser: too few values on data line"`, `"PLY parser: unexpected end of data"`.
27.2 walked the element list and the per-line list counts without comparing them to the
remaining data, giving an OOB read past the parsed buffer.

### 6. PtexReader face-count cap (CVE-2026-132553 candidate)  [CONFIRMED]

- Function at 27.2 **0x2cd6e1984** → 27.3 **0x2d428e8a4** (similarity 666)
- Parser entry: Ptex `.ptx`.

**27.3** adds `if (v1 < 0x6666667)` (≈ 2^32/… cap so that `faceCount * 24` cannot wrap) before
advancing the face array, and rejects with `"PtexReader error: face count too large, file corrupt"`.
Related new refusal strings: `"PtexReader error: constant data too large, file corrupt"`,
`"PtexReader error: invalid face resolution, file corrupt"`, `"PtexReader error: invalid level 0 face count, file corrupt"`,
`"PtexReader error: invalid tile resolution, file corrupt"`, `"PtexReader error: level face count too large, file corrupt"`,
`"Invalid ptex header (data type, channels or face count): "`.

### 7. USDZ entry validation (CVE-2026-113893 / CVE-2026-113999 candidate)  [CONFIRMED]

- Function at 27.2 **0x2ccc23c68** → 27.3 **0x2d37cbf2c** (similarity 879)
- Parser entry: USDZ `.usdz` (zip container).

**27.3** iterates `SdfZipFile::Iterator` entries and rejects unsafe entry names before
extraction (`"USDZ contains an entry with an unsafe path: "`, error code 0x1f4) and rejects
entries whose compression/size fields are inconsistent:
`"USDZ entry is compressed or encrypted: "`,
`"USDZ entry is compressed, encrypted, or has inconsistent size fields: "`,
`"USDZ entry uses unsupported compression method: "` (removed in 27.3).
`SdfZipFileWriter::_Save` also changed (0x2cc53c794 → 0x2d30dbdb4).

### 8. Blend-shape packed table (CVE-2026-132313 / 132551 candidates)  [SHAPE]

- Function: `UsdSkelBlendShapeQuery::ComputePackedShapeTable` 27.2 **0x2cc950f80** → 27.3 **0x2d34f26c4**
  (similarity 536; 547 added / 349 removed).
- New strings: `"Blend shape packed offset table size overflows; rejecting inconsistent blend shape data."`
  and `"Blend shape point indices imply %zu points, which exceeds the supported maximum (%zu); rejecting blend shape data."`
- The exact guard line is past the first pseudocode page and was not instruction-proven in this
  pass; graded SHAPE. Sibling `ComputeDeformedPoints`, `ComputeSubShapeWeights` also changed.

### 9. USDA nesting-depth caps (DoS family)  [CONFIRMED]

- `PcpLayerStack::_BuildLayerStack` 27.2 **0x2cd724f20** → 27.3 **0x2d42d2368**; new symbol
  `PCP_MAX_LAYERSTACK_DEPTH` and string
  `"sublayer nesting exceeds the maximum depth of %zu. Increase PCP_MAX_LAYERSTACK_DEPTH if this input is trusted"`.
- `Sdf_TextFileFormatParser::_PushContext` 27.2 **0x2cc359668** → 27.3 **0x2d2ef8e7c**; new symbols
  `SDF_TEXT_FILE_FORMAT_MAX_PRIM_NESTING_DEPTH`, `SDF_TEXT_FILE_FORMAT_MAX_VARIANT_NESTING_DEPTH`,
  and strings `"Prim or variant nesting too deep (exceeds maximum depth of %zu)..."`,
  `"Variant nesting too deep ..."`, `"Nesting too deep ..."`.
- Parser entry: USDA `.usda` text format. These are stack-exhaustion DoS guards; they do not
  match the OOB write/read lines and are recorded as the DoS bucket (132553/132551/132552 shape).

### 10. Other changed Model I/O surfaces (not mapped)

- `UsdGeomPointInstancer::_ComputeInstanceTransformsAtTime` + `_ValidateInstanceArrayLength`:
  new strings `"... instance transforms size [%zu] does not match protoIndices size [%zu]"`,
  `"PointInstancer -- invalid prototype index: %d. Should be in [0, %zu)"`.
- `UsdSkel` joint/weight accessor counts: `"JOINTS_%d/WEIGHTS_%d accessor count out of range for mesh '%s'"`.
- Mesh topology: `"faceVertexCounts[%d] = %d is negative or exceeds the remaining faceVertexIndices; invalid mesh topology (%s)"`.
- OpenVDB: `"OpenVDB grid bounding box is too large to convert to a dense texture."`,
  `"Failed to allocate memory for dense OpenVDB texture."`.
- Strict asset containment (`ArSetStrictAssetContainment`) and plugin entitlement gating:
  `"External file access denied : "`, `"Strict asset containment: refusing identifier ..."`.
  These are hardening, not advisory OOB lines.
- `USDKit`/`USDObjCKit`/`_USDKit_RealityKit`: SDK path strings and Swift array-growth churn only.

## Honest negatives / not checked

- `USDKit.framework` has no security-shaped change: only `ContiguousArrayBuffer` growth
  functions and SDK include-path strings.
- No Model I/O CVE resolved to a kernel kext; kernelcaches were not needed and not swept.
- `ModelIO.dylib` has 27 changed functions; only the two referencing the new index-validation
  strings were inspected. The remaining 25 are unclassified (mostly libc++ hardening assertion
  strings added by the toolchain).
- `libusd_ms` has 2494 changed functions; this report covers the security-shaped subset that
  carries new refusal strings. Not checked: MaterialX node graph, Hd/Gf math, Sdr/UsdShade,
  OpenSubdiv ranges (changed to return bool: `_ComputeRangesFromCounts`), and gcl mesh decode
  (`"Aborting, unable to decode gcl mesh"`, `"decode: ..."` family) — the last is a strong
  follow-up candidate for a separate pass.

## Reproduce

```bash
ipsw dyld info <dsc> --dylibs | grep -i -E "libusd_ms|ModelIO.framework"
ipsw dyld extract <dsc> /usr/lib/usd/libusd_ms.dylib -o out/
zword diff 272/libusd_ms.dylib 273/libusd_ms.dylib --store ./zw --view changed --name-contains Ptex
zword diff 272/libusd_ms.dylib 273/libusd_ms.dylib --store ./zw --view pair \
  --function '__ZN32pxrInternal__aapl__pxrReserved__27HdStPtexMipmapTextureLoader15generateBuffersEv'
zword instructions-at <27.2 binary-id> 0x2cd0db70c --count 24 --store ./zw
```
