# FINDINGS - surface and video codecs

Group source: `03_surface_and_video_codecs`. One file per category; each section below is one agent report.


---

## FINDINGS.md

# FINDINGS.md — Surface & Video Codecs: IOSurfaceAccelerator / AVEVideoEncoder / AppleAVD, 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by autonomous AI agents; expect slop and
> re-verify before trusting any line. Authorized research on the owner's devices and Apple's
> publicly-shipped firmware, aimed at coordinated disclosure. Every claim cites a checkable
> artifact (bundle, version, vmaddr, both-side excerpt) or carries an explicit lower grade.
> Nothing here is a weapon; no PoC artifact is included.

**Scope:** iOS 27.2 RC (24B115) → 27.3 (24C65), iPhone17,5. Advisory
<https://support.apple.com/en-us/150141> lines for IOSurfaceAccelerator, AVEVideoEncoder and
AppleAVD. Grades: **PROVEN** = both-side instruction receipt for the exact check;
**CONFIRMED** = both-side function receipt + the named refusal string; **SHAPE** = fix-shape and
impact match, exact CVE assignment not provable; **UNMAPPED** = no site localized.

---

## 0. Assets and version receipts

Kexts extracted from the two kernelcaches with `ipsw kernel extract <kc> <bundle-id>` and diffed
with `zword diff` (zword 0.2.2, own store):

| Bundle | 27.2 (24B115) | 27.3 (24C65) | Receipt |
|---|---|---|---|
| `com.apple.driver.AppleAVE2` | 913.64.1 | **913.72.1** | `ipsw kernel kexts`; `__text` 0x1d3ef8 → 0x1d46f8; CStrings 9950 → 9971 (ipsw-diffs md) |
| `com.apple.driver.AppleAVD` | 995 | **996** | same; `__text` 0x68a1c → 0x68cb4; CStrings 1794 → 1796 |
| `com.apple.iokit.IOSurface` | 403.1 | **403.1.3** | same. The advisory name “IOSurfaceAccelerator” has no kext of its own in the iPhone17,5 kernelcache; this is the only kernel IOSurface component in the provided sources |

Kernelcaches: `.../24B115__iPhone17,5/kernelcache.release.v59.decompressed` and
`.../ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`.

---

## 1. Advisory lines (verbatim)

| Component | CVE | Apple impact / fix line |
|---|---|---|
| IOSurfaceAccelerator | CVE-2026-132377 | OOB write, **bounds checking**; app may cause system termination or corrupt kernel memory |
| IOSurfaceAccelerator | CVE-2026-145423 | OOB write, **bounds checking**; same impact |
| AVEVideoEncoder | CVE-2026-132485 | **integer overflow**, input validation; unexpected system termination |
| AVEVideoEncoder | CVE-2026-132490 | OOB write; termination or corrupt kernel memory |
| AVEVideoEncoder | CVE-2026-145426 | OOB write, input validation; termination or **WRITE kernel memory** |
| AppleAVD | CVE-2026-145441 | OOB write, **bounds checking**; memory corruption from crafted web content |

Kernel-memory-write priority: **AVE 145426 > AVE 132490 > IOSurface 132377/145423 > AVD 145441
(process memory) > AVE 132485 (termination)**.

---

## 2. AVEVideoEncoder — `com.apple.driver.AppleAVE2` 913.64.1 → 913.72.1

`zword diff` summary: 2920 matched, **258 changed**, 1 removed, 199/198 unmatched, 74 ambiguous
groups. New CStrings name the checks directly. Function xrefs below are from a 27.3 sweep +
reference index of the new kext.

### 2.1 Size-overflow family (CVE-2026-132485, CONFIRMED)

| Site | 27.2 vmaddr | 27.3 vmaddr | Receipt |
|---|---|---|---|
| `AVE_CalcBufSizeOfDPB` | `0xfffffff008729d90` | `0xfffffff00874058c` | 27.3 string “DPB size overflow” xrefs this function; 27.2 arithmetic had no overflow gate |
| `AVE_CalcBufSizeOfMCTFOutput` | `0xfffffff00872c80c` | `0xfffffff0087430e8` | 27.3 string “MCTFOutput size overflow” xrefs this function |

27.2 `0x8729d90` (vulnerable arithmetic, 32-bit multiply then store):
```
uint32_t v2 = (uint32_t)((int32_t)(x3 + 0x27) >> 5);
uint32_t v3 = (uint32_t)((int32_t)(x2 + 0x27) >> 5);
v4 = v2 * v3 * (uint32_t)((uint32_t)x4 == 8 ? 0x400 : 0x500);
...
v1->field_0 = v4;                       // wrapped size handed to the caller
```
27.3 `0x874058c` refuses instead of wrapping; its log is
`"%lld %d AVE %s: %s:%d %s | DPB size overflow %d %d %d %d %lld %lld %lld %lld %lld"`
(new CStrings, absent from 913.64.1). The MCTF twin: 27.2 `0x872c80c` computed
`v2 = (v8 * v7) << 8` and immediately stored `x7->field_0 = v2; x7->field_4 = v1; ...`; 27.3
`0x87430e8` branches on the format first and only then computes the size.

### 2.2 Layer / frame / entry index family (CVE-2026-132490, SHAPE)

New 27.3 strings and their referencing functions:
- “layer ID out of range” / “non-contiguous frame number” / “invalid ANFD entry” → `0xfffffff0087131e0`, `0xfffffff00875e6bc`
- “frame number out of range” → `0xfffffff0087487bc` (pair old `0xfffffff008731e84`)
- new asserts in the same kext: `pIn->iLayerID < (uint32_t)pClient->sSessionCfg.sEnc.iLayerNum`, `pIn->frameNumber == (uint32_t)(pClient->iLastFrameNumber + 1)`, `pFrameData->sGOPInfo.iFrameNum >= 0 && ... <= 2147483647`

Grade SHAPE: the layer ID is an index into per-layer arrays (OOB-write shape) and the strings are
new, but the paired pseudocode for `0x875e6bc`/`0x87487bc` is dominated by struct-layout churn,
so the exact added compare is not isolated cleanly. Honest.

### 2.3 Input-validation / lookup family (CVE-2026-145426, SHAPE)

New strings: “CBP0 flag size out of range” (→ `0xfffffff008899a18`, old `0xfffffff008882ce8`),
“client name not NUL-terminated” (→ `0xfffffff0088b98c4`/`0xfffffff0088b9b8c`),
“failed to find MD/CHM/client”, “command after client die”, “discard frame command due to client
die”, “UCInfo epoch still live, prior stop not drained”, and the pool asserts
`pClient->pcUCInfoPool == NULL && ...`. This is the only AVE line whose impact says **WRITE
kernel memory**. Grade SHAPE: the strings and the changed functions are receipted, but the
write primitive itself is not reconstructed.

---

## 3. AppleAVD — `com.apple.driver.AppleAVD` 995 → 996 (CVE-2026-145441, CONFIRMED)

`zword diff`: 2130 matched, **6 changed**, 0 added, 305/305 unmatched, 119 ambiguous groups.
New CStrings (2 only):
```
+ "AppleAVD: ERROR: %s(): Invalid workOffset=%u, numWorks=%u\n"
+ "AppleAVD: ERROR: %s(): Validation failed - buffer codec %u, session codec %u\n"
```
The advisory impact for this line is process memory / crafted web content, so the in-process
decoder plugin is the expected carrier; this kext-side check is still a real new bound.

| Site | 27.2 vmaddr | 27.3 vmaddr | Receipt |
|---|---|---|---|
| workOffset/numWorks validator | `0xfffffff0086bcc70` | `0xfffffff0086d32f4` | pair similarity 519; 27.3 reads `x1+0x1a/0x1c/0x1e/0x20` (numWorks and offsets) and adds the refusal string |
| index bound before array use | `0xfffffff0086b9bf4` | `0xfffffff0086d01c0` | pair similarity 858 |

27.2 `0x86b9bf4` used the index first and bounded it afterwards:
```
uint64_t v13 = fn_772(v2[1], *(uint64_t*)(v3 + 0x10), *(uint32_t*)(v3 + 0x1c));
if ((v13 & 1) == 0) { ... }
...
if (*(uint32_t*)(v3 + 8) <= 0x3f) { ... index v14 into *(v2[0x8a] + 0x98) ... }
```
27.3 `0x86d01c0` checks before the dereference:
```
if (v13 > 0x3f || (v16 = *(uint64_t*)(v2[0x8a] + 0x98), v17 = (int32_t)(v13 << 3), v18 = ...)) {
    v15 = *(uint32_t*)(v18 + 0x58f0);
...
```
Grade CONFIRMED for “AVD gained a bounds check”; the CVE-to-site assignment is SHAPE-STRONG
because the advisory publishes no site map and the other five changed functions are refactor
churn (renames, `g_` base changes, field renumbering).

---

## 4. IOSurfaceAccelerator — `com.apple.iokit.IOSurface` 403.1 → 403.1.3 (UNMAPPED)

`zword diff`: 1329 matched, **7 changed**, 0 added, 139/139 unmatched, 66 ambiguous groups.

| 27.2 vmaddr | 27.3 vmaddr | Similarity | What changed |
|---|---|---|---|
| `0xfffffff00a39d1fc` | `0xfffffff00a3dc9dc` | 831 | arm64e tag stripping (`x1 & 0xf0ffffffffffffff`) and `v2 + v3 >= (x2 & 0xf0...)`; not a bounds compare |
| `0xfffffff00a3c41b4` | `0xfffffff00a403994` | 916 | line-number constants 0x220→0x22f, 0x23a→0x249 |
| `0xfffffff00a3c41e4` | `0xfffffff00a4039c4` | 916 | same constant shift |
| `0xfffffff00a3c4388` | `0xfffffff00a403b68` | 916 | 0x1bff→0x1c16 |
| `0xfffffff00a3a3b80` | `0xfffffff00a3e3360` | 970 | 0x1943→0x195a |
| `0xfffffff00a39aa20` | `0xfffffff00a3da200` | 973 | constants + one log-pointer base |
| `0xfffffff00a3a1e28` | `0xfffffff00a3e1608` | 986 | constants + struct rename |

`strings` diff of the two extracted kexts is **empty** (no added or removed CStrings), i.e. the
fix is silent. The seven matched changes are churn (line numbers, log base pointers, PAC/TBI
masking), not a capacity compare. The only remaining carrier is one of the 139 unmatched-new
functions, which could not be audited without symbols. Also note the advisory component name
“IOSurfaceAccelerator” may be a userspace framework whose dyld cache was not in this task's
source set. Both CVE lines are therefore **UNMAPPED**, and this is an honest negative, not a
claim that the kext is unfixed (its version did bump).

---

## 5. Mapping table

| CVE | Component | Assigned site(s) | Grade |
|---|---|---|---|
| CVE-2026-132485 | AVEVideoEncoder | DPB `0x8729d90`→`0x874058c`; MCTFOutput `0x872c80c`→`0x87430e8` | **CONFIRMED** |
| CVE-2026-132490 | AVEVideoEncoder | layer/frame/ANFD index family (`0x87131e0`, `0x875e6bc`, `0x87487bc`) | SHAPE |
| CVE-2026-145426 | AVEVideoEncoder | CBP0 / client-name / CHM-MD-client lookup family (`0x8899a18`, `0x88b98c4`, `0x88b9b8c`, `0x8801d78`) | SHAPE |
| CVE-2026-145441 | AppleAVD | workOffset/numWorks `0x86bcc70`→`0x86d32f4`; index bound `0x86b9bf4`→`0x86d01c0` | CONFIRMED (site), SHAPE-STRONG (CVE) |
| CVE-2026-132377 | IOSurfaceAccelerator | none localized | UNMAPPED |
| CVE-2026-145423 | IOSurfaceAccelerator | none localized | UNMAPPED |

---

## 6. Craft recipes (crash-oracle only)

- **132485 (AVE size overflow):** create a VideoToolbox HEVC encoder session whose SPS dimensions make
  `ceil(w/32)*ceil(h/32)*0x500` (DPB) or the MCTF equivalent wrap 32 bits; encode one frame.
  Vulnerable 27.2 hands the wrapped size to the allocator and then fills the DPB/MCTF buffer →
  OOB write. Fixed 27.3 logs “DPB size overflow” / “MCTFOutput size overflow” and refuses.
- **132490 (AVE layer/frame index):** multi-layer HEVC/MV-HEVC encode with a layer ID at or above
  `sEnc.iLayerNum`, or a non-contiguous frame number; 27.3 asserts
  `pIn->iLayerID < iLayerNum` / `pIn->frameNumber == iLastFrameNumber + 1`.
- **145426 (AVE write):** drive the CBP0 flag size / client-name / UCInfo-teardown fields through
  the encoder client properties; 27.3 refuses with the named strings. Exact arm channel not proven.
- **145441 (AVD):** decode a crafted H.264/HEVC bitstream with a slice/work count that makes
  `workOffset`/`numWorks` exceed the work buffer; 27.3 logs
  “Invalid workOffset=%u, numWorks=%u” and rejects.
- **IOSurface:** no recipe possible from the localized data; the silent 403.1→403.1.3 change
  would be exercised through crafted surface plane/tile properties.

---

## 7. Honest negatives

- IOSurfaceAccelerator: both CVE lines UNMAPPED. No CStrings delta, no matched bounds compare,
  139 unmatched functions unaudited.
- AppleAVD kext `0x86bcc70`/`0x86b9bf4` pairs: the CVE assignment cannot be proven; five other
  changed functions are refactors.
- AVE layer/frame/ANFD/CBP0 families: new strings are receipted, but the paired pseudocode is
  churn-dominated, so the exact compare was not isolated.
- The AVE 145426 write primitive is not reconstructed; only its input-validation strings and
  changed functions are on record.
- Versions in this file come from `LC_SOURCE_VERSION`/`ipsw kernel kexts`; addresses are image
  vmaddrs and will not match a differently based extraction.


---

## M2S_VALIDATOR_CONDITIONS.md

# M2Scaler `validateCompressedTileBuffers` — invocation conditions

Target: `com.apple.driver.AppleM2ScalerCSCDriver`
`IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` (vtable slot 18).

Authorized security research on the owner's device, public firmware only. Static analysis only;
nothing here was executed on a device.

Confidence tags used below: **[PROVEN]** = direct from disassembly/pseudocode + data,
**[STRONG]** = several independent facts agree, **[INFERRED]** = reasoned, not proven,
**[OPEN]** = could not be settled statically.

## Inputs and method

| Build | Kernelcache | Slot-18 target |
|---|---|---|
| 27.0 (device, 24A435) | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` | `0xfffffff009090ec8` |
| 27.2 RC (24B115) | `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `0xfffffff0090cc408` |
| 27.3 (24C65) | `.../ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` | `0xfffffff009101aa4` |

Tools: `ipsw kernel extract`, `zword 0.2.2` (own `--store` per build). The kext was also
extracted as a standalone Mach-O (addresses preserved) for instruction search and a full sweep
(10,440 functions in 27.0, 10,491 in 27.3).

---

## Short answer

- **Plane inspected:** both. The validator is called twice per transform, once per side:
  **selector `1` = SOURCE**, **selector `0` = DESTINATION** (`DS_Source` / `DS_Destination`).
  Within each side it walks every plane `i` of that side's IOSurface.
- **Selector condition:** the plane's *compression type* must be **3 = `kIOSurfaceCompressionTypeInterchange`**
  (byte `+0x20` of the compressed-plane-info entry). Address format is a separate per-plane array
  (`+0x1f4`), where `5` = interchange-tiled is the value the older gate and the 27.3 pre-pass care about.
- **Recipe:** source and destination IOSurfaces with a plane configured as Interchange compression
  (type 3), compressed-tile geometry filled in, interchange-tiled address format (5), matching
  source/destination compression properties, then a `TransformSurfaceData` (external method
  selector 1, input size `0x1b0`) that reaches the MSR pipe. The 27.0 validator returns
  `0xe00002d1` as soon as the type-3 body fails one of its checks; the final check is inverted
  (`mbHeight * stride * f < surfaceSize` -> error), so a small tile footprint in a large surface
  returns `0xe00002d1`.
- **Blocker:** the numeric value of the request `mode` field (`+0x2c`) that engages the MSR pipe is
  not statically pinned here. Also unverified: whether a device-created interchange surface can
  satisfy the interchange-object pre-check on 27.0.

---

## 1. Invocation chain (proven)

External method selector 1 with `TransformSurfaceData`, input size `0x1b0`:

```
0xfffffff0090a74f8   sel1 handler (checks input size == 0x1b0, else 0xe00002c2)
  -> 0xfffffff0090a7184
    -> 0xfffffff0090e9990   request ingest
      -> 0xfffffff0090ea094   per-pipe / per-surface walk
        -> 0xfffffff0090ec2d0   per-side worker
          -> IosaTiledCompressedMemMSR8::vmethod_18  (0xfffffff009090ec8)  = validateCompressedTileBuffers
```

Evidence:

- `0xfffffff0090a74f8` rejects `v6 != 0x1b0` with `0xe00002c2` and calls
  `0xfffffff0090a7184(v5)`.
- `0xfffffff0090ec2d0` authenticates `*(u64*)(x1->field_f0)` as a vtable pointer and calls
  slot `+0x90` with discriminator `0x449f`:
  `v11(v6, x2, x3)` where `v6 = x1->field_f0`, `x2` = side selector, `x3` = transform context.
- The same call site exists in 27.3 (`0xfffffff00915dd00`), same discriminator `0x449f`
  (slot-18 `pac_diversity` = 17567 in both builds).

The call is guarded in `0xfffffff0090ec2d0` by:

1. `if (ctx[0xcfc] != 0 && x2 == 0) skip` — the **destination** validation can be skipped;
   the source side is never skipped here.
2. `sub_fffffff0090efb10(...) == 0` (otherwise the validator is not called).
3. `x1->field_f0 != 0` (the `IosaTiledCompressedMem` object must exist for that pipe object).

Before that, `0xfffffff0090e9990` only continues to `0xfffffff0090ea094` when
`sub_fffffff0090ef050(...)` succeeds for both side selectors (`0` and `1`), else it returns
`0xe00002d8`.

## 2. Which surface/plane is inspected

`sub_fffffff00914d764(ctx, side)` returns `ctx + (side == 1 ? 0x490 : 0x750)`
(`sub_fffffff0090cf918` is literally `x0 == 1`).

The side labels are unambiguous:

- `sub_fffffff0090cf8d8(side)` returns the log name used in every validator message:
  `0 -> "DS_Destination"` (`0xfffffff007626310`), `1 -> "DS_Source"` (`0xfffffff00762631f`),
  else `"DS_Unknown"` (`0xfffffff007626329`).
- In `0xfffffff0090e9990` the request is ingested as:
  `ctx[0x147] (0x51c = 0x490+0x8c) = req[0]`, `ctx[0x1f7] (0x7dc = 0x750+0x8c) = req[1]`,
  and `ctx[0x148] (0x520 = 0x490+0x90) = req+0x50`, `ctx[0x1f8] (0x7e0 = 0x750+0x90) = req+0x58`.
  So `req+0x00`/`req+0x50` is the first (source) surface, `req+0x04`/`req+0x58` the second
  (destination) surface.

**Answer:** the outer selector is 0/1 = destination/source, not a plane index. Each invocation
then loops `i = 0 .. *(u32*)(half+0xc)-1` over the IOSurface's planes
(`0xfffffff009090ec8` second loop). Every plane `i` whose compression type is 3 is validated,
so in practice plane 0 and plane 1 are both examined if both are interchange-compressed.

## 3. The plane-type accessor and the value 3

In `validateCompressedTileBuffers` the check is:

```c
if ((uint32_t)sub_fffffff009193228(v17[0x12], v18) == 3) { ... validate ... }
```

- `v17 = sub_fffffff00914d764(ctx, side)`, `v17[0x12] = *(u64*)(half+0x90)` is the IOSurface.
- `sub_fffffff009193228` is a thunk through `g_fffffff0080b0580`, which is an authenticated
  chained fixup to **`0xfffffff00a3627c8` in `com.apple.iokit.IOSurface`**.
- `0xfffffff00a3627c8(surface, i)` bounds-checks `i < *(u32*)(surface+0x98)`, walks the array at
  `surface+0x308` (element count `surface+0x310`, stride `0x3c = (n<<6)-(n<<2)`) and returns the
  **`u8` at element `+0x20`**.
- That field is filled by the IOSurface plane parser `0xfffffff00a354234`: it parses
  `IOSurfacePlaneCompressionType` (`0xfffffff007a10568`) and stores it at `element+0x20`
  (`*(uint8_t*)(v348 + 0x20) = v28;` after the value-range dispatch).
- The compression-type names in the scaler are `kIOSurfaceCompressionTypeNone/HTPC/AGX/Interchange/InterchangeLossy`
  (`0xfffffff0076264d3 .. 0xfffffff007626551`), i.e. **3 = Interchange**.

**[PROVEN]** The accessor is the per-plane compression-type getter; **3 = Interchange**.

Address format is *not* this field. `IOSurfaceAddressFormat` (`0xfffffff007a1071f`) is stored at
plane-info `+0x36` by the same parser. The scaler keeps a separate per-plane array at
`half+0x1f4`, copied from a descriptor array at `+0x8c` by `0xfffffff0090b92ac`
(`*(uint128_t*)(v5 + 0x1f4) = *(uint128_t*)(v36 + 0x8c);`). The pre-check
`0xfffffff0090a52e4` accepts only address-format values `0` or `5` there and treats `5` as the
interchange case. `5` is `kIOSurfaceAddressFormatInterchangeTiled` in the scaler's enum list
(`0xfffffff0076264ab`). **[STRONG]** that `+0x1f4` is the address-format array.

## 4. Request fields that matter

From `0xfffffff0090e9990` (`req` = the `0x1b0` TransformSurfaceData struct):

| Request offset | Meaning | Where it goes |
|---|---|---|
| `+0x00` u32 | surface ID 0 (source) | `ctx+0x51c` (source half `+0x8c`) |
| `+0x04` u32 | surface ID 1 (destination) | `ctx+0x7dc` (destination half `+0x8c`) |
| `+0x08` u64 | feature flags | parsed by `0xfffffff0090e9818` into many context bits; **bit `0x2b` -> `ctx+0xcfc`**, which gates destination validation |
| `+0x20` u32 | flags | bit 10 is stored in a memory-descriptor field (`0xfffffff0090a7184`) |
| `+0x2c` u32 | (mode per the harness notes) | copied verbatim to `ctx+0x84` with the whole struct; **no consumer found in this path** |
| `+0x50` / `+0x58` | source / destination IOSurface pointers | `ctx+0x520` / `ctx+0x7e0` |
| `+0x60..+0x6c` | source/destination dimensions & scale inputs | fixed-point ratios in both halves |
| `+0x8c` | per-plane descriptor array (address format, etc.) | `half+0x1f4` via `0xfffffff0090b92ac` |

Note: `half+0x2c` (read by the validator's siblings `vmethod_16/17/19`) is **not** a request mode.
`0xfffffff0090c01b4` computes it as a fixed-point scaling ratio from request geometry and stores
it at `half+0x2c` (or `+0x28` depending on `sub_fffffff0090cf764`). So a "mode at +0x2c" in the
request and the `+0x2c` in the half descriptor are unrelated. **[PROVEN]**

No mode value was proven to select the tiled-compressed path. What selects it is the surface
itself: a plane with compression type 3 on an available side, plus the gates above.

## 5. Checks that can refuse the surface before the validator

1. **IOSurface parser `0xfffffff00a354234`** rejects malformed compressed planes: tile width/height
   0, not a power of two, `>= 1024`; width/height + tile overflow; header region must exactly cover
   the tiles; `BytesPerRowOfTileData < WidthInCompressedTiles * BytesPerTileData`; header group
   row must cover the tile rows; per-slice region sizes; etc. (strings at
   `0xfffffff007a13609 .. 0xfffffff007a1439f`).
2. **`0xfffffff0090a52e4`** (pre-check, both sides and planes):
   - `half+0x1f4[i]` must be `0` or `5`, else `0xe00002c7`;
   - if it is `0`, `half+0x27c[i]` must be `0`;
   - compression type 3 with address format != 5 -> `0xe00002c7`;
   - address format 5 requires the interchange object (`x0[0x17]+0x1f0 != 0` and its
     `+0x1f1/+0x1f2` fields, else `0xe00002c7`), otherwise it dispatches `vtable+0x4a0`.
3. **Source/destination compatibility `0xfffffff0090eb93c`**: reads one accessor on the source
   IOSurface and one on the destination; returns `0xe00002c1` on mismatch, and `0xfffffff0090ea094`
   then skips the validator.
4. **Destination skip**: request `+0x08` bit `0x2b` set -> `ctx+0xcfc != 0` -> destination
   (`side 0`) validation skipped in `0xfffffff0090ec2d0`.
5. **`0xfffffff0090efb10` != 0** -> validator skipped.

## 6. The 27.3 fix, and both-side receipts

- 27.0 `0xfffffff009090ec8` and 27.2 `0xfffffff0090cc408` are the **same** function
  (normalized pseudocode identical, 245 lines each). 27.2 does **not** contain this fix.
- 27.3 `0xfffffff009101aa4` is the fixed successor (334 lines). New log strings in 27.3:
  - `"%s Plane %u tile-data offset %llu is outside the %llu byte surface"`
  - `"%s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu (pitch %llu x %llu macroblock rows, plane height %llu, macroblock %llux%llu)"`
  - `"%s Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu macroblock rows)"`
- The 27.3 code adds an early per-plane metadata pass that only runs for `half+0x1f4[i] == 5`
  (interchange-tiled) and checks tile-data offset against the surface size and the tiled write
  extent against the available bytes.
- The final size check flipped direction:
  - 27.0 line 232: `if (v42 * v32 * local_70 < v31) goto error;` with the message
    `"Size %llu cannot support a stride of %llu for macroblocks height %llu"` — errors when the
    computed need is **smaller** than the surface size (inverted).
  - 27.3 line 320: `if (v68 > v59) goto error;` (`v68 = macroblockRows * stride`,
    `v59 = available bytes`) — errors when the need **exceeds** what is available.
- Both sides are covered: the fix is inside the slot-18 implementation, which is called with
  `side = 1` (source) and `side = 0` (destination) through the same `0x449f`-authenticated call
  site (`0xfffffff0090ec2d0` in 27.0, `0xfffffff00915dd00` in 27.3).

**Project-relevant:** this particular validator fix is **27.3-only**. The device build 27.0
(and 27.2 RC) still contain the old, inverted check.

## 7. PoC recipe (derived)

Goal: get slot 18 entered with a type-3 plane and reach the error return `0xe00002d1`.

1. **Source IOSurface** (ID 0): at least one plane with
   - `IOSurfacePlaneCompressionType = 3` (Interchange);
   - `IOSurfaceAddressFormat = 5` (InterchangeTiled);
   - valid compressed-tile fields (tile width/height power of two, e.g. 16x16; header region
     exactly covering the tile grid; `BytesPerTileData`, `BytesPerRowOfTileData`,
     `BytesPerRowOfCompressedTileHeaderGroups`, `Width/HeightInCompressedTiles`, header/data
     region offsets; compression footprint valid for interchange).
2. **Destination IOSurface** (ID 1): compatible compressed parameters (the `0xfffffff0090eb93c`
   check reads accessors on both surfaces; mismatches refuse with `0xe00002c1`).
3. **TransformSurfaceData** (`sel 1`, `0x1b0` bytes): source ID at `+0x00`, destination ID at
   `+0x04`, source/destination IOSurface refs at `+0x50/+0x58`, geometry at `+0x60..+0x6c`
   (and the scale inputs), `+0x08` flags with **bit `0x2b` clear** if you want the destination
   side validated too (the source side is always attempted). `+0x20` bit 10 and `+0x2c` are not
   proven to matter for this path.
4. **Force the error:**
   - The type-3 body at `0xfffffff009090ec8` computes, per plane `i`:
     `mbHeight = ceil(comp+8 / comp+0x10)` (tiles over bytes-per-header),
     plus `stride = half+0x18`, `f` from `0xfffffff00905e8c0`, and `size = surface[0x90]`.
   - The final check errors when `mbHeight * stride * f < size`. A **small** tile footprint
     (few macroblocks, small stride) in a **large** surface allocation satisfies it and returns
     `0xe00002d1`.
   - To exercise the under-run first: drive `comp+0xc > comp+8` (the `v29 > v30` branch) and
     `comp+0xc > size` so `v34 = size - v29` wraps. The wrapped `v34` passes the first check,
     then the same final product comparison returns `0xe00002d1`.
5. The error is logged (`0xfffffff009068c88` with the plane name) and returned by
   `0xfffffff0090ec2d0` (`return v6;`), then propagated by `0xfffffff0090ea094`.

All numeric fields above are the ones the validator actually reads; the exact values must be
tuned on the device because the intermediate `0xfffffff00905e8xx` helpers were not fully
reversed.

## 8. What is blocking full certainty

- **Request `mode` (`+0x2c`)**: copied to `ctx+0x84`; no read of `ctx+0x84` was located in this
  path, and `half+0x2c` is a derived scale ratio, not a mode. If the harness relies on `+0x2c`
  to select the pipe, that mapping is unproven. **[OPEN]**
- **Interchange object on 27.0**: `0xfffffff0090a52e4` requires the interchange object fields
  `+0x1f1/+0x1f2` (or the `+0x4a0` method) for address format 5. Whether a user-created surface on
  27.0 gets that object is not established. **[OPEN]**
- **Exact tile math**: `0xfffffff00905e8b8/8c0/8f8/918/8f8` encode the macroblock/stride math;
  only their inputs/outputs are summarized here. **[OPEN]**
- No dynamic verification was possible; the return value is derived from the static branches.

## Appendix: key addresses

```
27.0
  slot18 validator              0xfffffff009090ec8   (vtable 0xfffffff008088168, div 17567)
  validator caller            0xfffffff0090ec2d0
  outer surface walk          0xfffffff0090ea094
  request ingest              0xfffffff0090e9990
  sel1 transform handler      0xfffffff0090a74f8 -> 0xfffffff0090a7184
  side helper                 0xfffffff00914d764   (side==1 ? +0x490 : +0x750)
  side name                   0xfffffff0090cf8d8   ("DS_Source"/"DS_Destination")
  compression-type thunk      0xfffffff009193228 -> IOSurface 0xfffffff00a3627c8 (+0x20)
  IOSurface plane parser      0xfffffff00a354234
  address-format array copy   0xfffffff0090b92ac  (desc+0x8c -> half+0x1f4)
  format pre-check            0xfffffff0090a52e4
  src/dst compatibility       0xfffffff0090eb93c  (-> 0xe00002c1)
  request flags parser        0xfffffff0090e9818  (req+8 bit 0x2b -> ctx+0xcfc)
27.2
  slot18 validator            0xfffffff0090cc408   (same function as 27.0)
27.3
  slot18 validator            0xfffffff009101aa4   (fixed)
  validator caller            0xfffffff00915dd00   (same 0x449f slot-18 call)
  side helper                 0xfffffff0091bf498   (side==1 ? +0x490 : +0x750)
```
