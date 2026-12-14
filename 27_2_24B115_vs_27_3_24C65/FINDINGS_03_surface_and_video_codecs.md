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
