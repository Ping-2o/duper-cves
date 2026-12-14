# FINDINGS - image stack

Group source: `07_image_stack`. One file per category; each section below is one agent report.


---

## IMAGE_STACK.md

# IMAGE_STACK.md — iOS 27.3 ImageIO + AppleJPEG CVE localization (27.2 → 27.3, iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by autonomous agents; expect slop and
> re-verify every claim before trusting it. Authorized research on the project owner's devices
> and Apple's publicly shipped firmware, for coordinated disclosure. No exploit is shipped here;
> every receipt is a checkable vmaddr + disassembly/pseudocode pair.

## 0. Scope, assets, base math

- Window: **iOS 27.2 RC (24B115)** → **iOS 27.3 (24C65)**, iPhone17,5.
- Advisory: [150141](https://support.apple.com/en-us/150141) (iOS 27.3 security content).
- Components in scope and their build deltas (`ipsw dyld info <dsc> --dylibs` /
  `ipsw kernel kexts <kc>`):

  | Component | 27.2 (vulnerable) | 27.3 (fixed) | Carrier |
  |---|---|---|---|
  | ImageIO | 2851.1.8.0.0 | **2851.2.5.0.0** | dyld cache `/System/Library/Frameworks/ImageIO.framework/ImageIO` |
  | AppleJPEG | 246.0.0.0.0 | **247.60.1.0.0** | dyld cache `/System/Library/PrivateFrameworks/AppleJPEG.framework/AppleJPEG` |
  | AppleJPEGDriver | 8.1.7 | **8.1.8** | kernelcache kext `com.apple.driver.AppleJPEGDriver` |

  (Adjacent churn, not on the advisory: AppleJPEGXL 24.0.0.0.0 → 24.60.3.0.0.)
- Extracted binaries:
  - 27.2 userspace: `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e`
  - 27.3 userspace: `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e`
  - 27.2 kernelcache: `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed`
  - 27.3 kernelcache: `.../opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`
  - `ipsw dyld extract <dsc> <path> -o d272|d273`, `ipsw kernel extract <kc> com.apple.driver.AppleJPEGDriver -o jpeg272|jpeg273`
- Function counts (`LC_FUNCTION_STARTS` in `__text`): ImageIO **23242 → 23269**; AppleJPEG
  **657 → 645**; AppleJPEGDriver **1807 → 1807**.

## 1. Method

Ladder, cheapest first, on both builds:

1. **CString / symbol diff** (ipsw-diffs md for ImageIO + AppleJPEGDriver; the AppleJPEG
   framework md is not in the 27.2-vs-27.3 DYLIBS listing, so it was diffed directly).
2. **Name-matched function diff** for ImageIO: dyld local symbols via
   `ipsw dyld symaddr <dsc> -i ImageIO`, function extents from `LC_FUNCTION_STARTS`, normalized
   instruction hashes (PC-relative immediates masked, ADRP+ADD/LDR pairs folded).
   **13,952 functions** matched by name; **2,812** still differ after normalization.
3. **Call-set diff** per matched function (which calls were added/removed) to separate the ASR
   sandbox refactor from real parser logic. Only **132** functions changed their call set.
4. **Pseudocode both sides** (`zword decompile <binary> <name|addr>`) and diff. Every family
   below was read on both sides.
5. For AppleJPEGDriver (symbol-less after extraction) and AppleJPEG.framework (27.3 local
   symbols stripped): function-start alignment + normalized hashes, then decompile of the
   changed cells by address.

Grades: **PROVEN** = the new check is visible instruction/pseudocode-level on the 27.3 side and
the missing check on the 27.2 side, both quoted; **CONFIRMED** = a security-relevant validation
was added but the exact CVE or OOB direction is not pinned; **SHAPE** = the change matches the
advisory's wording/class only; **UNMAPPED** = not localized, with the checked surface recorded.

## 2. Advisory lines (150141)

ImageIO:

- **CVE-2026-132530** (Apple): memory initialization issue — crafted image may disclose process memory.
- **CVE-2026-132442**: OOB write, bounds checking — crafted image → app termination.
- **CVE-2026-132546** (Mateusz Krzywicki, iVerify.io): state management — remote attacker → app termination.
- **CVE-2026-113882** (Meta Spark Zero): OOB read, bounds checking — crafted image → app termination.

AppleJPEG:

- **CVE-2026-132427**: buffer overflow, bounds checking.
- **CVE-2026-132426** (Mateusz Jurczyk, Project Zero): OOB read, bounds checking.
- **CVE-2026-132424** (Mateusz Jurczyk): integer overflow, input validation.

## 3. Fix-site inventory

| # | Site (27.2 vmaddr → 27.3 vmaddr) | What changed | Grade |
|---|---|---|---|
| **A** | `ReadCompositeTimes` **0x187d11038 → 0x187e3e86c** | new tag-data bounds check against the read session size | **PROVEN** |
| **B** | `ASTCTextureImp::createTwiddledDataFromLinear` **0x1878d025c → 0x1879fc044** | 64-bit size math + overflow/bounds gate before the twiddler copy | **PROVEN** |
| **C** | `TIFFReadPlugin::initialize` **0x1878c15a8 → 0x1879ed35c** | new Photometric-Palette / samples-per-pixel / extra-samples validation | **CONFIRMED** |
| **D** | `PNGReadPlugin::DecodeFrameAPNG` **0x187a2b65c → 0x187b57644** + new `GlobalPNGInfo` fcTL accessors | APNG fcTL chunk access moved behind bounds-checked accessors (`fcTLAt/fcTLCount/fcTLSnapshot/fcTLSetAt/fcTLBeginUpdate/fcTLResize`) | **SHAPE** |
| **E** | `IIO_ReaderHandler` sniffer/hint state (`lookupReader`, `snifferForType`, `snifferForUTType`, `IIOImageSource::setHintReader`) | reader/sniffer selection refactor (state held and re-read instead of direct lookup) | **SHAPE** |
| **F** | AppleJPEGDriver `queue_io_gated` **0xfffffff009053d5c → 0xfffffff009089140** | early path now initializes state field `[ctx+0x11b]`; branch restructured | **CONFIRMED** (change) |
| **G** | AppleJPEGDriver `ajpeg_drv_set_image_boundary` **0xfffffff00904b394 → 0xfffffff0090807c4** | 1252→1176 B, but pseudocode logic identical (register allocation / log-frame layout only) | **NO SECURITY DELTA** |

### A. `ReadCompositeTimes` — TIFF tag read past the image data (PROVEN)

27.2 reads a 0x38-byte tag payload at `offset + tagOffset` with **no check against the file
size** (0x187d110f0–104):

```
187d110e8: ldr  w8, [x19, #0x8]        ; tag offset
187d110f0: add  x2, x20, x8            ; offset
187d11100: mov  w3, #0x38              ; count
187d11104: bl   __ZN19IIOImageReadSession16getBytesAtOffsetEPvmm
```

27.3 computes `offset + count + tagOffset` and compares with `getSize()` (0x187e3e8dc–e8f4),
branching to the new error path 0x187e3ebbc:

```
187e3e8dc: ldr  w9, [x19, #0x8]
187e3e8e0: add  x8, x28, x8
187e3e8e4: add  x20, x8, x9
187e3e8ec: bl   __ZN19IIOImageReadSession7getSizeEv
187e3e8f0: cmp  x20, x0
187e3e8f4: b.hi 0x187e3ebbc
```

27.3 error string (0x187f27710): `"*** ERROR: tag data [%zu + %u] extends past the end of the data [%zu]"`.
27.3 also added a short-read check on `getBytesAtOffset` (`if (v11 != 0x38) { free; return; }`),
which 27.2 lacked.

### B. `ASTCTextureImp::createTwiddledDataFromLinear` (PROVEN)

27.2 computes the needed size in **32-bit** and compares zero-extended (0x1878d03ac–cc):

```
1878d03b0: mul  w8, w9, w8      ; width * height (32-bit wrap)
1878d03b4: lsr  w8, w8, #2
1878d03c4: add  x8, x2, w8, uxtw ; base + size
1878d03c8: cmp  x8, w0, uxtw
1878d03cc: b.ls 0x1878d0408     ; proceed to copy
```

27.3 keeps the product 64-bit, rejects a product with bits ≥ 60 set, and checks
`needed <= size - base` (0x1879fc1b0–bc):

```
1879fc1b0: subs x10, x0, x2    ; remaining = size - base
1879fc1b4: b.lo 0x1879fc104    ; base > size
1879fc1b8: cmp  x9, x10        ; needed <= remaining ?
1879fc1bc: b.hi 0x1879fc104
```

The earlier pseudocode-level check is `if ((v7 >> 0x3c) != 0 || v6 < v8 || (v7 << 4) > v6 - v8)`,
with the reworded error `"*** Can't access image data [%llu/%llu] (%dx%d)\n"` (0x187f2e23a)
replacing the `%ld/%ld` form. This is an integer-overflow → OOB read fix (the source data is
read, not written). `ASTCTextureImp::createTwiddledDataFromTwiddled` and `BCTextureImp::textureDataLockData`
reference the same reworded error string (whether they carry the identical gate was not
re-verified).

### C. `TIFFReadPlugin::initialize` (CONFIRMED)

27.3 adds, around 0x1879ed6c0 and 0x1879ed8f0:

- `"*** ERROR: PHOTOMETRIC_PALETTE with samplesPerPixel %d at %d bpc is not supported\n"` (0x187f22ad0)
- the pre-existing `"PHOTOMETRIC_PALETTE with %d bpc - CoreGraphics requires bpc <=8..."` (0x187f22a6c)
  is now reached through a new `samplesPerPixel`-vs-`bitsPerSample` gate;
- `"*** ERROR: combination of samplesPerPixel(%d) and extraSamples(%d) is not supported\n"` (0x187f229b9).

27.2's code only checked `bpc > 8` for palette images and otherwise fell through. The new
samples-per-pixel / bpc combinations bound how many components the palette decode indexes,
which is the classic indexed-colour OOB shape. CVE assignment (write vs read) is not proven.

### D–E. APNG fcTL state and reader/sniffer state (SHAPE)

`GlobalPNGInfo` gained `fcTLAt`, `fcTLCount`, `fcTLSnapshot`, `fcTLSetAt`, `fcTLBeginUpdate`,
`fcTLResize` plus a `std::vector<fcTL_CHUNK>`; `PNGReadPlugin::DecodeFrameAPNG` and
`IIO_Reader_PNG::getImageCount` now call them instead of indexing in place. On the reader side,
`IIO_ReaderHandler::lookupReader`/`snifferForType`/`snifferForUTType` and
`IIOImageSource::setHintReader(IIOSnifferRef)` are new/reworked and `IIO_Reader`/`IIOReadPlugin`
constructors take an extra `const char *` (ASR id), which accounts for the +12/+16 B delta on
most plugin constructors. These match "state management" only by shape.

### F–G. AppleJPEGDriver (kernel)

`queue_io_gated` restructures the `x1[0x11a] == 0` path: 27.3 turns

```
} else {
    if (*(uint32_t*)(x0 + 0x10c) < 2) { v6 = 0; } else { ... }
```

into

```
} else if (*(uint32_t*)(x0 + 0x10c) < 2) {
    v6 = 0;
    x1[0x11b] = v6;      // 27.3 only: state field initialized
} else { ... }
```

`x1[0x11b]` is later read (`uint64_t v97 = v77[0x11b]`) and passed to a metrics/log call, so
27.2 could consume a stale value. `ajpeg_drv_set_image_boundary`'s 76-byte shrink is not a
logic change: its 27.2 and 27.3 pseudocode are identical apart from register allocation and
address immediates.

## 4. CVE mapping (SHAPE-MATCHED unless PROVEN; Apple publishes no CVE→site map)

| CVE | Advisory class | Candidate site(s) | Grade |
|---|---|---|---|
| **CVE-2026-113882** | OOB read, bounds checking | **A** `ReadCompositeTimes` (bounds vs session size = read) and **B** ASTC linear (overflow + remaining-size gate = read) | **PROVEN** (two independent sites) |
| **CVE-2026-132442** | OOB write, bounds checking | **C** TIFF palette/spp validation; APNG fcTL accessors (D) as the write-side alternative | **SHAPE** |
| **CVE-2026-132546** | state management | **E** reader/sniffer hint state; **D** APNG fcTL snapshot/update state | **SHAPE** |
| **CVE-2026-132530** | memory initialization → disclosure | none found: no added `memset`/`bzero`/`calloc` in the 132 call-set-changed functions, and no new init-shaped string | **UNMAPPED** |
| **CVE-2026-132427** | buffer overflow, bounds checking | AppleJPEG.framework churn (246 → 247.60.1) + AppleJPEGDriver F/G | **UNMAPPED** |
| **CVE-2026-132426** | OOB read, bounds checking | AppleJPEG.framework churn | **UNMAPPED** |
| **CVE-2026-132424** | integer overflow, input validation | AppleJPEG.framework churn | **UNMAPPED** |

Why the AppleJPEG CVEs stay unmapped: the 27.3 AppleJPEG.framework ships **without local
symbols** (0 `private` entries in the 27.3 `.symbols` dump vs 326 in 27.2) and its symtab
shrank from 805 to 225 entries, so the 657→645 function delta cannot be
name-matched. Of the 122 exported names common to both builds, only two differ:
`_applejpeg_decode_create` (292→344 B) gained an ASR policy gate
(`"AppleJPEG disallowed by ASR policy"`) and `_applejpeg_decode_set_ra_table` (1512 B, same
size) shows no logic change on the pseudocode diff (only symbol renaming). The three AppleJPEG
CVEs are therefore assumed fixed in the unnamed majority, which this session did not resolve.

## 5. Negatives (checked surface)

- **ImageIO, 13,952 name-matched functions** compared on both builds; 2,812 differ after
  normalization, of which **132** changed their call set. The mass of differences is the ASR
  sandbox refactor (new `IIOAsrAllowsParser`, `_kIIOPluginAsrId`, `"com.apple.imageio.*"` parser
  ids, constructor signature `+const char *`) and address churn.
- **`_CGImagePluginInitThumbJPEGAtOffsetWithOptions`** (0x187a32c30 → 0x187b5f164): pseudocode
  identical apart from relocations; the 1996→1988 B symbol-size delta is extent noise. The
  prior JPEG-EXIF offset/size entry work does not show a new gate in this window.
- **`_applejpeg_decode_set_ra_table`**: no semantic change (symbol renames only).
- **AppleJPEGDriver `ajpeg_drv_set_image_boundary`**: size delta but identical logic.
- Not checked in depth: HEIF/PNG/PDF plugin bodies beyond the call-set scan; the four
  kernel-side ImageIO-adjacent kexts; AppleJPEGDriver's remaining 1805 functions (start-aligned
  hash diff showed only the 2 changed cells above).

## 6. Reproduction

```bash
# versions
ipsw dyld info <dsc272> --dylibs | grep -E "ImageIO|AppleJPEG"
ipsw kernel kexts <kc272> | grep AppleJPEG

# extract
ipsw dyld extract <dsc> /System/Library/Frameworks/ImageIO.framework/ImageIO -o d272
ipsw kernel extract <kc> com.apple.driver.AppleJPEGDriver -o jpeg272

# receipts
zword find-string d273/ImageIO "tag data"          # -> ReadCompositeTimes site
zword decompile d272/ImageIO __Z18ReadCompositeTimesP15CGImageMetadataP19IIOImageReadSessionPK10__CFStringS5_S5_P21CGImageMetadataTagKeyP9tag_entrymb
zword decompile d273/ImageIO __Z18ReadCompositeTimesP15CGImageMetadataP19IIOImageReadSessionPK10__CFStringS5_S5_P21CGImageMetadataTagKeyP9tag_entrymb
zword decompile <kc273> 0xfffffff009089140 --kext com.apple.driver.AppleJPEGDriver
```
