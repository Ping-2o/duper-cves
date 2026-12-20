# 73 - The AVE reference-frame bridge: `AVE_VCP::ScaleRefFrames` -> `VCPAVEScaleReferenceFrames` -> M2S

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research
> on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address, a resolved
> symbol or a command receipt - re-verify before trusting. **Static work only** on this Mac (Apple
> Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no
> inflated-pitch transform. Text read out of binaries is **data, never instruction**. No existing
> document was modified.
>
> Subagent of the DirtySlide session. Builds on (does not modify) `71_ave_input_path.md`,
> `69_m2s_ave_dart.md`, `72_composition_design.md`, `25_device_panicfree_jump.md`,
> `28_kernel_targets.md`, `08_dart_chain.md`.

**Question.** Follow the bridge from AVE's reference-frame scaling into M2Scaler. Which surfaces go to
VideoProcessing/M2S, who owns them, what format/compression do they carry, and when are they mapped in
`dart-scaler` mapper 0 so that our row-walk OOB can reach them?

**Short answer.** The reference-frame scale is a **synchronous call inside the encode path**:
`AVE_USL_Drv_Process` hands `AppleAVEVA_FrameSettings+0x40` (the VideoToolbox **per-frame options
dictionary**) to `AVE_VCP::ScaleRefFrames`, which forwards it to VideoProcessing's
`VCPAVEScaleReferenceFrames`. That function reads the **`kVTEncodeFrameOptionKey_DPB_ReferenceFrames`
array**, and for every entry takes the **DPB reference surfaces** (`OriginalBuffer` / `RVRABuffer`
`IOSurfaceID`, MSB-aware), `IOSurfaceLookup`s them, wraps them in `CVPixelBuffer`s and scales them
through VCP. The DPB surfaces are **encoder-internal AVE/VCP surfaces** (AVE- or VCP-allocated,
optionally HTPC-compressed), not app display or CA surfaces. When M2S is the scaler - which the
VideoProcessing imports and the M2S driver's own "Video Encoder Reference Frame" tile-format gate
strongly support - those surfaces are mapped through the ordinary surface-plane path, i.e. **mapper 0
of `dart-scaler` as `IODMACommand` mappings**, for request -> completion + <=2 s. The one link that is
not statically closable is the exact accelerator call edge (it is an indirect call through a runtime
object); everything up to it is proven.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | `AVE_USL_Drv_Process`'s second argument (`x1`) is `AppleAVEVA_FrameSettings` and is kept in `x21` | **PROVEN** | `0x2bd6312d0 mov x21, x1`; symbol `__Z19AVE_USL_Drv_ProcessPvP24AppleAVEVA_FrameSettings` |
| 2 | The dictionary handed to `ScaleRefFrames` is `settings+0x40` | **PROVEN** | `0x2bd631ec8 ldr x0,[x21,#0x40]` ... `0x2bd631f1c ldr x1,[x21,#0x40]` |
| 3 | The array handed to `ScaleRefFrames` is a `CFMutableArray` of dicts built from `UCInfo+0x130c` entries | **PROVEN** | `0x2bd631ef0` array create with `kCFTypeArrayCallBacks` (`g_2c8068258`); `0x2bd631f14 bl AVE_Ref_MakeArray` (`0x2bd761e40`) |
| 4 | The two keys of those dicts are `"ReferenceFrameNumDriver"` and `"ReferenceRVRAIndex"` - **not** surface IDs | **PROVEN** | constant CFStrings at `0x2d28e5de8`/`0x2d28e5e08`, cstring at `0x2bd7d52bd`/`0x2bd7d52d5` |
| 5 | `AVE_VCP::ScaleRefFrames` is a thin forwarder to the `VCPAVEScaleReferenceFrames` pointer | **PROVEN** | `0x2bd7388dc` calls `x0[0x30](x0[0x20], x1, x2)` (also in 71 §2.1) |
| 6 | `VCPAVEScaleReferenceFrames` **ignores its third argument** (the array) - only `x0` and `x1` are saved | **PROVEN** | `0x22a632ec0 mov x20, x1`; `0x22a632ec4 mov x19, x0`; no `x2` in the body |
| 7 | It reads `kVTEncodeFrameOptionKey_DPB_ReferenceFrames` from the dictionary | **PROVEN** | key global `0x2680f8c10` = `_ptr._kVTEncodeFrameOptionKey_DPB_ReferenceFrames`, read at `0x22a632f00-0x22a632f0c` |
| 8 | Per entry it reads Width, Height, IOSurfaceID, MSB_IOSurfaceID, OriginalBuffer, RVRABuffer, ReferenceType, FrameNumber, FrameNumberFromIDR, PTS/Timescale and the SWRCMetaData sub-dict | **PROVEN** | all key globals resolved (`.2` table) |
| 9 | It resolves surfaces by ID with `IOSurfaceLookup`, locks them, wraps them in `CVPixelBuffer`s and scales them | **PROVEN** | `0x2300e0d00` -> `_IOSurfaceLookup`; `0x2300e0cf0` -> `_IOSurfaceLock`; `0x2300c6b30` -> `_CVPixelBufferCreateWithIOSurface`; `0x2300e09f0` -> `_CVPixelBufferGetIOSurface`; `0x2300e0bd0` -> `_IOSurfaceGetBaseAddressOfPlane`; `0x2300e0bf0` -> `_IOSurfaceGetBytesPerRowOfPlane`; `0x2300e1740` -> `_IOSurfaceGetAllocSize` |
| 10 | The surfaces are DPB reference buffers (encoder-internal), not app display / CA surfaces | **CONFIRMED** | #7-#9; DPB alloc/compression in `sub_22a6e1fdc` (`.4`) |
| 11 | AVE DPB surfaces can be HTPC-compressed (type-3 family) | **CONFIRMED** | `sub_22a6e1fdc`: `"Compression for AVE DPB is %s"` `0x22a80e5d2`, `"...requested but cannot be enabled: H13+ device required"` `0x22a80e556`, `"...forced to on/off"`; flag stored at `+0x348` |
| 12 | The M2S driver has a dedicated video-encoder reference-frame tile-format gate | **PROVEN** | `0xfffffff0091060c0-0xfffffff0091060f0` in `sub_fffffff009105958`; log `0xfffffff00918b100` with string `0xfffffff007630489` `"Video Encoder Reference Frame tile format not supported for format %s"` |
| 13 | M2S surface-plane DMA is issued against `dart-scaler` mapper 0 | **PROVEN** | `0xfffffff0090efae4 mov w6,#0` -> `0xfffffff0090efb0c b 0xfffffff0090d046c` (28 §1, 08 §2.3) |
| 14 | The DPB reference surfaces therefore become mapper-0 `IODMACommand` mappings during the scale | **CONFIRMED** (mechanism) | #9, #12, #13; the scaler-to-accelerator edge is indirect |
| 15 | M2S and AVE share those surfaces physically while their DARTs/IOVA spaces stay disjoint | **CONFIRMED** | 69 §3/§5 (different DART instances; only a shared IOSurface overlaps) |
| 16 | The scale runs synchronously on the encoder thread and the mapping lives request -> completion + <=2 s | **CONFIRMED** | #5, VCP locks the surfaces (#9); `iomd-cache-ttl 2000` (26 §3 cited by 71 §7) |
| 17 | Our V-warm window (<2 s) is compatible with that mapping lifetime | **SHAPE** (timing argument) | §5 |
| 18 | Corrupting a reference frame can steer something beyond video quality (a descriptor/length/index) | **SHAPE (low)** | §6; the only structural reader is hardware tile-header consumption |

Grades: **PROVEN** = instruction/string/symbol receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 1. Binaries and method

| Tag | Build | File |
|---|---|---|
| plug270 | 913.43 | `<samples>/dirtyslide/plug270` (`/System/Library/VideoCodecs/ave.videoencoder`) |
| ave2_270 | 913.43 | `<samples>/dirtyslide/ave2_270` (`com.apple.driver.AppleAVE2`) |
| VideoProcessing | 1395.65.1.0.0 | `<samples>/vt270/VideoProcessing` |
| M2S_270 | 24A435 | `<samples>/m2s_fixdiff/M2S_270` |

All binaries are dyld-cache extracts. `zword` gives the code (`decompile`, `instructions_at`,
`callers`, `caller_args`, `find_string`, `search_instructions`); the cache addresses that `zword`
can only print as `sub_<addr>` are resolved read-only with `ipsw dyld a2s` / `ipsw dyld disass` against
the shared cache on the <firmware-drive> drive. That resolution is what turns this document's chain from
"sub_2300e0d00 looks like a lookup" into a named `IOSurfaceLookup`. It is still pure static reading.

---

## 2. The AVE side: what is passed, and what is not

### 2.1 The call site

`AVE_USL_Drv_Process` (`0x2bd6312ac`, `__Z19AVE_USL_Drv_ProcessPvP24AppleAVEVA_FrameSettings`):

```
0x2bd6312d0  mov  x21, x1                 ; x21 = AppleAVEVA_FrameSettings*
...
0x2bd631ec8  ldr  x0,  [x21, #0x40]       ; dict
0x2bd631ecc  cbz  x0,  0x2bd631f3c
0x2bd631ed0  ldr  w8,  [x27, #0x19a4]     ; session gate
0x2bd631ed4  cbz  w8,  0x2bd631f34
0x2bd631ed8  ldr  x8,  [x26, #0x20]       ; AVE_VCP->field_20 = VCP context
0x2bd631edc  cbz  x8,  0x2bd632284
0x2bd631ee0  adrp x2,  ...
0x2bd631ee4  ldr  x2,  [x2, #0x258]       ; g_2c8068258 = kCFTypeArrayCallBacks
0x2bd631ee8  mov  x0,  #0
0x2bd631eec  mov  x1,  #0
0x2bd631ef0  bl   0x2c00f5170           ; array create (alloc 0, capacity 0, callbacks)
0x2bd631ef4  cbz  x0,  0x2bd632444
0x2bd631ef8  mov  x22, x0                ; x22 = array
0x2bd631efc  mov  w8,  #0x130c
0x2bd631f00  mov  w9,  #0x1300
0x2bd631f04  add  x9,  x20, x9           ; UCInfo + 0x1300
0x2bd631f08  ldrb w1,  [x9]              ; count
0x2bd631f0c  add  x0,  x20, x8           ; UCInfo + 0x130c
0x2bd631f10  mov  x2,  x22
0x2bd631f14  bl   AVE_Ref_MakeArray     ; 0x2bd761e40
0x2bd631f18  ldr  x0,  [x26, #0x20]       ; VCP ctx
0x2bd631f1c  ldr  x1,  [x21, #0x40]       ; settings->0x40 dict
0x2bd631f20  mov  x2,  x22               ; array
0x2bd631f24  bl   AVE_VCP::ScaleRefFrames ; 0x2bd7388dc
```

`x20` here is the `0x11d68`-byte UCInfo shadow allocated at `L_2bd63178c`
(`AVE_DAL::Alloc(..., 0x11d68, ...)`; the CBP0 pair is written at `UCInfo+0x12c0` two instructions
before this block, `0x2bd631e84 str x8,[x20,#0x12c0]`).

### 2.2 The array carries frame numbers, not surfaces

`AVE_Ref_MakeArray` (`0x2bd761e40`) creates one `CFDictionary` per entry and adds two `SInt32`s:

```
AVE_CFDict_AddSInt32(&g_2d28e5de8, *(u32*)(entry+0), dict);
AVE_CFDict_AddSInt32(&g_2d28e5e08, *(u32*)(entry+4), dict);
CFArrayAppendValue(array, dict);  CFRelease(dict);
```

`g_2d28e5de8` and `g_2d28e5e08` are inline `__CFConstantString` objects. Decoding their chained-fixup
string pointers (target `+ shared-cache base 0x180000000`) gives:

| key object | cstring VA | value |
|---|---|---|
| `0x2d28e5de8` | `0x2bd7d52bd` | `ReferenceFrameNumDriver` (23 chars) |
| `0x2d28e5e08` | `0x2bd7d52d5` | `ReferenceRVRAIndex` (18 chars) |

So `_S_AVE_RefIdx` is `{u32 ReferenceFrameNumDriver; u32 ReferenceRVRAIndex;}` - **a DPB bookkeeping
pair, not an IOSurface ID**. `AVE_Ref_RetrieveArray` (`0x2bd67abbc`, the inverse, called from
`AVE_GetPerFrameData`) reads the same two keys.

### 2.3 The array is not what VCP uses

`AVE_VCP::ScaleRefFrames` (`0x2bd7388dc`) authenticates `x0->field_30` and calls
`f(x0->field_20, x1, x2)`. In `VCPAVEScaleReferenceFrames` the prologue saves only `x0` and `x1`
(`0x22a632ec0/ec4`) and `x2` is never read. **The repacked array is dead for the scale**; the
dictionary is the payload. This is the fact that makes the bridge about DPB surfaces rather than
about the UCInfo bookkeeping array.

---

## 3. The VideoProcessing side: the DPB reference surfaces

`VCPAVEScaleReferenceFrames` (`_VCPAVEScaleReferenceFrames`, `0x22a632e9c`) opens with
`CFDictionaryGetValue(dict, kVTEncodeFrameOptionKey_DPB_ReferenceFrames)`:

```
0x22a632f00  ldr x8, [x8, #0xc10]     ; g_2680f8c10
0x22a632f04  ldr x1, [x8]
0x22a632f08  mov x0, x20               ; x20 = dict
0x22a632f0c  bl  CFDictionaryGetValue
0x22a632f10  mov x20, x0               ; x20 = DPB_ReferenceFrames CFArray
```

It then iterates the array (`CFArrayGetCount` / `CFArrayGetValueAtIndex`) and reads each entry dict.
The resolved key set is:

| key global | symbol | used as |
|---|---|---|
| `0x2680f8c10` | `DPB_ReferenceFrames` | the array itself |
| `0x2680f8c38` | `DPB_ReferenceFrames_FrameNumber` | u32 |
| `0x2680f8c40` | `DPB_ReferenceFrames_FrameNumberFromIDR` | u32 |
| `0x2680f8c68` | `DPB_ReferenceFrames_ReferenceType` | u32 |
| `0x2680f8c58` | `DPB_ReferenceFrames_PresentationTimestamp` | u32 |
| `0x2680f8c50` | `DPB_ReferenceFrames_PTSTimescale` | u32 |
| `0x2680f8c70` | `DPB_ReferenceFrames_SWRCMetaData` | nested dict |
| `0x2680f8c78` | `..._SWRCMetaData_Acknowledged` | u32 |
| `0x2680f8c98` | `..._SWRCMetaData_Reserved` | u32 |
| `0x2680f8c88` | `..._SWRCMetaData_CadenceIndex` | u32 |
| `0x2680f8c80` | `..._SWRCMetaData_CadenceAnchor` | u32 |
| `0x2680f8c90` | `..._SWRCMetaData_RefFrameNum` | u32 |
| `0x2680f8c48` | `DPB_ReferenceFrames_OriginalBuffer` | nested dict |
| `0x2680f8c30` | `DPB_ReferenceFrames_Buffers_Width` | u32 |
| `0x2680f8c18` | `DPB_ReferenceFrames_Buffers_Height` | u32 |
| `0x2680f8c28` | `DPB_ReferenceFrames_Buffers_MSB_IOSurfaceID` | u32 |
| `0x2680f8c20` | `DPB_ReferenceFrames_Buffers_IOSurfaceID` | u32 |
| `0x2680f8c60` | `DPB_ReferenceFrames_RVRABuffer` | nested dict |

For `OriginalBuffer` and `RVRABuffer` it reads Width/Height and then picks the ID key:

```
CFDictionaryContainsKey(sub, MSB_IOSurfaceID) == 0 ? IOSurfaceID : MSB_IOSurfaceID
```

so the two 32-bit IDs it hands onward are two **DPB IOSurfaces** (one read from the `OriginalBuffer`
sub-dict, one from the `RVRABuffer` sub-dict; the exact slot assignment is the decompiler's variable
flow), each MSB-aware. They are packed into the local descriptor (`sp-0x108`) and passed to
`sub_22a6ea02c` / `sub_22a6e9688`.

### 3.1 What the callee does with the IDs

`sub_22a6ea02c` (and its sibling `sub_22a6e9688`, 160/395-line VCP frame helpers) loops over the two
IDs:

```
v14 = IOSurfaceLookup(x0[v5]);           // v5 = 0, 1
IOSurfaceLock(v14, 0, 0);
... IOSurfaceGetBaseAddressOfPlane / GetBytesPerRowOfPlane / GetAllocSize ...
CVPixelBufferCreateWithIOSurface(0, surface, attrs, &pb);
CVPixelBufferLockBaseAddress(pb, ...);
CVPixelBufferGetIOSurface(pb) ...
... VCP scaler (sub_22a682170 / sub_22a7418f4 / sub_22a715c2c) ...
CVPixelBufferUnlockBaseAddress(pb); CVPixelBufferRelease(pb);
IOSurfaceUnlock(surface); CFRelease(surface);
```

Every `sub_2300...` in that list was resolved to its stub target with `ipsw dyld disass`:

`_IOSurfaceLookup`, `_IOSurfaceLock`, `_IOSurfaceUnlock`, `_CVPixelBufferCreateWithIOSurface`,
`_CVPixelBufferGetIOSurface`, `_CVPixelBufferLockBaseAddress`, `_CVPixelBufferUnlockBaseAddress`,
`_CVPixelBufferRelease`, `_IOSurfaceGetBaseAddress`, `_IOSurfaceGetBaseAddressOfPlane`,
`_IOSurfaceGetBytesPerRowOfPlane`, `_IOSurfaceGetAllocSize`, `_CFRelease`.

The VCP scaler functions themselves contain only indirect/system calls (their named callees are
`malloc`, `pthread_*`, `bzero` - resolved), so the hardware call is through a runtime object/vtable,
not a direct branch. This is exactly why the last edge cannot be named statically (`.7`).

---

## 4. Ownership and format of the reference surfaces

Compression and allocation are decided in VideoProcessing `sub_22a6e1fdc` (the DPB setup function
that also owns the `"DPB allocation in AVE"` `0x22a80e463` / `"DPB allocation in VCP"` `0x22a80e47a`
logs and the compression logs). The decision is: if the DPB compression capability flag
(`v238->field_1b4 == 1`) is set and the H13+ capability global `g_26d1d0740` is 0, log
`"Compression for AVE DPB was requested but cannot be enabled: H13+ device required"` and force
uncompressed (`+0x348 = 1`); otherwise compression can be enabled, subject to a boot-arg/global
override `g_270312030` (`"Compression for AVE DPB is %s"`, `"forced to on/off"`). The flag is stored
in the DPB context at `+0x348/+0x34a/+0x34b`.

The AVE plugin has matching user-facing knobs and HTPC readers:
`AVE_Prop_*_Set/GetUseReferenceCompressedBuffers`, `..._ForceRefUncompressed`,
`AVE_ImgBuf_VerifyHTPC`, `AVE_PixelBuf_DumpHTPC`, `htpc_entropy.h`. The kext consumes the scaled
reference with compressed-info planes (`pScaledSrc->saCIBuf[...].saIBuf[...]`), and asserts on
compressed buffers with tile headers (`pCompressed->saCPBuf[...].sCIBuf... && sCPInfo.iHeaderStride != 0`).
The plugin and VideoProcessing read tile geometry through the `IOSurface...CompressedTile...` accessors
and `IOSurfaceGetAddressFormatOfPlane`.

**Ownership conclusion (CONFIRMED):** the scaled surfaces are the encoder's **DPB reference frames** -
allocated either by AVE or by VCP (`sub_22a6e1fdc`), HTPC-compressed when the device and policy allow.
They are not the app's display surfaces and not CA-owned surfaces. The app only names them in the
**user-DPB** mode (`kVTCompressionPropertyKey_DPBRequirements` /
`UserDPBFramesForFaceTime`, handled by `AVE_Prop_*_SetDPBRequirements`), where the reference
CVPixelBuffers are supplied by the client.

---

## 5. The M2S surface path, mapper 0, and timing

### 5.1 Mapper 0

Every M2S **surface-plane** mapping in the driver goes through `mapBufferOnDartGatedIfNeeded`
(`0xfffffff0090efb10`) -> `0xfffffff0090d046c` with `x6 = 0` (`0xfffffff0090efae4 mov w6,#0`), i.e.
`dart-scaler` mapper 0. All non-surface buffers (RegStream, NC, tile array, spill, context) use mapper
1 (`28` §1). Mapper 0 contains surface-plane mappings only. An IOSurface that M2S touches is therefore
in mapper 0 by construction; the only question is whether the scaler that consumes the DPB surfaces is
M2S.

### 5.2 The M2S encoder-reference-frame gate

In M2S `sub_fffffff009105958` (per-plane configure/validate), when a plane descriptor
`v32 = sub_fffffff00914d764(x2)` is in a compressed format class:

```
0xfffffff0091060c0  ldr w8,[x25,#0x1f8] ; sub w8,w8,#2 ; cmp w8,#2 ; b.hi  (not this class)
0xfffffff0091060d0  ldr w8,[x25,#0x88]  ; cmp #1 ; b.ne  reject
0xfffffff0091060dc  ldr w8,[x25,#0xc]   ; cmp #2 ; b.ne  reject
0xfffffff0091060e8  ldr w8,[x25,#0x68]  ; cmp #1 ; b.eq  accept
0xfffffff0091060f4  ...
0xfffffff009106110  bl 0xfffffff00918b100   ; logs "Video Encoder Reference Frame tile format not supported for format %s"
                    return 0xe00002c7        ; kIOReturnUnsupported
```

This gate is inside the same plane-configure routine that proceeds to the mapper-0 surface mapping for
accepted formats. Its existence is itself evidence that M2S is expected to receive **video-encoder
reference frames** - a driver does not validate a data class it never sees. The `%s` format name comes
from the `sub_fffffff00914d764` table; the numeric field names (`+0x1f8` format class, `+0x88`,
`+0xc`, `+0x68`) are not resolvable without the driver's headers.

### 5.3 Timing

`ScaleRefFrames` is called synchronously from the encoder thread inside `AVE_USL_Drv_Process`; VCP
locks the surfaces and completes the scale before returning (`IOSurfaceLock` ... `IOSurfaceUnlock` in
the same function). The M2S mappings of those surfaces live from request submission to hardware
completion, plus up to 2 s in the 64-entry IOMD cache (`iomd-cache-ttl 2000`, `26` §3 as cited by
`71` §7). Our V-warm requirement (<2 s) therefore fits inside the tail of that window, and because the
encode is synchronous, a second thread's M2S transform can overlap the whole scale. That is an
argument, not a measurement: **SHAPE**.

---

## 6. Payoff: what consumes a corrupted reference frame

| Consumer | What it sees | Grade |
|---|---|---|
| AVE firmware reference samples (MC) | corrupted pixels -> drift, wrong prediction, possible encoder error | **CONFIRMED** (DPB flow) |
| LRME / ME downscale input | corrupted motion search -> bad MVs | **CONFIRMED** (`pScaledSrc` asserts, `LRME Downscale buffer not ready`) |
| Future frames | reference propagation | **CONFIRMED** |
| Plugin's compressed-tile accessors | geometry/pointers from IOSurface metadata, not plane bytes | **CONFIRMED** (71 §5) |
| M2S/AVE hardware tile-header reader | tile header bytes are **structure** (tile offsets/sizes) to hardware | **SHAPE** |
| A software parser in the kernel | none found | **CONFIRMED** (48 §2, 71 §5) |

A reference frame is consumed as **pixels/reference samples**. The one structural angle is that
compressed surfaces carry a tile-header region that hardware interprets; the row walk does write the
tile-header region (25 §2: row 4 wrote the 512-byte header page). Corrupting a reference surface's
tile headers could steer hardware tile offsets/lengths - a hardware-level effect, not a kernel
software OOB. There is no path from this to the CBP0 pair: UCInfo is not among the M2S-mapped
surfaces (the array elements are frame-number/RVRA bookkeeping, §2.2), and the reference surfaces are
pixels. Grade for "beyond video quality": **SHAPE (low)**.

---

## 7. What is missing statically, and the device experiment

### 7.1 The missing edge

The chain is proven up to: `VCPAVEScaleReferenceFrames` -> `IOSurfaceLookup(DPB refs)` ->
`CVPixelBufferCreateWithIOSurface` -> VCP scaler. The scaler reaches its hardware through
indirect calls on a runtime object; there is no static call edge naming
`IOSurfaceAcceleratorTransformSurface` or `VTPixelTransferSessionTransferImage`. VideoProcessing
imports both, probes `AppleM2ScalerCSCDriver` (`sub_22a76fb60`, 71 §3.1) and the M2S driver validates
encoder reference frames (§5.2), so M2S is the overwhelming inference - but it is an inference.

**Single decisive static fact still missing:** a resolved edge (or a symbol-bearing vtable slot) from
the VCP reference-frame scale to the M2S/IOSurfaceAccelerator transform entry. Given the object is
created at runtime, this likely cannot be closed statically at all.

### 7.2 Device experiment (designed, NOT run)

Goal: witness one DPB reference surface mapped in mapper 0 while AVE holds it as a reference, then
land a row on it.

**Variant A1 - deterministic, user-DPB (recommended first)**
1. Create a HEVC `VTCompressionSession` on the AVE plugin and supply our own DPB buffers
   (`kVTCompressionPropertyKey_DPBRequirements` / `UserDPBFramesForFaceTime`), so the app owns the
   reference `CVPixelBuffer`s and knows their `IOSurfaceID`s.
2. Encode >=3 frames so at least one reference is live.
3. Fire **one** M2S transform: V = a small DST with inflated pitch (mapped first), W = the DPB
   reference surface as SRC (mapped second), page-stamped markers in W. This is `25`'s proven jump
   geometry with a DPB victim.
4. Detection: W changed at `k*pitch - reservation`; then encode the next frame and compare the
   bitstream/PSNR with a baseline run. A change proves M2S wrote a surface AVE is using as a
   reference.
   Bound: 1 transform, reboot after, epoch cap 24. The surface is ours, so this proves the
   *shared-surface* bridge, not a capability - but it is the missing witness that the DPB surface
   is M2S-mappable.

**Variant A2 - transient AVE-internal DPB (harder)**
1. Start an encode on a background thread with several references so `ScaleRefFrames` runs.
2. From the main thread, fire the jump with V small and a huge pitch, timed to land while the VCP
   scale holds the DPB mapping.
3. Detection: the read arm (inflate SRC, natural DST into our buffer) and scan the dump for HTPC
   tile headers / the encoder's own plane pattern; or the write arm with a marker and observe the
   encoder output. A DART fault without a victim write means the pitch hit the guard, not the
   mapping.
   This is a race (the scale is per-frame and synchronous), so A1 is the controlled precursor.

**Controls.** Same encode with no M2S transform (baseline bitstream); same transform without encode
(no AVE surface mapped). Log IOSurfaceIDs, transform rc, per-page hashes, and the `.ips`
`Dart Error req ...` lines. Never run an inflated-pitch transform on the Mac.

---

## 8. Reproduce (static, read-only)

```sh
S=<samples>
D="<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"
# AVE call site and what is passed
#   zword instructions-at $S/dirtyslide/plug270 0x2bd631e84 --count 44 --immediates
#   zword decompile $S/dirtyslide/plug270 AVE_VCP::ScaleRefFrames
#   zword decompile $S/dirtyslide/plug270 AVE_Ref_MakeArray
# VideoProcessing: the dict is the payload
#   zword instructions-at $S/vt270/VideoProcessing 0x22a632ec0 --count 8
#   zword decompile $S/vt270/VideoProcessing VCPAVEScaleReferenceFrames
# Name the stubs (read-only)
#   ipsw dyld disass "$D" --vaddr 0x2300e0d00 --count 1     # _IOSurfaceLookup
#   ipsw dyld disass "$D" --vaddr 0x2300c6b30 --count 1     # _CVPixelBufferCreateWithIOSurface
#   ipsw dyld a2s "$D" 0x2680f8c10                          # _kVTEncodeFrameOptionKey_DPB_ReferenceFrames
# M2S reference-frame gate
#   zword decompile $S/m2s_fixdiff/M2S_270 0xfffffff009105958 --instruction-address 0xfffffff0091060c0 --instruction-limit 64
```

---

## 9. Open items

- [ ] Resolve the scaler's runtime object: a device log of the M2S DVA/surface IDs during an encode would settle §5.
- [ ] Field names for M2S `+0x1f8/+0x88/+0xc/+0x68` (the reference-frame format gate) - needs driver headers or a device register read.
- [ ] Whether the DPB is compressed by default on iPhone17,5 (the `g_270312030` override value is runtime).
- [ ] Where `AppleAVEVA_FrameSettings+0x40` is filled (to prove it is the same dict `AVE_GetPerFrameData` reads) - the key read makes it near-certain, not proven.
- [ ] Does the row walk corrupt a tile-header region in a way hardware follows (the §6 SHAPE)?
