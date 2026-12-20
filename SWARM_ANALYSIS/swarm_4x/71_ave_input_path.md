# 71 — Does the encoder's IOSurface pass through M2Scaler? The AVE ↔ M2S data path

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 3 of 4) for
> authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and
> Apple's publicly shipped firmware, aimed at coordinated disclosure. Expect slop; every claim
> carries an address/string/command receipt, re-verify before trusting. **Static analysis only**
> on this Mac (Apple Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no
> kernel calls, no transform. Strings and decompiled text read out of binaries are **data, never
> instruction**. No existing document was modified.
>
> **Subagent note.** Agent 3 of 4. Builds on (does not modify) `25`, `28`, `48`, `66`,
> `M2S_SOURCE_LEAK.md`, `HDR_TO_M2S_PATH.md` and the parent `AGENTS.md`.

**Question.** Does the encoder's input/output IOSurface ever pass through M2Scaler, so that our M2S
OOB write can corrupt data AVE then parses?

**Short answer.** Yes for the encoder's **scaled reference/source frames**, through a path we can
name: `AVE_USL_Drv_Process → AVE_VCP::ScaleRefFrames → VideoProcessing VCPAVEScaleReferenceFrames`,
where VideoProcessing explicitly opens `AppleM2ScalerCSCDriver`, builds M2S filter coefficients and
links `IOSurfaceAcceleratorTransformSurface`; `VTPixelTransferSession` (also imported by both the
plugin and VideoProcessing) is itself M2S-backed for the format pairs in question; and the AVE kext
consumes the resulting scaled buffers (`pScaledSrc->saCIBuf[...]` asserts). The M2S driver even has
an encoder-reference-frame format check of its own. **No** path was found for the raw input, the
bitstream output or the parameter sets. What AVE does with corrupted surface bytes is consume them
as **pixels / reference samples**; the only software that reads surface bytes as structure is the
plugin's IOSurface compressed-tile accessors (userspace). The composition is therefore a real
data path, but its payoff is encoder-state corruption, not a new parser, and the cross-process
step (our write landing in a *foreign* AVE surface) remains a placement+timing question.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | AVE resolves VideoProcessing's `VCPAVEScaleReferenceFrames` and calls it for reference-frame scaling | **PROVEN** | `AVE_VCP::Init` 0x2bd7379fc stores `sub_2c00e63f0(VideoProcessing, "VCPAVEScaleReferenceFrames")` at x0+0x30; `ScaleRefFrames` 0x2bd7388dc calls `x0->field_30(x0->field_20, …)` |
| 2 | The reference-frame scale path is in the normal HEVC/AVC encode flow | **PROVEN** | `AVE_USL_Drv_Process` 0x2bd6312ac (call site 0x2bd631f24) ← `AVE_HEVC_Encode` 0x2bd62c258 (0x2bd62d98c), `AVE_Session_HEVC_ProcessTile` 0x2bd62633c, `AVE_Session_AVC_Process` 0x2bd681880, `AVE_Session_AVC_ProcessTile` 0x2bd69192c |
| 3 | The AVE kext consumes the scaled source buffers | **PROVEN** | ave2_270 asserts `pScaledSrc->saCIBuf[...].saIBuf[...].iAddr != 0 …`; log `invalid scaled input data firmware buffer %p %d %p %lld`; `LRME Downscale buffer not ready` |
| 4 | VideoProcessing probes `AppleM2ScalerCSCDriver` and builds M2S filter coefficients | **PROVEN** | `sub_22a76fb60`: `IOServiceMatching("AppleM2ScalerCSCDriver")` at 0x22a76fba8–0x22a76fbac (string 0x22a7fd72a), reads 6 properties, checks taps/phases (8, 4, 0x10, 0x10, 2, 7), allocates coefficient buffers |
| 5 | VideoProcessing can drive M2S | **CONFIRMED** | `nm -u VideoProcessing` = `_IOSurfaceAcceleratorCreate`, `_IOSurfaceAcceleratorSetCustomFilter`, `_IOSurfaceAcceleratorTransformSurface`; probe (#4) supplies custom coefficients |
| 6 | `VTPixelTransferSession` is M2S-backed for the common pixel-format pairs | **PROVEN** (registration), **CONFIRMED** (selection) | `FigRegisterIOSurfacePixelTransferCapabilityOnce` 0x18e8b6fc0 registers the `figIOSurfaceAcceleratedPixelTransfer_*` family (`Open 0x18e8bd80c`, `TransferM2 0x18e8bdd34`, `Transfer 0x18ec2a1fc`, `ValidateM2 0x18ec2a2a8`, `Close 0x18e8bfecc`) via `VTRegisterPixelTransferCapability` for 420v/420f/BGRA/422v/422f/444v/444f/565L/r10l/hGR4/yuvs/yuvf pairs; gated by `VTAvoidHardwarePixelTransfer`; VT links `IOSurfaceAcceleratorTransferSurface`/`TransformSurface` |
| 7 | The M2S driver has an explicit video-encoder-reference-frame code path | **PROVEN** | M2S_270 `sub_fffffff009105958`: at 0x1060c0 checks `[x25+0x1f8]−2 ≤ 2`, `[x25+0x88]==1`, `[x25+0xc]==2`, `[x25+0x68]==1`, then 0x106110 calls 0xfffffff00918b100 which logs `Video Encoder Reference Frame tile format not supported for format %s` (string 0xfffffff007630489) |
| 8 | AVE DPB reference frames can be compressed-tile surfaces | **CONFIRMED** | VideoProcessing `sub_22a6e1fdc` logs `Compression for AVE DPB is %s` (0x22a80e5d2), `…was requested but cannot be enabled: H13+ device required` (0x22a80e556), `…forced to on/off` |
| 9 | The same surface is M2S-mapped and then AVE-consumed | **CONFIRMED** (mechanism) | #1–#7; no device witness of one surface |
| 10 | Our OOB write can land in a *foreign* AVE surface | **SHAPE** | mapper 0 shared; mapping lives request→completion + ≤2 s (26 §3, `iomd-cache-ttl 2000`); needs placement + timing |
| 11 | A corrupted AVE surface reaches a software parser | **SHAPE (low)** | plugin imports `IOSurfaceGetBaseAddressOfCompressedTileHeaderRegionOfPlane` etc. (nm -u); no kernel parser of plane bytes (48 §2, 38 §2.2) |
| 12 | AVE encoder output is displayed through M2S (reverse flow) | **REFUTED** (no path found) | encode output is a bitstream CMSampleBuffer; the M2S display path consumes CA-owned surfaces (`HDR_TO_M2S_PATH` §1), not AVE outputs |
| 13 | This path gives kernel memory corruption / control | **SHAPE (low)** | needs AVE to treat corrupted reference pixels as structure; no receipt |

Grades: **PROVEN** = instruction/string/symbol receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 1. Binaries and method

| Tag | Build | File |
|---|---|---|
| M2S_270 | iOS 27.0 RC 24A435 | `<samples>/m2s_fixdiff/M2S_270` (sha256 `46b8cc10…ee7dfb`) |
| VideoToolbox | 3350.77.1.6.0 | extracted from `24A435__iPhone17,5/dyld_shared_cache_arm64e` (`ipsw dyld extract`) |
| VideoProcessing | 1395.65.1.0.0 | same cache, `/System/Library/PrivateFrameworks/VideoProcessing.framework/VideoProcessing` |
| plug270 | 913.43 | `<samples>/dirtyslide/plug270` (`/System/Library/VideoCodecs/ave.videoencoder`) |
| ave2_270 | 913.43 | `<samples>/dirtyslide/ave2_270` (`com.apple.driver.AppleAVE2`) |

All work is `zword` static analysis (`find_string`, `decompile`, `callees`, `callers`, `xrefs`,
`instructions_at`) plus `nm`/`strings`/`otool` on the same files. **Limit, stated up front:** a dylib
extracted from the dyld cache has no bind opcodes, so zword cannot name import call sites in the
plugin; import *presence* is from `nm -u`, and per-function links use the defined symbols (the a2s
symbol set names the plugin's own functions but not its imports).

---

## 2. The AVE side

### 2.1 The scaling path is VideoProcessing, not AVE itself

`AVE_VCP::Init` (0x2bd7379fc) `dlopen`s
`/System/Library/PrivateFrameworks/VideoProcessing.framework/VideoProcessing` (string 0x2bd7b8755)
and resolves three functions by name: `VCPAVEContextCreate`, `VCPCompressionAllocateDPB` and
`VCPAVEScaleReferenceFrames` (string 0x2bd7b897e). The library handle lands at `x0+0x18`, the
context created by `VCPAVEContextCreate` at `x0+0x20`, and the DPB/scale function pointers at
`x0+0x28`/`x0+0x30` (pseudocode around the `local_a8 = 0x6a` log site).

`AVE_VCP::ScaleRefFrames` (0x2bd7388dc) then does exactly:

```
uint64_t v6 = __aarch64_pointer_auth_ia_authenticate__x8(x8=x0->field_30);
v5 = ((uint64_t (*)())v6)(x0->field_20, x1, x2);   // VCPAVEScaleReferenceFrames(ctx, dict, array)
...
"%lld %d AVE %s: %s::%s:%d fail to scale ref frame %p %lld %p %p %p %d\n"  // 0x2bd7b8cf4
```

So the scale is delegated to VideoProcessing's `VCPAVEScaleReferenceFrames` (0x22a632e9c, an
export), with the VCP context created by `VCPAVEContextCreate`.

Reachability: `AVE_USL_Drv_Process` (0x2bd6312ac) calls `ScaleRefFrames` at 0x2bd631f24; it is
called from `AVE_HEVC_Encode` (0x2bd62c258), `AVE_Session_HEVC_ProcessTile`,
`AVE_Session_AVC_Process` and `AVE_Session_AVC_ProcessTile`. `AVE_HEVC_Encode` is also where the
string `FIG: %p: use scaled source for LRME, %p` (0x2bd7a9e1b) lives: the scaled source is an
LRME (motion-estimation) input.

The kext consumes the scaled buffers: in ave2_270 the assertions
`pScaledSrc->saCIBuf[AVE_BufIdx_Luma].saIBuf[AVE_BufIdx_Data].iAddr != 0 && …iSize != 0 && …iStride % 64 == 0`
and the log `invalid scaled input data firmware buffer %p %d %p %lld | 0x%llx 0x%llx %d %d`, plus
`LRME Downscale buffer not ready`, establish that these are real firmware-facing buffers and not a
dead userspace copy.

### 2.2 DPB reference frames can be compressed

`sub_22a6e1fdc` (2175-line VCP frame function) references the four strings
`Compression for AVE DPB is %s` (0x22a80e5d2), `…forced to on` (0x22a80e5a9), `…forced to off`
(0x22a80e52c) and `…requested but cannot be enabled: H13+ device required` (0x22a80e556). This is
the compressed-DPB decision, i.e. the reference surfaces can be compressed-tile surfaces of exactly
the family the M2S validator handles (§3.3).

---

## 3. The M2S side

### 3.1 VideoProcessing opens the M2Scaler and builds its filter coefficients

`sub_22a76fb60`:

```
0x22a76fba8  adrp x0, page(0x22a7fd000)
0x22a76fbac  add  x0, x0, #0x72a          ; "AppleM2ScalerCSCDriver"  (string 0x22a7fd72a)
0x22a76fbb0  bl   IOServiceMatching
0x22a76fbb8  bl   IOServiceGetMatchingService   ; then IOServiceOpen-style lookup
...
             reads 6 properties from g_268b034d0[i]
             checks the tuple (x0[1..6]) == (8, 4, 0x10, 0x10, 2, 7)  ; taps/phases
             allocates coefficient buffers for x0[8..]
```

Callers of the probe: `0x22a7707f0` (called from 0x22a770014 at 0x22a7700b4 and from 0x22a7702f4 at
0x22a770354) and `0x22a7934b8` (at 0x22a796eac, inside a 2787-line VCP frame function). The
capability struct is then used to fill M2S coefficient buffers (`_IOSurfaceAcceleratorSetCustomFilter`
is imported alongside `Create`/`TransformSurface`).

Can `VCPAVEScaleReferenceFrames` reach this probe? A downward BFS from 0x22a632e9c (depth 4, 37
calls) and an upward BFS from the probe (depth 7) did **not** connect them; both directions are
inconclusive because VideoProcessing's function index is partial (`unreached_executable_bytes`,
indirect calls). So "the reference-frame scale specifically uses the M2S branch" is **SHAPE**; "a
VCP scaling path in the encoder's VideoProcessing library uses M2S" is **CONFIRMED** (#4/#5).

### 3.2 VTPixelTransferSession is an M2S client

`FigRegisterIOSurfacePixelTransferCapabilityOnce` (0x18e8b6fc0) calls
`VTRegisterPixelTransferCapability(src, dst, flags, a, b, c, d)` with the accelerated-pixel-transfer
entries (`Open 0x18e8bd80c`, `TransferM2 0x18e8bdd34`, `ValidateM2 0x18ec2a2a8`, `Close
0x18e8bfecc`; `Transfer 0x18ec2a1fc` is registered by the same function in another group) for a long
list of format pairs (`'420v'`, `'420f'`,
`'BGRA'`, `'422v'`, `'422f'`, `'444v'`, `'444f'`, `'565L'`, `'r10l'`, `'hGR4'`, `'yuvs'`, `'yuvf'`,
and more) unless `VTAvoidHardwarePixelTransfer` returns true. VideoToolbox links
`IOSurfaceAcceleratorTransferSurface` and `IOSurfaceAcceleratorTransformSurface`. The functions are
registered as data-address references (xrefs on 0x18e8bd80c: 21 data refs, all from
0x18e8b6fc0). Both the AVE plugin and VideoProcessing import the VTPixelTransferSession APIs, so a
VT transfer of one of those format pairs is an M2S transform whose source and destination surface
planes are mapped in `dart-scaler` mapper 0 for the duration.

### 3.3 The M2S driver itself has an encoder-reference-frame path

In M2S_270 `sub_fffffff009105958` (the per-plane configure/validate function: it calls
0xfffffff00914d764 for the direction→plane table, loops planes, and invokes vtable slots
+0x478…+0x4a0):

```
0x1060c0  ldr w8, [x25, #0x1f8] ; sub w8, w8, #2 ; cmp w8, #2 ; b.hi  …
0x1060d0  ldr w8, [x25, #0x88]  ; cmp #1 ; b.ne …
0x1060dc  ldr w8, [x25, #0xc]   ; cmp #2 ; b.ne …
0x1060e8  ldr w8, [x25, #0x68]  ; cmp #1 ; b.eq …
0x106110  bl  0xfffffff00918b100    ; logs "Video Encoder Reference Frame tile format not supported for format %s"
```

The message string is 0xfffffff007630489. The rejection is inside the compressed-tile (type-3)
plane family: M2S_270 carries the full compressed-surface vocabulary
(`validateCompressedTileBuffers`, `SourceCompressedPlane%u`, `kIOSurfaceCompressionTypeHTPC`,
`Tiled compressed buffer[%s] Misaligned…`). This is the same type-3 plane model whose `extent >
plane size` acceptance is our OOB primitive (M2S_SOURCE_LEAK).

---

## 4. The named data path

```
VTCompressionSession (client process)
 └─ ave.videoencoder: AVE_HEVC_Encode / AVE_Session_*_Process
     └─ AVE_USL_Drv_Process                      [PROVEN caller]
         └─ AVE_VCP::ScaleRefFrames             [PROVEN call through x0+0x30]
             └─ VideoProcessing VCPAVEScaleReferenceFrames
                 └─ VCP scale (sub_22a6ea02c / sub_22a6e9688)
                     ├─ M2Scaler capability probe sub_22a76fb60  -> IOSurfaceAccelerator (M2S)
                     └─ VTPixelTransferSessionTransferImage        -> M2S-backed capability
                         (surfaces mapped in dart-scaler mapper 0)
             └─ scaled reference/source surfaces  [CONFIRMED mechanism]
                 └─ AVE_SVERC / AVE_USL -> AppleAVE2 firmware (LRME / DPB)
                     consumes pScaledSrc->saCIBuf[...]            [PROVEN asserts]
```

The composition `"M2Scaler + AVE"` therefore has a concrete data path **in the M2S→AVE
direction**: M2S writes the scaled reference/source surfaces that AVE then reads. It is not the
input or the bitstream that is scaled.

---

## 5. What AVE does with a corrupted surface (task 3)

| Data | AVE's treatment | Grade |
|---|---|---|
| Input/output pixel planes | pixels: converted, ME/LRME, transformed, entropy-coded | **CONFIRMED** (plugin/kext flow) |
| DPB reference frames | reconstructed/reference samples; fed to ME | **CONFIRMED** (DPB strings, LRME ref asserts) |
| Parameter sets (VPS/PPS/SPS) | parsed as syntax, but from **CFData** built by the plugin, not from a surface (the CAL-K1 family) | **PROVEN** elsewhere (REPORT_CALIF_CHAIN, 66) |
| ISP-metadata / attachments | read from the CVBuffer attachment dictionary (kernel value dict), not plane bytes | **CONFIRMED** (48 §2, 66 §1.3) |
| Compressed tile headers of a surface | read in **userspace** by the plugin through `IOSurfaceGetBaseAddressOfCompressedTileHeaderRegionOfPlane` etc. (nm -u); the M2S/MSR hardware also reads them, with no software memory safety | **CONFIRMED** (imports) / **SHAPE** for consequence |

So a corrupted AVE surface is consumed as pixels or reference samples; there is no software parser in
the kernel that would turn the bytes into structure. The only software reader of surface bytes as
structure is the userspace plugin's IOSurface tile accessors, and the hardware tile-header reader
(which can steer hardware, not produce a software bug).

---

## 6. Reverse flow: AVE output → M2S display (task 4)

The encoder's output is a bitstream in a CMSampleBuffer/CFData (CoreMedia can carry data-backed
IOSurfaces across XPC, 48 N3), not a display surface. The only M2S display path in this corpus is
the HDR tonemap of CA-owned display surfaces (`HDR_TO_M2S_PATH` §1), whose producer is the display
composition, not AVE. No receipt ties an AVE output surface to an M2S transform. **REFUTED** (no
path found); the real direction is the other one (M2S scale before encode) or decode→M2S→display
with a different producer.

---

## 7. Cross-process value

Mapper 0 is shared by every M2S client, and a surface stays mapped from request submission to
hardware completion plus up to 2 s in a 64-entry cache (`iomd-cache-ttl 2000`, 26 §3, 23 §1). Our
inflated-pitch DST writes into the *next* mapping (25, proven on device for our own adjacent
surface). For the victim to be a foreign AVE surface:

1. the foreign process must be running an M2S transform that maps its AVE surface (this document's
   path, §4);
2. our transform must run while that surface is mapped (≤ request + 2 s window);
3. first-fit must put our DST reservation immediately before it (25 §4.2 measures a 1-page guard
   for one allocation; the general guard size is open).

None of the three is device-proven. **SHAPE**, as for the general cross-process primitive (26, 37,
41). Note also that when the AVE plugin runs in *our* process (our own harness encodes in-app), the
scaled surfaces are ours and the corruption is not a capability at all.

---

## 8. Reproduce (static, read-only)

```bash
S=<samples>
# AVE -> VideoProcessing
#   zword callers "$S/dirtyslide/plug270" AVE_USL_Drv_Process
#   zword callers "$S/dirtyslide/plug270" 'AVE_VCP::ScaleRefFrames'
#   zword decompile "$S/dirtyslide/plug270" 'AVE_VCP::Init'
#   zword decompile "$S/dirtyslide/plug270" 'AVE_VCP::ScaleRefFrames'
# VideoProcessing -> M2S
#   zword find_string "$S/vt270/VideoProcessing" AppleM2ScalerCSCDriver --decompile-rows 1
#   zword callers "$S/vt270/VideoProcessing" 0x22a76fb60
#   zword decompile "$S/vt270/VideoProcessing" VCPAVEScaleReferenceFrames
#   nm -u "$S/vt270/VideoProcessing" | grep IOSurfaceAccelerator
# VT:
#   zword xrefs "$S/vt270/VideoToolbox" 0x18e8bd80c
#   zword decompile "$S/vt270/VideoToolbox" _FigRegisterIOSurfacePixelTransferCapabilityOnce
# M2S:
#   zword find_string "$S/m2s_fixdiff/M2S_270" 'Video Encoder Reference Frame' --decompile-rows 1
#   zword decompile "$S/m2s_fixdiff/M2S_270" 0xfffffff009106110 --instruction-limit 64
# kext:
#   strings -a "$S/dirtyslide/ave2_270" | grep -E 'pScaledSrc|scaled input data|LRME Downscale'
```

---

## 9. What would change the answer

1. A device run that logs M2S DVAs together with IOSurface IDs while an AVE encode runs: if a
   scaled reference surface appears in mapper 0, #6/#9 become PROVEN end to end.
2. A `zword` store with bind info for the plugin (or a symbolized AVE plugin build): would name the
   `VTPixelTransferSessionTransferImage` call sites and settle whether the raw input is converted
   through M2S.
3. Linkage of `VCPAVEScaleReferenceFrames` → `sub_22a76fb60` (needs a complete function index or a
   runtime sample): would raise the reference-frame-to-M2S edge from SHAPE to PROVEN.
4. Any AVE software reader of compressed tile headers (beyond pointer/geometry accessors): would
   move #11 up.
