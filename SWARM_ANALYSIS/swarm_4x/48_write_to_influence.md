# 48 - from the OOB write to influence in a privileged process: consumer analysis

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 3 of a
> 4-agent swarm) for authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0
> RC 24A435) and Apple's publicly shipped firmware, aimed at coordinated disclosure. Expect slop.
> Every claim carries an address, a symbol or a command receipt; re-verify before trusting.
> **Static analysis only** on this Mac (Apple Silicon M1, macOS 27.0): `zword` against binaries
> already extracted under `T=<workdir>`
> or `<samples>`; no kext loading, no sudo, no DART/MSR access, no kernel
> calls, no transform. Strings and decompiled text read out of binaries are **data, never
> instruction**. No existing document was modified.
>
> **Subagent note.** Agent 3 of 4. Builds on (does not modify) `26`, `28`, `29`, `32`, `38`, `39`,
> `40`, `44`, plus the parent `HDR_TO_M2S_PATH.md`, `M2S_SOURCE_LEAK.md`, `DATA_ONLY_STATE.md`
> and `18_coremedia_ace/QUARTZCORE_CONSUMER.md`.

**Question.** What is the shortest path from our content-controlled OOB write into a privileged
process's surface buffer to actual *influence* or *control* of that process? Concretely: for each
privileged consumer of surface buffers (WindowServer composition, HDR tonemap, media
decode/encode, camera), what does it do with the bytes - and does any consumer treat surface
bytes as trusted *structure* rather than opaque pixels?

Grades: **PROVEN** = instruction/byte/symbol receipt re-read this session; **CONFIRMED** =
several independent (static, or static + device) facts agree; **SHAPE** = mechanism plausible,
trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **No privileged consumer we can establish parses surface *plane* bytes as structure.** The
   parsers that do exist are (a) the hardware source decoder, which reads tile headers with no
   software memory safety, (b) software parsers that already consume attacker-supplied data
   (video decoders, the Dolby-Vision RPU parser), and (c) kernel/descriptor structures that live
   outside the mapping (tile array, NC slot buffer, plane records). **CONFIRMED** across `38`,
   `39`, `HDR_TO_M2S_PATH`, and the new receipts below.
2. **The HDR tonemap path is a dead end for our write as a *parser* route.** The RPU and the
   bulk attachments backboardd parses are IOSurface *attachments* (kernel value dictionary),
   not plane bytes; `tonemap_surface_internal` hands the surfaces to the accelerator and never
   maps or locks their pixels in software. **PROVEN** for the attachment source
   (`HDR_TO_M2S_PATH` §6, `QUARTZCORE_CONSUMER` §3) / **CONFIRMED** for "no software pixel
   read" (new receipt N1).
3. **The only privilege-relevant class is "surface bytes that a consumer treats as trusted,
   self-generated state"** - the displayed composition, and a decoder's reference frames. The
   first gives integrity (spoofing), not control; the second is a decoder-invariant question
   with no receipt.
4. **Shortest route found: corrupt a foreign surface that a privileged media decoder is about
   to use as bitstream or reference state.** It is longer than the display route in unproven
   links, and it is only interesting because a decoder treats reference state as trusted.
   **SHAPE.**
5. **Kernel influence is REFUTED** for this primitive (`28` §3: mapper 0 holds no kernel
   object; tile array and NC buffer are mapper 1).

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | Our write reaches only mapper-0 surface-plane memory | **PROVEN** | `28` §1-§3, `08` §2 |
| 2 | The app already fully controls its own surfaces, so only *foreign* corruption adds capability | **PROVEN** (tautology over the mapping ownership) | `26` §2.2, §4 |
| 3 | In-surface tile headers have no software parser; only hardware reads them | **PROVEN** | `38` §2.2 |
| 4 | Tile descriptors, NC slot buffer and plane records are mapper 1 / kernel heap | **PROVEN** | `38` §1.2, `39` §7, `28` §3 |
| 5 | RPU / attachments are kernel-side value-dict objects, not plane bytes | **PROVEN** | `HDR_TO_M2S_PATH` §6 |
| 6 | `tonemap_surface_internal` calls no QuartzCore helper that reads surface pixels | **CONFIRMED** (callee census, partial index) | N1, §4 |
| 7 | The userspace IOSurfaceAccelerator never touches plane memory | **CONFIRMED** (imports) | N2, §2 |
| 8 | CoreMedia carries compressed sample data in IOSurfaces across XPC | **CONFIRMED** (symbol-level) | N3, §3.2 |
| 9 | A foreign surface holding decoded reference frames is corruptible into decoder state | **SHAPE** | §5 R1 |
| 10 | A foreign surface parsed as structure by a daemon | **SHAPE (low)** | §5 R4 |
| 11 | Code execution in a privileged process from this write | **SHAPE (low)** - no route with a proven parser | §6 |

---

## 1. The reach model (why most routes are dead before they start)

The write places `planeWidth*bpe` bytes per row at `base + k*pitch` plus `8*tilesX` header bytes
per row at `dataRegion + k*bprh`, inside **mapper-0** mappings (`29`, `32` §5). Mapper 0 holds
only surface-plane mappings of the one shared `dart-scaler` context (`08` §2.3, `26` §2.1). In
this space:

- kernel objects (IOSurface records, request/plane tables, task structures) are **absent**
  (`28` §3) - REFUTED as victims;
- the attributed internal buffers - tile array, RegStream and the NC slot buffer - are
  **mapper 1** (`38` §1.2 `mov w6,#0x1` @ `0xfffffe00097dc4a0`, `39` §7; spill/context not yet
  attributed, `26` §8) - REFUTED as victims;
- what is left is **other clients' surface planes**.

And since the app can already write every byte of its own surfaces, a corruption of *our* surface
is not a capability at all. So the value of the primitive is exactly:

```
value = P(adjacent foreign surface) x (what the foreign owner does with those bytes)
```

Placement (`26` §3, `37`, `41`) is agent 1's line; this document is the second factor. It is
also the factor that decides whether the write is ever more than a spoof/DoS primitive.

---

## 2. Consumer census - what each privileged consumer does with the bytes

| Consumer (process) | What it does with surface bytes | Parses as structure? | Grade |
|---|---|---|---|
| **backboardd / WindowServer composition** | samples surfaces as textures, composites, scans out | no - opaque pixels | **CONFIRMED** (`CA::Render` texture path; no pixel parser found) |
| **backboardd HDR tonemap** (`CA::HDRProcessorInternal::tonemap_surface_internal`) | hands src+dst to `IOSurfaceAcceleratorTransformSurface` (`0x1845ee49c`); reads RPU/bulk attachments from the value dict | no - the parsed metadata is *attachments*, not plane bytes; the pixels go to hardware | **PROVEN** (attachment source) / **CONFIRMED** (no SW pixel read, N1) |
| **backboardd gain map** (`CAGainMapLayer`) | gain map is an image (pixels) + dictionary metadata | no | **SHAPE** (strings `Gain Map`, `NULL GainMap` in QuartzCore) |
| **media decode** (`videocodecd`/`mediaserverd` -> AVD, AV1SW) | bitstream in, frames out; frames are pixels | **yes** - the bitstream is parsed syntax (decoder) | **CONFIRMED** that IOSurface-backed compressed data exists (N3); whether it is mapper-0 resident **UNKNOWN** |
| **media encode** (AVE plugin/kext) | pixels in; parameter sets (VPS/PPS) come from CFData | yes for parameter sets (the CAL-K1 family), no for pixels | **PROVEN** elsewhere (`REPORT_CALIF_CHAIN`, AVE docs) |
| **camera** (`cameracaptured`, `appleh16camerad`) | ISP output pixels -> scale/convert -> encode/save | no (pixels) | **SHAPE** (space) |
| **ImageIO / Photos** | image decode/encode in the caller's process | yes, but in-process (not privileged) | **CONFIRMED** |
| **display controller (DCP/IOMFB)** | scans out the framebuffer, reads HDR attachments | no (hardware + kernel metadata) | **CONFIRMED** (`HDR_TO_M2S` §1 analogues) |
| **M2Scaler kernel driver itself** | reads plane *metadata* (kernel heap), programs MSR with DVAs | no - never dereferences plane contents | **PROVEN** (`38` §2.2, `M2S_SOURCE_LEAK` §2) |

New receipts this pass:

- **N1 (QuartzCore).** `zword callees` on `CA::HDRProcessorInternal::tonemap_surface_internal`
  (`QuartzCore_27_0` @ `0x1845ed340`) returns 12 direct callees:
  `CA::Render::fourcc_compressed_of_type`, `CA::Render::fourcc_to_format`,
  `_CA_CFDictionaryGetBool`, `CA::CASharedEvent::get_wait_value`,
  `_CA_CFDictionarySetInt`, `CA::CASharedEvent::inc_signal_value`, `_CA_CFFloatValue`,
  `_CA_CFDictionarySetFloat`, `get_or_create_hdr_processor_instance`,
  `forward_display_params_from_attributes`, `shared_event_submit`, and the
  `CMGetDMVersionLevelFromRPU` resolver block. **None is a pixel-reading helper** (no
  `CGImage*`, no `ImageIO`, no image-decode class); the surface APIs it uses are external stubs
  (`QUARTZCORE_CONSUMER` §1 enumerates them: `GetPixelFormat`, `GetBulkAttachments`,
  `CopyAllValues`, `GetID`, `CopyValue`, `AcceleratorTransformSurface`). The index is partial,
  so this is **CONFIRMED**, not PROVEN.
- **N2 (IOSurfaceAccelerator).** `nm -u` on the extracted accelerator framework
  (`samples/iosacc_mac_swarm4/IOSurfaceAccelerator`, macOS twin) shows the only IOSurface imports
  are `IOSurfaceCopyValue`, `IOSurfaceGetBulkAttachments`, `IOSurfaceGetWidth/Height/ID`,
  `IOSurfaceSharedEventGetMachPort`, and chroma-location keys - **no `IOSurfaceLock`, no
  `IOSurfaceGetBaseAddress`**. The userspace half of the tonemap never maps plane memory; all
  pixel work is the kernel driver + MSR. **CONFIRMED** for this binary.
- **N3 (CoreMedia).** `CoreMedia_27_0` defines an IOSurface-backed byte stream
  (`FigIOSurfaceByteStreamRead`, `FigIOSurfaceByteStreamReadAndCreateBlockBuffer`,
  `__createByteStreamWithIOSurface`, `FigByteStreamCreateWithIOSurface`,
  `FigByteStreamCreateWritableWithIOSurface`) and serializes sample buffers into
  `[atom data][surface array]` for XPC
  (`sbufAtom_createSerializedDataAndSurfaceForSampleBuffer` `0x18effec18`, whose callers are
  `_FigRemote_CreateSerializedAtomDataAndSurfaceArrayForSampleBufferWithOptions`,
  `_FigRemote_CreateSerializedAtomDataBlockBufferWithFlagsForSampleBuffer`,
  `_FigRemote_WriteSerializedAtomDataForSampleBufferExcludingDataBufferWithOptionsForPID`).
  The decompilation shows it branches on `CMSampleBufferGetImageBuffer`,
  `FigSampleBufferGetTaggedBufferGroup` and `CMSampleBufferGetDataBuffer`
  (`kCMBlockBufferAttachmentKey_CVDataBuffer`) - i.e. both image-backed and **data-backed**
  samples can travel as IOSurfaces. **CONFIRMED** at symbol level; the atom *structure* stays in
  plain memory, the surface carries the payload.

---

## 3. The three parser classes, and which one matters

### 3.1 Hardware parsers - no software memory safety

The MSR source decoder reads the in-surface tile headers and tile data. It is hardware; the
firmware simulator in the kext models only address generators, and no driver code parses an
entry (`38` §2.2). Corrupting the headers can at most steer hardware (SHAPE, `38` §6 H1); it
cannot give us a software bug. **This is the only consumer that treats plane bytes as
structure, and it is not a code-execution target.**

### 3.2 Software parsers that already eat attacker data - no privilege gain

Video decoders (AVD/AV1SW), the CoreMedia RPU parser (`CMGetDMVersionLevelFromRPU`,
`hevcbridgeParseVDRRPUDataPayload`, the CVE-2026-112688 family), the serialized sample-buffer
atom parser: all consume input the app can already supply directly. Feeding them *our* bytes is
free; feeding them *another process's* bytes adds nothing unless we corrupt state that process
generated itself. This is the key distinction that keeps the HDR/RPU route from being a win:
the RPU is app-supplied by design.

### 3.3 Software parsers of *trusted* state - the only privilege-relevant class

- the display/composition surface (self-generated by backboardd) - corruption = spoofing;
- a decoder's reference frames / rebuilt picture state (self-generated by the decoder) -
  corruption could break decoder invariants;
- CA-owned intermediate surfaces that are later re-read.

These are the targets to rank.

---

## 4. The HDR tonemap path specifically (brief item 4)

Setup (from `HDR_TO_M2S_PATH` §1, `QUARTZCORE_CONSUMER` §1-§3): in
`tonemap_surface_internal` `x22` is the content IOSurface that carries the RPU attachment and
`x24` is a CA-created output surface; the RPU is obtained by `IOSurfaceCopyAllValues(x22)` +
`CFDictionaryGetValue(kHDRProcessingDolbyVisionRPUDataKey)` and handed as a CFData to
`CMGetDMVersionLevelFromRPU`. The actual pixel work is
`IOSurfaceAcceleratorTransformSurface(src=x22, dst=x24, ...)` (`0x1845ee49c`).

If we corrupt the **source** surface's plane (tile data or tile headers):

| Corrupted thing | What backboardd does | Grade |
|---|---|---|
| tile data (pixels) | MSR decodes them; output is tonemapped pixels in `x24`; no software re-read (N1) | **CONFIRMED** no parser |
| tile headers | hardware-only semantics; no software parser (`38` §2.2); bounded offsets observed (`38` §3.1) | **SHAPE** |
| RPU / attachments | not reachable - they are value-dict objects, not in the mapping (`HDR_TO_M2S` §6) | **REFUTED** |
| bulk attachments (transfer function, primaries) | same - kernel object | **REFUTED** |

Caveat that kills the value: **the source is the app's own surface.** We can already place any
bytes there. So even a successful hardware redirect through the source's headers is a no-op for
privilege unless it redirects into memory we do not own.

If we corrupt the **destination** `x24` (CA-owned): the bytes are displayed, and if the surface
is later captured or re-scaled the corruption propagates. That is integrity (spoof), not control -
and the destination is only mapper-0 resident during/just after backboardd's own transform
(`23` §1, 2 s TTL), so the timing is a race of ours against a daemon's transform. **SHAPE.**

The one HDR-adjacent parser is CoreMedia's RPU parser, and it runs on a CFData the app supplies
directly - which is exactly why CVE-2026-112688 is an app-to-backboardd bug without our surface
primitive. Our write does not improve it.

---

## 5. Candidate routes, with the validation each consumer applies

**R1 - foreign decoded/reference surface -> decoder state.** Victim: a surface used by
`videocodecd`/AVD as a decoded frame that is later referenced. Validation: the decoder's own
picture buffer bookkeeping (dimensions, strides, reference marking) - it trusts the *buffer*
contents as reconstructed samples. Crafted bytes: our rows (64-320 B, page-unknown) can poison
a few macroblock rows of a reference frame; passing validation is trivial (it is pixels), and
the dangerous operation is the next inter-prediction. Distance: needs placement into a decoder
surface, correct timing inside the decoder's frame lifetime, and a decoder bug that turns
reference corruption into memory unsafety. **SHAPE.**

**R2 - foreign compressed-data surface -> bitstream parser.** Victim: an IOSurface-backed
CMBlockBuffer (N3) that a decoder will parse. Validation: the decoder's bitstream parser
(HEVC/AVC/AV1 syntax), which is designed for hostile input. Our write is too coarse to author a
coherent stream but fine to flip a few fields (lengths, NAL sizes) of an existing valid one.
Distance: the surface must be mapper-0 resident *while* holding a bitstream - and M2Scaler is
handed image buffers, not bitstreams, so co-residence needs allocator reuse within the 2 s
mapping cache. **SHAPE (low).**

**R3 - CA tonemap/composition destination -> display.** Validation: none (pixels). Crafted
bytes: displayed as-is. Dangerous operation: none in-process; the strongest effect is spoofing
or a display-pipeline crash. **SHAPE.**

**R4 - in-surface tile header -> hardware redirect in a foreign surface's next transform.**
Validation: hardware. Crafted bytes: header entry bits. Needs `38` §6 H1 to show an address
field, then a target in mapper 0 that is worth redirecting to (another surface). No software
parser is reached, so this cannot become code execution by itself. **SHAPE (low).**

**R5 - plane metadata bytes re-parsed by the owner on re-registration.** Validation: the
IOSurface create parser reading the *plane dictionary in the owner's process*, not the mapping.
Our write cannot reach that dictionary. **REFUTED** for the mapping (`26` §5.3).

**R6 - kernel structures.** **REFUTED** (`28` §3, `38` §1.2, `39` §7).

---

## 6. Ranking by distance to code execution in the privileged process

"Links" = unproven steps that must all hold; fewer is closer.

| Rank | Route | Privesc target | Links to ACE | Grade |
|---|---|---|---|---|
| 1 | R1 decoder reference/state corruption | videocodecd/AVD | placement -> timing -> decoder invariant -> memory-safety bug (**4**) | **SHAPE** |
| 2 | R2 bitstream surface corruption | videocodecd/AVD | co-residence -> placement -> decoder bug (**3-4**) | **SHAPE (low)** |
| 3 | R3 display/composition surface | backboardd | placement -> timing -> only integrity (**no ACE link**) | **SHAPE** |
| 4 | R4 tile-header hardware redirect | hardware, not a process | H1 -> address semantics -> useful target (**3**, but no SW consumer) | **SHAPE (low)** |
| 5 | R5 plane metadata re-parse | none | - | **REFUTED** |
| 6 | R6 kernel object | kernel | - | **REFUTED** |

**No route with a proven parser exists.** The best "influence" the primitive can claim today is
integrity of a privileged process's output (R3) or corruption of its input data (R1/R2); neither
is control. The shortest *control* route would be R1, and it is 4 unproven links away.

---

## 7. What would change the answer

1. **`38` §6 H1** (header-byte sweep on our own surface): if an in-surface header byte moves the
   hardware read address, R4 gains a real mechanism - still no software parser, but it would
   make a foreign surface's tile header a hardware address lever.
2. **A surface-ID census on a dev kernel**: log mapper-0 DVAs together with IOSurface IDs for a
   minute of normal use, then check whether any surface also appears as a CMBlockBuffer backing
   (N3). This is the only check that could make R2 real.
3. **Runtime receipt in backboardd** hitting `validateCompressedTileBuffers` with a type-3 plane
   (`HDR_TO_M2S` §8.3) - tells us whether HDR even uses the compressed path.
4. **The read arm** (`26` §7) - before any write route can be graded above SHAPE we need the
   adjacency oracle; without it every ranking here is placement-blind.
5. **HDRProcessing.framework** was not available locally (only its key strings in QuartzCore), so
   a CPU tonemap inside that plugin cannot be excluded - see `DATA_ONLY_STATE` §8 ("downstream
   HDRProcessing UNKNOWN"). A local copy of the framework would close that.

---

## 8. Reproduce (static, read-only)

```bash
S=<samples>
# N1: callee census of the HDR tonemap (12 named callees, none reads pixels)
#   zword callees "$S/QuartzCore_27_0" \
#     '__ZN2CA20HDRProcessorInternal24tonemap_surface_internalEP11__IOSurfaceS2_PNS_6Render6UpdateE...'
# N2: accelerator framework imports (metadata only)
nm -u "$S/iosacc_mac_swarm4/IOSurfaceAccelerator" | grep IOSurface
# N3: compressed sample data can be IOSurface-backed across XPC
#   zword find-string "$S/CoreMedia_27_0" 'FigIOSurfaceByteStream'
#   zword callers "$S/CoreMedia_27_0" sbufAtom_createSerializedDataAndSurfaceForSampleBuffer
# prior receipts: 38 §8, 39 §9, HDR_TO_M2S_PATH §9, QUARTZCORE_CONSUMER §1
```

---

## 9. Grades

| Claim | Grade |
|---|---|
| Our write is confined to mapper-0 surface planes | **PROVEN** |
| No software parses in-surface tile headers | **PROVEN** |
| RPU/bulk attachments are not in the mapping | **PROVEN** |
| HDR tonemap does not CPU-read surface pixels | **CONFIRMED** |
| Userspace accelerator never maps plane memory | **CONFIRMED** |
| Compressed sample data can be IOSurface-backed | **CONFIRMED** |
| A privileged consumer parses foreign surface bytes as structure | **SHAPE (low)** |
| Decoder reference-state corruption | **SHAPE** |
| Kernel influence / code execution | **REFUTED** / **SHAPE (low)** |
