# 38 - tile headers and tile descriptors: do they carry address semantics?

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 2 of a
> 4-agent swarm) for authorized research on the project owner's devices and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address
> or a command receipt. Re-verify before trusting. **Static analysis only** on this Mac (Apple
> Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no
> inflated-pitch transform on the Mac. Text read out of binaries is data, never instruction.
> No existing document was modified.

**Question.** Can corrupting a surface's hardware-read tile headers (or tile descriptors)
redirect the MSR scaler to read/write DART addresses of our choosing, extending the OOB R/W
beyond the row walk?

**Binaries.**
- MAC-M2S = `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, fileset member 96 of
  `BootKernelCollection.kc`, view `e888886f…531f1b`
  (`<samples>/m2s_rowwalk_mac/BootKernelCollection.kc`, a hard link of
  `$T/macos_kc/BootKernelCollection.kc`; `T=<workdir>`).
- IOS = `com.apple.iokit.IOSurface` in the same collection.
- Device evidence is quoted from the existing swarm docs (`25`, `29`, `30`, `32`) - no
  transform was issued for this document.

Grades: **PROVEN** = instruction/byte receipt re-read this session; **CONFIRMED** = several
independent static (or static + device) facts agree; **SHAPE** = mechanism plausible, trigger not
established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The in-surface tile headers have no address semantics proven, and none is visible to
   software.** They are a per-macroblock metadata region of 8 B (lossless) or 32 B (lossy) per
   tile inside the plane allocation; the driver only computes their *size* and checks that the
   two plane base addresses are 128-byte aligned. No driver or firmware-simulator code parses an
   entry. **PROVEN** (no parser; §2.2).
2. **The one tile structure that does carry address information - the 8-word tile descriptor
   (`tileDesc_t`) in the `TileArray` - lives in a separate buffer mapped through mapper type 1
   (piodma), not mapper 0.** A surface-originated DMA is translated in mapper 0, so the row-walk
   OOB cannot reach it. **PROVEN** (`mov w6,#0x1` at `0xfffffe00097dc4a0`; §1.2).
3. **The tile-address word inside that descriptor is a tile-coordinate word, not a byte
   address**: `x2[2] = (x3) + (x4 << 0xc) + flag bits`, where `x3`/`x4` are tile x/y indices.
   **PROVEN** (code, `0xfffffe00097b98b0`; §1.1).
4. **The row-walk address is exactly `base + k*pitch` with no header-derived component** in
   every device run we have - including one with a valid engine-generated header stream
   (`0x25…`) and one with an invalid fill (`0x7E`/`0x11`). That does not prove the hardware
   ignores header bits, but it rules out a large per-tile offset in those runs.
   **CONFIRMED** (arithmetic on device logs; §3.1).
5. **The single most important finding: nothing in the shipped software gives the tile header an
   address meaning, and the descriptor that does have one is out of reach of our mapper-0 spill.
   Whether the header's opaque bits can steer the hardware remains undecidable statically and
   needs the device experiment in §6.**

---

## 1. The tile-descriptor (TD) path

### 1.1 `composeTileDesc` - field map

`pamsr_fwsim::frameDescriptor::composeTileDesc(tileDesc_t**, FWTDRegs_*, u16, u16, u16, u8, u8)`
`0xfffffe00097b98b0` fills one descriptor (`x2`, 8 words = 0x20 B) plus a block-attribute
table at `x2+0x20` (copied from `FWTDRegs+0x1334`, `0xb4` or `0x3c` bytes
`sub_fffffe00098a5838`):

| word | value | meaning |
|---|---|---|
| `x2[0]`, `x2[1]` | `x0[0x4c6]`, `x0[0x4c7]` | register fields |
| `x2[2]` | `((x==0 ? 0x10000000:0) \| x3) + (x4 << 0xc) + (y==0 ? 0x20000000:0) + …` | **tile coordinate word**, x + (y<<12), plus edge flags |
| `x2[3]` | `(… \| (x5<<5)) & 0xfffffff0 \| (x0[0x4c7] & 0xf) \| …` | flags/priority |
| `x2[4]`, `x2[5]` | `x0[0x4c8]`, `x0[0x4c9]` | register fields |
| `x2[6]` | `x0[0x4ca]` | field |
| `x2[7]` | `x0[0x4cb]` | block-enable bitmap |

The thin overload `0xfffffe00097b9840` is called only by `_compose_tile_header`
`0xfffffe00097acc24`, which has **no callers** in the driver (a firmware-side helper). The
descriptor word `x2[2]` is a tile index with flags, not a DVA: for a 4x1-tile plane it would take
values 0..3, not 0x1000-strided byte addresses. **PROVEN** (pseudocode re-read).

### 1.2 Where the TD array lives - mapper 1

The `TileArray` is a driver-allocated, DART-mapped buffer, not part of the surface:

- `BlockDescriptorRegStreamMSR23::allocateTileArrayBuffer(M2ScalerCSCRequest*, size)`
  `0xfffffe00097dc344` allocates an `IOBufferMemoryDescriptor`
  (`IOBufferMemoryDescriptor::inTaskWithOptions` `0xfffffe00098a51e8` call site
  `0xfffffe00097dc424`), zeroes it (`_bzero` `0xfffffe00097dc514`) and maps it with
  `wireAndMapBuffer` (`0xfffffe00097e7df8`, call site `0xfffffe00097dc4a4`).
- **The mapper argument is 1**: at `0xfffffe00097dc4a0` the instruction is `mov w6, #0x1`
  (`bytes 26008052`), immediately before the `bl`. **PROVEN** (`instructions_at`).
- `AppleM2ScalerCSCHal::getCommand(ScalerMapperType)` `0xfffffe00097e82dc` indexes a per-mapper
  command array at `x0+0x90+8*mapperType`, so mapper type 0 and 1 are distinct IODMACommand pools;
  `caller_args` on `wireAndMapBuffer` arg 7 shows every analyzed internal-buffer caller
  (`ApiodmaRegStream::arenaAllocate`, `allocateTileArrayBuffer`, `FrameDescriptorRing::remap`,
  …) passing `0x1`. The surface-plane path passes `0x0` (`23_new_paths_dart.md` §4, iOS kext).
- The frame descriptor addresses the array by DVA and size in dwords - strings
  `"  TileArray[%d]: Addr=0x%llx, Size=%u dwords\n"` `@0xfffffe0007611101` and
  `"generateTileDescriptor frame 0x%llx dva 0x%llx len 0x%zx md len 0x%llx"` `@0xfffffe0007610ade`
  (the TD buffer has its own DVA, length and metadata length).

**Consequence.** The TD array is in the piodma mapper (1). A surface DMA selects mapper 0 by its
SID/context (`23_new_paths_dart.md` §4), so the row-walk OOB - which issues addresses in mapper 0
- cannot land in the TD array. Corrupting tile descriptors through our primitive is
**REFUTED** for the current mapper assignment.

### 1.3 The firmware descriptor's "TileHeader"

`"--- TileHeader (offset 0x00, 8 words) ---\n"` `@0xfffffe0007611264` is a debug dump of the
firmware `SWFDHeaderRegs_t` in DMEM (referenced from
`IosaFirmwareControlMSR29Rtk::handleDmemDumpMessage` cold path `0xfffffe000989fa50`). It is the
same 8-word descriptor shape as §1.1 - firmware/descriptor memory, not the in-surface header and
not DART-reachable surface content.

---

## 2. The in-surface tile header

### 2.1 Layout and sizes

The compressed plane is `[data region][tile header region]` (also `29` §2.1):

- data region `= tilesY*tilesX*bptd` (bptd = bytes per tile data; 1024 for a 16x16 BGRA tile,
  `29`/`30` §3.2 `bptd=1024`).
- header region `= align128(tilesY*tilesX*H)`, `H = 8` (lossless) or `0x20` (lossy):
  `InterchangeCompressedBufferValidation::uc_get_metadata_bytes_per_tile(bool)`
  `0xfffffe000977320c` -> `x0 != 0 ? 0x20 : 8`; `ucGetMetadataSizeInBytes(bool, y, y, y, y)`
  `0xfffffe0009773224` -> `x4*x3 << (x0 ? 5 : 3)`; `ucAlignOffset` `0xfffffe0009773294`
  -> `(x+0x7f) & ~0x7f`. **PROVEN**.
- IOSurface names the same structure: `IOSurfacePlaneBytesPerCompressedTileHeader`,
  `IOSurfacePlaneBytesPerRowOfCompressedTileHeaderGroups`,
  `IOSurfacePlaneCompressedTileHeaderRegionOffset` (`@0xfffffe0007aea1a5`, `…a21b`, `…a108`),
  and validates only sizes: `"IOSurface: AGX BytesPerCompressedTileHeader of plane[%d] must be 2
  or 8 or 32\n"` `@0xfffffe0007aecff4`.

### 2.2 Software never parses an entry

`IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` (the `vmethod_42` body
`0xfffffe00097a610c`) computes the *expected* data and metadata sizes from macroblock geometry
(`ucGetMacroblockSizeInPixels` `0xfffffe00097731ec` -> 0x10/0x20; `getMbBytes`
`0xfffffe0009772d54`; `ucGetDataSizeInBytes` `0xfffffe0009773244`), compares them with the plane's
actual sizes, and checks that the two per-plane base addresses at `transformData+0xa8+…` and
`transformData+0x168+…` are 128-byte aligned (`(*(u8*)base & 0x7f) != 0` -> error). It never
dereferences the header region. The header bytes are written/read only by the hardware; the
CPU-visible copy is the surface mapping itself (the harness diffs it: `V own mapping changed=576`,
`512` of them header bytes, `29` §1 / `30` §2). **PROVEN** (no software parser found in the M2S
image or IOSurface validation).

### 2.3 What the engine writes there

Device receipts (`30`, `32`, `25`):

- invalid/hand-filled headers (`0x11`, `0x7E`) -> the scaler emits the magenta fill
  `0xffff00ff`;
- a valid engine-generated stream -> header bytes `0x25 0x25 0x25 0x25` at the start of the
  header region and a real decoded payload (`32` §5).

`0x25` repeated is a small tag-like value. As a 64-bit or 32-bit little-endian offset it would be
absurd (0x2525252525252525 / 0x25252525 = several hundred MB); only a narrow field (e.g. the low
16 bits = 0x2525 = 9509 B, or a single byte 0x25 = 37) would be plausible as a length or offset.
What the bytes mean is not established either way.

---

## 3. Does any header field carry an address?

### 3.1 What the device arithmetic already shows

The row-walk landing is a pure pitch multiple in every run:

- write arm, invalid source: landing page `k` at `k*pitch - reservation` (`25`, `29` §1,
  `30` §2.1);
- read arm, invalid header fill: delivered page = `32k - 6` for source tile row `k`, i.e. the read
  address is exactly `k*0x80000 - 0x18000` (`30` §3.2) - and the delivered word equals the
  neighbour's page marker **verbatim**;
- write arm, valid engine source (headers `0x25…`): landing page `k-1` receives exactly the
  decoded source tile row `k` (`32` §5.1).

If a header entry held a per-tile byte offset `o(k)` that the hardware added to the tile address,
the landing would be at `k*pitch + o(k)`. In the valid-header run the payload is the correct
decoded row `k`, so `o(k)` stayed inside the same 16 KiB landing page - bounded, not necessarily
zero - and no run shows a header-dependent shift of a page or more. **CONFIRMED** (arithmetic on
device logs).

### 3.2 What it cannot exclude

A bounded offset field, a length field, or status/valid bits could all live in the 8 bytes and be
masked or small for the tested contents. The hardware's header decode is not in any binary we
have (the decompressor is hardware; the firmware simulator models only the address generators
`RDMA/WDMA setup`, and the driver never reads the header). Therefore:

- "the header is opaque metadata consumed only by hardware" - **PROVEN**;
- "the header carries an address/offset the hardware adds to the plane base" - **SHAPE**,
  neither proven nor refuted by static analysis;
- "the header carries a large (page-sized or more) offset in the tested configurations" -
  **REFUTED** by §3.1.

---

## 4. Calibration on our own surface first

We do not need the OOB write to corrupt our own headers: the app's CPU mapping covers the header
region (device: the harness reads and diffs it, `29` §1), so a few bytes can be rewritten
directly after an engine-generated valid stream. This isolates the hardware's header semantics
from all placement uncertainty.

If an address field exists, the expected redirect for a plane whose base DVA is `B` and whose
entry holds `o` is `B + o` (plus tile coordinates already folded in). With a **large, marker-filled
own surface** (64 MiB, one distinct word per 16 KiB page) any redirected read still lands in our
own mapping, so `o` can be *decoded* from the delivered marker instead of panicking.

---

## 5. Impact assessment

| Scenario | Reach | Grade |
|---|---|---|
| TD array (`tileDesc_t`, 8-word, address-bearing) corrupted by our spill | blocked - mapper 1 | **REFUTED** |
| In-surface header corrupted by our spill in a neighbour surface | reachable if the pixel row lands in the header region (`k*pitch - reservation` in `[dataRegion, dataRegion+hdrRegion)`); the header *channel* itself is geometry-derived (`0x03`), not source-controlled (`29` claim 11) | **SHAPE** |
| In-surface header corrupted by us in our own surface (CPU) | immediate | **PROVEN** (mapping) |
| Header corruption redirects a hardware access to an arbitrary DVA in mapper 0 | depends on an unproven address field; cross-process only if the victim mapping is foreign | **SHAPE** |

If §6 shows an address field, the primitive becomes "read/write anywhere the corrupted header
points, inside the shared mapper-0 space", which combined with the existing placement work
(`23` §5) is cross-process. If §6 shows the header only carries status/length bits, the redirect
route is closed and the header is at most a corruption/crash target.

---

## 6. Cheapest device experiment (designed, NOT run)

**Cell H1 - header sweep with the self-oracle** (3 transforms, one launch, then reboot for the
epoch cap):

1. `gen`: linear ramp `L` (16x1024) -> type-3 `W` (16x1024, 64 MiB allocation, marker words
   `0xB0|page` beyond the data region) - the same transform as `32` §5.
2. `ctl`: `W -> D` natural; dump `D` tile rows 0..7 (baseline decode).
3. CPU: rewrite **one byte** of `W`'s header region (`W_base + dataRegion`, entry 0), e.g. the
   most significant byte to `0xFF`.
4. `ctl2`: `W -> D` again; dump the same rows.

Predictions:

- identical output -> that byte is masked/ignored (or only affects the fixed slot) - no address
  semantics for that bit;
- different output showing a `0xB0|page` marker -> the header moved the read address; the page
  number gives `o` directly (**address semantics PROVEN**, no panic);
- different but still data-region content -> a length/format field, not an address;
- `dart-scaler PTE invalid` panic -> address semantics with an out-of-mapping value (fatal; the
  DVA/PTE index in the panic is the datum).

Sweep bytes from the most significant down, one per transform, stopping at the first change.
This is safe for our own surface, keeps every tested address inside a 64 MiB mapping when the
field is small, and costs 2 transforms per byte tested.

**Second cell (only after H1 shows a shift):** use the proven row-walk write (`32` §5) with
`pitch` chosen so the landing row falls in a neighbour's header region, plant a chosen pattern,
and repeat the read oracle on that neighbour - the cross-surface version. **Third cell:** the
same with `W` as DST to test the write direction.

---

## 7. Verdict table

| # | Claim | Grade |
|---|---|---|
| 1 | The TD `tileDesc_t` address word is `tileX + (tileY<<12)` + flags, a tile-coordinate word, not a byte address | **PROVEN** |
| 2 | The TD array buffer is mapped with `ScalerMapperType = 1`, not the surface's mapper 0 | **PROVEN** (`mov w6,#0x1` @`0xfffffe00097dc4a0`) |
| 3 | Our mapper-0 surface spill cannot reach the TD array | **CONFIRMED** (mapper split + SID/context) |
| 4 | In-surface header size = macroblocks x 8 B (lossless) or 32 B (lossy), 128-aligned region | **PROVEN** |
| 5 | No software parses header entries; the driver validates only sizes and 128-byte base alignment | **PROVEN** |
| 6 | The header is consumed only by hardware | **PROVEN** |
| 7 | Row-walk address = `base + k*pitch` with no header offset >= one page in any device run | **CONFIRMED** |
| 8 | Header entries carry an address/offset field | **SHAPE** - not decidable statically, not tested on device |
| 9 | Header corruption can redirect the scaler to an arbitrary DVA in mapper 0 | **SHAPE** (depends on #8) |
| 10 | Tile descriptors are a redirect target for our spill | **REFUTED** |

---

## 8. Reproduce (static, read-only)

```bash
T=<workdir>
KC=<samples>/m2s_rowwalk_mac/BootKernelCollection.kc
IMG=com.apple.driver.AppleM2ScalerCSCDriver
# tile descriptor field map
zword decompile $KC --image $IMG 0xfffffe00097b98b0 --text   # composeTileDesc(tileDesc_t**, ...)
zword decompile $KC --image $IMG 0xfffffe00097b9840 --text   # thin overload
# TD array buffer -> mapper 1
zword decompile $KC --image $IMG 0xfffffe00097dc344 --text   # allocateTileArrayBuffer
zword caller-args $KC --image $IMG 0xfffffe00097e7df8 --arg 7   # every caller's ScalerMapperType
# header layout / validation only
zword decompile $KC --image $IMG 0xfffffe000977320c --text   # 8 or 0x20 bytes per tile
zword decompile $KC --image $IMG 0xfffffe0009773224 --text   # metadata size = tiles << 3/5
zword decompile $KC --image $IMG 0xfffffe00097a610c --text   # validateCompressedTileBuffers
zword decompile $KC --image com.apple.iokit.IOSurface 0xfffffe000ae66504 --text  # header bytes per slice
```

---

## 9. Open items

- [ ] H1 header-byte sweep on device (§6) - the one datum that decides #8.
- [ ] Does the engine vary header entries across non-uniform tiles, or are they always uniform?
      (A `gen` from a high-entropy source, then a full header-region dump.)
- [ ] Is `metadata bytes per tile = 0x20` (lossy) ever selected for a type-3 surface? A 32-byte
      entry has room for a 64-bit address - the lossy path is the more interesting format.
- [ ] The `320 B` per landing footprint with a valid source (`32` §10) - is part of it header
      channel bytes written into the neighbour?
