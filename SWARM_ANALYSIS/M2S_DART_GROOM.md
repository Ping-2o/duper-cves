# M2S_DART_GROOM - can an app groom the M2Scaler DART IOVA allocator so the OOB write lands in a chosen neighbour?

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Static analysis only - nothing
> was run on a device. Every claim carries an address or a command receipt; re-verify before
> trusting. Written by an autonomous agent; expect slop.

**Question (from the parent session).** `AppleM2ScalerCSCDriver` 27.0 has a proven inverted extent
check (`validateCompressedTileBuffers`, see `M2S_OOB_PRIMITIVE.md`). Can the app groom the DART
IOVA allocator so that the accepted over-extent write lands in a chosen neighbouring buffer?

**Short answer.**

- **Aperture**: `dart-scaler` in the device tree is a 16 KiB-page DART with `vm-base =
  0x10000000000` and `vm-size = 0x30000000000` - a **3 TiB** IOVA window (201,326,592 pages),
  shared by every client of the M2Scaler. Two mapper children (`reg = 0` scaler, `reg = 1`
  piodma) hang off it.
- **Allocator**: an address-ordered interval tree of 32-bit **page** ranges (`IODARTVMSpace`:
  start `+0x50`, count `+0x54`, end `+0x58`; RB children `+0x10/+0x18`). Requests are rounded up
  to the 16 KiB page granularity. The MPM variant has an explicit rotating next-allocation
  cursor (`+0x50`, `setNextAllocation`); the Generic variant has no cursor and is
  address-ordered (first-fit).
- **App influence**: the app chooses surface geometry/format/plane metadata, how many surfaces
  exist, and the order/timing of presents and releases. It never chooses a DVA. Mappings are
  cached per mapper (`iomd-cache-size = 64`, `iomd-cache-ttl = 2000`) and are page-granular, so
  sizes and lifetime are steerable and adjacency is achievable by spray/hole-fill.
- **Spill size**: `extent - plane size`, where `extent = mbRows * stride * MBH` (27.0). With a
  normal stride it is a few MB; inflating the plane stride makes it tens to hundreds of MB
  (GB-scale arithmetic is possible), i.e. thousands of 16 KiB pages - far more than one mapping.
- **Best neighbour**: another IOSurface DMA mapping in the same mapper (another M2Scaler client,
  including privileged daemons). Internal scaler DMA buffers (RegStream / spill / NC / context)
  are mapped through the same request machinery, so they are the high-value target if they
  share the mapper; ANE buffers are **not** (separate `dart-ane`).
- **Grade**: **GROOMABLE = YES in principle** (CONFIRMED allocator/sharing facts, SHAPE for
  deterministic neighbour targeting). The resulting primitive is a controlled-content OOB
  write - and, on the source side, an OOB read/leak - into a groomed adjacent DMA mapping. It is
  a strong cross-process leak and a plausible escalation seed, but a "strong KRW seed" only if
  the neighbour is a kernel-owned DMA buffer, which is not yet proven.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Where is the IOVA aperture defined and how big | `dart-scaler` node: `vm-base 0x10000000000`, `vm-size 0x30000000000` (3 TiB), `page-size 16384` | **PROVEN** (device tree) |
| 2 | Allocator data structure | Address-ordered interval tree of page ranges; node start/count/end at `+0x50/+0x54/+0x58`; RB children `+0x10/+0x18` | **PROVEN** (code) |
| 3 | First-fit or next-fit | MPM: next-fit (cursor at `+0x50`, `setNextAllocation`). Generic: no cursor, address-ordered (first-fit by tree order) | **CONFIRMED** |
| 4 | Size rounding | Requests rounded up to a multiple of the DART page (16 KiB) before allocation | **PROVEN** |
| 5 | Are mappings long-lived / cached | Yes: per-mapper cache of 64 entries, TTL 2000, refcounted reuse by (md, offset, length) | **PROVEN** (device tree + code) |
| 6 | What can the app influence | Surface size/format/plane dict, number of surfaces, mapping order and lifetime. Not the DVA | **CONFIRMED** (CA path inherited) |
| 7 | Can the app place a target right after our plane mapping | In principle yes: pack, free a hole of the right size before the target, allocate ours (first-fit fills it) | **SHAPE** |
| 8 | Achievable spill size | `extent - plane size`; MBs normally, 100s of MB with an inflated stride, GB-scale arithmetic | **CONFIRMED** (arithmetic) |
| 9 | Same-aperture neighbours | Other clients' IOSurface mappings; internal scaler DMA buffers (same machinery, mapper sharing unproven) | **CONFIRMED / SHAPE** |
| 10 | ANE as neighbour | No - `dart-ane` is a different DART | **REFUTED** |
| 11 | Kernel object as neighbour | Not in the DART aperture; only DMA-mapped memory descriptors | **REFUTED** (as a class) |
| 12 | Overall groomability | Yes in principle; target selection probabilistic, needs dynamic confirmation | **CONFIRMED/SHAPE** |

---

## 1. The aperture (dart-scaler)

Parsed from the 27.0 device tree
(`ipsw extract --dtree iPhone17,5_27.0_24A435_Restore.ipsw` -> `DeviceTree.v59ap.im4p`,
`ipsw dtree ... --json`):

```
/arm-io/dart-scaler
    compatible = dart,t8110        dart-options = 37 (0x25)
    page-size  = 16384             (0x4000)
    vm-base    = 1099511627776     (0x10000000000)
    vm-size    = 3298534883328     (0x30000000000)   -> 201,326,592 pages
    reg        = {addr 0x81260000, size 0x20000}
    children: mapper-scaler (reg 0), mapper-scaler-piodma (reg 1)
/arm-io/dart-scaler/mapper-scaler
    iomd-cache-size = 64           iomd-cache-ttl = 2000
/arm-io/dart-scaler/mapper-scaler-piodma
    iomd-cache-size = 64           iomd-cache-ttl = 2000
/arm-io/scaler0
    iommu-parent = [190, 191]      (the two mappers above)
```

Receipts for the same numbers (decimal in the DT JSON): `vm-base 1099511627776`,
`vm-size 3298534883328`, `page-size 16384`, cache `64`/`2000`.

Consequences:

- DVAs start at `0x10000000000`. The `DVA 0x%llx` in
  `mapBufferOnDartGatedIfNeeded`'s log is a value in this window.
- The window is large but the allocator is address-ordered and starts at the base, so
  **allocations naturally pack into the low end**; you do not need to fill 3 TiB to get
  adjacency. A few hundred MiB of live surfaces occupies a dense contiguous run.
- The two mapper children are distinct DART instances (`reg = 0` / `reg = 1`). Whether they
  share the same IOVA window is a device-tree semantic not proven here; separate instances
  normally mean separate translation contexts.

## 2. Allocator behaviour

### 2.1 Objects and tree layout

`IODARTVMAllocator` / `IODARTVMAllocatorGeneric` / `IODARTVMSpace` (all in
`com.apple.driver.IODARTFamily`). From the vtables and decompiled methods:

- `IODARTVMSpace` is a range record. `sub_fffffff009fe5c34` treats a node as
  `{ start: u32 @+0x50, count: u32 @+0x54 }` and computes `end = start + count`; the tree walks use
  child pointers at `+0x10` (left) and `+0x18` (right) (`sub_fffffff009fe5c64`).
- `sub_fffffff009fe5c64(alloc, &root, addr)` is the address-ordered lookup: descend left when
  `addr < start`, right when `addr` is past the node's end, return the containing node.
  `sub_fffffff009fe5c34` splits a containing node into `[addr-start, end-addr]`.
- `sub_fffffff009fe5dfc(alloc, n)` returns the n-th node in address order (walk to the rightmost
  node, then n-1 in-order successors) - a "find free slot by index" helper.
- These are **page numbers**, not bytes: the mapper shifts a node's `+0x50` left by the DART page
  shift before programming hardware (`sub_fffffff009fdc3d4`: `(u32)v22->field_50 << shift`).

### 2.2 Size rounding and page accounting

`IODARTMapper::iovmAllocate` (`sub_fffffff009fdb734`, vtable slot 170) computes the page count
from the length and the page mask (`v17 = (length + mask) >> shift`, `mask = (1 << shift) - 1`),
then calls the allocator with that page count. The helper `sub_fffffff009fde67c` rounds the
`offset + length` request up to a multiple of the granularity kept at `mapper+0x120+0x4c`
(the DART page on this node, 0x4000). So **the allocation unit is whole 16 KiB pages**, and an
IOSurface of length L consumes `ceil(L / 0x4000)` pages (plus any in-page offset effect).

### 2.3 First-fit vs next-fit

- `IODARTVMAllocatorMPM::vmAlloc` (`0xfffffff0095f6244`, AppleSEPManager) keeps a cursor at
  `alloc+0x50`: if it is non-zero it tries to allocate at exactly that address, otherwise it asks
  the DART for an address for the requested size; after a successful map it clears the cursor
  and advances it. The symbol `IODARTVMAllocatorMPM::setNextAllocation(uint32_t)` exists in the
  same image. That is **next-fit / rotating**.
- `IODARTVMAllocatorGeneric` has no such cursor (its vtable and methods contain none of the
  `+0x50` next-allocation logic); it is the plain address-ordered tree, i.e. **first-fit**.
- Which one `dart-scaler` uses is not directly proven. MPM is instantiated in
  `AppleSEPManager` and the SEP DART node carries `vm-reserve`/`allow-vm-reserve-mapping`;
  `dart-scaler` carries neither, so the default Generic (first-fit) is the likely case. Both
  variants are still shared, page-granular interval allocators - the grooming argument below
  works for either, with first-fit being more deterministic.

### 2.4 Mapping lifetime and cache

`sub_fffffff009fdbd1c` looks a mapping up by `(memory descriptor, offset, length)`
(`sub_fffffff009fd96c8`) and, on a hit, bumps a refcount (`node+0x40 += 1`) instead of
re-allocating. The mapper nodes advertise `iomd-cache-size = 64` and `iomd-cache-ttl = 2000`,
so up to 64 mappings per mapper can stay resident for ~2 s after last use. This is the property
that makes grooming practical: mappings do not vanish immediately after a frame.

### 2.5 Who shares the space

`mapBufferOnDartGatedIfNeeded` (`0xfffffff0090efb10`) is called from exactly one function,
`0xfffffff0090ec2d0`, twice (DEST and SRC plane programming). Every IOSurface that passes
through the M2Scaler is mapped into this space, for every client process that uses the
accelerator (backboardd/WindowServer, media daemons, camera, apps). The space is therefore
**shared across processes**, not per-app.

## 3. What the app can influence

From the inherited CA path (`HDR_TO_M2S_PATH.md`, `CA_INTERCHANGE_SURFACES.md`) and the
allocator facts above:

| Knob | How | Effect on DART layout |
|---|---|---|
| Surface width / height / pixel format / bpp | app content and `IOSurfaceCreate` | mapping size (`ceil(L/16K)` pages) |
| Plane dictionary (offsets, stride, plane count, metadata) | creation-time `IOSurfacePlaneInfo` (type 3 / address format 5 accepted by the parser) | plane-vs-surface geometry, extent, where the spill starts |
| Number of concurrent surfaces | many layers, queued frames, retained surfaces | fills the 64-entry cache and the contiguous run |
| Order / timing | present order, release order, TTL | which mapping is placed where; hole creation |
| DVA / neighbour | - | **not controllable**; allocator decides |

The app cannot see DVAs (no address leak here) and cannot pin a specific neighbour, but it can
shape sizes and sequences. That is exactly the input a heap-grooming strategy needs.

## 4. Spill size

From `M2S_OOB_PRIMITIVE.md` (27.0, `0xfffffff009091250`-`0xfffffff009091264`):

```
mbRows = ceil((MBH + planeH - 1) / MBH)      MBH = 16 or 32
extent = mbRows * stride * MBH               all 64-bit multiplies
spill  = extent - planeSize                 (accepted whenever extent >= planeSize)
```

`stride` is the 32-bit per-plane pitch from the request table, `planeH` the plane height. Worked
numbers (BGRA-like 4 Bpp, MBH = 32):

| Surface | nominal stride | extent | plane size | spill |
|---|---|---|---|---|
| 1920x1080 | 7680 | 35 * 7680 * 32 = 8.60 MB | 8.29 MB | 0.31 MB |
| 1920x1080 | 15360 (2x) | 17.20 MB | 8.29 MB | 8.9 MB |
| 3840x2160 | 0x4000 | 36.18 MB | 33.18 MB | 3.0 MB |
| 3840x2160 | 0x40000 | 578.8 MB | 33.18 MB | 545 MB |
| any | 0xffffffff | ~GB-TB arithmetic | small | enormous |

So the spill is not a fixed few bytes: it is **`(stride / effective-row-bytes) x plane size`**
and can cover thousands to millions of 16 KiB pages. Even the modest case crosses one or two
16 KiB pages; a 2x stride crosses hundreds of mappings at 64 KiB each.

Important bound: the transfer stops at the first **unmapped** DART page (fault, partial writes
persist). Grooming therefore only has to make the *first* pages after our mapping mapped and
interesting - not the whole spill.

## 5. What is the ideal neighbour?

| Candidate | Same IOVA space? | Value | Grade |
|---|---|---|---|
| Another IOSurface mapped by M2Scaler (other client / daemon / app) | Yes - same mapper by construction | corrupt/leak another process's surface; if the owner is backboardd/WindowServer, a privileged-process primitive | **CONFIRMED** (space), **SHAPE** (targeting) |
| Internal scaler DMA buffers: RegStream blocks, spill buffer, NC row/column, context save (`Dart Error req %d, ...` strings; mapped via `sub_fffffff0090d0894` -> same `IODMACommand` DVA machinery as surfaces) | Likely - same request object and DVA table; exact mapper sharing unproven | corrupting a kernel-built register-command stream = strongest seed (firmware/kernel control) | **CONFIRMED** (machinery) / **SHAPE** (shared mapper, adjacency) |
| PIODMA command buffer (`mapper-scaler-piodma`, reg 1) | Unproven - separate DART instance | kernel descriptor memory | **UNKNOWN** |
| ANE / M2S buffer on `dart-ane` | No - different DART (`/arm-io/dart-ane`) | - | **REFUTED** |
| Kernel object / DART page tables | No - page tables are physical memory, not mapped in the IOVA space | - | **REFUTED** |
| Firmware shared memory | No evidence it goes through this mapper | - | **UNKNOWN** |

The best realistic neighbour is therefore **(a) an internal scaler DMA buffer if it shares the mapper,
else (b) another M2Scaler client's IOSurface**, preferentially one owned by a privileged daemon.

## 6. Grooming recipe (for a later dynamic pass)

1. **Pack.** Create many surfaces of a known size and drive them through the HDR/M2S path so they
   are mapped; first-fit packs them contiguously from `0x10000000000`. Keep them alive (the
   64-entry cache + retained IOSurfaces).
2. **Place the victim.** Map the target surface (or let a daemon map its surface) in that run.
3. **Hole.** Release one surface immediately before the victim; with first-fit the freed page
   range is the first candidate for the next allocation of matching size.
4. **Occupy.** Trigger a transform whose surface has exactly that page count; it fills the hole,
   placing our plane mapping directly before the victim.
5. **Overflow.** Re-issue the transform with an inflated plane stride (passes stride-min/alignment
   checks, makes `extent >> planeSize`). The tiled write runs off our plane into the victim.
6. **Calibrate.** Start with our own victim surface filled with a marker pattern and a
   marker source image; read the victim back to learn the tiled mapping of source pixels to
   spilled bytes, then invert it for content control.
7. **Leak first.** The SRC direction uses the same inverted check and returns the over-read into
   our output surface - a cross-process read/leak that needs no target content.

Caveats: the space is shared with other processes, so a hole can be stolen; retry. TTL (2 s)
means the run must be quick or the surfaces must be kept active. The exact allocator variant
(first-fit vs next-fit) changes determinism, not feasibility.

## 7. Grade and resulting primitive

- **Allocator behaviour**: shared, page-granular, address-ordered interval allocator with
  refcounted cached mappings - **PROVEN/CONFIRMED**.
- **App influence over sizes and ordering**: **CONFIRMED**; influence over exact placement:
  **SHAPE**.
- **Spill size**: **CONFIRMED** (arithmetic), bounded in practice by the first unmapped page.
- **Best neighbour**: cross-process IOSurface - **CONFIRMED same space**; internal DMA buffer -
  **SHAPE**, the high-value case.
- **GROOMABLE**: **YES (in principle)**. The primitive is a controlled-content OOB **write**
  into a groomed adjacent DMA mapping and a controlled-length OOB **read/leak**. As a KRW seed:
  strong if the neighbour class is a kernel-owned DMA buffer (unproven), medium as a
  cross-process surface corruption/leak otherwise.

## 8. Reproduce

```bash
T=<workdir>
# device tree
mkdir -p $T/dtree270 && cd $T/dtree270
ipsw extract --dtree "<firmware>/iPhone17,5_27.0_24A435_Restore.ipsw"
ipsw dtree 24A435__iPhone17,5/Firmware/all_flash/DeviceTree.v59ap.im4p --json > dt.json
# allocator / mapper code (kext carved from the 27.0 kernelcache)
cd $T/dart_an
ipsw kernel extract "<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5" \
  com.apple.driver.IODARTFamily -o ./carved
zword kernel "<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5" \
  --view classes --query IODARTVMAllocator --store .zword
zword decompile "<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5" \
  0xfffffff009fdb734 --kext com.apple.driver.IODARTFamily --store .zword   # iovmAllocate
zword decompile ... 0xfffffff009fe5c64   # address-ordered lookup
zword decompile ... 0xfffffff009fde67c   # page rounding
zword decompile ... 0xfffffff0095f6244   # MPM next-fit vmAlloc
# surface side (M2Scaler kext)
cd $T/m2s270
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090efb10 --store .zword
zword callers   com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090efb10 --store .zword
```

## 9. Open items

- Which allocator variant `dart-scaler` instantiates (Generic first-fit vs MPM next-fit).
- Whether `mapper-scaler` and `mapper-scaler-piodma` share one IOVA window.
- Whether the internal RegStream/spill/NC buffers are allocated from the same mapper as surface
  planes (would raise the primitive from cross-process to kernel-controlled DMA memory).
- Dynamic confirmation of adjacency (DVA logging is available via the driver's own
  `mapBufferOnDartGatedIfNeeded` log on a development kernel).

---

## 10. Follow-up - resolving the extent inputs from the userspace side

> Same notice. Static analysis of the 27.0 dyld shared cache and the 27.0 M2Scaler kext.
> Nothing was executed.

**Question.** The validator reads `stride = half+0x18`, `B index = half+0x10`,
`MB selector = half+0x1f4`, and `P` from a surface accessor. Are these derived from the
`TransformSurfaceData` request that `IOSurfaceAccelerator.framework` builds? If we read that
builder we could compute `extent` vs `planeSize` instead of guessing.

**Short answer.** The builder was read. It fills the 0x1b0 request mostly with **surface
identity and geometry** (`IOSurfaceGetID/Width/Height` of both surfaces), a large **options
flag word**, and a **4-entry descriptor array at +0x110 whose values are not computed from the
IOSurface at all** - they are copied from a caller-supplied object passed under the option key
`IOSurfaceAcceleratorCommApi`. The kernel-side ingest (`sub_fffffff0090ae454`) repeats exactly
that copy. The validator's `half+0x10/+0x18` come from a 16-byte entry `v7[1]` of an
accelerator descriptor block (`*(v4->field_0+0x18)`, `sub_fffffff0090b92ac`), and `MB` from
`*(obj+0x198)+0x8c`. **The bridge from the +0x110 entries to `v7` is not resolved**, so the
numeric `extent > planeSize` decision is still conditional - but the inputs are demonstrably
caller-influenced, not fixed by the surface.

---

### 10.1 Binaries and receipts

| Tag | Image | Address |
|---|---|---|
| IOSAcc-270 | `/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator`, dyld cache image **2974**, base `0x286c30000` | - |
| `_IOSurfaceAcceleratorTransformSurface` | IOSAcc-270 | `0x286c31708` |
| `_transformSurface` | IOSAcc-270 | `0x286c3184c` |
| `_prepareTransformBuffersAndOptions` | IOSAcc-270 | `0x286c308e4` |
| `_convertToTransform` | IOSAcc-270 | `0x286c32bdc` |
| M2S-270 | `AppleM2ScalerCSCDriver` 27.0 | - |
| request front-end (copies 0x1b0, fills descriptors) | M2S-270 | `0xfffffff0090ae454` |
| transform dispatch | M2S-270 | `0xfffffff0090a7184` / `0xfffffff0090a6ff4` |
| side-half copy (`vmethod_60`) | M2S-270 | `0xfffffff0090b92ac` |
| validator | M2S-270 | `0xfffffff009090ec8` |

Resolved stubs in the cache (`zword dyld-cache ... resolve --address`):

```
0x2880dbf40 = IOSurface!_IOSurfaceGetID
0x2880fe3b0 = IOSurface!_IOSurfaceGetWidth
0x2880fe3a0 = IOSurface!_IOSurfaceGetHeight
0x2880fe380 = IOSurface!_IOSurfaceCopyValue
0x2880fe390 = IOSurface!_IOSurfaceGetBulkAttachments
0x2880fe3c0 = IOSurface!_IOSurfaceSharedEventGetMachPort
```

Store: `$TMPDIR/opencode/zw_iosacc/.zword` (own store).

### 10.2 Field-by-field map of the 0x1b0 `TransformSurfaceData`

Userspace writer = `_prepareTransformBuffersAndOptions` (`0x286c308e4`), kernel ingest =
`sub_fffffff0090ae454` (`x4` = request base).

| Req off | Userspace value (27.0) | Kernel ingest value | Ultimate source |
|---|---|---|---|
| +0x00 u32 | `IOSurfaceGetID(src)` | `IOSurfaceGetID(src)` via `sub_1930d8` | source IOSurface |
| +0x04 u32 | `IOSurfaceGetID(dst)` | `IOSurfaceGetID(dst)` | destination IOSurface |
| +0x08 u64 | `x6` if non-zero (convertToTransform arg) | copied | caller struct |
| +0x10 u64 | `x7` | overwritten later by firmware allocator handle | caller / kernel |
| +0x18 u64 | `stack` | set to 0 after use | caller / kernel |
| +0x20 u64 | option bitfield (hundreds of bits: `Transform`, `DitherControl`, filters, `FixUpscaling`, ...) | same | options dictionary |
| +0x28 u64 | `(x4->f10 << 14) \| (x4->f0 << 16)` | `*(u128*)(x1+0x28) = *x0` | convertToTransform rect |
| +0x30 u64 | `(x4->f14 << 14) \| (x4->f4 << 16)` | copied | convertToTransform rect |
| +0x38 u64 | `ushll(x4->f8)` | copied | convertToTransform rect |
| +0x48 u32 | `IOSurfaceGetWidth(src)` | same | source IOSurface |
| +0x4c u32 | `IOSurfaceGetHeight(src)` | same | source IOSurface |
| +0x50 u64 | not set by builder | `x4[0xa] = src IOSurface*` | kernel lookup by ID |
| +0x58 u64 | not set by builder | `x4[0xb] = dst IOSurface*` | kernel lookup by ID |
| +0x60 u128 | `*x5` (transform matrix) | copied | convertToTransform arg |
| +0x70 u32 | `IOSurfaceGetWidth(dst)` | same | destination IOSurface |
| +0x74 u32 | `IOSurfaceGetHeight(dst)` | same | destination IOSurface |
| +0x78..+0xec | option scalars (`AlphaOverride`, border fill, shared event ports, ...) | same | options dictionary |
| +0x110..+0x1af | **4 x 0x28 descriptor entries** | re-copied from `IOSurfaceAcceleratorCommApi` | **caller-supplied object** |

Descriptor entry (0x28 bytes) written at `+0x110 + i*0x28`:

| Entry off | Value | Derivation |
|---|---|---|
| +0x00 u32 | type `0..4` | raw `desc[0]` |
| +0x08 u64 | `field_8` | raw `desc[2..3]` (verbatim) |
| +0x10 u32 | format code | type 0 -> 0, 1 -> 0x238, 2 -> 0x9008, 3/4 -> `desc[4]` |
| +0x14 u32 | second type `0..3` | raw `desc[5]` |
| +0x18 u64 | `field_18` | raw `desc[6..7]` (verbatim) |
| +0x20 u32 | format code 2 | 0 -> 0, 1 -> 0x17c, 2 -> 0x1008, 3 -> `desc[8]` |

The only request fields that can carry stride-/B-like values are the two verbatim 64-bit words
`field_8` and `field_18` in these entries (and the format codes). They are **not** derived from
`IOSurfaceGetBytesPerRow` or any plane key in the builder; they come from the object supplied
under `IOSurfaceAcceleratorCommApi`.

### 10.3 Where the validator actually reads them

`sub_fffffff0090b92ac` copies `v7[0..0xf]` (16-byte elements) into the side half:

```
v7 = *(uint128_t **)(v4->field_0 + 0x18)
half+0x00..0x0f = v7[0]
half+0x10..0x1f = v7[1]      -> half+0x10 = low qword, half+0x18 = high qword
half+0x90..0x9f = v7[9]
...
half+0x1f4..0x203 = *(u128 *)(*(v4->field_0 + 0x198) + 0x8c)   (address-format array)
```

So:

- **B index** = low 64 bits of `v7[1]`, **stride** = high 64 bits of `v7[1]` - one 16-byte
  accelerator descriptor entry.
- **MB selector** = `half+0x1f4[plane] == 1 ? 32 : 16`, from an address-format array at
  `obj+0x198+0x8c`.
- **P** = `sub_fffffff009193128(surface, plane)` -> IOSurface kext `0xfffffff00a35ba6c`, which
  reads the `surface+0x180` descriptor array (`+0x8/+0x34/+0x35/+0x72/+0x73`), not the
  `surface+0x308` plane-info array.

The unresolved step is `v4->field_0+0x18`: a pointer inside an accelerator object reached
through a PAC virtual call. It is not the request base and is not statically tied to the
`+0x110` entries. **Grade: PROVEN for the copy sites, SHAPE for the entry -> v7 correspondence.**

### 10.4 Numeric grid - plane size vs extent

Plane side (PROVEN, section 9.1) for tile `t`, plane `W x H`:

```
tilesX = ceil(W/t)        tilesY = ceil(H/t)
BT     = t*t*bpp/8                        (IOSurfacePlaneBytesPerTileData)
data   = align128(BT * tilesX * tilesY)   (tile-data region)
planeSize = align(data + hdr + align, 0x80 or 0x800)
```

Validator side (PROVEN expression, inputs partly unknown):

```
rows   = ceil((B + P - 1) / B)
extent = rows * stride * MB
```

With the plausible values `B = t`, `MB = t`, `P < t` (P is a within-tile pixel offset),
and `stride = BT`:

```
extent / data = (t * rows) / (tilesX * tilesY),   rows in {1,2}
```

which is **> 1 exactly when `tilesX * tilesY < t * rows`**. For `t = 16`, `bpp = 32`,
`H = 16` (`tilesY = 1`, `rows = 1`):

| W | tilesX | data | extent | extent/data |
|---|---|---|---|---|
| 16 | 1 | 1024 | 16384 | **16.0** |
| 64 | 4 | 4096 | 16384 | **4.0** |
| 128 | 8 | 8192 | 16384 | **2.0** |
| 240 | 15 | 15360 | 16384 | **1.07** |
| 256 | 16 | 16384 | 16384 | 1.0 |
| 512 | 32 | 32768 | 16384 | 0.5 |

`planeSize = data + hdr + align`, so inversion holds when
`data * (extent/data - 1) > hdr + align`. For W <= 128 the margin is `>= data` (8 KiB at
W=128), larger than any plausible tile-header region; W = 240 needs `hdr < 1 KiB`; W >= 256
never inverts under these assumptions.

If instead `stride` (the descriptor word) exceeds `BT`, the ratio scales by
`stride / BT` and inversion happens at **any** width - that is the general case and the one the
CommApi descriptor can set.

### 10.5 Smallest trigger (conditional)

`W = 16, H = 16`, 8-bit/32 bpp, tile 16, `B = MB = 16`, `P < 16`, stride = `BT = 1024`:
plane data 1024 B, extent 16384 B. If a minimum-width policy rejects 16 px, `W = 64`
(extent/data = 4) or `W = 240` (1.07) are the next candidates. All of these require:
`stride == BT`, `B == t`, `MB == t`, `P < t`, and `rows == tilesY`.

### 10.6 Grade

| Claim | Grade |
|---|---|
| 0x1b0 layout and the field map in 10.2 | **PROVEN** |
| +0x48/+0x4c/+0x70/+0x74 are IOSurface W/H of src/dst | **PROVEN** (stub resolution) |
| +0x50/+0x58 are kernel surface pointers from IDs | **PROVEN** |
| +0x110 entries come from `IOSurfaceAcceleratorCommApi`, not the surface | **PROVEN** (both builder and ingest) |
| Validator `B`/`stride` are `v7[1]`, `MB` from `obj+0x198+0x8c` | **PROVEN** (copy sites) |
| `+0x110` entries -> `v7` correspondence | **SHAPE / UNRESOLVED** |
| `stride == BT`, `B == t`, `MB == t`, `P < t` | **SHAPE** |
| Inverting pair `extent > planeSize` | **SHAPE** (conditional grid; no proven pair) |
| Smallest trigger | **CONDITIONAL** `W <= 128, H = 16`; not proven legal or reachable |
| Extent inputs are app-influenceable | **CONFIRMED** for the descriptor source; **SHAPE** for the validator consumption |

**Bottom line.** The userspace builder does not compute the extent from the IOSurface - it is
a pass-through for a caller-supplied descriptor object. That makes the extent inputs
attacker-influenceable in principle, but it also means the numeric decision cannot be closed
from the surface properties alone. Closing it needs either a captured `v7` block (or the
`IOSurfaceAcceleratorCommApi` object contents) from a live request, or the builder of
`v4->field_0+0x18`.

---

## 11. Follow-up - the v7 descriptor bridge (27.0 kext, static)

> Same notice. zword 0.2.3, own store `$TMPDIR/opencode/zw_m2s_v7/.zword`; kernelcache
> `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`,
> kext `com.apple.driver.AppleM2ScalerCSCDriver`; the same kext carved standalone at
> `$TMPDIR/opencode/zw_m2s_v7/carved/` for instruction searches. Nothing was executed.

**Question.** Section 10 left `v7` unresolved: the validator reads `stride`/`B` from the side
half, and the side half is filled by `IosaFirmwareControlMSR29Rtk::vmethod_60`
(`0xfffffff0090b92ac`) from `v7 = *(v4->field_0 + 0x18)`. Is `v7` the 4-entry descriptor array
that `sub_fffffff0090ae454` builds at request `+0x110`?

**Short answer.** No evidence for that alias, and some against it. The `+0x110` fill chain is
now fully proven (it is a filtered copy of the caller's `IOSurfaceAcceleratorCommApi`
descriptor array). The `v7` chain is also proven, but it terminates in a
`BlockDescriptorRegStream` per-plane buffer record, not in the request's `+0x110` array. So the
extent inputs are **register-stream/surface-plane derived**, not the CommApi `+0x110` words.
The numeric decision still hinges on one unresolved value, `P` (the surface plane accessor).

### 11.1 The +0x110 fill chain (PROVEN)

`sub_fffffff0090ae454` (request = `x4`, options dict = `x2`):

1. `v33 = *(uint64_t **)(sp-0x150)` after `sub_fffffff0090af4b0(x2, &g_fffffff00761ff10, ...)`
   - the `IOSurfaceAcceleratorCommApi` object from the options dictionary.
2. `v37 = v33->vtable[0x90](v33)` - the object's count (must be `<= 8`).
3. For each `i < v37`: `v42 = v33->vtable[0x118](v33, i)` (per-entry object);
   `v43 = sub_fffffff009192cf8(v42, g_fffffff0080b0778)` (a metaclass/lookup stub);
   `v47 = v43->vtable[0xa0](v43)` - **must equal `0x28`**, the descriptor size;
   `v50 = (uint32_t *)v43->vtable[0xd8](v43)` - the descriptor words.
4. Type dispatch on `v52 = v50[0]` selects the destination entry index `v53`:
   `0 -> 0`, `1 -> 0` (format `0x238`), `2 -> 1` (format `0x9008`), `3 -> 2`,
   `4 -> 3` (formats from `v50[4]`).
5. Entry `v57 = request + 0x110 + v53*0x28` is written:
   `+0x00 = v52` (type), `+0x08 = v50[2..3]`, `+0x10 = format`, `+0x14 = v50[5]`,
   `+0x18 = v50[6..7]`, `+0x20 = format2` (`v50[8]` for type 3).

Receipt (pseudocode, `ingest.txt` lines 226-341): the four entries are first zeroed
(`v32->field_0 = v32->field_14 = 0`, loop `v30` 0..3), then the copy above. So the only
caller-controlled 64-bit words in `+0x110..+0x1af` are `field_8 = v50[2..3]` and
`field_18 = v50[6..7]` (plus format codes).

### 11.2 The v7 chain (PROVEN to the record, not to +0x110)

`IosaFirmwareControlMSR29Rtk::vmethod_60` (`0xfffffff0090b92ac`), instruction chain:

```
0xfffffff0090b92f0  ldr  x0, [x0, #0x10]          ; this+0x10  (a BlockDescriptorRegStreamMSR23)
0xfffffff0090b92f8  add  x8, ..., #0xda0          ; x8 = BlockDescriptorRegStreamMSR23::gMetaClass
0xfffffff0090b92fc  ldr  x24, [x8]
0xfffffff0090b9304  bl   sub_fffffff009192cf8     ; = OSObject::metaCast(obj, gMetaClass)
0xfffffff0090b9310  movk x17, #0xcda1, lsl #48
0xfffffff0090b9314  autda x16, x17
0xfffffff0090b9318  ldr  x8, [x16, #0xf0]!        ; vtable slot 30
0xfffffff0090b9324  blraa x8, x16                ; = BlockDescriptorRegStream::vmethod_30(stream, x1)
0xfffffff0090b932c  ldr  x21, [x0, #0x480]         ; side half (v5)
...
0xfffffff0090b936c  tbnz w8, #0x0, 0x9590          ; flag bit 0
0xfffffff0090b9590  ldr  x9, [x22]                 ; x22 = v4 ; x9 = v4->field_0
0xfffffff0090b9594  ldr  x9, [x9, #0x18]           ; x9 = v7
0xfffffff0090b9598  ldp  q0, q1, [x9, #0x60]        ; v7[6],v7[7]
...
0xfffffff0090b95c8  ldp  q0, q1, [x9]              ; v7[0],v7[1]
0xfffffff0090b95d4  stp  q0, q1, [x21]              ; half+0x00 = v7[0], half+0x10 = v7[1]
```

`sub_fffffff009192cf8` is a stub to `OSObject::metaCast` (`0xfffffff00b263b0c` in
`com.apple.kernel`: walks the metaclass chain at `+0x10`, returns the object on a match, else 0).
`BlockDescriptorRegStream::vmethod_30` is vtable slot `+0xf0`
(`0xfffffff00808deb0 -> 0xfffffff00909597c`) and is:

```
uint64_t vmethod_30(uint64_t x0 /*stream*/, uint32_t *x1) {
    if (x1 == 0) return x0 + 0x2c0;
    key = x1[0x34b];                                  // u32 at x1+0xd2c
    if (lookup(x0 + 0x298, key) == 0) return x0 + 0x2c0;
    rec = lookup2(x0 + 0x298, key);
    return *(uint64_t *)rec;                          // v4
}
```

So `v4` is a buffer record selected by `x1[0x34b]` from a hash table owned by the register
stream (default `stream+0x2c0`), and `v7 = *(v4->field_0 + 0x18)` is a 0x100-byte descriptor
block hanging off that record. `x1` is at least `0xd30` bytes - the large request object, not
the 0x1b0 `TransformSurfaceData`.

`half+0x10 = v7[1] low qword`, `half+0x18 = v7[1] high qword` is **PROVEN** by the
`stp q0,q1,[x21]` at `0xfffffff0090b95d4`.

### 11.3 Why v7 is not the +0x110 array

| observation | consequence |
|---|---|
| `+0x110..+0x1af` is 0xa0 bytes; the `v7` block is read through `v7[0xf]`, i.e. 0x100 bytes | a `v7 = request+0x110` alias would read 0x60 bytes past the request's descriptor array, into unrelated request fields |
| an instruction search of the carved kext over `mem:disp=0x110` finds 24 scalar loads, none 128-bit | no 16-byte read of the 4-entry array exists (individual scalar reads were not classified) |
| in the validator, `v17[0x12]` is passed to IOSurface accessors as a surface-like argument (if `v17` is the half, that is `half+0x90` = `v7[9]`) | `v7` is a heterogeneous descriptor table, not four format/geometry records |
| the validator reads the address-format array at `v17+0x200`, while `vmethod_60` writes the `+0x198+0x8c` copy to `half+0x1f4` | either `v17 != half`, or the array indexing is not plane-linear as assumed - the `half` identity itself is not proven |

The `v7[1]` mapping **if** the alias existed would be
`low = field_10 | (field_14 << 32)`, `high = field_18 = v50[6..7]` (section 11.1). But the alias
is unsupported, so that mapping is only a conditional.

### 11.4 Real values for a 1920x1080 `420v` 10-bit HDR surface pair

Surface geometry (CoreVideo on the host, same 10-bit biplanar layout; `420v`,
`kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange`):

```
plane 0: 1920 x 1080, bytesPerRow 3840   planeSize = 1920*1080*2 = 4,147,200
plane 1:  960 x  540, bytesPerRow 3840   planeSize = 1920*1080   = 2,073,600
```

From the 27.0 validator (`0xfffffff009090ec8`):

| input | value | source | grade |
|---|---|---|---|
| `MB` | `addrFormat != 0 ? 32 : 16` | `sub_fffffff00905e8c0`: `v1 = x0 != 0 ? 0x20 : 0x10`; `*x1 = *x2 = v1` | **PROVEN** |
| `B` | same as `MB` (16 or 32) | same call (`*x1` is the rows divisor) | **PROVEN** |
| `stride` | `*(u32 *)(half+0x18)` = `v7[1]` high qword | validator line 144 (`v32`) | **PROVEN offset**, value depends on the record |
| `P` | `sub_fffffff009193128(surface, plane)` | IOSurface plane descriptor accessor (kernel `com.apple.iokit.IOSurface`) | **CONFIRMED accessor, UNRESOLVED meaning** |
| `planeSize` | `sub_fffffff0091930b8(surface)` | IOSurface descriptor accessor | **CONFIRMED accessor, UNRESOLVED meaning** |
| `rows` | `udiv(MB + P - 1, MB)` | validator line 231 | **PROVEN** |

For a legal uncompressed 1920-wide 10-bit plane, `stride = 3840` (0xF00) is the natural value
(possibly padded on iOS). With `planeSize` = the full plane:

| MB | P | rows | extent | planeSize | extent - planeSize |
|---|---|---|---|---|---|
| 16 | <16 | 1 | 61,440 | 4,147,200 | -4,085,760 |
| 32 | <32 | 1 | 122,880 | 4,147,200 | -4,024,320 |
| 16 | 1080 (plane height) | 68 | 4,177,920 | 4,147,200 | **+30,720** |
| 32 | 1080 | 34 | 4,177,920 | 4,147,200 | **+30,720** |
| 16/32 | 3840 (bpr) | 240/120 | 14,745,600 | 4,147,200 | **+10,598,400** |

So the decision is entirely `P`-dependent:

* If `P` is a within-tile offset (`P < MB`), **no inversion** for a full-size surface; the
  earlier narrow-surface grid is the only route, and it needs `stride` inflation.
* If `P` is a plane dimension (height, row count, or bpr), inversion is **automatic** for any
  `H` not a multiple of `MB`: the spill is
  `stride * (MB*ceil(H/MB) - H)`, at most `stride*MB` (122 KB here), i.e. a normal-content
  overrun of a few 16 KiB pages, not a GB-scale one.

### 11.5 Narrow-surface candidates (with real arithmetic)

`W <= 128, H = 16`, 10-bit, `stride = 2W`, `planeSize = W*16*2`, `P = 16`:

| W | MB | rows | extent | planeSize | verdict |
|---|---|---|---|---|---|
| 16 | 16 | 1 | 512 | 512 | equal (accepted by the 27.0 `<` check) |
| 16 | 32 | 1 | 1024 | 512 | **2x** |
| 64 | 16 | 1 | 2048 | 2048 | equal |
| 64 | 32 | 1 | 4096 | 2048 | **2x** |
| 128 | 16 | 1 | 4096 | 4096 | equal |
| 128 | 32 | 1 | 8192 | 4096 | **2x** |

These are the same ratios as section 10.4, but now the `MB = 32` case is proven to come from a
single address-format byte being non-zero, not from an assumed `MB == t`. Whether such a surface
is legal/reachable is unchanged: **SHAPE**.

### 11.6 Grade

| Claim | Grade |
|---|---|
| `+0x110` entries are a filtered copy of the CommApi descriptor (`v50`) | **PROVEN** (ingest chain) |
| Only `field_8`/`field_18` are caller 64-bit words; index mapping 0/1->0, 2->1, 3->2, 4->3 | **PROVEN** |
| `half+0x10/+0x18` = `v7[1]` low/high | **PROVEN** (`stp q0,q1,[x21]`) |
| `v7 = *(v4->field_0+0x18)`, `v4 = BlockDescriptorRegStream::vmethod_30(stream, x1)` | **PROVEN** (instruction chain) |
| `v7` is the request `+0x110` array | **REFUTED as stated / UNRESOLVED** - no evidence, three counter-indications |
| `B = MB = 16 or 32` from the address-format byte | **PROVEN** |
| `stride = v7[1]` high qword (plane record) | **PROVEN offset**, record contents not captured |
| `P` meaning | **UNRESOLVED** - this is the one value that decides the inequality |
| Inverting pair for a legal 1920x1080 10-bit surface | **SHAPE**: yes if `P` is a plane dimension (≈30 KB spill), no if `P < MB` |

**Bottom line.** The `+0x110` -> `v7` bridge does not exist as a direct alias; `v7` is a
register-stream per-plane buffer record. The extent arithmetic with real surface values gives
`extent > planeSize` only when `P` scales with the plane (or `stride` is inflated), and the
magnitude for normal 1920x1080 10-bit content is ~0x7800 bytes (two 16 KiB pages), not GBs.
Closing it needs one live `v7` capture (or the meaning of the `sub_fffffff009193128` plane
field), which is exactly what a device run with the descriptor logged would provide.
