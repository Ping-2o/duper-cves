# 04 - DART IOVA placement: allocator variant and a concrete grooming plan

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Static analysis only - no device,
> no kext loading, no DART/MSR access. Every claim carries an address or a command receipt;
> re-verify before trusting. Written by an autonomous agent; expect slop.

**Barrier.** Can the M2Scaler DART space be groomed so that the accepted over-extent
(`validateCompressedTileBuffers`, see `M2S_OOB_PRIMITIVE.md`) lands in a chosen neighbour?
This agent resolves what is statically resolvable and produces the grooming plan.

**Artifacts used (all local, no firmware drive needed):**

```
T=<workdir>
$T/dart_an/carved/com.apple.driver.IODARTFamily   bin 97ce5388…1d1b23 (standalone Mach-O)
$T/dart_an/.zword                                store for the IODARTFamily analysis
$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver bin 46b8cc10…ee7dfb (27.0 RC 24A435)
$T/m2s270/.zword                                store for the M2S analysis
```

Tool: `zword` 0.2.3 (CLI and MCP). Commands are quoted verbatim in section 8.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Which IODARTVMAllocator variant does the scaler DART mapper instantiate | **IODARTVMAllocatorGeneric** (first-fit over an address-ordered interval tree), created in `IODARTMapper::start` at `0xfffffff009fd65bc` → `sub_fffffff009fe2064` | **PROVEN** (code path) |
| 1b | Is the MPM (next-fit) variant involved | No for `dart-scaler`: MPM is only instantiated in `AppleSEPManager` (`0xfffffff0095f64ac`, metaclass `0xfffffff00b902fb0`, `vmAlloc` `0xfffffff0095f6244`) | **PROVEN** (no MPM reference in IODARTFamily's mapper path) |
| 1c | Insert / split / merge model | Refcounted interval nodes `{start +0x50, count +0x54, end +0x58, refs +0x28}`, RB children `+0x10/+0x18`; split into `[addr-start, end-addr]`; coalesced on release | **PROVEN** (code) |
| 1d | Is the allocation size exactly the request | No: the tree reserves `align_up(len + pad + cfg_178, cfg_4c)` pages where `pad = cfg_50 > cfg_54 ? rand[cfg_54..cfg_50] : max(1,cfg_50)`; only `len` pages are translated → **guard/slack pages after every mapping** | **CONFIRMED** (code), units **SHAPE** |
| 2 | Do `mapper-scaler` and `mapper-scaler-piodma` share one IOVA window | They are **two separate IODARTMapper instances with separate allocators**, both initialized from the *same* provider `range-base`/`range-size`; no code partitions the window between them | **CONFIRMED** (separate allocators, same provider range); **SHAPE** (hardware translation-context split, `cfg+0x48` per mapper) |
| 3 | What length/offset reaches `iovmAllocate` from M2S | One mapping **per surface per direction**: length = the IOSurface DMA activation length (whole surface, all planes), offset = the IODMACommand segment offset (normally 0). **Not** the plane size and **not** a per-plane offset | **PROVEN** (call chain), **CONFIRMED** (length = surface, inherited from the 27.3 fix semantics) |
| 3b | Per-direction reuse | Yes across directions and frames: the per-mapper cache is keyed by `(memory descriptor, offset, length)` and bumps a refcount (`node+0x40`); the same surface reuses one DVA for 2 s | **CONFIRMED** (code + device-tree cache config) |
| 4 | Do internal buffers (RegStream, NC, spill, context) use the same DVA machinery | Yes for the DVA helpers (`0xd06f8/0xd062c/0xd046c` are called from the internal-buffer programmer too) and the driver overlap-checks their DVAs against surface DVAs | **CONFIRMED** (same helpers, same request DVA bookkeeping); **SHAPE** (whether on mapper 0 or mapper 1) |
| 5 | Groomability | **YES, with a deterministic order**: first-fit + monotonic packing gives "victim lands exactly at the end of our reservation" if we allocate ours first and the victim immediately after. Exact distance carries a bounded random pad | **CONFIRMED** (order), **SHAPE** (distance, cross-process races) |

**Single most important finding.** The scaler mapper uses the **Generic first-fit** allocator (not
MPM next-fit), and the allocation path reserves a **padded** range (`len + random pad + cfg_178`,
aligned) while translating only `len` pages. First-fit therefore makes the *ordering* deterministic
(the next allocation starts at the end of the previous reservation), and the random pad only shifts
the victim by a bounded amount - it does not break adjacency planning.

---

## 1. Allocator variant: IODARTVMAllocatorGeneric (first-fit) - PROVEN

### 1.1 The construction path

`IODARTMapper::start` (`0xfffffff009fd65bc`, decompiled in `start.txt`) creates the allocator
lazily on first use:

```
// start, around the "Reserve DVA range" loop (start.txt lines 654-684)
if (v162[0x1e] != 0) { … }
else {
    uint64_t v198 = sub_fffffff009fe2064(v162, *(uint32_t*)(v162[0x24] + 0x48));
    v162[0x1e] = v198;
}
```

`v162[0x1e]` is the qword at `mapper + 0xf0`. `sub_fffffff009fe2064` is the factory:

```c
uint64_t sub_fffffff009fe2064(uint64_t x0, uint64_t x1) {
    uint64_t v1 = sub_fffffff009fe6758(&g_fffffff008286570, 0x50);   // operator new, 0x50 bytes
    uint64_t v2 = sub_fffffff009fe4b44(v1, &g_fffffff00b95d9c8);       // OSObject::init with metaclass
    *(uint64_t*)v2 = __aarch64_pointer_auth_da_sign__x16(x16=0xfffffff008285700, …);  // vtable
    …
    uint64_t v6 = vtable_0x78(v1, x0, x1);                              // init(mapper, cfg)
    …
}
```

- `g_fffffff00b95d9c8` = `IODARTVMAllocatorGeneric::gMetaClass` (names.json, confidence
  `inferred_high`, source `os_meta_class`).
- `0xfffffff008285700` = `vtable for IODARTVMAllocatorGeneric` (names.json).
- The call at `+0x78` is slot 15 = `IODARTVMAllocatorGeneric::init` = `0xfffffff009fe2130`.

The allocation path uses the same field: `sub_fffffff009fdc3d4` (`_iovmAlloc`), does
`v28 = *(uint64_t*)(x0 + 0xf0)` and calls `v30(v28, …)` through `vtable+0x80` = slot 16 =
`IODARTVMAllocatorGeneric::vmAlloc` (`0xfffffff009fe2354`).

### 1.2 Why not MPM

`IODARTVMAllocatorMPM` exists only in `com.apple.driver.AppleSEPManager`:
metaclass `0xfffffff00b902fb0`, constructor call `0xfffffff0095f64ac`, vtable
`0xfffffff00813a660`, `vmAlloc` `0xfffffff0095f6244` (alloc_classes.json and names.json). The
SEP DART's `vmAlloc` is the next-fit variant that uses a cursor at `alloc+0x50`
(`setNextAllocation`). No MPM reference exists in the IODARTFamily mapper construction path above.

**Grade:** PROVEN for the mapper class analysed here (`IODARTMapper`, metaclass
`0xfffffff00b95d978`). Whether `dart-scaler` binds exactly this class rather than a subclass in
another kext is **SHAPE** (compatible `dart,t8110`; no scaler-specific subclass was found in the
local IODARTFamily artifact).

### 1.3 Node layout, insert, split, merge

From the IODARTVMAllocator / IODARTVMSpace methods (`names.json` vtable map, decompiled):

- Node: `start u32 @+0x50`, `count u32 @+0x54`, `end = start + count @+0x58`, refcount
  `u32 @+0x28`, RB left/right `@+0x10/+0x18`.
- Lookup by address: `IODARTVMAllocator::vmethod_28` `0xfffffff009fe5c64` (descend left if
  `addr < start`, right if past end, return containing node).
- Split: `vmethod_23` `0xfffffff009fe5c34` computes `[addr-start, end-addr]` (the two halves).
- Nth-in-order: `vmethod_22` `0xfffffff009fe5dfc` (the "find a free slot by index" helper).
- Insert/release of nodes: `vmethod_26` `0xfffffff009fe5a0c` and `vmethod_27`
  `0xfffffff009fe5b10` - both refcount `node+0x28`, remove the node from the range table when it
  drops to 0, and coalesce through the RB-table erase path (`sub_fffffff009fe5758`).

All of this is page-unit (page shift at `mapper+0x114`); the mapper shifts `+0x50` left by the DART
page shift before programming hardware (`sub_fffffff009fdc3d4`).

### 1.4 The aperture is per mapper, from range-base/range-size

`IODARTVMAllocatorGeneric::init` (`0xfffffff009fe2130`) gets the window from
`sub_fffffff009fd8598(mapper, &size_pages)`, which reads the provider properties
**`range-base`** and **`range-size`** (`0xfffffff007975545`, `0xfffffff007975550`) and divides by
the DART page size (`mapper+0x120+0x30`). It then initializes the allocator's range table with

```
start  = range_base_pages + cfg_48
length = range_size_pages - cfg_48
```

(`cfg_48 = *(uint32_t*)(mapper+0x120+0x48)`, the second argument of the factory).

`_registerMapper` (`0xfffffff009fd76b8`) additionally reserves the `iommu-initial-translations`
persistent mappings (`0xfffffff00797539c`) in the same allocator before any client mapping.

### 1.5 The padded reservation (important for grooming)

`_iovmAlloc` (`0xfffffff009fdc3d4`) first picks a pad value:

```
v10 = cfg_50;  v11 = cfg_54;                       // *(u32*)(mapper+0x120+0x50 / +0x54)
v12 = max(1, v10);  v14 = max(1, v11);  v13 = v12;
if (v10 > v14)  v13 = rand32() % (v12 - v14 + 1) + v14;    // random in [v14, v12]
                                                          // else pad = max(1, cfg_50)
```

then `v20 = sub_fffffff009fde67c(mapper, len_pages, v13, cfg_178)`:

```c
// _iovmInsert 0xfffffff009fde67c
if (x2 != 0) {
    v1 = x2 + x1 + x3;                       // pad + len + cfg_178
    if (cfg_4c >= 2) v1 = round_up(v1, cfg_4c);
    return v1;                              // pages reserved in the tree
}
```

and finally `vmAlloc(alloc, v20 /*reserve*/, len_pages /*translate*/, 0, md, …)`. So:

- **the interval tree reserves `align_up(len + pad + cfg_178, cfg_4c)` pages;**
- **the DART translates only `len` pages;**
- the difference is **unmapped slack immediately after our mapping** (a guard).

If `cfg_50 <= max(1, cfg_54)` the reservation is deterministic (`pad = max(1, cfg_50)`); if
`cfg_50 > max(1, cfg_54)` there is a bounded random pad in `[cfg_54, cfg_50]`. The values come from
the DART node properties/config object (`mapper+0x120`), i.e. they are **device-tree constants**
not yet read for `dart-scaler` (the firmware drive was unavailable). **Grade:** CONFIRMED for the
arithmetic and the reserve-vs-translate split; SHAPE for the numeric values.

---

## 2. Two mapper children: separate allocators over the same reported window

`/arm-io/dart-scaler` has children `mapper-scaler` (reg 0) and `mapper-scaler-piodma` (reg 1).
Code facts:

- Each `IODARTMapper` instance has its **own** allocator at `mapper+0xf0`, created by its own
  `start` (`0xfffffff009fe2064`), with its own interval tree and persistent-mapping reservations.
- Both instances read `range-base`/`range-size` from the same provider (`mapper->field_d0`), so
  both see the same 3 TiB window (`vm-base 0x10000000000`, `vm-size 0x30000000000`, 16 KiB pages =
  201,326,592 pages - device-tree facts from `M2S_DART_GROOM.md` §1).
- Nothing in `init`/`_registerMapper` partitions the window between the two mappers; the only
  per-mapper adjustment is `cfg_48`, which is a start offset (and shortens the length by the same
  amount), not a disjoint subrange.

Consequence: if the two mappers shared page tables, two allocators handing out overlapping DVAs
would be a driver bug. The consistent reading is that they are **two independent translation
contexts** (two register blocks, reg 0/1; each mapper registers its own SID in `_registerMapper`),
each with a full private IOVA bookkeeping. **Grade:** CONFIRMED that the allocators are separate;
SHAPE for the hardware context split and for `cfg_48` values (device tree needed).

For grooming this means: **surface mappings and any buffer mapped through the other mapper do not
compete for the same allocator**; a hole for a surface mapping can only be stolen by another
client of the same mapper.

---

## 3. The M2S map path: one mapping per surface per direction

Chain (M2S 27.0, `0xfffffff0090efb10`):

```
0xfffffff0090efb10  mapBufferOnDartGatedIfNeeded(scaler, ctx, request, dir, …)
  -> 0xfffffff0090ef9e8  (or 0xfffffff0090ee1ec MSR wake-wait when gated)
       v1  = sub_fffffff00914d764(request, dir)   ; dir ? request+0x750 : request+0x490
       v2  = *(v1 + 0x90)                           ; surface wrapper for this direction
       v4  = sub_fffffff009193168(v2)               ; DART address type / map id
       v5  = v1 + (request[0x10a] == scaler[0x68] ? 0x98 : 0xa0)  ; DVA slot per direction
       v6  = sub_fffffff009193198(v2)
       v7  = sub_fffffff0090d06f8(v1, 0)            ; build IODMACommand for surface index 0
       *(uint64_t*)v5 = v7                          ; store DVA in the plane table
       …
       b 0xfffffff0090d046c                        ; shared tail (instructions at 0xefb0c)
```

`0xd046c` then calls `0xd06f8` (IODMACommand creation from the surface memory descriptor),
`0xd07f4` (per-surface-type dispatch) and `0xd062c` (the DVA allocation through the
IODMACommand's mapper). The DVA is stored back into the plane table at `+0x98` (DEST) or `+0xa0`
(SRC) - see `M2S_SOURCE_LEAK.md` §2.3 for the `csel` receipt.

Answers:

- **Length:** the surface's DMA activation length - the whole IOSurface (all planes), page-rounded
  by `_iovmInsert`. Not the plane tile-data size, not the spill extent.
- **Offset:** the IODMACommand segment offset into that memory descriptor (0 for a fresh surface
  mapping). The plane tile-data offset is a *within-surface* offset, applied when programming the
  plane DVA, not when allocating.
- **Per-direction reuse:** the mapper cache (`sub_fffffff009fdbd1c`, keyed by
  `(md, offset, length)`, refcount at `node+0x40`) means the same surface mapped for SRC and DEST
  reuses one DVA; across frames it stays for `iomd-cache-ttl = 2000` ms (64 entries per mapper,
  device tree). Different surfaces get different DVAs.
- **Order within one request:** the direction loop runs dir 0 (DEST, table `+0x490`) then dir 1
  (SRC, table `+0x750`) (`M2S_SOURCE_LEAK.md` §2.2). So with two fresh surfaces, **DEST is allocated
  first and SRC immediately after it** - the DEST over-write runs into the SRC mapping, which the
  app can read (a calibration oracle, see §5).

**Grade:** PROVEN for the chain and the per-direction DVA slot; CONFIRMED for "mapping = whole
surface" (the 27.3 fix bounds the extent by the *surface* length, which only makes sense if the
mapping is surface-sized - `M2S_OOB_PRIMITIVE.md` Q6).

---

## 4. Internal buffers use the same DVA helpers

The `Dart Error req %d, …` strings and their only referencing functions:

| string | address | referencing log fn | called from |
|---|---|---|---|
| `Dart Error req %d, %s plane %d.` | `0xfffffff007624b6c` | `0xfffffff00917fc28` | `0xfffffff0090c2be0` |
| `Dart Error req %d, RegStream blocks.` | `0xfffffff007624b8d` | `0xfffffff00917fc8c` | `0xfffffff0090c2e04` |
| `Dart Error req %d, NC column buffer.` | `0xfffffff007624bb3` | `0xfffffff00917fcc8` | `0xfffffff0090c2e10` |
| `Dart Error req %d, NC row buffer.` | `0xfffffff007624bd9` | `0xfffffff00917fd04` | `0xfffffff0090c2e1c` |
| `Dart Error req %d, Spill buffer.` | `0xfffffff007624bfc` | `0xfffffff00917fd40` | `0xfffffff0090c2e28` |
| `Dart Error req %d, DartAddrType %d.` | `0xfffffff007624c1e` | `0xfffffff00917fd7c` | `0xfffffff0090c2acc` |

All six are called from the same function, `sub_fffffff0090c2984` - a **DVA overlap checker**:
given a surface DVA `x2` it tests it against the request's RegStream (`field_a8/field_80`), NC
column (`field_c0/field_d0`), NC row (`field_c8/field_d8`), spill (`v4+0x1fc8/0x1fd0` via
`0x97fbc/0x97fc8`) and the per-type DartAddrType table at `x0+0x310`, and logs the matching
`Dart Error` when the ranges intersect. That only makes sense if surface DVAs and internal-buffer
DVAs are numbers in **one address space**.

The mapping itself goes through the same helpers: `sub_fffffff0090bb020` (per-frame scaler
programming) calls `0xd046c` twice (`0xfffffff0090bb328`, `0xfffffff0090bb388`), and
`0xd02cc`/`0xd0894` call `0xd046c`/`0xd062c` as well.

**Grade:** CONFIRMED that internal buffers and surface planes share the request-level DVA
bookkeeping and the same IODMACommand→IODARTMapper helpers. SHAPE for which mapper child
(mapper-scaler vs mapper-scaler-piodma) each buffer's IODMACommand is attached to - that is the
one fact that decides whether the surface over-extent can reach a kernel-owned buffer or only
other surfaces.

---

## 5. Grooming plan

### 5.1 Page counts for real cases (16 KiB pages)

`pages = ceil(mapping_length / 16384)`, mapping length = IOSurface allocation length.

| Surface | bytes (plane data) | pages |
|---|---|---|
| `&BGA` 64x16 BGRA (bpr 256) | 4,096 | **1** |
| 1920x1080 BGRA | 8,294,400 | **507** |
| 1920x1080 `420v` 8-bit biplanar | 3,110,400 | **190** |
| 1920x1080 `420v` 10-bit biplanar | 6,220,800 | **380** |
| 3840x2160 BGRA | 33,177,600 | **2025** |
| 3840x2160 `420v` 10-bit | 24,883,200 | **1519** |

Relevant spill examples (`extent = ceil(H/MBH)*stride*MBH`, MBH = 32, from
`M2S_OOB_PRIMITIVE.md`):

| Surface / stride | extent | plane size | spill | pages |
|---|---|---|---|---|
| 1080p BGRA, stride 7680 | 8,355,840 | 8,294,400 | 61,440 | 4 |
| 1080p BGRA, stride 15360 (2x) | 16,711,680 | 8,294,400 | 8,417,280 | **514** |
| 1080p 420v10 plane 0, stride 3840 | 4,177,920 | 4,147,200 | 30,720 | 2 |
| `&BGA` 64x16, stride 256 | 8,192 | 4,096 | 4,096 | 0 (stays inside the 1-page mapping) |
| `&BGA` 64x16, stride 1024 (4x) | 32,768 | 4,096 | 28,672 | 2 |

Note the small case: with a 1-page mapping, the nominal spill does not leave the mapping. Stride
inflation is what pushes the extent past the mapping into the guard/neighbour.

### 5.2 Layout facts the plan relies on

1. **First-fit, monotonic.** Generic `vmAlloc` with requested address 0 scans the address-ordered
   tree from the lowest free node; the window starts at `range-base + cfg_48`. A dense run packs
   upward. 3 TiB is irrelevant in practice (no exhaustion; a few hundred MiB is a dense run).
2. **Reservation = translation + slack.** Each mapping reserves `len + pad + cfg_178` (aligned)
   pages but translates `len`; the slack is a guard between our translation and whatever is
   allocated next.
3. **Order is deterministic; distance is bounded-random.** `pad` varies only if `cfg_50 != cfg_54`;
   it never reorders allocations.
4. **Lifetime.** Mappings live in a 64-entry per-mapper cache for 2 s after last use
   (`iomd-cache-size 64`, `iomd-cache-ttl 2000`), refcounted. Eviction or refcount 0 frees the
   interval and coalesces it.
5. **Per mapper.** Only clients of the same mapper compete. Surfaces and internal buffers may be
   on different mappers (§4).

### 5.3 The plan (app-side, no DVA leak needed)

Preparation (one process, keep everything active):

1. **Fill the cache.** Create 62 filler surfaces of a chosen size class (e.g. 1 page each) and
   drive them through the M2S path so the mapper cache is full of *our* mappings. This both packs
   the low IOVA region and makes eviction predictable (LRU-ish by refcount/TTL).
2. **Anchor.** Create the vulnerable surface `V` (the one with the inflated stride descriptor) and
   present it once so it is mapped: it gets reservation `R_V = pages_V + pad_V + cfg_178` at the
   current top of the run, address `X`.
3. **Victim.** Immediately present a second surface `W` (the victim). With first-fit it is
   allocated at `X + R_V` - directly after our reservation, with only `pad_V + cfg_178` guard
   pages in between. Do steps 2-3 back-to-back in the same request pair (or retry) so no other
   client can steal the slot.
4. **Overflow.** Re-present `V` with the inflated-stride descriptor (passes stride checks,
   `extent >> mapping length`). The tiled write starts at the plane DVA and runs off the end of
   `V`'s translation, across the guard, into `W`. The guard is at most
   `max(1,cfg_50)+cfg_178` pages when `cfg_50 == cfg_54`, so a spill of hundreds of pages crosses
   it comfortably.
5. **Calibrate first (self-target).** In the same request the DEST surface is mapped before the
   SRC surface (dir 0 then dir 1, §3). So a request whose DEST is `V` and SRC is our own surface
   gives a free oracle: the DEST over-write lands in our SRC surface, which we can read back. Fill
   the source image with a marker gradient to invert the tiled pixel→byte mapping.
6. **Leak variant.** The SRC over-read uses the same accepted extent; make the surface after SRC
   the destination the app can read. (The HDR path's destination is CA-owned, so this needs an
   app-owned destination - `M2S_SOURCE_LEAK.md` Q9.)

Detecting adjacency without a DVA leak:

- **Self-oracle (preferred):** the DEST→SRC calibration above - adjacency is proven by reading our
  own SRC surface.
- **Marker oracle for an external victim:** write a unique pattern in `V`, small over-extent,
  then check whether a candidate surface we own changed (if we own the victim) - or use the SRC
  read to look for a marker we planted in a surface we own.
- **Driver log (development kernel only):** `mapBufferOnDartGatedIfNeeded` logs
  `"Surface %d DVA 0x%llx mapper[%d] %dx%d"` at level 4 (`sub_fffffff009068c88`,
  `0xfffffff0090efb10`). Not available on the shipping build by default; useful in the .ips on a
  dev kernel.

Retry/robustness: a hole can be stolen between steps 2 and 3 by another client of the same mapper
(media daemons, backboardd). Retries are cheap; a wrong placement is a fault or a harmless
corruption of our own surfaces.

### 5.4 What still needs a device run

- `cfg_50`, `cfg_54`, `cfg_4c`, `cfg_178`, `cfg_48` for `dart-scaler` (from the device tree or a
  dev-kernel log) - they set the guard size and whether the pad is random.
- Which mapper (`mapper-scaler` or `mapper-scaler-piodma`) each internal buffer and each surface
  mapping is attached to - needs runtime SID/DVA logging.
- Whether a type-3 (compressed) surface with an inflated descriptor is accepted at registration
  (`M2S_SOURCE_LEAK.md` Q7) and the real `P` value in the validator (`M2S_DART_GROOM.md` §11) -
  the extent must exceed the mapping length before placement matters.
- Actual adjacency confirmation (the self-oracle) and the distance distribution over 20-50 runs.

---

## 6. What changed in this agent's view of the parent doc

- The parent doc's §9 open item "which allocator variant" is now **closed: Generic, first-fit**
  (not MPM).
- The parent doc's "hole-fill" recipe (§6 steps 3-4) can be replaced by the stronger
  **"ours then victim" ordering**, which needs no hole and is deterministic under first-fit.
- A previously unrecorded factor was found: each mapping **reserves more pages than it
  translates** (random pad + `cfg_178`), i.e. there is a guard between consecutive mappings.
  This does not prevent the OOB (the extent is far larger) but it means "adjacent" means
  "at the end of the reservation", not "at the end of the translation".
- The two mapper children are confirmed to have **separate allocators**; the parent doc's
  "whether they share one IOVA window" is answered as "separate bookkeeping over the same
  reported window".

---

## 7. Reproduce

```bash
T=<workdir>
cd $T/dart_an && B=carved/com.apple.driver.IODARTFamily
zword decompile   $B 0xfffffff009fd65bc --store .zword     # mapper start (allocator created)
zword decompile   $B 0xfffffff009fe2064 --store .zword     # factory -> Generic vtable 0x8285700
zword decompile   $B 0xfffffff009fe2130 --store .zword     # Generic::init (range-base/size)
zword decompile   $B 0xfffffff009fd8598 --store .zword     # reads range-base / range-size
zword decompile   $B 0xfffffff009fdc3d4 --store .zword     # _iovmAlloc (pad + reserve)
zword decompile   $B 0xfffffff009fde67c --store .zword     # _iovmInsert (align len+pad+cfg178)
zword decompile   $B 0xfffffff009fe2354 --store .zword     # Generic::vmAlloc (first-fit)
zword decompile   $B 0xfffffff009fe22d8 --store .zword     # Generic::free

cd $T/m2s270
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090efb10 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090ef9e8 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090d046c --store .zword
zword find-string com.apple.driver.AppleM2ScalerCSCDriver "Dart Error" --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090c2984 --store .zword
```

---

## 8. Open items

- Read `dart-scaler`'s full device tree node (cfg fields, `iommu-initial-translations`, any
  pad/randomization properties) - needs the firmware drive or a live `ioreg` capture.
- Determine the mapper child used by the surface data path vs the register-stream path (SID /
  `DartAddrType` at runtime).
- Capture one `v7` descriptor block and the validator's `P` accessor meaning to close the
  extent arithmetic (`M2S_DART_GROOM.md` §11.6).
- Device run: self-oracle calibration, then 20-50 placement trials to measure the pad
  distribution and the steal rate.
