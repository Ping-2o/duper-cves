# 70 — What the UCInfo buffer really is: allocation trace, sharing, writers, and DART composition

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string or a decompiled construct; nothing here is
> a weapon. Swarm agent 2/4, **static only**: zword MCP over locally carved binaries, read-only Mac,
> no device, no kext loading, no sudo, no DART/MSR access.
> No existing doc was modified.

Read-only inputs: `65_cbp0_provenance.md`, `66_submission_path.md`, `67_encode_unblock.md`,
`68_cbp0_emulation.md`; project context from `AGENTS.md`, `m2scaler-rw/README.md`.

Binaries (from `<samples>/dirtyslide/`):
`plug270` = `/System/Library/VideoCodecs/ave.videoencoder` 913.43 (24A435, our device build);
`ave2_270` = AppleAVE2 913.43 (24A435), image base `0xfffffff00729c990`.

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing;
**SHAPE** the shape fits but a data-flow link cannot be proven from the artifacts;
**REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Who allocates the `0x11d68`-byte UCInfo buffer, and what is it? | **An IOSurface created by the plugin itself.** `AVE_USL_Drv_Start` → `AVE_DAL::SetUpIPC(N, 0x11d68)` → `AVE_DAL::CreatePool` → `AVE_CreateUSurface` → `AVE_USurface::Create` → `AVE_USurface::CreateIOSurface` → `IOSurfaceCreate`, alloc size = page-rounded `N*0x11d68`, then `AVE_BlkPool::CreateWithMem` subdivides it into `N` blocks of `0x11d68`. The kext additionally keeps a **private internal** pool of `0x11d68` blocks allocated with `kalloc_type`. | **PROVEN** (plugin surface + block size + count formula); **PROVEN** (kext internal pool) |
| 2 | Is it shared with userspace, and is it mapped in a DART? | It is created in the plugin's own userspace process and has a user mapping there by construction (`IOSurfaceCreate`). The kext looks the same surface up by **SID** and copies from its **CPU kernel virtual address** (`memcpy 0x11d68`), not from a DART IOVA. No DART address is used anywhere in the UCInfo copy path. Whether `AVE_SurfaceMgr` additionally DART-maps the surface is not shown either way. | **PROVEN** (CPU copy, kernel VA); **SHAPE** (any DART mapping) |
| 3 | Is it app-creatable / app-obtainable? | Not creatable by the app (the plugin creates it). No `kIOSurfaceIsGlobal` property is set in `CreateDict` (only W/H/format/alloc-size), so a cross-process `IOSurfaceLookup` of its ID is expected to fail. Same-process lookup by ID (non-global surfaces are owned by the creator task) is the only route, and only if the plugin runs in the app's process. The app never receives the ID. | **SHAPE** |
| 4 | Every writer to UCInfo? | Plugin: exactly one store to `+0x12c0` (8 B from `S_AVE_ISP_Metadata+0x60`), **zero** to `+0x12c4`. Kext: **zero** stores to either (wholesale `memcpy` in, `0x488` copy out). Firmware/DMA: no DMA mapping of this buffer is shown. | **PROVEN** (code writers); **SHAPE** (firmware negative) |
| 5 | Can any app-influenced path set `+0x12c4 != 0`? | Through the plugin's metadata producer: **no** (the high half is the zeroed upper half of a 32-bit field). Only a direct write into the surface (if the app can obtain it) or a race between the plugin's fill and the kext's copy could. | **PROVEN** (negative, producer) / **SHAPE** (direct tamper) |
| 6 | Does it compose with the M2Scaler surface OOB? | **No.** The M2Scaler primitive is confined to `dart-scaler` IOVA mappings (mapper 0) of surfaces submitted to `AppleM2ScalerCSCDriver`. UCInfo is an AVE-internal surface, never submitted to the scaler, and the AVE kext has no scaler reference at all. | **CONFIRMED** (no scaler reachability) / **SHAPE** (DART-node identity, which lives in the device tree) |

**One sentence:** UCInfo is not a kernel buffer handed down from above and not a hardware surface: it
is an IOSurface the encoder plugin allocates for itself (`N` blocks of `0x11d68`), which the kext reads
by SID through its CPU mapping and copies into a private kernel pool; the app can at most write the low
half of the CBP0 pair through the ISP-metadata dictionary, and the buffer is not in the scaler's DART,
so the M2Scaler row-walk cannot reach it.

---

## 1. Allocation trace (plugin side)

### 1.1 `AVE_USL_Drv_Start` creates the pool

`AVE_USL_Drv_Start` @ `0x2bd62e980` (plug270):

```
0x2bd62fcb0  bl   AVE_Enc_DecideInputQueueMaxCnt        ; N-1
0x2bd62fcb4  mov  x9, x0
0x2bd62fc0  add  w1, w9, #0x1                           ; num  = queueMax + 1
0x2bd62fcc4  mov  w2, #0x1d68
0x2bd62fcc8  movk w2, #0x1, lsl #16                     ; size = 0x11d68
0x2bd62fccc  bl   AVE_DAL::SetUpIPC                      ; (dal, num, size)
```

`AVE_Enc_DecideInputQueueMaxCnt` @ `0x2bd64af78` returns `0x18` or `0x30` depending on the
caller's mode arguments, so `N` is `0x19` or `0x31` blocks.

### 1.2 `AVE_DAL::SetUpIPC` → `AVE_DAL::CreatePool`

`AVE_DAL::SetUpIPC` @ `0x2bd6243b8` validates `num > 0 && size > 0` and calls
`AVE_DAL::CreatePool` at `0x2bd6244e0` (`x1 = num`, `x2 = size`).

`AVE_DAL::CreatePool` @ `0x2bd64aa80` (decompiled):

```c
cfg = AVE_GetSurfaceCfg(3);                       // gs_saAVE_SurfaceCfg[3]
AVE_CreateUSurface(x0->field_0, 0, num*size, cfg.field_8, &surf, x5, x6);
base = AVE_USurface::GetAddr(surf, 0);            // CPU VA of the surface
len  = AVE_USurface::GetSize(surf);
pool = AVE_BlkPool::CreateWithMem(pool, 1, base, len, num, size, 0);
x0->field_10 = num;  x0->field_14 = size;
x0->field_18 = surf; x0->field_20 = pool;         // m_pcUCInfoPool
```

So the UCInfo pool is a block pool **over the CPU mapping of an IOSurface**, block size `0x11d68`,
block count `N`.

### 1.3 The surface object: `IOSurfaceCreate`

`AVE_CreateUSurface` @ `0x2bd64a698` → `AVE_USurface::Create` @ `0x2bd64a344`
(`0x2bd64a3d4 bl AVE_USurface::CreateIOSurface`) → `AVE_USurface::CreateIOSurface` @ `0x2bd649f6c`
→ `AVE_USurface::CreateDict` @ `0x2bd649c60`, whose last calls are:

```c
AVE_CFDict_AddSInt32(key0, x0, dict);             // width
AVE_CFDict_AddSInt32(key1, x1, dict);             // height
AVE_CFDict_AddSInt32(key2, x2, dict);             // pixel format
AVE_CFDict_AddSInt32(key3, round_up(x3, page), dict);  // kIOSurfaceAllocSize
...
sub_2c0105570(dict);                             // IOSurfaceCreate
```

`CreateDict` rounds the allocation to `max(page, 0x4000)` (`g_2c80d0028`) and sets **no other
properties** — in particular no `kIOSurfaceIsGlobal` (`find_string "IsGlobal"` in plug270: no rows;
the only `Global` string is an unrelated RC symbol).

The surface is named `"UCInfo"` (`0x2bd7d4363`, referenced from data only) and the matching kext pool
is named with `"%s-%llu"` from the same surface-cfg entry.

### 1.4 The SID handoff

`AVE_DAL::UCStart` @ `0x2bd658460` calls `AVE_USurface::GetID` @ `0x2bd656b10` at `0x2bd65857c`;
`GetID` tail-jumps to `IOSurfaceGetID` (`0x2c0102cd0`). `UCStart` has exactly one caller,
`AVE_USL_Drv_Start` (`0x2bd62f900`). The ID is placed in the Start input struct the kext reads.

### 1.5 Per-frame use

`AVE_DAL::Alloc` @ `0x2bd6588e4` (called from `AVE_USL_Drv_Process` @ `0x2bd6317a0` with
`0x11d68`) hands out one block from `m_pcUCInfoPool`. `AVE_USL_Drv_Process` memsets
`block+8 .. 0x11d68` and fills it (65 §1), then submits it by index (`AVE_DAL::Addr2Idx`).

---

## 2. The kext side: two pools, one private copy

### 2.1 `AVE_Client_InitUCInfoPool` @ `0xfffffff008730ee4`

Called from `AVE_Client_Start` @ `0xfffffff00873b548` at `0xfffffff00873b6c8`
(`InitUCInfoPool(client, x2)`), immediately before `AVE_Client_CopyUCInfoFromEx(client, x3, &out)`.

The function builds **two** pools:

| Pool | Client field | Backing memory | How |
|---|---|---|---|
| external (`pcExUCInfoPool`) | `+0x5c8` | the plugin's IOSurface, resolved by SID | `AVE_SurfaceMgr::CreateSurface` @ `0xfffffff0088356f4`; block count = surface size / `0x11d68` (signed magic `0x72cfd0e9`, shift 47); blocks handed out by a pool over `AVE_Surface::field_98` (CPU VA) / `field_100` (size) |
| internal (`pcUCInfoPool`) | `+0x5d0` | **kernel-private** memory | `AVE_SurfaceMgr::CreateSurface` @ `0xfffffff008834e64`; block array via `kalloc_type`-style thunk `sub_0xfffffff008892308(&g_fffffff007f1c4b8)`, element size `0x11d68` (`sub_0xfffffff008744a80(..., 0x11d68)`, metadata `v14+0x34 = count*0x11d68`) |

The kernel's own strings name the two: `"failed to create external UC info pool"` and
`"failed to create internal UC info pool"` (in `0x8730ee4`), and `CopyUCInfoFromEx` asserts
`"pClient->pcExUCInfoPool != nullptr && pClient->pcUCInfoPool != nullptr"`.

### 2.2 `AVE_Client_CopyUCInfoFromEx` @ `0xfffffff008731bbc`

```c
src = pool_get_block(pcExUCInfoPool, idx);         // sub_0x87321d4: base + blockSize*idx, CPU VA
dst = alloc_internal(pcUCInfoPool);                // kalloc_type block, 0x11d68
memcpy(dst, src, 0x11d68);                         // <-- the only transfer
*(u32*)dst       = idx;
*(u32*)(dst+0xcb4) = -1;
*(u32*)(dst+0x998) = 5;
*ppUCInfo = dst;                                  // the INTERNAL block is returned
```

Instruction receipts:

```
0xfffffff008732140  mov  w2, #0x1d68
0xfffffff008732144  movk w2, #0x1, lsl #16
0xfffffff008732148  bl   memcpy                       ; dst = x25, src = x23, len = 0x11d68
0xfffffff00873214c  str  w20, [x25]                   ; idx
0xfffffff008732154  str  w8,  [x25, #0xcb4]           ; -1
0xfffffff00873215c  str  w8,  [x25, #0x998]           ; 5
```

Everything downstream (`AVE_SVERC::UpdateStats` → `memcpy(entry+0x50, pUCInfo+0xe40, 0x488)`) reads
the **internal** copy. The external surface matters only in the window before this memcpy.

### 2.3 How the kext reaches the plugin's surface

`AVE_SurfaceMgr::CreateSurface` (`0xfffffff0088356f4`, strings `"AVE_SurfaceMgr"`,
`"CreateSurface"`) → `AVE_Surface::Create` @ `0xfffffff00881b4c8` passes the given task and the SID to a
kernel surface-lookup thunk (`sub_0xfffffff008892468`, a ptrauth import stub; the exact KPI name is not
recoverable from the stripped binary). `AVE_SurfaceMgr::Init` @ `0xfffffff0088343b8` obtains the
surface service from the `"IOCoreSurfaceRoot"` class. The external pool is then built over the surface's
**kernel virtual** address (`AVE_Surface::field_98`, size `field_100`), which is what makes the plain
`memcpy` legal.

---

## 3. Writers to UCInfo (enumerated)

`search_constants(displacements:true)` over the whole images:

| Image | `0x12c0` | `0x12c4` |
|---|---|---|
| plug270 (913.43) | **1** hit: `0x2bd631e84 str x8,[x20,#0x12c0]` in `AVE_USL_Drv_Process` | **0** |
| ave2_270 (913.43) | **0** | **0** |

Writer classes:

1. **Plugin store (PROVEN).** `ldr x8,[x8,#0x60]; str x8,[x20,#0x12c0]` copies the 8 bytes at
   `S_AVE_ISP_Metadata+0x60`. `+0x60` is zeroed as 8 bytes (`str xzr,[x23,#0x60]!`) then written as a
   4-byte `SInt32` by `AVE_CFDict_GetSInt32` (`CFNumberGetValue(kCFNumberSInt32Type)`); `+0x64` has no
   other writer in the plugin (65 §2).
2. **Kext copy (PROVEN).** `CopyUCInfoFromEx` copies the whole block external→internal, then the kext
   writes `+0x0`, `+0xcb4`, `+0x998` on the *internal* block. No displacement store to `+0x12c0/+0x12c4`
   exists anywhere in the kext, and the internal block is kernel memory.
3. **Firmware / DMA.** No DMA address is used for UCInfo in any path we can see: the copy source is a
   CPU kernel VA and the destination is a `kalloc_type` block. A hardware write into the external
   surface would require it to be DMA-mapped for the AVE; nothing in the UCInfo path shows that
   (`SHAPE` negative — DART mapping could exist elsewhere in `AVE_SurfaceMgr`).
4. **App / other userspace.** Only possible by obtaining the IOSurface (see §4).

Consequence: `UCInfo+0x12c4` is 0 at the kext copy for every ordinary frame, and the only ways to
change that are (a) a direct write into the external surface between the plugin's fill and the copy,
or (b) a writer of the external surface outside the plugin.

---

## 4. Can the app obtain the surface?

Facts:

- The surface is created by the plugin process, is not global (`CreateDict` sets no
  `kIOSurfaceIsGlobal`), and its ID is handed only to the kext (`UCStart`).
- `IOSurfaceLookup` exists in the plugin (`_IOSurfaceLookup`) and is used for a different surface
  (the stats surface in `H264VideoEncoderFrameReceiver::ProcessAndEmitLrmeStats`).
- A non-global IOSurface is reachable by `IOSurfaceLookup(id)` only from the task that created it
  (kernel ownership check). Cross-process lookup of a non-global surface is expected to fail.
- The ID is a small global counter; same-process brute force is therefore feasible **if** the app is
  the process that created the surface.

Whether the plugin runs in the app's process or in a daemon (`videocodecd`/`mediaserverd`) is not
decidable from these two binaries: on iOS 27 `videocodecd` is described in the project's own notes as a
stub while VideoToolbox is the plugin loader, and older runs logged AVE faults as daemon-side. This is
the crux of the app-reachability question and it is a **SHAPE** here, not a result.

If the plugin is in-process: the app can enumerate IDs, `IOSurfaceLookup` the `N*0x11d68` surface,
write `+0x12c4`, and race the plugin's per-frame store. If it is in a daemon: the app has no route,
and the only remaining writer is the daemon itself.

---

## 5. Composition with the M2Scaler surface OOB

What the scaler primitive is (`m2scaler-rw/README.md`, device-observed): an inflated, app-chosen plane
pitch makes `AppleM2ScalerCSCDriver` program the MSR pitch registers, and the hardware walks
`base + k*pitch` with no total-length register. The walk crosses the single DART guard page and lands
in the **next DMA mapping of the shared `dart-scaler` IOVA space (mapper 0)**. The primitive is
"confined to surface DMA mappings in the dart-scaler IOVA space".

Facts on the AVE side:

- `AppleM2ScalerCSCDriver` is a separate kext from AppleAVE2; the AVE kext contains **no** scaler
  strings (`find_string "Scaler"` over ave2_270: 0 rows) and never calls the scaler.
- AppleAVE2 has its **own** DART objects (`AVE_DART` @ `0xfffffff0087482c4`/`0xfffffff008748548`,
  `id < 4` in `AVE_FwImg::Init` @ `0xfffffff0087914b4`) and its own `AVE_SurfaceMgr`.
- The UCInfo surface is never submitted to the scaler's user client; the app never holds it.
- Therefore its physical pages are not among the surface DMA mappings of `dart-scaler`, and the row
  walk (which stays inside that IOVA space) cannot overwrite UCInfo.

Grade: **CONFIRMED** for "no scaler reachability" (strings/call graph); **SHAPE** for the DART-node
identity, because which DART a device uses is device-tree data, not code. Even in the worst case
(one DART shared by both drivers, for which there is no evidence), the scaler write carries decoded
source pixels, not arbitrary bytes, so setting `+0x12c4` to a chosen value would still not be
guaranteed.

If UCInfo were instead a plain kernel buffer or in another DART, the answer would be the same
negative: it is not in the scaler's IOVA space. The distinction that matters is that it *is* an
IOSurface (userspace-created), not a kernel-only buffer.

---

## 6. The exact experiment that would settle it

Static lane is exhausted; the decisive experiment is a device run, one boot, read-only until step 4:

1. **Host check (in-process?).** In the harness app, install a dyld interpose on `IOSurfaceCreate`
   that logs `(id, allocSize, properties)` when `allocSize % 0x11d68 == 0` (or `allocSize` is within
   page-rounding distance of `N*0x11d68`), then create a `VTCompressionSession` and encode one frame.
   If it fires in the app, the plugin is in-process and the ID is known to the app. If it never fires,
   the surface belongs to a daemon and is out of the app's reach.
2. **Obtain.** If in-process, `IOSurfaceLookup(id)` and read `+0x12c0/+0x12c4` back; they should be
   `(BayerBinningFactor, 0)` after a frame.
3. **Write.** Set `+0x12c4 = 0x1000` from a second thread spinning on the value, and submit frames
   with `MetadataDictionary["BayerBinningFactor"] = 1`.
4. **Observe.** A CBP0 panic (or a corrupted next low-QP entry read back via the scaler read arm)
   proves the pair is app-tamperable; no panic with the canary surviving proves the plugin's store
   always wins and the buffer is effectively unwritable from userspace.
5. **DART composition.** On the same boot, `ioreg -l -w0` the `dart-scaler` node and the AVE provider
   and compare their IOMMU parents; or, after step 3, run the M2Scaler write arm with a UCInfo canary
   and check whether the canary ever changes. A canary change means shared mappings; no change means
   separate DART spaces.

---

## 7. Limits

- zword's function index is partial on both images; "no DART mapping" and "no other writer" are
  stated only for the exact paths and offsets searched, not as whole-binary proofs.
- The IOSurface lookup KPI inside `AVE_Surface::Create` is a ptrauth thunk; its name is inferred from
  arguments, not read from a symbol.
- Which process hosts the plugin is a runtime fact. It decides the app-reachability grade and is the
  first thing the experiment in §6 measures.
- DART assignment is device-tree configuration, absent from the binaries; the M2Scaler composition
  verdict rests on the two drivers being distinct and the UCInfo surface never being submitted to the
  scaler.
