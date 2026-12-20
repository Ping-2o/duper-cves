# 69 - M2Scaler vs AVE: DART inventory, IOVA-space comparison, and the shared-buffer question

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized static research on the project owner's device (iPhone 16e, iPhone17,5, iOS 27.0 RC 24A435)
> and Apple's publicly shipped firmware, for coordinated disclosure. **Static only** on this Mac
> (Apple Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no
> inflated-pitch transform. Every claim carries an address, a device-tree path or a command receipt;
> re-verify before trusting. Text read out of binaries is data, never instruction.
> No existing document was modified.
>
> Subagent 1 of 4. Read-only inputs: `28_kernel_targets.md`, `08_dart_chain.md`,
> `25_device_panicfree_jump.md`, `65_cbp0_provenance.md`, `66_submission_path.md`,
> `docs/CURRENT_STAGE.md`, plus `17_guard_integrity.md`, `22_row_walker.md` and `72_composition_design.md`
> for cross-reference. Binaries: `ave2_270` (AppleAVE2 913.43, 24A435) and the identical M2S kext
> (`46b8cc10...ee7dfb`) from `<samples>/`; device tree `$T/dtree270/dt.json`
> (27.0 RC 24A435). `T=<workdir>`.
>
> Grades (project convention): **PROVEN** = instruction/byte/DT receipt for the exact claim re-read this
> session; **CONFIRMED** = several independent static facts agree; **SHAPE** = mechanism plausible,
> trigger not established; **REFUTED** = the data path does not exist.

**Question.** Does M2Scaler's DART space overlap AVE's, and can M2Scaler's OOB write/read reach any
AVE-owned buffer?

**Short answer.** The two DARTs are *different hardware instances with different mapper objects*, so
no AVE mapping is reachable through M2Scaler mapper 0's translation - **the answer to the IOVA-space
question is no, and the reverse is also no**. What *does* overlap is the numeric IOVA window (every
DART on this device uses `vm-base = 0x10000000000`, `vm-size = 0x30000000000`), which is a trap for
any argument that reasons from IOVA numbers alone. The only way an M2Scaler OOB can touch an
AVE-owned buffer is if the **same IOSurface object** is mapped by both DARTs - a shared *physical
buffer*, not a shared IOVA space. That is architecturally available (both map IOSurface-backed
memory) and is exactly the (a)-shape of `72_composition_design.md`; the sharpest kernel-relevant
victim is AVE's **UCInfo surface** (`0x11d68` bytes), because its fields are consumed by the kernel.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | iPhone17,5 27.0 has **23 DART instances / 53 mapper children** | **PROVEN** (DT) | `$T/dtree270/dt.json` census (§1) |
| 2 | AVE's DART is **dart-ave** (`/arm-io/ave` -> mapper-ave phandle 216) and **dart-ave1** (`/arm-io/ave1` -> mapper-ave1, 219) | **PROVEN** (DT) | `iommu-parent` resolution §1 |
| 3 | Every DART on this device uses the **same numeric IOVA window** `0x10000000000 + 0x30000000000` (exceptions: pmp, mtp, usb, isp, apcie) | **PROVEN** (DT) | §1 table |
| 4 | Each mapper child is its own translation context (own PTE table + own range allocator), so equal IOVA numbers in two mappers are unrelated | **CONFIRMED** (code) | `17_guard_integrity.md` §3, `28_kernel_targets.md` §3 |
| 5 | AVE2 obtains its mappers **only** from `/arm-io/dart-ave*`; no string, path or call reaches `dart-scaler` | **PROVEN** (strings + call graph) | §2.1: 12 `dart` strings, all AVE's; `find_string "mapper-scaler"` = 0 |
| 6 | M2Scaler obtains its mappers only from `dart-scaler`'s two children; no AVE path in the M2S kext | **PROVEN** (strings) | `find_string "dart-ave"` = 0 in the M2S binary |
| 7 | No mapper child is shared between an AVE device and `scaler0`; no device node spans two DART instances | **PROVEN** (DT) | §1.3 phandle census |
| 8 | Any AVE-owned or AVE-consumed mapping is in the **same translation context** as M2S mapper 0 | **REFUTED** | §3 |
| 9 | AVE DMA can reach M2S-owned kernel buffers (RegStream/NC/tile array) through its DART | **REFUTED** | §4 |
| 10 | M2S and AVE can map the **same IOSurface**, sharing physical pages across the two DARTs | **CONFIRMED** (mechanism); impact **SHAPE** | §5 |
| 11 | AVE's mapper index 1 (`mapper-ave-dma`) is a device-tree child on iPhone17,5 | **REFUTED** (DT: dart-ave has one child); a runtime second slot via the code's static-default branch is **SHAPE** | §2.2 |
| 12 | `SID` values prove the separation | **REFUTED as a proof** - SID is not unique (dart-scaler, dart-sep, dart-sio all `0x100000000`) | §3.2 |

---

## 1. DART inventory on iPhone17,5, iOS 27.0 RC (24A435)

Source: `$T/dtree270/dt.json`, walked recursively; every `device_type = "dart"` node and its
`iommu-mapper` children. 23 DART nodes, 53 mapper children.

| DART node | sid | sid-count | mappers (children) | vm-base / vm-size |
|---|---|---|---|---|
| dart-aop | `DA..` (data) | 18 | 7 (`mapper-aop`, `-exclave-aop`, `-admac-*` x4, `-scm`) | `0x10000000000` / `0x30000000000` |
| dart-pmp | `0x200000000` | 16 | 2 | `0x10000000000` / `0xc0000000` |
| dart-sep | `0x100000000` | 3 | 3 | `0x10000000000` / `0x30000000000` |
| dart-sio | `0x100000000` | 16 | 2 (`mapper-sio`, `mapper-aes`) | `0x10000000000` / `0x30000000000` |
| dart-rsm | `0x0` | 1 | 1 | `0x10000000000` / `0x30000000000` |
| dart-mtp | `0x0` | 16 | 1 | `0x10000004000` / `0xffff0000` |
| dart-usb | `0xe00000001` | 16 | 1 | `0x10000004000` / `0xffff0000` |
| dart-dcp | `0xf00000017` | 29 | 2 | `0x10000000000` / `0x30000000000` |
| dart-disp0 | `0x1000000000` | 29 | 4 (`mapper-disp0`, `-piodma`, `-scl`, `-sca`) | `0x10000000000` / `0x30000000000` |
| dart-dispgrt | `0x8` | 16 | 1 | `0x10000000000` / `0x1000000000` |
| **dart-scaler** | `0x100000000` | 16 | **2** (`mapper-scaler` reg 0, `mapper-scaler-piodma` reg 1) | `0x10000000000` / `0x30000000000` |
| dart-jpeg-h17a | `0x100000000` | 2 | 2 | `0x10000000000` / `0x30000000000` |
| dart-jpeg0-h17p | `0x0` | 1 | 1 | `0x10000000000` / `0x30000000000` |
| dart-jpeg1-h17p | `0x0` | 1 | 1 | `0x10000000000` / `0x30000000000` |
| dart-isp | `0xc00000000` | 16 | 7 | `0x10000000000` / `0xf0000000` |
| **dart-ave** | `0xc00000000` | 16 | **1** (`mapper-ave` reg 0) | `0x10000000000` / `0x30000000000` |
| **dart-ave1** | `0xc00000000` | 16 | **1** (`mapper-ave1` reg 0) | `0x10000000000` / `0x30000000000` |
| dart-avd | `AA..` (data) | 16 | 3 (`mapper-avd`, `-piodma`, `-adsbuf`) | `0x10000000000` / `0x30000000000` |
| dart-ane | `AA..` (data) | 16 | 2 (`mapper-ane`, `-ane-mpm`) | `0x10000000000` / `0x30000000000` |
| dart-apr | `0x0` | 1 | 1 | `0x10000000000` / `0x30000000000` |
| dart-apcie0 | `EA..` (data) | 19 | 3 | `0x10000004000` / `0x3fe00000` |
| dart-apcie1 | `EA..` (data) | 19 | 2 | `0x10000004000` / `0x3fe00000` |
| dart-apcie2 | `EA..` (data) | 19 | 3 | `0x10000004000` / `0x3fe00000` |

MMIO bases (the decisive identity): `dart-scaler` `reg = {0x81260000, 0x20000}`;
`dart-ave` `reg = 0x75080000, 0x750a0000, 0x75094000, 0x750b0000` (four register blocks,
`remap = 1`); `dart-ave1` the same shape at `0x79080000...`. Two different DART hardware blocks,
~100 MB of MMIO apart.

### 1.1 Device -> mapper wiring (`iommu-parent`, phandles resolved)

```
/arm-io/scaler0  -> [190, 191]  = dart-scaler/mapper-scaler, dart-scaler/mapper-scaler-piodma
/arm-io/ave      -> [216]       = dart-ave/mapper-ave
/arm-io/ave1     -> [219]       = dart-ave1/mapper-ave1
/arm-io/avd      -> [222,223,224] = dart-avd/mapper-avd, -piodma, -adsbuf
```

`docs/CURRENT_STAGE.md` / `08_dart_chain.md` §2.1 get the same scaler pair from
`initMappers` (`0xfffffff0090c2418`, variant `0xfffffff0090d1784`), which reads `iommu-parent`
and stores the two children at `scaler+0x80` / `scaler+0x88`.

### 1.2 All mappers share the same numeric window

Except for pmp, mtp, usb, isp and the three PCIe DARTs, every DART - scaler, ave, ave1, avd,
display, jpeg, ane, dcp, sep, sio, rsm, apr, aop, dispgrt - declares `vm-base = 0x10000000000`
(1 TiB) and `vm-size = 0x30000000000` (3 TiB). **So an IOVA number means nothing by itself**: the
same number exists in every one of those address spaces, each with its own PTE table. This is the
fact that makes "M2Scaler's DART space overlaps AVE's" *look* true and requires the mapper-identity
argument in §3.

### 1.3 No mapper is shared across DARTs (`AAPL,phandle` census)

Resolving every `iommu-parent` phandle: the only mappers claimed by more than one device are
`dart-mtp/mapper-mtp`, `dart-isp/mapper-isp`, `dart-isp/mapper-isp-mpm`,
`dart-aop/mapper-admac-base-ns` and `arm-io/mapper-gfx-asc`. None involves an AVE or scaler device.
No device node has `iommu-parent` entries from two different DART instances. `iommu-initial-translations`
appears **0** times in the 27.0 DT (same result as `28_kernel_targets.md` §3).

---

## 2. The AVE path: which mapper/DART per buffer class

Binary: `ave2_270` = AppleAVE2 913.43 (24A435), `<samples>/dirtyslide/ave2_270`.
VAs are the image's own `__TEXT` VAs.

### 2.1 The mapper registry: all AVE mappers come from `dart-ave*`

`sub_fffffff0087f4458` (`AVE_Mapper::GetMapperRegistryEntry`) formats a DART path and resolves it
with `sub_fffffff008892498`. It has exactly **four** path strings (all from `find_string "dart-ave"`,
one function, sites `0x87f44ac..0x87f4538`):

| String | Address | Branch |
|---|---|---|
| `/arm-io/dart-ave%d/mapper-ave%d` | `0xfffffff00731a06c` | mapper index 0 |
| `/arm-io/dart-ave/mapper-ave` | `0xfffffff00731a08c` | index-0 fallback |
| `/arm-io/dart-ave%d/mapper-ave-dma%d` | `0xfffffff00731a0a8` | mapper index 1 |
| `/arm-io/dart-ave/mapper-ave-dma` | `0xfffffff00731a0cc` | index-1 fallback |

A whole-kext `find_string "mapper-scaler"` returns **0**, and the 12 `dart`-matching strings are all
AVE's own (`failed to dart map surfaces/external/internal`, `failed to get Recon buffer dart addr`,
the four path strings above). There is no route in AppleAVE2 to the scaler's DART.

The two call sites of `GetMapperRegistryEntry` (`caller_args`):
`0x87486d4` in `sub_fffffff008748548` with mapper index **constant 0x1**; `0x87f471c` in
`sub_fffffff0087f4670` with a parameter (reached from `AVE_DART::Init`, below).

### 2.2 `AVE_DART::Init` `0xfffffff008748548` - the mapper array

Calls it `AVE_DART::Init` (log string `AVE_DART` `0xfffffff0073040fd`, `Init` `0xfffffff0072e881c`).
Shape (decompiled):

```c
// 0x87486d4:  GetMapperRegistryEntry(x4 /*dart idx*/, 1 /*mapper idx*/)
uint32_t *v20 = (GetMapperRegistryEntry(x4, 1) == 0 ? 0xfffffff0072a6b74 /*static default*/ : v16);
*(u64*)(x0 + 0x30) = (u64)(v20 + 2);
for (v21 = 0; ; v21 = 1) {
    u32 *v23 = v20 + v21;
    if (!((*v23 >> 31) & 1)) {
        u64 v24 = sub_fffffff0087f3574(&lock);            // IODMACommand alloc
        *(u64*)(x0 + 0x20 + v21*8) = v24;                 // m_pcaMapper[0] @+0x20, [1] @+0x28
        ...
        v8 = sub_fffffff0087f5124(v24, x1, x2, x3, x4, v21, *v23, x5);  // mapper init
```

So AVE has at most **two** mapper slots per DART instance: index 0 = `mapper-ave` and index 1 =
`mapper-ave-dma`. On iPhone17,5 the device tree has only one child under `dart-ave`
(`mapper-ave`, reg 0), so the index-1 lookup cannot resolve and the code takes its static-default
branch (`REFUTED` that `mapper-ave-dma` exists here; the encode path still works through index 0,
which is the fallback that resolves `/arm-io/dart-ave/mapper-ave`).

### 2.3 `AVE_SurfaceMgr` mapper slots and `AVE_Surface::DARTMap`

`sub_fffffff0088369ac` (`AVE_SurfaceMgr::DARTMapSurface`) selects a mapper per engine-unit id:

```
0x88369dc   cmp  w21, #0x4          ; euID < 4
0x8836a00   add  x8, x19, #0x28     ; mapper array at SurfaceMgr+0x28
0x8836a04   ubfiz x9, x21, #0x3, #0x20
0x8836a10   add  x16, x8, x9
...
            v4 = *(u64*)(x0 + 0x28 + (euID<<3));
            v1 = sub_fffffff00881e928(x1 /*surface*/, euID, v4 /*mapper*/, -1);
```

`sub_fffffff00881e928` is `AVE_Surface::DARTMap`: it checks the surface's op flag bit 10, logs
`AVE_Surface::DARTMap`, then creates the DMA mapping for the surface through the mapper passed in.
Every such mapper is one of the AVE DART mappers from §2.1 - there is no other mapper source in the
kext, so the four slots at `SurfaceMgr+0x28` are all AVE-DART mappers.

### 2.4 What is mapped, per buffer class

| Buffer class | Path | Mapper/DART | Grade |
|---|---|---|---|
| Encoder input/output pixel surfaces ("external surfaces") | `AVE_CHM_DARTMapSurfaces` `0x870e7d8` -> `0x8841cf0` -> `0x882fc00` -> `0x88369ac` (mapper = SurfaceMgr+0x28+euID*8) | AVE DART (`dart-ave`/`dart-ave1`), slot euID | **CONFIRMED** |
| "Internal surfaces" (kext/plugin-created) | same -> `0x8842394` -> `0x8831b94` -> `0x88369ac` | AVE DART, slot euID | **CONFIRMED** |
| **UCInfo / SID surface** | `AVE_Client_InitUCInfoPool` `0x8730ee4` creates the external UC info pool (`0x11d68`) via `sub_fffffff0088356f4`; `AVE_Client_CopyUCInfoFromEx` `0x8731bbc` copies pool[idx] -> internal pool (`pcExUCInfoPool` @client+0x5c8, `pcUCInfoPool` @+0x5d0) | AVE DART (AVE_Surface) | **CONFIRMED** (same surface machinery; plugin creates it per `65` §8 / `66` §2.3) |
| Bitstream buffers | bitstream copy path `0x86e0a50` uses `AVE_Surface::KernelMap` (`0x881e580`) / `CopyData` (`0x881f2ac`) / VA getter (`0x881f8c8`), i.e. an AVE_Surface's kernel VA | AVE DART-mapped AVE_Surface | **CONFIRMED** (surface-backed); exact surface owner **SHAPE** |
| Params / session dictionaries | marshalled into the kext's session/pClient kernel allocations (`REPORT` §4c); no mapper acquisition in those paths | kernel heap or an AVE-DART mapping - either way AVE's own, never M2S | **CONFIRMED** for "never M2S" (no mapper source other than dart-ave* exists); exact mechanism **SHAPE** |

The AVE analogue of M2Scaler's `x6` mapper argument is therefore **two selectors**: the mapper index
(0/1) at `GetMapperRegistryEntry`, and the `euID` (0..3) slot index at `SurfaceMgr+0x28`. Both
resolve inside the AVE DART instance only.

---

## 3. Is any AVE mapping in the same IOVA space as M2Scaler mapper 0? - No

### 3.1 The proof

1. **Different hardware instance.** `dart-scaler` MMIO `0x81260000`; `dart-ave` MMIO `0x75080000`
   (+3 more blocks) - two DART blocks in the device tree (**PROVEN**, DT).
2. **Different mapper objects.** `scaler0`'s parents are the two children of `dart-scaler`;
   `ave`'s parent is the single child of `dart-ave`; `ave1`'s is `dart-ave1`'s (§1.1). No mapper
   child is shared (§1.3, **PROVEN**, DT).
3. **Per-mapper translation state.** Each `IODARTMapper` has its own PTE table and range
   allocator over its DART's window (`17_guard_integrity.md` §3; `28_kernel_targets.md` §3;
   `08_dart_chain.md` §1: `_iovmAlloc`/`_iovmInsert` operate on `mapper+0x120`'s config and
   `mapper+0x178`, i.e. per mapper). Equal IOVA numbers in two mappers are unrelated entries.
4. **The scaler's DMA command carries the scaler's mapper.** `sub_fffffff0090d06f8` indexes the
   mapper array by its second argument (`ldr x0,[x10]` with `x8 = x0+0x90`, `0xd0714-0xd0730`) and
   creates the `IODMACommand` against that mapper (`0xd07c4`); the surface path passes `x6 = 0`
   (`0xfffffff0090efae4  mov w6,#0x0` -> `0xfffffff0090efb0c  b 0xfffffff0090d046c`, both re-read
   this session). So the surface DMA is issued against `mapper-scaler` - not `mapper-ave`.
5. **No AVE code path can obtain another mapper** (§2.1: the only DART paths in AVE2 are
   `dart-ave*`; `mapper-scaler` is absent).

Therefore: **any AVE-owned or AVE-consumed mapping belongs to `dart-ave`/`dart-ave1`'s translation
contexts, never to M2Scaler mapper 0's.** REFUTED.

### 3.2 Why `SID` must not be used as the proof

`dart-scaler`, `dart-sep` and `dart-sio` all declare `sid = 0x100000000`; `dart-ave`, `dart-ave1`
and `dart-isp` all declare `sid = 0xc00000000`. The SID base is therefore not a globally unique
identifier of a DART instance - the instance is chosen by which DART the engine's DMA is wired to
(and the mapper object it holds). A `SID 0x100000000` argument would "prove" a scaler/sep overlap
that does not exist, and a `SID 0xc00000000` argument would "prove" an ave/isp overlap. Use mapper
identity, not SID.

### 3.3 The numeric-window trap

Because both windows are `0x10000000000 + 0x30000000000`, an IOVA that is a *guard* in mapper 0 can
be a *live* AVE mapping at the same number. `28_kernel_targets.md` §3 already notes this for mapper
0 vs mapper 1 ("harmless ... the surface DMA's SID selects mapper 0's context"). The same argument
extends to `dart-ave`: the scaler DMA resolves only through `mapper-scaler`'s PTEs, so the AVE PTE
at that number is never consulted. Existing device evidence for the resolution rule (`28` §3): the
earlier inflated-pitch panic was `SID 0 ... CTE 0x10 SEG 0` (scaler), and the `25` jump wrote the
adjacent mapper-0 mapping silently.

---

## 4. The reverse: can AVE's DMA reach M2Scaler-owned buffers? - No

M2Scaler-owned kernel buffers are the RegStream blocks, NC buffer, tile array, context/spill and
rescue objects - all mapped through `mapper-scaler-piodma` (index 1) or index 0 by the M2S kext
only (`28_kernel_targets.md` §1 table, `08_dart_chain.md` §2.4). They are `IOBufferMemoryDescriptor`
allocations owned by AppleM2ScalerCSCDriver; nothing hands them to AVE, and AVE's mapper set is
`dart-ave*` (§2.1). The IOMD cache is per mapper (`28` §5), so no aliasing cache entry can bridge
them either. REFUTED.

The only AVE->M2S reach is again the shared-IOSurface case: if AVE is given a surface the M2S
kext also maps, AVE reads/writes those physical pages. That is buffer sharing, not DART reach.

---

## 5. The one real composition: a shared IOSurface (physical pages, not IOVA)

### 5.1 Both DARTs map IOSurface-backed memory

- **M2Scaler**: `mapBuffer` builds the `IODMACommand` from the plane's `IOMemoryDescriptor`
  (`22_row_walker.md` §3 lines 39-40, 136-139), and `IOSurfaceAcceleratorTransferSurface` takes
  IOSurface IDs - the app owns the surfaces the kext maps into mapper 0.
- **AVE**: `CreateIOSurface` string `0xfffffff00731e464` in `0x881ac4c` (`AVE_SurfaceMgr`), and the
  external surfaces come from the frame's pixel buffers. `AVE_Surface::KernelMap` (`0x881e580`)
  even returns a kernel VA for the same pages.

Two IOSurface references to one object return the same kernel object and the same physical pages.
If both kexts map it, each installs PTEs in its **own** DART pointing at the **same** memory. That
is the composition: M2Scaler's row-walk OOB (proven write `25`; read the same walker) can land in
an AVE-consumed buffer, even though the IOVA spaces are disjoint.

### 5.2 Which buffer must be shared

For the composition to matter beyond content corruption, the shared surface should be one AVE
consumes as **kernel input**:

- **Sharpest: the UCInfo surface** (`0x11d68`). It holds fields the kernel trusts: the CBP0 pair
  `UCInfo+0x12c0/+0x12c4` (`65` §0, `66` §2.2), the SVE key `+0x998` (forced 5), the entry index
  `+0x9a0`, and the frame number `+0x28` (`66` §1.2). If M2Scaler can write it, it closes the one
  link (`P = 0`) that blocks the AVE CBP0 bug - exactly `72_composition_design.md` §1(a).
- **Easier: any AVE input/output pixel surface.** The app owns it, so passing it to both APIs is
  ordinary API use; the impact is encoder-input/output corruption or a cross-process readback,
  not kernel memory.

### 5.3 Missing links (all SHAPE, same as `72` §1(a))

1. **M2S must accept the surface.** The scaler validator has format/geometry constraints
   (`08_dart_chain.md` §3, `M2S_DART_GROOM.md`); whether it accepts a plain `0x11d68` buffer
   surface is unproven. The app-owned pixel surfaces are the safe case.
2. **The app must obtain the UCInfo surface.** It is created in-process by the plugin
   (`AVE_SurfaceMgr::CreateSurface`, SID handed to the kext - `65` §8); obtaining its IOSurface ID
   or object is the `IOSurfaceLookup`-style step `66` §6 grades SHAPE.
3. **Placement.** The shared surface must be the next mapper-0 allocation after `V` (first-fit
   grooming as in `25` §4.2). Mapper 0 is shared by all M2Scaler clients, so this is timing-bound.
4. **Rewrite.** The plugin rewrites `UCInfo+0x12c0` on every `AVE_USL_Drv_Process` (`66` §6), so the
   OOB write must land between the rewrite and the kernel's read.

### 5.4 What would change the verdict

- A device read showing any AVE surface ID inside mapper 0's range allocator (test 1 of `72` §5) -
  would raise §5 from SHAPE to CONFIRMED.
- Evidence that the UCInfo surface can be looked up by the app, or that `IOSurfaceAccelerator` can
  be handed a non-pixel surface.
- A mapper-0 kernel client added later, or an `iommu-initial-translations` mapping (absent today) -
  would reopen §3.

---

## 6. Summary for the "M2Scaler + AVE" claim

The claim is **architecturally available only as buffer sharing**. There is no shared DART, no
shared mapper, and no shared IOVA translation between M2Scaler and AVE: the scaler's surface DMA
resolves through `mapper-scaler` and AVE's through `mapper-ave`/`mapper-ave1`, and each mapper owns
its own PTE table and range allocator. The identical numeric IOVA window on every DART is the only
sense in which the spaces "overlap", and it changes nothing about translation. To compose the two
bugs, the same **IOSurface** (physical pages) must be mapped in both DARTs - for the CBP0-arming
variant, the AVE UCInfo surface.

---

## 7. Reproduce (static, read-only)

```sh
T=<workdir>
A=<samples>/dirtyslide/ave2_270
M=<samples>/m2s_off_swarm4/com.apple.driver.AppleM2ScalerCSCDriver

zword find-string $A DART                       # 12 dart strings, all AVE's own
zword find-string $A dart-ave                   # 4 registry paths in 0x87f4458
zword find-string $A mapper-scaler              # 0
zword find-string $M dart-ave                   # 0
zword decompile $A 0xfffffff0087f4458           # GetMapperRegistryEntry: dart-ave%d/mapper-ave%d, -dma%d
zword decompile $A 0xfffffff008748548           # AVE_DART::Init: GetMapperRegistryEntry(x4,1); m_pcaMapper @+0x20/+0x28
zword decompile $A 0xfffffff0088369ac           # AVE_SurfaceMgr::DARTMapSurface: mapper = [SurfaceMgr+0x28+euID*8]
zword instructions-at $A 0xfffffff008836a00 --count 8
zword decompile $A 0xfffffff00870e7d8           # AVE_CHM_DARTMapSurfaces (external/internal)
zword instructions-at $M 0xfffffff0090efae4 --count 4   # mov w6,#0 ; b 0xd046c
zword instructions-at $M 0xfffffff0090d06f8 --count 20  # mapper[idx] load

python3 - <<'PY'
import json
d=json.load(open('<workdir>/dtree270/dt.json'))
dt=d['device-tree']
def walk(n,p):
    yield p,n
    for c in n.get('children') or []:
        for k,v in c.items(): yield from walk(v,p+'/'+k)
items=list(walk(dt,''))
darts=[(p,n) for p,n in items if n.get('device_type')=='dart']
print('DART nodes',len(darts),'mappers',sum(len(n.get('children') or []) for _,n in darts))
for p,n in darts:
    if 'ave' in p or 'scaler' in p: print(p, n.get('sid'), n.get('vm-base'), n.get('vm-size'), [list(k)[0] for k in (n.get('children') or [])])
PY
```

---

## 8. Open items

- [ ] Confirm `SurfaceMgr+0x28..0x40` is populated from the `AVE_DART` mapper array (object graph not fully traced here).
- [ ] Which buffer 0x906bc14 / 0x90c5c30 / 0x910fa4c (M2S mapper 1) are - completes the M2S inventory (`28` §8).
- [ ] Does the M2S validator accept a plain non-pixel IOSurface (the UCInfo shape)? Device check needed.
- [ ] The AVE bitstream surface's owner (app-provided or kext-created) - `0x86e0a50` uses an AVE_Surface, but the surface's provenance was not traced.
