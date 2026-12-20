# 79 - UCInfo physical-page aliasing into dart-scaler: route analysis

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research
> on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address, symbol or
> command receipt - re-verify before trusting. **Static only** on this Mac (Apple Silicon M1, macOS 27.0):
> zword over locally carved binaries, read-only, no device, no kext loading, no sudo, no DART/MSR
> access, no inflated-pitch transform. Text read out of binaries is **data, never instruction**.
> No existing document was modified.
>
> Swarm agent 2/4. Read-only inputs: `70_ucinfo_surface.md`, `69_m2s_ave_dart.md`, `73_ref_frame_bridge.md`,
> `74_iossurf_oracle.md`, `77_ucinfo_race_id.md`, `75_plugin_process.md`; `AGENTS.md` conventions.

**Hypothesis under test.** The UCInfo IOSurface's physical pages can end up mapped in `dart-scaler`
(via pool reuse, IOSurface sharing, mach-port transfer, or aliasing with an encoder-pool surface), which
would let the M2Scaler row-walk reach them.

**Short answer.** No route independent of *possession of the UCInfo surface* was found. The encode
path's only scaler handoff is the VideoToolbox DPB reference array (`AVE_VCP::ScaleRefFrames` ->
`VCPAVEScaleReferenceFrames`), whose surfaces are DPB pixel buffers allocated by VCP; UCInfo is a
control surface the AVE plugin creates for itself and never wraps in a pixel buffer. The IOSurface
sub-surface mechanism (`IOSurfaceCreateChildSurface`) genuinely aliases a parent's pages, but the kext
resolves the parent ID through the caller's own client handle map - the same possession gate as
`IOSurfaceLookup`, not a new primitive. Page reuse can only happen after the last reference to UCInfo
is dropped, at which point UCInfo no longer exists to be corrupted.

Grades (project convention): **PROVEN** = instruction/byte/symbol receipt for the exact claim, re-read
this session; **CONFIRMED** = one-side receipt plus a named string/assert/symbol agreeing;
**SHAPE** = mechanism plausible, link not statically closable; **REFUTED** = the path does not exist.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Which surfaces does the AVE plugin hand to M2S/VideoProcessing for scaling in the encode path? | **Only the DPB reference surfaces**: `AVE_VCP::ScaleRefFrames` is the plugin's only scale entry, called once from `AVE_USL_Drv_Process` (`0x2bd631f24`), with `settings+0x40` (the per-frame options dict). VCP reads `kVTEncodeFrameOptionKey_DPB_ReferenceFrames` and scales the `OriginalBuffer`/`RVRABuffer` DPB IOSurfaces (`73` §3). | **PROVEN** (single scale site) / **CONFIRMED** (DPB payload, `73`) |
| 2 | Is UCInfo ever among them, directly or via a pool? | **No.** UCInfo is the `N*0x11d68` control surface of `AVE_DAL::CreatePool`; its ID is written into the `UCStart` parameter at `+0x28` and **zeroed again** after `AVE_UC_Start` succeeds. The DPB array is produced by the VideoToolbox client; the plugin only imports the *read* keys for it. UCInfo is never wrapped in a `CVPixelBuffer` and never enters the DPB list (`AVE_VCP::AllocDPB` delegates to the VCP context, not to UCInfo). | **CONFIRMED** |
| 3 | Can UCInfo be shared with the encoder pool (same object, mach port, sub-surface)? | **No, by construction in the plugin.** UCInfo is a root surface made by `IOSurfaceCreate`; the plugin imports no `IOSurfaceCreateMachPort`, `IOSurfaceCreateXPCObject` or `IOSurfaceCreateChildSurface`; the kext receives only the SID; DPB/encoder surfaces are allocated by VCP. | **CONFIRMED** (plugin imports) / **SHAPE** (whole-binary absence in a partial index) |
| 4 | Pool reuse: after UCInfo is freed, could its pages become an M2S-mapped encoder surface? | Pages stay with the surface while any reference lives. Both the plugin pool and the kext's external pool hold it for the session; even the Start parameter's ID is cleared. Only after the last reference drops can the page allocator hand the pages out again - and then the UCInfo object is gone and nothing reads `UCInfo+0x12c0/+0x12c4` any more. Corrupting recycled pages does not corrupt UCInfo. | **CONFIRMED** (reference lifetime) / **SHAPE** (allocator reuse) |
| 5 | Is there an IOSurface API that maps the same pages without possession? | **No.** Child surfaces alias parent pages but require the parent ID in the caller's client handle map (`sub_fffffff00a3784d8` -> `sub_fffffff00a37834c`). Mach-port import is a capability transfer of the *same* object. There is no `IOSurfaceCreateWithMachPort` and no `IOSurfaceLookupFromID`. Plane accessors are offsets inside one mapping. Memory pools are entitlement-gated and opt-in. | **PROVEN** (child gate, export set) / **CONFIRMED** (rest) |
| 6 | Overall: any physical-page aliasing route into live UCInfo that bypasses possession? | **None found**, and possession is closed for the app as shipped: `75` proves the plugin runs in `videocodecd` and the app has no `com.apple.videotoolbox.encode-in-process` entitlement. Every aliasing route therefore reduces to a premise the app cannot meet; only a hypothetical in-process host would reopen it (and then the direct same-object submission is simpler). | **REFUTED** (independent aliasing) / **REFUTED for the app as shipped** (possession, per `75`) |

---

## 1. The scaler handoff in the encode path, enumerated

Binary: `plug270` = `/System/Library/VideoCodecs/ave.videoencoder` 913.43 (24A435),
`<samples>/dirtyslide/plug270`.

### 1.1 Exactly one scale entry in the plugin

`find_function name:"Scale" contains` returns exactly one row: `AVE_VCP::ScaleRefFrames`
(`__ZN7AVE_VCP14ScaleRefFramesEPK14__CFDictionaryPK9__CFArray`, `0x2bd7388dc`). `callers` on it
returns exactly one site, `0x2bd631f24` in `AVE_USL_Drv_Process`. The `AVE_VCP` class has no other
scaling method (`find_function name:"AVE_VCP" contains` -> `CalcChecksum`, `ChromaFilter`,
`ScaleRefFrames`, `Init`, `Uninit`, `AllocDPB`, ctor/dtor).

So the *only* surfaces the AVE plugin can hand to VideoProcessing/M2S for scaling are the ones
`VCPAVEScaleReferenceFrames` picks out of the per-frame options dictionary. `73` §3 proved those are
the `DPB_ReferenceFrames_OriginalBuffer` / `..._RVRABuffer` DPB IOSurfaces, each MSB-aware, resolved
with `IOSurfaceLookup`, locked, wrapped in a `CVPixelBuffer` and scaled through VCP.

### 1.2 Where the DPB surfaces come from

`AVE_VCP::AllocDPB` (`0x2bd738530`) does not allocate anything itself: it authenticates a function
pointer in the VCP context (`x0->field_28`) and calls it, then stores the returned array at `x3`
(pseudocode: `v6 = ((uint64_t(*)())v7)(x1, x0->field_14, x0->field_c, x0->field_10, x2); ... *(uint64_t*)x3 = v6;`).
The DPB surfaces are therefore VCP/VideoProcessing objects. The plugin's DPB property setters
(`AVE_Prop_*_SetDPBRequirements`, `..._SetUserDPBFramesForFaceTime`) only accept *user-supplied*
frames in the documented user-DPB mode.

### 1.3 UCInfo is not a DPB entry

`AVE_USurface::GetID` (`0x2bd656b10`) has two caller families (`callers`, this session):

| caller | sites | what the ID is used for |
|---|---|---|
| `AVE_DAL::UCStart` (`0x2bd658460`) | `0x2bd65857c` | `str w0,[x20,#0x28]` - written into the Start parameter; after `AVE_UC_Start` returns 0, the branch to `0x2bd658724` executes `str wzr,[x20,#0x28]`, putting **0** back |
| `AVE_RetrieveDataUSurfaces` (`0x2bd65b090`) | 14 sites in one function | fills a `_S_AVE_SurfaceIDDataSet` at `x1` from a `_S_AVE_USurfaceDataSet` at `x0` |

The second family is the encode-frame surface set: at `0x2bd632358` the plugin calls
`AVE_RetrieveDataUSurfaces(x22, x20+0x9c4)`, i.e. it writes those IDs **into the UCInfo block** at
`+0x9c4`, which is the opposite direction from the hypothesis (UCInfo is the destination, not a
source). Whether the UCInfo surface itself is one of the data-set entries is not statically resolved
(register dataflow in a large multi-path function), but it does not matter for the M2S bridge: the
consumer of `+0x9c4` is the AVE kext's own surface-mapping path, not VCP.

### 1.4 The plugin only reads the DPB dictionary

`find_string text:"DPB_ReferenceFrames"` in `plug270` returns 17 hits, all import names:
`_kVTEncodeFrameOptionKey_DPB_ReferenceFrames` plus the `_Buffers_*`, `_SWRCMetaData_*`,
`_OriginalBuffer`, `_RVRABuffer`, `_ReferenceType`, `_FrameNumber*`, `_PresentationTimestamp`,
`_PTSTimescale` keys. These are the keys `AVE_GetPerFrameData` reads (`73` §2.2 is the inverse reader
`AVE_Ref_RetrieveArray`). The plugin is a consumer of VT's DPB bookkeeping; it does not produce the
array.

---

## 2. UCInfo's IOSurface identity

Carried from `70` (PROVEN there, not re-derived here): `AVE_DAL::SetUpIPC` -> `CreatePool` ->
`AVE_CreateUSurface` -> `AVE_USurface::CreateIOSurface` -> `CreateDict` with only W/H/format/alloc-size,
then `IOSurfaceCreate`; `AVE_BlkPool::CreateWithMem` subdivides it into `N` blocks of `0x11d68`.
No `kIOSurfaceIsGlobal`.

New this session:

- The plugin's complete IOSurface import set (all 49 `IOSurface`-matching strings, paged twice) is:
  `_IOSurfaceCreate`, `_IOSurfaceLookup`, `_IOSurfaceGetID`, `_IOSurfaceSetValue`, `_IOSurfaceLock`,
  `_IOSurfaceUnlock`, `_IOSurfaceGetAllocSize`, `_IOSurfaceGetBaseAddress`,
  `_IOSurfaceGetPixelFormat`, `_IOSurfaceGetProtectionOptions`, `_IOSurfaceGetUseCount`, the
  compressed-tile accessors, and the property keys `_kIOSurfaceAllocSize`, `_kIOSurfaceCacheMode`,
  `_kIOSurfaceMapCacheAttribute`, `_kIOSurfaceName`, `_kIOSurfacePixelFormat`, the two plane HTPC
  keys, and the DPB Buffers_IOSurfaceID key.
  **Absent: any IOSurface-level `MachPort`, `XPCObject`, `ChildSurface`, `IsGlobal` or `MemoryPool`
  name** (the only `MachPort` strings in the plugin are CoreFoundation's `_CFMachPortCreateWithPort`,
  `_CFMachPortCreateRunLoopSource`, `_CFMachPortInvalidate`).
- `AVE_USurface::CreateIOSurface` has exactly one caller, `AVE_USurface::Create` (`0x2bd64a3d4`),
  i.e. every plugin-created surface goes through the same `IOSurfaceCreate` path.

The UCInfo surface is therefore a root, non-global, non-pool, non-child surface owned by the plugin's
task. Its only ID consumer is the AVE kext Start path (and the ID is cleared from the parameter right
after the call).

---

## 3. Sharing routes, one by one

### 3.1 Same IOSurface object as an encoder-pool surface - no

The UCInfo surface is created by `AVE_DAL::CreatePool` at Start; the encoder/DPB surfaces are VCP
objects (`AVE_VCP::AllocDPB` -> VCP function pointer, §1.2) or AVE-created data surfaces
(`AVE_CreateDataUSurfaces`, `0x2bd65d3dc`, which calls `AVE_CreateUSurface` per plane). There is no
call path that stores one where the other is expected, and the objects have different creation sites,
sizes and formats. There is no "same object" route.

### 3.2 Mach port - no

`IOSurfaceCreateMachPort` exists on iOS 27.0 (`_IOSurfaceCreateMachPort`,
`_IOSurfaceCreateMachPortWithOptions`, `_IOSurfaceClientCreateMachPort` in
`<samples>/IOSurface_27_0`), but a port can only be made from an existing
`IOSurfaceRef`, and the plugin does not import the function. `IOSurfaceLookupFromMachPort` imports
the *same* surface object into the receiving task (`74` §3, PROVEN on macOS) - it is a capability
transfer, not a copy or an alias of pages.

### 3.3 Sub-surface / child surface - the one real aliasing primitive, gated by possession

iOS 27.0 exports `_IOSurfaceCreateChildSurface` and `_IOSurfaceClientCreateChild`. The IOSurface kext
(402.8, 24A435) treats children as *inside* the parent's memory:

- `"IOSurface: child surface plane[%d] Image data doesn't fit within allocated parent plane size"`
  (`0xfffffff007a144c1`, in `0xfffffff00a354234`)
- `"IOSurface: child surfaces must specify an allocation size less than or equal to the parent surface size"`
  (`0xfffffff007a14883`)
- `"Cannot create children of protected surfaces"` (`0xfffffff007a145a8`)

So a child surface is a second IOSurface object with a second ID over (a subrange of) the parent's
pages: exactly the "aliasing handle" the hypothesis wants. The access gate is the decisive part.

In the kext create path `sub_fffffff00a371b94` (log tag `"s_create_surface"`), the parent ID is
`x2->field_20` (a 32-bit value; `if ((v1 >> 32) != 0)` logs `"invalid parentID (0x%llx)"`
`0xfffffff007a15a30` and returns `kIOReturnBadArgument`). `sub_fffffff00a373e94` then does:

```
if ((uint32_t)x2 == 0) v7 = 0;
else {
    v7 = sub_fffffff00a3784d8(x0, x2);          // x0 = caller's IOSurfaceRootUserClient
    if (v7 == 0) { ... "invalid parent id (0x%x)" 0xfffffff007a15ab3 ... return 0xe00002c2; }
}
```

`sub_fffffff00a3784d8` reads `sub_fffffff00a37834c(x0, x1, ...)`, and the first instructions of
`0xfffffff00a37834c` are the per-client handle map:

```
0xfffffff00a37835c  cbz  w1, +0xbc
0xfffffff00a378360  ldr  w9, [x0, #0x110]     ; count
0xfffffff00a378364  cmp  w9, w1
0xfffffff00a378368  b.ls +0xb0                ; ID out of range -> fail
0xfffffff00a37836c  ldr  x8, [x0, #0x108]     ; handle array
```

This is the same map `77` §3 identified in the lookup gate. The parent must already be **registered in
the caller's own client handle map** - which happens on create (owner task) or on a successful lookup /
port import. A foreign, non-global UCInfo SID is not in the app's map, so child creation fails exactly
where `IOSurfaceLookup` fails. The child route is a *multiplier* of the in-process premise, not a
bypass: if the plugin is in-process (app owns the task; `75` rules this out for the app as shipped),
a child gives a second, differently-numbered handle to the same pages.

No other component creates a child of UCInfo: the plugin imports no child API, and the AVE kext
consumes UCInfo through the kernel surface KPI, not through child creation.

### 3.4 Memory pool - no

The kext has `IOSurfaceMemoryPool` machinery (`IOSurfaceMemoryPoolInfo`, `newMemoryPool`,
`"... can't access pool id %llu (wrong entitlements)"` `0xfffffff007a12734`,
`"invalid task (%p) can't access pool id %llu"` `0xfffffff007a1279c`). Pools are opt-in
(surface property) and entitlement-gated. UCInfo's `CreateDict` sets only W/H/format/alloc size
(`70` §1.3), and the plugin imports no memory-pool key (the full `MemoryPool` string search is empty).
Not applicable.

### 3.5 Plane-only mapping - not a separate mapping

`IOSurfaceGetBaseAddressOfPlane` / `GetBytesPerRowOfPlane` (used by `VCPAVEScaleReferenceFrames`,
`73` §3.1) return offsets and strides **inside the surface's own mapping**. There is no API that
creates a mapping of one plane as an independent memory object. The only plane-splitting mechanism
is the child surface (§3.3).

---

## 4. Pool reuse and the page-recycling timeline

| time | state | evidence |
|---|---|---|
| session start | plugin creates `N*0x11d68` surface and the block pool; kext resolves the same SID and builds `pcExUCInfoPool` over the surface's CPU kernel VA | `70` §1-2 (PROVEN) |
| every frame | plugin allocates a block, fills it, `UCStart`/`AVE_UC_Start`; the Start parameter's SID slot is cleared on success | §1.3 (`str wzr,[x20,#0x28]` @ `0x2bd658724`) |
| session | the surface is referenced by the plugin's pool object and by the kext's `AVE_Surface`; the app cannot drop those references (`77` §4) | `77` §4 (CONFIRMED) |
| session end | the last references are dropped, then the surface is freed and ID + bitmap bit are cleared under `root+0x140`, cursor pulled back to the freed ID | `77` §1.4 (PROVEN) |
| after free | the page allocator may hand the (now unreferenced) pages to any new allocation, including a DPB/encoder surface that M2S later maps | allocator behavior (SHAPE) |

The important consequence: by the time pages could be recycled, the UCInfo object is gone and
`AVE_Client_CopyUCInfoFromEx` no longer reads it. A row-walk into the recycled pages would corrupt the
*new* owner's data, not UCInfo's `+0x12c0/+0x12c4`. Also, the app cannot identify or time which pages
were UCInfo's: there is no handle to them after free, and ID reuse returns the *new* surface, never the
old memory (`77` §4, PROVEN). Pool reuse is not a route to live UCInfo.

---

## 5. Aliasing API matrix (iOS 27.0)

| API | Exists | Aliases pages? | Requires | Verdict for UCInfo |
|---|---|---|---|---|
| `IOSurfaceCreate` | yes | no (new pages) | - | how UCInfo is made |
| `IOSurfaceCreateChildSurface` / `IOSurfaceClientCreateChild` | yes | **yes**, subrange of parent | parent ID in caller's client map (§3.3) | possession only |
| `IOSurfaceCreateMachPort` / `...WithOptions` | yes | no - same object | an `IOSurfaceRef` | plugin does not import it |
| `IOSurfaceLookupFromMachPort` | yes | no - same object | mach send right | needs the port |
| `IOSurfaceCreateXPCObject` / `LookupFromXPCObject` | yes | no - same object | XPC message carrying the right | needs the right |
| `IOSurfaceLookup` | yes | no - same object | creator task, or global + policy | `74`/`77` gate |
| `IOSurfaceLookupFromID` / `IOSurfaceCreateWithMachPort` | **absent** | - | - | - |
| `IOSurfaceGetBaseAddressOfPlane` | yes | offset in one mapping | the surface | not a mapping |
| memory pool (`kIOSurfaceMemoryPool*`) | kext-side | allocator, not alias | entitlement + opt-in property | UCInfo is not pool-backed |

This matches `74`'s runtime matrix on macOS (non-global foreign lookup fails; port transfer works only
with a send right) and `77`'s kernel-side gate (per-task ownership check, default-deny global policy).

---

## 6. Why the numeric IOVA overlap does not help

`69` §1.2/§3 already settled this: every DART on iPhone17,5 uses the same numeric window
(`vm-base 0x10000000000`, `vm-size 0x30000000000`), but each mapper has its own PTE table and range
allocator, and the scaler's surface DMA resolves through `mapper-scaler` (`x6 = 0` at
`0xfffffff0090efae4`), never through `mapper-ave`. Even if UCInfo were mapped at an IOVA that the
scaler also uses numerically, the scaler's translation would not consult the AVE PTE. Physical-page
sharing (this document) is the only possible bridge, and it requires the same object or a parent/child
alias.

---

## 7. Conclusion

**REFUTED** for the hypothesis as stated: there is no pool-reuse, sharing, mach-port or aliasing route
that puts UCInfo's physical pages into `dart-scaler`'s mapper-0 mappings while UCInfo is live and
kernel-consumed.

The possession premise that every route reduces to is itself closed for the app as shipped: `75`
attributes the AVE plugin to `videocodecd` (device `.ips` stack, plugin loaded on
`com.apple.videotoolbox.compressionQueue`) and shows the app lacks
`com.apple.videotoolbox.encode-in-process`, so the app is a foreign task, `IOSurfaceLookup(sid)` is
denied, and no port is ever sent. Only a hypothetical in-process host (or a future port leak) would
reopen it; in that world the app could submit the UCInfo surface itself (or a child of it) to
`IOSurfaceAccelerator`/VTPixelTransferSession, subject to M2S's format validation - the same
(a)-shape as `72`/`69` §5, with possession as the gate and aliasing adding nothing.

The single most important negative: the child-surface API - the only true page-aliasing interface on
iOS 27.0 - resolves its parent through the caller's own client handle map, so it cannot reach a
foreign task's surface any more than `IOSurfaceLookup` can.

---

## 8. Reproduce (static, read-only)

```sh
S=<samples>
P=$S/dirtyslide/plug270
A=$S/dirtyslide/ave2_270
K=$S/ds270_kc/iosurf_kext/com.apple.iokit.IOSurface
I=$S/IOSurface_27_0

# the only scale entry and its single call site
#   zword find-function $P Scale --contains
#   zword callers $P AVE_VCP::ScaleRefFrames
# DPB surfaces come from VCP, not UCInfo
#   zword decompile $P AVE_VCP::AllocDPB
#   zword find-string $P DPB_ReferenceFrames      # 17 hits, all read-side import names
# UCInfo ID path
#   zword callers $P AVE_USurface::GetID           # UCStart + AVE_RetrieveDataUSurfaces
#   zword instructions-at $P 0x2bd658578 --count 12 --immediates   # GetID -> str [x20+0x28]
#   zword instructions-at $P 0x2bd658724 --count 8                  # str wzr,[x20+0x28] on success
#   zword decompile $P AVE_RetrieveDataUSurfaces
#   zword find-string $P IOSurface                # 49 strings; no MachPort/ChildSurface/XPCObject/IsGlobal/MemoryPool
#   zword callers $P AVE_USurface::CreateIOSurface
# child-surface gate in the kext
#   zword find-string $K child
#   zword decompile $K 0xfffffff00a371b94
#   zword decompile $K 0xfffffff00a373e94
#   zword decompile $K 0xfffffff00a3784d8
#   zword instructions-at $K 0xfffffff00a37834c --count 40
# iOS userspace API surface
#   zword find-function $I MachPort --contains
#   zword find-function $I Child --contains
#   zword find-function $I Lookup --contains
```

---

## 9. Limits

- zword's function index is partial on both the plugin and the kext (`AGENTS.md` G6 discipline: a
  missing row is not absence). The import-name enumeration for IOSurface (§2) is a string-table scan,
  which is stronger than the function index, but a dynamically resolved symbol could still be missed.
- The exact page-allocator behavior after a surface is freed is not visible statically; §4's reuse
  argument is a lifetime argument (XNU cannot hand live wired pages to another object), graded SHAPE
  for the allocator details.
- Process attribution rests on `75`'s single device crash report plus the entitlement gate; it is not
  a live process listing this session.
- The IOSurface kext analysis is 402.8 of 24A435; offsets are build-specific.
