# H11 (symbols) → H16 (stripped) static interpretation

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's hardware, static analysis only. No ANE selector was called.
> Every claim cites a checkable artifact (symbol + vmaddr + instruction/pseudocode line).

## Question

Interpret the stripped H16 ANE kext function at

| build | address | size |
|---|---|---|
| iOS 27.0 (24A435) | `0xfffffff008c2cf00` | 0x13E4 |
| iOS 27.2 (24B115) | `0xfffffff008d26fd8` | 0x13E4 |
| iOS 27.3 (24C65)  | `0xfffffff008d614b0` | 0x1758 |

using the symbol-rich H11 ANE kext loaded on this Mac.

## Sources (all read-only)

- **H11**: `com.apple.driver.AppleH11ANEInterface` 10.14.2 (M1 / h13g), loaded at
  `0xfffffe000747b5c0` (`kmutil showloaded`). The on-disk `.kext` is a stub; the code was
  taken from the boot kernel collection at
  `/System/Volumes/Preboot/<UUID>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache`
  (`ipsw kernel dec` → `ipsw kernel extract ... com.apple.driver.AppleH11ANEInterface`).
  **10 804 symtab entries** — full C++ names.
- **H16**: `com.apple.driver.AppleH16ANEInterface` from 24A435 / 24B115 / 24C65 (stripped,
  runtime function table only).
- Tools: `zword` 0.2.2 (function index, sweep, decompile, strings, find-function),
  `ipsw macho disass`.

## 1. Which H11 function is it? `ANEClientResource::create`

The H16 function carries no symbol, but its log strings identify it exactly. The strings it
references (resolved from the H16 `__cstring`):

- `"create"` (its `__func__`), `"ANE: params.surface == nullptr"`,
  `"ANE: params.programResource == nullptr"`,
  `"Unknown usageType: %u passed to create ClientResource"`,
  `"Creating ClientResource for usageType: %u. PlaneCount: %u"`,
  `"Usage Type: %u cannot be multi-planar. PlaneCount: %u"`,
  `"deviceLockSurface for ClientResource failed. result=0x%x"`,
  `"memory descriptor for ClientResource is nullptr"`

The same message family is emitted by the H11 function **`ANEClientResource::create`**
(`0xfffffe0009473470`, decompiled with symbols), whose own log-format symbols are
`__ZZN17ANEClientResource6createEP14ANEHWInterfaceRK25ANEResourceCreationParamsRK31ANEClientResourceCreationParamsE11_os_log_fmt*`.
In H16 this is a single large function that also inlines the tile/surface bookkeeping.

Argument types (H16 27.0 decompile):
`sub_fffffff008c2cf00(uint32_t *x0, struct *x1, uint32_t *x2)` where
`x1->field_88 = params.surface` (an IOSurface), `x1->field_78/80 = params.programResource`
(shared_ptr), `x1->field_40 = usageType`.

## 2. What it validates

### 2a. The checks present in all three H16 builds (pre-existing)

From the 27.0/27.2 pseudocode (identical bodies, 0x13E4 bytes each):

- `params.surface != nullptr`, `params.programResource != nullptr`
- `usageType = x1->field_40`; `if (usageType > 0xa)` → "Unknown usageType"
- `1 << usageType & 0x4f8` (multi-planar-capable types) else "cannot be multi-planar"
  when `IOSurface::getPlaneCount(surface) >= 2`
- `deviceLockSurface(...)` result checked
- `memory descriptor for ClientResource is nullptr` check

### 2b. The checks ADDED in 27.3 only

The 27.3 build is +0x374 bytes and references two new refusal strings (absent from 27.0 and
27.2; resolved from `__cstring` of 24C65):

- `[ERROR] %s: %s: Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`
  @ string `0xfffffff007495c91`, referenced at `0xfffffff008d627e8`.
- `[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`
  @ string `0xfffffff007495dd4`, referenced at `0xfffffff008d62bf8`.

It also adds two informational logs
(`ClientResource IO[surfaceID=%u plane=%u usageType=%u]: planeOffset=0x%x clientAlignedOffset=0x%llx allocOffset=0x%llx memDescLen=0x%llx`,
`CompressedIO: Header offset:%u, Data offset:%u, bufferIndex: %u, planeSize: %u`,
`CompressedIO: symbolIdx: %u, planeIndex: %u, metaBufferIndex: %u, metaBufferSize: %u`)
and removes the old `memory descriptor for ClientResource is nullptr` message.

The 27.3 pseudocode logic (decompiler names kept, `h16_273.txt` lines ~462-590):

```
v128 = GETTER_A(v1, plane)        ; v1 = params.surface, plane = plane index
v129 = GETTER_B(v1, plane)
v130 = GETTER_C(v1, plane)
v131 = IOSurface::getPlaneSize(v1, plane)          ; named from H11
if (v129 < v128 || v130 < v128)                    -> "Tile regions outside plane"
v135 = v129 - v128
if (v135 >= (uint32_t)v131)                        -> "Tile regions outside plane"
v136 = v130 - v128
if (v136 >= (uint32_t)v131)                        -> "Tile regions outside plane"
v137 = v135 < v136
v138 = (v137 ? v136 : v131) - v135
v123 = (v137 ? v131 : v135) - v136
...
v124 = v106 + v135
v107 = v106 + v136
v146 = *(uint64_t*)(<surface bookkeeping> + 0x88)  ; logged as surfaceSize=
if (v123 + v107 > v146 || v138 + v124 > v146)      -> "Tile regions exceed surface"
```

So the validated quantities are: **plane base offset** (`GETTER_A`), **plane size**
(`getPlaneSize`), **two tile-region offsets** (`GETTER_B`, `GETTER_C`), the derived **region
sizes** (`v138`, `v123`) and the **surface allocation size** (`v146`).

The two tile-region getters are the same pair H11 names. H11's `ANEClientResource::create`
calls `IOSurface::getTileHeaderRegionOffsetOfPlane(v1, plane)` and
`IOSurface::getTileDataRegionOffsetOfPlane(v1, plane)` (see §3); the third getter in the H16
list is a plane-offset getter. The exact A/B/C assignment to header/data/plane is **not pinned**
(the stub calls are `__stub_fffffff00a826678`, `__stub_fffffff00a8265a0`,
`__stub_fffffff00a826558`; H11 imports the same getters but the stub ordering differs between
the two inlined copies in H16).

### 2c. The downstream sink

In H11 the same stack structure is handed to a **named** callee:

```
_ZN11ANEResource6createIL15ANEResourceType0EEENSt3__110shared_ptrIS_EEP14ANEHWInterfaceRK25ANEResourceCreationParamsPK21ANEThreadNameRegistry(v109, sp - 0x100, 0)
```

i.e. `ANEResource::create<ANEResourceType0>(ANEHWInterface*, ANEResourceCreationParams const&, ANEThreadNameRegistry const*)`.
The H16 twin is `sub_fffffff008d972e4(v117, sp - 0x108, 0)` (27.3 @ `0xfffffff008d622ec` /
`0xfffffff008d623ec`), whose result is attached to the ClientResource at `+0x248`
(`sub_fffffff008d62c08(v38 + 0x248, &local_118)`).

So the sink is the **ANE hardware resource** (the descriptor that carries the plane/tile offsets
and the surface shared_ptr into the HW program), not a CPU-side memcpy and not the memory
descriptor itself. The `surfaceSize` bound (`v146`) is surface bookkeeping, not the DART map
length.

## 3. Does H11 have the check? No — H11 shows the missing bound

H11 `ANEClientResource::create` @ `0xfffffe0009473470` (pre-fix, 10.14.2):

```
local_178 = IOSurface::getPlaneSize(v1, v72)
v93       = IOSurface::getPlaneOffset(v1, v72)
...
v116 = IOSurface::getTileHeaderRegionOffsetOfPlane(v1, v108)
v117 = IOSurface::getTileDataRegionOffsetOfPlane(v1, v108)
...
local_18c = v116 + v98;                       ; header offset + planeOffset + clientAlignedOffset
v99       = (uint32_t)v117 + v98;             ; data offset + base
bool v121 = (uint32_t)v116 < (uint32_t)v117;
uint32_t v122 = local_178;                    ; planeSize
local_188 = (v121 ? (uint32_t)v117 : v122) - (uint32_t)v116;
v115      = (v121 ? v122 : (uint32_t)v116) - (uint32_t)v117;
```

There is **no comparison against planeSize or the surface size** anywhere on this path: the
offsets are combined and the deltas are stored straight into `ANEResourceCreationParams`
(`*(uint64_t*)(sp - 0x100) = (uint32_t)v115; *(uint64_t*)(sp - 0xf8) = (uint32_t)v99;`)
before `ANEResource::create<...>`. The H16 27.0/27.2 builds have the same unchecked shape; the
27.3 build adds the two refusal gates of §2b. H11 literally shows the pre-fix code: offsets
trusted, only a debug log.

## 4. OOB verdict

- **"Tile regions outside plane"** (`0xfffffff008d627e8`): the tile offsets are ordered and
  bounded by `planeSize` relative to the plane base. A violation still lies inside the surface
  (another plane), so this is an integrity / descriptor-refusal check, not by itself an OOB of
  the surface.
- **"Tile regions exceed surface"** (`0xfffffff008d62bf8`): the end of each tile region
  (`offset + size`) is compared with the surface allocation size. Pre-fix, a region could end
  past the surface allocation and still be programmed into the ANE hardware resource. That is
  the OOB-capable quantity.

Verdict: **OOB write potential** (hardware-side) for the "exceed surface" case: the ANE
hardware writes through the resource. Whether it is silent corruption or a fault depends on the
DART mapping of the surface: if the surface's pages are mapped exactly, the access would fault
(an effective map refusal / panic); if adjacent pages are mapped in the same ANE DART domain,
it is a real OOB write. The fix is a refusal in both cases. I could not prove which, because the
DART mapping code is outside this function.

## 5. CVE fit

The shape (unchecked tile region offsets from an IOSurface in a kernel kext, fixed by adding a
plane- and surface-size bound) belongs to the ANE kernel OOB family of the 27.2 cycle
(`AppleH16ANEInterface`: CVE-2026-112696 / CVE-84494, "unchecked program symbolIndex → kernel
tables"). This fix landed in 27.3; the 27.3 advisory excerpt available here covers only the
media/graphics lines, so **no 27.3 CVE number is assigned** - the ANE section of the 27.3
advisory would have to be consulted. Grade: **CONFIRMED** for the function and check
semantics, **SHAPE** for the exact getter-to-name assignment and the OOB-vs-fault split.

## 6. DMA address analysis (the KRW question)

### 6a. The DART mapping path — H11, named

`ANEHWDevice::dartMapMemoryDescriptor(IOMemoryDescriptor*, IODMACommand**, uint64_t* outIOVA, IOMapper*, bool, ANEResourceUsageType, uint64_t, RTBuddyVisibleMemory**)`
@ H11 `0xfffffe0009434194`:

- It gets or creates an `IODMACommand` (`IODMACommand::withSpecification(...)`, cached on the device).
- It invokes the IODMACommand vtable entry at `+0x178` with `(cmd, sp-0xa8, sp-0xa0 | sp-0x78, sp-0xac)`
  — the `prepareForDMA`-style call that allocates IOVA and fills the segment list.
- `*x3 = v56` returns that **DMA/IOVA address** to the caller.
- The same kext has `ANEHWDevice::dartMapMemoryDescriptorSharedMallocRegion(...)` and
  `ANEHWDevice::dartUnmapMemoryDescriptor(...)`: the ANE IOVA space is a **shared aperture** with a
  dedicated shared-malloc region, i.e. it hosts many allocations, not one surface.

`ANEHWDevice::setupDartRemap` @ `0xfffffe00094340b4` only instantiates a
`DeviceMemoryManager` (`DeviceMemoryManager(x0->field_39f8, 0)`) for the remap bookkeeping.

### 6b. Do the tile offsets become DMA addresses?

Inside `ANEClientResource::create` the tile quantities are **surface-relative**:
`v106 = v102 + v101` (H16 27.3 lines 392-393), which corresponds to H11's
`v98 = getClientAlignedOffset(v1) + getPlaneOffset(v1, plane)`; the region
offsets are added to it (`v124 = v106 + v135`, `v107 = v106 + v136`, lines 565-566), and the
results are stored into `ANEResourceCreationParams` (`sp-0x108` / `sp-0x100`).

`ANEResource::create<ANEResourceType0>` @ H11 `0xfffffe00094a2380` then checks
`x1->field_0 > *(uint64_t*)(x0[5] + 0x20)` (a device limit) and constructs `ANEResource`
(`_Znwm(0x228)` + `ANEResource::ANEResource(...)`). The IOVA produced by
`dartMapMemoryDescriptor` is stored elsewhere in the resource; the kext does **not** add the IOVA
to the tile offsets in this path.

I found **no MMIO register writes** for these values in the kext. The ANE is driven over RTKit
shared memory (`RTBuddyVisibleMemory`, `ANESharedMemorySurfaceParams`,
`makeMemoryVisible`), and the register-facing classes are `ANERegisterControl` /
`ANEHWDevice::getHwRegisterOffset`. So the tile values are **firmware-visible descriptor fields**,
not kernel-computed DMA addresses; `IOVA + tileOffset` is computed by/for the ANE firmware.

### 6c. What bounds the resulting DMA address

- The per-surface mapping size is the IOSurface's `IOMemoryDescriptor` length (the object passed to
  `dartMapMemoryDescriptor`).
- The IOVA space itself is the ANE DART's shared aperture (6a). `iovmAllocate` inside the mapper
  validates only the requested mapping against the aperture's free space; it does not know about
  any offset the firmware will add later.
- Therefore, after 27.3, the only bound on the firmware-side offset arithmetic is the kext's own
  check against `surfaceSize`. Pre-fix there is none (H11 §3).

### 6d. KRW verdict

Two outcomes are possible for an out-of-surface tile region:

1. **DART fault → termination/DoS.** Guaranteed when the computed address falls outside the
   aperture, or inside a hole with no mapping.
2. **KRW into another buffer.** Possible if the ANE DART aperture holds other allocations
   adjacent to this surface's IOVA range (the `SharedMallocRegion` API shows the aperture is
   shared). The offset arithmetic is firmware-side and unchecked, so an offset beyond this
   surface could land on a neighbouring IOVA.

What is proven: the shared aperture exists, the offsets are unbounded pre-fix, and the kernel DART
mapper does not validate firmware-computed offsets. What is **not** proven: that the firmware
adds the tile offset to the IOVA and DMAs it, and that IOVA allocations are adjacent (the mapper
is a free-list allocator). Verdict: **KRW is plausible (SHAPE), DoS/fault is the guaranteed
outcome.** A stronger verdict needs the ANE firmware's descriptor format (not in these binaries).

## 7. Command ring and +0x58 source

### 7a. The H11 command-submission path (named)

Searched with `find_function contains` on `CommandChannel`, `enqueue`, `FirmwareCommand`,
`submit`. The command-ring family in `com.apple.driver.AppleH11ANEInterface`:

| H11 symbol | address |
|---|---|
| `ANEChannel::enqueueMessage` | 0xfffffe00094143d0 |
| `ANECommandChannel::enqueueFirmwareCommand(ANEFirmwareCommand const&, ANEFirmwareCommandState&)` | 0xfffffe0009430238 |
| `ANECommandChannelMessage::ANECommandChannelMessage` | 0xfffffe000942fd74 |
| `ANEHWDevice::createFirmwareCommandBuffer(uint32_t)` | 0xfffffe000943db44 |
| `ANEFirmwareCommandBuffer::ANEFirmwareCommandBuffer(DeviceMemoryManager*, ANESharedMemorySurfaceParams*, unsigned int)` | 0xfffffe000943aed0 |
| `ANEHWDevice::aneCmdSend(ANEFirmwareCommand const&)` | 0xfffffe000943d654 |
| `ANEHWDevice::aneFirmwareCommandSend(...)` | 0xfffffe000944a14c |
| `ANEFirmwareManager::sendSetupCmd` / `sendProcedureCallCmd` / `sendProcedureCallCachedCmd` / `sendCacheRequestTriggerCmd` / `setMCacheDSIDs` / `ANEHWDevice::ANE_InitFirmwareConfiguration` | 0xfffffe000943d888 / 0xfffffe000943eab8 / 0xfffffe000943ec9c / 0xfffffe000943eff0 / 0xfffffe0009440994 / 0xfffffe000944133c |

`ANECommandChannel::enqueueFirmwareCommand` @ `0xfffffe0009430238` wraps the firmware command in
an `ANECommandChannelMessage` (`_Znwm(0x88)`), checks `cmd[0x18] == channel->field_80` (a pipe/queue
id) and enqueues it (`ANEChannel::enqueueMessage`) - it does not itself fill the shared-memory
descriptor.

### 7b. The shared-memory command buffer layout (H11, named)

`ANEFirmwareCommandBuffer::ANEFirmwareCommandBuffer` @ `0xfffffe000943aed0` (reached from
`ANEHWDevice::createFirmwareCommandBuffer` @ `0xfffffe000943db44`, `_Znwm(0x38)`):

```
x0->field_0  = 0;                       // +0x00 buffer VA  (later x2[7] + allocIndex)
x0->field_8  = x3;                      // +0x08 SIZE (32-bit)
x0->field_c  = 0;                       // +0x0c allocation index
x0->field_10 = x1;                      // +0x10 DeviceMemoryManager*
x0->field_18 = 0;
if (x1 == 0 || x2 == 0 || (uint32_t)x3 == 0) return;
int32_t v1 = DeviceMemoryManager::Allocate(x1, x3);
if (v1 == 0xffffffff) return;
x0->field_c = v1;
void *v2 = x2[7] + v1;
x0->field_0 = v2;
bzero(v2, (uint32_t)x3);                // the firmware-visible buffer is zeroed
```

So the size field of the command buffer is at **+0x08**, and the buffer is zeroed on allocation.

### 7c. Where the size comes from, and app influence

The size is `x3`, supplied by `ANEHWDevice::createFirmwareCommandBuffer(uint32_t)`, whose six
callers are all firmware-management commands (7a): `sendSetupCmd`,
`sendProcedureCallCmd`, `sendProcedureCallCachedCmd`, `sendCacheRequestTriggerCmd`,
`setMCacheDSIDs`, `ANE_InitFirmwareConfiguration`. These are kernel-side command payload sizes
(the `sCSneCmd*` structs, e.g. `sCSneCmdProcedureCall`, `sCSneCmdProcedureCallCacheRequestCommon`,
`sCSneCmdIpcEndpointInfoSet2`, `sCSneCmdInitSharedEventsInfo`), not a user request or the
program image. **No app-controlled size reaches this field in the path examined.**

### 7d. +0x58

I did **not** find a `+0x58` field in the command path. The functions decompiled
(`enqueueFirmwareCommand`, `createFirmwareCommandBuffer`, the `ANEFirmwareCommandBuffer`
constructor, `ANECommandChannelMessage` ctor, `aneCmdSend`, `aneFirmwareCommandSend`,
`sendSetupCmd`, `rtbuddyEndpointSendMessage`) access the buffer at `+0x00/+0x08/+0x0c/+0x10`.
The only `+0x58` occurrences are stack slots (`sp - 0x58`, a `std::function` object) and
`x0[0x58]`-style device fields, not a `pBuf->size`.

The one consistent explanation for "the firmware reads cmd+0x58 as pBuf->size": `cmd` is an
enclosing command struct in which the `ANEFirmwareCommandBuffer` sits at `cmd+0x50`, so
`cmd+0x58 == buffer+0x08 == size`. I could not find that enclosing struct definition to confirm
the embedding offset - **this remains unresolved**, and the recovered, proven layout is the
`ANEFirmwareCommandBuffer` one in 7b.

### 7e. H16 mapping

Not established. The H16 kext is stripped, and none of the H11 command-path functions has a
distinctive CString anchor that can be matched in H16 within this run (the H16 `ANEClientResource::create`
mapping worked because its log strings were unique). The H16 binaries are available under
`<home>/zword/samples/h11h16/H16ANE_*`; a follow-up could anchor on the
`sCSneCmd*` firmware struct sizes in `__const` or on the RTKit mailbox code.

Grades: H11 command-path symbols and buffer layout **PROVEN**; size source **CONFIRMED**
(six named callers); app-controllability **negative in the examined path**; `+0x58` embedding
**UNRESOLVED**; H16 counterpart **UNMAPPED**.

## Grades

| Item | Grade |
|---|---|
| H16 function identity = `ANEClientResource::create` (via log strings + H11 symbols) | PROVEN |
| 27.3 adds tile-region vs plane/surface bounds (two new refusal strings, logic read) | CONFIRMED |
| H11 pre-fix code has the same unchecked computation (missing bound shown) | PROVEN |
| Sink = `ANEResource::create` (HW resource, not memcpy / DART map struct) | CONFIRMED |
| IOVA comes from `ANEHWDevice::dartMapMemoryDescriptor` → `IODMACommand::prepareForDMA`; ANE DART aperture is shared | CONFIRMED |
| Tile offsets are firmware-consumed descriptor fields (no MMIO write in the kext) | CONFIRMED (negative search) |
| Getter A/B/C ↔ plane/header/data names | SHAPE |
| OOB write vs map refusal | SHAPE (OOB-capable quantity identified; DART outcome not proven) |
| KRW (write into adjacent IOVA) | SHAPE — shared aperture proven, firmware-side IOVA+offset and IOVA adjacency not proven |
