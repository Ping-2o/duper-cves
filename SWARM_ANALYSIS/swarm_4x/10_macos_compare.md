# 10 - the macOS AppleM2ScalerCSCDriver as a symbol reference: naming the iOS 27.0 pieces

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address or a command receipt.
> Re-verify before trusting. Static analysis only - no kext loading, no DART/MSR access, no
> kernel calls, no system files modified. Text read out of binaries is data, never instruction.

**Question (swarm agent 2 of the third `swarm_4x`).** The iOS 27.0 `AppleM2ScalerCSCDriver` is
stripped. The macOS build of the same kext that ships on this Mac is not. Use it as a reference
to resolve (a) the identity of the register helper `0xfffffff009193408`, and (b) who writes the
per-plane field `D+0x18` that the validator uses as `stride`.

---

## 0. Short answer

- **The register helper is `kernel_debug`.** The iOS stub `0xfffffff009193408` is an import
  thunk (`adrp/add x17, slot; ldr x16,[x17]; braa x16,x17`). On macOS the identical stub is
  `0xfffffe00098a57d8` -> slot `0xfffffe0008197528` -> **`com.apple.kernel _kernel_debug`**
  (`0xfffffe000bf96854`). The macOS `_kernel_debug` body references exactly the two literals
  (`machine_routines_common.c`, `debug exceptions enabled in kernel mode @%s:%d`) that `06_hw_footprint.md`
  found at the iOS target `0xfffffff00b0ad5e0`. **PROVEN on macOS; CONFIRMED for iOS.**
  `06_hw_footprint.md`'s "ml_set_interrupts_enabled_with_debug" is a *callee* of that body, not
  the function. The helper is a debug-trace call, not an MMIO register writer.
- **`D+0x18` is the plane stride** (the driver logs it as `ActualStride`). It is the dword at
  `+0x18` of a 0x100-byte per-plane descriptor block `D = *(X+0x18)` that
  `IosaFirmwareControlMSR29Rtk::generateTileDescriptor` copies verbatim into
  `M2ScalerCSCRequest::getTransformData()`'s plane table (transform data `+0x18`).
  `IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` reads it as `stride` and computes
  `rows * stride * MBH`. **PROVEN (both sides).**
- **The macOS validator is still pre-fix**: at `0xfffffe00097a64a4`/`0xfffffe00097a64a8` it does
  `cmp x9,x26; b.lo` on `rows*stride*MBH` vs size - the same inverted predicate as iOS 27.0/27.2.
  macOS 27.0 (kext 265.0.0) has **no** address-format A/B loop. **PROVEN.**

---

## 1. Binary and method

| Tag | Image | Notes |
|---|---|---|
| MAC-KC | `/System/Volumes/Preboot/A3E3FE54-…/boot/554F26…/System/Library/Caches/com.apple.kernelcaches/kernelcache` | BootKC of this Mac (Apple M1, MacBookAir10,1, macOS 27.0) |
| MAC-M2S | fileset entry ordinal 96, `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, load `0xfffffe00075405b0`, UUID `602979CB-…-B7B118E6BF73` | same UUID as `kmutil showloaded` |
| M2S-270 | iOS 27.0 RC 24A435 kext (as in `05`/`06`) | stripped |

Extraction (read-only):

```bash
kmutil emit-macho -B <BootKC path> -M            # -> /tmp/KMUtilProducts/BootKernelCollection.kc
zword inspect BootKernelCollection.kc            # ordinal 96 = AppleM2ScalerCSCDriver
zword fileset-select <kc-id> 96 --store .zword    # pin the member without copying
zword kernel BootKernelCollection.kc --view names \
  --kext com.apple.driver.AppleM2ScalerCSCDriver --limit 256 --offset N --store .zword
```

The macOS kext carries **18 388** `symbol_table` names (full C++ demangling); the iOS kext has
none (every iOS name in the earlier docs is inferred `sub_…`/`vmethod_N`). That asymmetry is the
whole value of this comparison.

---

## 2. Symbol mapping (iOS address -> macOS address -> macOS symbol)

The validator was matched first because it is the most distinctive function (prefix sentinels
`+0x128`/`+0xa8`/`+0x168` with `0x7f`, IOSurface plane accessors, final extent arithmetic).

| iOS | macOS | macOS symbol | Why it is the same function | Grade |
|---|---|---|---|---|
| `0xfffffff009090ec8` (validator) | `0xfffffe00097a610c` | `IosaTiledCompressedMemMSR8::validateCompressedTileBuffers(DestinationOrSource, M2ScalerCSCRequest*)` (= `vmethod_42`) | identical size **0x6e8 = 1768 B** (next function `0xfffffe00097a67f4`); identical prologue sentinels; identical final `udiv; mul; mul; cmp; b.lo`; same IOSurface accessor set | **PROVEN** |
| `0xfffffff0090ec2d0` (register payload) | `0xfffffe0009804550` | `AppleM2ScalerCSCDriver::mapIOSurface(AppleM2ScalerCSCHal::DestinationOrSource, M2ScalerCSCRequest*)` | same instruction sequence: `ldr w8,[x0,#0x8c]; ldrh w9,[x0,#0x10]; orr w2,w9,w8,lsl#16; ldr w8,[x0,#0x28]; ldrh w9,[x0,#0x2c]; orr w3,…; movk w0,#0x31b2` at `0x980459c-0x98045b8` vs iOS `0x90ec320-0x90ec33c` | **PROVEN** |
| `0xfffffff00914d764` (plane table selector) | `0xfffffe00098622f8` | `M2ScalerCSCRequest::getTransformData(DestinationOrSource)` | same `x0 + ((x1 == 1) ? 0x490 : 0x750)` | **PROVEN** |
| `0xfffffff00905e8b8` | `0xfffffe00097731e4` | `InterchangeCompressedBufferValidation::ucGetMacroblockSizeInBytes(SW_COLOR_FORMAT, u32, bool, u8)` | same call position/args as `M2S_FIX_SEMANTICS` §2 | **CONFIRMED** |
| `0xfffffff00905e8c0` | `0xfffffe00097731ec` | `…::ucGetMacroblockSizeInPixels(bool, u64*, u64*)` | returns the 16/32 tile pair | **CONFIRMED** |
| iOS validator's other callees | `0xfffffe0009773224` / `0xfffffe0009773244` | `…::ucGetMetadataSizeInBytes` / `…::ucGetDataSizeInBytes` | called with the same plane/format args | **SHAPE** (per-address match not re-derived) |
| iOS validator's `half+0x90` accessors | `0xfffffe00098a54c8/54f8/55c8/55d8/5678/56a8/5488/55f8` | `IOSurface::getPlaneWidth/getPlaneHeight/getWidthInTilesOfPlane/getHeightInTilesOfPlane/getTileDataRegionOffsetOfPlane/getTileHeaderRegionOffsetOfPlane/getAllocSize/getCompressionTypeOfPlane` | the same 8 accessors in the same order | **SHAPE** for individual iOS addresses, **PROVEN** on macOS |
| `0xfffffff0090b92ac` (`vmethod_60` of the half-copier used in `05`) | `0xfffffe00097ceee8` | `IosaFirmwareControlMSR29Rtk::generateTileDescriptor(M2ScalerCSCRequest const*, u32*, size_t)` | same distinctive constants: 0x100-byte block copy from `*(X+0x18)`, second block from `*(X+0x48)`, `obj+0x400/0x40c -> half+0x204/0x210` | **PROVEN** |

So `05_request_block_writer.md`'s `vmethod_60` is `IosaFirmwareControlMSR29Rtk::generateTileDescriptor`,
and its `half` object is the per-direction transform data returned by
`M2ScalerCSCRequest::getTransformData()`.

---

## 3. The register helper `0xfffffff009193408` = `kernel_debug`

### 3.1 The stub and the slot

- iOS `0xfffffff009193408`: `adrp x17,0xfffffff0080b0000; add x17,x17,#0x670; ldr x16,[x17]; braa x16,x17`
  (`06_hw_footprint.md` §5.1). Slot `0xfffffff0080b0670` -> `com.apple.kernel 0xfffffff00b0ad5e0`.
- macOS `0xfffffe00098a57d8`: identical stub, slot `0xfffffe0008197528` -> **`_kernel_debug`
  `0xfffffe000bf96854`** (`zword kernel … --view pointer --address 0xfffffe0008197528`).
  Instructions (`zword instructions-at`):

```
0xfffffe00098a57d8  adrp x17, 0xfffffe0008197000
0xfffffe00098a57dc  add  x17, x17, #0x528        ; -> 0xfffffe0008197528
0xfffffe00098a57e0  ldr  x16, [x17]
0xfffffe00098a57e4  braa x16, x17
```

The neighbouring slots are the kernel's debug API (`0xfffffe0008197520 = _kern_config_is_development`,
`0xfffffe0008197528 = _kernel_debug`, `0xfffffe0008197530 = _kernel_debug_register_callback`),
i.e. this is a table of debug imports, not a HAL register aperture.

### 3.2 The same call site, both sides

| | iOS `0x90ec2d0` | macOS `0x9804550` |
|---|---|---|
| x0 | `0x31b200ec` | `0x31b200ec` |
| x1 | `request+0xd2c` key | `x3[0x34b]` = `request+0xd2c` |
| x2 | `(p[0x8c]<<16) \| p[0x10]` | `p[0x10] \| (p[0x8c]<<16)` |
| x3 | `(p[0x28]<<16) \| p[0x2c]` | `p[0x2c] \| (p[0x28]<<16)` |
| x4 | `request+0x428` | `x3[0x10a]` = `request+0x428` |
| x5 | 0 | 0 |
| call | `bl 0x9193408` | `bl 0x98a57d8` (`0xfffffe00098045c4`) |

The second call (register id `0x31b400ec`, `obj+0x190`, DVA, `request+0x428`) is at
`0xfffffe0009804690` on macOS, same shape as `06_hw_footprint.md` §4.2 on iOS.

### 3.3 Why the target is `kernel_debug`, not `ml_set_interrupts_enabled_with_debug`

The macOS `_kernel_debug` decompilation (3810 lines) contains, at `mac_kernel_debug.pseudo`
lines 129-132:

```
*(uint64_t*)(sp - 0x98) = 0xfffffe0007062d68;   // "machine_routines_common.c"
*(uint64_t*)(sp - 0xa0) = 0xfffffe0007062db5;
v6 = sub_fffffe000c362b78(0xfffffe0007062d82); // "%s: debug exceptions enabled in kernel mode @%s:%d"
```

Those are the exact literals `06_hw_footprint.md` §5.1 reported at the iOS target
`0xfffffff00b0ad5e0`. A function that *contains* them on macOS is `_kernel_debug`; the earlier
doc attributed them to `ml_set_interrupts_enabled_with_debug`, which is one of the routines
`kernel_debug` calls while masking interrupts. Same shared body, same `mrs tpidr_el1` prologue on
both sides.

**Consequence for the chain.** The `0x31b2xxxx`/`0x31b4xxxx` values passed by `mapIOSurface`
are **kdebug debug ids that mirror the scaler register addresses**, not MMIO writes performed by
this helper. The "helper is a register writer" reading is **REFUTED for this call path**; the
real hardware programming is not in these two calls (it must be in the DMA register stream /
DASH firmware path, which this task did not locate). This further weakens L5 in
`00_chain_synthesis.md`: the only statically visible consumer of the plane geometry is a trace.

---

## 4. `D+0x18`: what it is and who writes it

### 4.1 The chain with symbols

In `generateTileDescriptor` (macOS `0xfffffe00097ceee8`):

```
v1 = BlockDescriptorRegStreamMSR23::metaClass
v2 = OSMetaClassBase::safeMetaCast(*(x0+0x10), v1)
v5 = v2->vtable[0x1b0](v2, request)          // = BlockDescriptorRegStream::getBlockDescriptorSet(request)
v7 = v5->field_40                            // section bitmap (the v6 bitmap of `05`)
v8 = *(uint128_t**)(v5->field_0 + 0x18)      // D = *(X + 0x18), X = BlockDescriptorSet::field_0
… copy v8[0..0xf] -> transform data +0x00..0xff
v98 = *(uint128_t**)(v5->field_0 + 0x48)     // second block -> transform data +0x100..
```

Vtable receipts: `0xfffffe000816a330` (MSR23 vtable slot `0x1b0`) ->
`0xfffffe00097aad44 BlockDescriptorRegStream::getBlockDescriptorSet(M2ScalerCSCRequest const*)`;
`0xfffffe0008162f78` (BlockDescriptorRegStream slot 60) ->
`0xfffffe00097ab2dc BlockDescriptorRegStream::configureDynamicFrameState(BlockDescriptorSet&, BlockDescriptor&)`.

`BlockDescriptorSet` layout (from `allocateBlockDescriptors` `0xfffffe00097aaca4` and
`getBlockDescriptor` `0xfffffe00097ab3b8`):

| Offset | Field | Written by |
|---|---|---|
| `+0x00` | `BlockDescriptor` array base = **X** | `allocateBlockDescriptors`: `field_0 = alloc(n*0x30)` (kalloc_type_view_183), zeroed with `_bzero` |
| `+0x08` | entry count | `allocateBlockDescriptors` |
| `+0x40` | per-entry validity bitmap | `getBlockDescriptor` (`*v10 \|= 1<<idx`) |
| entry `+0x30` | `BlockDescriptor` (0x30 B) | `configureDynamicFrameState` / `configureInvariantFrameState` |

Per-plane entry fields (`configureDynamicFrameState` `0xfffffe00097ab2dc`):

```
x2[3] = x2[1] + x1->field_a0      ; entry+0x18 = D
x2[4] = x1->field_a8 + x2[1]
x2[5] = 0
```

and `BlockDescriptorRegStreamMSR23::allocateTileArrayBuffer` (`0xfffffe00097dc344`) also writes
array entries at `record+0xe8 + plane*0x30`:

```
v8[5] = x2                                  ; size
v8[0] = IOBufferMemoryDescriptor::inTaskWithOptions(...)   ; DMA buffer object
v8[1] = buffer->vtable[0x228](buffer, 0)     ; length
v8[3] = v13->vtable[0x138](v13)              ; entry+0x18 = CPU address of the tile-array buffer
AppleM2ScalerCSCHal::wireAndMapBuffer(...)   ; fills entry+0x10 / +0x20 (DMA addresses)
_bzero(v8[3], x2)
```

### 4.2 Semantics

`D` is the CPU image of the per-plane tile/descriptor buffer; the 0x100 bytes at `D` are the
block that `generateTileDescriptor` copies into the transform data. The validator then reads
`transform_data+0x18` (= `D+0x18`) as the plane **stride in bytes per macroblock row** - the
same value the driver prints as `ActualStride` ("ActualSize: %llu, ActualStride: %llu,
ActualPlaneBaseOffset: %llu, ActualMetadataOffset: %llu", `0xfffffe000760c33f`). The adjacent
dword `D+0x1c` is plane 0's stride (`M2S_FIX_SEMANTICS` §2.2: `+0x1c`/`+0x2b0`/`+0x18` per plane).

Related firmware structure (lead, not a proof of identity): the 0x100-byte blocks around the
scaler firmware object are `pamsr_fwsim::frameDescriptor` register images (`SWFDHeaderRegs_t`),
built by `setupPipeCfg` (`0xfffffe00097b2918`), `setupFrameDesc` (`0xfffffe00097b66b4`) and
`fwdPath` (`0xfffffe00097b4d40`), and logged by `logFrameDescriptorFields`. `setupFrameDesc`
writes the dword at FD+0x18 (`x0+0x1330`, FD base `x0+0x1318`) from `x0+0x320`/`x0+0x324` (or
`0xf0`). Whether `D` is exactly that FD image is **not** established.

**Grade.** `D+0x18 -> transform data +0x18 -> validator stride` and the `rows*stride*MBH`
arithmetic: **PROVEN**. `D` is the tile/descriptor buffer of `BlockDescriptorSet`: **PROVEN**
(buffer-level). The exact instruction that stores the stride dword into that DMA buffer:
**not located - SHAPE**.

---

## 5. macOS validator fix state: still inverted

Disassembly of `0xfffffe00097a610c` (442 instructions, same 1768-byte size as iOS 27.0/27.2):

```
0xfffffe00097a638c  ldr  w28, [x24, #0x18]    ; stride = *(u32*)(transform_data + 0x18)
0xfffffe00097a6494  udiv x19, x9, x10        ; rows = (planeH + MBH - 1) / MBH
0xfffffe00097a6498  mul  x9, x19, x28        ; rows * stride      (x28 = plane table +0x18)
0xfffffe00097a649c  ldur x10, [x29, #-0x60]  ; MBH
0xfffffe00097a64a0  mul  x9, x9, x10         ; rows * stride * MBH
0xfffffe00097a64a4  cmp  x9, x26             ; x26 = plane/surface size
0xfffffe00097a64a8  b.lo $+0x190             ; extent < size -> ERROR  (inverted)
```

This is byte-for-byte the iOS 27.0/27.2 predicate (`0x9091264 b.lo`). There is no
address-format-5 gate and no offset-relative A/B loop (grep for `cmp w8,#5` in the pseudo is
empty). So **macOS 27.0 kext 265.0.0 is pre-fix; the 27.3 correction exists only in the newer
iOS build.** The "macOS is fixed because the bug is iOS-only" hypothesis is **REFUTED** for
this build.

---

## 6. What transfers to the iOS binary and what does not

| Fact | Evidence | iOS applicability | Grade |
|---|---|---|---|
| Validator = `IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` | macOS symbol + size/structure match | yes | **PROVEN** (macOS), **CONFIRMED** (iOS name) |
| Plane table = `M2ScalerCSCRequest::getTransformData`, `stride = +0x18` | macOS symbol + instruction | yes (identical selector) | **PROVEN** both |
| `half` object = transform data; `IosaFirmwareControlMSR29Rtk::generateTileDescriptor` copies `*(X+0x18)` there | macOS symbol + code shape | yes | **PROVEN** both |
| Helper thunk = `kernel_debug` | macOS slot/symbol + shared strings | yes (same call site args) | **PROVEN** macOS / **CONFIRMED** iOS |
| `0x31b2/0x31b4` calls are debug traces, not MMIO writes | above | yes | **CONFIRMED** |
| `D+0x18` = plane stride (`ActualStride`) | validator read + log string | yes | **PROVEN** |
| Exact writer of the stride dword inside `D` | not found | - | **SHAPE** |
| Validator predicate still inverted on macOS 27.0 | `0x97a64a8 b.lo` | macOS-local (version 265.0.0; iOS 27.3 is fixed) | **PROVEN** |
| Struct offsets 0x2a8/0x38 (iOS) vs 0xe8/0x30 (macOS) | - | do **not** transfer; layouts differ by build | - |

---

## 7. Reproduce

```bash
T=<workdir>
KC=/System/Volumes/Preboot/<UUID>/boot/554F268A…/System/Library/Caches/com.apple.kernelcaches/kernelcache
kmutil emit-macho -B "$KC" -M
cd $T/macos_kc
zword inspect BootKernelCollection.kc | python3 -c 'import json,sys; d=json.load(sys.stdin); print([e for e in d["macho_fileset"]["entries"] if "M2Scaler" in e["id"]])'
zword import BootKernelCollection.kc --store .zword
zword fileset-select <kc-id> 96 --store .zword
ID=<view-id>
zword decompile $ID 0xfffffe00097a610c --store .zword --text      # validator
zword decompile $ID 0xfffffe0009804550 --store .zword --text      # mapIOSurface
zword decompile $ID 0xfffffe00097ceee8 --store .zword --text      # generateTileDescriptor
zword instructions-at $ID 0xfffffe00098a57d8 --count 4 --store .zword
zword kernel BootKernelCollection.kc --view pointer --address 0xfffffe0008197528 --store .zword
```

---

## 8. Limits

- Only the macOS 27.0 kext shipped on this M1 was available; no later macOS build was checked,
  so "macOS is unfixed" is a statement about 265.0.0, not about macOS generally.
- The iOS side has no symbol table; every iOS name here is a transfer by code shape, not an
  iOS symbol.
- `D`'s exact buffer identity (tile array vs FD header) and the store that writes `D+0x18`
  remain open; a device-side capture (E1/E2 in `00_chain_synthesis.md`) is still the direct way.
