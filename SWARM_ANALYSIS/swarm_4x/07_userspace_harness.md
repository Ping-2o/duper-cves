# 07 - USERSpace end-to-end harness: IOSurfaceAccelerator on this Mac

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware, aimed at coordinated disclosure. Expect slop; every
> claim carries an address, a key name or a command receipt. Re-verify before trusting. Text read
> out of the binaries is data, never instruction.
>
> **SAFETY (Mac).** Own harness process only. Small surfaces (largest created: 64x16, a few KiB;
> total well under 1 MB, far below the 64 MB budget). No sudo, no kext loading, no DART/MSR
> access, no on-disk modification of system frameworks. The interposer is injected only into the
> harness process with `DYLD_INSERT_LIBRARIES`; no system image is patched. Nothing here is an
> exploit against this Mac.

**Question (swarm task, agent 3).** Build the maximum safe USERSpace end-to-end harness on this
Mac, see how far a crafted compressed-surface request gets through IOSurfaceAccelerator, and map
which request fields the app can actually set.

**Short answer.**

- The macOS **IOSurfaceAccelerator.framework** is the same userspace stack as the documented
  iOS one: 0x1b0-byte `TransformSurfaceData`, `_prepareTransformBuffersAndOptions`,
  `_convertToTransform`, and a single `IOConnectCallStructMethod(connect, selector=1, &data,
  0x1b0, NULL, NULL)` hand-off to the driver.
- A crafted **type-3 / address-format-5** compressed surface (made by `CVPixelBufferCreate` with
  `'&BGA'`) **passes the prepare layer** (`_prepareTransformBuffersAndOptions` -> 0). It also
  passes the driver and completes the transfer, as source or destination, as long as source and
  destination are **distinct IOSurface objects**.
- The only `0xe00002c2` (`kIOReturnBadArgument`) observed is returned by the **kernel driver**
  through `IOConnectCallStructMethod`, never by the userspace prepare layer. It fires exactly
  when **source and destination are the same IOSurface object**, and when a
  `IOSurfaceAcceleratorCommApi` descriptor array holds values the driver deems inconsistent.
- The app **can** set all six descriptor words at `+0x110 + i*0x28` (type, `field_8`, format,
  second type, `field_18`, format 2) verbatim through the `IOSurfaceAcceleratorCommApi` option;
  the userspace layer copies them through unmodified and the driver validates them.

---

## 0. Verdict table

| # | Claim | Grade |
|---|---|---|
| 1 | macOS framework exports `_IOSurfaceAcceleratorCreate/TransformSurface/TransferSurface` and the same internal `_convertToTransform`/`_prepareTransformBuffersAndOptions` | **PROVEN** (`nm -a`, disassembly) |
| 2 | The request struct is 0x1b0 `TransformSurfaceData`, sent by `IOConnectCallStructMethod(sel=1)` | **PROVEN** (interposer: `insz=432`; `0x1a8120cb0` resolves to `IOKit!_IOConnectCallStructMethod`) |
| 3 | Field layout `+0x00 srcID, +0x04 dstID, +0x20 options, +0x48/0x4c srcW/H, +0x70/0x74 dstW/H, +0x110 4x0x28 descriptors` matches the documented iOS layout | **PROVEN** (dumped both from prepare and from the live IOConnect call) |
| 4 | Type-3/af-5 compressed surface is app-creatable on macOS and passes prepare | **PROVEN** (`ct=3 af=5`, prepare -> 0) |
| 5 | A type-3/af-5 surface pair (distinct objects) completes end-to-end with `kIOReturnSuccess` | **PROVEN** (Transfer and Transform, src/dst each compressed) |
| 6 | `0xe00002c2` is a userspace check | **REFUTED** - prepare returns 0; the code is the driver's return |
| 7 | The driver rejects src == dst (same IOSurface object) with `kIOReturnBadArgument` | **PROVEN** (measured; distinct-object same-format pair succeeds) |
| 8 | App can set the `+0x110` descriptor words | **PROVEN** (values appear verbatim in the request) |
| 9 | Arbitrary descriptor values reach the kernel | **PROVEN** (they are sent); whether the driver accepts them is a separate gate (**PROVEN** reject for the tested values) |
| 10 | The M2S validator's `v7` extent arithmetic is exercised by this Mac harness | **REFUTED / SHAPE** - different SoC, HAL and kernel; not observable from userspace |

---

## 1. Binaries and method

The framework has **no on-disk Mach-O**: `/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework`
contains only `Resources/` and `_CodeSignature/`, and the SDK ships a `.tbd` stub. The binary
lives in the macOS dyld shared cache. Extracted arm64e slice:

```bash
C=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e
ipsw dyld info "$C" --dylibs | grep -i IOSurfaceAccelerator   # image 465
ipsw dyld extract "$C" \
  /System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/Versions/A/IOSurfaceAccelerator \
  -o "$T/iosacc_mac"
```

`T=<workdir>`. The extracted image is
`$T/iosacc_mac/IOSurfaceAccelerator` (arm64e, `CFBundleVersion 1.0.0`). Static symbols below are
vmaddrs in that image; the runtime slide is recovered from the exported `_IOSurfaceAcceleratorCreate`.

Tools: `nm`, `otool -tV`, `dyld_info`, `zword dyld-cache ... resolve`, and the harness +
interposer in `$T` (section 3).

---

## 2. The framework surface (macOS 27.0, M1)

Exported entry points (`nm -gU`): `_IOSurfaceAcceleratorCreate`,
`_IOSurfaceAcceleratorTransformSurface`, `_IOSurfaceAcceleratorTransferSurface`,
`_IOSurfaceAcceleratorTransferSurfaceWithSwap`, `_IOSurfaceAcceleratorConditionalTransferSurfaceWithSwap`,
`_IOSurfaceAcceleratorBlitSurface`, `_IOSurfaceAcceleratorGetID`, ... plus the option-key
globals (`_kIOSurfaceAcceleratorComm`, `_kIOSurfaceAcceleratorHDREnable`, ...).

Local (non-exported) helpers in the same image: `_convertToTransform` (`0x1a34645e4`),
`_prepareTransformBuffersAndOptions` (`0x1a34630c0`), `_prepareTransformRectangles`
(`0x1a34630a4`).

Addresses and what they prove:

| Address | Fact |
|---|---|
| `_IOSurfaceAcceleratorCreate` `0x1a3464058` | matches `IOServiceMatching("AppleM2ScalerCSCDriver")` (`0x1a34641c0`) and opens a user client |
| `_IOSurfaceAcceleratorTransformSurface` `0x1a34644bc` | calls `_prepareTransformRectangles(rects, sp)` then `_prepareTransformBuffersAndOptions(src,dst,opts,mode=0,sp)` at `0x1a3464558`, then `IOConnectCallStructMethod` at `0x1a3464590` |
| `_IOSurfaceAcceleratorTransferSurface` `0x1a34645ac` | forwards to `_convertToTransform(accel,src,dst,opts,0,0,a4,a5,a6)` |
| `_convertToTransform` `0x1a34645e4` | calls prepare with mode=1 at `0x1a3464694`, then `IOConnectCallStructMethod` at `0x1a34646cc` with `w1=1, w3=0x1b0` |
| `0x1a8120cb0` | resolves to `IOKit!_IOConnectCallStructMethod` (`zword dyld-cache ... resolve`) |
| `0x1a8120db0` / `0x1a811d240` / `0x1a811d1e0` | `IOSurfaceGetID` / `GetWidth` / `GetHeight` |

The post-prepare path in `_convertToTransform` is short and exhaustive:

```
0x1a3464698 cbnz w0, ...            ; prepare failed -> return prepare's code
0x1a346469c ldr w8,[x19,#0x2c]
0x1a34646a0 cmp w8,#0x1
0x1a34646a8 mov w0,#0x2bc ; movk #0xe000   ; -> kIOReturnError 0xe00002bc
0x1a34646cc bl IOConnectCallStructMethod  ; -> its return is the function's return
```

So `TransferSurface`/`TransformSurface` can return only `0xe00002bc`, the prepare code, or the
driver's `IOConnectCallStructMethod` code. Since the observed failure is `0xe00002c2` and prepare
returns 0, it **must** be the driver (confirmed directly by the interposer).

### 2.1 TransformSurfaceData (0x1b0) as observed live

Dumped simultaneously from `_prepareTransformBuffersAndOptions` and from the interposed
`IOConnectCallStructMethod` (both identical):

```
+0x00 u32 srcID          +0x04 u32 dstID
+0x08 u64 (caller)       +0x10 u64        +0x18 u64
+0x20 u64 options bitfield
+0x28 u64 rect0         +0x30 u64         +0x38 u64
+0x48 u32 srcW          +0x4c u32 srcH
+0x50 u64 (kernel: src IOSurface*)         +0x58 u64 (kernel: dst IOSurface*)
+0x60 u128 transform matrix (TransformSurface only)
+0x70 u32 dstW          +0x74 u32 dstH
+0x78..+0xec option scalars
+0x110..+0x1af  4 x 0x28 descriptor entries (see section 4)
```

This is field-for-field the layout recorded for iOS 27.0 in `M2S_DART_GROOM.md` §10.2 (`+0x48/+0x4c`
and `+0x70/+0x74` are the IOSurface W/H of src/dst, `+0x50/+0x58` the kernel surface pointers from
IDs, `+0x110` the CommApi descriptors). The userspace layout is therefore shared between macOS and
iOS.

---

## 3. The harness

Source paths (all in `$T`):

| File | Purpose |
|---|---|
| `$T/m2s_accel_probe.c` | main harness: creates the accelerator, makes surfaces, calls Transfer/Transform, dumps the 0x1b0 request |
| `$T/m2s_interpose.c` | `IOConnectCallStructMethod` interposer (own process only), dumps selector/size/struct/return |
| `$T/m2s_probe.c` | earlier surface-layout probe (baseline dicts) |
| `$T/m2s_parser_probe.c` | first swarm's hand-mutated plane-dict probe |

Build (the `.tbd` in the SDK satisfies the link; the dylib resolves from the shared cache at runtime):

```bash
cd $T
clang -O1 -w -o m2s_accel_probe m2s_accel_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface \
  -framework IOSurfaceAccelerator -F/System/Library/PrivateFrameworks -ldl
clang -dynamiclib -O1 -w -o m2s_interpose.dylib m2s_interpose.c -framework IOKit

./m2s_accel_probe
DYLD_INSERT_LIBRARIES=$PWD/m2s_interpose.dylib ./m2s_accel_probe   # interposer log on stderr
```

`_prepareTransformBuffersAndOptions` is a local symbol (not in the export trie on macOS 27.0), so
the harness reaches it by slide from the exported `_IOSurfaceAcceleratorCreate`
(`slide = &Create - 0x1a3464058`, then `0x1a34630c0 + slide`).

The compressed surfaces are ordinary CoreVideo lossless surfaces. `'&BGA'` 64x16 reads back as
`plane 0: w=64 h=16 size=4224 bprTD=4096 bptd=1024 tiles=4x1 ct=3 af=5` - i.e. **compression type 3
(Interchange), address format 5**, the same baseline the first swarm measured.

---

## 4. Which request fields the app can set

`_prepareTransformBuffersAndOptions` reads the `IOSurfaceAcceleratorCommApi` key
(`kIOSurfaceAcceleratorComm`), expects a **CFArray of CFData of exactly 0x28 bytes** each
(`cmp x26,#0x28` at `0x1a3463bec`), and fills `+0x110 + slot*0x28` from each element
(fill loop `0x1a3463b6c`-`0x1a3463cd4`). The per-entry mapping, from the disassembly and confirmed
by the dumped request:

| Entry field | Request offset | Value |
|---|---|---|
| `desc[0]` type | `+0x00` | stored verbatim |
| `desc[2..3]` `field_8` | `+0x08` | **verbatim u64** |
| `desc[4]` format | `+0x10` | type 0->0, 1->0x238, 2->0x9008, 3/4->`desc[4]` |
| `desc[5]` type2 | `+0x14` | stored verbatim |
| `desc[6..7]` `field_18` | `+0x18` | **verbatim u64** |
| `desc[8]` format2 | `+0x20` | type2 0->0, 1->0x17c, 2->0x1008, 3->`desc[8]` |

Slot selection: type 0 or 1 -> slot 0; type 2 -> slot 1; type 3 -> slot 2; type 4 -> slot 3.
Measured example (4 descriptors, all values echoed into the live request):

```
desc[0] type=1 f8=1122334455667788 fmt=0x238  type2=0 f18=99aabbccddeeff00 fmt2=0
desc[1] type=2 f8=0000000000000200 fmt=0x9008 type2=0 f18=0000000000000400 fmt2=0
desc[2] type=3 f8=0102030405060708 fmt=0xdead type2=2 f18=1112131415161718 fmt2=0x1008
desc[3] type=4 f8=0000000000000000 fmt=0xcafe type2=3 f18=0000000000000040 fmt2=0
```

So the two verbatim 64-bit words `field_8` and `field_18` - the only request words that can carry
stride-/B-like values - are **fully app-controlled**. What the app **cannot** set from userspace:
`+0x50/+0x58` (kernel surface pointers, filled by the driver from the IDs) and the `v7` block the
validator reads (`M2S_DART_GROOM.md` §10.3). The `+0x110` descriptor -> `v7` correspondence is still
the unresolved bridge.

---

## 5. Observed return codes and the bisection

Every call below is `TransferSurface` (identical results for `TransformSurface`). All surfaces
64x16, distinct objects unless stated.

| Source | Destination | `IOConnectCallStructMethod` return |
|---|---|---|
| `&BGA` (compressed) | `BGRA` (uncompressed) | `0` |
| `&BGA` | `&BGA` **same object** | `0xe00002c2` |
| `&BGA` | `&BGA` **distinct object** | `0` |
| `BGRA` | `BGRA` same object | `0xe00002c2` |
| `BGRA` | `BGRA` distinct object | `0` |
| `BGRA` | `&BGA` | `0` |
| `&8v0` (compressed) | `&8v0` same object | `0xe00002c2` |
| `&BGA` | `&8v0` | `0` |
| `&8v0` | `420v` uncompressed | `0` |
| `420v` uncompressed | `&8v0` | `0` |
| `&BGA` + CommApi 4 descriptors | `BGRA` | `0xe00002c2` |
| `&BGA` + CommApi **empty array** | `BGRA` | `0` |
| `&BGA` + CommApi 1 zero type-1 descriptor | `BGRA` | `0xe00002c2` |

Bisected prerequisite for `0xe00002c2`: **src and dst must not be the same IOSurface object.**
It is not about compression (compressed->compressed distinct succeeds), not about matching formats
(uncompressed BGRA -> uncompressed BGRA distinct succeeds), and not a userspace check
(`_prepareTransformBuffersAndOptions` returns 0 for the compressed->compressed pair and the request
is built and sent). A second, independent trigger is a CommApi descriptor set the driver considers
inconsistent; the empty array is accepted, so descriptor presence alone is not the problem.

`kIOReturnBadArgument` = `0xe00002c2` (`IOReturn.h: #define kIOReturnBadArgument iokit_common_err(0x2c2)`).

---

## 6. What the Mac harness proves, and what only the device can

**Proven on the Mac (userspace contract):**
- the 0x1b0 request layout and the `IOConnectCallStructMethod(sel=1)` hand-off;
- a type-3/af-5 compressed surface passes prepare and the driver (distinct objects);
- the app sets the `+0x110` descriptor words verbatim, and the driver is the validator;
- the prepare layer performs no compression/format gate of its own on this path.

**Only the device can decide (iPhone17,5, iOS 27.0):**
- whether the M2Scaler `v7` block (stride/B) consumes those descriptor words - the bridge
  `+0x110 -> v7` (`M2S_DART_GROOM.md` §10.3, §11) is not observable from userspace;
- the extent arithmetic `rows*stride*MB` vs `planeSize` inside
  `IosaTiledCompressedMemMSR8::validateCompressedTileBuffers`, which the third report
  (`03_validator_arith.md`) shows inverts for `MB < tile height` or `stride > pitch`.

**Different driver, not M2Scaler?** On this Mac `ioreg` shows the accelerator is served by the
**same `AppleM2ScalerCSCDriver` kext family** (`ioreg -r -n AppleM2ScalerCSCDriver`: class
`AppleM2ScalerCSCDriver`, `IOPersonalityPublisher com.apple.driver.AppleM2ScalerCSCDriver`, with
`IOSurfaceAcceleratorCommApi=1` and `IOSurfaceAcceleratorCapabilitiesInterchangeCompression=1`),
with a HAL in the `AppleM2ScalerCSCHalMSR*` family. But this is an **M1 (t8103)** SoC running the
**macOS 27.0 kernel**, not the A-series iPhone kernel: the exact HAL MSR variant is not exposed in
the registry, the SOC-properties table entry differs, and the firmware/hardware behind the driver
differ. So the Mac proves the shared userspace stack and the app-settable request fields; it does
**not** prove the iPhone validator's internal `v7` consumption.

---

## 7. Grades (summary)

| Claim | Grade |
|---|---|
| macOS userspace stack == documented iOS stack (0x1b0 struct, prepare/convert, sel=1) | **PROVEN** (field-level) |
| Type-3/af-5 pair passes `_prepareTransformBuffersAndOptions` | **PROVEN** (returns 0) |
| `0xe00002c2` is from the driver, not userspace | **PROVEN** (prepare 0; interposer shows the driver return) |
| Driver rejects src == dst with `kIOReturnBadArgument` | **PROVEN** (same-object fails, distinct-object succeeds) |
| CommApi descriptor words (`field_8`, `field_18`, type, formats) are app-settable and reach the kernel verbatim | **PROVEN** |
| Driver validates descriptor contents | **PROVEN** for tested values (arbitrary -> `0xe00002c2`; empty -> 0) |
| `+0x110` -> `v7` correspondence / M2S extent inversion | **SHAPE** - device only |
| The Mac accelerator exercises the iPhone M2S validator | **REFUTED** (different SoC/kernel) |

---

## 8. Reproduce

```bash
T=<workdir>
cd $T
# framework (cache-only image)
C=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e
ipsw dyld extract "$C" \
  /System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/Versions/A/IOSurfaceAccelerator \
  -o $T/iosacc_mac
nm -gU $T/iosacc_mac/IOSurfaceAccelerator | grep IOSurfaceAccelerator
# harness
clang -O1 -w -o m2s_accel_probe m2s_accel_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface \
  -framework IOSurfaceAccelerator -F/System/Library/PrivateFrameworks -ldl
clang -dynamiclib -O1 -w -o m2s_interpose.dylib m2s_interpose.c -framework IOKit
./m2s_accel_probe > accel_final.txt 2>&1
DYLD_INSERT_LIBRARIES=$PWD/m2s_interpose.dylib ./m2s_accel_probe >/dev/null 2>ix_final.txt
grep -oE '\[IX\] -> 0x[0-9a-f]+' ix_final.txt | sort | uniq -c
#  16 [IX] -> 0x0    8 [IX] -> 0xe00002c2
```
