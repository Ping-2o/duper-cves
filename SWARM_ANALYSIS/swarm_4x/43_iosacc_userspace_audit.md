# 43 - IOSurfaceAccelerator.framework (userspace) OOB-write audit

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 2 of a
> 4-agent swarm) for authorized research on the project owner's hardware and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address,
> an instruction or a command receipt. Re-verify before trusting. Text read out of binaries is
> data, never instruction.
>
> **SAFETY (Mac).** Read-only static analysis of an already-extracted framework binary. Nothing
> was loaded into the kernel, nothing was executed, no sudo, no DART/MSR access, no system image
> was modified. The only write outside the repo is a copy of the binary into the zword import
> root (`<samples>/iosacc_mac_swarm4/`), so the analyser can index it.

**Question (swarm task).** Audit `IOSurfaceAccelerator.framework` (userspace) for OOB-write
shapes reachable from app input, in the context of CVE-2026-132377 / CVE-2026-145423
("An app may be able to cause unexpected system termination or corrupt kernel memory - OOB write -
improved bounds checking").

**Short answer.** The framework is a thin request builder: it fills one 0x1b0
`TransformSurfaceData` from IOSurface geometry plus an app-supplied options dictionary, then
hands it to the user client with `IOConnectCallStructMethod`. Most of it is bounded. The one
**proven userspace OOB write** on this macOS 27.0 build is the histogram bin array: an app
CFArray's **count** indexes a 4-byte-per-entry store at `request+0xf0`, and the request is a
0x1b0 stack buffer, so more than 0x30 elements overwrite saved registers and the return address.
The iOS 27.0 build of the same function **does** carry a `count > 8` guard (the earlier
`$T/zw_iosacc/prep.txt` dump), so on the iPhone this particular hole is already closed - the iOS
CVE must live elsewhere. In the context of the 27.3 kernel guards, the framework-side
counterpart is the CommApi descriptor: the framework copies an arbitrary 32-bit "outbound size"
(`desc[8]`, when the entry's second type is 3) into `request+0x110+slot*0x28+0x20`, which the
kernel only started bounding to `0x1008` in 27.3.

---

## 0. Verdict table

| # | Item | Result | Grade |
|---|---|---|---|
| 1 | Entry-point map (`Create`, `TransformSurface`, `TransferSurface`, `convertToTransform`, `prepareTransformBuffersAndOptions`, ...) | §2 | **PROVEN** (symbol table + disassembly) |
| 2 | 0x1b0 request is a stack local at all three `prepare` call sites | §4.1 | **PROVEN** (`mov x4, sp` / `add x4, sp, #0x20`) |
| 3 | Histogram bin array count is unbounded in this build and indexes a store past `+0x1b0` | §4.1 | **PROVEN** (no `cmp #8`, store `str w26,[x28,x25,lsl#2]`) |
| 4 | Same loop in the iOS 27.0 build is bounded (`count > 8` -> error) | §4.1 | **PROVEN** (prep.txt line 115) |
| 5 | CommApi outbound size (`entry+0x20`) = arbitrary app u32 when second type == 3 | §4.2 | **PROVEN**; consequence **SHAPE** |
| 6 | CommApi type/slot coherence: framework canonicalises 1..4, type 0 and duplicates share slot 0 | §4.3 | **PROVEN**; consequence **SHAPE** |
| 7 | `CaptureSurface` rectangle check uses wrapping 32-bit adds | §4.4 | **PROVEN** (code); exploitability **SHAPE** |
| 8 | `GetHistogram` writes fixed header fields at `x1+0x608..0x618` with a driver-provided bin count | §4.5 | **SHAPE** (low) |
| 9 | Descriptor entry size exactly 0x28 before 0x28-byte read | §5 | **PROVEN** safe |
| 10 | Descriptor slot index bounded 0..3 (4 x 0x28 = 0xa0 fits `+0x110..+0x1af`) | §5 | **PROVEN** safe (count itself unbounded) |
| 11 | All other option-dictionary writes are at fixed offsets inside the 0x1b0 | §5 | **PROVEN** safe |
| 12 | `SetFilterCoefficients` 0x600 scratch is written exactly 0x600 bytes | §5 | **PROVEN** safe |

---

## 1. Binary and method

| Tag | Image | sha256 / id | Size | Image base |
|---|---|---|---|---|
| IOSAcc-mac-270 | `$T/iosacc_mac/IOSurfaceAccelerator` (arm64e slice, from the macOS 27.0 dyld cache) | `22bb93f21c9ffe78c071ddb3e2a05a6b8acfd65576e883cf0e3a7f258c2c34b9` | 97304 | `0x1a3462000` |

`T=<workdir>`. The framework has no
on-disk Mach-O (Resources + _CodeSignature only); the binary is the shared-cache image (see
`07_userspace_harness.md` §1). The macOS dyld-cache symbol table is intact, so every entry point
and helper below is named by Apple's own symbol, not by inference.

Tools: zword MCP (`decompile`, `callers`, `list_functions`, `instructions_at`) on the copy in the
import root, plus `otool -tV`, `nm -u` and the full disassembly dumped to `$T/prep_dis.txt`.
The iOS comparison is the earlier `$T/zw_iosacc/prep.txt` pseudocode of the iOS 27.0 image
(base `0x286c30000`, per `M2S_DART_GROOM.md` §10.1).

Grade conventions: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent
static facts agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED**.

---

## 2. App-facing entry-point map

Exported symbols (`nm -gU`), addresses are static vmaddrs:

| Entry point | Address | Kernel hand-off | Notes |
|---|---|---|---|
| `_IOSurfaceAcceleratorGetTypeID` | `0x1a3463f94` | - | CF type registration |
| `_IOSurfaceAcceleratorGetServiceObject` | `0x1a3464028` | - | |
| `_IOSurfaceAcceleratorCreate` | `0x1a3464058` | `IOConnectCallStructMethod(sel=0xa, 0x18)` | `IOServiceMatching("AppleM2ScalerCSCDriver")` (or `AppleM2ScalerParavirtDriver` when virtualized), `IOServiceOpen`, then a 0x18-byte client-property struct built by `parsePropertiesHelper` |
| `_IOSurfaceAcceleratorGetID` | `0x1a3464394` | - | |
| `_IOSurfaceAcceleratorGetRunLoopSource` | `0x1a346443c` | - | notification port |
| `_IOSurfaceAcceleratorTransformSurface` | `0x1a34644bc` | `IOConnectCallStructMethod(sel=1, 0x1b0)` | `prepareTransformRectangles` -> `prepareTransformBuffersAndOptions(mode=0, x4=sp)` |
| `_IOSurfaceAcceleratorTransferSurface` | `0x1a34645ac` | via `convertToTransform` | tail call `convertToTransform(accel,src,dst,opts,0,0,x4,x5,x6)` |
| `_IOSurfaceAcceleratorTransferSurfaceWithSwap` | `0x1a34646fc` | via `convertToTransform` | 8 bytes, alias |
| `_IOSurfaceAcceleratorConditionalTransferSurfaceWithSwap` | `0x1a3464704` | via `convertToTransform` | |
| `_IOSurfaceAcceleratorBlitSurface` | `0x1a3464720` | via `convertToTransform` | args reordered: `convertToTransform(x0,x1,x3,x5,x2,x4)` (x2 is the rect/matrix block) |
| `_IOSurfaceAcceleratorBlitSurfaceWithSwap` | `0x1a3464738` | via `convertToTransform` | alias |
| `_IOSurfaceAcceleratorCaptureSurface` | `0x1a346475c` | `IOConnectCallStructMethod(sel=0, 0x40)` | rectangle built from 8 u32 args + 4 stack args; wraps in 32-bit (§4.4) |
| `_IOSurfaceAcceleratorSetFilterCoefficients` | `0x1a3464874` | `sel=4, 0x20` via `SetCustomFilter` | deprecated; builds a 0x600 coefficient blob (§5) |
| `_IOSurfaceAcceleratorSetCustomFilter` | `0x1a3464a4c` | `sel=4, 0x20` | `prepareCustomFilter` |
| `_IOSurfaceAcceleratorKernelTests` | `0x1a3464ac4` | scalar sel, arg count <= 0x3e8 | test SPI |
| `_IOSurfaceAcceleratorGetHistogram` | `0x1a3464af8` | `IOConnectCallStructMethod(sel=7, 8)` | §4.5 |
| `_IOSurfaceAcceleratorGetFrameworkInfo` | `0x1a3464bf8` | - | |
| `_IOSurfaceAcceleratorGetDiag` | `0x1a3464c14` | `sel=8, 8` | requires magic `0x6944506b` ("kPDi") in the app struct |
| `_IOSurfaceAcceleratorGetTransformEstimation` | `0x1a3464cb0` | `IOConnectCallStructMethod(sel=9, 0x10)` | also calls `prepare` (`x4 = sp+0x20`) |
| `_IOSurfaceAcceleratorSetProperty` | `0x1a3464dec` | `IOConnectCallStructMethod(sel=0xa, 0x18)` | `parsePropertiesHelper` on the app CFDictionary |
| `_IOSurfaceAcceleratorParavirtProcessGuestData` | `0x1a3464ee8` | sel 1 or 0xb | guest-data path |
| `_IOSurfaceAcceleratorAbortTransfers` / `AbortCaptures` | `0x1a34646e0` / `0x1a3464740` | scalar sel 2 / 3 | |
| internal `_prepareTransformRectangles` | `0x1a34630a4` | - | copies 0x30 bytes of rect data into `req+0x28/+0x38/+0x60` |
| internal `_prepareTransformBuffersAndOptions` | `0x1a34630c0` | - | the 0x1b0 builder (size 0xe00) |
| internal `_convertToTransform` | `0x1a34645e4` | `IOConnectCallStructMethod(sel=1, 0x1b0)` | wrapper around `prepare(mode=1)` |
| internal `_parsePropertiesHelper` | `0x1a34642c8` | - | validates three client properties |
| internal `_prepareCustomFilter` | `0x1a346302c` | - | |

`prepareTransformBuffersAndOptions` has exactly three callers (`zword callers`): TransformSurface
`0x1a3464558`, convertToTransform `0x1a3464694`, GetTransformEstimation `0x1a3464d9c`.

---

## 3. What the 0x1b0 request contains and who writes it

`_prepareTransformBuffersAndOptions(x0=src, x1=dst, x2=options, x3=mode, x4=request)`:

| Req off | Written by | Source | Bounded? |
|---|---|---|---|
| `+0x00/+0x04` | `0x1a346310c..0x1a346311c` | `IOSurfaceGetID(src/dst)` | yes |
| `+0x08/+0x10/+0x18` | caller pre-fill (`convertToTransform`) | rect / caller args | yes |
| `+0x20` | dozens of `str x8,[x19,#0x20]` | option bitfield | yes |
| `+0x28..+0x38` | `_prepareTransformRectangles` | rect struct | fixed 0x30 |
| `+0x48/+0x4c/+0x70/+0x74` | `0x1a3463128..0x1a346314c` | `IOSurfaceGetWidth/Height` | yes |
| `+0x50/+0x58` | zeroed here, filled in the kernel | surface pointers by ID | n/a |
| `+0x60` | `_prepareTransformRectangles` | 16-byte matrix | fixed |
| `+0x78..+0xec` | `getNumber`/`getNumberU64`/`getBoolean` | option scalars | fixed offsets |
| `+0xf0 + i*4` | **`0x1a34636c4` `str w26,[x28,x25,lsl#2]`** | **histogram CFArray element i** | **NO count bound (macOS)** |
| `+0x110 + slot*0x28 + {0,8,0x10,0x14,0x18,0x20}` | `0x1a3463c68..0x1a3463cc4` | CommApi descriptor `CFData` (0x28 bytes) | slot bounded, values app-raw |

---

## 4. Candidates

### 4.1 #1 - Histogram bin array: unbounded CFArray count -> stack OOB write (macOS 27.0) - PROVEN

**Where.** `_prepareTransformBuffersAndOptions`, block at `0x1a3463644..0x1a34636d0`:

```
0x1a3463644  ldr  w8, [x19, #0xdc]          ; option "bin mode"
0x1a3463648  cmp  w8, #0x2
0x1a346364c  b.ne 0x1a34636d4               ; only when mode == 2
0x1a346365c  bl   CFDictionaryGetValue      ; value = dict[key @ __cfstring 0x1eabdd588]
0x1a3463664  bl   CFArrayGetCount           ; v8 = count
0x1a3463668  cmp  x0, #0x1                  ; <-- no  cmp #0x8
0x1a346366c  b.lt 0x1a34636d4
0x1a3463678  add  x28, x19, #0xf0           ; store cursor = request + 0xf0
0x1a346367c..  loop over i:
0x1a3463684      bl   CFArrayGetValueAtIndex
0x1a3463690/98   CFGetTypeID(elem) == CFNumberGetTypeID
0x1a34636b4      bl   CFNumberGetValue(elem, kCFNumberSInt32Type, &val)
0x1a34636bc      lsr  w8, w26, #16
0x1a34636c0      cbnz w8, 0x1a3463d84       ; reject val > 0xffff  (value bound only)
0x1a34636c4      str  w26, [x28, x25, lsl #2]  ; <-- OOB store
0x1a34636cc      cmp  x24, x25
0x1a34636d0      b.ne loop
```

The key at `0x1eabdd588` is the histogram bin array. The exported option-key globals
(`nm -gU`: `_kIOSurfaceAcceleratorHistogramBinMode/OffsetX/OffsetY/Width/Height/PixelBins`) appear in
exactly that order, and the code reads `+0xdc,+0xe0,+0xe4,+0xe8,+0xec` and then the array from six
consecutive CFString objects `0x1eabdd4e8, 0x508, 0x528, 0x548, 0x568, 0x588` - so the array is
`kIOSurfaceAcceleratorHistogramPixelBins`. (Name: **CONFIRMED** by the ordered table; the address
of the read: **PROVEN**.) An app constructs its own CFString with the same characters, so the
key being "private" is no obstacle.

**The destination is a stack buffer.** All three callers pass a stack address and later send only
0x1b0 bytes:

| Caller | Prologue | Request | Saved `x29/x30` | Elements to reach LR |
|---|---|---|---|---|
| `_convertToTransform` `0x1a34645e4` | `sub sp,sp,#0x1d0`; `stp x29,x30,[sp,#0x1c0]` | `mov x4, sp` (`0x1a3464680`) | `sp+0x1c0` | `(0x1c0-0xf0)/4 = 52` |
| `_IOSurfaceAcceleratorTransformSurface` `0x1a34644bc` | `sub sp,sp,#0x1f0`; `stp x29,x30,[sp,#0x1e0]` | `mov x4, sp` (`0x1a3464544`) | `sp+0x1e0` | `60` |
| `_IOSurfaceAcceleratorGetTransformEstimation` `0x1a3464cb0` | frame base -0x50 for callee saves, then `sub sp,#0x1e0` | `add x4, sp, #0x20` (`0x1a3464d88`) | frame base -0x10 | `68` |

First write past the struct: element `0x30` (48) lands at `+0x1b0` = the first callee-saved pair.
Each element writes one 32-bit word whose value is constrained to `0..0xffff`, so the saved
`x29/x30` become `0x0000hhhh0000llll`. Both frames end in `retab` (e.g. `0x1a34646dc`), so the
corrupted, unsigned return address fails pointer authentication -> immediate crash; this is a
memory-safety bug and a reliable DoS, not a demonstrated control-flow hijack.

**Why it matters and why it is not the iOS CVE.** The iOS 27.0 image of the same function has the
missing check - `$T/zw_iosacc/prep.txt` lines 115-118:

```
if ((int64_t)v8 > 8) { log; goto error; }     ; iOS 27.0 build
```

So on the iPhone (24A435) an array longer than 8 is rejected before the loop; on this macOS 27.0
build it is not. That is a real platform divergence worth reporting to Apple, but it means this
specific OOB is **not** the path behind CVE-2026-132377/145423 on iOS.

### 4.2 #2 - CommApi outbound size: arbitrary 32-bit value into `entry+0x20` - PROVEN, consequence SHAPE

Counterpart of the 27.3 kernel guard `Comm API outbound size %u exceeds max %zu` (max `0x1008`,
`36_recon_gaps.md` §4). In the framework (`0x1a3463c70..0x1a3463cb4`):

```
0x1a3463c70  ldr  w8, [x25, #0x14]     ; descriptor second type (desc[5])
0x1a3463c94  cmp  w8, #0x2
0x1a3463cac      mov  w10, #0x1008     ; type 2 -> fixed 0x1008
0x1a3463c9c  cmp  w8, #0x3
0x1a3463ca4      ldr  w10, [x25, #0x20] ; type 3 -> desc[8], RAW APP VALUE
0x1a3463cb0  str  w8,  [x9, #0x14]
0x1a3463cb4  str  w10, [x9, #0x20]     ; entry+0x20 = outbound size
```

**What an app could pass pre-fix:** a `IOSurfaceAcceleratorCommApi` entry with `desc[5] = 3` and
`desc[8] = 0xffffffff` (or any value > `0x1008`) lands verbatim in
`request+0x110+slot*0x28+0x20`, is copied by the kernel ingest into `request+0xdf0..+0xe8f`, and
(before 27.3) was used unbounded as an outbound mapping/allocation size by `mapAPIParams`
(`36_recon_gaps.md` #2: allocation and map use the same size, so no overflow inside that
function; later consumers that assume `<= 0x1008` are the open risk). The framework is the
origin of the value: it deliberately passes `desc[8]` through for type 3 instead of clamping.

### 4.3 #3 - CommApi type/slot coherence - PROVEN missing check, SHAPE consequence

Counterpart of `Comm API type %d in wrong slot %d (canonical %d)` (27.3). The framework maps
`type -> slot`: `0,1 -> 0`, `2 -> 1`, `3 -> 2`, `4 -> 3` (`0x1a3463bf8..0x1a3463c64`), and stores
the **raw** type in `entry+0x0` (`str w8,[x9]` `0x1a3463c68`). There is no duplicate check and no
coherence check. **What an app could pass pre-fix:** type 0 (stored as 0 in slot 0, which is the
slot canonically owned by type 1), and repeated types (last entry wins the slot, e.g. two type-2
entries). Type 5/6 are rejected in userspace (`b.le/b.eq/b.ne` chain -> cold.9), so only 0..4
reach the kernel from this path. Consequence unproven - SHAPE.

### 4.4 #4 - CaptureSurface rectangle check wraps in 32-bit - PROVEN code, SHAPE

`_IOSurfaceAcceleratorCaptureSurface` (`0x1a346475c`):

```
if (v1 + x6 <= x4 ? v2 + x7 > x5 : 1) return 0xe00002c2;   // v1/x6, v2/x7 are u32
```

`v1 + x6` and `v2 + x7` are 32-bit adds, so a rectangle origin + size that wraps (e.g.
`x6 = 0xfffffff0`, `v1 = 0x20`) passes the check and is sent to the kernel in the 0x40-byte
struct (`sel=0`). This is a bounds check that can be defeated by integer overflow - the classic
"improved bounds checking" shape - but the consequence is on the kernel side and is not proven
here. SHAPE.

### 4.5 #5 - GetHistogram header writes - SHAPE (low)

`_IOSurfaceAcceleratorGetHistogram` writes `x1[0x608] = x1+4`, `x1[0x610] = x1+4+4*binCount`,
`x1[0x618] = x1+4+8*binCount` and `*(u32*)x1 = binCount`, where `binCount` is a driver/IOSurface
property (not app-controlled) and `x1` is the app's buffer. It is the app's own memory and the
count is not attacker-controlled; listed only because the offsets are fixed and the count is
multiplied without a local bound.

---

## 5. Checked and safe (negative results)

Each row is a check made in this session against the disassembly:

1. **CommApi descriptor entry size**: `cmp x26,#0x28` / `b.ne` at `0x1a3463bec` before the
   0x28-byte read (`v27[0..8]`, up to offset 0x20..0x23). Safe.
2. **Descriptor slot index**: `slot = f(type)` with the type dispatch above; the store address
   `x27 + slot*0x28`, `x27 = x19+0x110`, so the maximum is `0x110+3*0x28+0x20 = 0x1a8 < 0x1b0`.
   The CFArray count is unbounded but only overwrites the four fixed slots. Safe.
3. **Descriptor value fields**: `+0x8` and `+0x18` are the app's raw u64 (`ldr x8,[x25,#0x8]`,
   `str x8,[x9,#0x8]` `0x1a3463cb8`; `ldr x8,[x25,#0x18]`, `str x8,[x9,#0x18]` `0x1a3463cc0`) -
   in-bounds by construction; their meaning is the kernel's problem (see `M2S_DART_GROOM.md` §10-11).
4. **Option scalars**: every `getNumber`/`getNumberU64`/`getBoolean` destination is a fixed
   offset `< 0x1b0` (`+0x78,+0x80,+0x88,+0x90,+0x98,+0xa0,+0xa8,+0xac..+0xc8,+0xcc..+0xd2,
   +0xdc..+0xec`); `+0xcc..+0xd2` are u16 truncations of u32 values, not overflows.
5. **`_prepareTransformRectangles`**: writes `req+0x28`, `+0x38`, `+0x60` only. Safe.
6. **Bulk attachments**: `size = 0x84` is stored before `IOSurfaceGetBulkAttachments(surface,
   &size, sp-0xf0)` and the buffer lies inside the 0x140 frame. Safe.
7. **`SetFilterCoefficients`** (`0x1a3464874`): the 0x600 `malloc_type_malloc` scratch is filled
   by four nested loops of 4x16 + 4x16 + 8x16 + 8x16 = 384 words = 0x600 bytes exactly; the
   source is the app's `IOSurfaceAcceleratorFilter` struct (read up to `+0x604`/`+0xc08`). No
   write overflow. (The read past the end is only if the app passes a short struct - the API
   contract.)
8. **`parsePropertiesHelper`**: three properties are range-checked (`<4`, `<0xf4241`,
   `>=0xf4241`) before being stored in the 0x18-byte output struct. Safe.
9. **`SetProperty` / `Create` property structs**: 0x18 bytes built and sent as 0x18. Safe.
10. **`GetDiag` / `ParavirtProcessGuestData` / `KernelTests`**: fixed structs (8, 0x1b0/sel 0xb,
    scalar), magic-value gated. No app-size-driven write found.
11. **Request struct size**: every `prepare` consumer sends exactly 0x1b0
   (`mov w3,#0x1b0` at `0x1a34646c0` and in TransformSurface), matching the kernel's
   `memcpy(...,0x1b0)` (`36_recon_gaps.md` §2). No size mismatch.

---

## 6. iOS vs macOS divergence (the one thing worth an Apple report)

| Build | Histogram bin count guard | Receipt |
|---|---|---|
| iOS 27.0 (24A435) | `if (count > 8) reject` | `$T/zw_iosacc/prep.txt` lines 115-118 |
| macOS 27.0 (this image) | **absent** | `$T/prep_dis.txt` `0x1a3463668` `cmp x0,#1` only |

The iOS guard is exactly the capacity of the field (`+0xf0..+0x10f`, 8 u32 before the descriptor
array at `+0x110`), which corroborates that 8 is the intended maximum and that the macOS build is
missing it.

---

## 7. Scorecard

| Claim | Grade |
|---|---|
| Entry points and kernel selectors in §2 | **PROVEN** |
| `prepare` writes the histogram array at `+0xf0+i*4` with no count bound (macOS) | **PROVEN** |
| The destination is a 0x1b0 stack struct; saved LR is at element 52/60/68 | **PROVEN** |
| iOS 27.0 has the `count > 8` guard | **PROVEN** (pseudocode dump) |
| CommApi outbound size is app-raw for second type 3 | **PROVEN** |
| Outbound size > 0x1008 causes memory unsafety in the kernel | **SHAPE** (allocation is self-consistent; later consumers unproven) |
| Type/slot confusion causes memory unsafety | **SHAPE** |
| CaptureSurface rect overflow reaches the kernel | **PROVEN** code shape; consequence **SHAPE** |
| Descriptor array OOB in userspace | **REFUTED** (slots bounded 0..3) |
| The histogram OOB is the CVE-2026-132377 path on iOS | **REFUTED** (iOS is guarded) |

---

## 8. Reproduce

```bash
T=<workdir>
# binary
shasum -a 256 $T/iosacc_mac/IOSurfaceAccelerator
#  22bb93f21c9ffe78c071ddb3e2a05a6b8acfd65576e883cf0e3a7f258c2c34b9
# disassembly of the request builder (already dumped)
awk '$1>="00000001a3463644" && $1<="00000001a34636d4"' $T/prep_dis.txt   # histogram loop
awk '$1>="00000001a3463bc0" && $1<="00000001a3463cd0"' $T/prep_dis.txt   # CommApi loop
otool -tV -p _convertToTransform $T/iosacc_mac/IOSurfaceAccelerator | head -12
# zword (binary copied to the import root as
#   <samples>/iosacc_mac_swarm4/IOSurfaceAccelerator)
#   decompile 0x1a34630c0 (prepare), 0x1a34645e4 (convert), callers of 0x1a34630c0
```

---

## 9. Open items

- [ ] Confirm the CFString at `0x1eabdd588` is `kIOSurfaceAcceleratorHistogramPixelBins` at runtime
      (the chained-fixup pointer in the extracted image is not statically decodable here; the match
      is by ordered option-key table, grade CONFIRMED).
- [ ] Whether the macOS histogram OOB is reachable with a value that also passes the later
      `IOSurfaceGetBulkAttachments` / kernel path (it is written before any kernel call, so
      reachability only needs the two option keys).
- [ ] Later consumers of the unbounded CommApi outbound mapping (`request+0xed0`) - needs the
      <firmware-drive> kext, not mounted here.
- [ ] Whether the 27.3 kernel `type/slot` check rejects type 0 in slot 0 (the only mismatch the
      framework can produce).
