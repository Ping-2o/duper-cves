# LIVEINPARAM_FAMILY.md — the liveInParam offset family in AppleH16ANEInterface, iOS 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim instruction or pseudocode). Re-verify before trusting. Nothing here is a weapon.
>
> Companion to `FINDINGS.md` (family F3) and `CVE_RESOLUTION.md` (§2) in this folder. This
> document adds the instruction-level both-side receipts, the origin/sink trace and the OOB
> arithmetic that those two left open.

Advisory: [iOS 27.3 security content, 150141](https://support.apple.com/en-us/150141).
Window: **27.2 RC (24B115) → 27.3 RC (24C65)**, iPhone17,5.

## 0. Binaries

| side | artifact | binary_id |
|---|---|---|
| 27.2 | `…/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| 27.0 (cross-check) | `…/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` |

Tool: zword 0.2.2, own store (`<home>/.zword-ane-plane`).

## 1. Summary

| item | 27.2 | 27.3 |
|---|---|---|
| build fn (A) | `0xfffffff008d40108` | `0xfffffff008d7cb5c` |
| build fn (B) | `0xfffffff008d40bf8` | `0xfffffff008d7d698` |
| multiply | `mul x12, x12, x10` at `0xfffffff008d408b4` | `bl computeLiveInParamDynamicOffset` at `0xfffffff008d7d26c` / `0xfffffff008d7de40` |
| overflow check | **none** | `umulh` + `cbz` in `0xfffffff008d7e820` |
| alignment check | `tst x12, #0x7; b.ne` | kept on the returned product (`0xfffffff008d7d278`) |
| sink validation | **none** | `validateLiveInParamOffsets` `0xfffffff008d7e964` (offset < buffer size), new |
| cross-build presence (strings) | 0 (24B115), 0 (24A435) | 4 (24C65) |

## 2. Both-side receipts

### 2.1 27.2 build function `0xfffffff008d40108` (unchecked multiply)

Linear disassembly of the region around the multiply (verbatim):

```
0xfffffff008d40874  cmp  x10, x11
0xfffffff008d40878  ccmp x10, x12, #0x0, ge
0xfffffff008d4087c  b.ge 0xfffffff008d409a4
0xfffffff008d40880  sdiv x14, x10, x13
0xfffffff008d40884  msub x14, x14, x13, x10
0xfffffff008d40888  cbnz x14, 0xfffffff008d409a4
0xfffffff008d4088c  lsl  x11, x24, #0x3
0xfffffff008d40890  mov  w12, #0xb40
0xfffffff008d40894  umaddl x11, w8, w12, x11
0xfffffff008d40898  add  x12, x11, #0xa78
0xfffffff008d4089c  cmp  x12, w12, sxtw
0xfffffff008d408a0  add  x11, x9, w12, sxtw
0xfffffff008d408a4  add  x16, x9, x12
0xfffffff008d408a8  movk x16, #0x2bad, lsl #48
0xfffffff008d408ac  csel x11, x11, x16, eq
0xfffffff008d408b0  ldr  x12, [x11]              ; value = procedure-descriptor field
0xfffffff008d408b4  mul  x12, x12, x10          ; ★ value * stride, low 64 bits only
0xfffffff008d408b8  tst  x12, #0x7              ; ★ the ONLY check: 8-byte alignment
0xfffffff008d408bc  b.ne 0xfffffff008d40a2c
0xfffffff008d408c0  ldr  x14, [sp, #0x48]        ; accumulator array base
0xfffffff008d408c4  ldr  x13, [x14, x24, lsl #3]
0xfffffff008d408c8  add  x12, x13, x12
0xfffffff008d408cc  str  x12, [x14, x24, lsl #3]  ; ★ stored unchecked
```

Decompiled form (verbatim, `dec_272_fffffff008d40108.txt`):

```c
uint64_t v78 = (v59 << 3) + (uint32_t)v53 * 0xb40 + 0xa78;
uint64_t *v80 = (uint64_t *)(v78 == v79 ? v52 + v79 : ((v52 + v78) & 0xffffffffffff) | 0x2bad000000000000);
uint64_t v81 = *v80 * v67;                       // 64x64 -> low 64
if ((v81 & 7) != 0) { ... error ... }
uint64_t *v85 = (uint64_t *)(local_e8 + v59 * 8);
uint64_t v86 = *v85 + v81;
*v85 = v86;
```

### 2.2 27.3 build function `0xfffffff008d7cb5c` (checked)

```
0xfffffff008d7d244  umaddl x9, w9, w10, x20
0xfffffff008d7d248  add  x9, x9, #0xa78
0xfffffff008d7d24c  cmp  x9, w9, sxtw
0xfffffff008d7d250  add  x10, x8, w9, sxtw
0xfffffff008d7d254  add  x16, x8, x9
0xfffffff008d7d258  movk x16, #0x2bad, lsl #48
0xfffffff008d7d25c  csel x10, x10, x16, eq
0xfffffff008d7d260  ldr  x1, [x10]              ; second factor
0xfffffff008d7d264  add  x2, sp, #0x70           ; &product
0xfffffff008d7d268  mov  x0, x27                ; first factor
0xfffffff008d7d26c  bl   0xfffffff008d7e820    ; ★ computeLiveInParamDynamicOffset
0xfffffff008d7d270  cbnz w0, 0xfffffff008d7d418 ; ★ reject negative / overflow
0xfffffff008d7d274  ldr  x9, [sp, #0x70]         ; product
0xfffffff008d7d278  tst  x9, #0x7
0xfffffff008d7d27c  b.ne 0xfffffff008d7d4a0
0xfffffff008d7d280  ldp  x10, x11, [sp, #0x40]
0xfffffff008d7d284  ldr  x8, [x11, x28, lsl #3]
0xfffffff008d7d288  add  x8, x8, x9
0xfffffff008d7d28c  str  x8, [x11, x28, lsl #3]  ; accumulator
0xfffffff008d7d290  str  x9, [x10, x28, lsl #3]  ; per-param offset (request+0x3a0)
```

The second build function `0xfffffff008d7d698` has the identical sequence at
`0xfffffff008d7de18..0xfffffff008d7de64` (`bl` at `0xfffffff008d7de40`).

### 2.3 The new helper `computeLiveInParamDynamicOffset` = `0xfffffff008d7e820`

Raw instructions (verbatim):

```
0xfffffff008d7e838  8002f8b7  tbnz x0, #0x3f, 0xfffffff008d7e888   ; ★ negative -> error
0xfffffff008d7e83c  087cc19b  umulh x8, x0, x1                       ; ★ high 64 bits
0xfffffff008d7e840  097c019b  mul   x9, x0, x1                       ; low 64 bits
0xfffffff008d7e844  490000f9  str   x9, [x2]                         ; *out = product
0xfffffff008d7e848  e80300b4  cbz   x8, 0xfffffff008d7e8c4           ; ★ no overflow -> 0
```

Pseudocode (verbatim):

```c
if ((x0 >> 63) & 1) return 0xe00002c2;          // negative value
*x2 = x0 * x1;
if (__multiply_high_64(x0, x1) == 0) return 0;  // no 64-bit overflow
return 0xe00002c2;                              // overflow
```

The error paths log through the ANE logger with `computeLiveInParamDynamicOffset` as the
function name (`0xfffffff007460565`) and the callers log
`ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x`.

### 2.4 The new sink-side validator `validateLiveInParamOffsets` = `0xfffffff008d7e964`

Called from both build functions at `0xfffffff008d7d664` and `0xfffffff008d7e230`
(`sub_fffffff008d7e964(x1, procIdx, planeCount)`):

```c
if (x2 == 0) return 0;
for (v1 = 0; v1 < x2; v1++) {
    uint64_t v3 = *(uint64_t*)(x0 + 0x3a0 + v1 * 8);   // per-param offset
    uint64_t v4 = *(uint64_t*)(x0 + 0x3e0 + v1 * 8);   // per-param buffer size
    if (v3 >= v4) {
        // "[ERROR] %s: %s: ProcId: %u op_idx: %u liveInParam offset 0x%llx is outside its buffer (size 0x%llx)"
        return 0xe00002c2;
    }
}
return 0;
```

The size array `x0+0x3e0` is populated by `0xfffffff008d7ea40`:
`*(uint64_t*)(v26 + 0x3e0 + v27) = x2->field_10;` and `= v1[0x3ee];`. This validator and its
string are **absent in 27.0 and 27.2** (string count 0/0, 4 in 27.3).

## 3. Origin

Both multiply factors come from the app-supplied ANE program, read while the kext walks the
serialized procedure graph:

- **Factor 1 (`value`)** is a 64-bit field of the procedure-descriptor table:
  `procBase + procIndex*0xb40 + 0xa78`, where `procBase = *(x0 + 0x1ff0)` is a kernel object
  holding the deserialized program (`umaddl x11, w8, w12, x11` with `w12 = 0xb40`).
- **Factor 2 (`stride`)** is read from the program buffer at `v47->field_60 + v47->field_a8`
  (`v47 = v46->field_10`, a descriptor object). Depending on the flag at
  `procBase + procIndex*0xb40 + 0xaf8` (value `!= 1`), it is loaded as a **32-bit**
  sign-extended value or a **64-bit** value:
  ```c
  v67 = (*(uint32_t*)(... + 0xaf8) != 1) ? (int32_t)*(uint32_t*)(v57 + v58)
                                        : *(uint64_t*)(v57 + v58);
  ```
- The program-image command stream itself is walked by the deserializer
  (`ZinRtCommandIterator`), and the whole image is submitted by the app through the ANE user
  client / CoreML (see `FINDINGS.md` §5 and `PLANE_ID_FAMILY.md` §2 for the same source).

**Attacker control:** both factors are data from the app-supplied program, so up to 64 bits
each (stride is 64 bits when the flag selects the 64-bit load, 32 sign-extended bits otherwise).
The exact kernel/user split of each field is HYPOTHESIS-grade; the app influence is not.

## 4. Sink

The product is accumulated into a request array and, in 27.3, also stored per-parameter:

```
27.2  0xfffffff008d408cc  str x12, [x14, x24, lsl #3]      ; accumulator at request+0x28
27.3  0xfffffff008d7d28c  str x8,  [x11, x28, lsl #3]      ; accumulator at request+0x360
27.3  0xfffffff008d7d290  str x9,  [x10, x28, lsl #3]      ; per-param offset at request+0x3a0
```

Downstream, `0xfffffff008d7bed0` (called from the build function right after the validator
returns 0) reads the accumulator and forwards it to the BAR-info builder:

```
dec_273_d7bed0.txt:256
uint64_t v80 = *(uint64_t*)(x3 + 0x6c /* 0x360 bytes */ + v64 * 8);   // request+0x360[idx]
sub_fffffff008ce6564(x2, v72, 3, v74, 0, v76, v80);                   // "buildCustomBarInfo"
```

`sub_fffffff008ce6564` appends a 0x18-byte command descriptor to a ring queue:

```c
uint64_t *v1 = *(uint64_t **)x0;
uint64_t  v2 = v1[3];
struct *v3 = (struct *)((uint64_t)(v1 + 7) + (((v2 >> 2) & 0xff) * 3) << 3);  // ring slot
v3->field_0 = x1; v3->field_4 = x2; v3->field_8 = x3;
v3->field_c = (x4 & 0xff) | (x5 << 8);
v3->field_10 = x6;                 // ★ the liveInParam offset lands here
v1[3] = ...;                      // ring index advance
```

So the proven destination of the offset is **`field_10` of a firmware BAR-info command
descriptor** in the ANE command ring. The 27.3 validator checks the per-param offset against
the per-param buffer size (`request+0x3a0` vs `request+0x3e0`) before that descriptor is built.

What is **not** proven: the exact kernel-side dereference of the descriptor (whether the ring
is consumed by firmware only, or whether the kernel later programs a DART/register from
`field_10`). No reader of `request+0x3a0` other than the validator was found in 27.3, which
suggests the descriptor is handed to ANE firmware and/or read through an alias.

## 4a. field_10 consumer

### 4a.1 Descriptor destination (PROVEN, instruction level)

`buildCustomBarInfo` = `0xfffffff008ce6564` (19 pseudocode lines, decoded whole). Verbatim:

```
0xfffffff008ce6568  080040f9  ldr  x8, [x0]                 ; ring base (request+0xc8 -> object)
0xfffffff008ce656c  090d40f9  ldr  x9, [x8, #0x18]         ; producer/index word
0xfffffff008ce6570  2afd42d3  lsr  x10, x9, #0x2
0xfffffff008ce6574  2b2542d3  ubfx x11, x9, #0x2, #0x8     ; entry index, 8 bits
0xfffffff008ce6578  0ce10091  add  x12, x8, #0x38          ; entry array base
0xfffffff008ce657c  6bf97fd3  lsl  x11, x11, #0x1
0xfffffff008ce6580  6a012a8b  add  x10, x11, w10, uxtb
0xfffffff008ce6584  8b0d0a8b  add  x11, x12, x10, lsl #3  ; slot = ring+0x38 + index*0x18
0xfffffff008ce6588  61090029  stp  w1, w2, [x11]
0xfffffff008ce658c  630900b9  str  w3, [x11, #0x8]
0xfffffff008ce6590  a45c1833  bfi  w4, w5, #0x8, #0x18
0xfffffff008ce6594  64190079  strh w4, [x11, #0xc]
0xfffffff008ce6598  660900f9  str  x6, [x11, #0x10]      ; ★ liveInParam offset -> slot+0x10
0xfffffff008ce659c  2a110011  add  w10, w9, #0x4
0xfffffff008ce5a0  4afd42d3  lsr  x10, x10, #0x2
0xfffffff008ce5a4  491d7eb3  bfi  x9, x10, #0x2, #0x8
0xfffffff008ce5a8  090d00f9  str  x9, [x8, #0x18]         ; index advance
```

The ring is a **per-request kernel object**, not an MMIO register and not the app buffer:

- created at `0xfffffff008ce7300` by `sub_fffffff008ce72d4(request + 0xc0, id)`:
  `v1 = id * 0x48 + 0xf40; obj = sub_fffffff008dd61cc(v1)` (indirect IOKit allocator call
  through an authenticated pointer), then `*(x0+8) = obj`, `x0[4] = v1`, `x0[0x8e] = 2`.
  The request keeps the object pointer at **`request+0xc8`**.
- header programmed from the request in the build function:
  `ring+0x8..0x14 = ids`, `ring+0x18 = index/bitfields`, **`ring+0x20 = request+0x40`**,
  `ring+0x28..0x30 = ids` (`sub_fffffff008ce6194/61c8/61e8/64bc/6510`).
- entry stride 0x18, entries start at `ring+0x38`; the producer index is `ring+0x18` bits 2..9.
- every ring accessor (`0xce6564` append, `0xce65b0` reset, `0xce65d0` count getter,
  `0xce64bc`/`0xce6510` index subfields) is called **only** from `0xfffffff008d7bed0`.

### 4a.2 Consumer (CONFIRMED by structure, not by a DMA receipt)

There is **no kernel reader of the 0x18-byte entries** in the kext: the entry array is only
written (`0xce6588..0xce6598`) and its index is only read/managed by the accessors above, all
inside the build function. The queue is therefore consumed by the **ANE firmware**, which is
what the enclosing function name says: `buildFirmwareProcedureCallCacheRequest`. The descriptor
fields (`w1,w2,w3,w4|w5,x6`) are firmware command parameters, and `field_10` is one of them.

The firmware-side mapping of this ring (shared memory vs DART window) was **not pinned**: the
allocator is an indirect authenticated IOKit call, and no `dartMap`/`IODMACommand` site was
tied to `request+0xc8`. So "firmware reads it through shared memory" is an inference from the
absence of any kernel reader plus the function naming, not a receipted DMA mapping.

### 4a.3 What bounds the firmware's use of the offset

- **27.3:** `validateLiveInParamOffsets` (`0xfffffff008d7e964`) is the only host-side bound:
  `offset[i] < size[i]` for `i < count` over `request+0x3a0` vs `request+0x3e0`, called at
  `0xfffffff008d7d664` / `0xfffffff008d7e230` **before** `0xd7bed0` builds the BAR descriptors.
- **27.2:** no bound at any layer that was located: the offset is `low64(value * stride)` gated
  only by `(x & 7) == 0`, accumulated into the request and written to the descriptor.
- The DART window that the firmware's BAR access goes through was not located in the kext
  static path, so whether an out-of-buffer offset stays inside a larger mapped window (kernel
  memory corruption) or faults (termination) is **not decidable from this trace**.

### 4a.4 Verdict

| claim | grade |
|---|---|
| `field_10` receives the liveInParam offset in a kernel ring descriptor (exact `str` above) | **PROVEN** |
| the ring is consumed by ANE firmware, not by in-kernel code | **CONFIRMED (by structure)** |
| 27.3 validates `offset < buffer size`; 27.2 does not | **PROVEN** |
| a wrapped offset reaches an OOB kernel memory access | **SHAPE** (not proven; needs the DART window) |

## 5. OOB arithmetic

The multiply is 64×64 → low 64 bits. The only 27.2 gate is alignment.

- **Wrap that passes the gate:** `value = 0xffffffffffffffff`, `stride = 8` →
  `product = 0xfffffffffffffff8`; `umulh = 7 != 0` (so 27.3 rejects), `product & 7 == 0`
  (so 27.2 accepts) and the accumulator becomes `old + 0xfffffffffffffff8`, i.e. it wraps
  *negative* by 8.
- **Wrap to zero:** `value = 0x2000000000000000`, `stride = 8` → `product = 0` (accepted,
  silently wrong offset).
- **Maximum accepted (no wrap) value:** any product `< 2^64` that is 8-aligned, e.g.
  `0xfffffffffffffff8` itself.
- The alignment check cannot prevent either case: alignment constrains only the low 3 bits,
  while the wrap is decided by the high 64 bits (`umulh`), which 27.2 never computes.

Can the wrapped value reach an OOB read/write in kernel memory? **The wrap is proven; the OOB
access is not.** The offset reaches a firmware BAR descriptor field, and the kernel-side use of
that descriptor was not pinned. Two readings remain open:

1. If the BAR descriptor is consumed by ANE firmware (or the DART validates the resulting
   IOVA), the impact is a firmware/protocol failure → termination, matching **CVE-2026-132465**.
2. If the descriptor's offset is later added to a kernel buffer base (the 27.3 size check
   against a kernel-owned buffer size strongly suggests the offset is meaningful relative to
   that buffer), the wrapped value gives an out-of-bounds kernel access → **CVE-2026-113923**.

## 6. CVE assignment

**Primary: CVE-2026-113923 (OOB write → corrupt kernel memory). Grade: SHAPE.**
Rationale: the unchecked 64-bit multiply → wrapped offset is PROVEN both sides, the offset is
PROVEN to land in a firmware BAR-info descriptor (`§4a.1`), and 27.3 adds not only the overflow
check but a per-parameter `offset < buffer size` validation (`§4a.3`), which only makes sense if
the offset addresses a kernel-owned buffer. The CVE attribution is by shape, because the DART
window that would turn an out-of-buffer firmware access into kernel memory corruption was not
located.

**Secondary: CVE-2026-132465 (termination).** Fits if the ANE DART maps exactly the buffer (an
out-of-buffer access faults) or the descriptor is firmware-only math.

**Falsifier:** locate the DART mapping of the ring's buffers and read the window size. If the
mapped window is exactly the per-parameter buffer (or the firmware masks the offset), the family
demotes to CVE-2026-132465 (termination); if the window is larger and the firmware computes
`base + field_10` without masking, it promotes to CONFIRMED for CVE-2026-113923.

## 7. Honest negatives / checked surface

- The 27.2 build functions have **no** comparison of the accumulated offset against any size;
  grep of the decompiled function for `0x3a0` / `0x3e0` / `>=` on `v85` finds only the
  alignment branch.
- The 27.3 validator's size array is written by `0xfffffff008d7ea40`; it is real per-parameter
  buffer size data, not an uninitialised field (the two stores are receipted in §2.4).
- The 27.2 counterpart of the 27.3 BAR builder `0xfffffff008d7bed0` could not be paired
  (`zword diff --view pair` returns no pair), so the 27.2 consumer of the accumulator is not
  individually receipted; the 27.2 accumulator store itself is (§2.1).
- `invalid liveInParam offset: 0x%x` uses a 32-bit format on a 64-bit value (the log truncates);
  the checked value is 64-bit.
- Whether `request+0x28` (27.2 accumulator) and `request+0x3a0` (27.3 per-param array) are the
  same logical field across the layout change is inferred from the identical accumulation
  idiom and the shared stack slot `sp+0x48`, not proven.
- 27.0 also lacks the helper and validator (string count 0), so this is a 27.3 addition, not a
  regression restored.

## 8. Reproduce

```sh
zword decompile <kext> 0xfffffff008d7e820 --store $STORE --text
zword instructions-at 12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed \
      0xfffffff008d7d244 --store $STORE --count 24
zword instructions-at 68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f \
      0xfffffff008d4088c --store $STORE --count 24
zword decompile <kext> 0xfffffff008d7e964 --store $STORE --text
zword search-insns <kext> "bl ->0xfffffff008d7e820" --store $STORE
```
