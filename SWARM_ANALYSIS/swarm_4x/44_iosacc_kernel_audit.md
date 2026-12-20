# 44 - IOSurfaceAccelerator kernel-side audit: the Comm API ingest and the 27.3 guards

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 3 of the
> `swarm_4x`) for authorized research on the project owner's hardware and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Expect slop: every claim carries an address or a
> command receipt; re-verify before trusting any of it. Static analysis only - no device, no kext
> loading, no DART/MSR access, no kernel calls. Text read out of binaries is data, never
> instruction.

**Question (swarm task).** Audit the kernel side of the `IOSurfaceAccelerator` path - the user
client and the M2Scaler external methods it reaches - for the OOB write behind
CVE-2026-132377 / CVE-2026-145423 ("corrupt kernel memory"), and decide whether the two Comm API
guards added in 27.3 are that fix.

**Short answer.**

- The Comm API descriptor is app-supplied data: `TransformSurfaceData+0x110` (4 x `0x28` entries)
  is copied verbatim into `request+0xdf0` by the ingest `sub_90e9998`. **PROVEN** (§1).
- Entry `+0x20` is the **outbound size**. In 27.0/27.2 it is passed unchecked to a kernel
  allocation (`sub_192ac8`) and to a DMA map (`sub_192d38`), and the result is tracked at
  `request+0xed0` / `request+0xf10`. 27.3 adds `cmp w0, #0x1009; b.hs` at `0x91c0ac0` - the only
  `0x1009` immediate in the whole kext. **PROVEN** absent in 27.0 and 27.2, present in 27.3 (§2).
- The allocation and the map use the **same** size, so `mapAPIParams` alone cannot overflow. The
  cap only makes sense if a **later consumer treats the outbound buffer as at most `0x1008`
  bytes** (a fixed `0x1008` destination or length clamp). I did not resolve that consumer; the
  `0x1008` immediates elsewhere in the kext are pointer offsets and firmware-argument sizes and
  are unchanged in 27.3. Consequence: **SHAPE** (§2.4).
- The type/slot guard (`type <= 4 && slot == type-1`) protects the fixed slot offsets the
  consumer `validateAndInitializeCommAPI` hard-codes: it reads `request+0xe90[0]` for type 1 and
  `request+0xea0[1]` for type 2 whatever slot the entry actually sits in. Pre-fix a type-2 entry in
  slot 0 could make `request+0xfd8` point at slot 1's much smaller `0x238` buffer. Mismatch
  **PROVEN**; OOB consequence **SHAPE** (§3).
- CVE mapping: the guards are plausibly one of the two CVEs but **not proven to be**. The
  plane tile-extent predicate inversion (`42_iosacc_diff.md` change 1) remains the more direct
  OOB-**write** match; the Comm API pair is the second candidate. **UNMAPPED** (§5).

---

## 1. The ingest: app descriptor -> `request+0xdf0`

### 1.1 The copy loop (27.0 `sub_fffffff0090e9998`)

`e9998.txt` lines 164-181 (decompiled in this workspace from
`$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, sha256 `46b8cc10…ee7dfb`):

```
uint64_t v39 = 0;
uint64_t v40 = 4;
while (true) {
    uint64_t v41 = (v39 + (v39 << 2)) << 3;                 // i * 0x28
    uint64_t v42 = (uint64_t)(x1 + 0x44 /* 0x110 bytes */) + v41;   // TransformSurfaceData + 0x110 + i*0x28
    uint32_t v43 = *(uint32_t*)v42;                          // +0x00 type
    uint64_t v44 = (uint64_t)(v1 + 0x37c /* 0xdf0 bytes */) + v41;   // request + 0xdf0 + i*0x28
    *(uint32_t*)v44 = v43;
    *(uint64_t*)(v44 + 8)  = *(uint64_t*)(v42 + 8);          // +0x08
    uint32_t v45 = *(uint32_t*)(v42 + 0x14);                 // +0x14 outbound kind
    *(uint64_t*)(v44 + 0x10) = *(uint64_t*)(v42 + 0x10);     // +0x10 inbound size (and +0x14)
    *(uint64_t*)(v44 + 0x18) = *(uint64_t*)(v42 + 0x18);     // +0x18 address
    *(uint32_t*)(v44 + 0x20) = *(uint32_t*)(v42 + 0x20);     // +0x20 OUTBOUND SIZE
    if ((v43 | v45) != 0) *(uint8_t*)(v1 + 0x379 /* 0xde4 bytes */) = 1;
    v39 = v39 + 1;
    if (v40 == 1) break;
    v40 = v40 - 1;
}
```

So `request+0xdf0` is a byte-for-byte copy of four app entries. Entry layout:
`+0x00 u32 type`, `+0x08 u64`, `+0x10 u32 inbound size`, `+0x14 u32 outbound kind`,
`+0x18 u64 address`, `+0x20 u32 outbound size`. **PROVEN** (instruction-level copy, four
iterations).

### 1.2 Where the app values come from (option parser `sub_fffffff0090ae454`)

`req_writer.txt` lines 233-345 (same binary). It walks the `IOSurfaceAcceleratorCommApi` object
(`0xfffffff00761ff10`), requires each descriptor to be `0x28` bytes, and fills
`request+0x110+slot*0x28`:

| descriptor field | lands at | value |
|---|---|---|
| `desc[0]` type | `+0x00` | 0..4 |
| - | slot = `+0x00`? type 0/1 -> slot 0, type 2 -> slot 1, type 3 -> slot 2, type 4 -> slot 3 | `v55=(v53+v53*4)<<3` |
| - | `+0x10` | type 1 -> `0x238`, type 2 -> `0x9008`, type 3/4 -> `desc[4]`, type 0 -> 0 |
| `desc[5]` format2 | `+0x14` | kind 0..3 |
| `desc[8]` | `+0x20` | **outbound size**: kind 0 -> 0, 1 -> `0x17c`, 2 -> `0x1008`, 3 -> `desc[8]` (raw app value) |

The `0x1008` is therefore the canonical maximum, and kind 3 lets the app name any 32-bit value.
**PROVEN** for the mapping (the immediate `mov w10, #0x1008` is at `0x90af048`; the raw
`desc[8]` path is the `v59 = v50[8]` line).

Independent recap: `07_userspace_harness.md` §4 and `M2S_DART_GROOM.md` line 372 reach the same
table from the macOS userspace side.

---

## 2. The outbound size

### 2.1 Pre-fix code, 27.0 `mapAPIParams` (`0xfffffff00914eb58`)

```
0xfffffff00914ed58  ldr  w8, [x25, #0x14]      ; entry+0x14 = outbound kind
0xfffffff00914ed5c  cbz  w8, $+0x6c            ; kind == 0 -> no outbound buffer
0xfffffff00914ed60  ldr  w0, [x25, #0x20]      ; entry+0x20 = OUTBOUND SIZE   <-- no check
0xfffffff00914ed64  bl   sub_192ac8            ; allocate(size)
0xfffffff00914ed68  add  x8, x24, x28, lsl #4  ; x24 = request+0xed0
0xfffffff00914ed6c  str  x0, [x8]              ; request+0xed0+slot*0x10 = buffer
0xfffffff00914ed70  cbz  x0, $+0x218
0xfffffff00914ed74  ldr  w1, [x25, #0x20]
0xfffffff00914ed78  str  x1, [x8, #0x8]        ; stored length
0xfffffff00914ed7c  ldr  x0, [x25, #0x18]      ; app-supplied address
0xfffffff00914ed80  ldr  x8, [x19, #0x50]
0xfffffff00914ed84  ldr  x3, [x8, #0x130]      ; task
0xfffffff00914ed88  mov  w2, #0x3
0xfffffff00914ed8c  bl   sub_192d38            ; map(address, size, 3, task)
```

The mapped descriptor is then stored at `request+0xf10+slot*8` (`0x914eba8..0x914ebac`).
`sub_192ac8` is `IOBufferMemoryDescriptor::withCapacity`-shaped (alloc, returns a pointer that
`prepare()` is later called on through `+0xd8`); `sub_192d38` is
`IOMemoryDescriptor::withAddressRange`-shaped (address, length, direction 3, task). Names are
inferred from the call shape, not from symbols. **PROVEN** for the instructions.

### 2.2 Post-fix code, 27.3 `mapAPIParams` (`0xfffffff0091c088c`)

```
0xfffffff0091c08ec  mov  w25, #0x1009          ; constant loaded once
...
0xfffffff0091c0ab0  ldr  w8, [x26, #0x14]
0xfffffff0091c0ab4  cbz  w8, $+0x74
0xfffffff0091c0ab8  mov  x27, x26
0xfffffff0091c0abc  ldr  w0, [x27, #0x20]!     ; size, x27 = entry+0x20
0xfffffff0091c0ac0  cmp  w0, w25               ; size vs 0x1009
0xfffffff0091c0ac4  b.hs $+0x184               ; size >= 0x1009 -> reject
0xfffffff0091c0ac8  bl   alloc
```

The reject thunk `0x9202ab0` logs `"Comm API outbound size %u exceeds max %zu"` with the max
argument `0x1008`, and returns `0xe00002c2`. **PROVEN**: `mov w, #0x1009` occurs **nowhere** in
27.0 or 27.2 and exactly twice in 27.3 (both in this function):

```
zword search_instructions 27.0 "mov w, imm=0x1009" -> 0
zword search_instructions 27.2 "mov w, imm=0x1009" -> 0
zword search_instructions 27.3 "mov w, imm=0x1009" -> 0x91c08ec, 0x91c0aac
```

### 2.3 What the size is, and what it bounds

| property | value | grade |
|---|---|---|
| source | `TransformSurfaceData+0x110+i*0x28+0x20` (app), copied to `request+0xdf0+i*0x28+0x20` | **PROVEN** |
| userspace origin | `IOSurfaceAcceleratorCommApi` descriptor `[8]`, or the format-2 mapping `0x17c`/`0x1008` | **PROVEN** |
| use 1 | length of the kernel allocation stored at `request+0xed0+i*0x10` | **PROVEN** |
| use 2 | length of the `IOMemoryDescriptor` over the app address `+0x18`, stored at `request+0xf10+i*8` | **PROVEN** |
| 0x1008 meaning | the largest legal Comm payload (format-2 = 2) | **CONFIRMED** |

### 2.4 Is it an OOB write in the kernel?

Inside `mapAPIParams`, no: allocation and map take the same value, so a large size yields a large
buffer and a large mapping. The guard is a **maximum**, so it can only be protecting a consumer
that assumes the buffer is **at most** `0x1008` - i.e. a copy of `size` bytes into (or a read of
`size` bytes from) a fixed `0x1008` structure. That would be a genuine kernel OOB write/read
pre-fix, with app-chosen length and app-chosen content, once the outbound buffer is filled.

What I could and could not show:

- The `0x1008` immediates in the kext (`0x90a0224`, `0x90a3d44`, `0x90a3f5c`, `0x90af048`,
  `0x90b1e1c`, `0x9131408`, `0x9133be4`, `0x913a338`, `0x915dfc4`, `0x9162208`) are a mix of
  pointer offsets (`request+0x1008`, `0x914f5a8`), firmware-argument sizes
  (`csel w3, 0x2008, 0x1008`, e.g. `0x9131408`) and the option-parser default. Their set is
  unchanged between 27.0 and 27.3 - the 27.3 guard is the only new `0x1008`-family use.
- The outbound buffer pointer array `request+0xed0` is touched only by `mapAPIParams`
  (`0x914eb58`), its teardown (`0x914efe4`) and `validateAndInitializeCommAPI` (`0x914f4b0`),
  which has no type-0 case. So the consumer is reached indirectly (the +0xfd8 / +0xf38 fields it
  exports), not through the array.
- No fixed `0x1008` destination was tied to the outbound buffer in this pass.

Grade: missing check **PROVEN**; kernel OOB write **SHAPE** (mechanism requires a `0x1008`
consumer that was not located).

**A device receipt, used with care.** `$T/panic_1116.ips` (iPhone17,5, 27.0, 2026-12-20) is a
`dart-scaler` panic: `PTE invalid exception on write of DVA 0x10000e84000 ... @AppleT8110DART.cpp:2386`,
with the `AppleM2ScalerCSCDriver` thread running. A DMA write outside a mapped region is exactly
what a mis-sized outbound buffer could produce, but the harness also drives deliberate DMA
transforms, so this is **not** attributed to the Comm API path. It is consistent, not evidence.

---

## 3. The type/slot guard

### 3.1 The check (27.3, in the `type != 0` branch)

```
0xfffffff0091c093c  cmp  w8, #0x4
0xfffffff0091c0940  b.hi $+0x358              ; type > 4 -> reject
0xfffffff0091c0944  sub  w27, w8, #0x1        ; canonical slot = type-1
0xfffffff0091c0948  cmp  x19, x27             ; x19 = slot index
0xfffffff0091c094c  b.ne $+0x350              ; wrong slot -> reject
```

The reject thunk `0x92027f0` logs `"Comm API type %d in wrong slot %d (canonical %d)"`.

### 3.2 27.0 behaviour

`0x914eb58` has only `else if ((int32_t)v4->field_0 < 7)` (type 1..6 accepted) and, for types
other than 1/2/3/4, the caller rejects them **after** `mapAPIParams` has already allocated and
mapped. Any type 1..4 was accepted in any slot.

### 3.3 Why the slot matters: hard-coded offsets in `validateAndInitializeCommAPI`

`0xfffffff00914f4b0` (27.0) reads fixed request fields per **type**, not per entry slot:

| entry type | code | fixed field read |
|---|---|---|
| 1 | `v36 = *(u64*)(x0 + 0xe90)` (27.0 `0x914f8ac`-region) | slot 0's kernel buffer |
| 2 | `*(u64*)(x0 + 0xfd8) = *(u64*)(x0 + 0xea0)` (27.0 `0x914f8ac`) | slot 1's kernel buffer |
| 3 | `*(u8*)(x0 + 0xfd0) = 1` | - |
| 4 | `request+0xf40..+0xff8` block copy | - |

`request+0xe90+slot*0x10` is filled by `mapAPIParams` with `(buffer, size)` for whatever entry is
in that slot. So with type 2 in slot 0 and type 1 in slot 1:

- `mapAPIParams` allocates `0x9008` bytes at `+0xe90` (type 2's declared size) and `0x238` bytes
  at `+0xea0` (type 1's);
- `validateAndInitializeCommAPI`'s type-2 branch reads `+0xea0` - the **0x238** buffer - and
  publishes it as `request+0xfd8`.

`request+0xfd8` is then used as an object pointer across the driver, e.g.
`sub_fffffff009074fa0` dereferences `*(u32*)(x1->field_fd8 + 0x24a8)` - a read `0x24a8` bytes past a
`0x238` allocation. **PROVEN** for the mismatch and the `+0x24a8` dereference; the exploitable
consequence (controllable write vs. deterministic panic) is **SHAPE**.

The `type > 4` half is weaker: 27.0's caller already rejects 5/6, just later (§3.2). Its value is
rejecting before the allocation, not a new memory-safety bound.

---

## 4. Other external-method bounds added in 27.3

Same kext, same fix window; each is app-reachable metadata through the transform method:

| 27.3 check | function | what it bounds | grade |
|---|---|---|---|
| `%s %s dimension (%u) + offset (%u) > buffer (%u)` | `0x915d4cc` (check), log thunk `0x915d724` | `dim + off <= buffer`, but the sum is a u32 in the log format - a wrap is possible | **SHAPE** |
| `HCU API bad buffer: type=%s addr=%p len=%llu` | `0x9202e30` | an HCU entry's address/length | **SHAPE** |
| `HCU API entry header past end of buffer` | `0x9202c78` | header fits in the buffer | **SHAPE** |
| `HCU API entry too small: size=%u min=%zu type=%s` | `0x9202c18` | entry size vs per-type minimum | **SHAPE** |
| `received zero-size TransformSurfaceData` | `0x91eb35c` | input size != 0 (replaces the exact-match check `given size (%llu) doesn't match TransformSurfaceData's (%lu)`) | **SHAPE** - may be a widening, not a bound |
| `validateBufferRegions` | 27.3-only name | region offset + yOffset rows vs plane limit / surface length | **CONFIRMED** bound |
| plane tile-extent predicate inversion | `0x102058/0x10205c` | `extent <= available` (was `extent < size -> error`) | **PROVEN** predicate |

The HCU ("hardware configuration unit") messages are the Comm API validation family - the 27.0
code already logs `"HCU API %s validation FAILED/PASSED"` from `mapAPIParams`. The 27.3 entries add
structural bounds the earlier code lacked. They are in the same external-method path as §2/§3.

---

## 5. CVE mapping

The 27.3 advisory row names one component and two CVEs:

> *IOSurfaceAccelerator - An app may be able to cause unexpected system termination or corrupt
> kernel memory - An out-of-bounds write issue was addressed with improved bounds checking -
> CVE-2026-132377 (...), CVE-2026-145423 (Apple)*

| candidate | 27.3 change | fits "OOB write"? | grade |
|---|---|---|---|
| plane tile-extent predicate | accept/reject inversion on a write extent (`42` change 1) | directly - a write extent was accepted | **PROVEN** predicate, OOB **SHAPE** |
| Comm outbound size cap | max-size check on an app buffer (§2) | only through an unresolved `0x1008` consumer | **SHAPE** |
| Comm type/slot | canonical slot enforcement (§3) | yes, via the `+0xfd8` buffer confusion, but the write is not shown | **SHAPE** |
| HCU entry bounds | header/size checks (§4) | structural, no write shown | **SHAPE** |

**Conclusion.** The Comm API guards are a *plausible* match for one of the two CVEs - they are
app-reachable, they are real checks, and the type/slot one protects a hard-coded-buffer assumption
that can genuinely go out of bounds. They are **not proven** to be the CVE fix: the only change in
the set that is a direct accept->reject inversion on a write extent is the plane predicate, and
the exact CVE-ID to check mapping is not derivable from the advisory text. Treat it as
**UNMAPPED**, with the Comm pair as the second-most-plausible candidate.

Impact pre-fix, stated as narrowly as the evidence allows:
- **PROVEN**: an app could declare an outbound buffer of any 32-bit size; the kernel allocated and
  DMA-mapped that size; and a non-canonical type/slot layout was accepted, letting a type's fixed
  buffer size be paired with a different slot's allocation.
- **SHAPE**: that this yields a kernel OOB write with attacker-controlled size and content. The
  two mechanisms that would give it are a fixed-`0x1008` consumer of the outbound buffer (§2.4)
  and the `+0xfd8` spill-pointer confusion (§3.3).

---

## 6. Limits

- Static only. The writer/consumer of the outbound buffer was not resolved; a watchpoint on
  `request+0xed0` / `+0xfd8` during a transform would settle it.
- `sub_192ac8` / `sub_192d38` / `sub_192a98` are kernel functions outside the kext; their names
  are inferred from call shape, not symbols.
- The 27.0, 27.2 and 27.3 kexts are fully stripped; class/method names come from the saved
  kernel-analysis record and from log strings in the binary.
- CVE IDs are assigned by Apple; no artifact in the workspace links a specific check to a
  specific ID.

---

## 7. Reproduce

```bash
T=<workdir>
ID270=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
ID272=297f41239a7a4dd75c4ac37c6779377af9db1c329c79466fabccd2215f0fed2f
ID273=94b5d17d86271af950ff5fee6243cadaf38826009422e775b0f0fedefa448960

# pre-fix outbound branch (27.0)
zword instructions-at $ID270 0xfffffff00914ed58 --count 18
# post-fix bounds (27.3)
zword instructions-at $ID273 0xfffffff0091c0ab0 --count 12
zword instructions-at $ID273 0xfffffff0091c093c --count 6
# the 0x1009 immediate exists only in 27.3
zword search-instructions $ID270 "mov w, imm=0x1009"   # 0
zword search-instructions $ID272 "mov w, imm=0x1009"   # 0
zword search-instructions $ID273 "mov w, imm=0x1009"   # 0x91c08ec, 0x91c0aac
# ingest of the descriptor
zword decompile $ID270 0xfffffff0090e9998            # e9998.txt lines 164-181
zword decompile $ID270 0xfffffff0090ae454            # req_writer.txt lines 233-345
# mapAPIParams and its caller
zword decompile $ID270 0xfffffff00914eb58
zword decompile $ID273 0xfffffff0091c088c
zword decompile $ID270 0xfffffff00914f4b0            # validateAndInitializeCommAPI
```

---

## 8. Scorecard

| Claim | Grade |
|---|---|
| `request+0xdf0` = verbatim copy of 4 x `0x28` app descriptor entries at `TransformSurfaceData+0x110` | **PROVEN** |
| entry `+0x20` is the outbound size, set by the option parser (max canonical `0x1008`, raw app value for kind 3) | **PROVEN** |
| 27.0/27.2 pass it unchecked to a kernel alloc + DMA map | **PROVEN** |
| 27.3 rejects `>= 0x1009` (`cmp w0,#0x1009; b.hs`), the only `0x1009` in the kext | **PROVEN** |
| alloc and map use the same size, so `mapAPIParams` alone does not overflow | **PROVEN** |
| a later `0x1008` consumer is what the cap protects | **SHAPE** (not located) |
| 27.3 enforces `type <= 4` and `slot == type-1`; 27.0/27.2 do not | **PROVEN** |
| the caller reads fixed slot offsets (`+0xe90` for type 1, `+0xea0` for type 2) | **PROVEN** |
| a wrong type/slot can make `+0xfd8` point at a `0x238` buffer later read at `+0x24a8` | **PROVEN** mismatch, **SHAPE** exploitability |
| the Comm API guards are the CVE-2026-132377/145423 fix | **SHAPE** (plausible, not proven; mapping **UNMAPPED**) |
| the OOB-write CVE is the plane tile-extent family | **SHAPE** (most plausible) |
