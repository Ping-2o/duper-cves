# PLANE_ID_FAMILY.md — the `plane id` range check in AppleH16ANEInterface, iOS 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim instruction or pseudocode). Re-verify before trusting. Nothing here is a weapon.
>
> Companion to `FINDINGS.md` in this folder (family F2, previously UNMAPPED because the compare
> had no receipt). This document supplies that receipt and traces the value.

Advisory: [iOS 27.3 security content, 150141](https://support.apple.com/en-us/150141).
Window: **27.2 RC (24B115) → 27.3 RC (24C65)**, iPhone17,5.

## 0. Binaries

| side | artifact | binary_id |
|---|---|---|
| 27.2 | `…/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| 27.0 (cross-check) | `…/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` |

Tool: zword 0.2.2, own store (`<home>/.zword-ane-plane`).

## 1. The check and the both-side receipt

**Function:** `ZinRtDeserializeUtil::HandleOperationCommand(const ZinComputeProgramRT *const,
RtProcedureGraphNode *, RtOperationDescription *, ZinRtDeserializeUtil::ZinRtCommandIterator &)`
(name from the `__func__` string at `0xfffffff007457b0c`).

| side | function start | extent (next start) |
|---|---|---|
| 27.3 | `0xfffffff008cd4ed0` | `0xfffffff008cd623c` |
| 27.2 | `0xfffffff008d0713c` | (pair of the same function) |

**What the check is (27.3):** in the `command == 0x581` handler, the 64-bit command word `x23`
is tested with `lsr x8, x23, #0x22; cbnz x8` before the payload is stored. Bits 34–63 must be
zero, i.e. the payload is admitted only as a **2-bit value (0–3)**. On failure the function logs
`"%s: plane id %u out of range"` and returns 2.

### 1a. 27.3 instructions (verbatim, `zword instructions-at`)

```
0xfffffff008cd52d0  ff061671  cmp  w23, #0x581
0xfffffff008cd52d4  600a0054  b.eq 0xfffffff008cd5420
...
0xfffffff008cd5420  e8fe62d3  lsr  x8, x23, #0x22
0xfffffff008cd5424  c86d00b5  cbnz x8, 0xfffffff008cd61dc      ; -> log + return 2
0xfffffff008cd5428  734e0034  cbz  w19, 0xfffffff008cd5df4     ; the v32[4] path
0xfffffff008cd542c  568700b9  str  w22, [x26, #0x84]          ; x2[0x21] = payload
0xfffffff008cd5430  dc020014  b    0xfffffff008cd5fa0
```

The reject block (reached only from `cbnz`; instruction text verbatim, bytes omitted where
not captured):

```
0xfffffff008cd61dc  adrp x8, 0xfffffff007457000
0xfffffff008cd61e0  add  x8, x8, #0xb0c          ; __func__ string
0xfffffff008cd61e4  stp  x8, x22, [sp]
0xfffffff008cd61e8  adrp x0, 0xfffffff00744d000
0xfffffff008cd61ec  add  x0, x0, #0x7c0
0xfffffff008cd61f0  adrp x1, 0xfffffff00802d000
0xfffffff008cd61f4  ldr  x1, [x1, #0x9b8]
0xfffffff008cd61f8  adrp x3, 0xfffffff007477000
0xfffffff008cd61fc  add  x3, x3, #0x97a          ; "%s: plane id %u out of range"
0xfffffff008cd6200  mov  w2, #0x10
0xfffffff008cd6204  bl   0xfffffff008dd6c2c     ; log call
0xfffffff008cd6208  b    0xfffffff008cd604c     ; return 2
```

The decisive facts are the `lsr x8, x23, #0x22` / `cbnz x8` pair and the string argument
`0xfffffff00747797a` loaded at `0xfffffff008cd61fc`.

### 1b. 27.2 instructions (the store, unchecked)

```
0xfffffff008d0753c  ff061671  cmp  w23, #0x581
0xfffffff008d07540  600a0054  b.eq 0xfffffff008d0768c
...
0xfffffff008d0768c  533a0034  cbz  w19, 0xfffffff008d07dd4     ; the v32[4] path
0xfffffff008d07690  568700b9  str  w22, [x26, #0x84]          ; x2[0x21] = payload
0xfffffff008d07694  dc020014  b    0xfffffff008d08204
```

There is **no** `lsr #0x22` and no compare anywhere in the 0x581 handler of 27.2.

### 1c. The second store target, both sides

The `v32[4]` path is `*(uint32_t *)(x2 + 0x48)` indexed by 4 (byte offset 0x10):

```
27.3                                        27.2
0xfffffff008cd5df4  cbz  x28, ...            0xfffffff008d07dd4  cbz  x28, ...
0xfffffff008cd5df8  mov  x0, x26             0xfffffff008d07dd8  mov  x0, x26
0xfffffff008cd5dfc  bl   0xfffffff008cca500 0xfffffff008d07ddc  bl   0xfffffff008cfc8b8
0xfffffff008cd5e00  cmp  w0, #0x1           0xfffffff008d07de0  cmp  w0, #0x1
0xfffffff008cd5e04  b.eq 0xfffffff008cd5e18 0xfffffff008d07de4  b.eq 0xfffffff008d07df8
0xfffffff008cd5e08  mov  x0, x26             0xfffffff008d07de8  mov  x0, x26
0xfffffff008cd5e0c  bl   0xfffffff008cca500 0xfffffff008d07dec  bl   0xfffffff008cfc8b8
0xfffffff008cd5e10  cmp  w0, #0x9           0xfffffff008d07df0  cmp  w0, #0x9
0xfffffff008cd5e14  b.ne 0xfffffff008cd6020 0xfffffff008d07df4  b.ne 0xfffffff008d08284
0xfffffff008cd5e18  ldr  x8, [x26, #0x48]   0xfffffff008d07df8  ldr  x8, [x26, #0x48]
...
0xfffffff008cd5e84  161100b9  str w22, [x8, #0x10]   0xfffffff008d080e8  161100b9  str w22, [x8, #0x10]
```

In 27.3 the single `lsr/cbnz` at `0xfffffff008cd5420` dominates **both** stores: the
`cbz w19` branch to `0xfffffff008cd5df4` is taken only after the check passes.

### 1d. Presence cross-check

`strings -a | grep -c 'plane id %u out of range'`:

| 24A435 (27.0) | 24B115 (27.2) | 24C65 (27.3) |
|---|---|---|
| 0 | 0 | 1 |

So the check is new in 27.3, not a 27.0-era check that 27.2 happened to drop.

## 2. Where `cmd` comes from and how many bits are attacker-controlled

`x23` (decompiler `v19`) is the 64-bit command word returned by
`ZinRtCommandIterator::NextValue()` (`sub_fffffff008cd276c`). Its decompilation (27.3):

```c
uint32_t v2 = <decode>(*(uint32_t*)(x0->field_0), ...);   // low 32-bit word
uint32_t v4 = x0->field_10 + 1;
uint64_t v6 = *(uint32_t*)(x0->field_0 + (v4 << 2));      // next 32-bit word
x0->field_10 = v4;
return v3 | (v6 << 0x20);                                 // (payload << 32) | opcode
```

- `x0->field_0` = base of the serialized command stream, `x0->field_8` = its length,
  `x0->field_10` = cursor. The caller `0xfffffff008cd1998` walks that stream:
  `for (v2 = 3; v1 > v2; v2 += <advance>) HandleOperationCommand(x0, x1, x3, &iter)`.
- The stream is the **app-supplied ANE program image** (`ZinComputeProgramRT`), i.e. the
  serialized program the app submits through the ANE user client / CoreML. It is parsed in
  kernel context by this kext.
- Word layout: **low 32 bits = opcode** (`0x581` here), **high 32 bits = payload**.
  The payload is `v6 << 32`, i.e. the *next* 32-bit word of the stream, fully attacker-chosen.
- Pre-fix: **32 payload bits** reach the store. Post-fix: the `>> 0x22` test leaves only
  **bits 32–33 (2 bits, 0–3)**. Bits 34–63 are rejected.

## 3. Consumer trace

The plane id is written to two fields:

- `RtOperationDescription + 0x84` (`x2[0x21]`)
- `*(RtOperationDescription + 0x48) + 0x10` (index 4 of a sub-object)

To find readers, every `ldr reg, mem:disp=0x84` in the 27.3 kext was enumerated with
`zword search-insns` (32 hits: 30 heap, 2 stack, across 27 functions). Each hit's base register
and following use were disassembled. Results:

1. **Same-struct reader (strongest identity match): `0xfffffff008c68b50`.** It is the only
   function in the kext that reads the full co-access set of offsets the deserializer writes to
   the operation description `{+0x38, +0x48, +0x80, +0x84, +0x98}` (all five intersections
   non-empty; every other function reads at most one of them together with +0x84). At the
   plane-id site:
   ```
   0xfffffff008c69040  ldr x8, [x21, #0x18]     ; operation description
   0xfffffff008c69044  ldr w9, [x8, #0x84]      ; plane id
   0xfffffff008c69048  str w9, [x22, #0x4c]     ; copy into a request/descriptor object
   ```
   This is a **forward**, not an index: the value is copied into another descriptor at
   `+0x4c`. No array, no shift, no pointer arithmetic on it in this function.

2. **`[x0 + 0x1b8] + 0x84` readers (20+ sites).** These are not plane-id consumers: the value
   there is range-dispatched as a type enum (compared against `0x9f/0x5f`, `0xc0..0xd2`,
   `0x30..0x3e`, `0x100/0x110`, `0xa0`) and every jump-table use I read is preceded by an
   explicit unsigned range guard, e.g.:
   ```
   0xfffffff008cfab5c  sub  w9, w9, #0x30
   0xfffffff008cfab60  ror  w16, w9, #0x4
   0xfffffff008cfab64  cmp  w16, #0xe
   0xfffffff008cfab68  b.hi 0xfffffff008cfb41c          ; bounded before the table
   0xfffffff008cfab7c  ldrsw x16, [x17, x16, lsl #2]
   ```
   The same guarded shape repeats at `0xcfb868`, `0xcfd9f0`, `0xcfef2c`, `0xcfa18c`,
   `0xcfd134`. Their base object is `[x0+0x1b8]`, which does **not** carry the deserializer's
   field set (`+0x88`, `+0x8c`, `+0x90`, `+0x209` are read there but are never written by
   `HandleOperationCommand`), so it is a different structure.

3. **Second store target `*(x2+0x48)+0x10`.** Intersecting the function sets that touch
   `mem:disp=0x48` (16 functions) and `mem:disp=0x10` (21 functions) leaves two functions
   (`0xfffffff008c62ab8`, `0xfffffff008c63d08`); in both the two accesses use unrelated base
   registers (`[x23,#0x48]` vs `[x22,#0x10]`, and `[sp,#0x48]` vs `[x23,#0x10]`). No proven
   indexer of this field was found.

**Result of the trace: no consumer in AppleH16ANEInterface was proven to use the plane id as an
array index, offset or size without a bound.** The value is forwarded into descriptor objects.
This is an honest negative, not a claim that no such consumer exists: the kext has 1,096
changed + 1,358 added functions between the builds, the reference index is partial
(`function_index_partial`), and the field may be re-read through a pointer alias the census
cannot follow.

## 4. OOB access

**Not established.** What is established on the pre-fix side:

- A 32-bit attacker value enters a field that the 27.3 code treats as a 2-bit quantity.
- The two-field store is followed (in the same-struct reader) by a copy to `+0x4c`, and the
  type-dispatch readers of a neighbouring structure all bound their table indices.
- A 2-bit width is strong circumstantial evidence for a 4-entry downstream table, but no such
  table indexed by this value was located.

If a later consumer is found that does `plane_table[plane_id]` (or `base + plane_id * stride`)
on the pre-fix value, the OOB is: index range `0 .. 0xffffffff` (2-bit after the fix), element
size and read/write destination taken from that consumer. Nothing in this document claims that.

## 5. CVE assignment

| CVE | fit | grade |
|---|---|---|
| **CVE-2026-132465** (OOB write, termination) | The check is a rejection (`return 2`). The pre-fix 32-bit value reaches type-dispatch code; the conservative impact is a crash/termination. | **SHAPE** (fix: PROVEN; CVE fit: SHAPE) |
| **CVE-2026-113923** (OOB write, corrupt kernel memory) | Only if a consumer indexes/offsets with the value. Not proven (§3, §4). | **UNMAPPED** for now |

Falsifier: pin a consumer that uses `[x+0x84]` or `[*(x+0x48)+0x10]` as an index/offset without a
bound on 27.2. If one exists, CVE-2026-113923 becomes the fit and the family rises to
CONFIRMED (fix proven, CVE by shape); if the value is only forwarded to firmware, CVE-2026-132465
stays the ceiling and the check is range-validation hardening.

## 6. Craft recipe (oracle, hypothesis)

Submit an ANE program whose serialized command stream contains opcode `0x581` with a payload
word ≥ 4 (e.g. `0x00000004`) where 27.3 expects a plane id:

- 27.3: program load is rejected with `%s: plane id %u out of range` and status 2.
- 27.2: the payload is accepted and stored into `RtOperationDescription+0x84` and
  `[+0x48]+0x10`; the observable difference (crash, wrong buffer/plane selection, or a silent
  success) depends on the unproven consumer.

No PoC was built. The program blob is app-supplied, so the oracle needs no privilege beyond the
normal ANE user client.

## 7. Honest negatives / checked surface

- `plane id %u out of range` is absent in 27.0 and 27.2 (`strings -a`, count 0/0/1).
- No other new plane-index bound string exists in 27.3; the new multi-plane strings
  (`Shared chaining resource cannot be multi-planar. PlaneCount: %u`, tile-region checks) belong
  to the F1 family, not this one.
- The `> 3` bounds found in `0xfffffff008c77aa4` / `0xfffffff008dcd1b4` are on the global
  `g_fffffff00b946f20` (an ANE-instance index), not the plane id.
- The `__DATA_CONST.__assert` table was not decoded; this family is a runtime `if`, not an
  assert, so the receipt does not depend on it.
- The 27.2 function is the pair of the 27.3 one; its pseudocode diff is dominated by string
  address churn, which is why the earlier FINDINGS left F2 UNMAPPED. The instruction-level
  receipt in §1 does not depend on the decompiler.

## 8. Reproduce

```sh
zword analyze <kext> --address 0xfffffff008cd4ed0 --store $STORE     # 27.3
zword instructions-at 12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed \
      0xfffffff008cd52d0 --store $STORE --count 16
zword instructions-at 68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f \
      0xfffffff008d0753c --store $STORE --count 16
zword find-string <kext> 'plane id %u out of range' --store $STORE
zword search-insns <kext> 'ldr reg, mem:disp=0x84' --store $STORE
```
