# ANE_USERSPACE_TRACE.md — U1 follow-through: descriptor fields → RtContext dispatch → kernel consumer

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim
> below cites a checkable artifact (image, vmaddr, instruction or pseudocode). Re-verify before
> trusting any of it.
>
> Parent: `ANE_USERSPACE.md` (same directory). This file finishes the strongest kernel
> read/write lead it left open (U1) with the dispatch-table receipt that was missing there.

Grades (project convention): **PROVEN** = both-side instruction/pseudocode decisive for the
defect *and* the impact · **CONFIRMED** = fix site proven, semantics verified at data level ·
**SHAPE** = fix proven, impact inferred by shape · **UNMAPPED** = not resolvable with the index.

---

## 0. Verdict (short)

| question | answer | grade |
|---|---|---|
| 27.2 wraps, 27.3 rejects, in **both** the userspace and the kernel copy | yes | **PROVEN** |
| Which descriptor fields the U1 lambdas compute | `RtBinaryExpressionOperationDescription`: expression type `+0x2c`, op kind/size class `+0x30`, operand keys `+0x38`/`+0x48`, `std::function` `+0x58`; result is a local passed to `RtContext` slot `+0x20` | **PROVEN** |
| Which kernel selector carries the program to the in-kernel deserializer | `H11ANEInUserClient` Table B **selector 2** (`structIn 0x20`, program create/prepare shape) | **CONFIRMED** (handler); userspace-side selector constant **UNMAPPED** |
| Is the wrapped value used as a `kalloc` size / `memcpy` length / mapping offset / loop bound | **not proven**. The `RtContext` dispatch table is now located and its `+0x20` entry resolves into the Zin RT graph walker; the third argument is written into an output structure field-wise, and the walker's table insertions are bounds-trapped | **SHAPE** for the chain, **no OOB** |
| Did 27.3 add the same check on the kernel side (i.e. not userspace-only) | **yes** — 27.0 and 27.2 kexts have 0 overflow strings, 27.3 has 4 | **PROVEN** |
| CVE fit | 113923 stays SHAPE; 132465 (termination) is the defensible floor | **SHAPE** |

**OOB primitive: no.** Nothing in this pass shows the U1 value becoming an allocation size, a
copy length, a mapping offset or a loop bound. The overflow fix is real and duplicated across
the stack, but on these receipts the impact is a rejection/termination, not a kernel write.

---

## 1. Inputs

| | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| build | `24A435` | `24B115` | `24C65` |
| kernelcache | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` | `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` |
| `AppleH16ANEInterface` | `<workdir>/ane/24A435/…` | `<workdir>/ane/24B115/…` | `<workdir>/ane/24C65/…` |
| ANEServices (userspace) | – | `<workdir>/ane_userspace/272/ANEServices` (SHA-256 `4c0fdd7d…`) | `<workdir>/ane_userspace/273/ANEServices` (SHA-256 `e99133f0…`) |

Kexts were extracted with `ipsw kernel extract <kc> com.apple.driver.AppleH16ANEInterface`.
Tooling: zword 0.2.2 MCP and CLI. Kernel addresses are vmaddr in the extracted kext; userspace
addresses are the dyld-cache vmaddrs preserved in the extracted Mach-O.

Pointer decode used throughout: a kext data word `raw` with the arm64e auth bit set encodes
`target = 0xfffffff007000000 + (raw & 0xffffffff)`, `diversity = (raw >> 32) & 0xffff`,
`addrDiv = (raw >> 48) & 1`, `key = (raw >> 49) & 3`. Verified against a table entry that
resolves to a function zword decompiles independently (prior work, same repo: `ANE_KERNEL_CALL.md`
§1: `0x8050bcad01cb8a8c → 0xfffffff008cb8a8c`).

---

## 2. U1 descriptor fields and attacker-controlled inputs

### 2.1 The four lambdas (both sides)

`std::function<ZinComputeProgramStatus(uint64_t, uint64_t, uint64_t&)>` targets built by
`CreateExpressionOperation(RtExpressionType)`. 27.2 wraps; 27.3 checks.

| op | 27.2 (ANEServices) | 27.3 (ANEServices) | 27.2 body | 27.3 body |
|---|---|---|---|---|
| Add | `0x253c98fec` | `0x257f41208` | `*x3 = *x1 + *x2; return 0;` | `if (sum >= a) ok; else return 3` + "Addition overflow" |
| Subtract | `0x253c99308` | `0x257f4156c` | `*x3 = *x1 - *x2; return 0;` | `if (a >= b) ok; else return 3` |
| Multiply | `0x253c99414` | `0x257f416c0` | `*x3 = *x2 * *x1; return 0;` | `__multiply_high_64(a,b)==0` else return 3 |
| AddImmediate | `0x253c98ee0` | `0x257f4109c` | `*x3 = imm + *x1; return 0;` | signed-overflow check else return 3 |

27.3 userspace Multiply, re-decompiled in this pass at `0x257f416c0`:

```c
uint64_t _ZNSt3__110__function6__funcIZ23CreateMultiplyOperationvE3__0F23ZinComputeProgramStatusyyRyEEclEOyS7_S4_(uint64_t x0, uint64_t *x1, uint64_t *x2, uint64_t *x3) {
    uint64_t v1 = *x1;
    uint64_t v2 = *x2;
    *x3 = v1 * v2;
    if (__multiply_high_64(v1, v2) == 0) return 0;
    if ((uint32_t)sub_25809cef0(g_2681f7228, 0x10) != 0) ..._cold_1(v1, v2);
    return 3;
}
```

Kernel copy (same code, same fix):

| item | 27.2 (`24B115`) | 27.3 (`24C65`) |
|---|---|---|
| Multiply lambda | `0xfffffff008cfed90` | `0xfffffff008cccad4` |
| Add lambda | `0xfffffff008cfec00` | `0xfffffff008ccc8ac` |
| Add-immediate lambda | `0xfffffff008cfe91c` | `0xfffffff008ccc564` |

27.2 kernel Multiply (`0xfffffff008cfed90`, re-decompiled):

```c
uint64_t sub_fffffff008cfed90(uint64_t x0, uint64_t *x1, uint64_t *x2, uint64_t *x3) {
    *x3 = *x2 * *x1;
    return 0;
}
```

27.3 kernel Multiply (`0xfffffff008cccad4`, re-decompiled):

```c
uint64_t sub_fffffff008cccad4(uint64_t x0, uint64_t *x1, uint64_t *x2, uint64_t *x3) {
    uint64_t v1 = *x1, v2 = *x2;
    *x3 = v1 * v2;
    if (__multiply_high_64(v1, v2) == 0) return 0;
    sub_fffffff008dd6c2c(&g_fffffff00744d7c0, g_fffffff00802d9b8, 0x10, &g_fffffff00747689d); // "Multiplication overflow: 0x%llx * 0x%llx"
    return 3;
}
```

### 2.2 Where the fields live

`VisitBinaryExpressionOp(RtContext*, RtBinaryExpressionOperationDescription const*)` in
ANEServices 27.2 (`0x253c906e0`, re-decompiled):

```c
uint64_t VisitBinaryExpressionOp(uint64_t *x0, uint64_t *x1) {      // x0 = RtContext, x1 = desc
    VisitAnyOp(x0, x1[7]);                                           // operand 1  (desc+0x38)
    VisitAnyOp(x0, x1[9]);                                           // operand 2  (desc+0x48)
    v5 = ctx_slot_0x18(x0, x1[7]);                                   // get value of operand 1
    v8 = ctx_slot_0x18(x0, x1[9]);                                   // get value of operand 2
    local_38 = 0;
    if (std::function<Status(uint64_t,uint64_t,uint64_t&)>::operator()(
            x1 + 0xb /* desc+0x58 */, v5, v8, &local_38) == 0) {     // <-- the U1 lambdas
        ctx_slot_0x20(x0, x1, local_38.field_0);                     // <-- consume result
        return 0;
    }
    return 5;
}
```

Descriptor slots (both builds): `+0x2c` = `RtExpressionType` (written by `Clone` as `x0[0xb]`),
`+0x30` = op kind/size class (read by `RtGraphGetExpressionOpSizeInTable`), `+0x38` and `+0x48`
= the two operand keys, `+0x58` = the `std::function`.

`CreateExpressionOperation` (ANEServices 27.3 `0x257f3b1dc`, re-decompiled) confirms the
construction: it allocates 0x50/0x70/0x78/0x80-byte descriptors, installs the per-type vtable
(e.g. `0x26e0ac278` for the binary-expression case, `0x26e0ac158`, `0x26e0ac1e8`,
`0x26e0ac2d8`), packs the type and size class into a 64-bit word (`0x9`, `0x1000000009`,
`0xc00000009`, `0xd00000009`, `0xf00000009`) and swaps a `__value_func` into descriptor
`+0x58` (`_ZNSt3__110__function12__value_funcIF23ZinComputeProgramStatusyRyEE4swap…`).

### 2.3 Attacker-controlled inputs

The operands and the expression type are program-image words parsed by
`ZinRtDeserializeUtil::HandleOperationCommand` from the `ZinComputeProgram` buffer, i.e. the
compiled ANE program the app causes to be submitted. They are not model-plist values and not
device properties. The wrapped value is written through the `uint64_t&` out-reference and
handed to the `RtContext` slot `+0x20` callback.

---

## 3. RtContext and its dispatch table (the new receipt)

### 3.1 Layout

`RtContext` is a polymorphic subobject at **+0x60** of a parent object that is reachable from
the ANE program object at **+0x4250**:

* `sub_fffffff008d4f6b0` (27.2 program setup): `ldr x21, [x25, #0x4250]` at
  `0xfffffff008d4f704`; `ldr x1, [x19, #0x4250]` at `0xfffffff008d53518`.
* `sub_fffffff008d608c4` (`getRTGraphInferenceHandle`, 27.2) allocates the parent, then:
  `v19[0xc] = __aarch64_pointer_auth_da_sign__x16(x16=0xfffffff008004a40, x17=(v19 + 0x60) | 0xa8c8000000000000)`
  — i.e. the word at parent+0x60 is a PAC-signed pointer to `0xfffffff008004a40`.
* `ZinComputeProgramEvalExpressionNode` (`0xfffffff008d60ce8`, 27.2) calls the dispatcher at
  `0xfffffff008d612fc` with `ldr x8,[x19,#0x10]; add x0, x8, #0x60` — the same +0x60 subobject.

The dispatcher authenticates exactly that pointer with discriminator `0xa8c8`:
`sub_fffffff008cf92d4` does `autda x16=*x0, x17=(x0)|0xa8c8`. So the subobject at +0x60 is the
object whose table the dispatcher indexes. **Grade: CONFIRMED** for the object identity;
**SHAPE** for the parent-at-`program+0x4250` linkage (the parent is stored/consumed through
out-parameters, no direct store to `+0x4250` was found).

### 3.2 The dispatch table

`0xffffffff008004a40` (__DATA_CONST) holds signed entries (raw words, 27.2):

```
0xfffffff008004a40  0x80115a8301d64aa8   slot 0x00 -> 0xfffffff008d64aa8
0xfffffff008004a48  0x80114b4d01d64b58   slot 0x08 -> 0xfffffff008d64b58
0xfffffff008004a50  0x8011b27401d64b9c   slot 0x10 -> 0xfffffff008d64b9c   diversity 0xb274
0xfffffff008004a58  0x80119ecc01d64bd4   slot 0x18 -> 0xfffffff008d64bd4   diversity 0x9ecc
0xfffffff008004a60  0x80217ae101d64c0c   slot 0x20 -> 0xfffffff008d64c0c   diversity 0x7ae1
```

The three diversities `0xb274`, `0x9ecc`, `0x7ae1` are exactly the ones the dispatcher uses to
authenticate slots `+0x10`, `+0x18` and `+0x20` (`autia` with key IA, addrDiv 1). This ties the
table to the call sites at instruction level. **Grade: CONFIRMED.**

The same three-slot signature appears in **three** tables per build, i.e. three `RtContext`
instantiations:

| | 27.2 (`24B115`) | 27.3 (`24C65`) |
|---|---|---|
| table 1 | `0xfffffff008004628` (`+0x20`→`0xfffffff008d5102c`) | `0xfffffff00801aa40` (`+0x20`→`0xfffffff008d8fc40`) |
| table 2 | `0xfffffff008004958` (`+0x20`→`0xfffffff008d5b370`) | `0xfffffff00801ad88` (`+0x20`→`0xfffffff008d9ad30`) |
| table 3 | `0xfffffff008004a40` (`+0x20`→`0xfffffff008d64c0c`) | `0xfffffff00801ae80` (`+0x20`→`0xfffffff008da4dcc`) |

The dispatch mechanism is unchanged between builds; only the code moved.

### 3.3 What slot +0x20 does with the value

For table 3 the `+0x20` entry is `0xfffffff008d64c0c`, a continuation inside the Zin RT graph
walker whose first real entry is `0xfffffff008d640b0` (prologue `pacibsp`, saves x19–x28,
`sub sp, sp, #0x250`). Disassembly of the 640 instructions after `0xfffffff008d64c0c`
(`instructions_at`) shows exactly one use of the third argument:

```
0xfffffff008d65550  mov x20, x2
0xfffffff008d65554  mov x21, x1
0xfffffff008d65558  mov x19, x0
0xfffffff008d65560  mov x0, x21
0xfffffff008d65564  bl  $-0x138
0xfffffff008d65568  stp xzr, xzr, [x20, #0x8]
0xfffffff008d65570  str xzr, [x20]
0xfffffff008d65570  ldr x12, [x21, #0x8]
0xfffffff008d65590  str w11, [x20, #0x14]
0xfffffff008d65598  str w10, [x20, #0x1c]
0xfffffff008d6559c  str w10, [x20, #0x4c]
0xfffffff008d655c0  str w11, [x20, #0x10]
```

The third argument is treated as an **output-structure pointer**: it is zeroed and then filled
field by field from the input description (`x21`). It is not used as a size, an index or a
length in this window. The surrounding walker code performs vector/table indexing with
explicit guards (`cmp …; b.hs __trap()`, e.g. `0xfffffff008d64be0`, `0xfffffff008d64c44`,
`0xfffffff008d64c84`), i.e. index arithmetic is bounds-trapped on this path.

**Grade: CONFIRMED** that the value reaches this continuation as a pointer argument;
**no OOB consumer found.**

### 3.4 Honest limit

The three tables share slot signatures, so table 3 is not proven to be the one used by the
expression dispatcher on every path (table 1's `+0x20` lies in the program-setup function
`0xfffffff008d4f6b0`). What is proven is that all three entries are continuations of the same
walker family, and none of the three uses the value as an allocation size or copy length.

---

## 4. Submission path

### 4.1 Kernel side

`ANE_KERNEL_CALL.md` (same repo) maps the external-method surface of
`AppleH16ANEInterface`:

* `H11ANEInUserClient` dispatch table `0xfffffff007ff0148`, count `0x10`.
* **selector 2** (`0xfffffff008cb8ccc`, `structIn 0x20`) is the program create/prepare
  handler: it allocates a `0xa630`-byte object, populates it through PAC'd vtable calls, then
  calls `0xfffffff008cb5c44` and `0xfffffff008d5fb98`.
* The in-kernel Zin deserializer (`RtDeserialize 0xfffffff008ca9ea8` →
  `HandleOperationCommand 0xfffffff008d0713c` in 27.2 / `0xfffffff008cd4ed0` in 27.3) is the
  consumer of the program image on that path.

**Grade: CONFIRMED** for the selector→handler mapping; **SHAPE** for "the U1 descriptor
reaches this handler" (the program object crosses the user client, but no field-level receipt
ties a U1 result to a specific offset of the `0x20`-byte input struct).

### 4.2 Userspace side

ANEServices imports `_IOConnectCallMethod`, `_IOConnectCallStructMethod`,
`_IOConnectCallAsyncMethod`, `_IOConnectCallScalarMethod`, `_IOConnectMapMemory64`,
`_IOConnectUnmapMemory64`, `_IOServiceOpen` (`nm -u`), and logs
`"%s: IOConnectCallMethod() ERROR status=%x"`, `"IOConnectMapMemory64() mapped at 0x%llx with size %llu"`,
`"ANEServicesDevice::ANEServicesDeviceOpen kANEUserClientCommand_DeviceOpen call failed result=0x%x"`.

The numeric selector passed by ANEServices is **not pinned**: this dyld-cache extraction has
no chained-fixup/bind tables and the import slots are unnamed in the function index, so the
selector immediate cannot be tied to an import stub. **Grade: UNMAPPED.**

---

## 5. Kernel-side check in 27.3 (not userspace-only)

String counts (`strings -a | grep -c -E 'Multiplication overflow|Addition overflow|Add immediate overflow|plane id %u out of range'`):

| image | count |
|---|---|
| `AppleH16ANEInterface` 27.0 (`24A435`) | 0 |
| `AppleH16ANEInterface` 27.2 (`24B115`) | 0 |
| `AppleH16ANEInterface` 27.3 (`24C65`) | 4 |
| ANEServices 27.2 | 0 |
| ANEServices 27.3 | 3 |

Plus the both-side kernel lambda receipt in §2.1 (`0xfffffff008cfed90` wraps →
`0xfffffff008cccad4` rejects). **Grade: PROVEN** that the same arithmetic is hardened in the
kernel copy, so the fix is not userspace-only.

---

## 6. The in-kernel interpreter's bounded write (related lead)

`ZinRtDeserializeUtil::HandleOperationCommand` 27.2 `0xfffffff008d0713c`
(extent `0xfffffff008d08470`) → 27.3 `0xfffffff008cd4ed0` (extent `0xfffffff008cd623c`).

27.2 pseudocode (re-decompiled):

```c
if ((uint32_t)v19 - 0x480 >= v21->field_38) return 2;          // v21 = RtOperationDescription
uint64_t v22 = (int32_t)(((uint32_t)v19 - 0x480) << 2);
*(uint32_t*)(… v21->field_40 + v22 …) = v23;                   // 4-byte indexed write, payload
```

The index is user bytecode, but it is checked against the object's own count and the write is
4 bytes wide into `field_40`. **Grade: CONFIRMED (checked write).** No receipt shows
`field_38` and the allocation of `field_40` disagreeing, so this is not an OOB primitive on
current evidence; it is the same family ANE_KERNEL_CALL.md graded "PROVEN bounded".

---

## 7. Grades

| claim | grade |
|---|---|
| 27.2 wraps / 27.3 rejects in userspace **and** kernel copies | **PROVEN** |
| descriptor fields: `+0x2c` type, `+0x30` size class, `+0x38/+0x48` operands, `+0x58` `std::function` | **PROVEN** |
| `RtContext` vptr at parent+0x60, disc `0xa8c8`, dispatch table `0xfffffff008004a40` with slot diversities `0xb274/0x9ecc/0x7ae1` | **CONFIRMED** |
| parent of `RtContext` is the object at `program+0x4250` | **SHAPE** |
| `H11ANEInUserClient` selector 2 is the program-create path | **CONFIRMED** |
| userspace selector constant | **UNMAPPED** |
| U1 value used as `kalloc` size / `memcpy` length / mapping offset / loop bound | **not proven** |
| OOB (read or write) from U1 | **no** (not demonstrated) |
| CVE-2026-113923 (corrupt kernel memory) | **SHAPE** |
| CVE-2026-132465 (termination) | **SHAPE** (defensible floor) |

---

## 8. Falsifiers / next steps

* **Promote to CONFIRMED for 113923** only if a consumer is found that stores the U1 value into
  a length/size field and the store is later used by `kalloc`/`memcpy`/mapping without a
  re-check. The dispatch continuation is the place to look; so far the value is an output
  pointer argument.
* **Demote to 132465** if the walker's guards are shown to always reject the wrapped values
  (the observed `__trap()` comparisons support this direction).
* Still unsearched: writable `__DATA`/`__DATA_DIRTY` pointer tables in the kext, `aned`
  (unavailable in the artifacts), runtime vtable state on the device.
* A device-side run (CAL-K1-style harness) with a breakpoint on `0xfffffff008d64c0c` would read
  the real `x2` and settle which table the expression path uses.

---

## 9. Reproduction

```bash
# kexts
ipsw kernel extract <kc> com.apple.driver.AppleH16ANEInterface -o <workdir>/ane/<build>
# kernel lambda pair
zword decompile <workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface -- 0xfffffff008cfed90
zword decompile <workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface -- 0xfffffff008cccad4
# userspace lambda pair
zword decompile <workdir>/ane_userspace/272/ANEServices -- 0x253c99414
zword decompile <workdir>/ane_userspace/273/ANEServices -- 0x257f416c0
# expression dispatcher pair
zword decompile <workdir>/ane/24B115/… -- 0xfffffff008cf92d4
zword decompile <workdir>/ane/24C65/… -- 0xfffffff008cc6f1c
# dispatch table raw entries (kext __DATA_CONST)
python3 - <<'EOF'
import struct
p="<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface"
d=open(p,'rb').read(); base=0xfffffff007ff7798; fo=1818624; vm=0xfffffff008004a40
for i in range(0,0x28,8):
    raw=struct.unpack_from('<Q',d,fo+(vm-base)+i)[0]
    print(hex(vm+i),hex(raw),'->',hex(0xfffffff007000000+(raw&0xffffffff)),'div',hex((raw>>32)&0xffff))
EOF
```
