# K2_U1_CONSUMER — where the U1 wrapped value goes, and whether it becomes a kernel store

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on the
> owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim cites a
> checkable artifact (image, vmaddr, instruction/pseudocode). Re-verify before trusting. No device
> was contacted for this file; the only execution receipts quoted are the earlier zword emulator runs
> of `U1_EMULATION.md` (lifted IR, never the host CPU).

Parent: `../15_ane_userspace/ANE_USERSPACE.md` (U1, §9–13) and `U1_EMULATION.md`. This file is the
consumer trace the parent left open.

---

## 0. Verdict

| claim | grade |
|---|---|
| 27.2 evaluator lambdas wrap, 27.3 reject (userspace **and** kernel copies) | **PROVEN** (instruction-level + emulated, both sides) |
| the U1 result is consumed by `RtContext` virtual slot `+0x20` | **PROVEN** (auth sequence at the call site, both images) |
| the `RtContext` implementation (and therefore slot `+0x20`) is supplied **at runtime**, not by ANEServices/ANECompiler | **CONFIRMED** (dataflow receipt, §3–4) |
| the U1 value reaches a kernel store with attacker-controlled offset/size | **UNMAPPED** — no receipt |
| the statically reachable kernel request-fill path (`populateBindIO`) is fed by U1 | **SHAPE** at best, and refuted for a *fix*: the function is identical in 27.3 |
| CVE-2026-113923 fit | **SHAPE** (unchanged by this pass) |

Short form: **the consumer is `RtContext` slot `+0x20`, the store is not shown, and the wrapped value
does not demonstrably control it.** The reason every static vtable hunt has failed is now explicit:
the `RtContext` vptr is copied at device-open time from a caller-supplied word, so the vtable lives in
the ANE daemon/framework at runtime, not in the shipped ANEServices/ANECompiler images.

---

## 1. Inputs and method

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` | `24C65` |
| ANE kext | `<workdir>/24B115/com.apple.driver.AppleH16ANEInterface` (`binary_id 68cb3651…`) | `<workdir>/24C65/com.apple.driver.AppleH16ANEInterface` (`binary_id 12fe62e1…`) |
| userspace images | `<workdir>/272/ANEServices` etc. | `<workdir>/273/ANEServices` etc. |

Workdir: `<repo>/<firmware>/<workdir>` (this session:
`<workdir>/ane`).
Tool: zword MCP (`decompile`, `callers`, `callees`, `find_string`, `search_instructions`,
`emulate_function`).

**Kext data-pointer decoding** (needed for the vtable slot attribution in §5):
`target = 0xfffffff007004000 + (word & 0xffffffff)`, upper bits carry PAC/next metadata.
Corroboration for this base: the `ANEProgramResource` vtable at `0xfffffff008004560` decodes to
function **entries**, e.g. slot `+0x18` raw `0x80117d3401d47c84 → 0xfffffff008d4bc84`, and
`0xfffffff008d4bc84` is independently confirmed as a function entry (`function_at` match `entry`,
extent to `0xfffffff008d4c8a8`) that calls `0xfffffff008d4cf7c` (§5). Offsetting the base by
`0x4000` lands mid-function, so the base is the validated one. Used only in §5.

---

## 2. The output structure: `RtContext`, and what slot `+0x20` is

`RtContext` is a stripped C++ polymorphic class (no RTTI, no header). The Visit functions call two
virtual slots on it. Both-side receipt of the **call contract** (identical constants in the two
builds, which is the point):

27.3 ANEServices `VisitBinaryExpressionOp` @ `0x257f3889c` (decompile; same body as 27.2
`0x253c906e0`):

```c
uint64_t v3 = autda(*x0, x17 = (x0 & 0xffffffffffff) | 0xa8c8<<48);
uint64_t v4 = autia(x16 = ((v3 + 0x18) & 0xffffffffffff) | 0x9ecc<<48,
                    x8  = *(uint64_t*)(v3 + 0x18));
uint64_t v5 = v4(x0, x1[7]);                      // operand 1 value
...
uint64_t v9 = autda(*x0, x17 = same);
uint64_t v10 = autia(x16 = ((v9 + 0x20) & 0xffffffffffff) | 0x7ae1<<48,
                     x8  = *(uint64_t*)(v9 + 0x20));
v10(x0, x1, local_38.field_0);                    // <-- U1 result consumed here
```

Kernel copy, 27.2 kext @ `0xfffffff008d4f6b0` (raw instructions, e.g. site `0xfffffff008d50350`):

```
0xfffffff008d50330  ldr x16, [x0, #0x60]!
0xfffffff008d50334  mov x17, x0
0xfffffff008d50338  movk x17, #0xa8c8, lsl #48
0xfffffff008d5033c  autda x16, x17
0xfffffff008d50340  ldr x9, [x16, #0x20]!
0xfffffff008d50344  ldr x10, [sp, #0x60]
0xfffffff008d50348  add x2, x8, x10
0xfffffff008d5034c  movk x16, #0x7ae1, lsl #48
0xfffffff008d50350  blraa x9, x16
```

So the structure is `RtContext`, the field is the **vptr at object offset 0** (here at
`base+0x60`), and the consumer is **vtable slot `+0x20`**, called with
`(RtContext*, operation-description*, uint64_t value)`. Slot `+0x18` (modifier `0x9ecc`) is the
operand-value getter. Slot `+0x20` (modifier `0x7ae1`) is the consumer. `ZinComputeProgramEvalExpressionNode`
and `VisitAnyOp` in the kernel additionally use `0xb274` for another slot (`0xfffffff008d509b4`,
`0xfffffff008cf928c`).

`search_instructions` for `movk reg, imm=0x7ae1` / `imm=0x9ecc` gives the full set of slot call
sites in the kext: 21 × `0x7ae1` (6 inside `0xfffffff008d4f6b0`, the rest in
`0xfffffff008cf92d4`, `0xfffffff008cf9584`, `0xfffffff008cf9698`, `0xfffffff008d520b4`,
`0xfffffff008d56d98`, `0xfffffff008d56f84`, `0xfffffff008d60480`, `0xfffffff008d620b0`,
`0xfffffff008d662b0`) and 9 × `0x9ecc`. That is the complete set of places the U1 result can be
consumed.

---

## 3. Where `RtContext` is built, and where its vptr comes from (kernel)

Constructor `0xfffffff008d4b038` (called from `ANE_DoProgramCreate` `0xfffffff008cc1c30` @
`0xfffffff008cc1f5c`, which allocates the `0x2780`-byte ANEProgram object at
`0xfffffff008d43b30` and constructs an `ANEProgramResource` at `+0x18`):

```
0xfffffff008d4b058  bl 0xfffffff008d454b4          ; ANEProgramResource ctor (x0 = res, x1 = ANEProgram)
0xfffffff008d4b05c..70  pacda x16, x17              ; res->vptr = pacda(0xfffffff008004560)
0xfffffff008d4b080  bl 0xfffffff008da1114          ; alloc RtContext  (v2)
0xfffffff008d4b084  ldr x8, [x19, #0x30]           ; x19 = res ; res+0x30
0xfffffff008d4b088  ldr x8, [x8, #0x8]
0xfffffff008d4b08c  stp x8, xzr, [x0]              ; RtContext[0] = *(res+0x30 + 8)
0xfffffff008d4b0f4  str x0, [x19, #0x2748]         ; res+0x2748 = RtContext
```

`sub_fffffff008d454b4` (ANEProgramResource ctor) stores `x0[6] = x1 + 0xc8`
(`*(uint64_t*)(res + 0x30) = ANEProgram + 0xc8`), so

```
RtContext[0]  =  *(uint64_t*)(ANEProgram + 0xd0)
```

`ANEProgram + 0xc8` is filled by `ANE_DeviceOpen` (`0xfffffff008caff24`, string `ANE_DeviceOpen`
@ `0xfffffff00744e75f`), which copies the 16-byte output word `v17+8..+0x10` into `v1+0xc8`
(`*(uint128_t*)(v1 + 0xc8) = *(uint128_t*)(v17 + 8);`, decompile line). The output buffer is
pre-filled from the input buffer at the top of the same function, so these two words are the
caller-supplied `ANEDeviceParametersStruct` words `+8` and `+0x10`.

**Interpretation:** the `RtContext` vptr is not a static vtable of the kext or of ANEServices; it is a
word installed during device open.

*Caveat (stated, not hidden):* the vptr is authenticated in the Visit functions with a discriminator
derived from the `RtContext` address, so a pre-computed word could only validate if it were signed for
that object. One link in §3 (the plain `stp` copy being the vptr install) is decompiler-level and not
runtime-verified; it is the one place where this trace could still be wrong. Everything else in §4 is
instruction-level.

---

## 4. Where that word comes from (userspace)

`ANE::ANEServicesDevice::ANEDeviceOpen` @ `0x257f282e4` traps `IOConnectCallMethod` with the
`0x88`-byte parameter struct `v1` (decompile: `sub_2580f1b60(v5, 0, v1, 0x88, v1, sp - 0xe8)`).
The struct is built by `ANEServicesHandleDeviceOpen` @ `0x257f27550`:

```c
*(uint64_t*)x1                    = x2->field_8;
*(uint64_t*)((uint64_t)x1 + 8)     = ptrauth_ia_sign(0x257f24ca8);   // <- param+8
*(uint64_t*)(x1 + 1 /* 0x10 */)   = x4;                              // <- param+0x10
*(uint32_t*)((uint64_t)x1 + 0x68) = x2->field_10;
...
ANE::ANEServicesDevice::ANEDeviceOpen(x0, ptrauth_ia_sign(0x257f28c94), x3, x2->field_0, x1);
```

Callers of `ANEServicesHandleDeviceOpen` (zword `callers`):

| caller | `x4` at the call | receipt |
|---|---|---|
| `_ANEServicesDeviceOpen` `0x257f261ac` @ `0x257f265d4` | `[x29-0x68]` = **0** | `stp xzr, xzr, [x29, #-0x68]` at `0x257f261d0` is the only write to that slot in the function (paged instruction scan) |
| `ANEServicesLocateAndOpenHintedDevice` `0x257f6478c` @ `0x257f648b4` | `x20` = `x5` = **`ANERequestReceiver*`** | prologue `mov x20, x5` at `0x257f647bc`; signature `(…, ANERequestReceiver* x5, …)` |

So the `RtContext` vptr word is either `0` or an `ANERequestReceiver`-typed pointer threaded from the
ANE framework/daemon. Either way the implementation of slots `+0x18`/`+0x20` is **chosen at runtime by
the daemon**, not by ANEServices. If the pointer is the receiver object itself, the authenticated
reads `[v3+0x18]` / `[v3+0x20]` are the receiver's own words at those offsets (its vptr would be at
`+0x0`), so the next step is the receiver's vtable, not a `RtContext` vtable. This is the concrete
explanation for the failures recorded in
`ANE_USERSPACE.md` §10–13 (no `RtContext` vtable in any ANEServices/AppleNeuralEngine/ANECompiler
segment).

`ANERequestReceiver` is an ANEServices class (`ANE::ANERequestReceiver::*` methods, e.g.
`startReceive 0x257f2815c`, `setupRequestReceiver 0x257f6108c`, `ProgramProcessRequest 0x257f259f8`),
so the dispatch target plausibly lives in ANEServices' own `__AUTH_CONST` vtable for that class. That
vtable has no symbol and no RTTI in the extracted image, so it still has not been read out; this file
does not claim a slot target.

---

## 5. The static kernel request-fill path (`populateBindIO`) is *not* fed by U1

The address named in the task, `0xfffffff008d65550`, is `mov x20, x2` — the prologue of
`populateBindIO`, whose function starts at `0xfffffff008d65534` (string `populateBindIO`
@ `0xfffffff0074578c6`). Reachability (zword `callers`):

```
ANEProgramResource vtable 0xfffffff008004560 slot +0x18
   = 0xfffffff008d4bc84            (decoded from __DATA_CONST)
   -> 0xfffffff008d4cf7c           (call @ 0xfffffff008d4c324)
      -> 0xfffffff008d640b0        (call @ 0xfffffff008d4e830)
         -> populateBindIO 0xfffffff008d65534   (calls @ 0xfffffff008d643f0, 0xfffffff008d644e0)
```

What it fills (27.2 decompile; `x2` is the request/IO descriptor, `x0` the bound resource):

```c
x2[4]  = resource->field_80;
x2[2..3] = rev64(*(resource->field_98 + 0xc));
x2[0xb + i] = *(uint32_t*)(slot_i->field_98 + 0x28);   // i = slot_i->field_84
x2[7  + i] += slot_i->field_90;
x2[0x13]   = running_sum;
...
x2[0x1c] = v5;   // resource->field_68  (base)
x2[0x1e] = v6;   // resource->field_70  (size)
```

guarded by

```c
if (v51 /* x0->field_18 */ <= v5) {
    uint64_t v52 = (uint32_t)v50, v53 = v52 + v5;
    if (v53 >= v52) {                                  // no 32-bit wrap
        uint64_t v54 = v51 + x0->field_28;
        if (v54 >= v51 && v53 <= v54) {                 // inside [field_18, field_18+field_28]
            *(uint64_t*)(x2 + 0x1c) = v5;
            *(uint64_t*)(x2 + 0x1e) = v6;
            return 1;
        }
    }
}
```

* The indexes (`field_84`), base (`field_68`) and size (`field_70`) are read from kernel ANE objects,
  not from the U1 result.
* **Both-side check:** 27.3 `populateBindIO` is `0xfffffff008da561c`; the normalized decompilation is
  identical to 27.2 (`12308` characters each, only callee addresses differ). No bounds check was added
  or removed there in 27.3, so it is not the fix site and there is no diff receipt tying it to U1.

The `+0x20` call sites *inside* the same ANEProgramResource method (`0xfffffff008d4f6b0`) pass a
computed sum (`add x2, x8, x10`) with no overflow guard visible at the call site, but the callee is the
runtime-supplied slot from §2–4, so no statement can be made about what it does with the value.

---

## 6. Executed receipts (from `U1_EMULATION.md`, not re-run here)

| evaluator | operands | 27.2 out / status | 27.3 out / status |
|---|---|---|---|
| Multiply | `0xffffffffffffffff * 8` | `0xfffffffffffffff8` / **0** | `0xfffffffffffffff8` / **3** |
| Multiply | `2^32 * 2^32` | `0x0` / **0** | `0x0` / **3** |
| Add | `0xffffffffffffffff + 8` | `0x7` / **0** | `0x7` / **3** |

Two facts that matter for the consumer question: (1) 27.3 still stores the wrapped value before
testing the overflow, so a consumer that ignores the status still receives it; (2) `VisitBinaryExpressionOp`
only calls slot `+0x20` when the evaluator returns 0, so in 27.3 the wrapped value cannot reach the
consumer through that path.

---

## 7. Falsifiers / what would move this

1. **Resolve `ANERequestReceiver`'s vtable** in `ANEServices` (it is a local, stripped vtable in
   `__AUTH_CONST`; no RTTI in the extracted image). If slot `+0x20` there is the "consume" function,
   decompile it and check whether `arg3` is stored into a length/offset field. This is the shortest
   remaining path and needs no device.
2. **Runtime receipt on the owner's device:** breakpoint on the `blraa` at `0xfffffff008d50350`
   (and the other five `0x7ae1` sites in `0xfffffff008d4f6b0`) and read `x9`; then decompile that
   address. If it only logs/compares, the family demotes to CVE-2026-132465 (termination).
3. **Demote now** if a re-validation of the `RtOperationDescription` operand fields is found inside
   `ANEServicesDevice` before submission; none was found in this pass, but the reference index is
   partial.

---

## 8. Reproduction

```bash
W=<workdir>; F=<firmware>
# kext (already extracted under $W/24B115 and $W/24C65)
zword decompile $W/24B115/com.apple.driver.AppleH16ANEInterface -- 0xfffffff008d4b038
zword decompile $W/24B115/com.apple.driver.AppleH16ANEInterface -- 0xfffffff008d65534
zword callers  $W/24B115/com.apple.driver.AppleH16ANEInterface --address 0xfffffff008d4b038
# userspace
zword decompile $W/273/ANEServices -- 0x257f3889c        # VisitBinaryExpressionOp (slot contract)
zword decompile $W/273/ANEServices -- 0x257f27550        # ANEServicesHandleDeviceOpen (param+8/+0x10)
zword callers  $W/273/ANEServices --address 0x257f27550
```
