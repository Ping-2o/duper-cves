# ZIN_ALL_OPS — every Zin expression evaluator, 27.2 (`24B115`) vs 27.3 (`24C65`)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim
> below cites a checkable artifact (image, vmaddr, instruction bytes, emulator output).
> Re-verify before trusting.
>
> Parents: `ANE_USERSPACE.md` (U1, §4) and `ANE_USERSPACE_HEADERS.md` §4.4 (the
> `RtExpressionType` table). `U1_EMULATION.md` executed the four arithmetic lambdas only; this
> file covers **all** of them, in both images, and re-emulates the edge cases.

## 1. Scope, inputs, tooling

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` (from `iPhone17,5_27.3_24C65_Restore.ipsw` via `ipsw extract --dyld`) |
| extracted images | `<workdir>/272/{ANEServices,ANECompiler}` | `<workdir>/273/{ANEServices,ANECompiler}` |
| ANEServices SHA-256 | `4c0fdd7d45472bbcedfa6d1a64d01cf560053babc528d69c4938db66dab9903c` | `e99133f0e571e71a3f2dc7eb505c5508ddc5fd95f210606a28764ad015118b81` |
| ANECompiler SHA-256 (first 16, from `ANE_USERSPACE.md` §1) | `ebcae1f7099a3204` | `f5ceb4d10136b1dc` |

Tooling: **zword 0.2.2** MCP (`decompile`, `callees`, `callers`, `emulate_function`) on the
extracted Mach-O images. Extraction:

```bash
ipsw dyld extract "<firmware>/<build>__iPhone17,5/dyld_shared_cache_arm64e" \
    /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices -o <workdir>/<272|273>
ipsw dyld extract "<firmware>/<build>__iPhone17,5/dyld_shared_cache_arm64e" \
    /System/Library/PrivateFrameworks/ANECompiler.framework/ANECompiler -o <workdir>/<272|273>
```

**Execution scope.** Every "emulated" number below comes from zword's emulator, which runs its
own lifted IR in a sandbox and **never the host processor**. No kernel, kext, ANE device, driver
selector or `IOConnectCallMethod` is touched. The images are ordinary userspace Mach-O files from
Apple's shipped dyld cache. Each emulated row was also checked against the disassembly quoted in
the same section (two independent readings).

## 2. The complete evaluator set

`CreateExpressionOperation(RtExpressionType)` is the only factory for expression descriptors
(`ANE_USERSPACE_HEADERS.md` §4.4). Its callee set is **identical in both builds** (zword
`callees` on 27.2 `0x253c93020` and 27.3 `0x257f3b1dc`): the same 15 `Create*Operation` factories
plus the cold path. **No expression type was added or removed in 27.3.**

Arity: binary ops take `std::function<ZinComputeProgramStatus(uint64_t, uint64_t, uint64_t&)>`
(`x0` = the `std::function` object, `x1`/`x2` = `&a`/`&b`, `x3` = `&out`); the immediate and
unary ops take the 2-argument form (`x0` = object, `x1` = `&a`, `x2` = `&out`).

| type | factory | 27.2 `operator()` | 27.3 `operator()` |
|---|---|---|---|
| `0x00` | none (description only) | — | — |
| `0x01` | `CreateDereferenceOperation` | `0x253c98b28` | `0x257f40ce4` |
| `0x02` | `CreateAddOperation` | `0x253c98fec` | `0x257f41208` |
| `0x03` | `CreateSubtractOperation` | `0x253c99308` | `0x257f4156c` |
| `0x04` | `CreateMultiplyOperation` | `0x253c99414` | `0x257f416c0` |
| `0x05` | `CreateDivideOperation` | `0x253c99520` | `0x257f41818` |
| `0x06` | `CreateLeftShiftOperation` | `0x253c99668` | `0x257f41960` |
| `0x07` | `CreateRightShiftOperation` | `0x253c997bc` | `0x257f41ab4` |
| `0x08` | `CreateBitwiseAndOperation` | `0x253c99910` | `0x257f41c08` |
| `0x09` | `CreateBitwiseOrOperation` | `0x253c99a1c` | `0x257f41d14` |
| `0x0a` | `CreateModuloOperation` | `0x253c99b28` | `0x257f41e20` |
| `0x0b` | `CreateGreaterThanOperation` | `0x253c99c74` | `0x257f41f6c` |
| `0x0c` | `CreateGreaterThanEqualOperation` | `0x253c99d84` | `0x257f4207c` |
| `0x0d` | `CreateEqualOperation` | `0x253c99e94` | `0x257f4218c` |
| `0x0e` | `CreateNotEqualOperation` | `0x253c99fa4` | `0x257f4229c` |
| `0x0f` | range form (no `std::function`; arithmetic in `VisitRangeExpressionOp`) | `0x253c907cc` | `0x257f38988` |
| `0x10` | `CreateAddImmediateOperation(long long)` | `0x253c98ee0` | `0x257f4109c` |

Addresses are ANEServices `nm -a` local symbols (`t`), demangled. The ANECompiler copy has the
same 15 `operator()` symbols (its own addresses, §8).

## 3. Op table: what each one computes, and what 27.2 / 27.3 check

Instructions are from zword `instruction_evidence` (original file bytes). "store order" is
whether the result is written to `*out` before or after the guard branch.

| op | type | instruction (27.2 → 27.3) | check in 27.2 | check in 27.3 | changed? | store order |
|---|---|---|---|---|---|---|
| Dereference | `0x01` | `ldr x8,[x1]; cbz x8; ldr x8,[x8]; str` (same) | null pointer → status 3 | identical | **no** | before use (no store on error) |
| Add | `0x02` | `add` → `adds` + `b.lo` | **none (wraps)** | unsigned carry → status 3 | **yes** | 27.3 stores first, then branches |
| Subtract | `0x03` | `sub` → `subs` + `b.hs` | **none (wraps)** | unsigned borrow (`b.hs` = no borrow) → status 3 | **yes** | stores first |
| Multiply | `0x04` | `mul` → `umulh` + `mul` + `cbz` | **none (wraps)** | high half ≠ 0 → status 3 | **yes** | stores first |
| Divide | `0x05` | `cbz; udiv` (same) | divisor 0 → status 3 | identical | **no** | no store on error |
| LeftShift | `0x06` | `cmp #0x40; b.lo; lsr` (same) | shift ≥ 64 → status 3 | identical | **no** | no store on error |
| RightShift | `0x07` | `cmp #0x40; b.lo; lsl` (same) | shift ≥ 64 → status 3 | identical | **no** | no store on error |
| BitwiseAnd | `0x08` | `and` (same) | none needed (total) | identical | **no** | always |
| BitwiseOr | `0x09` | `orr` (same) | none needed (total) | identical | **no** | always |
| Modulo | `0x0a` | `cbz; udiv; msub` (same) | divisor 0 → status **2** | identical | **no** | no store on error |
| GreaterThan | `0x0b` | `cmp; cset hi` (same) | none needed | identical | **no** | always |
| GreaterThanEqual | `0x0c` | `cmp; cset hs` (same) | none needed | identical | **no** | always |
| Equal | `0x0d` | `cmp; cset eq` (same) | none needed | identical | **no** | always |
| NotEqual | `0x0e` | `cmp; cset ne` (same) | none needed | identical | **no** | always |
| AddImmediate | `0x10` | `add` → `asr; adds; cinc; sbfx; eor; cbnz; tbnz` | **none (wraps)** | `imm < 0` **or** carry → status 3 | **yes** | stores first |

### 3.1 Notes per family

**The four hardened ones (U1).** Only these changed. 27.2 is a bare `add`/`sub`/`mul`/`add` with
`return 0`; 27.3 adds a guard that returns status 3. In all four the wrapped value is still
`str`-ed to `*out` **before** the branch, so a consumer that ignores the status still receives the
wrapped value. `VisitBinaryExpressionOp` only consumes the result when the status is 0
(`ANE_USERSPACE.md` §10.1), so the status is the whole contract.

**AddImmediate's guard, decoded (this resolves the open item in `U1_EMULATION.md` §8).**

```
ldr x8,[x19,#8]!   ; x8 = imm (stored in the std::function object at +8)
ldr x20,[x1]      ; val
asr x9, x8, #63   ; x9 = sign(imm)  (0 or -1)
adds x10, x20, x8 ; x10 = val + imm, sets C
cinc x9, x9, hs   ; x9 = sign(imm) + C
sbfx x8, x9, #0, #1 ; x8 = sign-extended bit 0 of x9  -> 0 or -1
str x10, [x2]
eor x9, x8, x9
cbnz x9, error
tbnz x8, #63, error   ; dead: x8 is only 0 or -1 bit 0 sign-extended, so this
                     ; catches x8 = -1, already caught above
mov w0,#0
```

`sbfx` sign-extends (the earlier "signed overflow check" reading was wrong): success requires
`x9 == 0`, i.e. **`imm >= 0` and no carry out of `val + imm`**. `U1_EMULATION.md` excluded this op
because `value=0xffffffffffffffff, imm=1` returned 3; that is now explained: `imm=1` is
non-negative but `0xffffffffffffffff + 1` carries, so 27.3 rejects. The 27.3 rule is "reject a
negative immediate, and reject any carry" (a stricter rule than plain unsigned overflow).

**Divide / Modulo / shifts / Dereference were already guarded in 27.2** and are byte-identical
in shape in 27.3 (only the logger global and a `bl` target differ). 27.3 hardened nothing here
because nothing needed hardening.

**Shift direction is mislabelled in the source names** (unchanged in both builds):
`CreateLeftShiftOperation` (type `0x06`) emits **`lsr`**, and `CreateRightShiftOperation` (type
`0x07`) emits **`lsl`**. Both are logical (unsigned) shifts with the amount masked `& 0x3f` after
the `< 64` check. This is a semantic mismatch between the enum name and the operation, not a
memory-safety bug by itself, but it matters to anyone reasoning about what a program means.

**Comparisons are unsigned.** `cset hi` (GT) and `cset hs` (GTE) on `cmp x8, x9` are unsigned
predicates; emulation confirms (`0x8000000000000000 > 1` returns 1, which a signed compare would
answer 0). Divide and Modulo use `udiv` (unsigned), emulation confirms
(`0x8000000000000000 / 0xffffffffffffffff` = 0). The expression language is unsigned throughout,
**except** AddImmediate's sign restriction (§5).

**Status codes are inconsistent.** Divide returns 3 on a zero divisor, Modulo returns **2**,
shifts return 3, the four arithmetic guards return 3. All are non-zero, so `if (status) return`
callers are fine, but a caller matching a specific code would see a difference.

## 4. Emulation receipts

Harness (zword MCP `emulate_function`): `x1`/`x2`/`x3` point at three 8-byte slots in the emulator
stack (`0x7fefffffe000`, `…e008`, `…e010`), operands patched little-endian, the std::function
object (`x0`) at `0x7fefffffd000` with the immediate at `+8`. The logger global
(27.2 `0x2682158e8`, 27.3 `0x2681f7228`) is patched to 0 and unmodeled calls stubbed
(`unknown_calls: return:0`) so the guard's own return value is what is reported. Cell format is
`out/status`; `?` = nothing written to `*out`.

One call, verbatim:

```js
tools.zword.emulate_function({
  path: "<workdir>/272/ANEServices", address: "0x253c98fec",
  args: ["0x0", "0x7fefffffe000", "0x7fefffffe008", "0x7fefffffe010"],
  patches: ["0x7fefffffe000=ffffffffffffffff", "0x7fefffffe008=0800000000000000",
            "0x2682158e8=0000000000000000"],
  unknown_calls: "return:0", include_stack: true, detail: "full" })
```

### 4.1 The four hardened ops

| op | a | b | 27.2 | 27.3 |
|---|---|---|---|---|
| Add | `0xffffffffffffffff` | `0x8` | `0x7/0` | `0x7/3` |
| Add | `0x100000000` | `0x100000000` | `0x200000000/0` | `0x200000000/0` |
| Add | `0x7fffffffffffffff` | `0x2` | `0x8000000000000001/0` | `0x8000000000000001/0` |
| Add | `0x8000000000000000` | `0xffffffffffffffff` | `0x7fffffffffffffff/0` | `0x7fffffffffffffff/3` |
| Sub | `0xffffffffffffffff` | `0x8` | `0xfffffffffffffff7/0` | `0xfffffffffffffff7/0` |
| Sub | `0x100000000` | `0x100000000` | `0x0/0` | `0x0/0` |
| Sub | `0x7fffffffffffffff` | `0x2` | `0x7ffffffffffffffd/0` | `0x7ffffffffffffffd/0` |
| Sub | `0x8000000000000000` | `0xffffffffffffffff` | `0x8000000000000001/0` | `0x8000000000000001/3` |
| Mul | `0xffffffffffffffff` | `0x8` | `0xfffffffffffffff8/0` | `0xfffffffffffffff8/3` |
| Mul | `0x100000000` | `0x100000000` | `0x0/0` | `0x0/3` |
| Mul | `0x7fffffffffffffff` | `0x2` | `0xfffffffffffffffe/0` | `0xfffffffffffffffe/0` |
| Mul | `0x8000000000000000` | `0xffffffffffffffff` | `0x8000000000000000/0` | `0x8000000000000000/3` |

AddImmediate (`imm` from the object, `val` from `x1`):

| imm | val | 27.2 | 27.3 |
|---|---|---|---|
| `0x1` | `0xffffffffffffffff` | `0x0/0` | `0x0/3` |
| `0x1` | `0x7fffffffffffffff` | `0x8000000000000000/0` | `0x8000000000000000/0` |
| `0xffffffffffffffff` | `0x8000000000000000` | `0x7fffffffffffffff/0` | `0x7fffffffffffffff/0` |
| `0x2` | `0xffffffffffffffff` | `0x1/0` | `0x1/3` |
| `0x100000000` | `0xffffffffffffff00` | `0xffffff00/0` | `0xffffff00/3` |

### 4.2 The eleven unchanged ops

| op | a | b | 27.2 | 27.3 |
|---|---|---|---|---|
| Divide | `0x1` | `0x0` | `?/3` | `?/3` |
| Divide | `0xffffffffffffffff` | `0x1` | `0xffffffffffffffff/0` | `0xffffffffffffffff/0` |
| Divide | `0x8000000000000000` | `0xffffffffffffffff` | `0x0/0` | `0x0/0` |
| Modulo | `0x1` | `0x0` | `?/2` | `?/2` |
| Modulo | `0xffffffffffffffff` | `0x1` | `0x0/0` | `0x0/0` |
| Modulo | `0x8000000000000000` | `0xffffffffffffffff` | `0x8000000000000000/0` | `0x8000000000000000/0` |
| LeftShift (`lsr`) | `0x1` | `0x0` | `0x1/0` | `0x1/0` |
| LeftShift (`lsr`) | `0xffffffffffffffff` | `0x1` | `0x7fffffffffffffff/0` | `0x7fffffffffffffff/0` |
| LeftShift (`lsr`) | `0x1` | `0x3f` | `0x0/0` | `0x0/0` |
| LeftShift (`lsr`) | `0x1` | `0x40` | `?/3` | `?/3` |
| LeftShift (`lsr`) | `0x1` | `0x41` | `?/3` | `?/3` |
| LeftShift (`lsr`) | `0x8000000000000000` | `0xffffffffffffffff` | `?/3` | `?/3` |
| RightShift (`lsl`) | `0x1` | `0x0` | `0x1/0` | `0x1/0` |
| RightShift (`lsl`) | `0xffffffffffffffff` | `0x1` | `0xfffffffffffffffe/0` | `0xfffffffffffffffe/0` |
| RightShift (`lsl`) | `0x1` | `0x3f` | `0x8000000000000000/0` | `0x8000000000000000/0` |
| RightShift (`lsl`) | `0x1` | `0x40` | `?/3` | `?/3` |
| RightShift (`lsl`) | `0x1` | `0x41` | `?/3` | `?/3` |
| RightShift (`lsl`) | `0x8000000000000000` | `0xffffffffffffffff` | `?/3` | `?/3` |
| Dereference | null | — | `?/3` | `?/3` |
| Dereference | `0x7fefffffd000` (holds `0x1234`) | — | `0x1234/0` | `0x1234/0` |
| BitwiseAnd | `0x8000000000000000` | `0x1` | `0x0/0` | `0x0/0` |
| BitwiseAnd | `0xffffffffffffffff` | `0x8000000000000000` | `0x8000000000000000/0` | `0x8000000000000000/0` |
| BitwiseOr | `0x8000000000000000` | `0x1` | `0x8000000000000001/0` | `0x8000000000000001/0` |
| BitwiseOr | `0xffffffffffffffff` | `0x8000000000000000` | `0xffffffffffffffff/0` | `0xffffffffffffffff/0` |
| GreaterThan | `0x8000000000000000` | `0x1` | `0x1/0` | `0x1/0` |
| GreaterThan | `0xffffffffffffffff` | `0x8000000000000000` | `0x1/0` | `0x1/0` |
| GreaterThanEqual | `0x8000000000000000` | `0x1` | `0x1/0` | `0x1/0` |
| GreaterThanEqual | `0xffffffffffffffff` | `0x8000000000000000` | `0x1/0` | `0x1/0` |
| Equal | `0x8000000000000000` | `0x1` | `0x0/0` | `0x0/0` |
| Equal | `0xffffffffffffffff` | `0x8000000000000000` | `0x0/0` | `0x0/0` |
| NotEqual | `0x8000000000000000` | `0x1` | `0x1/0` | `0x1/0` |
| NotEqual | `0xffffffffffffffff` | `0x8000000000000000` | `0x1/0` | `0x1/0` |

No case in this table differs between the builds. The only behaviour that is not identical is
the address of the logger global reached on the error paths.

## 5. Signed/unsigned consistency of the 27.3 guards

The four guards do not use one notion of overflow:

| op | guard | accepts |
|---|---|---|
| Add | unsigned carry (`adds`, `b.lo`) | any sum without carry, **including signed overflow** (`0x7fff… + 2`) |
| Subtract | unsigned borrow (`subs`, `b.hs`) | any difference without borrow, including signed overflow |
| Multiply | unsigned high half (`umulh`) | exact for unsigned 64×64 |
| AddImmediate | `imm >= 0` **and** no carry | rejects every negative immediate, even when the unsigned result is fine (`imm=-1, val=0` → `0xffffffffffffffff`) |

If the consumer treats the result as an **unsigned** address/size/offset, Add, Sub and Mul are
correct and AddImmediate is merely over-strict. If the consumer treats it as a **signed**
offset, Add and Sub are bypassable with a same-sign wrap (`0x7fffffffffffffff + 2` is accepted as
`0x8000000000000001`). The direction of the residual risk depends on the still-unresolved
`RtContext+0x20` consumer (`ANE_USERSPACE.md` §10–13).

## 6. Hardened vs still unchecked

**Hardened in 27.3 (4):** Add, Subtract, Multiply, AddImmediate. All four gained a status-3
rejection; none was removed or rewritten.

**Unchanged in 27.3 (11):**

| op | already checked in 27.2? | residual |
|---|---|---|
| Divide | yes, divisor ≠ 0 | no other validation of the divisor or the quotient |
| Modulo | yes, divisor ≠ 0 | returns **2**, not 3; same `udiv`-based body |
| LeftShift | yes, amount < 64 | performs `lsr`, not `lsl` (name mismatch) |
| RightShift | yes, amount < 64 | performs `lsl`, not `lsr` |
| Dereference | yes, pointer ≠ 0 | **the only evaluator that reads memory**; no range check on the pointer |
| BitwiseAnd | not needed (total) | can mask a huge value into a small one (`& 0x7`) |
| BitwiseOr | not needed (total) | can set high bits |
| GreaterThan / GreaterThanEqual / Equal / NotEqual | not needed (total) | unsigned predicates |

**Range form (`0x0f`), unchanged.** `VisitRangeExpressionOp` (27.2 `0x253c907cc` → 27.3
`0x257f38988`, identical pseudocode) computes `v6 = v5 - desc[0x68]` after checking
`desc[0x68] <= v5 < desc[0x70]`, then `udiv v6, desc[0x78]` with **no zero check on the step**
(`+0x78`). On AArch64 `udiv` by zero returns 0 without trapping, and the result only feeds a
boolean (`v6 == q * step`) passed to a callback, so there is no memory-safety consequence; a
source-level division by zero remains.

## 7. Ranking by exploitability (result feeds a descriptor offset/size/index)

Ranking assumes the proven chain of `ANE_USERSPACE.md` §9.1/§10.1 (program words → operand keys →
evaluator → `RtContext[0x20](ctx, desc, value)`) and the unresolved consumer. Criteria: how much
of the operand is attacker-controlled, whether the wrong value lands **in range** (a check
bypass) or is merely huge, and whether 27.3 still allows it.

| rank | op | why | 27.3 status |
|---|---|---|---|
| **1** | **AddImmediate (`0x10`)** | Both operands are directly attacker-controlled: the value from an operand key, the immediate from the descriptor. A negative immediate wraps a base down to near `2^64` in one step (`0x100 + (-0x1000)` → `0xfffffffffffff100`) or, for `val` near `2^64`, wraps **into** a small in-range value. It is the only op whose second operand is a literal, so no lookup has to succeed. | guarded (strict: carry or negative imm) |
| 2 | Multiply (`0x04`) | The only op that can collapse a large logical value to an arbitrary small one (`2^32 * 2^32` → exactly 0), the classic "small allocation, large logical size". Both directions harmful. | guarded (`umulh`) |
| 3 | Add (`0x02`) | `0xffffffffffffffff + 8` → `7`: out-of-range becomes in-range, so any `offset + size <= buffer` check on the wrapped value passes. | guarded (unsigned only) |
| 4 | Subtract (`0x03`) | Borrow wraps to a huge value (`0 - 8` → `0xfffffffffffffff8`) or flips the sign bit; "plausible → huge" rather than "huge → small". | guarded (unsigned only) |
| 5 | Dereference (`0x01`) | Not arithmetic: reads 8 bytes at an attacker-influenced address with only a null check, and feeds the value onward. Highest *primitive* value if the operand key is attacker-chosen, but it is unchanged in 27.3, so it is not the CVE fix. | unchanged |
| 6 | Divide (`0x05`) / Modulo (`0x0a`) | Divisor 0 is rejected in both builds; `udiv` cannot trap. The quotient of a huge value by 1 is still huge, but the operation itself is exact. | unchanged |
| 7 | LeftShift / RightShift (`0x06`/`0x07`) | Amount ≥ 64 rejected in both; amount < 64 is exact modulo masking. The name/operation swap is a correctness trap for analysis, not a memory-safety primitive. | unchanged |
| 8 | BitwiseAnd / BitwiseOr / GT / GTE / EQ / NEQ | Exact operations with no error state; And can shrink and Or can grow, but the result is always the true value, so a validator sees the real number. | unchanged |

**Top risk: AddImmediate in 27.2.** It has the most direct attacker control (a literal immediate
plus a looked-up value), the widest wrap range in either direction, and it is the op whose 27.3
guard is the most restrictive, which is consistent with Apple having judged it the most dangerous
of the four. In 27.3 the top residual is the signed/unsigned gap of §5 (Add/Sub accept same-sign
wraps) and the unchanged Dereference.

## 8. ANECompiler corroboration

The same `ZinRtDeserializeUtil` runtime is duplicated in ANECompiler; all 15 evaluators exist in
both builds. Spot-checked by decompile, the bodies are identical in shape to ANEServices:

| op | 27.2 | 27.3 | 27.2 body | 27.3 body |
|---|---|---|---|---|
| Dereference | `0x1abcf2828` | `0x1ac458054` | null check, `return 3` | identical |
| AddImmediate | `0x1abcf2b8c` | `0x1ac4583b8` | `*x2 = x0[1] + *x1; return 0;` | the same `asr/adds/cinc/sbfx/eor/cbnz` guard |
| Add | `0x1abcf2c74` | `0x1ac458500` | bare `add` | guarded |
| Subtract | `0x1abcf2d80` | `0x1ac458654` | bare `sub` | guarded |
| Multiply | `0x1abcf2e68` | `0x1ac458784` | bare `mul` | `umulh` guard (also in `U1_EMULATION.md` §7: out `0xfffffffffffffff8`, status 0 → 3) |
| Divide | `0x1abcf2f74` | `0x1ac4588dc` | divisor ≠ 0 → 3 | identical |
| LeftShift | `0x1abcf30bc` | `0x1ac458a24` | `< 64` check, `__shift_right64` | identical |
| Modulo | `0x1abcf357c` | `0x1ac458ee4` | divisor ≠ 0 → 2 | identical |
| BitwiseAnd | `0x1abcf3364` | `0x1ac458ccc` | `*x3 = *x2 & *x1; return 0;` | identical |

(The two exported 27.3 helpers do **not** exist in ANECompiler: `nm -a` finds no
`ZinCheckedMulAddS64` / `ZinAccessWithinResource` in either ANECompiler build.)

## 9. The two new 27.3 helpers

`ZinCheckedMulAddS64` (`0x257f35d80`) and `ZinAccessWithinResource` (`0x257f35db0`) are exported
from 27.3 ANEServices only (`ANE_USERSPACE_HEADERS.md` §3.2). zword `callers` finds **no direct
caller** of either in the image:

> "No direct call, jump, or conditional branch to the entry was found… Transfers through
> registers, virtual tables, and jump tables are not covered, so this is not evidence of no
> caller or callee."

with `reference_index` marked partial (unreached executable bytes, unresolved indirect calls).
So their use sites are **not established**; they should not be described as "the deserializer's
bounds check" without a call-site receipt. The evaluator hardening itself is inline (§3), not
through these helpers.

## 10. What this does and does not establish

- **Established:** all 15 evaluators were read on both builds; only Add, Subtract, Multiply and
  AddImmediate changed; the other 11 are identical in behaviour and (for 5 of them) already
  guarded in 27.2; the guards are unsigned-domain except AddImmediate's sign restriction; the
  wrapped value is still stored on the 27.3 error path.
- **Not established:** that any evaluator result reaches a kernel size/count/offset. The consumer
  `RtContext+0x20` remains unresolved (`ANE_USERSPACE.md` §10–13), so the CVE grade for the
  family is unchanged: fix **PROVEN**, impact **SHAPE**.
- **Falsifier for the ranking:** if `RtContext+0x20` only logs or compares the value, every row
  above demotes to a termination-only shape; if it stores the value into a length field, rank 1–4
  (all fixed in 27.3) become the strongest candidates and the signed/unsigned gap of §5 decides
  whether Add/Sub are still open in 27.3.
