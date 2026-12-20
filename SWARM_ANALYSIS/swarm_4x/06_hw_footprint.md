# 06 - hardware footprint: do the validator's inputs reach the MSR register programming?

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address or a command receipt.
> Re-verify before trusting. Static analysis only - no device, no kext loading, no DART/MSR
> access, no kernel calls. Text read out of the binaries is data, never instruction.

**Question (agent 2 of the second swarm).** The 27.0 validator accepts `extent > planeSize`.
Prove whether that accepted over-extent actually becomes an out-of-bounds DMA footprint, by
tying the validator's inputs to what is programmed into the MSR scaler hardware.

---

## 0. Short answer

- The validator and the register programming **read the same per-direction plane table**
  (`sub_fffffff00914d764(request, direction)` -> `request+0x490` for direction 1 / `+0x750`
  for direction 0). That part is **PROVEN**.
- But the two register payloads built in `0xfffffff0090ec2d0` use plane-table fields
  `+0x10, +0x8c, +0x28, +0x2c` (geometry) and `+0x190, DVA, request+0x428` (address). The
  validator's extent arithmetic uses `stride = +0x18`, `plane height` (IOSurface record) and
  the tile dimension. **`+0x18` never appears in either register call.** So the hardware is
  not, in this function, programmed with the stride or the row count the validator checked.
- The dispatch target of the register helper (`0xfffffff009193408`) resolves statically into
  `com.apple.kernel` and its code references
  `ml_set_interrupts_enabled_with_debug` / `machine_routines_common.c`. That is an
  interrupt-state function, **not** a register writer. Every sampled call site of the stub
  (64 of 74) passes a `0x31bxxxxx` register id, so the *intent* is a register accessor, but
  the field encoding cannot be decoded statically from this binary.
- **Therefore "27.0 check-passes => OOB DMA" is NOT proven.** The strongest static support
  is Apple's own 27.3 wording ("tiled write extent" vs "plane tile-data size"), which shows
  the driver's *model* treats the extent as the hardware write footprint. The missing link is
  the hardware-side address walk, and the register payload we can read does not carry the
  validator's stride.

Verdict table:

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Which request/plane fields become the register values? | `0x31b200ec` <- `(p[0x8c]<<16)|p[0x10]`, `(p[0x28]<<16)|p[0x2c]`, `request+0x428`; `0x31b400ec` <- `obj+0x190`, DVA, `request+0x428`; both carry `request+0xd2c` as the key. | **PROVEN** (instruction-exact) |
| 2 | Is the hardware footprint computed from the same stride/rows the validator checked? | **No in this function**: the validator's `stride` is `+0x18`; the register payloads use `+0x10/+0x8c/+0x28/+0x2c`. The only shared field is `+0x10`, which the validator uses only as an argument to the macroblock/tile helper. | **PROVEN** (disjoint field sets) |
| 3 | If different, which value bounds the hardware? | Undetermined. `+0x28/+0x2c` are logged by the driver as `mapper[%d] %dx%d`; `+0x8c` is an unnamed 16-bit field; `+0x10` is a format selector. No static proof which of these, if any, is the DMA walk bound. | **SHAPE** |
| 4 | Direction split (DEST write / SRC read) | The same two register ids are written in both passes; the plane table is selected per direction (`+0x750` DEST, `+0x490` SRC); the surface DVA is stored per direction at `+0x98/+0xa0`. | **PROVEN** (table/regs), **CONFIRMED** (DVA offsets) |
| 5 | What is still assumed between "27.0 accepts over-extent" and "hardware writes past the plane"? | (a) the MSR tile walker advances `stride` bytes per macroblock row over `ceil(planeH/tileH)` rows; (b) the helper really programs MSR registers. Neither is statically established here. | **SHAPE** |

---

## 1. Binaries and receipts

| Tag | Image | Notes |
|---|---|---|
| M2S-270 | `$T/opencode/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, binary `46b8cc10...ee7dfb` | validator `0xfffffff009090ec8`; caller `0xfffffff0090ec2d0`; store `.zword` |
| KC-270 | `$T/opencode/zw_swarm3` import of `<samples>/ds270/kernelcache.macho` | kernel base `0xfffffff007004000`; `com.apple.kernel` fileset image |
| M2S-273 | `$T/opencode/m2s273/com.apple.driver.AppleM2ScalerCSCDriver` | fixed validator, saved text `val273.txt` |

`T=<workdir>`. Commands used are in §9.
Chained kernel pointers `0x8011_0000_<low32>` resolve to `0xfffffff007004000 + low32`; this
formula is cross-checked against a known slot (`0xfffffff0080b0500` ->
`0xfffffff00a35ba6c`, an `IOSurface` accessor, consistent with `03_validator_arith.md`).

---

## 2. One input object for both consumers (PROVEN)

`sub_fffffff00914d764(request, direction)`:

```
uint64_t sub_fffffff00914d764(uint64_t x0, uint64_t x1) {
    return x0 + (uint64_t)((uint32_t)sub_fffffff0090cf918(x1) != 0 ? 0x490 : 0x750);
}
```

`sub_fffffff0090cf918(x) = (x == 1)`, so direction 1 (SRC) selects `request+0x490`,
direction 0 (DEST) selects `request+0x750`.

- **Validator** (`0xfffffff009090ec8`, `val270.txt:116`):
  `uint64_t *v17 = (uint64_t *)sub_fffffff00914d764(local_78, local_c4);`
  with `local_78 = x2` (the request) and `local_c4 = x1` (the direction).
- **Register programming** (`0xfffffff0090ec2d0`, `read_ec2d0.txt:18`):
  `bl 0xfffffff00914d764` with `x0 = x3` (request) and `x1 = x2` (direction),
  returning `v1`, the source of every register field in §3.

Same function, same arguments, same instance. The validator's plane-table fields
(`+0x0c` count, `+0x10`, `+0x18` stride, `+0x200[]`, `+0x90` surface) and the register payload
fields (`+0x10`, `+0x8c`, `+0x28`, `+0x2c`, `+0x90`) are different offsets of the same object.

---

## 3. Plane-table field map

All offsets are into the direction's plane table (`request+0x490` / `request+0x750`).

| Off | Type | Read at | Meaning | Evidence | Grade |
|---|---|---|---|---|---|
| `+0x00` | u64 | `0x90e8404` (`ldr w2,[x23]`) | first qword, sent as payload to `0x31b00000`/`0x31b00008` | instruction | **PROVEN** as payload; meaning unknown (**SHAPE**) |
| `+0x0c` | u32 | validator loop bound (`val270.txt:120,151`) | number of planes in the loop | instruction | **PROVEN** |
| `+0x10` | u32 | `0x90ec324` (`ldrh`), validator `local_9c` | first argument of `sub_fffffff00905e8b8`, a jump-table dispatch on `x0 <= 0x41`; the sibling `sub_...05e8c0` returns tile dim 16/32 | instructions | **PROVEN** as format/selector; exact name **SHAPE** |
| `+0x18` | u32 | validator `val270.txt:144` `v32 = *(uint32_t*)(v17+0x18)` | the stride used in `extent = rows*stride*T`; logged by the driver as `ActualStride` (`0xfffffff00761ccd8`) | instruction + string | **PROVEN** |
| `+0x28` | u32 | `0x90ec32c`, `0x90e8408` | high 16 of geometry word; logged as `mapper[%d] %dx%d` width (`mapBufferOnDartGatedIfNeeded`, `0xfffffff00762dc95`) | instruction + string | **PROVEN** as log operand; "mapper dim" **CONFIRMED** |
| `+0x2c` | u16 | `0x90ec330`, `0x90e840c` | low 16 of geometry word; logged as mapper height | instruction + string | **PROVEN** as log operand; **CONFIRMED** |
| `+0x8c` | u32 (low 16 used) | `0x90ec320`, `0x90e8400` | high 16 of the other payload word | instruction | **PROVEN** as payload; meaning unknown (**SHAPE**) |
| `+0x90` | u64 | `0x90ec314`; validator `v17[0x12]` | IOSurface object handed to every IOSurface accessor | instruction | **PROVEN** |
| `+0x98` / `+0xa0` | u64 | `0x90ef9e8` `v5 = v1 + (...? 0x98 : 0xa0); *(u64*)v5 = DVA` | per-direction surface DVA | instruction; mapping per `M2S_OOB_PRIMITIVE.md` §3 | **PROVEN** store; DEST/SRC assignment **CONFIRMED** |
| `+0x128`, `+0x168`, `+0xa8` | arrays | validator prologue (`val270.txt:40-60`) | prefix sentinel arrays | instruction | **PROVEN** |
| `+0x200` | u32[] | validator `local_98`; `== 1` selects tile height 32 | per-plane macroblock flag | instruction | **PROVEN** |

**The key negative (PROVEN):** the validator's stride `+0x18` is not among the fields read at
`0x90ec320-0x90ec334` or `0x90e8400-0x90e8410`.

---

## 4. Register payload construction, instruction-exact

### 4.1 Geometry, `0x31b200ec` (`read_ec2d0.txt:19-32`)

```
0xfffffff0090ec314  ldr  x22, [x0, #0x90]        ; surface object
0xfffffff0090ec318  ldr  w19, [x20, #0x428]      ; request slot/id
0xfffffff0090ec31c  ldrsw x1, [x20, #0xd2c]      ; request key  -> register key
0xfffffff0090ec320  ldr  w8,  [x0, #0x8c]
0xfffffff0090ec324  ldrh w9,  [x0, #0x10]
0xfffffff0090ec328  orr  w2,  w9, w8, lsl #16    ; w2 = (p[0x8c]<<16) | p[0x10]
0xfffffff0090ec32c  ldr  w8,  [x0, #0x28]
0xfffffff0090ec330  ldrh w9,  [x0, #0x2c]
0xfffffff0090ec334  orr  w3,  w9, w8, lsl #16    ; w3 = (p[0x28]<<16) | p[0x2c]
0xfffffff0090ec338  mov  w0,  #0xec
0xfffffff0090ec33c  movk w0,  #0x31b2, lsl #16   ; register id 0x31b200ec
0xfffffff0090ec340  mov  x4,  x19
0xfffffff0090ec344  mov  x5,  #0x0
0xfffffff0090ec348  bl   $+0xa70c0               ; -> 0xfffffff009193408
```

### 4.2 Address, `0x31b400ec` (`read_ec2d0.txt:59-82`)

```
0xfffffff0090ec3b4  ldrsw x20, [x20, #0xd2c]     ; request key
0xfffffff0090ec3b8  ldr   x21, [x21, #0x190]     ; M2S object field 0x190
0xfffffff0090ec3bc  mov   x0,  x22
0xfffffff0090ec3c0  bl    $+0xa6da8              ; surface accessor
0xfffffff0090ec3d4  ldr   x8,  [x16, #0xb0]!
0xfffffff0090ec3dc  blraa x8, x16               ; returns plane base DVA
0xfffffff0090ec3e0  mov   x3,  x0
0xfffffff0090ec3e4  add   w0,  w26, #0x20, lsl #12 ; w26 = 0x31b200ec -> 0x31b400ec
0xfffffff0090ec3e8  mov   x1,  x20
0xfffffff0090ec3ec  mov   x2,  x21
0xfffffff0090ec3f0  mov   x4,  x19
0xfffffff0090ec3f4  mov   x5,  #0x0
0xfffffff0090ec3f8  bl    $+0xa7010              ; -> 0xfffffff009193408
```

### 4.3 Same fields, sibling function `0xfffffff0090e833c` (`0x90e8400-0x90e8424`)

`sub_fffffff0090e833c` authenticates the same plane table
(`v5 = (struct ...*)sub_fffffff00914d764(x1, 1)`, struct fields `+0x28/+0x2c/+0x8c/+0x90`)
and programs `0x31b00008` with the same packing:

```
0xfffffff0090e8400  orr  w1, w9, w8, lsl #16     ; w9 = [request+0xd2c] low16, w8 = p[0x8c]
0xfffffff0090e8404  ldr  w2, [x23]               ; p[0x00]
0xfffffff0090e8408  ldr  w8, [x23, #0x28]
0xfffffff0090e840c  ldrh w9, [x23, #0x2c]
0xfffffff0090e8410  orr  w3, w9, w8, lsl #16
0xfffffff0090e8414  mov  w0, #0x8
0xfffffff0090e8418  movk w0, #0x31b0, lsl #16   ; 0x31b00008
0xfffffff0090e841c  mov  x4, x24
0xfffffff0090e8420  mov  x5, #0x0
0xfffffff0090e8424  bl   0xfffffff009193408
```

So `p[0x28]`/`p[0x2c]` and `p[0x8c]` are consistently programmed as a 16-bit pair and a
16-bit high field across `0x31b00000`, `0x31b00008`, `0x31b200ec` - the shape of hardware
register fields, not of the validator's byte-extent arithmetic.

---

## 5. What the register helper is - and is not

### 5.1 The stub and its static target

`0xfffffff009193408` (raw bytes `f178ffb0 31c21991 300240f9 110a1fd7`):

```
0xfffffff009193408  adrp x17, $-0x10e3000      ; 0xfffffff0080b0000
0xfffffff00919340c  add  x17, x17, #0x670      ; 0xfffffff0080b0670
0xfffffff009193410  ldr  x16, [x17]
0xfffffff009193414  braa x16, x17              ; authenticated tail call
```

Slot `0xfffffff0080b0670` (M2S `__DATA_CONST`) holds the chained fixup
`0x80110000040a95e0` -> target `0xfffffff00b0ad5e0`, `target_image = com.apple.kernel`
(`zword kernel --view pointer --address 0xfffffff0080b0670`). The `IOSurface` slot
`0xfffffff0080b0500` resolves by the same method to `com.apple.iokit.IOSurface`.

At `0xfffffff00b0ad5e0` the code reads (via `zword decompile`, image `com.apple.kernel`):

```
0xfffffff00b0ad5e0  bti   c
0xfffffff00b0ad5e4  mrs   x8, tpidr_el1
0xfffffff00b0ad5e8  cbz   x8, +0x10
0xfffffff00b0ad5ec  ldr   x5, [x8, #0x4e8]     ; current thread
0xfffffff00b0ad5f4  b     +0xbf4               ; -> 0xfffffff00b0ae1e8
```

and the body at `0xfffffff00b0ae1e8` references the literals
`0xfffffff0070655c3 = "machine_routines_common.c"`,
`0xfffffff007065610 = "ml_set_interrupts_enabled_with_debug"` and
`0xfffffff0070655dd = "%s: debug exceptions enabled in kernel mode @%s:%d"`.
The function is `ml_set_interrupts_enabled_with_debug(boolean_t enable, boolean_t debug)`
(public XNU `osfmk/arm/machine_routines_common.c` has the same panic and the same
`DAIF`/`current_thread()` structure).

### 5.2 The contradiction

- The 74 static call sites of `0xfffffff009193408` (paged 64 of 74 via
  `zword caller-args --arg 1`) all pass a `0x31bxxxxx` constant in `x0`
  (`0x31b40100, 0x31b40108, ..., 0x31b00000, 0x31b200ec, ...`; no sampled site passes 0/1
  or a pointer).
- `ml_set_interrupts_enabled_with_debug` takes booleans; it has no register-write behaviour.
- `g_fffffff0080b0670` has exactly one reference (the stub's `add x17,#0x670`), so no static
  writer was found in a **partial** reference index.

Possible explanations, none proven: (a) the slot is patched during kext init (M2S
`__DATA_CONST` is writable until lockdown), with the static value a default; (b) the stub
table is shared/dispatched differently than the raw fixup suggests. Grade of "the helper is
a hardware register writer": **UNPROVEN** (contradicted by the static target, supported only
by call-site intent). Grade of "the static target is `ml_set_interrupts_enabled_with_debug`":
**PROVEN** (fixup + string evidence).

---

## 6. Does check-pass imply OOB DMA?

The chain needs four links:

1. **The validator accepts `extent > planeSize`.** **PROVEN** (`b.lo` at `0xfffffff009091264`,
   `M2S_OOB_PRIMITIVE.md` §2.1).
2. **The accepted extent is what the hardware writes.** Apple's 27.3 message calls the
   quantity `tiled write extent` and the comparand `plane tile-data size`
   (`0xfffffff007632180`) - evidence that the driver's model equates extent with the write
   footprint. **CONFIRMED as the driver's model**, not as hardware behaviour.
3. **The register programming realises that footprint.** **NOT established.** The register
   payloads carry `+0x10/+0x8c/+0x28/+0x2c` (and a DVA), not the validator's `+0x18` stride or
   its row count; the helper's identity is unresolved (§5). The fields that *are* programmed
   are 16-bit pairs whose hardware meaning is not named anywhere in the kext.
4. **The DART mapping is surface-sized so the overflow leaves the plane.** Handled by
   `04_dart_placement.md`; this document does not re-prove it.

Against a naive "validator gates the hardware" reading, the control flow in `0xec2d0` also
shows:

- the geometry write (`0xec348`) happens **before** the validator call (`0xec478`);
- after a validator failure (`0xec47c cbnz w0 -> 0xec3a0`) the code still reaches the DVA
  write at `0xec3b4` (via `0xec49c -> 0xec3b4`), and returns the error at the end;
- a bypass path reaches the DVA write without the validator at all: if
  `[request+0xcfc] & 1` and `sub_fffffff0090cf908(direction)` (= `direction == 0`) then
  `0xec360 -> 0xec3b4`.

So "the validator gates the per-direction plane programming" (`M2S_OOB_PRIMITIVE.md` §0 row 1)
is **REFUTED** as stated; the validator's return value only selects an extra log/error code on
this path. (The geometry register is written for every request regardless of the check.)

**Verdict: `check-pass => OOB DMA` is UNPROVEN (SHAPE).** The static evidence proves the
arithmetic bypass, the shared input object and the presence of an MSR-programming call
sequence, but not that the programmed geometry is derived from the validator's stride/rows.

---

## 7. Direction split

- `0xec2d0` runs once per direction (caller `0xfffffff0090ea094`: `v71 = 0` at
  `decomp_ea094.txt:260`, call at `:262`, then `v70 = v9; v71 = 1` at `:392-393` and a second
  iteration gated on `!(v70 & 1)` - i.e. direction 1 runs only if direction 0 succeeded).
- The direction chooses the plane table (`+0x750` DEST / `+0x490` SRC, §2) and the DVA slot
  (`+0x98`/`+0xa0`, `0xfffffff0090ef9e8`).
- The same two register ids are written in both passes; `0x31b400ec` receives the DVA in both.
  For SRC the DMA is a read of the source plane, for DEST a write - the registers are symmetric,
  the data direction is a property of the scaler's pipeline, not of this function.
- Grade: **PROVEN** for the per-direction invocation and table selection; **CONFIRMED** for
  the DVA slot assignment and read/write direction.

---

## 8. The remaining assumption, precisely

Between "27.0 accepts an over-extent" and "hardware writes past the plane" there is exactly
one hardware-model assumption:

> The MSR tile engine walks the plane starting at the programmed base DVA, advancing
> `stride` bytes per macroblock row, for `ceil(planeHeight / tileH)` rows, writing
> `tileW*tileH` bytes per tile - i.e. its footprint is `rows*stride*tileH`, the validator's
> `extent`.

What the static binary proves is the left-hand side of the model's *inputs* (stride, plane
height, tile dims) and that a register-programming call sequence exists. It does not prove
that the programmed fields encode that walk. To close it:

1. Resolve the real runtime target of `0x9193408` (find the init-time writer of
   `0xfffffff0080b0670`, or a HAL object vtable entry that replaces it) and decode the
   register field layout from it.
2. Or read back `0x31b200ec` / `0x31b400ec` (and the pitch register) on the device for a
   crafted surface and compare with `stride`, `rows`, `+0x28`, `+0x2c`.
3. Or find any register write whose payload contains `plane table +0x18`; none was found in
   `0xec2d0`, `0x9065ba4` or `0x90e833c`.

Until then the honest grade is **SHAPE**, not PROVEN.

---

## 9. Reproduce

```bash
T=<workdir>
cd $T/m2s270
# plane table selector
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff00914d764 --store .zword
# register payload sites
zword instructions-at 46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb 0xfffffff0090ec338 --store .zword --count 8
zword instructions-at 46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb 0xfffffff0090e8400 --store .zword --count 22
# 74 call sites and their x0 values
zword xrefs com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff009193408 --store .zword
zword caller-args --arg 1 com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff009193408 --store .zword
cd $T/opencode/zw_swarm3
# slot -> kernel target, then strings at the target
zword kernel <samples>/ds270/kernelcache.macho --view pointer --address 0xfffffff0080b0670 --store .zword
zword kernel <samples>/ds270/kernelcache.macho --view find --query 0xfffffff00b0ad5e0 --store .zword
```

---

## 10. Grade summary

| Claim | Grade |
|---|---|
| Validator and register payloads read the same plane table instance | **PROVEN** |
| Validator stride is plane-table `+0x18` (`ActualStride`) | **PROVEN** |
| Register payload composition (`+0x10/+0x8c/+0x28/+0x2c`, key `+0xd2c`, slot `+0x428`, DVA) | **PROVEN** |
| `+0x28/+0x2c` are the pair logged as `mapper[%d] %dx%d` | **PROVEN** (log operands) |
| `0x31b2/0x31b4/0x31b0` constants are hardware register ids | **CONFIRMED** (all sampled call sites, 64/74; no field layout) |
| Stub `0x9193408` statically targets `com.apple.kernel` `0xb0ad5e0` (`ml_set_interrupts_enabled_with_debug`) | **PROVEN** |
| The helper is a register writer at runtime | **UNPROVEN** (contradicted statically) |
| Validator gates the register programming | **REFUTED** |
| `check-pass => OOB DMA` | **UNPROVEN / SHAPE** |
