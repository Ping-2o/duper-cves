# K4 — does an app-supplied ANE program image reach a kernel write through the firmware command ring?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware, static
> analysis only, coordinated disclosure. Every claim cites a checkable artifact (kext VA,
> instruction bytes, firmware VA + disassembly). Re-verify before trusting.
>
> Grading (project convention): **PROVEN** = both-side instruction/pseudocode decisive ·
> **CONFIRMED** = one side proven, the other consistent · **SHAPE** = structural match only ·
> **UNMAPPED** = no defensible assignment.

**Question.** Walk the kernel-side builders of `sCSneCmdInferenceCall` and classify every store
into the command. In particular the descriptor arrays at `cmd+0x98` / `cmd+0x398` (32 × 0x18)
and the counts at `cmd+0x698` / `cmd+0x699`: can a program image set a count larger than 32 and
make the kernel or firmware walk past the array? Is there a kernel write past the 0x720-byte
command block or past the 32-entry arrays, reachable from an app-supplied program image?

---

## 0. Verdict

| Claim | Grade |
|---|---|
| The kernel writes **no** byte at `cmd+0x98`, `cmd+0x398`, `cmd+0x698` or `cmd+0x699` on the RT inference path | **PROVEN** for the 27.2/27.3 writers enumerated below; **CONFIRMED** for 27.0 (same H11 semantics + zero store-pattern hits in all three H16 builds) |
| The firmware event loops are capacity-guarded: index `0x20` → `brk #0x5512`, both 27.2 and 27.3 | **PROVEN** (disassembly) |
| A program image can set `nbrWaitEvt`/`nbrSigEvt > 32` and cause an event-array walk | **REFUTED** — the counts are never program-derived and the firmware traps |
| `sendInferenceCmd` copies `nbrSeg = prop[0xff0]` segment entries into the fixed 0x3898 property block with **no clamp** against its 65-slot capacity, in both 27.2 and 27.3 | **PROVEN** (instruction-level, both builds) |
| `nbrSeg` is the size of a program-metadata-derived segment vector | **CONFIRMED** (vector passed directly as the count) |
| A program image can make `nbrSeg > 65` (→ kernel write past the property block) | **SHAPE** — no clamp found, but a >65-segment program has not been produced/loaded |

**Bottom line:** the specific `+0x98/+0x398/+0x698/+0x699` hypothesis is **refuted**. The real
unbounded kernel-side copy in the same ring path is the **segment array copy** in
`ANEFirmwareManager::sendInferenceCmd`: the count comes from a program-metadata vector and is
never checked against the 65 entries that fit in `sCSneCmdInferenceCallProperty`. That is a
program-derived kernel heap write; whether a program with >65 segments can actually be loaded is
the one missing link (**SHAPE**).

---

## 1. Assets, IDs, conventions

Kext: `com.apple.driver.AppleH16ANEInterface` (kernelcache fileset member), aarch64. All kernel
addresses are collection vmaddrs.

| build | binary_id | size |
|---|---|---|
| 27.0 `24A435` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` | 1,910,000 |
| 27.2 `24B115` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` | 1,975,760 |
| 27.3 `24C65` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` | 2,123,720 |
| H11 sibling (symbols only) | `4c1d528acdf5422359ab2188bb23b4c59d819485702a5e0dcf4b82e0e0162e44` | 2,856,288 |

The H16 kext is stripped; semantic names come from the symbol-rich
`com.apple.driver.AppleH11ANEInterface` and are mapped to H16 by matching the decompiled
field pattern / call graph (receipts per row). The H16 function identities below were obtained
by following the segment-info callback's caller graph, not by guessing.

Workdirs (scratch, outside the repo):
`<repo>/<firmware>/<workdir>` = `<workdir>/ane`,
and the firmware carve `.../opencode/ane_gap/out{270,272,273}`.

---

## 2. The command object and every writer

`sCSneCmdInferenceCall` is 0x720 bytes. The firmware consumes it with a descriptor at
`cmd+0x38` (`{valid, addr, size}`) and event arrays at `cmd+0x98` / `cmd+0x398`; see
`01_apple_neural_engine/ANE_FIRMWARE_COMMANDS.md` §1 for the firmware-side layout.

### 2.1 `ANEFirmwareManager::sendInferenceCmd` (the ring writer)

H16 addresses (same function in all three builds; 27.0 from `ANE_FIRMWARE_COMMANDS.md` §2.5):

| build | function start | `stp x9,x10,[x24,#0x50]` |
|---|---|---|
| 27.0 | `0xfffffff008ce8ae4` | `0xfffffff008ce8f78` |
| 27.2 | `0xfffffff008c65e20` | `0xfffffff008c662b4` |
| 27.3 | `0xfffffff008d26844` | `0xfffffff008d26cd8` |

27.2, verbatim (`instructions_at`):

```
0xfffffff008c6625c  03e48052  mov  w3, #0x720              ; ANEFirmwareCommandBuffer ctor size
0xfffffff008c66260  d7f0ff97  bl   <ANEFirmwareCommandBuffer ctor>
0xfffffff008c66264  b80e40f9  ldr  x24, [x21, #0x18]       ; command buffer VA
0xfffffff008c66274  02e48052  mov  w2, #0x720
0xfffffff008c66278  dfee0494  bl   <memmove>                ; copy sCSneCmdInferenceCall into FW buffer
0xfffffff008c6627c  88808052  mov  w8, #0x404
0xfffffff008c66280  080b0079  strh w8, [x24, #0x4]         ; cmd+0x04 command id
0xfffffff008c66284  083b40b9  ldr  w8, [x24, #0x38]
0xfffffff008c66288  08010032  orr  w8, w8, #0x1
0xfffffff008c6628c  083b00b9  str  w8, [x24, #0x38]        ; cmd+0x38 bit0 = valid
0xfffffff008c66290  1f4300b9  str  wzr, [x24, #0x40]       ; cmd+0x40 = 0
0xfffffff008c66294  0a138752  mov  w10, #0x3898
0xfffffff008c66298  28008052  mov  w8, #0x1
0xfffffff008c6629c  084b00b9  str  w8, [x24, #0x48]        ; cmd+0x48 = 1
0xfffffff008c662b4  092b05a9  stp  x9, x10, [x24, #0x50]   ; cmd+0x50 = DVA, cmd+0x58 = 0x3898
```

27.3 is the same sequence shifted by `+0xc0a24`, with identical instruction words:
`0xfffffff008d26c80 mov w3,#0x720`, `0xfffffff008d26c98 mov w2,#0x720`,
`0xfffffff008d26ca4 strh w8,[x24,#0x4]`, `0xfffffff008d26cb0 str w8,[x24,#0x38]`,
`0xfffffff008d26cb4 str wzr,[x24,#0x40]`, `0xfffffff008d26cb8 mov w10,#0x3898`,
`0xfffffff008d26cc0 str w8,[x24,#0x48]`, `0xfffffff008d26cd8 stp x9,x10,[x24,#0x50]`.

These are the only stores to the command in this function. There is no store at `+0x98`,
`+0x398`, `+0x698` or `+0x699`.

### 2.2 `ANEProgramRTResource::buildFirmwareRTInferenceCallRequest` (the command builder)

H16 twins (found as callers of the segment callback):

| build | builder start | register/commit call |
|---|---|---|
| 27.2 | `0xfffffff008d4f6b0` | calls `0xfffffff008d83014` (registerRTCommand twin) |
| 27.3 | `0xfffffff008d8e330` | helper-based (below) |

27.2 direct stores into the command (`x27` = the 0x720 allocation):

```
0xfffffff008d4f740  681f00b9  str  w8, [x27, #0x1c]   ; program id
0xfffffff008d4f764  682300b9  str  w8, [x27, #0x20]   ; process id
0xfffffff008d4f76c  682700b9  str  w8, [x27, #0x24]   ; procedure id
0xfffffff008d4f774  682b00b9  str  w8, [x27, #0x28]   ; priority
0xfffffff008d4f77c  681b00f9  str  x8, [x27, #0x30]   ; uuid
0xfffffff008d4ff68  88008052  mov  w8, #4
0xfffffff008d4ff6c  687300b9  str  w8, [x27, #0x70]
0xfffffff008d4ff9c  684300f9  str  x8, [x27, #0x80]
0xfffffff008d4ffa4  696b40b9  ldr  w9, [x27, #0x68]
0xfffffff008d4ffa8  29010032  orr  w9, w9, #0x1
0xfffffff008d4ffac  69230d29  stp  w9, w8, [x27, #0x68]  ; +0x68 |= 1, +0x6c = w8
0xfffffff008d4ffc0  697b00b9  str  w9, [x27, #0x78]   ; w9 = 3
0xfffffff008d4ffc4  68ff08a9  stp  x8, xzr, [x27, #0x88] ; +0x88, +0x90 = 0
```

27.3 moved the same writes into two small helpers:

* `0xfffffff008ce6918` (25 lines): `+0x1c = x1`, `+0x20 = x2`, `+0x24 = x3`,
  `+0x28 = x4`, `+0x30 = x5`, `+0x68 &= ~1`.
* `0xfffffff008ce6944` (32 lines): `+0x70`, `+0x6c`, `+0x68 |= 1`, `+0x78 = 3`,
  `+0x80`, `+0x88`, `+0x90 = 0`.

No writer touches `+0x98`, `+0x398`, `+0x698` or `+0x699` in either build. `+0x98`/`+0x398`
appear only as `stack` offsets and struct field names in unrelated code.

---

## 3. Field classification of `sCSneCmdInferenceCall`

| offset | width | writer | class |
|---|---|---|---|
| `+0x04` | u16 | `sendInferenceCmd` (27.2 `0xfffffff008c66280`) | constant `0x404` |
| `+0x1c` | u32 | builder (27.2 `0xfffffff008d4f740`) | kernel-derived: program id from program resource |
| `+0x20` | u32 | builder | kernel-derived: process id |
| `+0x24` | u32 | builder | request: procedure id (`x1[0x43]`) |
| `+0x28` | u32 | builder | request: priority byte |
| `+0x30` | u64 | builder | request: uuid |
| `+0x38` | u32 | `sendInferenceCmd` | descriptor valid bit OR'd onto the copied value |
| `+0x40` | u32 | `sendInferenceCmd` | constant 0 |
| `+0x48` | u32 | `sendInferenceCmd` | constant 1 |
| `+0x50` | u64 | `sendInferenceCmd` | kernel-derived DVA of property pool slot |
| `+0x58` | u64 | `sendInferenceCmd` | constant `0x3898` (property block size) |
| `+0x68..+0x90` | mixed | builder / helpers | RT-graph bookkeeping (bar counts, segment base, flags) |
| `+0x98..+0x397` | 32 × 0x18 | **none** | zero / allocator residue |
| `+0x398..+0x697` | 32 × 0x18 | **none** | zero / allocator residue |
| `+0x698` | u32 | **none** | packed wait/signal counts; zero / residue |
| `+0x699` | u8 | **none** | signal count; zero / residue |

Nothing at or beyond `+0x98` is ever written by the kernel on this path.

---

## 4. The event arrays and counts — the specific hypothesis is refuted

### 4.1 No kernel store

Searched all three H16 builds with `search_instructions` for every store width at those
displacements (`str w`, `strb w`, `strh w`, `str x`, `stp w,w`, `stp x,x`) at `0x698`/`0x699`:
**zero hits**. The 0x720 command's complete writer set (§2) also contains no such store, and
the command-buffer constructor explicitly `bzero`s its allocation before the copy
(`ANEFirmwareCommandBuffer::ANEFirmwareCommandBuffer`, H11 `0xfffffe000943aed0`; H16 27.2
`0xfffffff008c625bc`, 27.3 `0xfffffff008d134fc`, the trailing `bzero` thunk in both).

Consequently `nbrWaitEvt`/`nbrSigEvt` are never derived from the program image, the request,
or any app data. They are zero (or, if the kalloc-type source allocation is not zeroed,
allocator residue) and are overwritten by the 0x720 `memmove`.

### 4.2 The firmware guards the walk anyway

27.2 firmware (`h17_ane_fw_theia_d9x.macho`), wait loop at `0x477dc` and signal loop at
`0x47884`:

```
0x477dc  ldr  w8, [x19, #0x698]
0x477e0  tst  w8, #0xff
...
0x47824  ldr  w8, [x19, #0x698]
0x47828  add  x21, x21, #0x1
0x4782c  cmp  x21, w8, uxtb
0x47830  b.hs 0x47840            ; done when index >= count
0x47834  cmp  x21, #0x20
0x47838  b.ne 0x477f8
0x4783c  b    0x4789c            ; index == 32 -> brk #0x5512

0x47884  ldrb w8, [x19, #0x699]
0x47888  add  x21, x21, #0x1
0x4788c  cmp  x21, x8
0x47890  b.hs 0x478a0
0x47894  cmp  x21, #0x20
0x47898  b.ne 0x47858
0x4789c  brk  #0x5512
```

27.3 is the same guard at `0x47f28`–`0x47f40` (`cmp x21,#0x20; b.ne ...; brk #0x5512`).
A count >32 therefore ends in a firmware break, not an out-of-bounds walk.

**Verdict for this sub-question: REFUTED.** No program-image value reaches these counts, and
even a corrupted count is bounded by the firmware's own trap.

---

## 5. The unbounded copy that does exist: segments in the property block

### 5.1 The copy

`sendInferenceCmd` copies the 0x3898 property block, then copies `nbrSeg` segment entries of
0xa0 bytes each into it at `+0xff8`:

27.2 (`0xfffffff008c66140` onward):

```
0xfffffff008c66140  fbf24fb9  ldr  w27, [x23, #0xff0]   ; nbrSeg  <-- count, no clamp
0xfffffff008c66160  02ff8652  mov  w2, #0x37f8
0xfffffff008c66164  24ef0494  bl   <memmove>            ; property block copy
0xfffffff008c6616c  550500b4  cbz  x21, ...             ; no segment array -> skip
0xfffffff008c66170  3b050034  cbz  w27, ...             ; nbrSeg == 0 -> skip
0xfffffff008c66174  c8e23f91  add  x8, x22, #0xff8     ; destination base
0xfffffff008c66178  a00640ad  ldp  q0, q1, [x21]        ; first segment
...
0xfffffff008c661c8  800540ad  ldp  q0, q1, [x12]        ; loop body: read segment
0xfffffff008c661d8  0dc12b8b  add  x13, x8, w11, sxtw  ; destination = base + i*0xa0
```

27.3 (`0xfffffff008d26b64` onward) is byte-identical in the loop:

```
0xfffffff008d26b64  fbf24fb9  ldr  w27, [x23, #0xff0]
0xfffffff008d26b84  02ff8652  mov  w2, #0x37f8
0xfffffff008d26bc4  7f0b0071  cmp  w27, #0x2
0xfffffff008d26bd4  4b090a8b  add  x11, x10, x10, lsl #2
0xfffffff008d26bd8  ac160b8b  add  x12, x21, x11, lsl #5   ; source stride 0xa0
```

There is no compare of `w27` against 65 or any other bound, in either build.

### 5.2 Capacity

The property block is `0x3898` bytes (`cmd+0x58`). Segments start at `+0xff8`:

```
0x3898 - 0xff8 = 0x28a0 = 10400 bytes
10400 / 0xa0 = 65
```

So entries 0..64 fit; entry 65 (`i = 65`) starts at `0xff8 + 65*0xa0 = 0x3898`, exactly the
next block. `nbrSeg > 65` is a linear kernel write past the pool block.

### 5.3 Where the count comes from

`prop[0xff0]` is written by the segment-info callback from the **size of a segment vector**
that lives in the RTGraph runtime:

27.2 callback `0xfffffff008d5269c`:

```
0xfffffff008d526e4  15f10fb9  str  w21, [x8, #0xff0]    ; prop[0xff0] = count
0xfffffff008d526e8  08148052  mov  w8, #0xa0
0xfffffff008d526ec  a17ea89b  umull x1, w21, w8          ; allocation = count * 0xa0 (64-bit)
```

27.3 callback `0xfffffff008ce6bdc`:

```
0xfffffff008ce6c14  01f10fb9  str  w1, [x8, #0xff0]
0xfffffff008ce6c18  c87e7ed3  ubfiz x8, x22, #0x2, #0x20
0xfffffff008ce6c1c  0841218b  add  x8, x8, w1
0xfffffff008ce6c20  01e97bd3  lsl  x1, x8, #0x5          ; allocation = count * 0xa0 (64-bit)
```

The count is passed directly from the caller, computed as `(vector.end - vector.begin) >> 3`
with no comparison:

```
27.2  0xfffffff008d519d4  280102cb  sub  x8, x9, x2
      0xfffffff008d519d8  01fd43d3  lsr  x1, x8, #0x3
      0xfffffff008d519e0  2f030094  bl   0xfffffff008d5269c

27.3  0xfffffff008d90548  280102cb  sub  x8, x9, x2
      0xfffffff008d9054c  01fd43d3  lsr  x1, x8, #0x3
      0xfffffff008d90554  a259fd97  bl   0xfffffff008ce6bdc
```

The vector is the per-procedure pre-populated segment array returned by
`ANERTGraphRuntime::getPrePopulatedSegmentArray` (H11 `0xfffffe00094aafcc`; the H16 twins are
the functions called just above each callback site, `sub_fffffff008d61cb0` in 27.2 and
`sub_fffffff008da1d98` in 27.3, matched by call shape). Its elements are `SegmentInfo`
objects built by `ProcedureVariantInfo::populateSegmentInfo` (H11 `0xfffffe00094a7518`)
during program setup from the program's metadata. No cap on the vector size was found in this
pass.

### 5.4 27.2 vs 27.3

* The copy loop is instruction-for-instruction identical; **no clamp was added in 27.3**.
* The callback was refactored (`populateSegmentInfoCallback` in 27.3, with a `dumpVerbose`
  logging helper `0xfffffff008ce6fa8`); neither version checks the count.
* Both compute the segment-array allocation as `count * 0xa0` in 64-bit arithmetic.

### 5.5 What is missing for PROVEN

A program image that actually yields `nbrSeg > 65`, i.e. a procedure with more than 65
SegmentInfo entries that survives program creation. The property block's 0x3898 size shows
Apple's design capacity is 65; no kernel check enforces it on this path, but the vector size
has not been driven from a crafted image.

---

## 6. Grades

| Item | Grade |
|---|---|
| Command fields written by kernel: `+0x04,+0x1c,+0x20,+0x24,+0x28,+0x30,+0x38,+0x40,+0x48,+0x50,+0x58,+0x68..+0x90` | **PROVEN** (both 27.2 and 27.3 instruction lists) |
| No kernel store at `+0x98/+0x398/+0x698/+0x699` | **PROVEN** for the enumerated writers; search-wide **CONFIRMED** |
| Firmware event-loop guard (index 32 → `brk`) | **PROVEN** (27.2 and 27.3 disassembly) |
| Program image → event count | **REFUTED** |
| `sendInferenceCmd` segment copy unbounded vs 65-slot capacity | **PROVEN** (27.2 `0xfffffff008c66140…`, 27.3 `0xfffffff008d26b64…`) |
| `nbrSeg` = program-metadata vector size | **CONFIRMED** (direct argument; vector origin in RTGraph runtime) |
| Program image → `nbrSeg > 65` → kernel write past property block | **SHAPE** |

---

## 7. Limits

* The H16 function index is partial (undecoded gaps, indirect calls). "No store" is for the
  writers reached from the two ring functions and the instruction-pattern search, not a
  whole-kernel proof.
- The command source allocation (`kalloc_type` import) is not statically resolvable; whether it
  zeroes `+0x698` is inherited from XNU allocator semantics and not proven here. Either way the
  bytes are not program-image data.
* The segment vector's deserialisation (program image → vector) was not traced end to end; that
  is the missing link for the SHAPE.
* Addresses are vmaddrs of the specific builds in §1; a different kernelcache shifts them.

## 8. Reproduce

```sh
# kexts are staged in the zword import root as ANE_24A435 / ANE_24B115 / ANE_24C65
zword decompile <workdir>/ane/ANE_24B115 -- 0xfffffff008c65e20        # sendInferenceCmd 27.2
zword decompile <workdir>/ane/ANE_24C65  -- 0xfffffff008d26844        # sendInferenceCmd 27.3
zword instructions-at <workdir>/ane/ANE_24B115 0xfffffff008c66140 --count 40
zword instructions-at <workdir>/ane/ANE_24C65  0xfffffff008d26b64 --count 40
zword decompile <workdir>/ane/ANE_24B115 -- 0xfffffff008d5269c        # segment callback 27.2
zword decompile <workdir>/ane/ANE_24C65  -- 0xfffffff008ce6bdc        # segment callback 27.3

# firmware guard (MH_PRELOAD Mach-O carved from the IPSW)
otool -tv <workdir>/ane_gap/out272/h17_ane_fw_theia_d9x.macho | grep -A20 '^00000000000477dc'
otool -tv <workdir>/ane_gap/out273/h17_ane_fw_theia_d9x_release.macho | grep -A20 '^0000000000047f28'
```

---

# K4-A — pinning the `nbrSeg` overflow

> Same notice and grades as above. Follow-up to §5; no other repo file changed.

## A.1 `prop[0xff0]` — every writer, what it counts

`prop` is the `sCSneCmdInferenceCallProperty` pool block (0x3898). A store of `nbrSeg` at
`prop+0xff0` exists in exactly one function per build, the segment-info callback invoked by
`buildFirmwareRTInferenceCallRequest`:

| build | callback | store |
|---|---|---|
| H11 sibling | `__ZZN20ANEProgramRTResource…3$_2cl…` `0xfffffe000949ca98` | `prop[0xff0] = x1` (first call only) |
| 27.0 H16 | `0xfffffff008c5766c` | `0xfffffff008c576b4  str w21,[x8,#0xff0]` |
| 27.2 H16 | `0xfffffff008d5269c` | `0xfffffff008d526e4  str w21,[x8,#0xff0]` |
| 27.3 H16 | `0xfffffff008ce6bdc` | `0xfffffff008ce6c14  str w1,[x8,#0xff0]` |

A full `str w, mem:disp=0xff0` search returns only these (plus unrelated `str x` hits). The value
is the callback's first argument, and the caller computes it as a vector length:

```
27.2  0xfffffff008d519d4  280102cb  sub x8, x9, x2
      0xfffffff008d519d8  01fd43d3  lsr x1, x8, #0x3
      0xfffffff008d519e0  2f030094  bl  0xfffffff008d5269c

27.3  0xfffffff008d90548  280102cb  sub x8, x9, x2
      0xfffffff008d9054c  01fd43d3  lsr x1, x8, #0x3
      0xfffffff008d90554  a259fd97  bl  0xfffffff008ce6bdc
```

i.e. `nbrSeg = (vector.end - vector.begin) / sizeof(unique_ptr<SegmentInfo>)`. The vector is the
per-procedure pre-populated segment array (`ANERTGraphRuntime::getPrePopulatedSegmentArray`,
H11 `0xfffffe00094aafcc`). Each element is a `SegmentInfo` produced by
`ProcedureVariantInfo::populateSegmentInfo` (H11 `0xfffffe00094a7518`); the callback turns it
into one 0xa0-byte `sCSneSegmentProperty`.

**What enforces a maximum upstream: nothing found.** The checks on the path are:

* `getPrePopulatedSegmentArray`-side index checks: procedure index `< runtime->field_48` and
  `< (field_a8 - field_a0)/8`, else log/return or `__trap()`; segment pointer non-null.
* `validateProcedureId`: validates the procedure id, not a segment count.
* `ZinComputeInitProcedureSection` (program parser): `if (x0->field_78 > 0x80) return error`
  (procedure count), and segment indices are checked against the operation count with
  `ZinAssertImpl("Out of range procedure segment index")`. That is an index check, not a
  65-slot cap.
* No compare against 65 (or 0x41) at the callback call site, inside the callback, or in
  `sendInferenceCmd`.

The 0x3898 block size is a **storage layout**, not a runtime check.

## A.2 What a segment is, and the realistic maximum

A segment is not a layer. `SegmentInfo` is a per-procedure memory-range descriptor
(address/offset, size, flags, bar linkage); the firmware logs bars and segments separately
(`nbrBar=%d nbrSeg=%d`, 27.2 firmware `0x47570` region). A procedure is a graph partition, and
a model is split into procedures, so the per-procedure segment count is a property of how the
compiler partitions and legalises the graph.

What can be stated with evidence:

* The kernel-side capacity is **65** (`(0x3898-0xff8)/0xa0`); Apple's own property-block layout
  is sized for 65.
* No static cap on the vector was found in the kext, ANE services, or the compiler strings
  (`strings ANECompiler | grep -i segment` has `MaxSegmentSize`, `max-segment-size`,
  `Out of range next segment count`, but no per-procedure count limit tied to 65).
* Whether a normal CoreML/aned-compiled model ever exceeds 65 segments in one procedure is
  **not proven**. Large models are usually partitioned into more procedures rather than more
  segments per procedure, which is consistent with 65 being a design bound.

So "a normal model easily exceeds 65" is **not established**; a crafted or unusually large
procedure is the plausible route. That keeps the reachability at **SHAPE**, not PROVEN.

## A.3 What the overflow corrupts

The copy destination for entry `i` is

```
prop + 0xff8 + i*0xa0      (i = 0 .. nbrSeg-1)
```

For `i >= 65` this equals `next_block + (i-65)*0xa0` because a block is exactly
`0xff8 + 65*0xa0 = 0x3898`. Bytes written past the block end for `N = nbrSeg > 65`:
`(N-65)*0xa0`.

| N | bytes past block | reaches |
|---|---|---|
| 66 | 0xa0 | next block `+0x00..0xa0` (header) |
| 67 | 0x140 | next block header `+0x00..0x140` |
| 128 | 0x27c0 | whole next header (0xff8) + ~0x17c8 of its segment area |
| 155 | 0x3840 | all but 0x58 of the next block |
| 156 | 0x38e0 | next block fully + 0x48 into block+2 |

Each entry is a full 0xa0 copy (`v46[0..9]` = 10 × 16 bytes) of an `sCSneSegmentProperty` whose
content is derived from the program's segment descriptors. At N=128 the next block's
`+0xff0` (its own `nbrSeg`) is overwritten too, so a corrupted block can itself carry a huge
count and overflow again when it is handed out.

**Pool geometry (`ANEFirmwareManager::initializeInferenceRequestMemoryPool`, H11
`0xfffffe000943d150`):**

* surface size `v2 = round_up(x1 * 0x3898, page)` via `ANEHWDevice::AllocateSharedMemorySurface`;
  the whole surface is `bzero`ed;
* `FixedBlockSizeMemoryPool` object: `field_0 = x1` (blocks), `field_4 = 0x3898`,
  `field_8 = surface VA`, `field_10 = RingBuffer<u64>`;
* the ring is filled with `surface_base + i*0x3898` (`v13 += 0x3898` each iteration), so
  **blocks are contiguous by construction**;
* the RingBuffer storage and pool object are separate `IOMallocType` allocations, not inside
  the surface.

Therefore the immediate overflow target is the **next `sCSneCmdInferenceCallProperty` block**
in the same shared-memory surface (possibly another client's in-flight request), not free-list
metadata. If the overflowing block is the last one, the write crosses the page-rounded surface
end into whatever kernel VA follows (not mapped statically → **UNMAPPED**). The property pool is
a shared-memory surface mapped both to the CPU and the ANE/DART, so corrupted blocks are later
parsed by the firmware as well.

## A.4 27.0 / 27.2 / 27.3

The copy loop is the same shape in all three H16 builds: `sendInferenceCmd` is 303 pseudocode
lines in each, and each has the same `x2[0x3fc]` count load, `mov w2,#0x37f8` property copy and
the `nbrSeg`-driven 0xa0-stride copy (27.0 `0xfffffff008ce8ae4`, 27.2 `0xfffffff008c65e20`,
27.3 `0xfffffff008d26844`). The loop instructions in 27.2 and 27.3 are byte-identical
(`0xfffffff008c66140…` vs `0xfffffff008d26b64…`), and no assert or capacity check was added in
27.3 anywhere on the path (the 27.3 callback refactor changes the allocation expression and
adds a `dumpVerbose` log helper, but adds no count check).

## A.5 Verdict

| Claim | Grade |
|---|---|
| `nbrSeg` is a program-metadata segment-vector length, written once to `prop[0xff0]` | **CONFIRMED** |
| `sendInferenceCmd` copies `nbrSeg` entries into a 65-slot fixed block with no clamp | **PROVEN** (27.0/27.2/27.3) |
| Pool blocks are contiguous; overflow hits the next block, not ring metadata | **PROVEN** (H11 pool init) |
| A crafted program image with >65 segments is accepted and overflows | **SHAPE** — no cap found, but not driven with a real image |
| App-reachable kernel heap write | **SHAPE** overall (write PROVEN; input reachability unproven) |

**Input needed to test it:** a model/program image whose procedure has at least 66
`SegmentInfo` entries (one procedure, 66 segments), submitted through the normal
`ANE_ProgramSendRequest` path. With the pool count `[dev+0x3f70]` > 1, entry 65 lands in the
next property block; a canary in the next block's header turns this into a crash oracle. A
minimal PoC is a program image with 66 segments in one procedure, not a full model.

---

# K4-B — the lever that builds a >65-segment procedure

> Same notice and grades. Userspace images: `ANECompiler` 27.2 `ebcae1f7…`, 27.3
> `f5ceb4d1…`; `ANEServices` 27.2 `4c0fdd7d…`, 27.3 `e99133f0…`; `AppleNeuralEngine` 27.2
> `230688e9…`, 27.3 `afdc99d9…`.

## B.1 Where the vector is actually appended

The `SegmentInfo` vector is filled **in the kext**, not in the userspace frameworks. In
`ANERTGraphRuntime::processANEOperation` (H11 `0xfffffe00094af82c`, 161 pseudocode lines) the
loop at lines 94-138 walks the per-operation segment records:

```c
while (true) {
    if (local_b0.field_8 <= v13) __trap();                 // bound = record count
    uint32_t *v14 = *(uint32_t **)(local_b0.field_0 + v13 * 8);
    struct ... *v15 = *(uint64_t *)(v14 + 0x70);
    if (v15 != 0) {
        if (v16 >= (x2->field_70 - x2->field_68) >> 3) __trap();
        ...
        if ((uint64_t)((int64_t)(x2->field_58 - x2->field_50) >> 3)
              * 0xaaaaaaaaaaaaaaab <= v16) __trap();
        ProcedureVariantInfo::populateSegmentInfo(x2, v14 + 0x28, v15);
        ...
        emplace_back(&local_98);                            // append SegmentInfo to vector
    }
    v13 = v12; v12 = v30 + 1;
    if (v11 <= v13) break;
}
```

The append is the `vector<unique_ptr<SegmentInfo>>::emplace_back` lambda at line 121; the
element is built by `ProcedureVariantInfo::populateSegmentInfo` (H11 `0xfffffe00094a7518`) at
line 113. The loop bound `local_b0.field_8` is the number of segment records attached to the
operation graph node, and the vector it appends to is the per-procedure vector later read by
`getPrePopulatedSegmentArray`.

The userspace side only produces the operation graph that this parser consumes:

* `ANECompiler`: `ZinRTGraphCodegen` (27.3 `0x1ad410a14`) and
  `ANECCreateModelDictionaryFromRTGraph` (`0x1ac185c24`) emit the RTGraph metadata.
* `ANEServices`: the shared `ZinComputeProgram` parser
  (`ZinComputeProgramSharedMakeSegments<ZinComputeProgramRT>` `0x257f33bec`,
  `ZinComputeProgramSharedMakeSegmentsInit` `0x257f313a8`) reads the
  `ZinComputeProgramSegment` table from the program image.

No userspace symbol named `SegmentInfo`, `addSegment` or `ANERTGraphMetaDataSerializer`
exists; those strings are H16-only. So "the producer of the vector" is the kernel-side
`processANEOperation`.

## B.2 What determines the size

One `SegmentInfo` per non-null per-operation segment record. A segment record is a
**memory-range descriptor** (address/offset, size, flags, bar linkage), not a layer and not a
graph partition. The vector size therefore tracks the number of distinct memory ranges
(buffer/tensor spans, input/output/intermediate live ranges) that the procedure's operations
touch.

No compare against 65 exists in `processANEOperation` (the traps only check the record index
against the record count and the vector index against its own size), in the callback, or in
`sendInferenceCmd`. The 65-slot property block is a storage layout.

## B.2a Compile options, env vars, model properties

One debug knob names this area: **`KERNEL_SEGMENT_PER_PROCEDURE`** (ANECompiler string
`0x1ade558ae`, referenced from `ZinComputeMutableProgramAddKernelOperations` 27.3
`0x1ac486cec` and `ZinIrConstManager::BuildMachO` `0x1ad8f19ec`). It is read through
`ZinIrCompilerParameters::getAneDebugFlag` (`0x1ac32a2e8`), which:

* returns "unset" unless an internal-debug-build predicate is true (the predicate consults
  `com.apple.ane` and caches its result);
* parses the `ANE_DEBUG` environment variable (`ParseANEDebugEnvVar`) into a name→value map
  and looks up the requested flag.

Its use is a strictness check on kernel-region/procedure bookkeeping ("kernel region not
recorded in RTGraph: %s not used in procid: %zu"), not a cap on the segment count. It is off on
a customer device and is not an app lever.

No compile option, env var, or model property that caps a procedure at 65 segments was found in
ANECompiler, ANEServices, AppleNeuralEngine or the kext.

## B.3 Is >65 achievable from an app?

* The count is driven by the program image's per-operation segment records, which the app
  (through aned) supplies as a compiled model. A procedure with ≥66 records overflows.
* Whether a **normal CoreML model** reaches 66 in one procedure is **not proven**. The
  compiler partitions graphs into procedures (DRAM limits per procedure), which tends to keep
  the per-procedure count down, but no 65-cap was found.
* Minimal shape to try: one procedure containing ≥66 distinct bar-backed memory ranges, e.g.
  70+ independent elementwise ops each with its own input/output buffer so live ranges cannot
  be coalesced. The exact minimal op count is unknown (no fixed ops-per-segment ratio was
  recovered).
* If a normal model does exceed 65 it is app-reachable on the normal path, because the app
  never hands the driver a raw image: aned compiles and submits it.

## B.4 Crash-oracle plan

Preconditions: pool count `[dev+0x3f70] >= 2` (so our block has a successor), and one procedure
with N segments (`N >= 66`).

1. Build a model with a single wide procedure (many independent buffers). Verify the compiled
   image's per-procedure segment count offline (ANECompiler metadata) before running.
2. Submit one inference request. The `sendInferenceCmd` copy writes `(N-65)*0xa0` bytes past
   the property block.
3. Choose the size for the signature you want:
   * **N = 128**: 0x27c0 bytes overwrite the whole next block header (including its `+0xff0`
     count) and part of its segment area. Then submit a second request so the corrupted block
     is consumed.
   * **N large enough that `(N-65)*0xa0` crosses the whole pool surface**
     (`count*0x3898 + page padding`): the store runs into unmapped VA.
4. Expected signatures:
   * kernel **data abort on a write** with PC in `sendInferenceCmd` (27.2 around
     `0xfffffff008c661c8`, 27.3 `0xfffffff008d26bec`) and FAR at/after the property pool →
     confirms a store past the block/surface;
   * if the next block is consumed first, a kernel panic in the property-block consumer, or
     an ANE firmware assertion / `brk #0x5512` from the event guard when the corrupted counts
     are read;
   * a clean run or an unrelated refusal means either the segment list was split below 66 or
     the pool had no successor block.
5. Canary: the next block's header is not readable from userspace, so use the second
   request's behavior as the canary (it should change from success to panic/assert after the
   overflow). For a stronger oracle, have two concurrent in-flight requests so both property
   blocks are live when the overflow runs.

## B.5 Grades

| Claim | Grade |
|---|---|
| The vector is appended in `ANERTGraphRuntime::processANEOperation`, one per segment record | **PROVEN** (H11 lines 94-138) |
| Segment count = per-operation memory-range record count, no 65 cap in the kernel path | **PROVEN** (loop + traps read) |
| `KERNEL_SEGMENT_PER_PROCEDURE` is an ANE_DEBUG-only internal flag, not a count lever | **CONFIRMED** (string xrefs + `getAneDebugFlag` body) |
| A normal CoreML model can exceed 65 segments in one procedure | **SHAPE** — no cap found, no model built |
| App-reachable kernel heap write | **SHAPE** (write PROVEN, input reachability unproven) |

---

# K4-C — building a wide model and looking for the segment count offline

> Same notice. Work was done in `<workdir>` =
> `<workdir>/anemodel`; only this
> document was changed in the repo.

## C.1 The generator

`<workdir>/make_wide.py` builds two family shapes from one input `(1,3,32,32)`:

* `add`: N parallel 3x3 convolutions (3->4 channels, valid, 30x30), reduced by a chain of
  element-wise adds. N = 8, 16, 32, 64, 128.
* `concat4`: the same N branches concatenated on the channel axis in one `concat_nd`
  (rank-4 / `EXACT_ARRAY_MAPPING`), so all N branch outputs are live simultaneously.
  N = 8, 16, 32, 64, 128.

Example: `<venv>/bin/python make_wide.py 128 wide_models concat4`.
All ten models compiled with `xcrun coremlc compile <model>.mlmodel compiled_wide` and the
N=128 concat model was also executed (`predict` -> `out` shape `(1,512,30,30)`), so the family
is valid, not just parseable.

## C.2 Where the segment count can be read offline (it cannot)

A compiled `.mlmodelc` for these models contains only:

```
coremldata.bin                       (Core ML protobuf, incl. analytics/)
model/coremldata.bin
neural_network_optionals/coremldata.bin
metadata.json
model.espresso.net                  (JSON layer graph)
model.espresso.shape                (JSON blob shapes)
model.espresso.weights              (raw weights)
```

Searched every file of the N=128 artifacts (both family shapes) for `segment`, `nbrSeg`,
`ANERTGraph`, `hwx`, `procedure`, `ane`: no hit, and no file is a Mach-O or a `.hwx`. There is no
`model.mil` because a `neuralNetwork` model is not an ML Program. The ANE program (and therefore
the per-procedure segment table) is generated at load time by `aned` / `ANECompiler` from the
espresso graph; `coremlc` on macOS only emits the espresso artifacts above.

`strings coremlc` shows the ANE compile path exists in the tool (`espresso_ane_cache_has_network`,
`EspressoProfilingANEcompilerAnalytics`, `precompiled_segment_kernel_cpu`), but the ANE binary is
not written into the model directory, and a `predict` run on this Mac left no inspectable ANE
cache artifact. So the per-procedure `nbrSeg` is **not readable offline** from the compiled
model in this environment.

## C.3 Max found

Not measurable offline. What is known from the shape: the `concat4` N=128 model has 128
simultaneous live 30x30x4 branch outputs plus the concatenated output, and the `add` N=128 model
has 255 layers. If each distinct memory range contributes one segment record, both are far past
65; that is an expectation, not a measurement.

## C.4 On-device verification instead

1. Load `<workdir>/wide_models/ane_wide_128_concat4.mlmodel` (or the `add` variant) through the
   normal Core ML / ANE path on the target device.
2. Read the firmware/kext log. The ANE firmware already logs
   `nbrBar=%d nbrSeg=%d nbrWaitEvt=%d nbrSigEvt=%d` (27.2 firmware around `0x47570`), and the
   kext logs `send Inference cmd property dva:%llx numsegs=%u ...`. `numsegs`/`nbrSeg` for the
   procedure is the number to watch; >=66 is the trigger.
3. If it overflows, expect one of: kernel data abort on a write in `sendInferenceCmd`, a kernel
   panic while consuming the corrupted next property block, or an ANE firmware assertion /
   `brk #0x5512` from the event guard.
4. To make the crash deterministic, use a model whose procedure count stays small and whose
   segment count is large (the `concat4` shape), and run with the ANE pool count
   `[dev+0x3f70] >= 2`.

## C.5 Saved models

* Largest compiling model: `<workdir>/wide_models/ane_wide_128_concat4.mlmodel`
* Compiled: `<workdir>/compiled_wide/ane_wide_128_concat4.mlmodelc`
* Also kept: `<workdir>/wide_models/ane_wide_128_add.mlmodel` (255-layer variant)

## C.6 Grades

| Claim | Grade |
|---|---|
| Wide models up to N=128 build, compile and run | **PROVEN** (coremlc + predict receipts above) |
| The per-procedure segment count is absent from the offline `.mlmodelc` artifacts | **PROVEN** (all files searched; no ANE/hwx/segment metadata) |
| N=128 yields >65 segments in one procedure | **SHAPE** — expected scaling, not measured |
| On-device log (`nbrSeg`) or the crash oracle can decide it | Plan (executable) |

---

# K4-D — the on-device runner

> Same notice. One new file: `amskiy/poc_wide_ane.m` (Objective-C, ARC, iOS). No project or
> plist change; bundle id stays `com.example.calk1`.

## D.1 What the runner does

`amskiy/poc_wide_ane.m`:

1. Loads the compiled model `ane_wide.mlmodelc` with
   `MLModelConfiguration.computeUnits = MLComputeUnitsCPUAndNeuralEngine`.
   Path convention: the model is copied into the app container's `Documents/`:
   `xcrun devicectl device copy to --device 00008140-00055CCA0A78801C --domain-type
   appDataContainer --domain-identifier com.example.calk1 --source
   <compiled>/ane_wide.mlmodelc --destination Documents/`.
   The runner checks the literal `[NSTemporaryDirectory()/Documents]` path first, then the
   standard `NSDocumentDirectory` location, and exits if neither exists.
2. Builds the input `MLMultiArray` from `modelDescription.inputDescriptionsByName`
   (`multiArrayConstraint.shape` / `.dataType`) - no hard-coded shape.
3. Runs one single-threaded prediction (logged with latency), then
   `kConcurrentThreads = 2` threads x `kIterationsPerThread = 200` predictions on the same
   `MLModel`, so at least two ANE request property blocks are in flight at once.
4. Logs every prediction error and a final receipt to
   `Documents/kread_wide_ane.log` (`run.sh` retrieves `Documents/kread_*.log`).
5. Header carries the copy + `run.sh ios ... -seconds 40` commands.

Run:

```sh
cd amskiy && cp poc_wide_ane.m poc.m && \
TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 40
```

## D.2 Expected signatures

The runner is a crash oracle for the K4-A/K4-B overflow: at least two property blocks
in flight, then `nbrSeg > 65` overwrites the next block.

* **Positive:** kernel panic with a data abort on a write whose PC is in
  `sendInferenceCmd` and FAR at/after the ANE property pool; or a panic while consuming
  the corrupted next block; or an ANE firmware assertion / `brk #0x5512`.
* **Negative:** both threads complete 200 predictions without error - the compiled model
  was split into procedures under 66 segments, or the pool had no successor block. The
  kernel log's `nbrSeg`/`numsegs` value distinguishes these.

## D.3 Verification

```
xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
  -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_wide_ane.m
# exit 0, no diagnostics
```

---

# K4-E — trying to measure `nbrSeg` on this Mac

> Same notice. Work in `<workdir>` =
> `<workdir>/anemodel`. Only this
> document was changed in the repo.

## E.1 Harness

`<workdir>/mac_runner.m` (macOS, ARC) loads
`compiled_wide/ane_wide_128_concat4.mlmodelc`, sets
`MLModelConfiguration.computeUnits = MLComputeUnitsCPUAndNeuralEngine` (value 3), builds the
input from the model description, and runs three predictions:

```
loaded ane_wide_128_concat4.mlmodelc computeUnits=3
pred 0 -> ok err none
pred 1 -> ok err none
pred 2 -> ok err none
```

## E.2 lldb receipt (cannot break in the kext)

The writer symbol in the loaded kext (`nm -a H11ANE`, 10.14.2):

```
__ZZN20ANEProgramRTResource35buildFirmwareRTInferenceCallRequestER19ANEInferenceRequestjENK3$_2clEjPNSt3__110unique_ptrI11SegmentInfoNS3_14default_deleteIS5_EEEE
  0xfffffe000949ca98
```

Two attempts, launching our own harness under lldb:

```
(lldb) breakpoint set -n __ZZN20ANEProgramRTResource35...3$_2cl...
Breakpoint 1: no locations (pending).
WARNING: Unable to resolve breakpoint to any actual locations.

(lldb) target modules add <home>/zword/samples/h11h16/H11ANE
(lldb) breakpoint set -a 0xfffffe000949ca98
Breakpoint 1: address = 0xfffffe000949ca98
(lldb) run
...
Breakpoint 1: address = 0xfffffe000949ca98, locations = 1
  1.1: address = 0xfffffe000949ca98, unresolved, hit count = 0
```

A user-process debug session cannot place or service a breakpoint in kernel (KTRR-protected)
kext text: there is no kernel-debug connection, SIP is enabled, and the kext is not mapped in
the harness process. The breakpoint never resolves and never hits.

## E.3 os_log fallback (also no count)

The kext string exists (`"%s: %s: send Inference cmd property dva:%llx numsegs=%u %llu
statsSize:%llu"`), but neither a live stream nor a historical query captured it:

```
log stream --level debug --predicate 'eventMessage CONTAINS "numsegs" OR ... "nbrSeg" ...'
  -> only the filter banner, 0 messages
log show --last 2m --info --debug --predicate 'process == "aned" OR process == "ANECompilerService"'
  -> 487 lines, no nbrSeg / numsegs / Inference line
```

The firmware `nbrBar=%d nbrSeg=%d ...` line is not relayed to the user-visible log store.

## E.4 What the logs did show (and why the run is clean)

`ANECompilerService` logged for the 128-branch model:

```
Start of compilation of procedure: main
End of compilation of procedure: main
Multi-Flavor: Final state - bonded=false, nonbonded=false, rtgraph=not set,
              spatial_split=disabled, procedure_family=false
```

So the espresso `neuralNetwork` model compiles as **one procedure `main`**, but the RTGraph
flavor is **not set**. `ANERTGraphRuntime::getPrePopulatedSegmentArray` and the `nbrSeg` copy
in `ANEFirmwareManager::sendInferenceCmd` belong to the RTGraph path; this model does not take
it. That is the likely reason the device run of the 128-branch model was clean. The 32- and
64-branch `add` models likewise compile as one procedure `main` (same log line), with no
`nbrSeg` readable.

The compiled `model.hwx` does exist in
`/Library/Caches/com.apple.aned/<build>/ModelAssetsCache/mac_runner_unsigned/.../model.hwx`,
but it is root-only (`Permission denied`; no sudo available), so the count cannot be read from
it either.

## E.5 What a segment counts, and the model size needed

From K4-B: one `SegmentInfo` per non-null per-operation segment record; a segment is a
memory-range descriptor (address/offset, size, flags, bar linkage), not a layer. The count
scales with the number of distinct memory ranges a procedure touches.

To exceed 65 we need an **RTGraph-enabled** program (ML Program / `rtgraph` flavor) whose
procedure has >65 segment records. The current wide espresso model is the right width but the
wrong program kind. Minimal next experiment: convert the wide model to an ML Program, confirm
`rtgraph` is set in the Multi-Flavor log, then look for `numsegs=%u` in the kext log or the
firmware `nbrSeg` line.

## E.6 Measured counts

| model | procedure(s) | `nbrSeg` |
|---|---|---|
| 128-branch concat4 | `main` (1) | **not measured** |
| 64-branch add | `main` (1) | **not measured** |
| 32-branch add | `main` (1) | **not measured** |

## E.7 Grades

| Claim | Grade |
|---|---|
| lldb cannot break on the H11 kext from a user-process debug session | **PROVEN** (pending / unresolved breakpoint receipts) |
| The firmware `nbrSeg` line is not in the user-visible log | **PROVEN** (live + historical queries empty) |
| The 128/64/32-branch models each compile as one procedure `main` | **PROVEN** (ANECompilerService log) |
| The espresso model does not take the RTGraph path (`rtgraph=not set`) | **CONFIRMED** (compiler log) |
| Actual `nbrSeg` for these models | **UNMAPPED** — needs an RTGraph model plus a readable log, or root/kernel debug |

---

# K4-F — building an ML Program and checking whether it takes the RTGraph path

> Same notice. Work in `<workdir>` =
> `<workdir>/anemodel`. Only this
> document was changed in the repo.

## F.1 MIL source

`<workdir>/make_mlprogram_wide.py` (coremltools 9.0, MIL builder):

```python
@mb.program(input_specs=[mb.TensorSpec(shape=(1, 3, 32, 32))], opset_version=ct.target.iOS26)
def prog(x):
    branches = []
    for i in range(n):
        w = np.random.RandomState(i).rand(4, 3, 3, 3).astype(np.float32) * 0.1 - 0.05
        branches.append(mb.conv(x=x, weight=w, bias=np.zeros(4, np.float32),
                                pad_type="valid", name="conv_%d" % i))
    return mb.concat(values=branches, axis=1, name="cat")
```

then `ct.convert(prog, convert_to="mlprogram", minimum_deployment_target=ct.target.iOS26,
compute_units=ct.ComputeUnit.CPU_AND_NE)` and `xcrun coremlc compile` the `.mlpackage`.
Built and compiled for N = 8 and N = 128.

## F.2 rtgraph status: NO

All runs (espresso and ML Program) log:

```
Multi-Flavor: Final state - bonded=false, nonbonded=false, rtgraph=not set,
              spatial_split=disabled, procedure_family=false
```

The ML Program N=128 does reach the ANE anyway: E5RT writes a `main/main_ane/`
bundle and `aned`/`ANECompilerService` compiles `procedure: main_ane`
(`modelIdentityStr=ane_mlp_128_main__Op3_AneInference`, `programHandle` allocated,
`queueDepth=127`). But the ANE compiler is in **legacy macho format**, not RTGraph:
the strings in ANECompiler tie RTGraph to `--use-extended-macho-format`, and the
`options.plist` actually passed for our model contains only
`{"h13g": {"EnableLowEffortCPAllocation": true}}` (captured live from the E5RT tmp bundle).
There is no exposed CoreML/coremlc option to set extended-macho/RTGraph.

So the ML Program exercises ANE, but still not the `ANERTGraphRuntime` /
`buildFirmwareRTInferenceCallRequest` path where the `nbrSeg` copy lives.

## F.3 numsegs values: none observed

With the ML Program running on ANE:

* live `log stream --level debug` filtered on `numsegs`, `nbrSeg`, `send Inference cmd`:
  0 messages (only the filter banner);
* historical `log show --info --debug` over the same window: no such line.

The kext string `send Inference cmd property dva:%llx numsegs=%u ...` is never emitted at a
level the user session can see, so `numsegs` could not be recorded for N = 8, 32, 64, 100 or 128.

## F.4 What blocks the measurement

1. `nbrSeg` lives in the kernel-owned property block, whose ANE program is written to the
   root-only `aned` cache (`/Library/Caches/com.apple.aned/.../model.hwx`, `Permission denied`,
   no sudo).
2. lldb cannot break in KTRR-protected kext text from a user-process debug session (K4-E
   receipts).
3. The kext's `numsegs` os_log is not visible to the user session.
4. RTGraph is not enabled for models compiled through CoreML on this Mac, so the code that
   consumes `nbrSeg` is not even reached.

## F.5 Saved models

* ML Program N=128: `<workdir>/mlp_models/ane_mlp_128.mlpackage`
* compiled: `<workdir>/mlp_compiled/ane_mlp_128.mlmodelc`
* ML Program N=100: `<workdir>/mlp_models/ane_mlp_100.mlpackage`

## F.6 Grades

| Claim | Grade |
|---|---|
| The ML Program family builds, compiles and runs | **PROVEN** (coremlc + predict) |
| N=128 uses the ANE backend on this Mac (`main_ane`, `procedure: main_ane`) | **PROVEN** (aned/ANECompilerService log) |
| rtgraph is set for these models | **REFUTED** — log says `rtgraph=not set`, legacy macho |
| `numsegs` measured | **UNMAPPED** |

---

# K4-G — device runner accepts the ML Program model name

> Same notice. One file changed: `amskiy/poc_wide_ane.m`.

## G.1 Candidate list

`model_path()` now tries these names **in order**, first under
`[NSTemporaryDirectory()/Documents]` and then under the app container's
`Documents/` (`NSDocumentDirectory`), logging every candidate and the one used:

1. `ane_wide.mlmodelc`
2. `ane_mlp_128.mlmodelc`
3. `ane_wide2.mlmodelc`

Everything else (Core ML load with `MLComputeUnitsCPUAndNeuralEngine`, input built
from the model description, one warm-up prediction, then 2 x 200 concurrent predictions,
`Documents/kread_wide_ane.log`) is unchanged.

## G.2 Device command

Copy the ML Program compiled model under the first candidate name (or as
`ane_mlp_128.mlmodelc`; the runner now accepts either):

```sh
xcrun devicectl device copy to --device 00008140-00055CCA0A78801C \
  --domain-type appDataContainer --domain-identifier com.example.calk1 \
  --source <workdir>/mlp_compiled/ane_mlp_128.mlmodelc --destination Documents/
```

then:

```sh
cd amskiy && cp poc_wide_ane.m poc.m && \
TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 40
```

The device is iOS 27.0, whose ANE stack is newer than this Mac's H11; the point of
the run is whether it enables RTGraph for ML Programs where the Mac did not.

## G.3 Verification

```
xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
  -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_wide_ane.m
# exit 0, no diagnostics
```
