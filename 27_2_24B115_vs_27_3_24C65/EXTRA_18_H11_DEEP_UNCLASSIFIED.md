# H11_DEEP_UNCLASSIFIED.md — the 92 H11-named unclassified H16 ANE changes, memory-relevant subset, read for a kernel-memory OOB write (CVE-2026-113923)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's hardware and Apple's publicly-shipped firmware; static
> analysis only (no code run on device, no ANE selector called). Every claim cites a
> checkable artifact (SHA-256, function VA, instruction text or pseudocode line). Re-verify
> before trusting. Nothing here is a weapon.

## Question

`16_ane_gap/H11_NAME_MAP.md` named 92 changed 27.2→27.3 H16 functions from H11 symbols and
found them unclassified. This report takes that set, filters it to memory-relevant names,
diffs every pair at instruction level, and asks: **is any of them a kernel-memory OOB write
that CVE-2026-113923 could be?**

Short answer: **no.** No pair in the set adds a bound that guards a store index, and the
memory-related changes are struct-layout shifts, vtable/lifetime refactors, logging-table
churn and one signed-count normalisation. Details and receipts below.

## Sources

| side | artifact | id |
|---|---|---|
| H16 27.2 (24B115) | `<firmware>/ane/24B115/com.apple.driver.AppleH16ANEInterface` (also `<import-root>/ANE_24B115`) | sha256 `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| H16 27.3 (24C65) | `<firmware>/ane/24C65/com.apple.driver.AppleH16ANEInterface` (also `<import-root>/ANE_24C65`) | sha256 `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| H11 10.14.2 (names) | `/System/Library/Extensions/AppleH11ANEInterface.kext` on this Mac | symbol table |
| pair list | `<workdir>/h11h16_map/gaprows.tsv` + `named91.json` | 92 rows |
| toolchain | `xcrun llvm-objdump -d` (Xcode), `zword` MCP (`decompile`), local `mo.py` Mach-O parser | — |

Both hashes equal the ones `H11_NAME_MAP.md` used, so this is the same artifact pair as the
earlier ANE deliverables. Note: the pair list has **92** rows where `H11_NAME_MAP.md` says 91
(unique 27.2 and 27.3 VAs, no duplicates). The one-row difference is a counting discrepancy
in the earlier doc, not a different set; every row below is identified by VA.

## Method

1. **Selection** (`<workdir>/h11h16_map/filter91.py`): `kind == changed`, `cited == 0`,
   `name != ""` from `gaprows.tsv` → 92 pairs.
2. **Instruction-level pair diff** (`pairdiff.py`): full `llvm-objdump` text disassembly of
   both binaries, sliced by `LC_FUNCTION_STARTS`/pair sizes, normalised per instruction
   (`adrp`+`add`/memory operands resolved to section+offset or string content, branch targets
   made relative, leftover absolute addresses made section-relative), then
   `difflib.SequenceMatcher` on the normalised sequences. Full diffs:
   `<workdir>/h11h16_map/pairdiff_all.txt`.
3. **Refined triage** (`triage.py`): unsigned-bound idioms (`cmp/subs/tst` + `b.hi/hs/lo/ls`)
   present in 27.3 but not 27.2, non-stack store destinations that changed, new index
   arithmetic (`madd`, `add ..., lsl/sxtw`), new compare immediates.
4. **Guard→store dataflow-lite** (`guards.py`): for each *new* compare on register `R`, look
   within ±24 instructions in the 27.3 body for an index computation fed by `R` and a store
   through it. That is the OOB-write shape.
5. **Semantic delta + manual read** (`semdelta.py`, `newconsts.py`): per pair, added/removed
   instructions with call/address noise dropped, then both-side reading of 17 functions
   (including a `zword decompile` of both sides of the Zin parser).

## 1. Memory-relevant filter

- **Strict keyword filter on the H11 name** (the task's list: alloc, free, copy, map, page,
  dart, buffer, descriptor, wire, seg, slot, table, index): **15 of 92**.
- **Extended memory-semantic filter** (adds surface, cache, resource, release/retain,
  init/deInit, load, prepare/unprepare, descriptor fill, serialize/deserialize, parse):
  **41 of 92**.
- The rest are perf-controller, signpost, clock, duty-cycle and recommendation functions.

## 2. Results

Across **all 92** pairs the guard→store pass yields **no real hit**:

| register `R` newly compared | store through `R` within ±24 insns? | after reading | verdict |
|---|---|---|---|
| `ZinComputeInitTextPropertySection` (6 sites) | yes, struct init at `[x9]…[x9,#0x2c]` | the compare is the 4-entry table gate of the logging path (`cmp x9, w9, sxtw` / `csel` / `movk #0x2bad`), not a bound on the store | artifact |
| `ANEProgramResource::validateCpuSubtype` | yes, `strb w9, [x8, #0x2ca]` | same logging-table gate; the store is a one-byte state flag | artifact |
| `ANEClientDeviceCore::setClientHint_locked` | yes (pre-locality pass) | `cmp w8, #0x100` is a 256-bit bitmap walk (`lsr w9, w8, #6` / `ldr x11, [x26, w9, uxtw #3]` / `lsl x10, x24, x8`), fixed 256-iteration loop over a stack bitmap | artifact |
| `ANEProgramResource::getStatsBufferSize` | yes (pre-locality pass) | index is still capped at 4 (`cmp x22, #0x3`), unchanged | artifact |

**Flagged as OOB write: 0.** **Flagged as a new bound of any kind: 0.**

## 3. The memory-relevant functions read in full (both sides)

`Δ` = 27.3 size − 27.2 size. Grade PROVEN = both bodies read line by line against the
normalised diff; SHAPE = automated passes only.

| H11 name | 27.2 VA | 27.3 VA | size | what actually changed | verdict | grade |
|---|---|---|---|---|---|---|
| `ANEHWDevice::ANE_processIspAneNetworkSurfaceUnMap` | `0xfffffff008c7da2c` | `0xfffffff008d604e8` | 0x398→0x3cc | 27.2 inlines `autda`/`xpacd`/`brk #0xc472` + `ldr x8,[x16,#0x18]`; 27.3 calls helper `sub_fffffff008d2af30` and adds `cbz x0`. Device fields 0xa00→0xa50, 0x180→0x1c0, 0x938→0x988 | refactor + null check | PROVEN |
| `ANEClientDeviceCore::ANE_ProgramCheckAndPrewireBuffers` | `0xfffffff008cc8074` | `0xfffffff008c701dc` | 0x704→0x704 | identical compares modulo renaming (`cmp x27,x8;b.hs`→`cmp x28,x8`, `cmp w19,w8;b.lo`→`cmp w22,w8`); one added `cbz w19` before the descriptor fill; fill offsets 0x1090→0x1888 | layout + null check | PROVEN |
| `ANEScheduler::dartMap` | `0xfffffff008d7b898` | `0xfffffff008caa0ec` | 0x18c→0x3b0 | new `cmp w8,#0x4` mode gate, resource resolution with `shared_ptr` retain/release (`sub_fffffff008ce9450`/`…478`), extra vtable arg from `+0x68` | feature/refactor | PROVEN |
| `ANEProgramLegacyResource::dartMap` | `0xfffffff008d425fc` | `0xfffffff008d7efe4` | 0x1d4→0x124 | the whole per-slot loop is deleted (`cmp x8,#0x3`; `udiv`/`madd`; stores at `[x11,#0x80/0x50/0x20/0xb0/0xe0/0x140]`), replaced by `blraa` to vtable `+0xe0` | refactor into vcall | PROVEN |
| `ANEResource::_dartMap` | `0xfffffff008d5a5c0` | `0xfffffff008d98e74` | 0x328→0x35c | adds vtable call at `+0x588` before the map; same `b.lo`/`b.hi` set otherwise | refactor | PROVEN |
| `ANEResource::_wire` | `0xfffffff008d5a08c` | `0xfffffff008d98900` | 0x1d0→0x210 | new flag reads `[x19,#0x157]`/`[x19,#0x158]` and `and w8,w0,#7; cmp w8,#2; orr w9,w20,#0x80; csel w20,w9,w20,eq` → new wire-flag bit 0x80 | feature | PROVEN |
| `ANEProgramResource::getStatsBufferSize` | `0xfffffff008d47064` | `0xfffffff008d840a0` | 0x1a8→0x1cc | index loop still 4 entries (`cmp x22,#0x3`); new signed-count normalisation `cmp w21,#0; mov w9,#0x28; csel x9,x9,xzr,lt` for the mask/base | feature (negative count) | PROVEN |
| `ANEInferenceRequest::releaseMemCache` | `0xfffffff008d880f0` | `0xfffffff008ce29a8` | 0x27c→0x2ac | same signed-count normalisation; global mask read changed from `ldr w27,[x8]` to `ands w27,w8,#0xf` at `this+0x450c` | feature | PROVEN |
| `ANEHWDevice::ReleaseSharedMemorySurface` | `0xfffffff008c78f88` | `0xfffffff008d2ca0c` | 0x328→0x344 | offsets 0x9f8→0xa48, 0xa00→0xa50, 0x180→0x1c0; new authenticated epilogue `autibsp; eor x16,x30,x30,lsl #1; tbz x16,#0x3e; brk #0xc471` | layout + hardening | PROVEN |
| `ANEScheduler::freeLowLatencyCacheSlot` | `0xfffffff008d9eb60` | `0xfffffff008dd343c` | 0x110→0x128 | field shifts and relocated internal calls only | layout | PROVEN |
| `ANEInferenceRequest::freeLowLatencyCacheSlot` | `0xfffffff008d81f64` | `0xfffffff008cdcd2c` | 0x1c0→0x1c4 | `0xd1`→`0xb1`, `0x180`→`0x420`, `0x100`→`0x320`; mask `#0xf` added to a global read | layout | PROVEN |
| `ANEClientDeviceCore::ANE_GetMutableWeightsBuffer` | `0xfffffff008cc4834` | `0xfffffff008c6c788` | 0x2d4→0x2d8 | `mov w1,#0x200` (a new 512 argument) on the map call `sub_fffffff008c626ec`; same calls otherwise | feature | PROVEN |
| `ANEDataChainingRequest::processChainingStatsBuffer` | `0xfffffff008d97c74` | `0xfffffff008dcc5d8` | 0x224→0x22c | descriptor fill gains fields (`[x14,#0xed8]`, `[x14,#0xee8]`), shared_ptr retain/release | layout | PROVEN |
| `ANEScheduler::dartUnmapInactiveResource` | `0xfffffff008d918b0` | `0xfffffff008dc5ae4` | 0x1cc→0x1d4 | vtable call `+0x20` added, field read `+0x30`→`+0x38` | refactor | PROVEN |
| `ANEScheduler::unwireThreadFunction` | `0xfffffff008cd3948` | `0xfffffff008c7d304` | 0x550→0x564 | fields `0x310`→`0x318`, `0x318`→`0x320`; calls relocated | layout | PROVEN |
| `ZinComputeInitTextPropertySection` | `0xfffffff008ce3914` | `0xfffffff008cb14c0` | 0x930→0x97c | see §4 | refactor (same bounds) | PROVEN (bounds) / SHAPE (rest) |
| `ANEProgramResource::validateCpuSubtype` | `0xfffffff008d46498` | `0xfffffff008d83190` | 0xb8→0x158 | new `cmp w1,#0x14` + `(1<<subtype) & 0x1c8000` test, sets/clears `this+0x2ca`; core `cmp w1,[x8+0x90]` unchanged | feature (uANE detect) | PROVEN |

The other 75 pairs were covered by the four automated passes (§Method 2–5) but not read by
hand; their full instruction diffs are in `pairdiff_all.txt` and their per-pair signal counts
in `triage_summary.tsv`.

## 4. `ZinComputeInitTextPropertySection` — the one worth the detail

This is a parser of model-supplied program metadata (`ZinComputeInitTextPropertySection(const
ZinComputeProgram *const, ZinComputeProgramSne *const)` per its own embedded source string at
`0xfffffff007452f65`), so it is the highest-value target in the set. `zword decompile` was
read on both sides (`<import-root>/ANE_24B115` @ `0xfffffff008ce3914`,
`<import-root>/ANE_24C65` @ `0xfffffff008cb14c0`).

Its two real bounds are **identical on both sides**:

| bound | 27.2 | 27.3 |
|---|---|---|
| text size vs. segment size | `ldr x16,[x0,#0x800]; ldr x1,[x16,#0x20]; cmp x16,x1; b.lo fail` (`0xfffffff008ce3a20`) | `if (*(uint64_t*)(v22+0x200) < v24) { … return 0xfffffffb; }` |
| running offset vs. capacity | `ldr w16,[x0,#0x818]; add w2,w16,w10; ldr x16,[x20,#0x58]; cmp x16,x2; b.ls fail` (`0xfffffff008ce3a2c`) | `v25 = v22[0x206] + v12; if (x0->field_58 <= v25) { … return 0xffffffff; }` |

The pointer-region check `tst x16, #0xffc0000000000000` (paired with `movk …, #0xc8a2, lsl
#48`) also occurs **4× in both builds** of the function, so it is not new.

What is new is property-kind dispatch: `cmp w27, #{1,2,3,4,5,0xf,0x14}`, a bitmask
`(1<<kind) & 0x1c817f`, `ubfx #12,#3` / `ubfx #18,#5` field extraction and `mov w9,#0xff` /
`#0x1ff` width selection at `0xfffffff008cb1964`–`0xfffffff008cb1994`. Those select which
field of a descriptor is read and how wide it is; the destination is a fixed struct
(`str w23,[x9,#0x4]`, `str w10,[x9]`) with constant displacements. No new length check,
no indexed store, no changed destination base. **No OOB.**

## 5. Families of change across the set

1. **Struct growth / layout shift** (most pairs): fields move by 0x20–0x800
   (`0x9f8→0xa48`, `0xa00→0xa50`, `0x1090→0x1888`, `0x180→0x1c0`, `0xd1→0xb1`). Constant
   displacements only; no base or index change.
2. **Logging-table gate** `cmp wN,#0x3; b.hi; lsl; cmp; csel; movk #0x2bad`: recurs in
   nearly every flagged function on both sides. This is the source of almost all "new
   compare" noise.
3. **Vtable/lifetime refactor**: mapping and unmapping bodies replaced by calls into
   `ANEResource`/`ANEClientDevice` virtuals with `shared_ptr` retain/release
   (`sub_fffffff008ce9450` / `sub_fffffff008ce9478`).
4. **Signed-count normalisation**: `getStatsBufferSize` and `releaseMemCache` both add
   `csel x8, #0x28, xzr, lt` so a negative count indexes the mask at +0x28 and the array at
   +0x30 instead of +0/+0x8. Behavioural fix for a negative count; the loop index was and
   remains capped at 4, so it is not an OOB repair.
5. **Exclave / uANE feature landing**: new flags (`+0x2ca`, wire bit 0x80), new arguments
   (`#0x200`), helper calls.

## 6. CVE fit for CVE-2026-113923

CVE-2026-113923 is "OOB write; app may cause unexpected system termination **or corrupt
kernel memory**" per the 27.3 advisory. In the H16 ANE kext, an app-reachable kernel OOB
write must be a store into a kext/IOKit buffer whose index or length comes from the
app-supplied request or program metadata. Across these 92 functions:

- **No newly added bound guards a store index** (§2).
- **No store changed destination base or gained an attacker-derived index** (§3, §5).
- The only attacker-data parser in the set (`ZinComputeInitTextPropertySection`) has the
  same two bounds in 27.2 and 27.3 (§4).

So this set **does not fit 113923**. That agrees with
`01_apple_neural_engine/ANE_FINAL_VERDICT.md`, which already leaves 113923 UNMAPPED (no
proven kernel-memory OOB write in the ANE kext; the mapped ANE CVEs are 132465 and the
userspace Zin evaluator hardening). If 113923 is in the ANE area at all, the remaining
unexamined surface is the 411 unclassified **new** functions (Exclave/uANE/IPC2.0/RTGraph)
and the firmware, not these changed ones.

## 7. Limits

- 17 of 92 read by hand; the rest by the automated passes. The passes are targeted (bound
  idioms, guard→store, store-destination change, new constants), so a bound that appears
  without any of those shapes could be missed.
- The guard→store pass is a ±24-instruction window, not a real dataflow analysis.
- H11 names are string-overlap inferences (`H11_NAME_MAP.md` §1), may be wrong for a given
  function, and the two `setClientHint`/`ZinComputeInitTextPropertySection` hits show how
  easily a name can point at the wrong neighbouring code.
- Register allocation differs between builds, so "new compare" lists contain renames.
- Firmware was not diffed here.

## Grades

| item | grade |
|---|---|
| 92 named pairs selected, both-side instruction diff for each | PROVEN (scripts + `pairdiff_all.txt`) |
| 15 strict / 41 extended memory-relevant of 92 | PROVEN (name filter) |
| 0 pairs add a bound guarding a store index | CONFIRMED for the automated shape; PROVEN for the 17 read |
| Zin parser bounds identical 27.2/27.3 | PROVEN (both pseudocode + disassembly) |
| No OOB write in this set; does not fit 113923 | SHAPE (bounded by §7) |
