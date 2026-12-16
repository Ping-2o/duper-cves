# NEW_FUNCTIONS_TRIAGE.md — the 411 unclassified 27.3-new functions in AppleH16ANEInterface, triaged for a hidden bounds fix (CVE-2026-113923)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's hardware and Apple's publicly-shipped firmware; static
> analysis only (no code run on device, no ANE selector called). Every claim cites a
> checkable artifact (SHA-256, function VA, instruction text or pseudocode line). Re-verify
> before trusting. Nothing here is a weapon.

## Question

`16_ane_gap/H11_NAME_MAP.md` left 411 of the 537 functions that are new in 27.3 unclassified.
`18_ane_113923/H11_DEEP_UNCLASSIFIED.md` cleared the 92 *changed* pairs and concluded the CVE
is not there. The remaining unexamined ANE-kext surface named by both documents is this set.
Does any of the 411 contain a bounds/clamp check that is a **hidden fix** for
CVE-2026-113923 ("OOB write; app may cause unexpected system termination or corrupt kernel
memory")?

Short answer: **no.** None of the 411 adds a bound that guards a store index or a map
length. The bounds found in the set are (a) validation inside the brand-new uANE subsystem,
which has no 27.2 code to fix, (b) checks that already existed in 27.2 under another address,
or (c) container invariants (`__trap()` on `index >= bucket_count`) of `std::vector` /
`unordered_map`-shaped code. One residual concern is recorded (§7.5): `LegacyProcedureCallCmd::addCustomBar`
appends into a fixed array with no capacity check, in both builds. Details below.

## Sources

| side | artifact | id |
|---|---|---|
| H16 27.2 (24B115) | `<firmware>/ane/24B115/com.apple.driver.AppleH16ANEInterface` (zword import root copy: `ANE_24B115`) | sha256 `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| H16 27.3 (24C65) | `<firmware>/ane/24C65/com.apple.driver.AppleH16ANEInterface` (zword import root copy: `ANE_24C65`) | sha256 `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| H11 10.14.2 (names) | `/System/Library/Extensions/AppleH11ANEInterface.kext` on this Mac | symbol table |
| set + pair list | `<workdir>/h11h16_map/gaprows.tsv`, `index.json`, `match_H16_272_H16_273.json` | 411 rows, 4 800 pairs |
| toolchain | `zword` MCP (`decompile`, `callees`, `callers`, `function_at`, `find_string`), `xcrun llvm-objdump`, local `mo.py` Mach-O parser | — |

Both hashes equal the ones `H11_NAME_MAP.md` and `H11_DEEP_UNCLASSIFIED.md` used, so this is
the same artifact pair as the earlier ANE deliverables.

## Method

1. **The set.** Taken as `kind == new && cited == 0` from `<workdir>/h11h16_map/gaprows.tsv`
   (the matcher output the earlier docs cite), 411 rows, de-duplicated by 27.3 VA, total
   56 456 bytes (0xdc88), sizes 0x14–0x588. Each is an exact function start in 27.3: the
   slicing uses `LC_FUNCTION_STARTS`, and 12 spread across the list were re-confirmed with
   `zword function_at` (every one returns itself). zword's own function index of 27.3 lists
   5 634 functions against the local scanner's 5 337; that is a discovery-profile difference
   (zword adds selector tails and speculative decodes), not a disagreement about these starts.
2. **Automated pass over all 411** (`<workdir>/h11h16_map/newtriage.py`): per function, slice
   `od_273.txt`, then record: strings referenced (from `index.json`), calls (`bl` targets
   resolved to their containing function and then to an H11-derived name via
   `namemap.json`), references into `__DATA_CONST,__kalloc_type` / `__kalloc_var`,
   store count, post-index stores, and unsigned-bound idioms (`cmp/subs/tst/ands` + a
   `b.hi/b.hs/b.lo/b.ls` before the next branch). Plus a **split score**: the longest
   contiguous run of the function's normalised token sequence that also occurs in a single
   27.2 function, divided by the function's token count (1.0 = the whole body exists in 27.2).
3. **Window-new immediate scan** (`newimms.py`): for all 411, every `cmp/subs/tst/ands/cmn/adds`
   immediate is compared against the set of *all* such immediates in the whole 27.2 binary.
   A bound constant that did not exist anywhere in 27.2 would be listed.
4. **Split-out instruction diff** (`newsplit.py`, reusing `pairdiff.py`'s normaliser): for the
   160 functions whose split score is ≥ 0.9, align against the 27.2 source and list the
   added compare/branch/store instructions.
5. **Manual read.** 51 functions decompiled and read on the 27.3 side: 43 of the 47
   string-bearing ones (the other 4 are identical `_GLOBAL__sub_I` clones of one that was
   read), and 8 stringless ones. The interesting ones were read against their 27.2 source
   (decompiled on the 27.2 side: `0xfffffff008d52af8`, `0xfffffff008d3febc`,
   `0xfffffff008d40bf8`, the `0xfffffff008d41020` window, `0xfffffff008c7e78c`).

## 1. Automated classification of all 411

`S` = has strings, `K` = references a kalloc_type/kalloc_var descriptor, `B` = unsigned-bound idiom, `P` = post-index store, `N` = H11-derived name.

| class | count | of these S | K | B | P | N |
|---|---|---|---|---|---|---|
| clone/split-out (split ≥ 0.9, 27.2 source still in 27.3) | 145 | 6 | 22 | 7 | 1 | 5 |
| moved/renamed (split ≥ 0.9, 27.2 source gone) | 15 | 0 | 3 | 0 | 0 | 0 |
| partial match (0.6–0.9) | 66 | 8 | 4 | 7 | 0 | 1 |
| weak match (0.4–0.6) | 70 | 4 | 6 | 7 | 1 | 0 |
| new body (< 0.4) | 115 | 29 | 23 | 46 | 4 | 2 |
| **total** | **411** | **47** | **58** | **67** | **6** | **8** |

Every classification of every row, with its best 27.2 source, is in Appendix A.

The split distribution says most of the set is not new logic at all: 160 functions carry a
≥ 90 % contiguous copy of an existing 27.2 body, and of those 145 have their 27.2 source
still present in 27.3 (template instantiations, LTO clones, split-outs), while 15 are the
only copy (moved/renamed). 115 are genuinely new bodies.

## 2. The three tests for a hidden fix

A hidden fix has one of three shapes. Each was tested across the whole set:

| test | what it would catch | result |
|---|---|---|
| **T1 window-new constant** | a new bound/clamp constant that 27.2 never compared against | **1 function**: `0xfffffff008cc47a8`, `tst x0, #0x8000000000000000` — a 7-instruction range predicate (`subs x8,x2,x0; ccmp x1,x8,#2,hs; cset w8,ls; tst x0,#0x8000000000000000; csel w0,wzr,w8,ne`). A helper, no store, no bound on an index. |
| **T2 split-out gains a compare/branch** | a check added while the rest of the body was refactored | **17 functions**, all ≤ 0xfc bytes: 3 identical `shared_ptr`-style cast thunks (`cmp w1,w9; … stp xzr,xzr,[x8]` into an out-parameter), 3 identical `dyn_cast` thunks (`cmp x8,x9; csel`), a getter with `cmp w8,#4; csel`, `d419b8` (`if (idx > 6)` on a 7-entry name table), `d7f108` (layer loop), `d59ad4` (hash find), `ce60bc` (`if (mode-1 <= 1) count = x1`). None guards a store index; none is a memory bound on attacker data. |
| **T3 a check that existed in 27.2 elsewhere** | the "fix" is really relocated code | `ce5ba0 addBuffer`'s `if (count < 0x40)` is the same 0x40 cap on the same `+0x28` counter that 27.2 `d40bf8` has at `0xfffffff008d4103c` (`ldr w8,[x21,#0x28]; cmp w8,#0x40; b.ls`). Relocated, not new (semantics caveat in §5.3). |

**Flagged as a hidden bounds fix: 0 of 411.**

## 3. What the bounds in the set actually are

### 3.1 The uANE subsystem is new in 27.3, so its checks cannot be fixes

The largest cluster of new code is the uANE driver (`uANEHWDevice`, `uANE0/uANE1`,
`powerOn_gated`, `deviceOpen`, `allocateId`, `freeId`, `uANEHWDevice` factory/ctor, the BAR
helpers, the uANE `buildFirmwareRequest`). Its own log tags do not exist in 27.2 at all:

| tag | 27.2 | 27.3 |
|---|---|---|
| `powerOn_gated` | 0 refs | 1 |
| `deviceOpen` | 0 | 1 |
| `allocateId` | 0 | 1 |
| `freeId` | 0 | 1 |
| `uANEHWDevice` | 0 | 1 |
| `addBuffer` / `addCustomBar` / `dumpVerbose` / `copySymbolName` / `makeBarInfo` | 0 | 1 each |

A subsystem that does not exist in 27.2 contains no repair of 27.2 code. Bounds found there
(bitmap id < count, `snprintf` into a sized stack buffer, BAR index parity, program id vs
capacity) are new-feature validation. That covers most of the `cf7*`/`cf6*`/`cf5*`/`cf4*`/
`cf3*`/`db7*`/`db8*`/`db9*`/`dd37a0` cluster.

### 3.2 Container code (`std::vector`, `unordered_map`, hash tables)

`ca6a58`, `ca70fc`, `d6ba50`, `d59ad4`, `c61a54`, `c9ec50`-family, `d8d33c`, `d9f738`,
`d9decc` all carry the same invariant shape: compute bucket/`index`, then
`if (index >= capacity) __trap();` before the load or store, and grow by
`max(2*capacity, needed)` with an overflow-checked byte count (`__multiply_high_64`, `__trap`
against 0x4924…). These are `libc++`-shaped and correct; the traps are compiler-generated
checks, present in both builds.

### 3.3 The one program-index capacity check, and its 27.2 sibling

`0xfffffff008db9628` (uANE `buildFirmwareRequest`) checks the program index before using it:

```
0xfffffff008db9778: ldr w21, [x20, #0x32c]
0xfffffff008db977c: ldr w8,  [x19, #0x2908]
0xfffffff008db9780: cmp w21, w8
0xfffffff008db9784: b.hs  $+0x250
```

The same program index (`x1[0xcb]`, 27.2: `x1[0x43]`) is used with a 0xb40 stride elsewhere
(`d7b060`: `x1[0xcb]*0xb40 + 0xb20` into `this+0x2000`; 27.2 `d3febc`: `x1[0x43]*0xb40 + 0xb20`
into `this+0x1ff0`) **without** a local capacity check in either build. So the check in
`db9628` is one of several accesses being guarded, and the unguarded ones are equally
unguarded in 27.2 and 27.3. That is not a fix signal; it is an inconsistency recorded in
§7.5.

## 4. Deep reads

`Δ` not needed: each row is a 27.3 function. `split` as in §1. Verdict grades: **PROVEN** =
body read in full, **SHAPE** = read plus automated evidence.

| 27.3 VA | size | split | verdict | grade |
|---|---|---|---|---|
| `0xfffffff008db9628` | 0x518 | 0.13 | uANE `buildFirmwareRequest`: magic/state checks, program-index capacity check, BAR descriptor writes through `v10 = sub_fffffff008ce73c8(...)`. Feature. | PROVEN |
| `0xfffffff008d57aa8` | 0x460 | 0.15 | `aneExclaveEndFWRecoveryProcess`: flags 0x47e1–0x47e3, EC command wrappers, vtable `+0x108` call. Feature. | PROVEN |
| `0xfffffff008ca6a58` | 0x588 | 0.17 | shared-resource hash table retain; `__trap()` on index ≥ count. Container. | PROVEN |
| `0xfffffff008c9ec50` | 0x22c | 0.83 | `ANEAsyncQueue::create`; 83 % of tokens are one block of 27.2 `d22bac`, still present. Clone/split-out. | PROVEN |
| `0xfffffff008cf70f0` | 0x244 | 0.18 | uANE `powerOn_gated`: Exclave pointer-auth handshake, two vtable calls, timeout `0xf0`. Feature. | PROVEN |
| `0xfffffff008d7b060` | 0x43c | 0.19 | `updateRequestFWCommand`: layer from `x1[0x1143]` (0–3 or -1), program from `x1[0xcb]`; only sxtw poison guards. Feature, no new bound. | PROVEN |
| `0xfffffff008d68e0c` | 0x29c | 0.32 | `addDramEventLog`: fills a 0x50-byte event record, `shared_ptr` retain/release, calls `d972e4`. Feature. | PROVEN |
| `0xfffffff008ce5ba0` | 0x180 | 0.23 | `addBuffer`: `if (count < 0x40)` then descriptor store at `+0x60 + count*0x30`. Cap pre-exists (T3). | PROVEN |
| `0xfffffff008d492d4` | 0x1dc | 0.25 | `ANE_RemoveExclaveClient_gated`: flag byte at `+0x1de2`, vtable `+0x6e0`/`+0x548`. Feature. | PROVEN |
| `0xfffffff008d68c08` | 0x204 | 0.39 | `addL2Spill`: request record, `shared_ptr`, calls `d972e4`. Feature. | PROVEN |
| `0xfffffff008ca70fc` | 0x34c | 0.29 | shared-resource hash table release; `__trap()` on index ≥ count. Container. | PROVEN |
| `0xfffffff008cf5cc0` | 0x13c | 0.18 | uANE `allocateId`: 32-bit bitmap, loop bounded by the requested count. Feature. | PROVEN |
| `0xfffffff008cf5dfc` | 0x13c | 0.19 | uANE `freeId`: `cmp w3,w2; b.hs` before the bitmap clear. Feature validation. | PROVEN |
| `0xfffffff008cf7d60` | 0x17c | 0.35 | uANE `deviceOpen`. Feature. | PROVEN |
| `0xfffffff008c85694` | 0x1a0 | 0.26 | multimap/bitmap iteration dispatch into a per-entry vtable. Container. | PROVEN |
| `0xfffffff008d83b90` | 0x240 | 0.12 | `dumpIdentity`: 8 × `snprintf("%02x")` into a 16-byte stack buffer (fits), surface accounting. Feature/logging. | PROVEN |
| `0xfffffff008dc6230` | 0x17c | 0.24 | multimap iteration calling `c85694` per entry. Container. | PROVEN |
| `0xfffffff008cf6180` | 0xe4 | 0.28 | uANE `powerOn` (tail call into `powerOn_gated`). Feature. | PROVEN |
| `0xfffffff008cf62c4` | 0xe4 | 0.28 | uANE `powerOff`. Feature. | PROVEN |
| `0xfffffff008d79ba8` | 0x140 | 0.60 | `performSecondStageLoading`; 27.2 `d3d1ac` has the same tag and still exists. Moved/renamed, matcher miss. | PROVEN |
| `0xfffffff008d9decc` | 0x134 | 0.26 | `ANERTGraphMetaDataSerializer::addSegment`: vector push_back with capacity grow. Feature, correct. | PROVEN |
| `0xfffffff008ce5f98` | 0xfc | 0.36 | `LegacyProcedureCallCmd::addCustomBar`: appends at `+0xca8 + count*0x18`, count from `+0xca0`, no capacity check (§7.5). | PROVEN |
| `0xfffffff008db7f98` | 0xdc | 0.36 | `copySymbolName`: `if (probe(src,0x40) < 0x40) copy(dst,src,0x40)` else log. Length gate before a fixed copy. | PROVEN |
| `0xfffffff008db8074` | 0xbc | 0.51 | `makeBarInfo`: rejects `x1 == 0` or odd 64-bit BAR index. Feature validation. | PROVEN |
| `0xfffffff008dd37a0` | 0x68 | 0.61 | `submitInferenceRequest` logging helper. Logging. | PROVEN |
| `0xfffffff008cf488c` | 0x13c | 0.21 | uANE `handleInterrupt` / `completeInFlightRequest`. Feature. | PROVEN |
| `0xfffffff008cf5740` | 0x80 | 0.22 | uANE `setDriver`. Feature. | PROVEN |
| `0xfffffff008cf7edc` | 0xf4 | 0.31 | uANE `deviceClose`. Feature. | PROVEN |
| `0xfffffff008ce65e4` | 0xbc | 0.55 | `dumpVerbose` formatter. Logging. | PROVEN |
| `0xfffffff008ce60dc` | 0xb8 | 0.56 | `dumpVerbose` formatter. Logging. | PROVEN |
| `0xfffffff008ce6860` | 0xb8 | 0.56 | `dumpVerbose` formatter. Logging. | PROVEN |
| `0xfffffff008d54ff4` | 0xb0 | 0.80 | `ANE_ExclaveEndFWRecoveryProcess` wrapper. Feature. | PROVEN |
| `0xfffffff008d58b54` | 0xb0 | 0.80 | `ANE_ExclaveStartFWRecoveryProcess` wrapper. Feature. | PROVEN |
| `0xfffffff008cf5f38` | 0x70 | 0.21 | allocate "program" id (bitmap 0x20). Feature. | PROVEN |
| `0xfffffff008cf5fa8` | 0x70 | 0.21 | allocate "program" id. Feature. | PROVEN |
| `0xfffffff008cf6060` | 0x70 | 0.21 | allocate "process" id. Feature. | PROVEN |
| `0xfffffff008cf6018` | 0x48 | 0.39 | free "program" id. Feature. | PROVEN |
| `0xfffffff008cf60d0` | 0x48 | 0.39 | free "process" id. Feature. | PROVEN |
| `0xfffffff008cf7608` | 0x54 | 0.62 | uANEHWDevice factory. Feature. | PROVEN |
| `0xfffffff008cf398c` | 0x4c | 0.68 | uANEHWDevice ctor. Feature. | PROVEN |
| `0xfffffff008cf3b70` | 0x4c | 0.68 | uANEHWDevice ctor. Feature. | PROVEN |
| `0xfffffff008d419b8` | 0x40 | 1.00 | enum-name table, `if (idx > 6) return "Unknown"`. Feature (bound correct). | PROVEN |
| `0xfffffff008dc4740` (+ 4 clones `dc4bf4`, `dc74f8`, `dcec44`, `dd18f0`) | 0x40 | 1.00 | static init of two tunable function pointers. Feature. | PROVEN |
| `0xfffffff008d6ba50` | 0x564 | 0.21 | hash table insert; `__trap()` on index and on `v9 == 0x80`. Container. | PROVEN |
| `0xfffffff008d8d33c` | 0x274 | 0.27 | `std::vector<u32>::resize`; grow to `max(2*cap, n)` before the zero fill. Container, correct. | PROVEN |
| `0xfffffff008d9f738` | 0x1ac | 0.35 | vector growth for 0x38-byte elements, overflow-checked byte count. Container, correct. | PROVEN |
| `0xfffffff008c61a54` | 0x3f0 | 0.39 | `unordered_map` insert/rehash, `__trap()` on index ≥ bucket count. Container. | PROVEN |
| `0xfffffff008d59ad4` | 0xfc | 0.65 | hash table find, `__trap()` on index ≥ count. Container. | PROVEN |
| `0xfffffff008d7f108` | 0xe4 | 0.96 | firmware request layer loop (4 iterations) writing fixed offsets. Feature. | PROVEN |
| `0xfffffff008dd1954` | 0x24 | 0.67 | `dyn_cast` on a type id. Helper. | PROVEN |
| `0xfffffff008cc47a8` | 0x1c | 0.71 | range predicate + `tst x0,#0x8000000000000000`. Helper. | PROVEN |

The remaining 356 were covered by the automated passes only (T1–T3, Appendix A).

## 5. Flagged functions and their instructions

Nothing is flagged as a hidden fix. Three functions carry checks worth recording.

### 5.1 `copySymbolName` `0xfffffff008db7f98` — length gate before a fixed 0x40 copy

```
0xfffffff008db7fb8: mov  x0, x1
0xfffffff008db7fbc: mov  w1, #0x40
0xfffffff008db7fc0: bl   $+0x1f0bc          ; length probe(src, 0x40)
0xfffffff008db7fc4: cmp  x0, #0x40
0xfffffff008db7fc8: b.lo $+0x40            ; len < 0x40 -> copy(dst, src, 0x40)
```
and on the failure path the log tag `copySymbolName` with `0xe00002d1`. The copy on the success
path is a fixed 0x40 bytes into the caller's destination. This is a new helper (tag absent
from 27.2); its safety depends on the destination being ≥ 0x40, which is the caller's
(`db5f48`) contract. No 27.2 counterpart to repair.

### 5.2 `freeId` `0xfffffff008cf5dfc` — id < count before the bitmap clear

```
0xfffffff008cf5e1c: cmp w3, w2
0xfffffff008cf5e20: b.hs $+0x100          ; return when id >= count
```
Then `1 << (id & 0x1f)` and `*bitmap &= ~bit`. Even without the check the masked shift stays
inside the 32-bit word, so this is semantic validation, not an OOB guard.

### 5.3 `addBuffer` `0xfffffff008ce5ba0` — the 0x40 descriptor cap (pre-existing)

```
0xfffffff008ce5ba8: ldr w8, [x9, #0x28]
0xfffffff008ce5bac: cmp w8, #0x40
0xfffffff008ce5bb0: b.lo $+0x5c            ; count < 0x40 -> store descriptor
```
27.2 has the same cap in `d40bf8`:
```
0xfffffff008d41038: ldr w8, [x21, #0x28]
0xfffffff008d4103c: cmp w8, #0x40
0xfffffff008d41040: b.ls $+0x7c
```
`b.lo` vs `b.ls` is the only difference at these two sites, but the surrounding code differs
too (27.2's check sits next to a `count += w0` accumulator loop, 27.3's directly precedes the
descriptor append), so this is **not** evidence of a one-element tightening: proving or
refuting that would need a full dataflow read of `d40bf8`, which was not done. What is proven
is that the 0x40 cap on the `+0x28` counter is not new in 27.3.

## 6. The only function with a compare/mask immediate new to the whole window

`0xfffffff008cc47a8` (0x1c bytes, 7 instructions):

```
hint #0x22
subs x8, x2, x0
ccmp x1, x8, #0x2, hs
cset w8, ls
tst  x0, #0x8000000000000000
csel w0, wzr, w8, ne
ret
```
`return (x0 & top_bit) ? 0 : !(x2 >= x0 && x1 > x2 - x0);` — a pure range predicate (the
`ccmp`/`cset` pair is `x1 > x2-x0` only when `x2 >= x0`, and the `tst` rejects kernel-space
pointers). No memory access, no index, no store. It is an inlined `std::span`-style helper.

## 7. CVE fit for CVE-2026-113923

CVE-2026-113923 is the ANE advisory line (27.3) with the stronger impact text: OOB write, app
may cause termination **or corrupt kernel memory**. For it to be fixed in this kext, 27.3
would need a new refusal or clamp on an app-supplied length/index feeding a kernel store.

1. **No new bound constant** exists in the 411 (§2 T1: 1 hit, a store-free predicate).
2. **No split-out gained a guard on a store index** (§2 T2: 17 hits, all thunks/accessors).
3. **Every check with a 27.2 ancestor is relocated**, not added (§2 T3, §5.3).
4. **The new-feature checks are in code with no 27.2 ancestor** (uANE, §3.1) or are container
   invariants (§3.2).

So this set **does not fit 113923**, consistent with
`01_apple_neural_engine/ANE_FINAL_VERDICT.md` (UNMAPPED) and with `H11_DEEP_UNCLASSIFIED.md`
(92 changed pairs clean). If 113923 is in ANE at all, the remaining unexplored surface is the
firmware and the userspace stack (`ANEDriver`/`aned`/Zin), not these functions.

### 7.5 Recorded residual concerns (not 113923)

- `LegacyProcedureCallCmd::addCustomBar` `0xfffffff008ce5f98` appends into `obj+0xca8` with the
  running count from `obj+0xca0` and **no capacity check**; the only guard is the 32-bit
  truncation poison:
  ```
  0xfffffff008ce5fb4: ldr w8, [x8, #0xca0]
  0xfffffff008ce5fb8: add x10, x8, x8, lsl #1
  0xfffffff008ce5fbc: lsl x10, x10, #3
  0xfffffff008ce5fc0: cmp x10, w10, sxtw
  0xfffffff008ce5fc8: add x16, x9, x10
  0xfffffff008ce5fcc: movk x16, #0x2bad, lsl #48
  0xfffffff008ce5fd0: csel x11, x11, x16, eq
  0xfffffff008ce5fd4: stp  w1, w2, [x11]
  0xfffffff008ce5fd8: str  w3, [x11, #0x8]
  0xfffffff008ce5fe0: strh w4, [x11, #0xc]
  0xfffffff008ce5fe4: str  x6, [x11, #0x10]
  ```
  In 27.2 the same object (`+0xca0` count, `+0xca8` array) is handed to
  `sub_fffffff008d3f35c` from `d40bf8` (`v13 + 0x32a /* 0xca8 bytes */`) with no visible cap
  either. Whether `+0xca0` is bounded by the firmware request format is unproven. It is the
  same in both builds, so it cannot be the 113923 fix; it is listed because it is the only
  unbounded indexed store found in the set.
- `d7b060` and `ce7640` index arrays by request fields (`x1[0xcb] * 0xb40`, `x1 * 0x28`) with
  only sxtw poisoning, while sibling code (`db9628`) checks the same program index against a
  capacity. Both are 27.3-only functions; no 27.2 comparison is possible.

## 8. Limits

- 51 of 411 read by hand (55 counting the 4 identical clones). The other 356 are covered only
  by the automated passes, which are shape-based (new immediates, split diffs, bound idioms,
  allocation refs, post-index stores). A bound added with an existing constant, in register
  form, in a function with no contiguous 27.2 block, could be missed.
- The split score is a longest-common-block heuristic: for small functions the "best 27.2
  source" is often noise, so the class labels in Appendix A are hints, not proof.
- Register allocation differs between builds; "added compare" lists contain renames.
- H11 names are string-overlap inferences and may point at a neighbouring function.
- zword's decompiler output is a machine reconstruction; pseudocode variable names and some
  call arguments are inferred (`arguments inferred` notes).
- Firmware and userspace were not examined here.

## Grades

| item | grade |
|---|---|
| The set is 411 functions, all exact 27.3 starts, 56 456 bytes | PROVEN (gaprows.tsv + LC_FUNCTION_STARTS + 12 `function_at` samples) |
| 47 string-bearing / 364 stringless; 58 allocation sites; 67 bound idioms; 6 post-index stores; 8 H11-named | PROVEN (counts from `newtriage.py`) |
| 160 split-outs (145 source kept, 15 moved); 115 new bodies | CONFIRMED (heuristic matcher) |
| No compare/mask immediate in the set is new to the whole 27.2 binary, except `cc47a8` | CONFIRMED (`newimms.py`, register-form bounds not covered) |
| No hidden bounds fix among the 411 | SHAPE (51 read; the rest by shape) |
| Does not fit CVE-2026-113923 | SHAPE (bounded by §8) |

## Appendix A — all 411 unclassified 27.3-new functions

`marks`: `S<n>` strings, `K` kalloc_type/var reference, `B<n>` unsigned-bound idioms, `P` post-index store, `N` H11-derived name. `split` = longest common token block with the best 27.2 function / token count. `class` from §1.

| # | 27.3 VA | size | marks | split | class | verdict / notes |
|---|---|---|---|---|---|---|
| 1 | `0xfffffff008c5d798` | 0x114 |  | 0.61 | partial match |  |
| 2 | `0xfffffff008c5d908` | 0x94 |  | 0.54 | weak match |  |
| 3 | `0xfffffff008c5dd80` | 0x94 |  | 0.54 | weak match |  |
| 4 | `0xfffffff008c5df24` | 0x128 |  | 0.57 | weak match |  |
| 5 | `0xfffffff008c5e110` | 0x94 |  | 0.54 | weak match |  |
| 6 | `0xfffffff008c61a54` | 0x3f0 | K B10 | 0.39 | new body | read: unordered_map insert/rehash with `__trap()` on index >= bucket count. Container. |
| 7 | `0xfffffff008c620c0` | 0x310 | K B7 | 0.38 | new body |  |
| 8 | `0xfffffff008c67ec4` | 0x68 |  | 0.39 | new body |  |
| 9 | `0xfffffff008c69a18` | 0x78 |  | 0.23 | new body |  |
| 10 | `0xfffffff008c736cc` | 0xac |  | 0.28 | new body |  |
| 11 | `0xfffffff008c76b48` | 0x68 |  | 0.42 | weak match |  |
| 12 | `0xfffffff008c77144` | 0x5c |  | 0.39 | new body |  |
| 13 | `0xfffffff008c78134` | 0x9c |  | 0.36 | new body |  |
| 14 | `0xfffffff008c7bcc0` | 0x11c |  | 0.34 | new body |  |
| 15 | `0xfffffff008c7c580` | 0x130 |  | 0.34 | new body |  |
| 16 | `0xfffffff008c81ec8` | 0x60 | B1 | 0.50 | weak match |  |
| 17 | `0xfffffff008c83978` | 0x60 |  | 0.46 | weak match |  |
| 18 | `0xfffffff008c845a4` | 0x48 |  | 1.00 | clone/split-out |  |
| 19 | `0xfffffff008c85694` | 0x1a0 | S2 B3 | 0.26 | new body | read: multimap/bitmap iteration dispatch into per-entry vtable. Container. |
| 20 | `0xfffffff008c88364` | 0x1c |  | 1.00 | clone/split-out |  |
| 21 | `0xfffffff008c88380` | 0x1c |  | 1.00 | clone/split-out |  |
| 22 | `0xfffffff008c8c968` | 0x94 |  | 0.24 | new body |  |
| 23 | `0xfffffff008c8c9fc` | 0x98 |  | 0.24 | new body |  |
| 24 | `0xfffffff008c8e56c` | 0x270 |  | 0.24 | new body |  |
| 25 | `0xfffffff008c8f07c` | 0x284 |  | 0.24 | new body |  |
| 26 | `0xfffffff008c912ac` | 0xbc | K | 0.26 | new body |  |
| 27 | `0xfffffff008c93264` | 0x1c |  | 0.43 | weak match |  |
| 28 | `0xfffffff008c93280` | 0x1c |  | 0.43 | weak match |  |
| 29 | `0xfffffff008c94de8` | 0x18 |  | 0.50 | weak match |  |
| 30 | `0xfffffff008c94e4c` | 0x10 |  | 0.75 | partial match |  |
| 31 | `0xfffffff008c94e5c` | 0x50 |  | 0.65 | partial match |  |
| 32 | `0xfffffff008c94eb8` | 0x10 |  | 0.75 | partial match |  |
| 33 | `0xfffffff008c94ec8` | 0x50 |  | 0.65 | partial match |  |
| 34 | `0xfffffff008c99b84` | 0xc8 |  | 0.30 | new body |  |
| 35 | `0xfffffff008c9ec50` | 0x22c | S4 K B3 N | 0.83 | partial match | read: ANEAsyncQueue::create; 83% of its tokens are one block of 27.2 d22bac, which still exists in 27.3. Clone/split-out. |
| 36 | `0xfffffff008c9f088` | 0x94 |  | 0.32 | new body |  |
| 37 | `0xfffffff008c9f11c` | 0x84 |  | 0.39 | new body |  |
| 38 | `0xfffffff008c9f1a0` | 0x94 |  | 0.32 | new body |  |
| 39 | `0xfffffff008c9f5c0` | 0x98 | K | 0.24 | new body |  |
| 40 | `0xfffffff008c9f670` | 0x6c | K | 0.48 | weak match |  |
| 41 | `0xfffffff008ca2e98` | 0x84 |  | 0.46 | weak match |  |
| 42 | `0xfffffff008ca6834` | 0x64 |  | 0.64 | partial match |  |
| 43 | `0xfffffff008ca68a0` | 0x4c |  | 0.58 | weak match |  |
| 44 | `0xfffffff008ca6a0c` | 0x4c |  | 0.58 | weak match |  |
| 45 | `0xfffffff008ca6a58` | 0x588 | S5 K B11 | 0.17 | new body | read: shared-resource hash table retain; index guarded by `if (v19 >= x0[2]) __trap()`. Container invariant. |
| 46 | `0xfffffff008ca6fe0` | 0x11c | B3 | 0.86 | partial match |  |
| 47 | `0xfffffff008ca70fc` | 0x34c | S3 B8 | 0.29 | new body | read: shared-resource hash table release; index guarded by `__trap()`. Container invariant. |
| 48 | `0xfffffff008ca7448` | 0x3ac | K B10 | 0.31 | new body |  |
| 49 | `0xfffffff008ca77f4` | 0x74 |  | 0.45 | weak match |  |
| 50 | `0xfffffff008ca980c` | 0x20 |  | 0.62 | partial match |  |
| 51 | `0xfffffff008ca9904` | 0xc |  | 1.00 | clone/split-out |  |
| 52 | `0xfffffff008ca9934` | 0xc |  | 1.00 | clone/split-out |  |
| 53 | `0xfffffff008cac280` | 0x50 |  | 0.95 | clone/split-out |  |
| 54 | `0xfffffff008cac2d0` | 0x68 | K | 0.61 | partial match |  |
| 55 | `0xfffffff008cc4774` | 0x34 |  | 0.39 | new body |  |
| 56 | `0xfffffff008cc47a8` | 0x1c |  | 0.43 | weak match | read: range predicate `(x2 >= x0) ? x1 > x2-x0 : true`, plus `tst x0,#0x8000000000000000`. Helper. |
| 57 | `0xfffffff008cc83cc` | 0xc |  | 1.00 | clone/split-out |  |
| 58 | `0xfffffff008ce5b58` | 0x28 |  | 0.50 | weak match |  |
| 59 | `0xfffffff008ce5ba0` | 0x180 | S3 B3 | 0.23 | new body | read: LegacyProcedureCallCmd::addBuffer; `if (count < 0x40)` before the 0x30-byte descriptor store. The same 0x40 cap is in 27.2 d40bf8. Moved check, not new. |
| 60 | `0xfffffff008ce5d20` | 0x38 |  | 0.50 | weak match |  |
| 61 | `0xfffffff008ce5f98` | 0xfc | S2 B3 | 0.36 | new body | read: LegacyProcedureCallCmd::addCustomBar; appends at `+0xca8 + count*0x18` with count from `+0xca0`, no capacity check (FLAG). |
| 62 | `0xfffffff008ce6094` | 0x28 | B1 | 0.50 | weak match |  |
| 63 | `0xfffffff008ce60bc` | 0x20 | B1 | 0.62 | partial match |  |
| 64 | `0xfffffff008ce60dc` | 0xb8 | S2 B1 | 0.56 | weak match | read: dumpVerbose formatter (procedure call command). Logging. |
| 65 | `0xfffffff008ce6194` | 0x14 |  | 0.60 | partial match |  |
| 66 | `0xfffffff008ce61d8` | 0x10 |  | 1.00 | clone/split-out |  |
| 67 | `0xfffffff008ce61e8` | 0x14 |  | 0.60 | partial match |  |
| 68 | `0xfffffff008ce61fc` | 0x70 |  | 0.32 | new body |  |
| 69 | `0xfffffff008ce64bc` | 0x54 |  | 0.43 | weak match |  |
| 70 | `0xfffffff008ce6510` | 0x54 |  | 0.43 | weak match |  |
| 71 | `0xfffffff008ce65b0` | 0x20 |  | 0.62 | partial match |  |
| 72 | `0xfffffff008ce65d0` | 0x14 |  | 0.60 | partial match |  |
| 73 | `0xfffffff008ce65e4` | 0xbc | S2 B1 | 0.55 | weak match | read: dumpVerbose formatter (procedure call cache request). Logging. |
| 74 | `0xfffffff008ce66a0` | 0x10 |  | 1.00 | clone/split-out |  |
| 75 | `0xfffffff008ce66d4` | 0x10 |  | 0.50 | weak match |  |
| 76 | `0xfffffff008ce66e4` | 0xc |  | 0.67 | partial match |  |
| 77 | `0xfffffff008ce6860` | 0xb8 | S2 B1 | 0.56 | weak match | read: dumpVerbose formatter (uANE inference command). Logging. |
| 78 | `0xfffffff008ce6980` | 0x10 |  | 1.00 | clone/split-out |  |
| 79 | `0xfffffff008ce6f18` | 0x28 |  | 0.50 | weak match |  |
| 80 | `0xfffffff008ce6f40` | 0x20 |  | 0.50 | weak match |  |
| 81 | `0xfffffff008ce6f60` | 0x14 |  | 0.60 | partial match |  |
| 82 | `0xfffffff008ce6f74` | 0x14 |  | 0.60 | partial match |  |
| 83 | `0xfffffff008ce6f88` | 0x10 |  | 0.75 | partial match |  |
| 84 | `0xfffffff008ce6f98` | 0x10 |  | 0.75 | partial match |  |
| 85 | `0xfffffff008ce7060` | 0x40 |  | 0.44 | weak match |  |
| 86 | `0xfffffff008ce73c8` | 0x48 |  | 0.44 | weak match |  |
| 87 | `0xfffffff008ce75e0` | 0x18 |  | 0.50 | weak match |  |
| 88 | `0xfffffff008ce75f8` | 0x18 |  | 0.50 | weak match |  |
| 89 | `0xfffffff008ce7610` | 0x18 |  | 0.50 | weak match |  |
| 90 | `0xfffffff008ce7628` | 0x18 |  | 0.50 | weak match |  |
| 91 | `0xfffffff008ce7640` | 0x48 |  | 0.56 | weak match |  |
| 92 | `0xfffffff008ce7688` | 0x38 |  | 0.43 | weak match |  |
| 93 | `0xfffffff008ce76c0` | 0x48 | K | 0.33 | new body |  |
| 94 | `0xfffffff008ce7708` | 0x18 |  | 0.83 | partial match |  |
| 95 | `0xfffffff008ce7720` | 0xd0 | K | 0.17 | new body |  |
| 96 | `0xfffffff008ce7a5c` | 0x108 | B2 | 0.24 | new body |  |
| 97 | `0xfffffff008ce7b64` | 0xdc | B2 | 0.31 | new body |  |
| 98 | `0xfffffff008ce7c40` | 0x124 | B2 | 0.18 | new body |  |
| 99 | `0xfffffff008ce7e00` | 0x48 | K | 0.33 | new body |  |
| 100 | `0xfffffff008ce7e90` | 0x10 |  | 1.00 | clone/split-out |  |
| 101 | `0xfffffff008ce7ea0` | 0x10 |  | 1.00 | clone/split-out |  |
| 102 | `0xfffffff008ce7eb0` | 0x10 |  | 1.00 | clone/split-out |  |
| 103 | `0xfffffff008ce8dac` | 0x44 |  | 0.53 | weak match |  |
| 104 | `0xfffffff008cee948` | 0x110 | K | 0.25 | new body |  |
| 105 | `0xfffffff008cf398c` | 0x4c | S1 | 0.68 | partial match | read: uANEHWDevice ctor. Feature. |
| 106 | `0xfffffff008cf39e0` | 0x5c |  | 0.87 | partial match |  |
| 107 | `0xfffffff008cf3a3c` | 0x5c |  | 0.87 | partial match |  |
| 108 | `0xfffffff008cf3b70` | 0x4c | S1 | 0.68 | partial match | read: uANEHWDevice ctor. Feature. |
| 109 | `0xfffffff008cf3c10` | 0x80 |  | 0.78 | partial match |  |
| 110 | `0xfffffff008cf488c` | 0x13c | S4 | 0.21 | new body | read: uANE handleInterrupt / completeInFlightRequest. Feature. |
| 111 | `0xfffffff008cf4f5c` | 0x26c |  | 0.23 | new body |  |
| 112 | `0xfffffff008cf51c8` | 0xa8 |  | 0.38 | new body |  |
| 113 | `0xfffffff008cf5270` | 0x25c |  | 0.23 | new body |  |
| 114 | `0xfffffff008cf5740` | 0x80 | S4 | 0.22 | new body | read: uANE setDriver setter. Feature. |
| 115 | `0xfffffff008cf5cc0` | 0x13c | S5 | 0.18 | new body | read: uANE allocateId over a 32-bit bitmap (`while` bounded by the requested count). Feature. |
| 116 | `0xfffffff008cf5dfc` | 0x13c | S5 B1 | 0.19 | new body | read: uANE freeId; `if (id >= count) return;` before the bitmap clear. Feature validation. |
| 117 | `0xfffffff008cf5f38` | 0x70 | S1 B1 | 0.21 | new body | read: allocate "program" id (bitmap size 0x20). Feature. |
| 118 | `0xfffffff008cf5fa8` | 0x70 | S1 B1 | 0.21 | new body | read: allocate "program" id. Feature. |
| 119 | `0xfffffff008cf6018` | 0x48 | S1 | 0.39 | new body | read: free "program" id. Feature. |
| 120 | `0xfffffff008cf6060` | 0x70 | S1 B1 | 0.21 | new body | read: allocate "process" id. Feature. |
| 121 | `0xfffffff008cf60d0` | 0x48 | S1 | 0.39 | new body | read: free "process" id. Feature. |
| 122 | `0xfffffff008cf6118` | 0x68 |  | 0.31 | new body |  |
| 123 | `0xfffffff008cf6180` | 0xe4 | S4 | 0.28 | new body | read: uANE powerOn (tail call into powerOn_gated). Feature. |
| 124 | `0xfffffff008cf6264` | 0x60 |  | 0.33 | new body |  |
| 125 | `0xfffffff008cf62c4` | 0xe4 | S4 | 0.28 | new body | read: uANE powerOff. Feature. |
| 126 | `0xfffffff008cf63b4` | 0x54 |  | 0.38 | new body |  |
| 127 | `0xfffffff008cf6408` | 0x50 |  | 0.45 | weak match |  |
| 128 | `0xfffffff008cf70f0` | 0x244 | S6 | 0.18 | new body | read: uANE powerOn_gated (Exclave pointer-auth handshake, IPC calls). Feature. |
| 129 | `0xfffffff008cf757c` | 0xc |  | 1.00 | clone/split-out |  |
| 130 | `0xfffffff008cf75ac` | 0xc |  | 1.00 | clone/split-out |  |
| 131 | `0xfffffff008cf7608` | 0x54 | S1 | 0.62 | partial match | read: uANEHWDevice factory (kalloc + vtable sign). Feature. |
| 132 | `0xfffffff008cf7944` | 0x30 |  | 0.50 | weak match |  |
| 133 | `0xfffffff008cf7974` | 0x30 |  | 0.50 | weak match |  |
| 134 | `0xfffffff008cf7be0` | 0x9c |  | 0.31 | new body |  |
| 135 | `0xfffffff008cf7c7c` | 0x94 |  | 0.35 | new body |  |
| 136 | `0xfffffff008cf7d44` | 0x1c |  | 1.00 | clone/split-out |  |
| 137 | `0xfffffff008cf7d60` | 0x17c | S3 B2 | 0.35 | new body | read: uANE deviceOpen (vtable call + state byte). Feature. |
| 138 | `0xfffffff008cf7edc` | 0xf4 | S2 B1 | 0.31 | new body | read: uANE deviceClose. Feature. |
| 139 | `0xfffffff008d06c94` | 0xbc |  | 0.36 | new body |  |
| 140 | `0xfffffff008d08edc` | 0x34 |  | 1.00 | clone/split-out |  |
| 141 | `0xfffffff008d0ca6c` | 0x10 |  | 0.75 | partial match |  |
| 142 | `0xfffffff008d0ca84` | 0x14 |  | 0.80 | partial match |  |
| 143 | `0xfffffff008d0cc18` | 0x10 |  | 0.75 | partial match |  |
| 144 | `0xfffffff008d0cc30` | 0x14 |  | 0.80 | partial match |  |
| 145 | `0xfffffff008d0d4f4` | 0x10 |  | 0.75 | partial match |  |
| 146 | `0xfffffff008d0d50c` | 0x14 |  | 0.80 | partial match |  |
| 147 | `0xfffffff008d0f3b4` | 0x70 | P | 0.54 | weak match |  |
| 148 | `0xfffffff008d17dc4` | 0x10 |  | 1.00 | clone/split-out |  |
| 149 | `0xfffffff008d2a040` | 0xf8 | K | 0.21 | new body |  |
| 150 | `0xfffffff008d2a4e8` | 0x60 |  | 0.46 | weak match |  |
| 151 | `0xfffffff008d2af30` | 0x60 |  | 0.54 | weak match |  |
| 152 | `0xfffffff008d316f8` | 0xc |  | 1.00 | clone/split-out |  |
| 153 | `0xfffffff008d31764` | 0x4c | K | 1.00 | clone/split-out |  |
| 154 | `0xfffffff008d39a38` | 0xe0 | K | 1.00 | clone/split-out |  |
| 155 | `0xfffffff008d3a288` | 0xd0 | K | 0.23 | new body |  |
| 156 | `0xfffffff008d419b8` | 0x40 | S1 B1 | 1.00 | clone/split-out | read: enum-name table, `if (idx > 6) return "Unknown"`. Feature (bound correct). |
| 157 | `0xfffffff008d41ccc` | 0x48 |  | 0.39 | new body |  |
| 158 | `0xfffffff008d43dd8` | 0x14 |  | 0.60 | partial match |  |
| 159 | `0xfffffff008d43e00` | 0x84 |  | 0.33 | new body |  |
| 160 | `0xfffffff008d43e84` | 0x54 |  | 1.00 | moved/renamed |  |
| 161 | `0xfffffff008d45b80` | 0x20 |  | 0.62 | partial match |  |
| 162 | `0xfffffff008d46c48` | 0xc |  | 1.00 | clone/split-out |  |
| 163 | `0xfffffff008d46cec` | 0x10 |  | 1.00 | clone/split-out |  |
| 164 | `0xfffffff008d46d38` | 0x10 |  | 0.75 | partial match |  |
| 165 | `0xfffffff008d46d98` | 0xc |  | 1.00 | moved/renamed |  |
| 166 | `0xfffffff008d46da4` | 0x10 |  | 0.75 | partial match |  |
| 167 | `0xfffffff008d46e04` | 0xc |  | 1.00 | moved/renamed |  |
| 168 | `0xfffffff008d47fc8` | 0xa0 |  | 1.00 | clone/split-out |  |
| 169 | `0xfffffff008d48068` | 0xe0 | K | 1.00 | clone/split-out |  |
| 170 | `0xfffffff008d48148` | 0x80 | K | 1.00 | clone/split-out |  |
| 171 | `0xfffffff008d49270` | 0x64 |  | 0.64 | partial match |  |
| 172 | `0xfffffff008d492d4` | 0x1dc | S4 B2 N | 0.25 | new body | read: ANEHWDevice::ANE_RemoveExclaveClient_gated. Feature (Exclave). |
| 173 | `0xfffffff008d494b0` | 0x6c |  | 0.52 | weak match |  |
| 174 | `0xfffffff008d5006c` | 0x8c |  | 0.89 | partial match |  |
| 175 | `0xfffffff008d500f8` | 0x8c |  | 0.89 | partial match |  |
| 176 | `0xfffffff008d506cc` | 0x8c |  | 0.89 | partial match |  |
| 177 | `0xfffffff008d50cf0` | 0x8c |  | 0.89 | partial match |  |
| 178 | `0xfffffff008d50d7c` | 0x14 |  | 0.80 | partial match |  |
| 179 | `0xfffffff008d51a7c` | 0x94 |  | 0.14 | new body |  |
| 180 | `0xfffffff008d51b10` | 0xd8 |  | 0.28 | new body |  |
| 181 | `0xfffffff008d51be8` | 0x14 |  | 0.80 | partial match |  |
| 182 | `0xfffffff008d5205c` | 0x14 |  | 0.80 | partial match |  |
| 183 | `0xfffffff008d522e0` | 0x18 |  | 0.83 | partial match |  |
| 184 | `0xfffffff008d52304` | 0xa4 |  | 0.32 | new body |  |
| 185 | `0xfffffff008d523a8` | 0x78 |  | 0.43 | weak match |  |
| 186 | `0xfffffff008d52420` | 0x2c |  | 0.46 | weak match |  |
| 187 | `0xfffffff008d52724` | 0xf4 |  | 0.21 | new body |  |
| 188 | `0xfffffff008d52818` | 0x194 |  | 0.12 | new body |  |
| 189 | `0xfffffff008d52b0c` | 0xc8 |  | 0.48 | weak match |  |
| 190 | `0xfffffff008d53080` | 0xb4 |  | 0.24 | new body |  |
| 191 | `0xfffffff008d53134` | 0xc0 |  | 0.42 | weak match |  |
| 192 | `0xfffffff008d531f4` | 0xc4 |  | 0.78 | partial match |  |
| 193 | `0xfffffff008d53594` | 0xc8 |  | 0.46 | weak match |  |
| 194 | `0xfffffff008d53af8` | 0xdc |  | 0.20 | new body |  |
| 195 | `0xfffffff008d53bd4` | 0x48 |  | 0.39 | new body |  |
| 196 | `0xfffffff008d53c1c` | 0x28 |  | 0.40 | weak match |  |
| 197 | `0xfffffff008d54ff4` | 0xb0 | S2 B1 | 0.80 | partial match | read: ANE_ExclaveEndFWRecoveryProcess wrapper (flag check + call). Feature. |
| 198 | `0xfffffff008d557bc` | 0x24 |  | 0.33 | new body |  |
| 199 | `0xfffffff008d57aa8` | 0x460 | S7 B6 | 0.15 | new body | read: aneExclaveEndFWRecoveryProcess state machine (flags 0x47e1..0x47e3, EC commands). Feature. |
| 200 | `0xfffffff008d58650` | 0x5c |  | 0.35 | new body |  |
| 201 | `0xfffffff008d58ae8` | 0x6c |  | 0.22 | new body |  |
| 202 | `0xfffffff008d58b54` | 0xb0 | S2 B1 | 0.80 | partial match | read: ANE_ExclaveStartFWRecoveryProcess wrapper. Feature. |
| 203 | `0xfffffff008d59ad4` | 0xfc | B3 | 0.65 | partial match | read: hash table find; `__trap()` on index >= count. Container. |
| 204 | `0xfffffff008d5a188` | 0x68 |  | 0.61 | partial match |  |
| 205 | `0xfffffff008d5a3d8` | 0x10 |  | 1.00 | clone/split-out |  |
| 206 | `0xfffffff008d5a3e8` | 0x10 |  | 1.00 | clone/split-out |  |
| 207 | `0xfffffff008d5a3f8` | 0x10 |  | 1.00 | clone/split-out |  |
| 208 | `0xfffffff008d5e138` | 0x14 | K | 1.00 | clone/split-out |  |
| 209 | `0xfffffff008d5e154` | 0x14 | K | 1.00 | clone/split-out |  |
| 210 | `0xfffffff008d6324c` | 0xc |  | 1.00 | moved/renamed |  |
| 211 | `0xfffffff008d6327c` | 0xc |  | 1.00 | moved/renamed |  |
| 212 | `0xfffffff008d632a4` | 0xd8 |  | 0.30 | new body |  |
| 213 | `0xfffffff008d6337c` | 0x28 |  | 0.60 | partial match |  |
| 214 | `0xfffffff008d633a4` | 0x1c |  | 0.71 | partial match |  |
| 215 | `0xfffffff008d65a30` | 0x8 |  | 1.00 | clone/split-out |  |
| 216 | `0xfffffff008d65a38` | 0xc |  | 1.00 | moved/renamed |  |
| 217 | `0xfffffff008d65a68` | 0xc |  | 1.00 | moved/renamed |  |
| 218 | `0xfffffff008d65a90` | 0x2c |  | 0.55 | weak match |  |
| 219 | `0xfffffff008d68c08` | 0x204 | S2 B1 | 0.39 | new body | read: addL2Spill; builds request, shared_ptr lifetime. Feature. |
| 220 | `0xfffffff008d68e0c` | 0x29c | S3 B2 | 0.32 | new body | read: addDramEventLog; builds event record, shared_ptr lifetime. Feature. |
| 221 | `0xfffffff008d690a8` | 0x64 |  | 0.40 | weak match |  |
| 222 | `0xfffffff008d6910c` | 0x78 |  | 0.50 | weak match |  |
| 223 | `0xfffffff008d6b49c` | 0x40 |  | 0.88 | partial match |  |
| 224 | `0xfffffff008d6b4dc` | 0x18 |  | 0.67 | partial match |  |
| 225 | `0xfffffff008d6b4f4` | 0x54 | B1 | 0.19 | new body |  |
| 226 | `0xfffffff008d6b548` | 0x7c |  | 0.39 | new body |  |
| 227 | `0xfffffff008d6b5c4` | 0x6c |  | 0.37 | new body |  |
| 228 | `0xfffffff008d6b630` | 0x7c |  | 0.39 | new body |  |
| 229 | `0xfffffff008d6b930` | 0x120 | K | 0.21 | new body |  |
| 230 | `0xfffffff008d6ba50` | 0x564 | K B17 | 0.21 | new body | read: hash table insert; index guarded by `__trap()` and `v9 != 0x80`. Container. |
| 231 | `0xfffffff008d6bfb4` | 0x208 | B6 | 0.35 | new body |  |
| 232 | `0xfffffff008d6dca8` | 0x8 |  | 1.00 | clone/split-out |  |
| 233 | `0xfffffff008d6dcb0` | 0x8 |  | 1.00 | clone/split-out |  |
| 234 | `0xfffffff008d6dcb8` | 0x8 |  | 1.00 | clone/split-out |  |
| 235 | `0xfffffff008d6e030` | 0x8 |  | 1.00 | clone/split-out |  |
| 236 | `0xfffffff008d6e038` | 0x30 |  | 1.00 | clone/split-out |  |
| 237 | `0xfffffff008d6e090` | 0x2c |  | 0.55 | weak match |  |
| 238 | `0xfffffff008d6f3e8` | 0x2c |  | 1.00 | clone/split-out |  |
| 239 | `0xfffffff008d79ba8` | 0x140 | S2 B1 | 0.60 | partial match | read: performSecondStageLoading; 27.2 d3d1ac has the same tag and exists. Moved/renamed (matcher miss). |
| 240 | `0xfffffff008d7b060` | 0x43c | S3 B2 N | 0.19 | new body | read: ANEProgramLegacyResource::updateRequestFWCommand; indexes `x0+0x2000` by `x1[0xcb]*0xb40` and the layer array by `x1[0x1143]`, only sxtw-poison guard. Feature, no new bound. |
| 241 | `0xfffffff008d7f108` | 0xe4 | B2 | 0.96 | clone/split-out | read: firmware request layer loop (4 iterations, `v2 >= 3` break) writing fixed offsets. Feature. |
| 242 | `0xfffffff008d7f394` | 0x8 |  | 1.00 | clone/split-out |  |
| 243 | `0xfffffff008d7f39c` | 0x8 |  | 1.00 | clone/split-out |  |
| 244 | `0xfffffff008d7f3f8` | 0x8 |  | 1.00 | clone/split-out |  |
| 245 | `0xfffffff008d7f400` | 0x10 |  | 1.00 | clone/split-out |  |
| 246 | `0xfffffff008d7fc70` | 0x25c | K B7 | 1.00 | clone/split-out |  |
| 247 | `0xfffffff008d82314` | 0x10 |  | 1.00 | clone/split-out |  |
| 248 | `0xfffffff008d83154` | 0x10 |  | 1.00 | clone/split-out |  |
| 249 | `0xfffffff008d83b90` | 0x240 | S6 B3 | 0.12 | new body | read: dumpIdentity; 8 x "%02x" into a 16-byte stack buffer (fits), then surface accounting. Feature/logging. |
| 250 | `0xfffffff008d85e94` | 0x12c |  | 0.56 | weak match |  |
| 251 | `0xfffffff008d86d98` | 0x8 |  | 1.00 | clone/split-out |  |
| 252 | `0xfffffff008d86e30` | 0x8 |  | 1.00 | clone/split-out |  |
| 253 | `0xfffffff008d86e38` | 0x8 |  | 1.00 | clone/split-out |  |
| 254 | `0xfffffff008d86e88` | 0xc |  | 1.00 | clone/split-out |  |
| 255 | `0xfffffff008d86e94` | 0x8 |  | 1.00 | clone/split-out |  |
| 256 | `0xfffffff008d86e9c` | 0x10 |  | 1.00 | clone/split-out |  |
| 257 | `0xfffffff008d86eac` | 0xc |  | 1.00 | clone/split-out |  |
| 258 | `0xfffffff008d87c78` | 0x64 | K | 1.00 | clone/split-out |  |
| 259 | `0xfffffff008d87cdc` | 0x64 | K | 1.00 | clone/split-out |  |
| 260 | `0xfffffff008d87d9c` | 0x5c | K | 1.00 | moved/renamed |  |
| 261 | `0xfffffff008d87e44` | 0xc |  | 1.00 | clone/split-out |  |
| 262 | `0xfffffff008d88948` | 0x42c | B2 | 0.06 | new body |  |
| 263 | `0xfffffff008d8aca4` | 0x264 | K B3 | 0.37 | new body |  |
| 264 | `0xfffffff008d8d224` | 0x118 | K B2 | 0.17 | new body |  |
| 265 | `0xfffffff008d8d33c` | 0x274 | K B5 P | 0.27 | new body | read: std::vector<u32>::resize; capacity grown to max(2*cap, n) before the zero fill. Container, correct. |
| 266 | `0xfffffff008d8d824` | 0x148 | K B2 | 0.15 | new body |  |
| 267 | `0xfffffff008d91544` | 0x80 |  | 0.31 | new body |  |
| 268 | `0xfffffff008d9207c` | 0x74 |  | 0.38 | new body |  |
| 269 | `0xfffffff008d9224c` | 0x10 |  | 1.00 | clone/split-out |  |
| 270 | `0xfffffff008d92538` | 0xb0 | K | 0.48 | weak match |  |
| 271 | `0xfffffff008d92650` | 0x178 | K B1 | 0.21 | new body |  |
| 272 | `0xfffffff008d927c8` | 0xb0 | K | 0.32 | new body |  |
| 273 | `0xfffffff008d92950` | 0xc0 | K | 0.40 | new body |  |
| 274 | `0xfffffff008d9326c` | 0x25c | K B7 | 1.00 | clone/split-out |  |
| 275 | `0xfffffff008d935cc` | 0x64 | K | 1.00 | clone/split-out |  |
| 276 | `0xfffffff008d941dc` | 0x8 |  | 1.00 | clone/split-out |  |
| 277 | `0xfffffff008d99e5c` | 0x8 |  | 1.00 | clone/split-out |  |
| 278 | `0xfffffff008d99e64` | 0x8 |  | 1.00 | clone/split-out |  |
| 279 | `0xfffffff008d99e6c` | 0x8 |  | 1.00 | clone/split-out |  |
| 280 | `0xfffffff008d9a040` | 0xc |  | 1.00 | moved/renamed |  |
| 281 | `0xfffffff008d9a04c` | 0xc |  | 1.00 | clone/split-out |  |
| 282 | `0xfffffff008d9a058` | 0xc |  | 1.00 | clone/split-out |  |
| 283 | `0xfffffff008d9a070` | 0xc |  | 1.00 | moved/renamed |  |
| 284 | `0xfffffff008d9a098` | 0x2c |  | 0.55 | weak match |  |
| 285 | `0xfffffff008d9a0c4` | 0x28 |  | 0.60 | partial match |  |
| 286 | `0xfffffff008d9a0ec` | 0x1c |  | 0.71 | partial match |  |
| 287 | `0xfffffff008d9a8a0` | 0xc |  | 1.00 | clone/split-out |  |
| 288 | `0xfffffff008d9db00` | 0x80 | B1 P | 0.31 | new body |  |
| 289 | `0xfffffff008d9db80` | 0xa8 | B1 P | 0.24 | new body |  |
| 290 | `0xfffffff008d9decc` | 0x134 | S2 B2 P | 0.26 | new body | read: ANERTGraphMetaDataSerializer::addSegment; vector push_back with capacity grow. Feature, correct. |
| 291 | `0xfffffff008d9e000` | 0x50 |  | 0.30 | new body |  |
| 292 | `0xfffffff008d9e5a0` | 0xfc | B13 | 0.11 | new body |  |
| 293 | `0xfffffff008d9f1c4` | 0x148 | K | 0.60 | weak match |  |
| 294 | `0xfffffff008d9f4a0` | 0x148 | K | 0.60 | weak match |  |
| 295 | `0xfffffff008d9f5e8` | 0x150 | K | 0.61 | partial match |  |
| 296 | `0xfffffff008d9f738` | 0x1ac | K B1 | 0.35 | new body | read: vector growth for 0x38-byte elements (overflow-checked `n*0x38`, `__trap` on 0x492...). Container, correct. |
| 297 | `0xfffffff008d9f950` | 0x8 |  | 1.00 | clone/split-out |  |
| 298 | `0xfffffff008d9fad0` | 0x84 | K | 0.70 | partial match |  |
| 299 | `0xfffffff008d9fce8` | 0x54 | K | 1.00 | clone/split-out |  |
| 300 | `0xfffffff008da0500` | 0x68 | B1 P | 1.00 | clone/split-out |  |
| 301 | `0xfffffff008da5f9c` | 0x6c | B1 | 0.30 | new body |  |
| 302 | `0xfffffff008da6008` | 0x58 | B2 | 0.32 | new body |  |
| 303 | `0xfffffff008da8988` | 0x194 | K B1 | 1.00 | clone/split-out |  |
| 304 | `0xfffffff008da935c` | 0x6c | K | 1.00 | clone/split-out |  |
| 305 | `0xfffffff008da93c8` | 0x6c | K | 1.00 | clone/split-out |  |
| 306 | `0xfffffff008db24dc` | 0xf0 |  | 0.55 | weak match |  |
| 307 | `0xfffffff008db2a30` | 0xc |  | 1.00 | clone/split-out |  |
| 308 | `0xfffffff008db4fa0` | 0x8 |  | 1.00 | clone/split-out |  |
| 309 | `0xfffffff008db4fa8` | 0x8 |  | 1.00 | clone/split-out |  |
| 310 | `0xfffffff008db4fb0` | 0x8 |  | 1.00 | clone/split-out |  |
| 311 | `0xfffffff008db55ec` | 0xc |  | 1.00 | moved/renamed |  |
| 312 | `0xfffffff008db55f8` | 0xc |  | 1.00 | clone/split-out |  |
| 313 | `0xfffffff008db5604` | 0xc |  | 1.00 | clone/split-out |  |
| 314 | `0xfffffff008db5610` | 0xc |  | 1.00 | clone/split-out |  |
| 315 | `0xfffffff008db561c` | 0xc |  | 1.00 | moved/renamed |  |
| 316 | `0xfffffff008db5644` | 0x2c |  | 0.55 | weak match |  |
| 317 | `0xfffffff008db5670` | 0x28 |  | 0.60 | partial match |  |
| 318 | `0xfffffff008db5698` | 0x1c |  | 0.71 | partial match |  |
| 319 | `0xfffffff008db56b4` | 0x14 |  | 1.00 | moved/renamed |  |
| 320 | `0xfffffff008db5c08` | 0xc |  | 1.00 | clone/split-out |  |
| 321 | `0xfffffff008db79a0` | 0xa0 | K | 0.25 | new body |  |
| 322 | `0xfffffff008db7f98` | 0xdc | S2 B2 | 0.36 | new body | read: copySymbolName; `if (probe(src,0x40) < 0x40) copy(dst,src,0x40)` else log. Length gate before a fixed 0x40 copy (FLAG). |
| 323 | `0xfffffff008db8074` | 0xbc | S2 B1 | 0.51 | weak match | read: makeBarInfo; rejects odd 64-bit BAR index (`x1 == 0 || !(x0 & 1)`). Feature validation (FLAG-mild). |
| 324 | `0xfffffff008db8130` | 0x5c |  | 0.56 | weak match |  |
| 325 | `0xfffffff008db818c` | 0x5c |  | 0.56 | weak match |  |
| 326 | `0xfffffff008db81e8` | 0x60 |  | 0.54 | weak match |  |
| 327 | `0xfffffff008db8248` | 0x60 |  | 0.54 | weak match |  |
| 328 | `0xfffffff008db82a8` | 0x70 | K | 0.46 | weak match |  |
| 329 | `0xfffffff008db8318` | 0x10 |  | 1.00 | clone/split-out |  |
| 330 | `0xfffffff008db8328` | 0xc |  | 1.00 | clone/split-out |  |
| 331 | `0xfffffff008db84f0` | 0xc |  | 1.00 | clone/split-out |  |
| 332 | `0xfffffff008db84fc` | 0xc |  | 1.00 | clone/split-out |  |
| 333 | `0xfffffff008db8508` | 0x8 |  | 1.00 | clone/split-out |  |
| 334 | `0xfffffff008db8510` | 0x13c | B1 | 0.15 | new body |  |
| 335 | `0xfffffff008db9358` | 0x2c |  | 1.00 | clone/split-out |  |
| 336 | `0xfffffff008db9628` | 0x518 | S9 B7 | 0.13 | new body | read: uANE buildFirmwareRequest; program id checked (`ldr w8,[x19,#0x2908]; cmp w21,w8; b.hs`) before indexed descriptor writes. Feature validation. |
| 337 | `0xfffffff008db9b40` | 0x30 |  | 1.00 | clone/split-out |  |
| 338 | `0xfffffff008db9b70` | 0x8 |  | 1.00 | clone/split-out |  |
| 339 | `0xfffffff008db9b78` | 0x8 |  | 1.00 | clone/split-out |  |
| 340 | `0xfffffff008db9b80` | 0xc |  | 1.00 | clone/split-out |  |
| 341 | `0xfffffff008db9b8c` | 0x24 |  | 1.00 | clone/split-out |  |
| 342 | `0xfffffff008db9bb0` | 0xc |  | 1.00 | clone/split-out |  |
| 343 | `0xfffffff008db9bbc` | 0xc |  | 1.00 | clone/split-out |  |
| 344 | `0xfffffff008db9bc8` | 0xc |  | 1.00 | clone/split-out |  |
| 345 | `0xfffffff008db9bd4` | 0x8 |  | 1.00 | clone/split-out |  |
| 346 | `0xfffffff008db9bdc` | 0x10 |  | 1.00 | clone/split-out |  |
| 347 | `0xfffffff008db9bec` | 0xc |  | 1.00 | clone/split-out |  |
| 348 | `0xfffffff008dbd54c` | 0xc |  | 1.00 | clone/split-out |  |
| 349 | `0xfffffff008dbd8e8` | 0xa0 |  | 0.25 | new body |  |
| 350 | `0xfffffff008dbda5c` | 0x38 | K | 1.00 | clone/split-out |  |
| 351 | `0xfffffff008dbda94` | 0x14 | K | 1.00 | clone/split-out |  |
| 352 | `0xfffffff008dbf694` | 0x10 |  | 1.00 | clone/split-out |  |
| 353 | `0xfffffff008dc0a8c` | 0x14 | K | 1.00 | clone/split-out |  |
| 354 | `0xfffffff008dc0d58` | 0x10 |  | 1.00 | clone/split-out |  |
| 355 | `0xfffffff008dc1124` | 0xc |  | 1.00 | clone/split-out |  |
| 356 | `0xfffffff008dc1130` | 0xc |  | 1.00 | clone/split-out |  |
| 357 | `0xfffffff008dc16a4` | 0xc |  | 1.00 | clone/split-out |  |
| 358 | `0xfffffff008dc16b0` | 0xc |  | 1.00 | clone/split-out |  |
| 359 | `0xfffffff008dc16bc` | 0x8 |  | 1.00 | clone/split-out |  |
| 360 | `0xfffffff008dc16c4` | 0x8 |  | 1.00 | clone/split-out |  |
| 361 | `0xfffffff008dc16cc` | 0xc |  | 1.00 | clone/split-out |  |
| 362 | `0xfffffff008dc16d8` | 0xc |  | 1.00 | clone/split-out |  |
| 363 | `0xfffffff008dc16e4` | 0xc |  | 1.00 | clone/split-out |  |
| 364 | `0xfffffff008dc18d8` | 0xc |  | 1.00 | clone/split-out |  |
| 365 | `0xfffffff008dc18e4` | 0x2c | B2 | 0.46 | weak match |  |
| 366 | `0xfffffff008dc24b8` | 0x200 | B1 | 0.34 | new body |  |
| 367 | `0xfffffff008dc3668` | 0x27c | B9 | 1.00 | clone/split-out |  |
| 368 | `0xfffffff008dc4328` | 0x5c | K | 1.00 | moved/renamed |  |
| 369 | `0xfffffff008dc4384` | 0x24 |  | 1.00 | clone/split-out |  |
| 370 | `0xfffffff008dc43a8` | 0x48 |  | 1.00 | clone/split-out |  |
| 371 | `0xfffffff008dc43f0` | 0xc |  | 1.00 | clone/split-out |  |
| 372 | `0xfffffff008dc4450` | 0xc |  | 1.00 | clone/split-out |  |
| 373 | `0xfffffff008dc4740` | 0x40 | S2 N | 1.00 | clone/split-out | read: static init of two tunable function pointers (5 identical copies at dc4740/dc4bf4/dc74f8/dcec44/dd18f0). Feature. |
| 374 | `0xfffffff008dc4780` | 0x10 |  | 1.00 | clone/split-out |  |
| 375 | `0xfffffff008dc4bf4` | 0x40 | S2 N | 1.00 | clone/split-out |  |
| 376 | `0xfffffff008dc6230` | 0x17c | S2 B3 | 0.24 | new body | read: multimap iteration, calls c85694 per entry. Container. |
| 377 | `0xfffffff008dc67b4` | 0x138 | B2 | 0.27 | new body |  |
| 378 | `0xfffffff008dc6c44` | 0xe4 | B1 | 0.21 | new body |  |
| 379 | `0xfffffff008dc6ed4` | 0x8 |  | 1.00 | clone/split-out |  |
| 380 | `0xfffffff008dc6f80` | 0x8 |  | 1.00 | clone/split-out |  |
| 381 | `0xfffffff008dc7048` | 0x8 |  | 1.00 | clone/split-out |  |
| 382 | `0xfffffff008dc70f4` | 0x8 |  | 1.00 | clone/split-out |  |
| 383 | `0xfffffff008dc71bc` | 0x5c | K | 1.00 | moved/renamed |  |
| 384 | `0xfffffff008dc7218` | 0x8 |  | 1.00 | clone/split-out |  |
| 385 | `0xfffffff008dc7288` | 0x8 |  | 1.00 | clone/split-out |  |
| 386 | `0xfffffff008dc736c` | 0x8 |  | 1.00 | clone/split-out |  |
| 387 | `0xfffffff008dc73dc` | 0x8 |  | 1.00 | clone/split-out |  |
| 388 | `0xfffffff008dc74c0` | 0x8 |  | 1.00 | clone/split-out |  |
| 389 | `0xfffffff008dc74c8` | 0x14 | K | 1.00 | clone/split-out |  |
| 390 | `0xfffffff008dc74dc` | 0x8 |  | 1.00 | clone/split-out |  |
| 391 | `0xfffffff008dc74e4` | 0x14 | K | 1.00 | clone/split-out |  |
| 392 | `0xfffffff008dc74f8` | 0x40 | S2 N | 1.00 | clone/split-out |  |
| 393 | `0xfffffff008dc815c` | 0x44 | K | 1.00 | clone/split-out |  |
| 394 | `0xfffffff008dcdaac` | 0x24 |  | 1.00 | clone/split-out |  |
| 395 | `0xfffffff008dcdad0` | 0x48 |  | 1.00 | clone/split-out |  |
| 396 | `0xfffffff008dceb3c` | 0xc |  | 1.00 | clone/split-out |  |
| 397 | `0xfffffff008dcec44` | 0x40 | S2 N | 1.00 | clone/split-out |  |
| 398 | `0xfffffff008dd17a8` | 0x24 |  | 1.00 | clone/split-out |  |
| 399 | `0xfffffff008dd17cc` | 0x48 |  | 1.00 | clone/split-out |  |
| 400 | `0xfffffff008dd1814` | 0x2c |  | 1.00 | clone/split-out |  |
| 401 | `0xfffffff008dd18f0` | 0x40 | S2 N | 1.00 | clone/split-out |  |
| 402 | `0xfffffff008dd1930` | 0x24 |  | 0.56 | weak match |  |
| 403 | `0xfffffff008dd1954` | 0x24 |  | 0.67 | partial match | read: dyn_cast on a type id (`*(u64*)x0 == 0x200395b71fcef8d0 ? x0+8 : 0`). Helper. |
| 404 | `0xfffffff008dd1978` | 0x24 |  | 0.67 | partial match |  |
| 405 | `0xfffffff008dd199c` | 0x24 |  | 0.67 | partial match |  |
| 406 | `0xfffffff008dd27bc` | 0x1a8 |  | 0.24 | new body |  |
| 407 | `0xfffffff008dd2964` | 0x1a8 |  | 0.24 | new body |  |
| 408 | `0xfffffff008dd37a0` | 0x68 | S2 | 0.61 | partial match | read: submitInferenceRequest logging helper. Feature/logging. |
| 409 | `0xfffffff008dd4d4c` | 0x16c | K | 0.45 | weak match |  |
| 410 | `0xfffffff008dd4eb8` | 0x44 | K | 1.00 | clone/split-out |  |
| 411 | `0xfffffff008dd571c` | 0x40 |  | 0.50 | weak match |  |
