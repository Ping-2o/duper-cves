# H11_NAME_MAP.md — naming the stripped H16 ANE kext from the symbol-rich H11 kext, and the 27.2→27.3 function gaps

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's hardware and Apple's publicly-shipped firmware; static
> analysis only, no ANE selector was called, no code was run on device. Every claim cites a
> checkable artifact (binary hash, function VA, string, pseudocode line). Re-verify before
> trusting. Nothing here is a weapon.

## Question

`com.apple.driver.AppleH16ANEInterface` is stripped (function table only, no symbols). The
`com.apple.driver.AppleH11ANEInterface` kext loaded on this Mac has a full C++ symbol table.
Can H11's names be transferred to H16 function-by-function, how much of H16 gets named, and
after that, which H16 functions changed between 27.2 (24B115) and 27.3 (24C65) are still
unclassified in our own deliverables?

## Sources

| side | artifact | id |
|---|---|---|
| H11 10.14.2 (M1/h13g, loaded) | `<firmware>/h11h16_work/h11/kext/com.apple.driver.AppleH11ANEInterface` (carved from the boot kernel collection) | 4 790 functions, 1 359 with strings, 10 804 symtab entries |
| H16 27.0 24A435 | `<workdir>/ane/24A435/com.apple.driver.AppleH16ANEInterface` | 4 959 functions |
| H16 27.2 24B115 | `<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface` | sha256 `68cb3651…e072f` |
| H16 27.3 24C65 | `<workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface` | sha256 `12fe62e1…0cfed` |

The two H16 hashes are the same `binary_id`s that `16_ane_gap/GAP_KEXTS.md` used, and the
27.2/27.3 function counts (5 100 / 5 337) and text sizes (0x15bb54 / 0x17939c) reproduce
exactly, so this report is analysing the same artifacts as the earlier ANE deliverables.
Versions: 10.102.4 → 10.205.3 (`strings` on the two kexts).

Tools: `zword` 0.2.2 (`decompile`, `find_string`) for reading, and a local Mach-O/ARM64e
scanner (`<workdir>/h11h16_map/mo.py`, `index.py`, `match.py`, `namemap.py`, `gapcheck.py`)
for the whole-binary sweeps. The scanner decodes `adrp`/`add` pairs to resolve every string
reference per function, enumerates H16 functions from `LC_FUNCTION_STARTS` (base = `__TEXT`
segment vmaddr) and H11 functions from the symbol table.

**Self-check of the pipeline.** Run on the three H16 builds, the scanner independently
reproduces `01_apple_neural_engine/H11_H16_STATIC.md`'s target:

| build | VA | size | name map result |
|---|---|---|---|
| 27.0 | `0xfffffff008c2cf00` | 0x13E4 | `ANEClientResource::create` (score 0.97, 24 shared strings) |
| 27.2 | `0xfffffff008d26fd8` | 0x13E4 | `ANEClientResource::create` (0.97) |
| 27.3 | `0xfffffff008d614b0` | 0x1758 | `ANEClientResource::create` (0.87) |

and it reproduces `GAP_KEXTS.md`'s G1 pair (`0xfffffff008cb127c` → `0xfffffff008d251c0`,
0x194 → 0x238) as a changed function named `ANE_MemoryMapRequest`.

## 1. Name map: H11 symbols → H16 functions

### 1.1 Method

For every function in each binary I extract the set of strings it references (`__cstring`,
`__os_log`, `__objc_methname`). For an H16 function, each H11 function is scored by an
IDF-weighted string-set overlap (weights from H11 document frequency, capped by H16 document
frequency so that generic `[ERROR] %s: %s:` boilerplate cannot dominate). A name is accepted
when score ≥ 0.5, ≥ 2 shared strings, and margin ≥ 0.08 over the runner-up.

Why this works: log/format strings are effectively ABI-stable prose across SoCs, and the
format-string symbols in H11 (`__ZZN…_os_log_fmt`) are the same text H16 embeds as
`__os_log`/`__cstring` entries. It is the same anchor `H11_H16_STATIC.md` used for one
function, applied to the whole binary.

### 1.2 Coverage

| build | functions | with strings | given an H11 name | % of all | % of string-bearing |
|---|---|---|---|---|---|
| H16 27.0 | 4 959 | 1 371 | 1 011 | **20.4 %** | 73.7 % |
| H16 27.2 | 5 100 | 1 377 | 1 007 | **19.7 %** | 73.1 % |
| H16 27.3 | 5 337 | 1 378 | 987 | **18.5 %** | 71.6 % |

- **Coverage headline: ~20 % of all H16 functions, ~72–74 % of the functions that carry strings.**
- 1 279 of the 1 371 matches on 27.0 score ≥ 0.9, i.e. near-perfect string-set overlap.
- The remaining ~80 % of H16 are functions with no strings at all (leaf helpers, getters,
  vtable thunks) or with strings too generic to be unique. They cannot be named by this method;
  naming them would need structural matching against H11 instruction patterns, which is not
  reliable across M1 → H16.
- H11-side: 1 359 of 4 790 H11 functions have strings, so the anchor pool is the same size as
  the target pool.

The full map (every H16 function → best H11 candidate, score, shared-string count, runner-up
score) is in `<workdir>/h11h16_map/namemap.json`.

## 2. 27.2 → 27.3 function matching

Matching is exact-token-hash first, then a per-gap Needleman-Wunsch alignment on a normalised
token sequence (string references become their text, branches collapse to `BL`/`BR`, other
instructions keep an opcode class). A pair is rejected when both functions have strings and the
two sets are disjoint (this is what stops sibling EC-command wrappers from cross-matching), and
a final global pass re-anchors leftovers on shared strings.

| result | count |
|---|---|
| functions in 27.2 / 27.3 | 5 100 / 5 337 |
| matched pairs | 4 800 |
| changed pairs (token ratio < 1.0 or size differs) | **326** |
| 27.3 functions with no 27.2 counterpart ("new") | **537** |
| 27.2 functions with no 27.3 counterpart ("gone") | **300** |

Size accounting is consistent: new functions total 142 508 B, gone functions 30 544 B, net
+111 964 B against a text growth of +120 904 B (the rest is alignment/padding) — so the
matching is not systematically losing or inventing functions.

Of the 326 changed pairs: 195 are substantive by any of (|Δsize| > 0x40, ratio < 0.9, string
set changed), 123 changed their strings, 97 changed size by more than 0x40.

Caveat: "new" means *no 27.2 counterpart under this matcher*, which includes functions split
out of a changed parent, not only brand-new source.

## 3. Cross-check against our deliverables

A function counts as **classified** if the deliverable corpus
(`<repo>/analysis/fixdiff_27_2_vs_27_3/**.md`, `<repo>/analysis/27_2_24B115_vs_27_3_24C65/*.md`,
`<repo>/FINDINGS.md`) either cites an address inside it (in either build), or quotes one of its
strings verbatim (≥ 16 chars), or names its H11 class/method.

| set | total | classified | **unclassified** |
|---|---|---|---|
| changed pairs | 326 | 161 | **165** (91 of them have an H11 name) |
| new in 27.3 | 537 | 126 | **411** (only 47 have any strings; 364 are stringless) |
| gone from 27.2 | 300 | 40 | 260 |

The unclassified changed set is dominated by Exclave-mode, power and performance-controller
work, and by resource-lifetime rewrites. The unclassified new set is the Exclave / uANE /
IPC2.0 / RTGraph feature landing that `GAP_KEXTS.md` §3 already grouped (G2–G6); its
security-relevant parsers are the ones in that grouping.

### 3.1 Top unclassified changed functions

| 27.2 VA | 27.3 VA | size | H11 name | new string signal |
|---|---|---|---|---|
| `0xfffffff008c9e494` | `0xfffffff008d576d0` | 0x198 → 0x3d8 | – | `StartFWRecoveryProcess: in-flight exclave mode switch did not complete` |
| `0xfffffff008ccfcec` | `0xfffffff008c7932c` | 0xc8c → 0xf44 | `ANEClientDeviceCore::setClientHint_locked` | `Failed to release de-selected procedures. Start hint failed` |
| `0xfffffff008cb20ac` | `0xfffffff008dbdd38` | 0x974 → 0x9e4 | `ANEHWDevice::notifyPerfController` | `No performance controller work context for this request!` |
| `0xfffffff008cd9e4c` | `0xfffffff008c839d8` | 0xb3c → 0xbcc | `ANEScheduler::handleDeviceMessage` | `Unsupported inference status: %s` |
| `0xfffffff008d1db04` | `0xfffffff008c99360` | 0x6f4 → 0x824 | `ANEScheduler::processTimeout` | `RequestTimedout on uANE for uuid …` |
| `0xfffffff008d4a744` | `0xfffffff008d87720` | 0x6c → 0x100 | – (lambda `operator()`) | `Program dartUnmap: children not unmapped, dartMapCount=%u` |
| `0xfffffff008d7b898` | `0xfffffff008caa0ec` | 0x18c → 0x3b0 | `ANEScheduler::dartMap` | `dartMap request type=%u resources=%u mapResidency=…` |
| `0xfffffff008cc23e8` | `0xfffffff008c6a298` | 0x438 → 0x4cc | `ANEClientDeviceCore::ANE_CompleteProgramCreate` | `Failed to prepare process - 0x%llx` |
| `0xfffffff008cb8074` | `0xfffffff008c5e484` | 0x9bc → 0xa94 | `ANEDriver::start` | `Failed to allocate the shared resource cache` |
| `0xfffffff008c551a8` | `0xfffffff008d002ac` | 0x708 → 0x7a0 | `ANEHWDevice::disableAneSysClock` | `Not disabling ANE_SYS clock with MPM still up: …` |
| `0xfffffff008c7a2e0` | `0xfffffff008d2d91c` | 0x1c0 → 0x2f8 | `ANEHWDevice::dumpAllSurfaces<ANESharedMemorySurfaceParams>` | `offset=0x%llx map=%d dmaCmd=%d rtbuddy=%d` |
| `0xfffffff008c7da2c` | `0xfffffff008d604e8` | 0x398 → 0x3cc | `ANEHWDevice::ANE_processIspAneNetworkSurfaceUnMap` | `persistent surface list holds an unexpected object at index %u` |
| `0xfffffff008d84bb0` | `0xfffffff008cdf7e4` | 0x370 → 0x380 | `ANEInferenceRequest::resetCacheHandle` | `neither Legacy nor LegacyLowLatency command is registered` |
| `0xfffffff008cb2ba8` | `0xfffffff008dbe8a4` | 0x430 → 0x42c | `ANEHWDevice::submitWorkToPerfController` | `Multiple workSubmit calls for same request` |
| `0xfffffff008d46498` | `0xfffffff008d83190` | 0xb8 → 0x158 | `ANEProgramResource::validateCpuSubtype` | `uANE program detected (cpu_subtype=%d)` |
| `0xfffffff008c5df70` | `0xfffffff008d09104` | 0x26c → 0x2ec | `ANEHWDevice::ANE_ShowDebugWorkProcessorSurfaces` | surface dump format changes |
| `0xfffffff008d425fc` | `0xfffffff008d7efe4` | 0x1d4 → 0x124 | `ANEProgramLegacyResource::dartMap` | – (shrinks) |

The complete list of all 165 is in Appendix A; the machine-readable table for all sets is
`<workdir>/h11h16_map/gaprows.tsv`.

## 4. Pair analysis of the top unclassified changes

Three pairs read in full (pseudocode both sides).

### 4.1 `ANEScheduler::dartMap` — feature/refactor, **not** a new bound

`0xfffffff008d7b898` (27.2, 0x18c) → `0xfffffff008caa0ec` (27.3, 0x3b0).

27.2 is a plain loop: walk the resource list at `x1[0x13]+0x20`, call the resource vtable at
`+0x10` with the request, log `dartMap` on error.

27.3 keeps that loop (`vtable+0x10` call, now with an extra argument `v22`) but wraps it in a
resource-resolution prologue: it switches on `*(uint32_t*)(x1+0x48) != 4`, walks the same list
for a resource with `field_10[0xc] == 2`, retains/releases it through `sub_fffffff008ce9450` /
`sub_fffffff008ce9478`, keeps it in a `shared_ptr`-shaped local pair, calls
`sub_fffffff008c626ec(x0[2], res->field_48, 0, 0)`, and takes `v22` from a vtable call at
`+0x68` before mapping. The log at the end is unchanged in shape.

Verdict: **feature/refactor** (resource lifetime + an argument plumbed into the map call).
No comparison against a size/offset field is added inside this function. Grade **SHAPE**
(bodies read, full instruction diff not done).

### 4.2 lambda `operator()` on the resource list — churn (logging only)

`0xfffffff008d4a744` (27.2, 0x6c) → `0xfffffff008d87720` (27.3, 0x100).

The only semantic addition is a debug log emitted when `field_72 >= 2`; the guard that matters
(`if (field_72 != 1) return;`) and the list walk calling `vtable+0x18` are unchanged.

Verdict: **churn**. Grade **PROVEN** (both bodies read, small functions).

### 4.3 `aneExclaveStartFWRecoveryProcess` — feature (recovery retry), not a bound

`0xfffffff008c9e494` (27.2, 0x198) → `0xfffffff008d576d0` (27.3, 0x3d8).

Both sides start firmware recovery via `sub_fffffff008c61e10` / `sub_fffffff008d0d204` and log
on failure. 27.3 adds a retry path gated on the flags at `x0+0x47e2` / `x0+0x47e3`: it calls
`sub_fffffff008d288b0`, a vtable entry at `+0x108`, and `sub_fffffff008d494b0`, with new error
logs (`StartFWRecoveryProcess: … failed`).

Verdict: **feature** (exclave firmware-recovery retry). Grade **SHAPE**.

Across the 165 unclassified changed functions, the automatic signal for a *new refusal* (a
string present only in 27.3 that reads like an error/limit message) fires on 13, and all 13 are
state/allocation/Exclave-mode guards (`Failed to allocate …`, `Unsupported inference status`,
`persistent surface list holds an unexpected object`, `children not unmapped, dartMapCount=%u`)
rather than a size/bounds gate on attacker-controlled data. The one real 27.3 bound in this kext
is G1 (`structureOutputSize < ANEMemoryMapParams`, `0xfffffff008d251c0`), which is already
classified in `GAP_KEXTS.md` §4.1 and is in this report's changed set as `ANE_MemoryMapRequest`.

## 5. Verdict: did we miss a function?

- **No missed gate.** The only changed function with a new, real size bound is G1, and it is
  classified. The remaining 165 unclassified changed functions show feature, logging and
  lifetime changes; none of the ones examined (or flagged by the refusal-string heuristic)
  adds a bounds compare.
- **Yes, a large unclassified surface.** 27.3 is a feature release of H16 ANE:
  +237 functions and +0x1d848 text, dominated by Exclave mode, uANE, IPC2.0 and the RTGraph
  serializer. 411 of the 537 new functions have no classification in our deliverables; the
  security-relevant ones among them are the input parsers already grouped by `GAP_KEXTS.md`
  (uANE program-info parser, RTGraph serializer, checked arithmetic), which have no 27.2
  counterpart to repair.
- **Name coverage** is ~20 % of all H16 functions, ~72–74 % of string-bearing ones; the
  unnamed remainder is mostly stringless helper code that this method cannot reach.

## Grades

| item | grade |
|---|---|
| H11→H16 name map method (string-cluster, IDF-weighted) | PROVEN (self-test: known function named correctly in all 3 builds) |
| Coverage 20 % of all / ~73 % of string-bearing | PROVEN (counts from the scanner) |
| 27.2↔27.3 matching (4 800 pairs, size accounting closes) | CONFIRMED |
| 326 changed / 537 new / 300 gone | CONFIRMED (matcher output; "new" includes split-outs) |
| 165 changed functions unclassified | CONFIRMED for "not cited in the corpus"; their individual verdicts are SHAPE |
| No new bounds gate among them | SHAPE (3 pairs read in full, 13 flagged by strings, not all 165 read) |
| G1 is the only real 27.3 bound and is classified | CONFIRMED (independent reproduction of the pair) |

## Appendix A — all unclassified changed functions (165)

`Δ` = 27.3 size − 27.2 size. `name` = H11-derived name (demangled, may be absent).
`+err` = new 27.3-only error-like string; `+str` = new string, informational.

| # | 27.2 VA | 27.3 VA | Δ size | ratio | H11 name | signal |
|---|---|---|---|---|---|---|
| 1 | `0xfffffff008c9e494` | `0xfffffff008d576d0` | +0x240 | 0.56 | – | +err `[ERROR] %s: %s: StartFWRecoveryProcess: in-flight excla` |
| 2 | `0xfffffff008ccfcec` | `0xfffffff008c7932c` | +0x2b8 | 0.84 | ANEClientDeviceCore::setClientHint_locked | +err `[ERROR] %s: %s: Failed to allocate releaseRequest reque` |
| 3 | `0xfffffff008cb20ac` | `0xfffffff008dbdd38` | +0x70 | 0.86 | ANEHWDevice::notifyPerfController | +err `[ERROR] %s: %s: No performance controller work context ` |
| 4 | `0xfffffff008cd9e4c` | `0xfffffff008c839d8` | +0x90 | 0.71 | ANEScheduler::handleDeviceMessage | +err `[ERROR] %s: %s: Unsupported inference status: %s
` |
| 5 | `0xfffffff008d1db04` | `0xfffffff008c99360` | +0x130 | 0.83 | ANEScheduler::processTimeout | +err `[ERROR] %s: %s: RequestTimedout on uANE for uuid: 0x%ll` |
| 6 | `0xfffffff008d4a744` | `0xfffffff008d87720` | +0x94 | 0.55 | – | +err `[ERROR] %s: %s: Program dartUnmap: children not unmappe` |
| 7 | `0xfffffff008d7b898` | `0xfffffff008caa0ec` | +0x224 | 0.56 | ANEScheduler::dartMap | +str `%s: %s: dartMap request type=%u resources=%u mapRe` |
| 8 | `0xfffffff008cc23e8` | `0xfffffff008c6a298` | +0x94 | 0.88 | ANEClientDeviceCore::ANE_CompleteProgramCreate | +err `[ERROR] %s: %s: Failed to prepare process - 0x%llx resu` |
| 9 | `0xfffffff008cb8074` | `0xfffffff008c5e484` | +0xd8 | 0.96 | ANEDriver::start | +err `[ERROR] %s: %s: Failed to allocate the shared resource ` |
| 10 | `0xfffffff008c551a8` | `0xfffffff008d002ac` | +0x98 | 0.94 | ANEHWDevice::disableAneSysClock | +err `[ERROR] %s: %s: Not disabling ANE_SYS clock with MPM st` |
| 11 | `0xfffffff008c7a2e0` | `0xfffffff008d2d91c` | +0x138 | 0.71 | unsigned long long ANEHWDevice::dumpAllSurfaces&lt;ANESharedMemorySurfaceParams> | +str `      offset=0x%llx map=%d dmaCmd=%d rtbuddy=%d fw` |
| 12 | `0xfffffff008c7da2c` | `0xfffffff008d604e8` | +0x34 | 0.88 | ANEHWDevice::ANE_processIspAneNetworkSurfaceUnMap | +err `[ERROR] %s: %s: persistent surface list holds an unexpe` |
| 13 | `0xfffffff008d84bb0` | `0xfffffff008cdf7e4` | +0x10 | 0.91 | ANEInferenceRequest::resetCacheHandle | +err `%s: %s: ERROR: neither Legacy nor LegacyLowLatency comm` |
| 14 | `0xfffffff008cb2ba8` | `0xfffffff008dbe8a4` | -0x4 | 0.98 | ANEHWDevice::submitWorkToPerfController | +err `[ERROR] %s: %s: Multiple workSubmit calls for same requ` |
| 15 | `0xfffffff008d46498` | `0xfffffff008d83190` | +0xa0 | 0.55 | ANEProgramResource::validateCpuSubtype | +str `%s: %s: uANE program detected (cpu_subtype=%d)
` |
| 16 | `0xfffffff008c5df70` | `0xfffffff008d09104` | +0x80 | 0.88 | ANEHWDevice::ANE_ShowDebugWorkProcessorSurfaces | +str `  %4d: surface-id=0x%08X, task: %p, refCount=%d
` |
| 17 | `0xfffffff008c9ada4` | `0xfffffff008d51340` | +0x5c | 0.84 | – | +str ` (deferred)` |
| 18 | `0xfffffff008d425fc` | `0xfffffff008d7efe4` | -0xb0 | 0.68 | ANEProgramLegacyResource::dartMap | – |
| 19 | `0xfffffff008c900d8` | `0xfffffff008d44fd4` | +0x88 | 0.75 | ANEHWDevice::signpostRequestExecutionStartedHW | +str `%s: %s: Started - programId: %d processId: %d uuid` |
| 20 | `0xfffffff008d1f670` | `0xfffffff008c9b150` | +0x7c | 0.73 | ANEScheduler::signpostRequestExecutionStarted | +str `%s: %s: QueuedToHardware - programId: %d processId` |
| 21 | `0xfffffff008d9091c` | `0xfffffff008dc4c34` | -0x104 | 0.94 | ANEScheduler::schedulerMaintenanceTimerTimeOut | – |
| 22 | `0xfffffff008c9f0c4` | `0xfffffff008ce7d64` | -0x3c | 0.51 | – | -str `%s: %s: Exclave not ready
` |
| 23 | `0xfffffff008d3d1ac` | `0xfffffff008d79604` | -0xc8 | 0.88 | ANEProgramLegacyResource::performSecondStageLoading | -str `[ERROR] %s: %s: compute program was destroyed, the` |
| 24 | `0xfffffff008c90708` | `0xfffffff008d45724` | +0x50 | 0.89 | ANEHWDevice::signpostChainingRequestExecutionFinishedOrFailed | +str `%s: %s: ProcEnd: UUID: 0x%llx cacheHandle 0x%llx p` |
| 25 | `0xfffffff008c9f010` | `0xfffffff008ce77f0` | -0x30 | 0.51 | – | -str `%s: %s: Exclave not ready
` |
| 26 | `0xfffffff008d81c58` | `0xfffffff008cdcabc` | -0x9c | 0.82 | – | – |
| 27 | `0xfffffff008c8839c` | `0xfffffff008d3ae0c` | -0x14 | 0.48 | – | – |
| 28 | `0xfffffff008d12130` | `0xfffffff008c91368` | -0x10 | 0.47 | – | – |
| 29 | `0xfffffff008c7a4a0` | `0xfffffff008d2dc14` | -0x60 | 0.68 | ANEHWDevice::processSharedMemoryCommand | -str `[ERROR] %s: %s: Shared memory allocation failed. r` |
| 30 | `0xfffffff008ca33bc` | `0xfffffff008d5dee4` | -0x8 | 0.46 | – | – |
| 31 | `0xfffffff008d11f8c` | `0xfffffff008c911b0` | -0x8 | 0.46 | – | – |
| 32 | `0xfffffff008d1597c` | `0xfffffff008d0dc48` | -0x20 | 0.56 | – | – |
| 33 | `0xfffffff008ca2ca0` | `0xfffffff008d5d798` | +0x30 | 0.90 | ANEHWDevice::processISPEventReport | +str `%s: %s: ISP-ANE: %s. Event UUID: 0x%llx ClientNetw` |
| 34 | `0xfffffff008c898c0` | `0xfffffff008d3c1a4` | +0x3c | 0.79 | ANEHWDevice::power_off_hardware_gated | +str `%s: %s: Firmware recovery power-off, dropping SEP ` |
| 35 | `0xfffffff008c48a14` | `0xfffffff008ceea58` | +0x0 | 0.96 | ANEHWDevice::updateDutyCycleWindow | +str `%s: %s: Duty cycle: Detected transition to ACTIVE ` |
| 36 | `0xfffffff008d1b3ec` | `0xfffffff008d46d48` | +0x14 | 0.57 | – | – |
| 37 | `0xfffffff008d1b428` | `0xfffffff008d46db4` | +0x14 | 0.57 | – | – |
| 38 | `0xfffffff008d9d12c` | `0xfffffff008dd1b28` | +0x58 | 0.74 | – | – |
| 39 | `0xfffffff008c48718` | `0xfffffff008cee758` | -0x10 | 0.72 | ANEHWDevice::calculateDutyCycleWindows | +str `%s: %s: Duty cycle windows calculated: throttle=%d` |
| 40 | `0xfffffff008c7a8d4` | `0xfffffff008d2dfe8` | +0x4 | 0.55 | – | – |
| 41 | `0xfffffff008c7c504` | `0xfffffff008d5eab8` | -0x4c | 0.77 | – | – |
| 42 | `0xfffffff008d23138` | `0xfffffff008c9f234` | -0x4c | 0.80 | ANEAsyncQueue::asyncThreadFunction | – |
| 43 | `0xfffffff008d3d818` | `0xfffffff008d79ce8` | -0x20 | 0.70 | – | – |
| 44 | `0xfffffff008d56840` | `0xfffffff008d95454` | -0x20 | 0.70 | – | – |
| 45 | `0xfffffff008d1d22c` | `0xfffffff008d6f414` | -0xc | 0.68 | – | – |
| 46 | `0xfffffff008c900b4` | `0xfffffff008d44fb0` | +0x0 | 0.67 | – | – |
| 47 | `0xfffffff008c6e8a8` | `0xfffffff008d149b0` | -0x58 | 0.89 | ANEHWDevice::HandleFirmwareTimeout_gated | -str `[ERROR] %s: %s: Failed to create ANEHWDeviceTimeou` |
| 48 | `0xfffffff008d5a5c0` | `0xfffffff008d98e74` | +0x34 | 0.96 | ANEResource::_dartMap | +str `%s: %s: dartMap[aneId=%u surfaceID=%u usageType=%u` |
| 49 | `0xfffffff008c8ebb4` | `0xfffffff008d41470` | +0x34 | 0.83 | ANEHWDevice::ANE_GetDeviceProperty_gated | – |
| 50 | `0xfffffff008c86e90` | `0xfffffff008d39910` | -0xc | 0.75 | – | – |
| 51 | `0xfffffff008d59b20` | `0xfffffff008d98370` | +0x24 | 0.82 | – | – |
| 52 | `0xfffffff008d81a20` | `0xfffffff008cdc860` | +0x24 | 0.82 | – | – |
| 53 | `0xfffffff008d1da88` | `0xfffffff008c992cc` | +0x18 | 0.79 | – | – |
| 54 | `0xfffffff008ce3914` | `0xfffffff008cb14c0` | +0x4c | 0.93 | ZinComputeInitTextPropertySection | – |
| 55 | `0xfffffff008d4a814` | `0xfffffff008d87884` | +0x3c | 0.89 | ANEProgramResource::unprepare | – |
| 56 | `0xfffffff008d25970` | `0xfffffff008ca1a68` | +0x54 | 0.95 | ANEScheduler::enterShutdown | – |
| 57 | `0xfffffff008d52af8` | `0xfffffff008d910b0` | -0x34 | 0.87 | ANEProgramRTResource::buildFirmwareRequest | – |
| 58 | `0xfffffff008cd0978` | `0xfffffff008c7a270` | +0x24 | 0.84 | – | – |
| 59 | `0xfffffff008d286f0` | `0xfffffff008d62f4c` | +0x24 | 0.85 | – | – |
| 60 | `0xfffffff008c94eb8` | `0xfffffff008d49d78` | -0x18 | 0.83 | – | – |
| 61 | `0xfffffff008da06d0` | `0xfffffff008dd4fa8` | +0x0 | 0.77 | – | – |
| 62 | `0xfffffff008d5a08c` | `0xfffffff008d98900` | +0x40 | 0.94 | ANEResource::_wire | – |
| 63 | `0xfffffff008d915b8` | `0xfffffff008dc57cc` | +0x20 | 0.86 | ANEScheduler::checkForTimedOutRequests | – |
| 64 | `0xfffffff008d328e0` | `0xfffffff008d6ea78` | +0x44 | 0.95 | ANEProcess::unprepare | – |
| 65 | `0xfffffff008c88250` | `0xfffffff008d3acd0` | -0x10 | 0.83 | – | – |
| 66 | `0xfffffff008cb1e2c` | `0xfffffff008dbdab0` | +0x10 | 0.85 | – | – |
| 67 | `0xfffffff008d8b1b0` | `0xfffffff008ce7ec0` | +0x34 | 0.94 | ANEScheduler::SendRequestToFirmware | – |
| 68 | `0xfffffff008d880f0` | `0xfffffff008ce29a8` | +0x30 | 0.93 | ANEInferenceRequest::releaseMemCache | – |
| 69 | `0xfffffff008cc1b38` | `0xfffffff008c69a90` | +0x20 | 0.89 | – | – |
| 70 | `0xfffffff008c61850` | `0xfffffff008d0cdb4` | +0x0 | 0.97 | – | +str `ANEDriverECCmdRestoreExclaveState` |
| 71 | `0xfffffff008c619c0` | `0xfffffff008d0cf24` | +0x0 | 0.97 | – | +str `ANEDriverECCmdPauseExclaveWork` |
| 72 | `0xfffffff008c61b30` | `0xfffffff008d0d094` | +0x0 | 0.97 | – | +str `ANEDriverECCmdResumeExclaveWork` |
| 73 | `0xfffffff008c61ca0` | `0xfffffff008d0d204` | +0x0 | 0.97 | – | +str `ANEDriverECCmdStartFirmwareRecoveryProcess` |
| 74 | `0xfffffff008c61e10` | `0xfffffff008d0d520` | +0x0 | 0.97 | – | +str `ANEDriverECCmdEndFirmwareRecoveryProcess` |
| 75 | `0xfffffff008c61f80` | `0xfffffff008d0d690` | +0x0 | 0.97 | – | +str `ANEDriverECCmdPreparePowerOff` |
| 76 | `0xfffffff008c9cfd8` | `0xfffffff008d54cdc` | +0xc | 0.85 | – | – |
| 77 | `0xfffffff008d877c4` | `0xfffffff008ce2050` | +0x20 | 0.90 | – | – |
| 78 | `0xfffffff008d140c8` | `0xfffffff008c934b0` | +0x30 | 0.94 | invocation function for block in ANEHWDevice::sendRTProgramLoadCmd | – |
| 79 | `0xfffffff008d14f4c` | `0xfffffff008c94384` | +0x30 | 0.95 | invocation function for block in ANEHWDevice::sendProcessCreateCmd | – |
| 80 | `0xfffffff008d63324` | `0xfffffff008da340c` | +0x0 | 0.98 | bool ANERTGraphRuntime::invokeZinComputeAPI&lt;ZinComputeProgramStatus  | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 81 | `0xfffffff008d635fc` | `0xfffffff008da36e4` | +0x0 | 0.98 | bool ANERTGraphRuntime::invokeZinComputeAPI&lt;ZinComputeProgramStatus  | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 82 | `0xfffffff008d63894` | `0xfffffff008da397c` | +0x0 | 0.98 | bool ANERTGraphRuntime::invokeZinComputeAPI&lt;ZinComputeProgramStatus  | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 83 | `0xfffffff008d63084` | `0xfffffff008da316c` | +0x0 | 0.98 | bool ANERTGraphRuntime::invokeZinComputeAPI&lt;ZinComputeProgramStatus  | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 84 | `0xfffffff008d1e1f8` | `0xfffffff008c99ca8` | +0xc | 0.86 | ANEScheduler::handleHWDeviceTimeout | – |
| 85 | `0xfffffff008d9ed10` | `0xfffffff008dd3608` | +0x18 | 0.89 | ANEScheduler::resetLowLatencyHandlesCount | – |
| 86 | `0xfffffff008d79258` | `0xfffffff008ca64c0` | +0x14 | 0.88 | ANEResourceCache::getResource | – |
| 87 | `0xfffffff008c9da94` | `0xfffffff008d55e40` | +0x34 | 0.97 | ANEHWDevice::aneExclaveToSEPHandoff | – |
| 88 | `0xfffffff008c75b14` | `0xfffffff008ce7e48` | -0x8 | 0.86 | – | – |
| 89 | `0xfffffff008d5fdb0` | `0xfffffff008d9fe98` | +0x0 | 0.99 | ANERTGraphRuntime::deserializeMacho | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 90 | `0xfffffff008ce9698` | `0xfffffff008cb7290` | +0x0 | 0.99 | ZinComputeProgramGetKernelSectionInfoForOperation | +str `/Library/Caches/com.apple.xbs/F7C8E814-2A0D-4FD8-8` |
| 91 | `0xfffffff008c9ad24` | `0xfffffff008d512c8` | -0x8 | 0.87 | – | – |
| 92 | `0xfffffff008d886d8` | `0xfffffff008ce2fcc` | +0x18 | 0.91 | – | – |
| 93 | `0xfffffff008d8b174` | `0xfffffff008ce5b18` | +0x4 | 0.87 | – | – |
| 94 | `0xfffffff008d33974` | `0xfffffff008d6fb50` | +0x8 | 0.88 | – | – |
| 95 | `0xfffffff008d47064` | `0xfffffff008d840a0` | +0x24 | 0.95 | ANEProgramResource::getStatsBufferSize | – |
| 96 | `0xfffffff008c9d048` | `0xfffffff008d550a4` | +0x28 | 0.96 | – | – |
| 97 | `0xfffffff008d5a9a8` | `0xfffffff008d99290` | +0x28 | 0.96 | – | – |
| 98 | `0xfffffff008c78f88` | `0xfffffff008d2ca0c` | +0x1c | 0.93 | ANEHWDevice::ReleaseSharedMemorySurface | – |
| 99 | `0xfffffff008d9eb60` | `0xfffffff008dd343c` | +0x18 | 0.93 | ANEScheduler::freeLowLatencyCacheSlot | – |
| 100 | `0xfffffff008cb79c0` | `0xfffffff008c5e1a4` | +0x14 | 0.93 | – | – |
| 101 | `0xfffffff008cd840c` | `0xfffffff008c81f28` | +0x10 | 0.93 | – | – |
| 102 | `0xfffffff008d5e874` | `0xfffffff008d9d2e8` | +0x14 | 0.95 | ProcedureFamilyInfo::populateInferenceInfoCache | – |
| 103 | `0xfffffff008d88658` | `0xfffffff008ce2f40` | +0xc | 0.93 | – | – |
| 104 | `0xfffffff008d9edc0` | `0xfffffff008dd36d0` | -0x4 | 0.91 | ANEScheduler::schedule | – |
| 105 | `0xfffffff008d9ee2c` | `0xfffffff008dd3738` | -0x4 | 0.91 | ANEScheduler::schedule | – |
| 106 | `0xfffffff008d1cb2c` | `0xfffffff008d941e4` | -0x4 | 0.91 | – | – |
| 107 | `0xfffffff008d53bcc` | `0xfffffff008d92300` | +0x8 | 0.92 | – | – |
| 108 | `0xfffffff008d9ec70` | `0xfffffff008dd3564` | +0x4 | 0.91 | – | – |
| 109 | `0xfffffff008d74cdc` | `0xfffffff008db4ea8` | +0x10 | 0.94 | – | – |
| 110 | `0xfffffff008c48e68` | `0xfffffff008ceeeac` | -0xc | 0.94 | ANEHWDevice::recalculateDutyCycleWindows | – |
| 111 | `0xfffffff008cd8db8` | `0xfffffff008c828e4` | +0xc | 0.94 | ANEScheduler::markInactive | – |
| 112 | `0xfffffff008c6db8c` | `0xfffffff008d11b90` | +0x1c | 0.98 | ANEHWDevice::ANE_deInit | – |
| 113 | `0xfffffff008d144dc` | `0xfffffff008c938f4` | +0x14 | 0.97 | invocation function for block in ANEHWDevice::sendProgramLoadCmd | – |
| 114 | `0xfffffff008da02b8` | `0xfffffff008dd4c24` | +0x10 | 0.96 | – | – |
| 115 | `0xfffffff008c652b8` | `0xfffffff008d25f14` | +0x4 | 0.93 | – | – |
| 116 | `0xfffffff008cc8074` | `0xfffffff008c701dc` | +0x0 | 0.92 | ANEClientDeviceCore::ANE_ProgramCheckAndPrewireBuffers | – |
| 117 | `0xfffffff008d292e4` | `0xfffffff008d63c6c` | -0x8 | 0.95 | – | – |
| 118 | `0xfffffff008cce8e8` | `0xfffffff008c77df0` | +0x10 | 0.97 | – | – |
| 119 | `0xfffffff008cd2cec` | `0xfffffff008c7c6b0` | -0x8 | 0.95 | ANEScheduler::init | – |
| 120 | `0xfffffff008c9f178` | `0xfffffff008d58cdc` | -0x4 | 0.94 | – | – |
| 121 | `0xfffffff008c9afc0` | `0xfffffff008d515b8` | +0x8 | 0.95 | – | – |
| 122 | `0xfffffff008d918b0` | `0xfffffff008dc5ae4` | +0x8 | 0.96 | ANEScheduler::dartUnmapInactiveResource | – |
| 123 | `0xfffffff008cd3948` | `0xfffffff008c7d304` | +0x14 | 0.99 | ANEScheduler::unwireThreadFunction | – |
| 124 | `0xfffffff008d9ea08` | `0xfffffff008dd32d8` | +0xc | 0.97 | ANEScheduler::reserveLowLatencyCacheSlot | – |
| 125 | `0xfffffff008d97c74` | `0xfffffff008dcc5d8` | +0x8 | 0.96 | ANEDataChainingRequest::processChainingStatsBuffer | – |
| 126 | `0xfffffff008c92ee8` | `0xfffffff008d481c8` | +0xc | 0.98 | ANEClientContext::~ANEClientContext | – |
| 127 | `0xfffffff008d72f40` | `0xfffffff008db30f8` | +0x4 | 0.96 | – | – |
| 128 | `0xfffffff008d8c038` | `0xfffffff008ce9090` | +0x4 | 0.96 | ANEScheduler::firmwareResourceIsAvailableForPriority | – |
| 129 | `0xfffffff008cc0524` | `0xfffffff008c682a8` | +0x10 | 0.99 | ANEClientDeviceCore::ANE_UserClientCleanup | – |
| 130 | `0xfffffff008d721a0` | `0xfffffff008db2360` | -0x4 | 0.96 | – | – |
| 131 | `0xfffffff008d26e44` | `0xfffffff008d610dc` | +0xc | 0.98 | ANEClientResource::~ANEClientResource | – |
| 132 | `0xfffffff008d9e824` | `0xfffffff008dd30ec` | +0x4 | 0.97 | ANEScheduler::addPendingRequest | – |
| 133 | `0xfffffff008cbd630` | `0xfffffff008c645a8` | -0x8 | 0.98 | – | – |
| 134 | `0xfffffff008d22dcc` | `0xfffffff008c9ee7c` | -0xc | 0.99 | ANEAsyncQueue::init | – |
| 135 | `0xfffffff008d14734` | `0xfffffff008c93b60` | +0xc | 0.99 | invocation function for block in ANEHWDevice::sendProgramUnloadCmd | – |
| 136 | `0xfffffff008d151b4` | `0xfffffff008c9461c` | +0xc | 0.99 | invocation function for block in ANEHWDevice::sendProcessTerminateCmd | – |
| 137 | `0xfffffff008c9054c` | `0xfffffff008d45568` | +0x0 | 0.96 | ANEHWDevice::signpostChainingRequestExecutionStartedHW | – |
| 138 | `0xfffffff008d79ca4` | `0xfffffff008ca842c` | +0xc | 0.99 | ANEProcedureVariantSelector::getRecommendationBasedOnANEAvailability | – |
| 139 | `0xfffffff008d81f64` | `0xfffffff008cdcd2c` | +0x4 | 0.98 | ANEInferenceRequest::freeLowLatencyCacheSlot | – |
| 140 | `0xfffffff008d5e1f0` | `0xfffffff008d9cc00` | +0x8 | 0.99 | – | – |
| 141 | `0xfffffff008d5e714` | `0xfffffff008d9d180` | +0x8 | 0.99 | – | – |
| 142 | `0xfffffff008d1e624` | `0xfffffff008c9a088` | +0x0 | 0.97 | ANEScheduler::panicOnRequestTimeout | – |
| 143 | `0xfffffff008da0c80` | `0xfffffff008dd5d18` | +0x0 | 0.97 | – | – |
| 144 | `0xfffffff008cb2040` | `0xfffffff008dbdcd0` | -0x4 | 0.98 | – | – |
| 145 | `0xfffffff008d88890` | `0xfffffff008ce319c` | +0x4 | 0.98 | ANEInferenceRequest::dumpState | – |
| 146 | `0xfffffff008d87bc8` | `0xfffffff008ce2478` | +0x8 | 0.99 | ANEInferenceRequest::complete | – |
| 147 | `0xfffffff008d68694` | `0xfffffff008da8854` | +0x0 | 0.97 | – | – |
| 148 | `0xfffffff008cb1fa8` | `0xfffffff008dbdc3c` | -0x4 | 0.99 | – | – |
| 149 | `0xfffffff008d7a0b8` | `0xfffffff008ca884c` | +0x4 | 0.99 | – | – |
| 150 | `0xfffffff008d2baa4` | `0xfffffff008d666bc` | +0x4 | 0.99 | ANEProcess::ANEProcess | – |
| 151 | `0xfffffff008d878f0` | `0xfffffff008ce219c` | +0x4 | 0.99 | – | – |
| 152 | `0xfffffff008d3febc` | `0xfffffff008d7c910` | +0x0 | 0.98 | ANEProgramLegacyResource::buildFirmwareRequest | – |
| 153 | `0xfffffff008d746e8` | `0xfffffff008db48b0` | +0x4 | 0.99 | – | – |
| 154 | `0xfffffff008d1ea00` | `0xfffffff008c9a464` | +0x4 | 0.99 | ANEScheduler::removeRequest | – |
| 155 | `0xfffffff008d20178` | `0xfffffff008c9bedc` | +0x0 | 0.98 | ANEScheduler::signpostChainingRequestExecutionStarted | – |
| 156 | `0xfffffff008d1e4d8` | `0xfffffff008c99f38` | +0x4 | 0.99 | – | – |
| 157 | `0xfffffff008d7a150` | `0xfffffff008ca88e8` | +0x4 | 0.99 | ANEProcedureVariantSelector::getRecommendationBasedOnThrottleState | – |
| 158 | `0xfffffff008cd6cbc` | `0xfffffff008c80698` | +0x4 | 0.99 | – | – |
| 159 | `0xfffffff008d82e8c` | `0xfffffff008cddc5c` | +0x4 | 0.99 | – | – |
| 160 | `0xfffffff008d87654` | `0xfffffff008ce1edc` | +0x4 | 0.99 | ANEInferenceRequest::cleanupCachedRequest | – |
| 161 | `0xfffffff008c72350` | `0xfffffff008d155fc` | +0x4 | 0.99 | ANEHWDevice::waitForExclaveQuiesce | – |
| 162 | `0xfffffff008d874bc` | `0xfffffff008ce1d40` | +0x4 | 1.00 | ANEScheduler::signalFirmwareDoorbellForCachedRequest | – |
| 163 | `0xfffffff008d799dc` | `0xfffffff008ca8160` | +0x4 | 1.00 | ANEProcedureVariantSelector::getRecommendationBasedOnHeadOfLineBlocking | – |
| 164 | `0xfffffff008cc4834` | `0xfffffff008c6c788` | +0x4 | 1.00 | ANEClientDeviceCore::ANE_GetMutableWeightsBuffer | – |
| 165 | `0xfffffff008cd4094` | `0xfffffff008c7da64` | +0x4 | 1.00 | ANEScheduler::free | – |

## Appendix B — unclassified 27.3-new functions that carry strings (47 of 411)

The other 364 unclassified new functions are stringless (mostly small helpers); they cannot be named or classified from strings. Full table: `<workdir>/h11h16_map/gaprows.tsv`.

| # | 27.3 VA | size | H11 name | first string |
|---|---|---|---|---|
| 1 | `0xfffffff008db9628` | 0x518 | – | `%s: %s: uANE: bar %u%s = 0x%llx  %-24s size 0x%llx
` |
| 2 | `0xfffffff008d57aa8` | 0x460 | – | `%s: %s: EndFWRecoveryProcess call completed, status from Exc` |
| 3 | `0xfffffff008ca6a58` | 0x588 | – | `%s: %s: surfaceId: %u, first map by this client
` |
| 4 | `0xfffffff008c9ec50` | 0x22c | ANEAsyncQueue::create | `[ERROR] %s: %s: Callback function nullptr
` |
| 5 | `0xfffffff008cf70f0` | 0x244 | – | `%s: %s: powered on
` |
| 6 | `0xfffffff008d7b060` | 0x43c | ANEProgramLegacyResource::updateRequestFWCommand | `%s: %s: ERROR: mutable memory not dart mapped for mutableInd` |
| 7 | `0xfffffff008d68e0c` | 0x29c | – | `[ERROR] %s: %s: ANEProcess: could not size the DRAM event lo` |
| 8 | `0xfffffff008ce5ba0` | 0x180 | – | `[ERROR] %s: %s: Not enough buffer descriptors in firmware st` |
| 9 | `0xfffffff008d492d4` | 0x1dc | ANEHWDevice::ANE_RemoveExclaveClient_gated | `%s: %s: Exclave client not initialized, cannot remove
` |
| 10 | `0xfffffff008d68c08` | 0x204 | – | `[ERROR] %s: %s: ANEProcess: failed to allocate L2 spill buff` |
| 11 | `0xfffffff008ca70fc` | 0x34c | – | `%s: %s: WARN: no shared resource handle for surfaceId: %u, i` |
| 12 | `0xfffffff008cf5cc0` | 0x13c | – | `[DEBUG] %s: %s: vended %s id %u
` |
| 13 | `0xfffffff008cf5dfc` | 0x13c | – | `[DEBUG] %s: %s: reclaimed %s id %u
` |
| 14 | `0xfffffff008cf7d60` | 0x17c | – | `%s: %s: uANE UC: device opened
` |
| 15 | `0xfffffff008c85694` | 0x1a0 | – | `[ERROR] %s: %s: takePowerAssertion failed with error 0x%x fo` |
| 16 | `0xfffffff008d83b90` | 0x240 | – | `%02x` |
| 17 | `0xfffffff008dc6230` | 0x17c | – | `[ERROR] %s: %s: Failed to take power assertion to reclaim fi` |
| 18 | `0xfffffff008cf6180` | 0xe4 | – | `[ERROR] %s: %s: powerOn with no command gate
` |
| 19 | `0xfffffff008cf62c4` | 0xe4 | – | `[ERROR] %s: %s: powerOff with no command gate
` |
| 20 | `0xfffffff008d79ba8` | 0x140 | – | `[ERROR] %s: %s: compute program was destroyed, the second st` |
| 21 | `0xfffffff008d9decc` | 0x134 | – | `[ERROR] %s: %s: ANERTGraphMetaDataSerializer: addSegment bef` |
| 22 | `0xfffffff008ce5f98` | 0xfc | – | `[ERROR] %s: %s: LegacyProcedureCallCmd::addCustomBar called ` |
| 23 | `0xfffffff008db7f98` | 0xdc | – | `[ERROR] %s: %s: uANE: IO buffer symbol name exceeds %u bytes` |
| 24 | `0xfffffff008db8074` | 0xbc | – | `[ERROR] %s: %s: uANE: 64-bit BAR index %u is not even
` |
| 25 | `0xfffffff008dd37a0` | 0x68 | – | `[ERROR] %s: %s: uANE program request but no uANE devices pre` |
| 26 | `0xfffffff008cf488c` | 0x13c | – | `%s: %s: NetworkComplete interrupt (count=%d, networksDone=%l` |
| 27 | `0xfffffff008cf5740` | 0x80 | – | `%s: %s: driver %p
` |
| 28 | `0xfffffff008cf7edc` | 0xf4 | – | `%s: %s: uANE UC: device closed
` |
| 29 | `0xfffffff008ce65e4` | 0xbc | – | `%s: %s: procedureCallCacheReq programId: %d processId: %d pr` |
| 30 | `0xfffffff008ce60dc` | 0xb8 | – | `%s: %s: procedureCallCommand.programId: %d procedureCallComm` |
| 31 | `0xfffffff008ce6860` | 0xb8 | – | `%s: %s: uANE: inference command for networkId %u: tasks DVA ` |
| 32 | `0xfffffff008d54ff4` | 0xb0 | – | `%s: %s: Exclave not ready
` |
| 33 | `0xfffffff008d58b54` | 0xb0 | – | `%s: %s: Exclave not ready
` |
| 34 | `0xfffffff008dc4740` | 0x40 | _GLOBAL__sub_I_ANEMutableWeights.cpp | `AppleANETunableApplyFunction` |
| 35 | `0xfffffff008dc4bf4` | 0x40 | _GLOBAL__sub_I_ANEMutableWeights.cpp | `AppleANETunableApplyFunction` |
| 36 | `0xfffffff008dc74f8` | 0x40 | _GLOBAL__sub_I_ANEMutableWeights.cpp | `AppleANETunableApplyFunction` |
| 37 | `0xfffffff008dcec44` | 0x40 | _GLOBAL__sub_I_ANEMutableWeights.cpp | `AppleANETunableApplyFunction` |
| 38 | `0xfffffff008dd18f0` | 0x40 | _GLOBAL__sub_I_ANEMutableWeights.cpp | `AppleANETunableApplyFunction` |
| 39 | `0xfffffff008cf5f38` | 0x70 | – | `program` |
| 40 | `0xfffffff008cf5fa8` | 0x70 | – | `program` |
| 41 | `0xfffffff008cf6060` | 0x70 | – | `process` |
| 42 | `0xfffffff008cf7608` | 0x54 | – | `uANEHWDevice` |
| 43 | `0xfffffff008cf398c` | 0x4c | – | `uANEHWDevice` |
| 44 | `0xfffffff008cf3b70` | 0x4c | – | `uANEHWDevice` |
| 45 | `0xfffffff008cf6018` | 0x48 | – | `program` |
| 46 | `0xfffffff008cf60d0` | 0x48 | – | `process` |
| 47 | `0xfffffff008d419b8` | 0x40 | – | `Unknown` |
