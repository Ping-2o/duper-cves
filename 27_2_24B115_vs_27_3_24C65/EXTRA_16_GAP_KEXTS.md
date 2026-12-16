# GAP_KEXTS.md — gap audit of the ANE CStrings diff, iOS 27.2 (24B115) → 27.3 (24C65)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent (SubQ), no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA, string,
> verbatim pseudocode). Re-verify before trusting. Nothing here is a weapon.
>
> Scope: independent audit of `com.apple.driver.AppleH16ANEInterface` CStrings against the
> existing 01-folder deliverables, looking for validation strings the earlier sweep did not
> account for. Companion to `01_apple_neural_engine/FINDINGS.md`.

## 0. Sources and binaries

- Diff: `https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17%2C5/KEXTS/com.apple.driver.AppleH16ANEInterface.md`
  (fetched verbatim; 981 lines).
- Deliverables cross-checked: all 11 `.md` files in
  `<repo>/analysis/fixdiff_27_2_vs_27_3/01_apple_neural_engine/`.
- Binaries (carved from the kernelcaches, decompressed Mach-O):

| side | artifact | binary_id |
|---|---|---|
| 27.0 (cross-check) | `<workdir>/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f…d17d27b` |
| 27.2 | `<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `<workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |

- Tools: zword MCP (`find_string`, `xrefs`, `callers`, `decompile`) for the 27.3/27.2 binaries,
  and the `zword diff … --view pair` CLI for the MATCHED/ADDED classification. `strings`-style
  presence checks were done with `find_string` (not the shell), so every "absent" is a tool result.

## 1. Method

1. Parsed the `.md` into two sets: **796 added** and **139 removed** CStrings (the file's
   `CStrings:` section; `+ "…"` / `- "…"` lines).
2. Classified every string with a deterministic rule: `log` (contains `%`), `symbol` (identifier
   or C++ name), `data-blob` (long digit string), `type-enc` (ObjC block/type encoding), `literal`.
3. Flagged "validation-like" with a broad keyword set (bound, size, range, overflow, underflow,
   invalid, exceed, too large/small/many, out of range, mismatch, outside, unexpected, failed,
   error, unsupported, reject, empty, nullptr, greater than, …).
4. Textually matched each validation-like string against the 01-folder corpus (exact tail, then
   distinctive-word coverage) to get an **accounted / unaccounted** split.
5. For every unaccounted family, `find_string` in 27.3 → referencing function(s), then
   `zword diff … --view pair --function <VA> --side new` for MATCHED vs ADDED. For MATCHED
   functions, decompile both sides and read the added compares.
6. Cross-check in 27.0 (`find_string`) for any check that might have existed before 27.2.

The word-coverage step is deliberately **soft**: it can mark a string "accounted" because the
docs discuss the same words in another context. Every family that looked security-relevant was
therefore re-checked by hand (that is how `structureOutputSize` was recovered: its keyword
"smaller than" is not in the earlier sweep's keyword list, so the old sweep never saw it).

## 2. Classification of the diff

Header delta: version `10.102.4.0.0` → `10.205.3.0.0`, functions 5100 → 5337,
`__TEXT_EXEC.__text` 0x15bb54 → 0x17939c, CStrings 5458 → 6115 (net +657; 796 added, 139 removed).

| class | added | removed |
|---|---|---|
| log / format strings | 545 | 87 |
| symbols and C++ names | 210 | 36 |
| data blobs (digit strings) | 20 | 15 |
| type encodings (ObjC blocks) | 6 | 1 |
| literals / state names | 15 | 0 |
| **total** | **796** | **139** |

Validation-like added strings: **306** by the broad keyword set. Textually accounted in the
deliverables: 143 (6 exact, 105 all-words, 32 soft). **163 were not textually matched**; after
manual reclassification (a doc may cite a symbol but not the string, e.g. `liveInParam`), they
group into the families in §3.

Note on the removed set: it is dominated by log rewording (`ProcStart`/`ProcEnd`/`ProcFail`
event logs replaced by `Started`/`Finished`/`QueuedToHardware`, `%llums` → `%ums`,
`updateXnuContent` → `updateXnuContentWithFlags`, `ANEFirmwareManager.cpp` → `ANEFirmwareBoot.cpp`,
32-bit → 64-bit timestamp formats) and by message-class removals (`ANEPoolRefillMsg`,
`ANEDebugEventMsg`, `ANEFwToFwSignalMsg`, …). No removed string is a bounds message that the 27.3
side lacks in equivalent form.

## 3. The unaccounted families and their verdicts

Legend for "pair": **MATCHED** = `zword diff --view pair` returns a 27.2 counterpart;
**ADDED** = no counterpart (new function in 27.3). ADDED is a structural fact, not proof of new
functionality (§4.5 discusses where that distinction matters).

| # | family | 27.3 functions | pair | verdict |
|---|---|---|---|---|
| G1 | `structureOutputSize < ANEMemoryMapParams` | `0xfffffff008d251c0` | **MATCHED** (`0xfffffff008cb127c`, sim 781) | **OOB read + unvalidated store pointer (SHAPE)** — real 27.3 fix, absent in 27.0 and 27.2 |
| G2 | ANERTGraphMetaDataSerializer | `0xfffffff008d9dc28`, `…dd7c`, `…decc`, `…e050`, `…e37c`, `…e69c`, `…e860` | ADDED | feature: defensive checks inside new serializer code |
| G3 | uANE program-info parser | 13 functions (`0xfffffff008db5f48`, `…db7a40`, `…db7f98`, `…db8074`, `…db8334`, `…db864c`, `…db8b48`, `…db8ec0`, `…db9384`, `…db9628`, `0xfffffff008ce66fc`, `…ce6860`, `0xfffffff008c9b2bc`) | ADDED | feature/new subsystem: **zero `uANE` strings exist in 27.2**; input-validation hardening of a new parser |
| G4 | checked arithmetic helpers | `0xfffffff008ccc564`, `…ccc8ac`, `…ccc9c0`, `…cccad4` | ADDED | new checked-arithmetic utilities (hardening infrastructure) |
| G5 | ANEDevice / DART / enqueue cluster | `0xfffffff008cf3c90`, `…cf49c8`, `…cf4cf4`, `…cf57cc`, `…cf5bd8`, `…cf68f0`, `…cf6d38` | ADDED | rewrite of a pre-existing subsystem (DART existed in 27.2); new argument/alignment/size checks, old-side missing check **not proven** |
| G6 | machoDirectIOBuffer lifecycle | `0xfffffff008d86f88` (ADDED), `0xfffffff008d91b2c` (ADDED), `0xfffffff008d87490` (MATCHED ← `0xfffffff008d4a560`, sim 621) | mixed | lifecycle refactor with null/pointer-auth checks; not a bounds gate |
| G7 | `DartUnmap … dartMapCount is 0` | `0xfffffff008d85d28` | MATCHED (`0xfffffff008d48cc8`, sim 1000 exact) | **not a change**: identical string already in 27.2 (`0xfffffff00748ccbd`), only its address moved |
| G8 | `ZinComputeProgramGetProcedureEvents failed … Not retyping` | `0xfffffff008d72ed0` | ADDED | RTGraph / DRAM-event-log retype feature |
| G9 | liveInParam sink validation | `0xfffffff008d7e964` | ADDED | **already covered** by `LIVEINPARAM_FAMILY.md` §2.4 — reclassified as accounted, no new work |

## 4. Deep dives

### 4.1 G1 — `structureOutputSize` check is a new bound in a MATCHED function (the one real gap)

Both-side receipt, from `zword diff` (pair `0xfffffff008cb127c` → `0xfffffff008d251c0`,
basis `structure`, similarity 781, changes `instructions, constants, strings, size`) and the
decompilations of both functions:

27.2 (`0xfffffff008cb127c`):
```c
uint64_t *v7 = x2->field_30;
if (v7 != 0) {
    bool v8 = *(uint64_t *)(x2->field_20) != 0;
    v9 = sub_fffffff008cac794(v1, v7, v8);
    if (v8 ? (uint32_t)v9 != 0 : 1) return v9;
    *(uint64_t *)(x2->field_48) = v7[0x103];   // store through a struct field
    return 0;
}
// else: log and return 0xe00002c2
```

27.3 (`0xfffffff008d251c0`):
```c
uint32_t v10 = x2->field_60;                    // structureOutputSize
if (v10 > 0xc27) {                              // ★ NEW: must be >= 0xc28
    sub_fffffff008dd6edc(x2->field_58, x2->field_30, 0xc28);
    uint64_t *v11 = x2->field_58;
    bool v12 = *(uint64_t *)(x2->field_20) != 0;
    v13 = sub_fffffff008d206f4(v1, v11, v12);
    if (v12 ? (uint32_t)v13 != 0 : 1) return v13;
    *(uint64_t *)(x2->field_48) = v11[0x183];   // same store, now after the size gate
    return 0;
}
// else: log "[ERROR] %s: %s: ERROR: structureOutputSize %u is smaller than ANEMemoryMapParams"
//       and return 0xe00002c2
```

String presence (`find_string`):
- `structureOutputSize` = **ABSENT** in 27.0 (`ANE_24A435`) and in 27.2 (`ANE_24B115`);
  present once in 27.3 (`0xfffffff007487e20`, referenced form `0xfffffff008d253d4`).
- `ANEMemoryMapParams` is likewise 27.3-only.

What the check does: the parameter block `x2` is read at `+0x20`, `+0x30`, `+0x48` and `+0x58`
and its declared output size lives at `+0x60`. `0xc28` (3112) is the size the callee expects
(the name in the message is `ANEMemoryMapParams`). In 27.2 nothing compares the declared size
before those fields are dereferenced; in 27.3 a too-small size is refused with
`kIOReturnBadArgument` (`0xe00002c2`).

Why this is the interesting one: `x2->field_48` is itself read from the block and used as a
**store pointer** (`*(field_48) = …`), and `x2->field_58` is passed as a buffer pointer to the
map helper. If the block is smaller than 0x60 bytes, 27.2 both (a) reads past the end of the
kernel buffer (OOB read) and (b) writes through a value that came from that OOB region
(SHAPE: OOB / attacker-influenced kernel write). The new gate removes both reads.

Verdict: **OOB read (PROVEN shape) + unvalidated store pointer (SHAPE)**. Not map-only (the
gate guards real pointer uses, not just a mapping), not feature (it is a MATCHED function with
one added compare). CVE fit: **CVE-2026-113923** ("corrupt kernel memory") by shape; attribution
not proven.

Reachability caveat (honest): the function logs `ANE_MemoryMapRequest`; `memoryMapRequest` is
selector 7 of external-method dispatch table B in `ANE_TRIGGER_PATH.md`. That doc's current
receipts put table B on the debug client class, which is entitlement-gated on device
(`com.apple.ane.iokit-user-access`), while the type-1 ANE client (table A) is app-obtainable.
Whether the IOUserClient dispatch entry already enforced a minimum structure-out size was
**not** proven in this session (no dispatch-table receipt); the check's absence in 27.0/27.2 and
presence in 27.3 is the receipt that the driver code itself did not rely on one.

### 4.2 G2 — ANERTGraphMetaDataSerializer (ADDED, feature)

Twelve new error strings in seven ADDED functions, e.g.
`buffer too small (%u < %u)`, `metadata exceeds the uint32 wire size`,
`bind into an invalid blob`, `bindBarSlotIdentities into an invalid runtime context`,
`no procedure %u to bind`, `no section with usageType=0x%x to bind`,
`addBarSlot before beginVariant`, `beginVariant before beginProcedure`, `gather reported an
error, refusing to emit`.

`zword diff` returns **ADDED** for every one of `0xfffffff008d9dc28/dd7c/decc/e050/e37c/e69c/e860`.
`RTGraph` itself is not new (the removed side has `ANERTGraphRuntime.tpp`, the added side has
`ANERTGraphRuntime.hpp`), but the serializer class is a new 27.3 component: its checks are
state-machine ordering plus buffer-size consistency inside new code. There is no 27.2 function to
fix. Verdict: **feature, not a fix** (the size checks are good practice in new code).

### 4.3 G3 — uANE program-info parser (ADDED, new subsystem)

81 added `uANE: …` strings, referencing 13 functions, all **ADDED**. Decisive presence check:
`find_string` for `uANE` in 27.2 (`ANE_24B115`) returns **ABSENT**; 27.3 has the whole family.
So the uANE-named program-info parser, its BAR/section/IO-buffer model and its validation
(`IO buffer %s wants 0x%zx bytes but the bound resource is only 0x%llx`,
`SNE variable IO buffer %lld is only %llu bytes`, `procedureId %u out of range`,
`BAR %u is beyond the %u the uANE has`, `tensor stride %lld does not fit a uint32_t`, …) are new
code. The checks parse the app-supplied ANE Mach-O, so they are security-relevant, but there is no
27.2 uANE code they repair. Verdict: **feature/new subsystem, input-validation hardening**; no
old-side vulnerable receipt.

### 4.4 G4 — checked arithmetic helpers (ADDED)

`Multiplication overflow: 0x%llx * 0x%llx` → `0xfffffff008cccad4`; `Addition overflow` →
`0xfffffff008ccc8ac`; `Add immediate overflow: 0x%llx + %lld` → `0xfffffff008ccc564`;
`Subtraction underflow` → `0xfffffff008ccc9c0`. All four are **ADDED** functions. They are the
checked-arithmetic utilities the new/rewritten code calls (the liveInParam family uses its own
`computeLiveInParamDynamicOffset`). Verdict: **new hardening infrastructure**, not a matched fix.

### 4.5 G5 — ANEDevice / DART / enqueue cluster (ADDED structurally, subsystem pre-existed)

Functions `0xfffffff008cf3c90` (power/interrupt/PIO), `0xfffffff008cf49c8` (engine fault),
`0xfffffff008cf4cf4` (network-descriptor alloc/alignment), `0xfffffff008cf57cc` (DART map,
`genIOVMSegments`, `setMemoryDescriptor`), `0xfffffff008cf5bd8` (DART unmap),
`0xfffffff008cf68f0` (enqueue alignment/size), `0xfffffff008cf6d38` (report DVA alignment)
are all **ADDED** by the pair matcher.

This is the family where the "ADDED = feature code" shortcut in the earlier sweep is weakest:
`dartMapMemoryDescriptor` **exists in 27.2** (`ANE_24B115` function `0xfffffff008c59fc4`), so the
subsystem is not new; the 27.3 code is a rewrite the matcher could not pair. The added strings are
argument/alignment/size refusals (`enqueue bad alignment`, `enqueue size too large`,
`network descriptor DVA … is not 16-byte aligned`, `invalid DART page size`, `dartMapMemoryDescriptor
bad argument`, `dartUnmapMemoryDescriptor bad argument`). Because no pair exists, I cannot show an
old-side missing compare for each; the honest verdict is **rewrite with added hardening,
old-side exposure UNPROVEN** (not counted as a fix, not dismissed as feature).

### 4.6 G6–G8 — lifecycle / no-change / feature odds and ends

- `machoDirectIOBuffer` wire/unwire: `Failed to wire …` in ADDED `0xfffffff008d86f88` and
  `0xfffffff008d91b2c`; `Failed to unwire …` in MATCHED `0xfffffff008d87490` ← `0xfffffff008d4a560`
  (sim 621, changes `instructions, call_targets, strings, size`). The pair diff shows a linked-list
  walk rewritten with new fields (`field_e0`), null checks and PAC authentication. Lifecycle
  refactor, **not a bounds gate** on user data.
- `Program DartUnmap invoked while its dartMapCount is 0`: the identical string already exists in
  27.2 at `0xfffffff00748ccbd`; the pair is exact-code (sim 1000). **No change** (address churn).
- `ZinComputeProgramGetProcedureEvents failed … Not retyping` in ADDED `0xfffffff008d72ed0`:
  RTGraph/DRAM event-log retype feature, defensive error path.

### 4.7 G9 and the exclave/power rewrite

- liveInParam: the 27.3-only `liveInParam offset … is outside its buffer` is the sink validator
  `validateLiveInParamOffsets` (`0xfffffff008d7e964`) already fully analyzed in
  `LIVEINPARAM_FAMILY.md` §2.4 (offset `<` buffer size, new; 27.2 has no bound; OOB access SHAPE).
  Reclassified as **accounted**.
- Exclave/power strings (`Exclave poll timer`, `SEP owns the ANE`, `setPowerState upcall`,
  `ANE%u: %u coalesced SEP transitions`, …) belong to a rewrite of the pre-existing exclave power
  path (the removed side has the old variants). They are state-machine/robustness logs, not
  bounds checks on app data. Verdict: **feature/robustness rewrite**.

## 5. Coverage tally and verdict

| item | count |
|---|---|
| added CStrings classified | **796** |
| removed CStrings classified | **139** |
| validation-like (broad keyword set) | 306 |
| textually accounted in the 01-folder deliverables | 143 |
| not textually matched | 163 |
| of those, reclassified as already covered (G7, G9, exclave-wiring note) | 3 families |
| unaccounted families analyzed to function level | **9** (G1–G9) |
| MATCHED function with a genuinely new bounds gate | **1** (G1 `structureOutputSize`) |
| ADDED-function families with new validation | 5 (G2, G3, G4, G5, G6/G8) |
| OOB write proven | **0** |
| OOB read / write SHAPE | 1 (G1) |
| new CVE attribution proven | **0** |

**Verdict.** The earlier ANE analysis was not wrong on its headline families: tile/plane/surface
(F1), plane id (F2), liveInParam (F3, and now `LIVEINPARAM_FAMILY.md`), uANE (F6) and the
arithmetic helpers (F4) remain as described. The gap is **G1**: a MATCHED function,
`ANE_MemoryMapRequest` (`0xfffffff008d251c0` ← `0xfffffff008cb127c`), adds a
`structureOutputSize >= sizeof(ANEMemoryMapParams)` (`> 0xc27`) gate that is absent in 27.0 and
27.2, before it dereferences a block whose fields are used both as read sources and as a store
pointer. It was missed because the wrapper keyword list had "too small" but not "smaller than".
It is the strongest new CVE-2026-113923-shaped candidate found in this audit (OOB read proven by
shape; kernel write depends on the origin of the `+0x48` pointer).

Second-order gap: the sweep's treatment of structurally **ADDED** functions as "feature code" is
too coarse. For the uANE parser (G3) that shortcut is now provably right (no uANE strings in
27.2). For the ANEDevice/DART/enqueue cluster (G5) it is wrong in principle: the subsystem
pre-existed and was rewritten, so ADDED says nothing about whether the new checks close old
holes. Those remain **UNPROVEN**, not dismissed.

## 6. Limitations

- The function/reference indexes are `partial` (unreached executable bytes ~5.4 KB; indirect
  calls unresolved). "No reference" is not proof of absence; every "absent" above is a string
  presence check, which is exact for the CString table.
- The MATCHED/ADDED classification is the tool's structural matcher; large rewrites can be
  labelled ADDED even when functionality is old (G5), and the converse was not observed.
- G1's sink grade (OOB read vs write) depends on which structure `x2` is and on the dispatch
  entry's declared sizes; that dispatch-level receipt was not obtained.
- CVE mapping is by shape only. Apple's internal attribution is not visible in the binaries.

## 7. Reproduce

```sh
# diff source
curl -sSL https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17%2C5/KEXTS/com.apple.driver.AppleH16ANEInterface.md

# string -> function (zword MCP), 27.3
find_string <kext-27.3> 'structureOutputSize %u is smaller'
find_string <kext-27.2> 'structureOutputSize'          # absent
find_string <kext-27.0> 'structureOutputSize'          # absent
find_string <kext-27.2> 'uANE'                          # absent

# MATCHED / ADDED
zword diff <kext-27.2> <kext-27.3> --view pair --function 0xfffffff008d251c0 --side new --store <store>
zword diff <kext-27.2> <kext-27.3> --view pair --function 0xfffffff008d9e050 --side new --store <store>

# both sides of G1
decompile <kext-27.3> 0xfffffff008d251c0
decompile <kext-27.2> 0xfffffff008cb127c
```

---

## Appendix A - every added CString (796)

Columns: class, validation-like flag, textual accounting vs the 01 folder docs, string.
```
+000 [log]       offset=0x%llx map=%d dmaCmd=%d rtbuddy=%d fwMalloc=%d\n
+001 [log]    _numANEDeInits: %llu\n
+002 [log]    _numANEInitFailures: %llu\n
+003 [log]    _numANEResumes: %llu\n
+004 [log VAL]    _numANEResumesFailed: %llu\n
+005 [log]    _numANEStartFirmware: %llu\n
+006 [log VAL]    _numANESuspendsFailed: %llu\n
+007 [log]    _numANESuspendsSuccessful: %llu\n
+008 [log]    _numANETimeouts: %llu\n
+009 [log]    _numJetsamTriggeredANEColdStarts: %llu\n
+010 [log]   %4d: surface-id=0x%08X, task: %p, refCount=%d\n
+011 [literal]  (deferred)
+012 [log ACCT-words]  Max cache requests supported = %u\n
+013 [log ACCT-words]  Max number of processes supported = %u\n
+014 [log ACCT-words]  Max number of programs supported = %u\n
+015 [log ACCT-words]  Max number of requests per priority supported = %u\n
+016 [log ACCT-words]  Max number of requests per process supported = %u\n
+017 [log acct-soft]  Peak Number of outstanding commands with firmware = %u\n
+018 [log ACCT-words]  Processes resident in firmware = %u (reserve %u)\n
+019 [log ACCT-words]  Programs resident in firmware = %u (reserve %u)\n
+020 [log acct-soft]  Total Number of outstanding commands with driver = %zu\n
+021 [log acct-soft]  Total Number of outstanding commands with firmware = %u\n
+022 [log ACCT-words]  Total Number of pending requests with firmware = %u\n
+023 [log ACCT-words]  Total Number of processes = %u\n
+024 [log ACCT-words]  Total Number of programs = %zu\n
+025 [log ACCT-words]  Total number of pending requests with driver = %u\n
+026 [log]  clientName: %s Programs Open: %zu Wired-Memory: %llu B\n
+027 [log VAL]  clientName: %s identity: %s powerAssertions: %u\n
+028 [log]  fANEDynPowerGateHysteresisEnabled = %d\n
+029 [log]  fANEPowerManagementEnabled = %u\n
+030 [log]  fAneContextSwitchLatencyThreshold = 0x%x\n
+031 [log]  fDynamicPowerGatingActive = %d\n
+032 [log]  fEnforceModelSignatureChecks = %d\n
+033 [log]  fForceMapProgramBufferReadWrite = %d\n
+034 [log]  number of F2FCacheHandles open: %u\n
+035 [log]  number of WorkBegan: %u\n
+036 [log]  number of WorkEnded: %u\n
+037 [log VAL]  number of WorkSubmitFailed: %u\n
+038 [log]  number of WorkSubmitted: %u\n
+039 [log VAL] \"ANESharedResourceHandleTable: Failed to allocate lock\" @%s:%d
+040 [log VAL] %4d: surface-id=0x%08X, size=0x%016llx, dartMapBase=0x%016llx, usage='%c%c%c%c', refCnt: %d\n
+041 [log] %s: %s:       offset=0x%llx map=%d dmaCmd=%d rtbuddy=%d fwMalloc=%d\n
+042 [log] %s: %s:    _numANEDeInits: %llu\n
+043 [log] %s: %s:    _numANEInitFailures: %llu\n
+044 [log] %s: %s:    _numANEResumes: %llu\n
+045 [log VAL] %s: %s:    _numANEResumesFailed: %llu\n
+046 [log] %s: %s:    _numANEStartFirmware: %llu\n
+047 [log VAL] %s: %s:    _numANESuspendsFailed: %llu\n
+048 [log] %s: %s:    _numANESuspendsSuccessful: %llu\n
+049 [log] %s: %s:    _numANETimeouts: %llu\n
+050 [log] %s: %s:    _numJetsamTriggeredANEColdStarts: %llu\n
+051 [log ACCT-words] %s: %s:  Max cache requests supported = %u\n
+052 [log ACCT-words] %s: %s:  Max number of processes supported = %u\n
+053 [log ACCT-words] %s: %s:  Max number of programs supported = %u\n
+054 [log ACCT-words] %s: %s:  Max number of requests per priority supported = %u\n
+055 [log ACCT-words] %s: %s:  Max number of requests per process supported = %u\n
+056 [log acct-soft] %s: %s:  Peak Number of outstanding commands with firmware = %u\n
+057 [log ACCT-words] %s: %s:  Processes resident in firmware = %u (reserve %u)\n
+058 [log ACCT-words] %s: %s:  Programs resident in firmware = %u (reserve %u)\n
+059 [log acct-soft] %s: %s:  Total Number of outstanding commands with driver = %zu\n
+060 [log acct-soft] %s: %s:  Total Number of outstanding commands with firmware = %u\n
+061 [log ACCT-words] %s: %s:  Total Number of pending requests with firmware = %u\n
+062 [log ACCT-words] %s: %s:  Total Number of processes = %u\n
+063 [log ACCT-words] %s: %s:  Total Number of programs = %zu\n
+064 [log ACCT-words] %s: %s:  Total number of pending requests with driver = %u\n
+065 [log] %s: %s:  clientName: %s Programs Open: %zu Wired-Memory: %llu B\n
+066 [log VAL] %s: %s:  clientName: %s identity: %s powerAssertions: %u\n
+067 [log] %s: %s:  fANEDynPowerGateHysteresisEnabled = %d\n
+068 [log] %s: %s:  fANEPowerManagementEnabled = %u\n
+069 [log] %s: %s:  fAneContextSwitchLatencyThreshold = 0x%x\n
+070 [log] %s: %s:  fDynamicPowerGatingActive = %d\n
+071 [log] %s: %s:  fEnforceModelSignatureChecks = %d\n
+072 [log] %s: %s:  fForceMapProgramBufferReadWrite = %d\n
+073 [log] %s: %s:  number of F2FCacheHandles open: %u\n
+074 [log] %s: %s:  number of WorkBegan: %u\n
+075 [log] %s: %s:  number of WorkEnded: %u\n
+076 [log VAL] %s: %s:  number of WorkSubmitFailed: %u\n
+077 [log] %s: %s:  number of WorkSubmitted: %u\n
+078 [log VAL acct-soft] %s: %s: %s memory for exclave: skFileRefId=0x%llx offset=0x%llx size=0x%llx\n
+079 [log] %s: %s: --- ANE%u ---\n
+080 [log] %s: %s: --- End ANE%u ---\n
+081 [log ACCT-words] %s: %s: === ANE Shared Memory Allocations (%u ANE%s) ===\n
+082 [log ACCT-words] %s: %s: === End ANE Shared Memory Allocations ===\n
+083 [log] %s: %s: ANE%u: %u coalesced SEP transitions\n
+084 [log acct-soft] %s: %s: ANE%u: Exclave mode already active, dropping the pending restore\n
+085 [log] %s: %s: ANE%u: SEP re-entered secure mode before its exit was handled, keeping Exclave paused\n
+086 [log acct-soft] %s: %s: ANE%u: ignoring firmware RTGraph support on H13\n
+087 [log] %s: %s: ANE-LB: handle=0x%llx proc=%u prio=%u mask=0x%x TOTAL=[%d %d %d %d] remainUs=[%llu %llu %llu %llu] out...
+088 [log] %s: %s: ANECPU Firmware:\n
+089 [log] %s: %s: ANEDeviceInterface %u: %p\n
+090 [log] %s: %s: ANE_processISPSurfaceUnMapRequest with phyaddress: 0x%llx\n
+091 [log] %s: %s: Activate: ANE_SYS already on and ExclaveMode active\n
+092 [log] %s: %s: Activate: ExclaveMode restarted, poll timer armed (%ums)\n
+093 [log] %s: %s: Activate: SEP owns the ANE, deferring EXCLAVE_MODE_START until SEP leaves\n
+094 [log ACCT-words] %s: %s: Authorized program attach by owner identity: pid %d programHandle: 0x%llx\n
+095 [log] %s: %s: CTRR ANECPU Firmware:\n
+096 [log VAL ACCT-words] %s: %s: CTRR firmware heap has surface-id=0x%08X, size=%llu\n
+097 [log ACCT-words] %s: %s: CTRR firmware starts at virtual address: 0x%llx, has length: %llu\n
+098 [log] %s: %s: Core %u, remaining work %llu ns of %llu ns total, weight %u, preference %d\n
+099 [log] %s: %s: Could not resolve start time for owning pid %d; program 0x%llx will authorize attaches by code signing...
+100 [log] %s: %s: Couldn't add Exclave End FW Recovery IOIES to WorkLoop\n
+101 [log] %s: %s: Couldn't add Exclave Poll Timer Force-Arm IOIES to WorkLoop\n
+102 [log] %s: %s: Couldn't add Exclave Power State Activate IOIES to WorkLoop\n
+103 [log] %s: %s: Couldn't add Exclave Power State Register IOIES to WorkLoop\n
+104 [log] %s: %s: Couldn't add Exclave Power State Unregister IOIES to WorkLoop\n
+105 [log] %s: %s: Couldn't add Exclave poll timer to WorkLoop\n
+106 [log] %s: %s: Couldn't add Exclave retry timer to WorkLoop\n
+107 [log ACCT-words] %s: %s: Creating shared chaining ClientResource. PlaneCount: %u\n
+108 [log acct-soft] %s: %s: Current DART allocations: see DeviceMemoryManager::DebugPrint in the kernel log\n
+109 [log VAL] %s: %s: DEBUG: inferenceCallCommand stats buffer bufferIndex=%d type=%d size=%llu buffer=0x%llx\n
+110 [log VAL] %s: %s: DEBUG: procedureCallCommand buffer bufferIndex=%d type=%d size=%llu buffer=0x%llx\n
+111 [log] %s: %s: DEBUG: status: %u CLPC notifying work begin Timestamp: %llu mach_absolute_time(): %llu\n
+112 [log] %s: %s: DEBUG: status: %u CLPC notifying work end Timestamp: %llu mach_absolute_time(): %llu\n
+113 [log] %s: %s: DEBUG: status: %u. Work submitted but not started.                                        CLPC notifyi...
+114 [log] %s: %s: DEBUG: status: %u. Work submitted but not started.                                    CLPC notifying w...
+115 [log VAL] %s: %s: Deferring request (priority %u): lower-priority request (priority %u, UUID 0x%llx) has been executing ...
+116 [log ACCT-words] %s: %s: Driver Heap/Pipes/Commands:\n
+117 [log ACCT-words] %s: %s: Driver clients:\n
+118 [log] %s: %s: Duty cycle windows calculated: throttle=%d%% active=%ums inactive=%ums period=%ums\n
+119 [log acct-soft] %s: %s: Duty cycle: Detected transition to ACTIVE window (cycle %u, elapsed=%llums, timeInCycle=%ums)\n
+120 [log] %s: %s: Duty cycle: Detected transition to INACTIVE window (cycle %u, elapsed=%llums, timeInCycle=%ums)\n
+121 [log VAL] %s: %s: ERROR: neither Legacy nor LegacyLowLatency command is registered for program: %u, processId: %u, trans...
+122 [log] %s: %s: EndFWRecoveryProcess: ExclaveMode started before DOWNCALL\n
+123 [log] %s: %s: Ended %u exclave perf work item(s) left outstanding at teardown\n
+124 [log] %s: %s: Ended %u started exclave perf work item(s) at ANE power-off\n
+125 [log VAL] %s: %s: Exclave memory wired successfully, size=%llu\n
+126 [log acct-soft] %s: %s: Exclave perf work upcall handlers registered\n
+127 [log] %s: %s: Exclave poll timer: ANE_SYS idle off complete\n
+128 [log] %s: %s: Exclave poll timer: cancelled during idle-off gate window, stopping\n
+129 [log] %s: %s: Exclave poll timer: mode re-activated during idle-off, abandoning\n
+130 [log] %s: %s: Exclave poll timer: not armed, stopping\n
+131 [log] %s: %s: Exclave poll timer: verdict=busy, re-arming\n
+132 [log ACCT-words] %s: %s: Exclave poll timer: verdict=idle\n
+133 [log] %s: %s: Exclave poll timer: verdict=stallDetected requestUUID=0x%llx, re-arming\n
+134 [log] %s: %s: Exclave retry timer: not armed, stopping\n
+135 [log] %s: %s: Exclave retry timer: verdict=complete, all pending destroys resolved, stopping\n
+136 [log acct-soft] %s: %s: Exclave retry timer: verdict=retry cacheHandle=0x%llx, re-arming\n
+137 [log acct-soft] %s: %s: Finished - programId: %d processId: %d uuid: 0x%llx procedureid: %d status: %s\n
+138 [log] %s: %s: Finished hwTimestamp: %llu\n
+139 [log VAL] %s: %s: Finished with errors hwTimestamp: %llu\n
+140 [log] %s: %s: Firmware recovery completed... deferring ANEExclave notification to fExclaveWorkLoop\n
+141 [log] %s: %s: Firmware recovery power-off, dropping SEP SECURE mode state\n
+142 [log] %s: %s: Firmware slot pressure on ANE%u: programs %u/%u, processes %u/%u free, no idle process to reclaim\n
+143 [log] %s: %s: Firmware unreachable, dropping Exclave SECURE mode ownership without a STOP\n
+144 [log acct-soft] %s: %s: Global resource created. surfaceId: %u, resourceId: 0x%llx\n
+145 [log ACCT-words] %s: %s: HWDevice clients:\n
+146 [log VAL] %s: %s: IPC2.0: bound %u bar slot identities from %u bindings\n
+147 [log] %s: %s: ISP-ANE: %s. Event UUID: 0x%llx ClientNetworkID: %u HWTimestamp: %llu\n
+148 [log] %s: %s: ISP-ANE: %s. Event UUID: 0x%llx ClientNetworkID: %u HWTimestamp: %llu, HWEnqueueTimestamp: %llu, HWSta...
+149 [log] %s: %s: Leaving MPM powered for the Exclave (SEP present or already off)\n
+150 [log] %s: %s: NetworkComplete interrupt (count=%d, networksDone=%llu, inFlightUuid=0x%llx)\n
+151 [log] %s: %s: No %s slot free on deviceId %u and none reclaimable; letting programHandle 0x%llx through to fail\n
+152 [log] %s: %s: No %s slot free on deviceId %u; holding programHandle 0x%llx pending until one is reclaimed\n
+153 [log] %s: %s: No execution-time estimate for programHandle 0x%llx procedureId %u variant %s: history result 0x%x, ma...
+154 [log] %s: %s: No firmware program slot free; leaving programHandle 0x%llx unprepared until first inference\n
+155 [log] %s: %s: No firmware slot free; leaving instance 0x%llx unprepared until first inference\n
+156 [log VAL] %s: %s: Not escalating timed-out request uuid: 0x%llx - firmware timeout recovery unsupported on this product\...
+157 [log] %s: %s: Not escalating timed-out request uuid: 0x%llx - other requests are still executing on its ANEs\n
+158 [log acct-soft] %s: %s: ProcEnd: UUID: 0x%llx cacheHandle 0x%llx programId=%d processId=%d procedureid=%d status=%s\n
+159 [log acct-soft] %s: %s: ProcFail: UUID: 0x%llx cacheHandle 0x%llx programId=%d processId=%d procedureid=%d status=%s\n
+160 [log ACCT-words] %s: %s: Projected remaining work across %u live requests: [%llu %llu %llu %llu] ns\n
+161 [log] %s: %s: QueuedToHardware - programId: %d processId: %d uuid: 0x%llx procedureid: %d status: %s transactionId: ...
+162 [log] %s: %s: Recently unmapped DART allocations:\n
+163 [log] %s: %s: Reclaiming firmware slots on ANE%u from ResourceID: 0x%llx (idle longest)\n
+164 [log] %s: %s: Register: ExclaveMode started, poll timer armed (%ums)\n
+165 [log] %s: %s: Register: SEP owns the ANE, deferring EXCLAVE_MODE_START until SEP leaves\n
+166 [log ACCT-words] %s: %s: Register: already registered, returning success\n
+167 [log] %s: %s: Released machoDirectIOBuffer programHandle: 0x%llx\n
+168 [log] %s: %s: Request submitTime: %llu readyTime: %llu startTime: %llu endTime: %llu\n
+169 [log] %s: %s: RestoreState: no persistent client present, skipping mode START\n
+170 [log VAL ACCT-words] %s: %s: SBR DART mapper %p, page size %llu, vm base 0x%llx size 0x%llx pages\n
+171 [log] %s: %s: SBR DART mapper activated\n
+172 [log] %s: %s: Scheduler state: see ANEScheduler verbose state dump in the kernel log\n
+173 [log VAL] %s: %s: Setting up Exclave End FW Recovery IOIES failed\n
+174 [log VAL] %s: %s: Setting up Exclave Poll Timer Force-Arm IOIES failed\n
+175 [log VAL] %s: %s: Setting up Exclave Power State Activate IOIES failed\n
+176 [log VAL acct-soft] %s: %s: Setting up Exclave Power State Register IOIES failed\n
+177 [log VAL] %s: %s: Setting up Exclave Power State Unregister IOIES failed\n
+178 [log VAL] %s: %s: Setting up Exclave poll timer failed\n
+179 [log VAL] %s: %s: Setting up Exclave retry timer failed\n
+180 [log ACCT-words] %s: %s: Shared chaining ClientResource[surfaceID=%u]: planeOffset=0x%llx clientAlignedOffset=0x%llx memDescLen...
+181 [log] %s: %s: Started - programId: %d processId: %d uuid: 0x%llx procedureid: %d status: %s transactionId: 0x%llx hw...
+182 [log] %s: %s: Started pulse timer for %ums (remaining in inactive window)\n
+183 [log] %s: %s: Statistics:\n
+184 [log VAL] %s: %s: TM state (%s): ctrl=0x%08x [EnQ=%d Run=%d] irq=0x%08x [complete=%d qready=%d halted=%d axiErr=%d oooEr...
+185 [log] %s: %s: Tie at preference %d across %u ANEs (warmest readiness %u): rotating from ANE%u to ANE%u, would have p...
+186 [log] %s: %s: Unhandled request status %s for uuid: 0x%llx\n
+187 [log] %s: %s: Unregister: ExclaveMode stopped, client removed\n
+188 [log acct-soft] %s: %s: Unregister: not registered, returning success\n
+189 [log] %s: %s: Using compiler estimate for programHandle 0x%llx procedureId %u variant %s: %llu us (history result 0x...
+190 [log VAL] %s: %s: WARN: Unsupported 64-bit BAR passed by compiler on H13 arch, changing to physical BAR  config=%d barId...
+191 [log acct-soft] %s: %s: WARN: no shared resource handle for surfaceId: %u, ignoring unmap\n
+192 [log VAL acct-soft] %s: %s: WARN: resident procedure selection is empty for program 0x%llx; releasing every procedure\n
+193 [log] %s: %s: WRK %-3u ANE %-3u HOL %-3u CLPC %-3u THROT %-3u clientPref %-3u PWR %-3u ROT %-3u REM %-3u\n
+194 [log] %s: %s: WorkBegin upcall: request 0x%llx exclaveTs %llu slot %llu\n
+195 [log] %s: %s: WorkEnd (op %llu): request 0x%llx slot %llu started %d\n
+196 [log] %s: %s: WorkSubmit upcall: request 0x%llx tdCount %u priority %u qos 0x%x exclaveTs %llu slot %llu accepted %d...
+197 [log] %s: %s: XnuContent %s skFileRefId=0x%llx took %llu.%03llu ms (%llu bytes)\n
+198 [log] %s: %s: [%s] machoPath=\"%s\"\n
+199 [log VAL] %s: %s: [%s] machoSize=%llu totalProgramSize=%llu isRTGraph=%d loaderPid=%d loaderStartTime=%llu signingId=%s....
+200 [log] %s: %s: [%s] programHandle=0x%llx ident=\"%s\" modelIdent=\"%s\"\n
+201 [log acct-soft] %s: %s: [%s] uuid=0x%llx has no program resource - program identity unavailable\n
+202 [log] %s: %s: [%s] uuid=0x%llx submittedBy=\"%s\" pid=%d procedure=\"%s\" procedureId=%u priority=%u qos=%u timeoutM...
+203 [log] %s: %s: aneExclaveEndFWRecoveryEventHandler: servicing deferred EndFWRecovery\n
+204 [log] %s: %s: aneExclavePowerStateActivateEventHandler: activate=%s ack=%s\n
+205 [log] %s: %s: aneExclavePowerStateActivateEventHandler: timerMs=%u tid=%llu\n
+206 [log] %s: %s: aneExclavePowerStateRegisterEventHandler: register=%s ack=%s\n
+207 [log] %s: %s: aneExclavePowerStateRegisterEventHandler: timerMs=%u tid=%llu\n
+208 [log] %s: %s: aneExclavePowerStateUnregisterEventHandler: tid=%llu\n
+209 [log] %s: %s: aneExclavePowerStateUnregisterEventHandler: unregister=%s ack=%s\n
+210 [log] %s: %s: aneExclaveRetryTimerForceArmEventHandler: already armed (intervalMs=%u), leaving alone\n
+211 [log] %s: %s: aneExclaveRetryTimerForceArmEventHandler: fully idle, force-arming at %ums\n
+212 [log] %s: %s: aneExclaveRetryTimerForceArmEventHandler: timer suspended (depth=%u), leaving alone\n
+213 [log VAL ACCT-words] %s: %s: buffer[%d] bufferIndex=%d type=%d(input) size=%llu buffer=0x%llx, surfaceId: 0x%x\n
+214 [log] %s: %s: cmdWithCustomBars for procedureID: %d: DSID: %llu\n
+215 [log] %s: %s: cmdWithCustomBars for procedureID: %d: barId: %d. value: 0x%llx\n
+216 [log] %s: %s: cmdWithCustomBars mcacheIntermediateHi for procedureID: %d: DSID: %llu\n
+217 [log] %s: %s: cmdWithCustomBars mcacheIntermediateLo for procedureID: %d: DSID: %llu\n
+218 [log ACCT-words] %s: %s: dart-mapped MD %p -> DVA 0x%llx len 0x%llx\n
+219 [log] %s: %s: dartMap request type=%u resources=%u mapResidency=0x%x uANE=%d\n
+220 [log] %s: %s: dartMap resourceId=0x%llx usageType=%u residency=0x%x uANE=%d\n
+221 [log ACCT-words] %s: %s: dartMap[aneId=%u surfaceID=%u usageType=%u]: dartAddress=0x%llx offset=0x%llx finalAddr=0x%llx mapper=...
+222 [log ACCT-words] %s: %s: driver %p\n
+223 [log ACCT-words] %s: %s: enqueue busy (EnQ still set)\n
+224 [log] %s: %s: enqueueInference while uuid 0x%llx is still in flight\n
+225 [log] %s: %s: enqueued network (nd DVA 0x%llx %llu*16B, tasks DVA 0x%llx %llu*4B)\n
+226 [log] %s: %s: enterShutdown: Exclave shutdown sweep complete after %u poll(s)\n
+227 [log] %s: %s: enterShutdown: notifying Exclave that shutdown started on ANE%u\n
+228 [log] %s: %s: exitSimulatedShutdown: clearing shutdownInProgress\n
+229 [log] %s: %s: fFWSupportsRTGraph seeded to %s for cpu_subtype %d\n
+230 [log] %s: %s: fIODMACommandCount = %u\n
+231 [log] %s: %s: fNonPersistentSharedMemorySurfaces count: %u\n
+232 [log] %s: %s: fPersistentSharedMemorySurfaces count: %u\n
+233 [log VAL] %s: %s: free#%u dva: 0x%016llx end: 0x%016llx size: %zu timestamp: %llu uS timestampFW: %llu programId: %u pro...
+234 [log ACCT-words] %s: %s: instance '%s'\n
+235 [log VAL acct-soft] %s: %s: intermediateUnions count: %u, total intermediate buffer allocation size: %llu\n
+236 [log] %s: %s: interrupt (index %d) registered (enabled on powerOn)\n
+237 [log] %s: %s: machoDirectIOBuffer follows program wire lifecycle programHandle: 0x%llx\n
+238 [log VAL] %s: %s: mapper '%s' on DART '%s', sid=%lld, node iommu-parent %s, VM base 0x%llx size 0x%llx, page size 0x%llx...
+239 [log ACCT-words] %s: %s: network descriptor at DVA 0x%llx (%llu bytes)\n
+240 [log] %s: %s: no PS register aperture (reg[%u]); direct power toggle unavailable\n
+241 [log] %s: %s: notifyExclaveShutdownStarted: Exclave not ready\n
+242 [log] %s: %s: notifyExclaveShutdownStarted: verdict=complete\n
+243 [log] %s: %s: notifyExclaveShutdownStarted: verdict=inProgress (timeoutMs=%u)\n
+244 [log] %s: %s: powered off\n
+245 [log] %s: %s: powered on\n
+246 [log acct-soft] %s: %s: procedure %u has dram log events only: model may be shared with SK, pages will be retyped on wire\n
+247 [log acct-soft] %s: %s: procedureCallCacheReq programId: %d processId: %d procedureId: %d cacheHandler: 0x%llx\n
+248 [log ACCT-words] %s: %s: process slot release with no counted create; count already zero\n
+249 [log] %s: %s: processId: %llu, status:%u, cpuLoadScore: %d\n
+250 [log ACCT-words] %s: %s: program slot release with no counted load; count already zero\n
+251 [log] %s: %s: programHandle: 0x%llx, surfaceId: %u foundResource: %d useCount: %lu\n
+252 [log] %s: %s: setPowerState ANE upcall handler registered\n
+253 [log VAL] %s: %s: setPowerState ANE upcall registration failed (rv=0x%x)\n
+254 [log] %s: %s: setPowerState upcall: opcode=%u timerMs=%u\n
+255 [log VAL] %s: %s: surface-id=0x%08X, size=%llu, dartMapBase=0x%016llX\n
+256 [log VAL] %s: %s: surface-id=0x%08X, size=0x%016llx, dartMapBase=0x%016llx\n
+257 [log ACCT-words] %s: %s: surfaceId: %u, first map by this client\n
+258 [log] %s: %s: surfaceId: %u, this client's mapCount now %u\n
+259 [log VAL] %s: %s: total non-persistent shared allocation size: %llu\n
+260 [log VAL] %s: %s: total persistent shared allocation size: %llu\n
+261 [log VAL ACCT-words] %s: %s: total shared allocation size: %llu\n
+262 [log VAL ACCT-words] %s: %s: uANE   base kernel: size 0x%x bar %u (64 bit %d)\n
+263 [log VAL ACCT-words] %s: %s: uANE   intermediate: size 0x%llx bar %u (64 bit %d)\n
+264 [log VAL ACCT-words] %s: %s: uANE   io buf %u: %s bar %u (64 bit %u) size 0x%zx input %d output %d\n
+265 [log ACCT-words] %s: %s: uANE   live-in params: %u\n
+266 [log VAL ACCT-words] %s: %s: uANE   mutable kernel: size 0x%llx bar %u (64 bit %d)\n
+267 [log ACCT-words] %s: %s: uANE   sne cmd %u: bar %u (64 bit %d) function %u variables %u\n
+268 [log ACCT-words] %s: %s: uANE UC: device closed\n
+269 [log ACCT-words] %s: %s: uANE UC: device opened\n
+270 [log] %s: %s: uANE UC: started\n
+271 [log] %s: %s: uANE program detected (cpu_subtype=%d)\n
+272 [log VAL ACCT-words] %s: %s: uANE program info: procedures %u, td size 0x%llx, io bufs %u, sne cmds %u\n
+273 [log] %s: %s: uANE: SNE BAR %u = 0x%llx\n
+274 [log VAL] %s: %s: uANE: bar %u%s = 0x%llx  %-24s size 0x%llx\n
+275 [log VAL ACCT-words] %s: %s: uANE: bar %u%s = 0x%llx  %-24s size 0x%zx in=%d out=%d section=%u surfaceId=0x%x\n
+276 [log] %s: %s: uANE: completing request uuid: 0x%llx status: 0x%x\n
+277 [log VAL] %s: %s: uANE: inference command for networkId %u: tasks DVA 0x%llx size 0x%x\n
+278 [log acct-soft] %s: %s: uANE: no pending request for completed network uuid: 0x%llx\n
+279 [log ACCT-words] %s: %s: uANE: program info built for programHandle: 0x%llx, %u io bufs, %u sne cmds\n
+280 [log VAL] %s: %s: updateXnuContentWithFlags ANE upcall complete: rv=0x%x wiredSize=%llu\n
+281 [log] %s: %s: updateXnuContentWithFlags ANE upcall handler registered\n
+282 [log VAL] %s: %s: updateXnuContentWithFlags ANE upcall registration failed (rv=0x%x)\n
+283 [log] %s: %s: updateXnuContentWithFlags: %s%s refId=0x%llx count=%llu flags=0x%llx\n
+284 [log VAL ACCT-exact] %s: plane id %u out of range
+285 [log] --- ANE%u ---\n
+286 [log] --- End ANE%u ---\n
+287 [literal] /+1
+288 [symbol] 11111111111112222
+289 [data-blob] 11111111122222221111111111111111111111111111222222222122122122122111111111122221222222222222222222222222222222...
+290 [data-blob] 11111111122222221111111111111111111111111111222222222122122122122111111111122221222222222222222222222222222222...
+291 [data-blob] 11111111122222221111111111111111111111111111222222222122122122122111111111122221222222222222222222222222222222...
+292 [symbol] 1112111
+293 [data-blob] 11122211222222111111222213332233322333223332222222222222222222222222222222222222222222222222222222122222111122...
+294 [data-blob] 11122211222222111111222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222...
+295 [data-blob] 11122222111111111221122222111111111111011112222211112111211222222222222222222222222222222222222222222222222222...
+296 [data-blob] 1112222222122222212111221122211222112221122221112222222222222222222
+297 [data-blob] 1112222222122222212111221122211222112221122221112222222222222222222011112
+298 [data-blob] 11122222221222222121112211222112221122211222211122222222222222222220111122222222222222222222222222222222222222...
+299 [data-blob] 1112222222122222212111221122211222112221122221112222222222222222222111012212021211
+300 [data-blob] 12111112122212121111111111112
+301 [data-blob] 1211111212221212111121122222111112112221121
+302 [data-blob] 12111112122212121211122212222222222222122222201221202111111221221122222222222222222222222222222222222222222222...
+303 [data-blob] 12111122222222222222212222222222222221222222222222222122222222222222221111011110111112212211221221211211111121...
+304 [data-blob] 12111122222222222222222222222222222
+305 [data-blob] 121211212212222222222
+306 [symbol] 122112
+307 [symbol] 122221211
+308 [symbol] 12222222
+309 [data-blob] 211112111112222222222222122222221221
+310 [data-blob] 211222111111111111122222222221111111111111111111111111111111111112
+311 [symbol] 222111111111111111
+312 [data-blob] 2221112222222222111111
+313 [data-blob] 222222222222222222211112121222222222222222222222222222222222222222122
+314 [symbol] <none>
+315 [symbol ACCT-words] <unknown>
+316 [symbol ACCT-words] <weights>
+317 [log ACCT-words] === ANE Shared Memory Allocations (%u ANE%s) ===\n
+318 [literal ACCT-words] === End ANE Shared Memory Allocations ===\n
+319 [literal ACCT-exact] ?
+320 [log VAL ACCT-words] ANE%d: %s::ERROR: %u dbg events do not fit in statsBufferMap\n
+321 [log VAL ACCT-words] ANE%d: %s::ERROR: %u dram log events do not fit in statsBufferMap\n
+322 [log VAL ACCT-exact] ANE%d: %s::ERROR: %u stats descriptors do not fit in statsBufferMap\n
+323 [literal] ANECPU Firmware:\n
+324 [symbol] ANEClientResidentProcedures
+325 [symbol] ANEDriverECCmdHandleExclavePoll
+326 [symbol] ANEDriverECCmdHandleExclaveRetry
+327 [symbol] ANEDriverECCmdSetPowerStateActivateCompleted
+328 [symbol] ANEDriverECCmdSetPowerStateRegisterCompleted
+329 [symbol] ANEDriverECCmdSetPowerStateUnregisterCompleted
+330 [symbol] ANEDriverECCmdStartShutdown
+331 [symbol] ANEExclave_C.c
+332 [symbol] ANEFirmwareBoot.cpp
+333 [symbol] ANEFirmwareCommandDispatch.cpp
+334 [symbol] ANEISPSharedMemoryRemap.cpp
+335 [symbol] ANERTGraphRuntime.hpp
+336 [symbol] ANEResourceCache.cpp
+337 [symbol] ANE_DispatchExclaveEndFWRecoveryProcess
+338 [symbol] ANE_ShowDartMappingState_gated
+339 [symbol VAL] ANE_ShowHWDeviceClientsAndLimits_gated
+340 [symbol] ANE_ShowHWDeviceStatistics_gated
+341 [symbol] ANE_ShowSharedMemoryAllocations
+342 [symbol] ANE_ShowSharedMemoryAllocations_gated
+343 [symbol] ANE_ShowSharedMemorySurfaces_gated
+344 [symbol] Aborted
+345 [log VAL ACCT-exact] Add immediate overflow: 0x%llx + %lld
+346 [log VAL ACCT-exact] Addition overflow: 0x%llx + 0x%llx
+347 [type-enc] B12@?0I8
+348 [type-enc] B32@?0Q8Q16Q24
+349 [literal] CTRR ANECPU Firmware:\n
+350 [log VAL ACCT-words] CTRR firmware heap has surface-id=0x%08X, size=%llu\n
+351 [log ACCT-words] CTRR firmware starts at virtual address: 0x%llx, has length: %llu\n
+352 [literal acct-soft] Current DART allocations: see DeviceMemoryManager::DebugPrint in the kernel log\n
+353 [log] DebugWorkProcessor: Total Number of ClientMappedSurfaces: %d\n
+354 [symbol] Deferred-unwiring
+355 [literal ACCT-words] Driver Heap/Pipes/Commands:\n
+356 [literal ACCT-words] Driver clients:\n
+357 [symbol VAL] EventOverflow
+358 [symbol VAL] FinishedWithErrors
+359 [literal ACCT-words] HWDevice clients:\n
+360 [symbol] HardwareReset
+361 [log VAL] ISP peer surface %4d: surface-id=0x%08X, size=0x%016llx, dartMapBase=0x%08X\n
+362 [log VAL ACCT-exact] Multiplication overflow: 0x%llx * 0x%llx
+363 [symbol ACCT-exact] Pending
+364 [symbol] PowerOff
+365 [type-enc] Q40@?0Q8Q16Q24Q32
+366 [symbol] QueuedToHardware
+367 [symbol] ReadyForEnqueue
+368 [literal] Recently unmapped DART allocations:\n
+369 [symbol] ResolveResidualTie
+370 [symbol] RotatedIdle
+371 [symbol] RotatedLoaded
+372 [symbol] RotationKeptIdle
+373 [symbol] RotationKeptLoaded
+374 [symbol] SEPToExclaveHandoff
+375 [literal] Scheduler state: see ANEScheduler verbose state dump in the kernel log\n
+376 [symbol] Started
+377 [literal] Statistics:\n
+378 [log VAL ACCT-exact] Subtraction underflow: 0x%llx - 0x%llx
+379 [symbol ACCT-exact] Timeout
+380 [symbol] Unwiring
+381 [literal VAL] WARN: resident procedure list is empty; releasing every procedure\n
+382 [log ACCT-words] WARN: skip hint, resident procedure entry %u is not a number\n
+383 [log VAL ACCT-words] WARN: skip hint, resident procedure id %u is out of range\n
+384 [log ACCT-words] WARN: skip hint, resident procedure list holds %u entries\n
+385 [symbol] Weighted
+386 [log] [DEBUG] %s: %s: network started for uuid 0x%llx\n
+387 [log] [DEBUG] %s: %s: reclaimed %s id %u\n
+388 [log] [DEBUG] %s: %s: vended %s id %u\n
+389 [log VAL ACCT-words] [ERROR] %s: %s: %s id pool exhausted (%u in use)\n
+390 [log VAL] [ERROR] %s: %s: %s: Exclave mode active with no client, sending deferred EXCLAVE_MODE_STOP\n
+391 [log VAL acct-soft] [ERROR] %s: %s: %s: in-flight exclave mode switch did not complete (0x%x)\n
+392 [log VAL] [ERROR] %s: %s: ANE%u: %u coalesced SEP transitions, replaying the first %u\n
+393 [log VAL] [ERROR] %s: %s: ANE%u: ANE_ShowSharedMemoryAllocations failed: 0x%x\n
+394 [log VAL acct-soft] [ERROR] %s: %s: ANE%u: dropping pending Exclave mode restore, no Exclave client registered\n
+395 [log VAL acct-soft] [ERROR] %s: %s: ANE%u: in-flight Exclave mode switch did not complete: 0x%x\n
+396 [log VAL] [ERROR] %s: %s: ANEProcess: addDramEventLog failed programHandle=0x%llx result=0x%x\n
+397 [log VAL] [ERROR] %s: %s: ANEProcess: addL2Spill failed programHandle=0x%llx result=0x%x\n
+398 [log VAL] [ERROR] %s: %s: ANEProcess: bindRuntimeContextProgramOutput failed programHandle=0x%llx result=0x%x\n
+399 [log VAL] [ERROR] %s: %s: ANEProcess: could not size the DRAM event log programHandle=0x%llx result=0x%x\n
+400 [log VAL acct-soft] [ERROR] %s: %s: ANEProcess: failed to allocate DRAM event log buffer programHandle=0x%llx\n
+401 [log VAL acct-soft] [ERROR] %s: %s: ANEProcess: failed to allocate L2 spill buffer programHandle=0x%llx\n
+402 [log VAL acct-soft] [ERROR] %s: %s: ANEProcess: runtime context is not mapped\n
+403 [log VAL acct-soft] [ERROR] %s: %s: ANEProcess: runtime context is not mapped programHandle=0x%llx\n
+404 [log VAL] [ERROR] %s: %s: ANEProcess::init failed. result: 0x%x\n
+405 [log VAL ACCT-words] [ERROR] %s: %s: ANEProgramRTResource: failed to allocate %u-byte runtime context programHandle=0x%llx\n
+406 [log VAL acct-soft] [ERROR] %s: %s: ANEProgramRTResource: metadata gather failed for programHandle=0x%llx: result=0x%x\n
+407 [log VAL acct-soft] [ERROR] %s: %s: ANEProgramRTResource: metadata too large to serialise programHandle=0x%llx\n
+408 [log VAL ACCT-words] [ERROR] %s: %s: ANEProgramRTResource: runtime context is not mapped programHandle=0x%llx\n
+409 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: addBarSlot before beginVariant\n
+410 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: addSegment before beginVariant\n
+411 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: beginVariant before beginProcedure\n
+412 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: bind into an invalid blob\n
+413 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: bindBarSlotIdentities into an invalid runtime context\n
+414 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: bindProcedureIndices into an invalid runtime context\n
+415 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: buffer too small (%u < %u)\n
+416 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: gather reported an error, refusing to emit\n
+417 [log VAL acct-soft] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: metadata exceeds the uint32 wire size\n
+418 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: no procedure %u to bind\n
+419 [log VAL] [ERROR] %s: %s: ANERTGraphMetaDataSerializer: no section with usageType=0x%x to bind\n
+420 [log VAL] [ERROR] %s: %s: ANE_ShowSharedMemoryAllocations: no ANE devices are registered\n
+421 [log VAL] [ERROR] %s: %s: ANE_showISPPeerSurfaces failed: 0x%x\n
+422 [log VAL] [ERROR] %s: %s: Activate: in-flight exclave mode switch did not complete (0x%x)\n
+423 [log VAL] [ERROR] %s: %s: Activate: removePowerAssertion rollback failed (0x%x)\n
+424 [log VAL] [ERROR] %s: %s: Activate: setExclaveModeEnabled failed (0x%x)\n
+425 [log VAL] [ERROR] %s: %s: Activate: takePowerAssertion failed (0x%x)\n
+426 [log VAL acct-soft] [ERROR] %s: %s: CACHE ERROR: Cached request but no LegacyLowLatencyCommand is registered\n
+427 [log VAL] [ERROR] %s: %s: CSNE_CMD_SET_SIGNAL_EVENTS(%d) failed: 0x%x\n
+428 [log VAL] [ERROR] %s: %s: ERROR: structureOutputSize %u is smaller than ANEMemoryMapParams\n
+429 [log VAL] [ERROR] %s: %s: EndFWRecoveryProcess: in-flight exclave mode switch did not complete (0x%x)\n
+430 [log VAL] [ERROR] %s: %s: EndFWRecoveryProcess: setExclaveModeEnabled(true) failed (0x%x)\n
+431 [log VAL] [ERROR] %s: %s: EndFWRecoveryProcess: takePowerAssertion failed (0x%x)\n
+432 [log VAL] [ERROR] %s: %s: Escalating timed-out request uuid: 0x%llx to firmware timeout recovery - nothing else is execu...
+433 [log VAL] [ERROR] %s: %s: Exclave perf work table full; request 0x%llx not reported to CLPC: 0x%x\n
+434 [log VAL] [ERROR] %s: %s: Exclave perf work upcall registration failed: 0x%x\n
+435 [log VAL] [ERROR] %s: %s: Exclave perf work upcall registration failed: submit 0x%x begin 0x%x end 0x%x\n
+436 [log VAL] [ERROR] %s: %s: Exclave poll timer: DOWNCALL failed (0x%x), re-arming\n
+437 [log VAL ACCT-words] [ERROR] %s: %s: Exclave poll timer: removePowerAssertion failed (0x%x)\n
+438 [log VAL] [ERROR] %s: %s: Exclave poll timer: setExclaveModeEnabled(false) failed (0x%x)\n
+439 [log VAL] [ERROR] %s: %s: Exclave retry timer: DOWNCALL failed (0x%x), re-arming\n
+440 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate %s\n
+441 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate exclave perf work lock: 0x%x\n
+442 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate prepare-time wire request programHandle: 0x%llx\n
+443 [log VAL acct-soft] [ERROR] %s: %s: Failed to allocate releaseRequest request\n
+444 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate the global resource wire request\n
+445 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate the resource cache for programHandle 0x%llx\n
+446 [log VAL ACCT-words] [ERROR] %s: %s: Failed to allocate the shared resource cache\n
+447 [log VAL] [ERROR] %s: %s: Failed to allocate unwire request for global resource teardown\n
+448 [log VAL ACCT-words] [ERROR] %s: %s: Failed to create shared resource for surfaceId: %u\n
+449 [log VAL ACCT-words] [ERROR] %s: %s: Failed to create the global resource for surfaceId: %u. result: 0x%x\n
+450 [log VAL ACCT-words] [ERROR] %s: %s: Failed to insert shared resource handle for surfaceId: %u\n
+451 [log VAL ACCT-words] [ERROR] %s: %s: Failed to prepare process - 0x%llx result: 0x%x\n
+452 [log VAL] [ERROR] %s: %s: Failed to re-apply AGX shared event signaling state %d after power on: 0x%x\n
+453 [log VAL acct-soft] [ERROR] %s: %s: Failed to release de-selected procedures. Start hint failed. result: 0x%x\n
+454 [log VAL ACCT-words] [ERROR] %s: %s: Failed to submit prepare-time wire request programHandle: 0x%llx result=0x%x\n
+455 [log VAL acct-soft] [ERROR] %s: %s: Failed to take power assertion to reclaim firmware slots. result: 0x%x\n
+456 [log VAL] [ERROR] %s: %s: Failed to unprepare ResourceID: 0x%llx result: 0x%x\n
+457 [log VAL] [ERROR] %s: %s: Failed to unwire global resources on client teardown. result: 0x%x\n
+458 [log VAL] [ERROR] %s: %s: Failed to unwire machoDirectIOBuffer: 0x%x\n
+459 [log VAL] [ERROR] %s: %s: Failed to wire machoDirectIOBuffer before patching: 0x%x\n
+460 [log VAL] [ERROR] %s: %s: Failed to wire machoDirectIOBuffer: 0x%x\n
+461 [log VAL acct-soft] [ERROR] %s: %s: Finished with errors - programId: %d processId: %d uuid: 0x%llx procedureid: %d status: %s\n
+462 [log VAL] [ERROR] %s: %s: Global resource cache is unavailable\n
+463 [log VAL acct-soft] [ERROR] %s: %s: IPC2.0: enableChaining is not supported on a program with a bonded-only procedure. programHand...
+464 [log VAL acct-soft] [ERROR] %s: %s: IPC2.0: enableChaining is not supported on a program with coalesced IO. programHandle: 0x%llx\...
+465 [log VAL] [ERROR] %s: %s: IPC2.0: enableChaining requested on a non-RTGraph program, failing load. programHandle: 0x%llx...
+466 [log VAL] [ERROR] %s: %s: IPC2.0: failed to bind bar slot identities: 0x%x\n
+467 [log VAL ACCT-words] [ERROR] %s: %s: IPC2.0: failed to bind procedure %u indices: 0x%x\n
+468 [log VAL ACCT-words] [ERROR] %s: %s: IPC2.0: runtime context build failed for programHandle 0x%llx: 0x%x\n
+469 [log VAL ACCT-words] [ERROR] %s: %s: ISP peer surface list holds an unexpected object at index %d\n
+470 [log VAL ACCT-words] [ERROR] %s: %s: ISP peer surface list holds an unexpected object at index %u\n
+471 [log VAL] [ERROR] %s: %s: Initial uANE takePowerAssertion failed: 0x%x (continuing; dispatch path will retry)\n
+472 [log VAL] [ERROR] %s: %s: LegacyProcedureCallCmd::addCustomBar called without a custom-bar variant\n
+473 [log VAL ACCT-words] [ERROR] %s: %s: MachO carries an RTGraph section but firmware on this product does not support RTGraph - rejec...
+474 [log VAL] [ERROR] %s: %s: Multiple workSubmit calls for same request\n
+475 [log VAL] [ERROR] %s: %s: No deviceInterface for ANE%u while escalating uuid: 0x%llx\n
+476 [log VAL] [ERROR] %s: %s: No performance controller work context for this request!\n
+477 [log VAL] [ERROR] %s: %s: Not disabling ANE_SYS clock with MPM still up: fIsMPMPowered=%d fSecureModeStarted=%d fExclave...
+478 [log VAL ACCT-words] [ERROR] %s: %s: ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x\n
+479 [log VAL ACCT-words] [ERROR] %s: %s: ProcId: %u op_idx: %u liveInParam offset 0x%llx is outside its buffer (size 0x%llx)\n
+480 [log VAL] [ERROR] %s: %s: Program dartUnmap: children not unmapped, dartMapCount=%u removeResidency=0x%x uANE=%d\n
+481 [log VAL acct-soft] [ERROR] %s: %s: QueuedToHardware for request not sent to FW. programHandle: 0x%llx programId: %u processId: %u...
+482 [log VAL ACCT-words] [ERROR] %s: %s: Range already wired for SK refId=0x%llx offset=0x%llx size=0x%llx\n
+483 [log VAL] [ERROR] %s: %s: Register: ANE_AddExclaveClient_gated failed (0x%x)\n
+484 [log VAL acct-soft] [ERROR] %s: %s: Register: in-flight exclave mode switch did not complete (0x%x)\n
+485 [log VAL] [ERROR] %s: %s: Register: setExclaveModeEnabled failed (0x%x)\n
+486 [log VAL ACCT-words] [ERROR] %s: %s: Rejecting program attach: caller has no team ID and is not a platform binary. programHandle: 0...
+487 [log VAL] [ERROR] %s: %s: RequestTimedout on uANE for uuid: 0x%llx programId: %d, processId: %d, transactionId: 0x%llx, ...
+488 [log VAL ACCT-words] [ERROR] %s: %s: Scheduler is not available\n
+489 [log VAL ACCT-words] [ERROR] %s: %s: Shared chaining resource cannot be multi-planar. PlaneCount: %u\n
+490 [log VAL ACCT-words] [ERROR] %s: %s: Shared resource IOSurface for surfaceId: %u is nullptr\n
+491 [log VAL] [ERROR] %s: %s: StartFWRecoveryProcess: in-flight exclave mode switch did not complete (0x%x)\n
+492 [log VAL] [ERROR] %s: %s: StartFWRecoveryProcess: removePowerAssertion failed (0x%x)\n
+493 [log VAL] [ERROR] %s: %s: StartFWRecoveryProcess: setExclaveModeEnabled(false) failed (0x%x)\n
+494 [log VAL acct-soft] [ERROR] %s: %s: Started for request not sent to FW. programHandle: 0x%llx programId: %u processId: %u uuid: 0x...
+495 [log VAL ACCT-words] [ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset...
+496 [log VAL ACCT-words] [ERROR] %s: %s: Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerO...
+497 [log VAL ACCT-words] [ERROR] %s: %s: Unknown firmware program event: %u\n
+498 [log VAL] [ERROR] %s: %s: Unregister: in-flight exclave mode switch did not complete (0x%x)\n
+499 [log VAL] [ERROR] %s: %s: Unregister: setExclaveModeEnabled(false) failed (0x%x)\n
+500 [log VAL ACCT-words] [ERROR] %s: %s: Unsupported inference status: %s\n
+501 [log VAL] [ERROR] %s: %s: ZinComputeProgramGetProcedureEvents failed for procedure %u: 0x%x. Not retyping\n
+502 [log VAL] [ERROR] %s: %s: aneExclavePowerStateActivateEventHandler: SetPowerStateActivateCompleted downcall failed (0x%x...
+503 [log VAL] [ERROR] %s: %s: aneExclavePowerStateActivateEventHandler: SetPowerStateActivateCompleted returned false\n
+504 [log VAL] [ERROR] %s: %s: aneExclavePowerStateRegisterEventHandler: SetPowerStateRegisterCompleted downcall failed (0x%x...
+505 [log VAL] [ERROR] %s: %s: aneExclavePowerStateRegisterEventHandler: SetPowerStateRegisterCompleted returned false\n
+506 [log VAL] [ERROR] %s: %s: aneExclavePowerStateUnregisterEventHandler: SetPowerStateUnregisterCompleted downcall failed (...
+507 [log VAL] [ERROR] %s: %s: aneExclavePowerStateUnregisterEventHandler: SetPowerStateUnregisterCompleted returned false\n
+508 [log VAL] [ERROR] %s: %s: aneExclaveUpcallEventHandler: unexpected invocation — async notification replaced by setPowerS...
+509 [log VAL ACCT-words] [ERROR] %s: %s: client logging session lookup failed: 0x%x\n
+510 [log VAL] [ERROR] %s: %s: could not activate the SBR DART mapper: 0x%x\n
+511 [log VAL] [ERROR] %s: %s: could not add interrupt event source to work loop\n
+512 [log VAL ACCT-words] [ERROR] %s: %s: could not create IODMACommand\n
+513 [log VAL] [ERROR] %s: %s: could not create interrupt event source (index %d)\n
+514 [log VAL] [ERROR] %s: %s: could not create work loop; interrupt disabled\n
+515 [log VAL ACCT-words] [ERROR] %s: %s: could not get SBR DART mapper\n
+516 [log VAL ACCT-words] [ERROR] %s: %s: could not set up command gate\n
+517 [log VAL] [ERROR] %s: %s: could not set up completion poll timer; relying on the interrupt alone\n
+518 [log VAL ACCT-words] [ERROR] %s: %s: dartMapMemoryDescriptor bad argument\n
+519 [log VAL ACCT-words] [ERROR] %s: %s: dartMapMemoryDescriptor with no mapper\n
+520 [log VAL ACCT-words] [ERROR] %s: %s: dartUnmapMemoryDescriptor bad argument\n
+521 [log VAL] [ERROR] %s: %s: debug user client unavailable on this build\n
+522 [log VAL] [ERROR] %s: %s: engine faulted while running (irq 0x%08x)\n
+523 [log VAL ACCT-words] [ERROR] %s: %s: enqueue bad alignment (nd 0x%llx/%llu, tasks 0x%llx/%llu)\n
+524 [log VAL ACCT-words] [ERROR] %s: %s: enqueue not ready\n
+525 [log VAL ACCT-words] [ERROR] %s: %s: enqueue size too large (nd %llu, tasks %llu units)\n
+526 [log VAL] [ERROR] %s: %s: enqueue while not powered\n
+527 [log VAL ACCT-words] [ERROR] %s: %s: enqueue with empty nd or tasks\n
+528 [log VAL ACCT-words] [ERROR] %s: %s: enqueueInference with an empty task stream or no request uuid\n
+529 [log VAL ACCT-words] [ERROR] %s: %s: enqueueInference with no command gate\n
+530 [log VAL ACCT-words] [ERROR] %s: %s: enqueueInference with no network descriptor\n
+531 [log VAL] [ERROR] %s: %s: enterShutdown: Exclave shutdown sweep still pending after %u polls, proceeding\n
+532 [log VAL] [ERROR] %s: %s: enterShutdown: notifyExclaveShutdownStarted failed on ANE%u. result: 0x%x\n
+533 [log VAL ACCT-words] [ERROR] %s: %s: failed to allocate id pool lock\n
+534 [log VAL ACCT-words] [ERROR] %s: %s: failed to allocate power-assertion lock\n
+535 [log VAL] [ERROR] %s: %s: freeing %s id %u that was not in use\n
+536 [log VAL] [ERROR] %s: %s: genIOVMSegments failed: 0x%08x (segments=%u)\n
+537 [log VAL ACCT-words] [ERROR] %s: %s: invalid DART page size\n
+538 [log VAL] [ERROR] %s: %s: kANEInferenceStatus_Started being reported a second time for same work!\n
+539 [log VAL] [ERROR] %s: %s: liveInParam value %lld * stride 0x%llx overflows\n
+540 [log VAL ACCT-words] [ERROR] %s: %s: liveInParam value %lld is negative\n
+541 [log VAL] [ERROR] %s: %s: network completed but no interrupt arrived (done %u -> %u, irq 0x%08x) -- completing by poll\n
+542 [log VAL ACCT-words] [ERROR] %s: %s: network descriptor DART map failed: 0x%x\n
+543 [log VAL ACCT-words] [ERROR] %s: %s: network descriptor DVA 0x%llx is not 16-byte aligned\n
+544 [log VAL ACCT-words] [ERROR] %s: %s: network descriptor allocation failed\n
+545 [log VAL ACCT-words] [ERROR] %s: %s: network did not complete within %u ms\n
+546 [log VAL ACCT-words] [ERROR] %s: %s: no PIO register aperture (reg[%u])\n
+547 [log VAL acct-soft] [ERROR] %s: %s: no network descriptor; enqueueInference unavailable\n
+548 [log VAL ACCT-words] [ERROR] %s: %s: no scheduler; uuid 0x%llx left pending\n
+549 [log VAL] [ERROR] %s: %s: notifyExclaveShutdownStarted: startShutdown downcall failed (0x%x)\n
+550 [log VAL acct-soft] [ERROR] %s: %s: persistent surface list holds an unexpected object at index %u\n
+551 [log VAL] [ERROR] %s: %s: powerOff timed out waiting for PS down: 0x%08x\n
+552 [log VAL] [ERROR] %s: %s: powerOff with no PS register aperture\n
+553 [log VAL] [ERROR] %s: %s: powerOff with no command gate\n
+554 [log VAL] [ERROR] %s: %s: powerOn timed out waiting for PS up: 0x%08x\n
+555 [log VAL] [ERROR] %s: %s: powerOn with no PS register aperture\n
+556 [log VAL] [ERROR] %s: %s: powerOn with no command gate\n
+557 [log VAL] [ERROR] %s: %s: powering off with uuid 0x%llx still in flight; aborting it\n
+558 [log VAL] [ERROR] %s: %s: processUANEInferenceComplete failed. result: 0x%x\n
+559 [log VAL] [ERROR] %s: %s: provider is not an AppleARMIODevice\n
+560 [log VAL ACCT-words] [ERROR] %s: %s: report DVA 0x%llx is not 16-byte aligned\n
+561 [log VAL] [ERROR] %s: %s: retain called with a null resource\n
+562 [log VAL] [ERROR] %s: %s: setMemoryDescriptor failed: 0x%08x\n
+563 [log VAL] [ERROR] %s: %s: setPowerState upcall: unknown opcode %u\n
+564 [log VAL ACCT-words] [ERROR] %s: %s: super::start failed\n
+565 [log VAL] [ERROR] %s: %s: takePowerAssertion failed with error 0x%x for device %u\n
+566 [log VAL ACCT-words] [ERROR] %s: %s: uANE UC: device already open by another client\n
+567 [log VAL] [ERROR] %s: %s: uANE UC: invalid provider (not a uANEHWDevice)\n
+568 [log VAL acct-soft] [ERROR] %s: %s: uANE program request but no uANE devices present; residency will be empty\n
+569 [log VAL] [ERROR] %s: %s: uANE: 64-bit BAR index %u is not even\n
+570 [log VAL ACCT-words] [ERROR] %s: %s: uANE: BAR %u is beyond the %u the uANE has\n
+571 [log VAL ACCT-words] [ERROR] %s: %s: uANE: IO buffer %s size %llu does not fit a uint32_t\n
+572 [log VAL ACCT-words] [ERROR] %s: %s: uANE: IO buffer %s wants 0x%zx bytes but the bound resource is only 0x%llx\n
+573 [log VAL acct-soft] [ERROR] %s: %s: uANE: IO buffer symbol %s has no matching binding\n
+574 [log VAL ACCT-words] [ERROR] %s: %s: uANE: IO buffer symbol name exceeds %u bytes\n
+575 [log VAL] [ERROR] %s: %s: uANE: SNE BAR %u value 0x%llx does not fit 32 bits\n
+576 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE BAR command has %u variables\n
+577 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE BAR command names out-of-range BAR %u\n
+578 [log VAL] [ERROR] %s: %s: uANE: SNE function %u divides by zero\n
+579 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE function %u needs %u variables, has %u\n
+580 [log VAL] [ERROR] %s: %s: uANE: SNE operation %u is not an sne_op_bar_cmd\n
+581 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE variable IO buffer %lld is not mapped for driver access\n
+582 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE variable IO buffer %lld is only %llu bytes\n
+583 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE variable names IO buffer %lld, out of range\n
+584 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE variable symbol %s has no matching IO buffer\n
+585 [log VAL acct-soft] [ERROR] %s: %s: uANE: SNE variable symbol name is not terminated within the macho\n
+586 [log VAL ACCT-words] [ERROR] %s: %s: uANE: SNE variable symbol name is outside the macho\n
+587 [log VAL ACCT-words] [ERROR] %s: %s: uANE: buffer index %u (segment %u section %u, kind %d) has no BAR assignment\n
+588 [log VAL ACCT-words] [ERROR] %s: %s: uANE: failed to look up segment %u section %u\n
+589 [log VAL] [ERROR] %s: %s: uANE: failed to read live-in param name from binding\n
+590 [log VAL] [ERROR] %s: %s: uANE: failed to read single-plane names from binding\n
+591 [log VAL ACCT-words] [ERROR] %s: %s: uANE: more than %u SNE BAR commands\n
+592 [log VAL ACCT-words] [ERROR] %s: %s: uANE: more than one intermediate buffer section\n
+593 [log VAL ACCT-words] [ERROR] %s: %s: uANE: more than one mutable kernel section\n
+594 [log VAL ACCT-words] [ERROR] %s: %s: uANE: no bound resource for IO buffer %s\n
+595 [log VAL ACCT-words] [ERROR] %s: %s: uANE: no bound resource for SNE variable IO buffer %lld\n
+596 [log VAL ACCT-words] [ERROR] %s: %s: uANE: no kernel section buffer for a program that needs one\n
+597 [log VAL ACCT-words] [ERROR] %s: %s: uANE: no program info for programHandle: 0x%llx\n
+598 [log VAL ACCT-words] [ERROR] %s: %s: uANE: no text section buffer\n
+599 [log VAL] [ERROR] %s: %s: uANE: procedure %u has no ANE_TD_THREAD_STATE operation\n
+600 [log VAL ACCT-words] [ERROR] %s: %s: uANE: procedureId %u out of range\n
+601 [log VAL] [ERROR] %s: %s: uANE: program has %zu bindings, expected 1 to %u\n
+602 [log VAL ACCT-words] [ERROR] %s: %s: uANE: program has %zu procedures, only %u is supported\n
+603 [log VAL ACCT-words] [ERROR] %s: %s: uANE: program info is empty\n
+604 [log VAL ACCT-words] [ERROR] %s: %s: uANE: program info parse failed for programHandle: 0x%llx result: 0x%x\n
+605 [log VAL ACCT-words] [ERROR] %s: %s: uANE: program info parse failed: 0x%x\n
+606 [log VAL ACCT-words] [ERROR] %s: %s: uANE: program needs an intermediate buffer but the process has none\n
+607 [log VAL ACCT-words] [ERROR] %s: %s: uANE: programs with a read-only kernel section are not supported yet\n
+608 [log VAL] [ERROR] %s: %s: uANE: tensor stride %lld does not fit a uint32_t\n
+609 [log VAL ACCT-words] [ERROR] %s: %s: uANE: unsupported SNE function %u\n
+610 [log VAL ACCT-words] [ERROR] %s: %s: uANE: unsupported base kernel section (size 0x%llx)\n
+611 [log VAL] [ERROR] %s: %s: uANE: unsupported binding type %u\n
+612 [log VAL] [ERROR] %s: %s: uANE: value 0x%llx does not fit the 32-bit BAR %u\n
+613 [log VAL] [ERROR] %s: %s: vnode_get failed (err=%d) for SK refId=0x%llx\n
+614 [log VAL] [ERROR] %s: %s: vnode_ref failed (err=%d) for SK refId=0x%llx\n
+615 [log] [INFO] %s: %s: ANEDeviceInterface %u not available, yet. Checking again in %ums.\n
+616 [log VAL acct-soft] [INFO] %s: %s: ANEProgramRTResource: built runtime context programHandle=0x%llx size=%u bufferId=0x%llx\n
+617 [log VAL] [INFO] %s: %s: ANERTGraphMetaData: bound usageType=0x%x -> bufferId=0x%llx\n
+618 [symbol ACCT-exact] absent
+619 [symbol] addBarSlot
+620 [symbol] addBuffer
+621 [symbol] addCustomBar
+622 [symbol] addDramEventLog
+623 [symbol] addL2Spill
+624 [symbol] addSegment
+625 [symbol ACCT-words] after enqueue
+626 [symbol] allocateFirmwareProgramMemory
+627 [symbol] allocateFixed
+628 [symbol] allocateId
+629 [symbol] allocateNetworkDescriptor
+630 [symbol] aneExclaveEndFWRecoveryEventHandler_block_invoke
+631 [symbol] aneExclaveHandleSEPEntry
+632 [symbol] aneExclaveHandleSEPExit
+633 [symbol] aneExclavePowerStateActivateEventHandler
+634 [symbol] aneExclavePowerStateActivate_block_invoke
+635 [symbol] aneExclavePowerStatePollTimerFired_block_invoke
+636 [symbol] aneExclavePowerStateRegisterEventHandler
+637 [symbol] aneExclavePowerStateRegisterGated_block_invoke
+638 [symbol] aneExclavePowerStateUnregisterEventHandler
+639 [symbol] aneExclavePowerStateUnregisterGated_block_invoke
+640 [symbol] aneExclavePowerStateUpcallHandler
+641 [symbol] aneExclaveRetryTimerFired_block_invoke
+642 [symbol] aneExclaveRetryTimerForceArmEventHandler_block_invoke
+643 [symbol] aneExclaveWorkBeginUpcall
+644 [symbol] aneExclaveWorkSubmitUpcall
+645 [symbol] aneProcessSlotReserve
+646 [symbol] aneProgramSlotReserve
+647 [symbol] applyIOBufSection
+648 [symbol] applyKernelOrTextSection
+649 [symbol] applySections
+650 [symbol] bad_variant_access was thrown in -fno-exceptions mode
+651 [symbol] beginVariant
+652 [symbol] bindBarSlotIdentities
+653 [symbol] bindGlobalResourceForSurface
+654 [symbol] bindProcedureIndices
+655 [symbol] bindRuntimeContextBuffer
+656 [symbol] bindRuntimeContextProgramOutput
+657 [symbol] bindSectionBufferId
+658 [symbol] buildBarTable
+659 [symbol] buildInferenceCommandBars
+660 [symbol] buildInferenceCommandSneBars
+661 [symbol] buildRuntimeContext
+662 [symbol] checkReadyToEnqueue
+663 [symbol] completeInFlightRequest
+664 [symbol ACCT-exact] computeLiveInParamDynamicOffset
+665 [symbol] computeSneBarValue
+666 [symbol] copySymbolName
+667 [symbol] copyTensorStrides
+668 [symbol ACCT-exact] createSharedResource
+669 [symbol] deferred-withdraw
+670 [symbol] detectSecureKernelSharingEligibility
+671 [symbol] deviceClose
+672 [symbol ACCT-exact] deviceOpen
+673 [symbol] dumpIdentity
+674 [symbol] dumpOwnerIdentity
+675 [symbol] dumpVerbose
+676 [symbol] endAllExclavePerfWork
+677 [symbol] endExclavePerfWorkForRequest
+678 [symbol] endStartedExclavePerfWork_gated
+679 [symbol ACCT-words] engine fault
+680 [symbol ACCT-exact] enqueueInference
+681 [symbol] enqueueInference_gated
+682 [symbol] ensureGlobalResources
+683 [symbol] escalateTimedOutRequestToFirmwareRecovery
+684 [symbol] evaluateSneVariable
+685 [symbol] exclave-activate
+686 [symbol ACCT-words] exclave-idle-off
+687 [symbol] exclaveMpmAcquire_gated
+688 [symbol] exclaveMpmRelease_gated
+689 [symbol] exclaveUnwireMemory
+690 [symbol ACCT-exact] exclaveWireMemory
+691 [symbol] exitSimulatedShutdown
+692 [log] fIODMACommandCount = %u\n
+693 [log] fNonPersistentSharedMemorySurfaces count: %u\n
+694 [log] fPeerSharedMemorySurfaces count: %d\n
+695 [log] fPersistentSharedMemorySurfaces count: %u\n
+696 [symbol] finalize
+697 [symbol] findClientLoggingSession
+698 [symbol] firmwareProgramEventToInferenceStatus
+699 [symbol] firmwareRecoveryEscalation
+700 [symbol] firmwareSlotsAvailableForProcess
+701 [log VAL] free#%u dva: 0x%016llx end: 0x%016llx size: %zu timestamp: %llu uS timestampFW: %llu programId: %u processId: ...
+702 [symbol] freeId
+703 [symbol] getProjectedRemainingWorkNs
+704 [symbol] getResourceBySurfaceId
+705 [symbol] handleInterrupt
+706 [symbol] initFirmwareProgramSections
+707 [log VAL acct-soft] intermediateUnions count: %u, total intermediate buffer allocation size: %llu\n
+708 [symbol] iommu-parent
+709 [symbol] logTaskManagerState
+710 [symbol] makeBarInfo
+711 [literal] nWorkProcessorMappedSurfaces:\n
+712 [symbol] notifyExclaveShutdownStarted
+713 [symbol] notifyExclaveShutdownStartedAllDevices
+714 [symbol ACCT-exact] ok
+715 [symbol] parseSneBarCmds
+716 [symbol] patchIntermediateBuffer
+717 [symbol] patchIntermediateIOBuffer
+718 [symbol] patchMutableBuffer
+719 [symbol] patchMutableIOBuffer
+720 [symbol ACCT-words] poll timeout
+721 [symbol] pollExclaveShutdownUntilComplete
+722 [symbol] pollNetworkComplete
+723 [symbol] populateBarInfoCallback
+724 [symbol] populateIOBufDescriptor
+725 [symbol] populateProcedureLogEvents
+726 [symbol] populateProgramOutputFromMacho
+727 [symbol] populateSegmentInfoCallback
+728 [symbol] populateSneVariable
+729 [symbol] power off with network in flight
+730 [symbol] powerOff
+731 [symbol] powerOff_gated
+732 [symbol] powerOn
+733 [symbol] powerOn_gated
+734 [symbol] prepareWireRequest
+735 [symbol ACCT-exact] present
+736 [symbol ACCT-exact] process
+737 [symbol] processUANEInferenceComplete
+738 [symbol ACCT-exact] program
+739 [symbol ACCT-words] program and process
+740 [symbol] programTaskManager
+741 [symbol] reclaimFirmwareSlotsOnDevice
+742 [symbol] registerExclavePerfWorkUpcalls
+743 [symbol ACCT-exact] release
+744 [symbol] releaseProcessSlotCount
+745 [symbol] releaseProgramSlotCount
+746 [symbol] releaseSharedResourcesForClient
+747 [symbol] resolvePredictedExecutionTimeNs
+748 [symbol] retain
+749 [symbol ACCT-exact] s
+750 [symbol ACCT-exact] sCSneCmdInferenceCall
+751 [symbol ACCT-exact] sCSneCmdInferenceCallProperty
+752 [symbol ACCT-exact] sCSneCmdProcedureCall
+753 [symbol] sCSneCmdProcedureCallWithCustomBarsFix
+754 [symbol] sCSneCmdProcedureCallWithSignalEvents
+755 [symbol] seedRTGraphSupport
+756 [symbol] sendLegacy
+757 [symbol] setBar
+758 [symbol] setDriver
+759 [symbol] showDriverSharedMemoryState
+760 [symbol ACCT-exact] sid
+761 [symbol] site.ANEInferenceStatusMsg
+762 [symbol] site.ANERTGraphMetaDataSerializer
+763 [symbol] site.ANEUANEInferenceCompleteMsg
+764 [symbol] site.BarBinding
+765 [symbol] site.uANEHWDevice
+766 [symbol] site.uANEHWDeviceDebugUserClient
+767 [symbol] site.uANEProgramResource
+768 [symbol] site.uane::SneBarState
+769 [symbol] site.uane::uAneIOBufDescriptor_t
+770 [symbol ACCT-words] site.uint32_t
+771 [symbol] sneVariableSymbolName
+772 [symbol] starvationBlocker
+773 [symbol] stopExclaveModeWithoutClient_gated
+774 [symbol] submitPrepareWireRequest
+775 [symbol] submitUnwireForMappedResources
+776 [log VAL] surface-id=0x%08X, size=%llu, dartMapBase=0x%016llX\n
+777 [log VAL] surface-id=0x%08X, size=0x%016llx, dartMapBase=0x%016llx\n
+778 [symbol] toggleFWSharedEvents_block_invoke
+779 [log VAL] total ISP remapped allocation size: %d\n
+780 [log VAL] total non-persistent shared allocation size: %llu\n
+781 [log VAL] total persistent shared allocation size: %llu\n
+782 [log VAL ACCT-words] total shared allocation size: %llu\n
+783 [symbol] uANE-PIO
+784 [symbol] uANE-PS
+785 [symbol] uANE0
+786 [symbol] uANE1
+787 [symbol] uANEHWDevice
+788 [symbol] uANEHWDeviceDebugUserClient
+789 [symbol] uANEProgramInfoLog
+790 [symbol] uANEProgramInfoParse
+791 [type-enc] v24@?0{aneexclave_aneexclavepollverdict_s=Q(?={?=Q})}8
+792 [type-enc] v24@?0{aneexclave_aneexclaveretryverdict_s=Q(?={?=Q})}8
+793 [type-enc] v24@?0{aneexclave_aneexclaveshutdownverdict_s=Q(?={?=I})}8
+794 [symbol ACCT-exact] validateLiveInParamOffsets
+795 [symbol] withdraw
```

## Appendix B - every removed CString (139)

```
-000 [log] %s: %s: ANEDeviceInterface %p\n
-001 [log] %s: %s: ANEDeviceInterface Not available SLeep and retry %p\n
-002 [log] %s: %s: Added Exclave Upcall IOIES to Exclave WorkLoop\n
-003 [log] %s: %s: CS_Signingid = %s\n
-004 [log] %s: %s: Can't get proc path \n
-005 [log] %s: %s: Can't get vnode!\n
-006 [log] %s: %s: CodeSigning check succeeeded! \n
-007 [log] %s: %s: Command Size: %u\n
-008 [log] %s: %s: Couldn't add Exclave Upcall IOIES to WorkLoop\n
-009 [log] %s: %s: DEBUG: event: %d CLPC notifying work begin Timestamp: %llu mach_absolute_time(): %llu\n
-010 [log] %s: %s: DEBUG: event: %d CLPC notifying work end Timestamp: %llu mach_absolute_time(): %llu\n
-011 [log] %s: %s: DEBUG: event: %d. Work submitted but not started.                                        CLPC notifyin...
-012 [log] %s: %s: DEBUG: event: %d. Work submitted but not started.                                    CLPC notifying wo...
-013 [log] %s: %s: DEBUG: inferenceCallCommand stats buffer valid=%d bufferIndex=%d type=%d size=%llu buffer=0x%llx\n
-014 [log] %s: %s: DEBUG: procedureCallCommand buffer valid=%d bufferIndex=%d type=%d size=%llu buffer=0x%llx\n
-015 [log] %s: %s: Deferring request (priority %u): lower-priority request (priority %u, UUID 0x%llx) has been executing ...
-016 [log] %s: %s: Duty cycle windows calculated: throttle=%d%% active=%ums inactive=%ums period=%llums\n
-017 [log] %s: %s: Duty cycle: Detected transition to ACTIVE window (cycle %llu, elapsed=%llums, timeInCycle=%llums)\n
-018 [log] %s: %s: Duty cycle: Detected transition to INACTIVE window (cycle %llu, elapsed=%llums, timeInCycle=%llums)\n
-019 [log] %s: %s: ERROR: ANEHWDevice: Exceeded max number of programs loaded on ANE - fANEMaxPrograms=%d \n
-020 [log] %s: %s: ERROR: Invalid perf controller token!\n
-021 [log] %s: %s: ERROR: Multiple workSubmit calls for same request\n
-022 [log] %s: %s: ERROR: neither procedureCallCommandPtr not procedureCallCacheReqPtr is set for program: %u, processId:...
-023 [log] %s: %s: ERROR:eAnsCmdProgramEvent_ProcStart being called a second time for same work!\n
-024 [log] %s: %s: Error in upcall notification registration %s\n
-025 [log] %s: %s: Exclave memory wired successfully\n
-026 [log] %s: %s: Firmware recovery completed... deferring ANEExclave notification until next power-on\n
-027 [log] %s: %s: ID of notification %d with current Exclave mode %d\n
-028 [log] %s: %s: ISP-ANE: Proc%s. Event UUID: 0x%llx ClientNetworkID: %u HWTimestamp: %llu, HWEnqueueTimestamp: %llu, H...
-029 [log] %s: %s: ISP-ANE: ProcStart. Event UUID: 0x%llx ClientNetworkID: %u HWTimestamp: %llu\n
-030 [log] %s: %s: Leaving MPM powered for Exclave client removal (SEP present or already off)\n
-031 [log] %s: %s: Notication registered with ID: %d\n
-032 [log] %s: %s: PersistentClient upcall ack delivered, Exclave status: %d\n
-033 [log] %s: %s: PersistentClient upcall ack delivery failed!\n
-034 [log] %s: %s: Powered MPM off via PS register before powering down\n
-035 [log] %s: %s: ProcEnd HWTimestamp : %llu\n
-036 [log] %s: %s: ProcEnd: UUID: 0x%llx cacheHandle 0x%llx programId=%d processId=%d procedureid=%d programEvent=%d\n
-037 [log] %s: %s: ProcEnd: programId: %d processId: %d uuid: 0x%llx procedureid: %d programEvent: %d\n
-038 [log] %s: %s: ProcFail: UUID: 0x%llx cacheHandle 0x%llx programId=%d processId=%d procedureid=%d programEvent=%d\n
-039 [log] %s: %s: ProcFailed HWTimestamp : %llu\n
-040 [log] %s: %s: ProcStart - programId: %d processId: %d uuid: 0x%llx procedureid: %d eventid: %d transactionId: 0X%llx...
-041 [log] %s: %s: ProcStartHW: programId: %d processId: %d uuid: 0x%llx procedureid: %d eventid: %d transactionId: 0x%ll...
-042 [log] %s: %s: Procedure Call Cache Req Cmd Size: %u\n
-043 [log] %s: %s: Procedure Call Cache Req Ptr: %s\n
-044 [log] %s: %s: Procedure Call Command Ptr: %s\n
-045 [log] %s: %s: Re-established Exclave SECURE mode after power on to power up MPM\n
-046 [log] %s: %s: Re-powered MPM after power on for Exclave client\n
-047 [log] %s: %s: Servicing deferred firmware recovery notification to ANEExclave\n
-048 [log] %s: %s: Setting up Exclave upcall event handler failed\n
-049 [log] %s: %s: Started pulse timer for %llums (remaining in inactive window)\n
-050 [log] %s: %s: Unwiring memory for exclave: skFileRefId=0x%llx offset=0x%llx size=0x%llx\n
-051 [log] %s: %s: WARN: Unsupported 64-bit BAR passed by compiler on H13 arch, changing to physical BAR  customBarInfo[n...
-052 [log] %s: %s: WRK %-3u ANE %-3u HOL %-3u CLPC %-3u THROT %-3u clientPref %-3u PWR %-3u ROT %-3u\n
-053 [log] %s: %s: buffer[%d] valid=%d bufferIndex=%d type=%d(input) size=%llu buffer=0x%llx, surfaceId: 0x%x, offset: 0x...
-054 [log] %s: %s: cmdWithCustomBars for procedureID: %d: config: %d, type: %d, barId: %d. fieldBitOffset: %d, fieldSizeI...
-055 [log] %s: %s: cmdWithCustomBars mcacheIntermediateHi for procedureID: %d: config: %d, type: %d, barId: %d. fieldBitO...
-056 [log] %s: %s: cmdWithCustomBars mcacheIntermediateLo for procedureID: %d: config: %d, type: %d, barId: %d. fieldBitO...
-057 [log] %s: %s: dartMap[aneId=%u surfaceID=%u usageType=%u]: dartAddress=0x%llx offset=0x%llx finalAddr=0x%llx\n
-058 [log] %s: %s: downcall provideXnuContentFileSize for refId=0x%llx fileSize=%llu tid=%llu\n
-059 [log] %s: %s: i:% d, usageType: %d, bufferAddress: 0x%llx, size: %llu\n
-060 [log] %s: %s: i:%d, usageType: %d, bufferAddress: 0x%llx\n
-061 [log] %s: %s: procNamePath check failed!\n
-062 [log] %s: %s: procPath = %s, procPathDigest = %s\n
-063 [log] %s: %s: processId: %llu, event:%d, cpuLoadScore: %d\n
-064 [log] %s: %s: updateXnuContent ANE upcall complete: rv=0x%x\n
-065 [log] %s: %s: updateXnuContent ANE upcall handler registered\n
-066 [log] %s: %s: updateXnuContent ANE upcall registration failed (rv=0x%x); falling back to notification ID:1\n
-067 [log] %s: %s: updateXnuContent: %s refId=0x%llx count=%llu\n
-068 [symbol] 11111111112222
-069 [data-blob] 11111111122222221111111111111111111111111111222222222122122122122111111111122221222222222222222222222222222222...
-070 [data-blob] 11111111122222221111111111111111111111111111222222222122122122122111111111122221222222222222222222222222222222...
-071 [data-blob] 11122211222222111111212122222212222211112222222222222221111111111211222112221122211222112221122211222112221122...
-072 [data-blob] 11122211222222111111222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222...
-073 [data-blob] 11122222111111111221122222111111011112222211112111211222222222222222222222222222222222222222222222222222222222...
-074 [data-blob] 111222222212222221211122112221122211222112221112222222222222222222
-075 [data-blob] 111222222212222221211122112221122211222112221112222222222222222222011112
-076 [data-blob] 11122222221222222121112211222112221122211222111222222222222222222201111222222222222222222222222222222222222222...
-077 [data-blob] 1112222222122222212111221122211222112221122211122222222222222222221110122120212
-078 [data-blob] 12111112122212121211122212222222222222122222201221202111111221221122222222222222222222222222222222222222222222...
-079 [data-blob] 12111122222222222222212222222222222221222222222222222122222222222222211110111101111122122112212212112111111211...
-080 [data-blob] 121111222222222222222222222222222222
-081 [symbol] 1212112122122222
-082 [symbol] 12222122
-083 [data-blob] 211111222222222222212222221221
-084 [data-blob] 211222111111111122222222221111111111111111111111111111111111112
-085 [symbol] 222111222222111111
-086 [data-blob] 2222222222222222222111121212222222222222222222222222222222222122
-087 [symbol] ANEDebugEventMsg
-088 [symbol] ANEDriverECCmdPersistentClientUpcallAck
-089 [symbol] ANEDriverECCmdProvideXnuContentFileSize
-090 [symbol] ANEExclaveMemoryWiringMsg
-091 [symbol] ANEFWRpcMsg
-092 [symbol] ANEFirmwareClientLoggingMsg
-093 [symbol] ANEFirmwareManager.cpp
-094 [symbol] ANEFwToFwSignalMsg
-095 [symbol] ANEHWDeviceClientNotificationMsg
-096 [symbol] ANEHWDeviceTimeoutMsg
-097 [symbol] ANEIspIPCEPMsg
-098 [symbol] ANEMessage
-099 [symbol] ANENotificationMsg
-100 [symbol] ANEPoolRefillMsg
-101 [symbol] ANEPowerMsg
-102 [symbol] ANEPowerOnMsg
-103 [symbol] ANEProgramEventMsg
-104 [symbol] ANERTGraphRuntime.tpp
-105 [symbol] ANERequestCompletionMsg
-106 [symbol] ANERequestTimeoutMsg
-107 [symbol] ANEThrottleUpdateMsg
-108 [symbol] ANEWakeNotificationMsg
-109 [type-enc] B40@?0Q8Q16Q24Q32
-110 [symbol] FWSharedMemoryRequest
-111 [log] [ERROR] %s: %s: ANE_ExclaveMemoryWiring: provideXnuContentFileSize failed (ret=0x%x ok=%d) for refId=0x%llx\n
-112 [log] [ERROR] %s: %s: CACHE ERROR: Cached request but procedureCallCacheReqPtr is NULL\n
-113 [log] [ERROR] %s: %s: Exclave mode active with no client, sending deferred EXCLAVE_MODE_STOP\n
-114 [log] [ERROR] %s: %s: Failed to allocate pool refill message, refilling inline\n
-115 [log] [ERROR] %s: %s: Failed to create ANEDebugEventMsg\n
-116 [log] [ERROR] %s: %s: Failed to create ANEHWDeviceTimeoutMsg\n
-117 [log] [ERROR] %s: %s: Failed to power MPM off before powering down: 0x%x\n
-118 [log] [ERROR] %s: %s: Failed to prepare process - 0x%llx \n
-119 [log] [ERROR] %s: %s: Failed to re-arm Exclave SECURE mode after power on: res=0x%08X\n
-120 [log] [ERROR] %s: %s: Failed to re-power MPM after power on: res=0x%08X\n
-121 [log] [ERROR] %s: %s: Initial takePowerAssertion failed: 0x%x (continuing; dispatch path will retry)\n
-122 [log] [ERROR] %s: %s: Max process count reached (%d) - Cannot create anymore\n
-123 [log] [ERROR] %s: %s: ProcFail: programId: %d processId: %d uuid: 0x%llx procedureid: %d programEvent: %d\n
-124 [log] [ERROR] %s: %s: ProcStart for request not sent to FW. programHandle: 0x%llx programId: %u processId: %u uuid: ...
-125 [log] [ERROR] %s: %s: ProcStartHW for request not sent to FW. programHandle: 0x%llx programId: %u processId: %u uuid...
-126 [log] [ERROR] %s: %s: ProgramID of request: %u does not match with eventReport programID: %u\n
-127 [log] [ERROR] %s: %s: Shared memory allocation failed. result = 0x%x\n
-128 [log] [ERROR] %s: %s: Unsupported programEvent: %u\n
-129 [log] [ERROR] %s: %s: takePowerAssertion failed with error 0x%x for device %d\n
-130 [symbol] processFWDebugEvent
-131 [symbol] refillPool
-132 [symbol] sendLegacyCommand
-133 [symbol] site.ANEFirmwareClientLoggingMsg
-134 [symbol] site.ANENotificationMsg
-135 [symbol] site.ANEPowerOnMsg
-136 [symbol] site.ANEProgramEventMsg
-137 [symbol] site.ANERequestCompletionMsg
-138 [symbol] waitForPowerAssertion
```
## G1 deep analysis — `structureOutputSize` gate in `ANE_MemoryMapRequest`

Scope: 27.3 `0xfffffff008d251c0` vs 27.2 `0xfffffff008cb127c` vs 27.0 `0xfffffff008cbdde4`.
Binary IDs as in §0. All instruction bytes below are verbatim from `instructions_at`; the
struct offsets are from the 27.3 decompilation and were checked against the SDK header
`/Library/Developer/CommandLineTools/SDKs/MacOSX27.0.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/IOKit/IOUserClient.h`.

### 1. Both-side receipt of the gate

27.3 (`0xfffffff008d251c0`), gate and the block it guards:

```
0xfffffff008d25284  611a40f9  ldr  x1, [x19, #0x30]        ; args->structureInput
0xfffffff008d25288  010300b4  cbz  x1, 0xfffffff008d252e8   ; null -> log/return
0xfffffff008d2528c  686240b9  ldr  w8, [x19, #0x60]        ; args->structureOutputSize
0xfffffff008d25290  1f9d3071  cmp  w8, #0xc27
0xfffffff008d25294  89040054  b.ls 0xfffffff008d25324     ; ★ NEW: size <= 0xc27 -> error
0xfffffff008d25298  602e40f9  ldr  x0, [x19, #0x58]        ; args->structureOutput
0xfffffff008d2529c  02858152  mov  w2, #0xc28
0xfffffff008d252a0  0fc70294  bl   0xfffffff008dd6edc       ; copy 0xc28 bytes (dst=x0, src=x1)
0xfffffff008d252a4  752e40f9  ldr  x21, [x19, #0x58]       ; structureOutput
0xfffffff008d252a8  681240f9  ldr  x8,  [x19, #0x20]       ; args->scalarInput
0xfffffff008d252ac  160140f9  ldr  x22, [x8]              ; *scalarInput
0xfffffff008d252b0  df0200f1  cmp  x22, #0x0
0xfffffff008d252b4  e2079f1a  cset w2, ne
0xfffffff008d252b8  e00314aa  mov  x0, x20
0xfffffff008d252bc  e10315aa  mov  x1, x21
0xfffffff008d252c0  0dedff97  bl   0xfffffff008d206f4       ; memoryMapRequest worker
0xfffffff008d252cc  0018407a  ccmp w0, #0x0, #0x0, ne
0xfffffff008d252d0  81080054  b.ne 0xfffffff008d253e0
0xfffffff008d252d8  a80e46f9  ldr  x8, [x21, #0xc18]
0xfffffff008d252dc  692640f9  ldr  x9, [x19, #0x48]        ; args->scalarOutput
0xfffffff008d252e0  280100f9  str  x8, [x9]              ; ★ store through +0x48
```

27.2 (`0xfffffff008cb127c`) has no load of `[x19,#0x60]`, no compare and no copy:

```
0xfffffff008cb1340  751a40f9  ldr  x21, [x19, #0x30]       ; structureInput
0xfffffff008cb1344  150200b4  cbz  x21, 0xfffffff008cb1384
0xfffffff008cb1348  681240f9  ldr  x8,  [x19, #0x20]       ; scalarInput
0xfffffff008cb134c  160140f9  ldr  x22, [x8]
0xfffffff008cb1350  df0200f1  cmp  x22, #0x0
0xfffffff008cb1354  e2079f1a  cset w2, ne
0xfffffff008cb1358  e00314aa  mov  x0, x20
0xfffffff008cb135c  e10315aa  mov  x1, x21
0xfffffff008cb1360  0dedff97  bl   0xfffffff008cac794       ; same worker, old layout
0xfffffff008cb136c  81040054  b.ne 0xfffffff008cb13fc
0xfffffff008cb1374  a80e44f9  ldr  x8, [x21, #0x818]
0xfffffff008cb1378  692640f9  ldr  x9, [x19, #0x48]
0xfffffff008cb137c  280100f9  str  x8, [x9]              ; same store
```

27.0 (`0xfffffff008cbdde4`): `zword diff 24A435 24B115 --view pair --function 0xfffffff008cb127c --side new`
returns `0xfffffff008cbdde4 -> 0xfffffff008cb127c`, similarity **1000**, basis `exact_code`.
So 27.0 and 27.2 are instruction-identical here, and neither reads `args->structureOutputSize`.

### 2. What is the block at +0x20/+0x30/+0x48/+0x58/+0x60?

`mov x19, x2` in both prologues (`0xfffffff008d251dc` / `0xfffffff008cb1298`) makes `x19` the third
argument. Its field offsets match `struct IOExternalMethodArguments` exactly (arm64, 64-bit):

| offset | IOExternalMethodArguments field | use in this function |
|---|---|---|
| +0x20 | `const uint64_t *scalarInput` | dereferenced once: `*(+0x20)` is the boolean passed to the worker |
| +0x30 | `const void *structureInput` | source of the 0xc28 copy; null-checked; passed to the worker (27.2: directly) |
| +0x48 | `uint64_t *scalarOutput` | **store destination** (`str x8,[x9]`) |
| +0x58 | `void *structureOutput` | destination of the copy; passed to the worker (27.3) |
| +0x60 | `uint32_t structureOutputSize` | the value compared with 0xc27 |

The struct is prepared by `IOUserClient::externalMethod` from the `IOExternalMethodArguments` it
builds. It is not a user-owned struct: `structureInput`/`scalarOutput`/`structureOutput` are
kernel pointers to buffers the kernel allocated (or mapped) on the user's behalf, while
`structureOutputSize` (and `structureInputSize` at +0x38) are the user's requested sizes.
The "0xc28 structure" is `ANEMemoryMapParams`: in 27.3 the function copies 0xc28 bytes **from**
`structureInput` **into** `structureOutput` and then hands `structureOutput` to the worker.

### 3. Origin of +0x48: user-controlled or kernel-derived?

`+0x48` is `args->scalarOutput`. It is filled in by IOUserClient from the scalar-output buffer it
allocated for this call (size from `checkScalarOutputCount` in the dispatch entry), not copied
from the user's structure bytes. The user's bytes are `structureInput` at `+0x30`.

The "+0x800 write" is in the worker, not in G1. 27.2 worker `0xfffffff008cac794` (called with
`x1 = structureInput`) contains `x1->field_800 = x0;` (decompiled line; the store is
`str x21,[x20,#0x800]` at `0xfffffff008cac84c` in the linear decode) and later reads
`x1->field_820`. Its 27.3 counterpart `0xfffffff008d206f4` (called with `x1 = structureOutput`)
does `*(uint64_t *)(x1 + 0xc00) = x0;` and reads `+0xc10`/`+0xc20`. So the worker writes a
kernel pointer (the ANE device) at a fixed offset of whichever args buffer it is given:
27.2 -> structureInput+0x800, 27.3 -> structureOutput+0xc00.

### 4. Kernel write primitive through +0x48? — REFUTED

The store is `str x8,[x9]` with `x9 = args->scalarOutput`. It writes 8 bytes into the kernel
scalar-output buffer and IOUserClient copies that buffer back to the user afterwards. The pointer
is kernel-derived; it is not a value from the user buffer, so this is **not** an arbitrary or
user-directed write. Worst case (if the dispatch entry declares `checkScalarOutputCount = 0`)
`scalarOutput` is NULL or a 0-byte allocation, and the store is a null deref / 8-byte overflow of
that buffer -> panic, not a controllable corruption.

What remains interesting is the *buffer* the worker mutates:
- 27.2: `structureInput + 0x800` (8-byte kernel-pointer store) and `+0x820` (read), with
  `structureInputSize` supplied by the user. If the dispatch entry does not pin
  `checkStructureInputSize`, a smaller input buffer makes these OOB.
- 27.3: the worker mutates `structureOutput + 0xc00`; the new gate guarantees
  `structureOutputSize >= 0xc28` first. The 0xc28 copy still reads `structureInput`, so the
  source side depends on `structureInputSize` exactly as before.

### 5. Does the gate alone prevent it, and is it absent before?

- Required value: `structureOutputSize > 0xc27`, i.e. **>= 0xc28** (`cmp w8,#0xc27; b.ls`).
  0xc28 is exactly the copy length and the 27.3 `ANEMemoryMapParams` size.
- 27.0 and 27.2: **absent** (27.0 exact-code identical to 27.2; the string `structureOutputSize`
  is absent in both by `find_string`).
- The gate prevents an overflow of `structureOutput` by the 0xc28 copy. It does **not** bound
  `structureInput` (source) and does not bound `scalarOutput`.

### 6. Grade and CVE fit

| claim | grade |
|---|---|
| gate `structureOutputSize >= 0xc28` is new in 27.3, absent in 27.0/27.2, in a MATCHED function | **PROVEN** (exact instructions + exact-code 27.0 pair) |
| x2 is `IOExternalMethodArguments` (+0x48 = scalarOutput, +0x58 = structureOutput, +0x60 = structureOutputSize) | **CONFIRMED** (exact offset match to the SDK layout and code semantics; no symbol) |
| +0x48 gives a user-directed kernel write | **REFUTED** (scalarOutput is kernel-derived; store is bounded by the scalar-output buffer) |
| 27.2 OOB write via structureInput+0x800 | **SHAPE** - needs the dispatch entry's checkStructureInputSize; not recovered |
| gate maps to CVE-2026-113923 ("corrupt kernel memory") | **SHAPE** if structureInputSize is unchecked (8-byte kernel-pointer heap overflow); **CVE-2026-132465** if the sizes are pinned or the access faults |

Net: the G1 gate is a real, new defensive bound in a MATCHED function, but the deep trace does
**not** turn it into a proven kernel-write primitive. The strongest residual is the worker's
fixed-offset write into the user-sized structureInput buffer on 27.2, which is exactly the kind of
thing the 27.3 gate addresses on the output side. Primary CVE fit stays **113923** by shape;
132465 (termination) is equally consistent until the dispatch sizes are recovered.

### 7. Limits of this pass

- G1 has **no static caller** in the kext: `callers` = 0, no `bl`/`b`/`br` to it in the linear
  decode (27.2 and 27.3), and no data pointer to it in any segment. It is reached indirectly or
  not at all in this image; the selector is therefore not proven in this pass.
- The 27.2/27.3 `IOExternalMethodDispatch` entries for the memory-map selector were not decoded
  (the tables use PAC-encoded function pointers; the 27.0 table's entry 7 was read earlier as
  scalarIn 0 / structIn 0 / scalarOut 0 / structOut 0x80, which cannot be the 27.3 0xc28 path
  unchanged - either the entry changed or entry 7 is a different selector). The exact upstream
  enforcement of structureInputSize/structureOutputSize is the one missing receipt.

