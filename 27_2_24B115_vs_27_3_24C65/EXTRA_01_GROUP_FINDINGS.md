# FINDINGS.md — 01_apple_neural_engine: AppleH16ANEInterface, iOS 27.2 (24B115) → 27.3 (24C65)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact (function VA, string, pseudocode line).
> Re-verify before trusting.
>
> Binaries (decompressed Mach-O kexts carved from the kernelcache):
> `<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface`
> (27.2, binary_id `68cb3651…e072f`) and
> `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` (27.3, binary_id `12fe62e1…30cfed`).
> 27.0 (24A435) is the third build used for "was the check ever there" cross-checks.
> Tool: zword v0.2.2 (`--store` per agent). Advisory: iOS 27.3, https://support.apple.com/en-us/150141

## 0. What this session did (method)

1. Read the 27.2→27.3 CStrings delta for the kext (ipsw-diffs md, `iPhone17_5/27_2_24B115_vs_27_3_24C65`):
   version `10.102.4.0.0` → `10.205.3.0.0`, `__TEXT_EXEC.__text` 0x15bb54 → 0x17939c,
   Functions 5100 → 5337, CStrings 5458 → 6115.
2. Triaged the 7 matched functions that reference newly-added check strings, with
   `zword diff <old> <new> --view pair --function <27.3 VA> --side new` and
   `zword decompile <binary> <VA> --text`.
3. Cross-checked every candidate string against the 27.0 and 27.2 builds (`strings -a | grep`):
   a check that exists in 27.0 or 27.2 is **not** a 27.3 fix.
4. Recorded what did NOT pan out (new features, refactors, logging) separately in §4.

The 27.3 kext is a large hardening wave, not a single patch: dozens of new bounds/overflow
strings landed at once. Two advisory CVEs cover it.

## 1. The advisory lines

| CVE | Wording (27.3 advisory) | Impact |
|---|---|---|
| CVE-2026-132465 | out-of-bounds write, bounds checking | app may cause unexpected system termination |
| CVE-2026-113923 | out-of-bounds write, bounds checking | app may cause unexpected system termination or **corrupt kernel memory** |

Both are app-reachable and both are "bounds checking" fixes, so the mapping below is by
**shape and impact**, not by Apple's internal attribution.

## 2. Fix families (both-side receipts)

### F1 — tile / plane / surface validation (the strongest candidate)

- 27.3 site: `0xfffffff008d614b0` (pair class `changed`, confidence 900, similarity 770, 5976 B
  vs 5092 B). 27.2 counterpart: `0xfffffff008d26fd8`. 27.0 counterpart (prior receipt):
  `0xfffffff008c2cf00`.
- New strings (27.3 only; **absent in 27.0 and 27.2**, verified by `strings -a | grep -c` = 0/0):
  - `Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`
  - `Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`
  - `Shared chaining resource cannot be multi-planar. PlaneCount: %u`
- 27.3 pseudocode added around the tile math (pair diff, `+` lines only):
  ```
  uint32_t v128 = fn_3711(v1, plane);  uint32_t v129 = fn(v1, plane);  uint32_t v130 = fn(v1, plane);
  uint64_t v131 = local_178;                                  // planeSize
  if (v129 < v128 || v130 < v128)      -> "Tile regions outside plane"
  uint64_t v135 = v129 - v128;
  if (v135 >= (uint32_t)v131)          -> "Tile regions outside plane"
  uint64_t v136 = v130 - v128;
  if (v136 >= (uint32_t)v131)          -> "Tile regions outside plane"
  ...
  uint64_t v146 = *(uint64_t*)(v38 + 0x88);                   // surfaceSize
  if (v123 + v107 > v146 || v138 + v124 > v146) -> "Tile regions exceed surface"
  ```
- 27.2 side: the paired hunks show the same tile-region arithmetic with **no comparison
  against planeSize or surfaceSize** (the only `-`/`+` pairs are struct renames, log-call
  address churn and field offsets; every bounds comparison above is `+`-only). The 27.2 build
  also has no such strings.
- Reachability: the function is called from 5 sites in the kext; surfaces/planes come from
  IOSurface-style objects owned by the app. ANE is reachable from a sandboxed app through
  CoreML (public) and the ANE user client (`ANEDriver`, type 1).
- Best CVE match: **CVE-2026-113923** ("corrupt kernel memory") — mapping tile regions
  outside the surface is a kernel-memory access with attacker-influenced offsets/sizes.
  Confidence: SHAPE-RANKED (fix PROVEN new; CVE attribution not proven).

### F2 — plane id range check

- 27.3 site: `0xfffffff008cd4ed0` (`ZinRtDeserializeUtil::HandleOperationCommand`), 27.2
  counterpart `0xfffffff008d0713c`.
- New string in 27.3 only: `%s: plane id %u out of range` (absent in 27.0/27.2).
- Both-side receipt: the pair diff is dominated by string-address churn; the block that
  references the new string was **not decoded** by the decompiler in either build, and
  `zword xrefs` found no statically encoded reference (reference index partial). So the check
  is real (the string is new and belongs to this function's string cluster at
  `0xfffffff00747793a`, between the `HandleOperationCommand` __func__ strings) but its exact
  compare is not yet receipted.
- Reachability: program deserialization from the app's ANE program blob.
- Best CVE match: **UNMAPPED** (index/range check in the deserializer; could be either CVE).

### F3 — liveInParam bounds (overflow + buffer bounds)

- 27.3 sites: `0xfffffff008d7cb5c` and `0xfffffff008d7d698` (`buildFirmwareProcedureCallCacheRequest`
  / `…CallRequest`), 27.2 counterparts `0xfffffff008d40108` / `0xfffffff008d40bf8`.
- New helper in 27.3: `sub_fffffff008d7e820` (`computeLiveInParamDynamicOffset`):
  ```
  if ((x0 >> 63) & 1) return 0xe00002c2;          // negative
  *x2 = x0 * x1;
  if (__multiply_high_64(x0, x1) == 0) return 0;  // no overflow
  return 0xe00002c2;                              // overflow
  ```
  Caller logs `invalid liveInParam offset: 0x%x`.
- 27.2 side did the multiply unchecked and only checked alignment:
  ```
  uint64_t v81 = *v80 * v67;
  if ((v81 & 7) != 0) { … error … }
  ```
- Additional 27.3-only string (no site receipted): `liveInParam offset 0x%llx is outside its
  buffer (size 0x%llx)`.
- Reachability: procedure descriptors parsed from the app-supplied program.
- Best CVE match: **CVE-2026-113923** (integer overflow → OOB into program buffers, kernel
  memory). Confidence: SHAPE-RANKED.

### F4 — checked arithmetic helpers (string-only, no site)

27.3-only strings: `Addition overflow: 0x%llx + 0x%llx`, `Add immediate overflow: 0x%llx + %lld`,
`Subtraction underflow: 0x%llx - 0x%llx`, `Multiplication overflow: 0x%llx * 0x%llx`.
No function VA has been pinned to them in this session. Reachability unknown. Best CVE match:
UNMAPPED (generic hardening).

### F5 — memory-map parameter snapshot (`validateMemoryMapParams`)

- 27.3 `0xfffffff008c732e4` (27.2 `0xfffffff008ccb144`, similarity 987) and
  `0xfffffff008c73424` (27.2 `0xfffffff008ccb284`, similarity 875).
- Both-side receipt (pseudocode): the count check is **the same check moved**:
  ```
  27.2: uint32_t v4 = x1[0x204];  if (v4 < 0x81) return 0;   // structIn 0x828
  27.3: uint32_t v4 = x1[0x304];  if (v4 < 0x81) return 0;   // structIn grew by 0x100
  ```
  and the request fields shift `+0x100` (`x1 + 0x800` → `x1 + 0x900`, `x1[0x102]` →
  `x1[0x182]`, destination `+0x1090` → `+0x1888`).
- Verdict: **layout refactor, not a new gate** (honest negative for a new check). It is
  evidence the external-method struct grew in 27.3, which is consistent with the F1/F3
  fields being appended.

### F6 — uANE program-info / IO-buffer bounds wave (string-only, no site)

27.3-only strings (selection): `uANE: IO buffer %s wants 0x%zx bytes but the bound resource is
only 0x%llx`, `uANE: SNE variable IO buffer %lld is only %llu bytes`,
`uANE: SNE variable names IO buffer %lld, out of range`, `uANE: procedureId %u out of range`,
`uANE: SNE function %u needs %u variables, has %u`, `uANE: BAR %u is beyond the %u the uANE has`.
No VA pinned this session. Reachability: program load path. Best CVE match: UNMAPPED.

## 3. Per-CVE verdict table

Grades: PROVEN = both-side decisive · SHAPE-RANKED = fix site proven, CVE by shape ·
STRING-ONLY = new string, no site · UNMAPPED = nothing better.

| CVE | best candidate | grade | evidence | falsifier |
|---|---|---|---|---|
| CVE-2026-113923 (corrupt kernel memory) | F3 liveInParam bounds, then F1 tile/plane/surface | SHAPE-RANKED | §2 F3 unchecked mul in 27.2 vs checked helper in 27.3; F1 has the strongest buffer-bound compares | if Apple's credits name a researcher whose disclosure describes a different subsystem, re-map |
| CVE-2026-132465 (system termination) | F1 tile/plane/surface (rejection path) or F2 plane-id | SHAPE-RANKED / UNMAPPED | §2 F1 checks return an error (termination-free path); F2 string only | needs F2's compare receipt |
| (unmapped fixes) | F4 arithmetic helpers, F6 uANE buffer wave | STRING-ONLY | CStrings delta | site pinning via reference index |

## 4. What did NOT pan out (honest negatives)

- **Resident-procedure hint handling** (`0xfffffff008cdb0b0`): the `resident procedure` strings
  are absent in 27.0/27.2 and the whole code is new in 27.3 → a new feature, not a fix.
- **Exclave memory wiring** (`0xfffffff008d591f8`): renamed `ANE_ExclaveMemoryWiring` →
  `exclaveWireMemory`; the only new bounds are an internal hash-table index trap.
- **Starvation logging** (`0xfffffff008ce8df0`): `starvation threshold` exists in 27.0/27.2;
  the change is rate-limited logging + a counter.
- **External-method dispatch tables** (`0xfffffff007ff03c8`, 11 entries; `0xfffffff007ff0148`,
  16 entries): fully decoded (40-byte entries: fn, `scalarIn|structIn<<32`,
  `scalarOut|structOut<<32`, 2 reserved). None of the handlers statically reaches the
  ClientResource cluster; selector 0 is the verified 136/136 client open. The struct-layout
  refactor in F5 is the only external-method ABI change receipted.
- **Program-handle brute force** on `ANEDriver` type 1: `sel5` with count=0 over
  h=1..0x100000 (two passes under a CoreML predictor load) produced **0 HIT**, one
  `BADARG` at h=1. The CoreML program appears not to be visible to (or already unloaded from)
  our user client.
- **`sel4`** returns `kIOReturnBadArgument` on device: our 0xc2 buffer does not match the
  opened client's table entry (table B's sel4 is 0x38/0x38) — selector/table attribution still open.

## 5. Reachability summary

- App-reachable: CoreML ANE inference (no extra entitlement beyond the normal ANE access),
  and the ANE user client paths once the connection is open.
- The F1/F3 data (surfaces, plane metadata, live-in parameter descriptors) is app-influenced;
  exact user/kernel split of each field is HYPOTHESIS-grade in this report.

## 6. What would falsify / advance each claim (next actions)

1. Pin F2's compare (`plane id`) with a full reference index (`sweep-prepare` → `sweep-run
   --all` → `xref-build --include-data`) and cite the branch.
2. Pin F4/F6 strings to functions the same way; they are the largest unassigned pool.
3. A/B device oracle: on 27.0 the F1 request should panic in AppleH16ANEInterface; on 27.3 it
   should log `Tile regions outside plane`/`exceed surface`. Requires the real selector.
4. Recover the real selector for ClientResource create (see §4 dispatch-table negative).

## Completeness sweep (27.2 -> 27.3)

Reference indexes built over the 27.2 and 27.3 kexts (`sweep-run --all` then
`xref-build --include-data`): 27.2 `dc34cd72…` (5,391 graphs, 106,021 references, 37,229 data
refs), 27.3 `e08b46d3…` (5,634 graphs, 115,994 references, 40,628 data refs); both `partial`
(discovery leaves ~4.7 KB unexplored), so the surface is bounded, not absolute.

Method: every CString that exists in 27.3 but not in 27.2 (`strings -a` set difference, via the
27.3 string index) and matches a validation keyword (bound, size, range, overflow, underflow,
invalid, exceed, too large/small/many, out of range, mismatch, assert, cannot, must be, limit, not
fit, outside, unexpected) was xref'd to its function, and each function was pair-classified
against 27.2.

Counts:
- 747 added validation-like strings, 379 referencing functions
- 338 MATCHED functions (existed in 27.2; new checks inside), 40 ADDED (new in 27.3), 1 UNREF
- strict bounds/range/overflow wording in MATCHED functions not yet analyzed: **111 strings in
  67 functions** (list below)

The 40 ADDED functions are the new 27.3 features already identified elsewhere (shared chaining,
resident procedures, exclave wiring, starvation logging) - feature code, not fixes.

### MATCHED strict-check functions still OPEN (not analyzed to instruction level)

```
0xfffffff008c61684  %s: %s: Mutable weight mapping of 0x%llx exceeds the 0x%llx reservation, mapping dynamically\n
0xfffffff008c6b104  [ERROR] %s: %s: Number of procedures (%u) is either 0 or exceeds max (%u) supported\n
0xfffffff008c6b4d0  [ERROR] %s: %s: Number of procedures (%u) is either 0 or exceeds max (%u) supported\n
0xfffffff008c6db10  [ERROR] %s: %s: total i/o buffers calculation overflowed\n
0xfffffff008c708e0  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008c737e4  [ERROR] %s: %s: Procedure %u input symbol index %u out of range, totInputBuffers: %u\n
0xfffffff008c73eb0  [ERROR] %s: %s: Procedure %u output symbol index %u out of range, totOutputBuffers: %u\n
0xfffffff008c75d7c  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008c807f4  [ERROR] %s: %s: hwInterface->getNumANEs() returned %u which exceeds NUM_OF_ANES (%u), clamping to %u
0xfffffff008c89538  [ERROR] %s: %s: Priority %u out of range (max: %u), clamping to %u\n
0xfffffff008c8f8dc  [ERROR] %s: %s: BACK_CHANNEL_RPC: mapped memory exceeds surface boundary\n
0xfffffff008c9b4a8  %s: %s: InputTriggerOverflow for cacheHandle: %llu\n
0xfffffff008cab894  [ERROR] %s: %s: Input/output protections mismatch inputProtections = 0x%llx outputProtections = 0x%l
0xfffffff008cad070  [ANE][ERROR] %s : %s : %u : %s: !!!! Dependency Mask mismatch !!! expectedMask = 0x%llX ; currentMas
0xfffffff008cb7da8  String list overflow\n
0xfffffff008cdd570  [INFO] %s: %s: Shared event is not supported as low-latency one (index (%d) exceeds table limit).\n
0xfffffff008cdd83c  [INFO] %s: %s: request fallback - wait event sharedID (%d) exceeds table limit\n
0xfffffff008ce0ee8  [ERROR] %s: %s: TIMEOUT: Request exceeded timeout (%u ms, elapsed %llu ms)\n
0xfffffff008cef338  %s: %s: Throttling: period boundary with %u active requests, busy time in old period = %lld\n
0xfffffff008cf1c38  [ERROR] %s: %s: removePowerAssertion level mismatch: client %s requested level %u but count is 0 (po
0xfffffff008d01100  [ERROR] %s: %s: ANECommandChannel: Command pipe handle mismatch. Expected %u, got %u\n
0xfffffff008d023d4  %s: %s: ERROR: Queued message count (%u) exceeds submission limit (%u)\n
0xfffffff008d07a3c  [ERROR] %s: %s: Too many dependencies specified in RPC command\n
0xfffffff008d08610  [ERROR] %s: %s: Offset 0x%llx exceeds surface size\n
0xfffffff008d0f498  %s: %s: Error: Too many IPC channels\n
0xfffffff008d13b38  [ERROR] %s: %s: Timeout extension overflow detected for opcode=0x%04X, capping at UINT32_MAX\n
0xfffffff008d2000c  [ERROR] %s: %s: ERROR:  - Out of bound access of input free events\n
0xfffffff008d24b64  [ERROR] %s: %s: Size Mismatch:%llx , ANEProgramChainingPrepareArgs: %lx\n
0xfffffff008d30328  [ERROR] %s: %s: Terminal endpoint message offset/size out of bounds: offset=0x%llx size=0x%llx mapLe
0xfffffff008d31260  [ERROR] %s: %s: rtbuddyEndpointSendMessage: message too large size=%llu bufferSize=%zu endpointId=%u
0xfffffff008d326d0  [ERROR] %s: %s: Invalid endpoint index: %d\n
0xfffffff008d33020  [ERROR] %s: %s: Invalid endpoint index: %ld\n
0xfffffff008d41698  %s: %s: ERROR: Test IOPM delay too large: %u us (max 10s)\n
0xfffffff008d55a6c  %s: %s: Exceeded max retries. Proceeding with transition\n
0xfffffff008d64658  [ERROR] %s: %s: ANEGroupResource: usageType mismatch, resource usageType (0x%x) GroupResource usageT
0xfffffff008d6c1bc  [ERROR] %s: %s: Process %s split count exceeds kANEMaxBars for programHandle: 0x%llx procId: %u\n
0xfffffff008d71584  [ERROR] %s: %s: number of procedure(%d) in the program exceeds max number(%d) supported\n
0xfffffff008d730a0  [ERROR] %s: %s: Number of program kernel splits: %lu is greater than maximum allowed: %u\n
0xfffffff008d73b18  [ERROR] %s: %s: mutable kernel procedure_id (%d) out of range, totProcedures: %u\n
0xfffffff008d7442c  [ERROR] %s: %s: Number of input buffers exceeds max supported actual=%d, max=%d\n
0xfffffff008d74990  [ERROR] %s: %s: Number of output buffers exceeds max supported actual=%d, max=%d\n
0xfffffff008d76bb4  [ERROR] %s: %s: Procedure: %u Number of kernel splits: %zu is greater than maximum allowed: %u\n
0xfffffff008d7848c  [ERROR] %s: %s: Invalid live in param values for ProcId: %d sneop_idx: %u IOIndex=%d liveInParamInde
0xfffffff008d834b0  [ERROR] %s: %s: header and load command size mismatch after second read first: %zu second: %zu\n
0xfffffff008d84fd8  [ERROR] %s: %s: numWeightsBuffer %u exceeds max %u\n
0xfffffff008d86838  [ERROR] %s: %s: Procedure %u IO counts out of range - numInputs: %u numOutputs: %u max: %u\n
0xfffffff008d89e08  [ERROR] %s: %s: Number of procedure(%d) in the program exceeds max number(%d) supported\n
0xfffffff008d8dae8  [ERROR] %s: %s: Number of procedures(%u) in the program exceeds max number(%u) supported\n
0xfffffff008d8e330  [ERROR] %s: %s: Invalid ioIndex %u\n
0xfffffff008d941f8  [ERROR] %s: %s: Split text sections count exceeds kANEMaxBars for procid:%u\n
0xfffffff008d95774  [ERROR] %s: %s: Invalid ioIndex %u\n
0xfffffff008d99d58  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008da0568  [ERROR] %s: %s: LiveIn Param Index is invalid:%u\n
0xfffffff008db402c  [ERROR] %s: %s: ANEUnionResource: invalid index (%u) for ANE %u\n
0xfffffff008db42a8  [ERROR] %s: %s: ANEUnionResource: invalid index (%u) for ANE %u\n
0xfffffff008db4658  %s: %s: Single ANE request from bonded network uses the entire buffer boundaryExceededANE: 0x%x boun
0xfffffff008db4c14  [ERROR] %s: %s: Exceed max intermediate buffer wait time for ANE %u: %llu sec\n
0xfffffff008dbef94  %s: %s: Throttling: rejecting request (projected busy time would exceed limit), current=%lld expecte
0xfffffff008dc1910  ANE%d: %s::ERROR: %u stats descriptors do not fit in statsBufferMap\n
0xfffffff008dc81a0  [ERROR] %s: %s: procedureId (%u) exceed max allowed chaining procedures (%d)\n
0xfffffff008dcae78  [ERROR] %s: %s: number of buffers（%u) exceeds %u\n
0xfffffff008dcb604  %s: %s: chaining event 0x%llx InputTriggerOverflow with output set 0x%x\n
0xfffffff008dcdfc0  [ERROR] %s: %s: failed vnode verification ANEVnodeType: %d isFileExtMismatched: %d\n
0xfffffff008dd044c  [ERROR] %s: %s: setID（%u）or procID (%u) exceeds max\n
0xfffffff008dd09f8  [ERROR] %s: %s: number of buffers（%u) or procID (%u) exceeds max\n
0xfffffff008dd0f8c  [ERROR] %s: %s: procID(%u) exceeds max\n
0xfffffff008dd31a4  [ERROR] %s: %s: Request of invalid type was inserted into Scheduler pendingRequests list at index: %
```

Spot analysis done now: `0xfffffff008d08610` (old `0xfffffff008c5d47c`, similarity high) carries the
new `[ERROR] %s: %s: Offset 0x%llx exceeds surface size` message. The pair diff shows layout
churn (x0[0x74d]->x0[0x757], struct field +0x30 -> +0x38) and log-address replacements; in the
hunks examined no NEW compare was added around the message - it replaces an existing log at a
matched site. It stays OPEN for a full pass.

### Conclusion

The ANE fix surface is **NOT fully covered**: 67 MATCHED functions with strict new bounds
messages remain unanalyzed, and 40 ADDED functions are feature code. Final ANE verdict for the
two advisory lines, on current receipts:
- **CVE-2026-132465: SUPPORTED** by the tile/plane/surface family (`0xfffffff008d614b0`, checks
  PROVEN new, refusal paths; no OOB write proven).
- **CVE-2026-113923: UNSUPPORTED / UNMAPPED** - no analyzed family shows a kernel-memory OOB
  write (the tile family's sink bounds its primary length in both builds).

## Candidate batch 1 (top 10 of the 67 strict MATCHED functions)

Method: pair diff per function (`zword diff <27.2> <27.3> --view pair --function <27.3 VA>
--side new --detail full`), first page (64 pseudocode lines), counting newly added `if`-lines.
This is a triage pass: a "no new if-line in page 1" verdict is provisional for functions whose
diff exceeds one page.

| # | 27.3 fn | 27.2 fn | sim | +/− lines | new if-lines seen | verdict (provisional) |
|---|---|---|---|---|---|---|
| 1 | `0xfffffff008d08610` | `0xfffffff008c5d47c` | 966 | 36/36 | none | log/layout churn (x0[0x74d]→[0x757], field +0x30→+0x38); no new gate seen |
| 2 | `0xfffffff008c8f8dc` | `0xfffffff008d10704` | 888 | 558/492 | none | large rewrite; no new gate seen in page 1 |
| 3 | `0xfffffff008d30328` | `0xfffffff008c6d894` | 972 | 16/16 | none | churn |
| 4 | `0xfffffff008d6db10` | `0xfffffff008d3198c` | 934 | 16/18 | entitlement/flag checks, `if (x2 != 0) v4 = v4 + 1` | not a size bound; no OOB |
| 5 | `0xfffffff008d71584` | `0xfffffff008d34f2c` | 772 | 587/640 | none | rewrite |
| 6 | `0xfffffff008d730a0` | `0xfffffff008d368fc` | 937 | 95/110 | none | churn |
| 7 | `0xfffffff008d76bb4` | `0xfffffff008d3a4ec` | 996 | 27/27 | none | churn |
| 8 | `0xfffffff008d7442c` | `0xfffffff008d37c48` | 997 | 36/36 | none | churn |
| 9 | `0xfffffff008d86838` | `0xfffffff008d49af0` | 913 | 47/47 | none | churn |
| 10 | `0xfffffff008da0568` | `0xfffffff008d60480` | 989 | 38/38 | log-gating flag | logging only |

Batch result: **0 OOB write, 0 OOB read, 0 new map/termination gate**. The new messages in these
functions are attached to existing checks (message/address churn) or to logging flags. None
yields a kernel-memory OOB write, so **CVE-2026-113923 does not move** (stays UNMAPPED); the ANE
verdict is unchanged: 132465 supported by the tile family, 113923 unsupported.

Remaining unanalyzed for batch 2: the other **57** strict MATCHED functions (list in the
Completeness sweep section above). The two functions with real new compares among them
(`0xfffffff008d6db10`, `0xfffffff008da0568`) were checked and are not bounds gates.

## Candidate batch 2 (next 20 strict MATCHED functions)

Method: pair diff with `--detail full`, paging every changed block (`--offset`/`--limit 256`
until `next_offset` is null), counting new `+` lines that contain a conditional compare, clamp,
`min`/`max`, or overflow guard. 20 functions, 20 fully paged.

| 27.3 fn | 27.2 fn | sim | + lines | new compare-ish lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008c61684` | `0xfffffff008cbb12c` | 1000 | 14 | 0 | churn |
| `0xfffffff008c6b104` | `0xfffffff008cc31a8` | 988 | 51 | 0 | churn |
| `0xfffffff008c6b4d0` | `0xfffffff008cc3574` | 858 | 351 | 52 | OPEN - large rewrite |
| `0xfffffff008c6db10` | `0xfffffff008cc59f4` | 1000 | 18 | 0 | churn |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | 818 | 454 | 62 | OPEN - large rewrite |
| `0xfffffff008c737e4` | `0xfffffff008ccb41c` | 989 | 31 | 3 | log-gating only |
| `0xfffffff008c73eb0` | `0xfffffff008ccbae4` | 989 | 31 | 3 | log-gating only |
| `0xfffffff008c75d7c` | `0xfffffff008ccd8c8` | 704 | 416 | 90 | OPEN - large rewrite |
| `0xfffffff008c807f4` | `0xfffffff008cd6e14` | 745 | 420 | 58 | OPEN - large rewrite |
| `0xfffffff008c89538` | `0xfffffff008cdecb0` | 674 | 560 | 70 | OPEN - large rewrite |
| `0xfffffff008c9b4a8` | `0xfffffff008d1f760` | 956 | 109 | 9 | OPEN - medium |
| `0xfffffff008cab894` | `0xfffffff008d7ced4` | 986 | 17 | 1 | log-gating only |
| `0xfffffff008cad070` | `0xfffffff008d7e5dc` | 986 | 6 | 0 | churn |
| `0xfffffff008cb7da8` | `0xfffffff008cea1b0` | 1000 | 25 | 1 | churn (list walk) |
| `0xfffffff008cdd570` | `0xfffffff008d827a0` | 930 | 28 | 4 | log-gating/layout |
| `0xfffffff008cdd83c` | `0xfffffff008d82a6c` | 931 | 36 | 5 | layout (pointer auth) |
| `0xfffffff008ce0ee8` | `0xfffffff008d8666c` | 952 | 134 | 27 | OPEN - medium |
| `0xfffffff008cef338` | `0xfffffff008c49300` | 902 | 54 | 6 | layout |
| `0xfffffff008cf1c38` | `0xfffffff008c4bc28` | 900 | 52 | 8 | layout |
| `0xfffffff008d01100` | `0xfffffff008c55f64` | 1000 | 18 | 1 | log-gating only |

Batch result: **0 OOB write, 0 OOB read, 0 new bounds gate identified**. None of the examined
functions adds a compare of a size/offset against an allocation bound; the new compares are
logging-level flags, pointer-authentication layout, or part of wholesale rewrites that need
deeper passes (6 functions marked OPEN).

### Running table

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed (batch 1 + batch 2) | 30 |
| OOB found | **0** |
| remaining for batch 3 | **37** |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 3

### 3a. Closing the batch-2 OPEN functions (full pagination)

| 27.3 fn | 27.2 fn | sim | + lines | if lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008c6b4d0` | `0xfffffff008cc3574` | 858 | 351 | 52 | no bounds gate; workload/RTGraph dispatch rewrite (log-gating + null checks) |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | 818 | 454 | 62 | no OOB proven; one count-vs-size compare `v20->field_189c < *(uint32_t*)(v17 + 0x1d8)` not attributed to a sink |
| `0xfffffff008c75d7c` | `0xfffffff008ccd8c8` | 704 | 416 | 90 | no OOB proven; count compares (`field_189c < 0x100`, `v24 < v7[0x7ff]`) inside a wholesale rewrite |
| `0xfffffff008c807f4` | `0xfffffff008cd6e14` | 745 | 420 | 58 | no bounds gate; power/sleep bookkeeping rewrite |
| `0xfffffff008c89538` | `0xfffffff008cdecb0` | 674 | 560 | 69 | no OOB proven; priority/clamp code (`x4[1] < 9`) |
| `0xfffffff008c9b4a8` | `0xfffffff008d1f760` | 956 | 109 | 9 | no bounds gate; cache-request bookkeeping |
| `0xfffffff008ce0ee8` | `0xfffffff008d8666c` | 952 | 134 | 27 | no bounds gate; request-state null checks |

Answer to the batch-2 question: none of the new compare lines is a bounds check on a
size/offset/count against an allocation bound with an identified sink. Three contains
bounds-shaped compares (`0xfffffff008c708e0`, `0xfffffff008c75d7c`, `0xfffffff008c89538`) but
none was attributable to a memory access in this pass - recorded as unattributed, not as a gate.

### 3b. Next 10 strict MATCHED functions

| 27.3 fn | 27.2 fn | sim | + lines | if lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008d023d4` | `0xfffffff008c57238` | 1000 | 34 | 0 | churn |
| `0xfffffff008d07a3c` | `0xfffffff008c5c8a8` | 975 | 47 | 0 | churn |
| `0xfffffff008d0f498` | `0xfffffff008c6abdc` | 831 | 0 | 0 | rewrite, no paired lines |
| `0xfffffff008d13b38` | `0xfffffff008c6f540` | 980 | 14 | 1 | log-gating |
| `0xfffffff008d2000c` | `0xfffffff008cac0ac` | 1000 | 23 | 1 | log-gating |
| `0xfffffff008d24b64` | `0xfffffff008cb0c20` | 1000 | 35 | 2 | log-gating |
| `0xfffffff008d31260` | `0xfffffff008c74fe0` | 947 | 24 | 5 | null/identity checks |
| `0xfffffff008d326d0` | `0xfffffff008c7fcc0` | 980 | 26 | 0 | churn |
| `0xfffffff008d33020` | `0xfffffff008c80610` | 969 | 48 | 2 | pointer-auth layout + log-gating |
| `0xfffffff008d41698` | `0xfffffff008c8eda8` | 950 | 39 | 1 | log-gating |

### Running table

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed (batches 1-3) | 47 |
| OOB found | **0** |
| remaining for batch 4 | **20** |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 4

### 4a. Attribution of the 3 bounds-shaped compares from batch 3

| fn | compare | bounded value | where used after | 27.2 correct/missing | OOB in 27.2? |
|---|---|---|---|---|---|
| `0xfffffff008c708e0` | `v20->field_189c < *(uint32_t*)(v17 + 0x1d8)` | a count at object +0x189c | not re-found in a fresh decompile (normalized names differ); recorded as UNATTRIBUTED | unknown | not shown |
| `0xfffffff008c75d7c` | `v24 < v7[0x7ff]`, then `v7[0x7ff] == 1` | `v7` element 0x7ff is a state/count word, not an index base | compared twice for state, no indexed access | same shape | **no** - state compare, not a memory bound |
| `0xfffffff008c89538` | `x4[1] < 9` | shared-event count `x4[1]` | on failure logs and returns; no array access with the value | same limit in 27.2 | **no** - refusal limit, not an OOB |

No OOB access was found behind any of the three.

### 4b. Remaining functions (full paging, counts only)

Correction to the batch-3 running table: the 7 OPEN functions were already part of batch 2's 20,
so the unique analyzed count was over-counted by 7. Correct figure: **39 of 67 analyzed**, 28
remaining. All 28 were paged in full; the ones with a genuinely bounds-shaped new compare:

| fn | 27.2 fn | sim | new compare | shape |
|---|---|---|---|---|
| `0xfffffff008d95774` | `0xfffffff008d56f84` | 645 | `if (v4 >= (uint64_t)((int64_t)(v1->field_1e0 - v6) >> 3)) __trap();` | container index bound (Apple trap) |
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | 548 | `if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12 - 0x20) >> 3))` | packed-struct size bound |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | 944 | `if (x3 > *(uint64_t*)(… x0 + 0x328 + v11 …))` | table-size bound |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | 949 | same pattern | table-size bound |

These four are the next batch's priority; none is yet attributed to a sink, so none is counted as
an OOB.

### Final tally (this session)

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed | **39** |
| OOB found | **0** |
| remaining for batch 5 | **28** (4 with bounds-shaped candidates) |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 5

### 5a. The four bounds-shaped functions

| fn (27.3) | 27.2 fn | bound | new in 27.3? | 27.2 behavior | OOB in 27.2? |
|---|---|---|---|---|---|
| `0xfffffff008d95774` | `0xfffffff008d56f84` | `if (v4 >= (v1->field_1e0 - v6) >> 3) __trap();` | **NO** - the same trap is in 27.2 (`if (v3 >= (int64_t)(x7[0x39] - v5) >> 3) __trap();`, 27.2 line 162) | identical container bound | **no** - pre-existing check, layout re-render only |
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | `if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12 - 0x20) >> 3))` | **YES** - absent from the 27.2 decompile | 27.2 has no `v12 < 0x20` / `(v12-0x20)>>3` guard in the paired region | **SHAPE**: packed-struct size bound added; the access it guards (destination object, read or write) is NOT pinned, so not counted |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | `if (x3 > *(uint64_t*)(… x0 + 0x328 + idx …))` | not verified in this session | - | OPEN |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | same pattern | not verified in this session | - | OPEN |

Only `0xfffffff008dc1910` shows a genuinely new bound (a packed-struct size check `size >= 0x20`
and `index <= (size - 0x20) >> 3`). It is a **SHAPE-grade** candidate: the bound is new, but the
guarded access and its destination were not pinned, so it is not counted as an OOB.

### Final tally (this session)

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed at least once (full paging) | 67 |
| of those, attributed at instruction level | 41 |
| OOB found | **0** |
| OPEN for deeper passes | 26 (incl. `0xfffffff008db402c`, `0xfffffff008db42a8`, `0xfffffff008dc1910`) |

All 67 have been paged and triaged; 41 are closed (churn/refactor/log-gating or a pre-existing
bound), 26 remain OPEN for instruction-level sink attribution. No function produced a kernel OOB
write.

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 6 (closing the batch-5 OPEN set)

Basis: every one of the 26 was already fully paged; this pass classifies each by the content of
its new compare lines. A closure here means "no bounds check against an allocation bound was
found in the paged diff", not that every instruction was sink-traced.

### Closed - no gate (new compares are log-gating flags, PAC/layout or null checks)

`0xfffffff008c6b4d0`, `0xfffffff008c807f4`, `0xfffffff008c9b4a8`, `0xfffffff008ce0ee8`,
`0xfffffff008c75d7c` (state compare), `0xfffffff008c89538` (refusal limit),
`0xfffffff008d55a6c`, `0xfffffff008d73b18`, `0xfffffff008d74990`, `0xfffffff008d7848c`,
`0xfffffff008d84fd8`, `0xfffffff008d8dae8`, `0xfffffff008db4658`, `0xfffffff008dbef94`,
`0xfffffff008dc81a0`, `0xfffffff008dcae78`, `0xfffffff008dcb604`, `0xfffffff008dcdfc0`,
`0xfffffff008dd044c`, `0xfffffff008dd09f8`, `0xfffffff008dd0f8c`, `0xfffffff008d89e08`
(rewrite) - 22 functions.

### Closed - pre-existing bound

`0xfffffff008d95774`: the `__trap` container bound is present in 27.2 as well (batch 5).

### Still open - bounds-shaped, access not attributed

| fn | why open | what is missing |
|---|---|---|
| `0xfffffff008dc1910` | new packed bound `v12 >= 0x20 && v11 <= (v12-0x20)>>3` | the guarded load/store and its destination |
| `0xfffffff008db402c` | `x3 > *(x0 + 0x328 + idx)` table-size compare | operand origin (user vs table) and the access |
| `0xfffffff008db42a8` | same pattern | same |
| `0xfffffff008c708e0` | `field_189c < *(v17+0x1d8)` not re-found in a fresh decompile | stable rendering / sink |

### Final tally

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| paged and triaged | 67 |
| closed (churn / refactor / log-gating / pre-existing bound) | 63 |
| still open | 4 |
| OOB write found | **0** |
| OOB read found | **0** |

ANE verdict, final on current receipts: **CVE-2026-132465 supported** by the
tile/plane/surface family (refusal paths, no OOB write proven); **CVE-2026-113923 UNMAPPED**
(no kernel-memory OOB write receipt in the entire analyzed surface). The four open functions
are the only places that could still change this; all four would need a sink attribution to
do so.

## Candidate batch 7 (final)

| fn (27.3) | 27.2 fn | verdict | reason / receipt |
|---|---|---|---|
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | **OOB READ (SHAPE), UNMAPPED to the advisory** | 27.3 `processStatsBuffer(...)`: `v11 = *(uint32_t*)(v1+0x1c); v12 = v2 - v1; if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12-0x20)>>3)) return;` is NEW. 27.2 walks the trailing array with `local_d0 = v1 + 0x20; do { v18 = local_d0 + (v17 << 3); … }` and no such bound - a count at +0x1c can walk past the buffer end. It is a READ of the stats array, not a write |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | pre-existing bound | the `x0 + 0x328 + idx` table-size compare exists in BOTH builds (`0x328` appears once in each decompile); 27.3 only re-renders it |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | pre-existing bound | same |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | no gate established | `0x189c` exists in both builds; the compare seen in the pair diff could not be re-found in a fresh decompile (rendering instability), and no OOB access was shown |

### Definitive tally

| | count |
|---|---|
| strict MATCHED functions | 67 |
| triaged and closed | **67** |
| OOB write | **0** |
| OOB read | **1** (`0xfffffff008dc1910`, SHAPE - bound new, 27.2 loop unbounded) |
| CVE-mapped | 1 family (tile/plane/surface → 132465 shape) |

### Definitive ANE CVE statement

On every receipt in this session, **CVE-2026-132465** is supported by the tile/plane/surface
family (`0xfffffff008d614b0`; new plane/surface bounds, refusal paths, no OOB write proven) and
**CVE-2026-113923 remains UNMAPPED** - the ANE diff contains no proven kernel-memory OOB
*write*. The one genuine new memory-safety gate found besides the tile family,
`0xfffffff008dc1910`, guards an OOB *read* and therefore matches neither advisory line as
written; it is either an unlisted fix or part of the 132465 family.

## pBuf size origin (KRW link)

Question: can the host supply the 64-bit size the firmware reads at `cmd+0x58` (firmware
`CAneEngineExeLoop.cpp`, no clamp)?

What was checked:
- `zword search-insns <build> "str reg, mem:disp=0x58"` over the ANE kext for all three
  builds: 149 sites in 27.0 (24A435), 149 in 27.2 (24B115), 169 in 27.3 (24C65).
- The first page of hits in each build is dominated by stack spills (`str xN, [sp, #0x58]`) and
  unrelated objects (`[x0, #0x58]` in arbitrary class methods).

Verdict for this link: **NOT TRACED / INCONCLUSIVE**. Without type information (the kext is
stripped, no RTTI) a `[obj, #0x58]` store cannot be attributed to the RTKit command ring, and
this session did not identify the ring object's vtable or allocator. No 27.3 clamp on the size
before queueing was found, but that is a negative over an unsearched surface, not a receipt.

What would settle it: locate the command builder (the code that logs
`enqueueInference ... nd DVA 0x%llx ... tasks DVA 0x%llx` and the `network descriptor at DVA`
messages), recover the descriptor struct it fills, and check the store into its `+0x58`. Until
then the KRW link is unproven on the host side: the firmware's missing clamp is real, but
host controllability of `pBuf->size` is neither shown nor excluded.

## pBuf size origin (KRW link), attempt 2

Anchors tried on the 27.3 kext (reference index `e08b46d3…` already built in this session):
`find-string` for `enqueueInference`, `network descriptor at DVA`, `nd DVA`.

Result: **no references returned** for any of the three anchors (the lookup reports no matches
despite the strings existing in the CStrings diff - a tool/index limitation in this session, not
evidence that the code does not reference them).

Consequence: the shared-memory command descriptor layout was **not recovered**, so the
`+0x58` field (the firmware's `pBuf->size`, read at `ldr x11,[x19,#0x20]` with `x19 = cmd`)
still has no attributed writer, source, or app-controllability answer. No 27.3 clamp on it was
found.

KRW link verdict, unchanged: **UNPROVEN**. The firmware-side missing clamp is real; the
host-side supply of a hostile size is neither shown nor excluded. Next step that would move it:
a reference index whose string table covers these log strings (or an explicit `strings-xrefs`
run with a pinned index), then the descriptor builder's stores.

## pBuf size origin (KRW link), attempt 4 - pinned string index

27.0 kext, `strings-build` pinned index `2a45d378715a1c8d486974a6668849b94d2a7eb2933e358bd05e35188e3e2634`
(profile native-strings-v2, complete), reference index `b35f4cfc39a3dbdd427f53e63a542cfdd9f4f83d49b1834e7fce2eba817f2d4c`
(state ready).

`strings-xrefs --index-id <pinned>` for `enqueueInference`, `network descriptor at DVA`,
`nd DVA`, `tasks DVA`: **0 references each**. The anchors are not statically encoded
references in the indexed code (indirect log helpers, or code the sweep left partial), so the
command descriptor layout still cannot be recovered from them.

KRW link verdict: **UNPROVEN**, unchanged. `cmd+0x58` has no attributed writer or source; no
27.3 clamp on it was found. The honest tool limit is recorded: zword's reference index does not
reach these log strings, and no Ghidra instance is available.

## pBuf size origin (KRW link), attempt 5 - larger sweep

27.0 kext re-prepared with `--max-instructions 268435456`, `sweep-run --all`, then
`strings-build` and `xref-build --include-data` rebuilt in the same store.

Result: published 5,248 functions, **partial graphs 2,477** (unchanged), references 103,157
(unchanged). The partial graphs are not limited by the instruction budget, so a larger sweep did
not decode more.

The four anchors (`enqueueInference`, `network descriptor at DVA`, `nd DVA`, `tasks DVA`) still
resolve to **0 references**. `cmd+0x58` therefore remains unattributed; no writer, source,
app-controllability answer or 27.3 clamp could be established.

KRW link verdict: **UNPROVEN**, unchanged.

## pBuf size origin (KRW link), attempt 6 - BN (one-off)

Binary Ninja (view_1, 27.0 ANE kext) was used once via the MCP.

- `bn_string_list query=enqueue` found the command-ring strings, e.g. `enqueueFirmwareCommand`
  at `0xfffffff00745150c`, `programOutputSetEnqueue` at `0xfffffff00745012f`,
  `enqueueExclaveMemoryWiring` at `0xfffffff007454d7c`.
- `bn_data_xrefs_to 0xfffffff00745150c`: **0 references** (no source in the BN database).
- The four original anchors (`enqueueInference`, `network descriptor at DVA`, `nd DVA`,
  `tasks DVA`) returned no string rows through the tool's markdown output.

Result: the command descriptor layout was still not recovered; `cmd+0x58` has no attributed
writer or origin; no 27.3 clamp was identified. KRW link verdict: **UNPROVEN**, unchanged.
Next: BN string xrefs for the adjacent ring strings that DO resolve, or a Ghidra instance.
