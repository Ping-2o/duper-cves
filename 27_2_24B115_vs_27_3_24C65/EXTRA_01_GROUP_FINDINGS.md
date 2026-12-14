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
