# FINDINGS - apple neural engine

Group source: `01_apple_neural_engine`. One file per category; each section below is one agent report.


---

## CVE_RESOLUTION.md

# CVE_RESOLUTION.md — 01_apple_neural_engine: instruction-level resolution of the two ANE CVEs

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact; re-verify before trusting.
>
> Companion: `FINDINGS.md` (same folder) proves the fix families are NEW (check strings absent
> in 27.0/27.2, present in 27.3). This document asks what each check blocks and which CVE it fits.
>
> Binaries (decompressed Mach-O kexts): `…/ane/24B115/…` (27.2, `68cb3651…e072f`),
> `…/ane/24C65/…` (27.3, `12fe62e1…30cfed`), `…/ane/24A435/…` (27.0). Tool: zword v0.2.2.
> Advisory: iOS 27.3, https://support.apple.com/en-us/150141
> - CVE-2026-132465: OOB write, bounds checking, "unexpected system termination".
> - CVE-2026-113923: OOB write, bounds checking, "unexpected system termination or **corrupt
>   kernel memory**".
>
> Grades: PROVEN = both-side instruction/pseudocode decisive for the defect and the CVE impact ·
> CONFIRMED = fix site proven, impact matches the CVE wording · SHAPE = fix proven, CVE by shape
> only · UNMAPPED = no defensible assignment.

## 1. F1 — tile / plane / surface checks (`0xfffffff008d614b0` ↔ 27.2 `0xfffffff008d26fd8`)

### 1a. What is written and where (27.2, vulnerable)

The function is the ClientResource create/map path of the ANE surface resource (27.3 log
strings: `Shared chaining ClientResource[surfaceID=%u]: planeOffset=… clientAlignedOffset=…
memDescLen=…`, `Tile regions outside plane …`, `Tile regions exceed surface …`). The tile
offsets come from the surface's plane metadata and are turned into per-tile data/meta offsets
that are later handed to the DART mapping path (`dartMap[aneId=%u surfaceID=%u usageType=%u]:
dartAddress=0x%llx offset=0x%llx finalAddr=0x%llx mapper=%p` is in the same kext).

27.2 pseudocode (pair diff, `-` side; function `0xfffffff008d26fd8`): the tile arithmetic is
computed and consumed without any comparison against `planeSize`/`surfaceSize`:

```
-  uint64_t v129 = (int32_t)(v127 << 3);
-  v128 = *(uint64_t*)(… v129 - 0xff7ffc4b0 …);
-  local_200 = local_160;
-  local_210 = v32[0x25];
```

(i.e. the 27.2 block reads plane fields and forwards them to the mapping call; no `cmp` against
the plane/surface size exists in the paired region).

### 1b. The 27.3 check (exact conditions)

Pair diff `+` side, function `0xfffffff008d614b0`:

```
uint32_t v128 = fn_3711(v1, plane);   uint32_t v129 = fn(v1, plane);   uint32_t v130 = fn(v1, plane);
uint64_t v131 = local_178;                       // planeSize
if (v129 < v128 || v130 < v128)                  -> "Tile regions outside plane"
uint64_t v135 = v129 - v128;
if (v135 >= (uint32_t)v131)                      -> "Tile regions outside plane"
uint64_t v136 = v130 - v128;
if (v136 >= (uint32_t)v131)                      -> "Tile regions outside plane"
uint64_t v146 = *(uint64_t*)(v38 + 0x88);        // surfaceSize
if (v123 + v107 > v146 || v138 + v124 > v146)    -> "Tile regions exceed surface"
```

So the blocked conditions are: `dataOffset < planeOffset`, `metaOffset < planeOffset`,
`dataOffset - planeOffset >= planeSize`, `metaOffset - planeOffset >= planeSize`, and
`dataOffset + dataSize > surfaceSize || metaOffset + metaSize > surfaceSize`.
Every one is a comparison of an offset/size derived from the request against the real
allocation bounds.

### 1c. Impact fit

A miss lets tile regions lie outside the surface's plane and outside the surface allocation;
those offsets feed the mapping of the surface buffer. That is a kernel-side memory access with
attacker-influenced offset/size, which fits **CVE-2026-113923** ("corrupt kernel memory")
better than 132465. It also produces a refusal path (`return error` after logging), which is
the termination-only shape of 132465.
Reachability: 5 callers in the kext; surfaces are app-owned IOSurfaces; ANE is reachable via
CoreML and the ANE user client (`ANEDriver`, type 1 verified openable).
Grade: **SHAPE (CVE-113923)**. Falsifier: if `dataOffset/metaOffset` are clamped to the surface
before the mapping call on 27.2 (no such `cmp` in the paired region today), or if the DART
mapper rejects the out-of-range IOVA independently, the corrupt-kernel-memory claim dies and the
family demotes to 132465 (termination).

## 2. F3 — liveInParam bounds (`0xfffffff008d7cb5c`, `0xfffffff008d7d698`)

### 2a. What is written and where (27.2)

`buildFirmwareProcedureCallCacheRequest` / `…CallRequest` accumulate a live-in parameter offset
into a driver-owned array:

```
27.2 (pair diff `-` side):
-  uint64_t v78 = (v59 << 3) + (uint64_t)(uint32_t)v53 * 0xb40 + 0xa78;
-  uint64_t *v80 = (uint64_t *)(v78 == v79 ? v52 + v79 : …);
-  uint64_t v81 = *v80 * v67;
-  if ((v81 & 7) != 0) { … error … }
-  uint64_t *v85 = (uint64_t *)(local_e8 + v59 * 8);
-  uint64_t v86 = *v85 + v81;
-  *v85 = v86;
```

So the 27.2 code (a) reads a descriptor at `procBase + procIndex*0xb40 + 0xa78`, (b) multiplies
its value by a stride with NO overflow check, (c) checks only 8-byte alignment, (d) stores the
accumulated offset into `local_e8[idx]`. The destination array is driver heap (allocated by
the kext); the stored offset is later used to address program buffers.

### 2b. The 27.3 check

The multiply is replaced by a call to the new helper `computeLiveInParamDynamicOffset`
(`sub_fffffff008d7e820`), whose pseudocode is:

```
if ((x0 >> 63) & 1) return 0xe00002c2;          // negative value
*x2 = x0 * x1;
if (__multiply_high_64(x0, x1) == 0) return 0;  // no 64-bit overflow
return 0xe00002c2;                              // overflow
```

and the caller rejects on a non-zero result with
`ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x`. 27.3 additionally has the string
`liveInParam offset 0x%llx is outside its buffer (size 0x%llx)` (site not yet pinned).

### 2c. Impact fit

A wrapping multiply turns a small index into a huge offset that is stored and later used as a
buffer offset, i.e. a kernel-memory OOB write/read with attacker-influenced value. Fits
**CVE-2026-113923** best. Reachability: procedure descriptors parsed from the app-supplied
program (CoreML/ANE user client).
Grade: **SHAPE (CVE-113923)**. Falsifier: if the stored offset is only ever compared (never
used as an address), the impact is a refusal, and the family moves to 132465.

## 3. F2 — plane id range (`0xfffffff008cd4ed0` ↔ 27.2 `0xfffffff008d0713c`)

- 27.3-only string `%s: plane id %u out of range` (0 in 27.0/27.2), in
  `ZinRtDeserializeUtil::HandleOperationCommand`.
- Both-side receipt: the pair diff shows only string-address churn; the block referencing the
  new string was not decoded, and `zword xrefs` found no static reference (reference index
  partial). The exact compare/register is NOT receipted.
- Impact: a range refusal in a deserializer → termination shape.
- Grade: **UNMAPPED (132465 by shape only)**. Falsifier: pinning the compare (full reference
  index) and showing it guards an index into a kernel array.

## 4. F4 / F6 — checked-arithmetic and uANE buffer-bound strings

27.3-only strings (`Addition overflow`, `Add immediate overflow`, `Subtraction underflow`,
`Multiplication overflow`; `uANE: IO buffer %s wants 0x%zx bytes but the bound resource is only
0x%llx`; `uANE: SNE variable IO buffer %lld is only %llu bytes`; `uANE: procedureId %u out of
range`). No function VA has been pinned to them yet, so no both-side claim is made.
Grade: **UNMAPPED**. Falsifier: pinning each string to a function and showing the guarded index
feeds a kernel write.

## 5. Summary

| family | 27.2 site | 27.3 site | blocked condition | impact | CVE | grade |
|---|---|---|---|---|---|---|
| tile/plane/surface | `0xfffffff008d26fd8` | `0xfffffff008d614b0` | offset < planeOffset; offset-planeOffset ≥ planeSize; offset+size > surfaceSize | kernel access outside surface with attacker offsets | 113923 | SHAPE |
| liveInParam | `0xfffffff008d40108` / `0xfffffff008d40bf8` | `0xfffffff008d7cb5c` / `0xfffffff008d7d698` + `sub_fffffff008d7e820` | negative value; 64-bit multiply overflow | wrapped offset stored and used as buffer offset | 113923 | SHAPE |
| plane id | `0xfffffff008d0713c` | `0xfffffff008cd4ed0` | plane id ≥ limit (exact compare not pinned) | bounds refusal | 132465 (shape) | UNMAPPED |
| checked arithmetic | — | strings only | overflow/underflow | unknown | — | UNMAPPED |
| uANE buffer bounds | — | strings only | bound-resource size / index range | unknown | — | UNMAPPED |

Honest bottom line: F1 and F3 are the only families whose both-side pseudocode shows an
unchecked operation becoming a bounded one, and both shape-match **CVE-2026-113923**; no family
yet has the instruction-level destination proof needed for PROVEN, and **CVE-2026-132465 has no
mapped family**.


---

## FINDINGS.md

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
