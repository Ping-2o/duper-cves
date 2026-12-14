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
