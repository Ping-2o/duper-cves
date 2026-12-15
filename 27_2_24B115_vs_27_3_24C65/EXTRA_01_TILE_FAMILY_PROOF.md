# TILE_FAMILY_PROOF.md — instruction-level proof of the ANE tile/plane/surface family

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact; re-verify before trusting.
>
> Companion: `FINDINGS.md` (families are new), `CVE_RESOLUTION.md` (family→CVE grades).
> Binaries: `…/ane/24B115/…` (27.2, `68cb3651…e072f`), `…/ane/24C65/…` (27.3,
> `12fe62e1…30cfed`), `…/ane/24A435/…` (27.0). Tool: zword v0.2.2.
>
> Verdict up front: the missing checks are **PROVEN**; an **OOB kernel write is NOT proven**.
> The primary checked quantity is bounded again downstream in BOTH builds at the sink
> (`field_0 > x0[?]+0x20`, see §4), so the defensible CVE fit is CVE-2026-132465 (termination)
> and CVE-2026-113923 remains SHAPE only for the second quantity. See §6.

## 1. Sites

| build | function | size | receipt |
|---|---|---|---|
| 27.3 | `0xfffffff008d614b0` | 5976 B | pair diff (similarity 770 vs 27.2) |
| 27.2 | `0xfffffff008d26fd8` | 5092 B | pair diff old side |
| 27.0 | `0xfffffff008c2cf00` | — | prior receipt; the four strings are absent (below) |

String presence (`strings -a | grep -c`): `Tile regions outside plane`, `Tile regions exceed
surface`, `Shared chaining resource cannot be multi-planar` = **0 in 24A435, 0 in 24B115,
1 each in 24C65**. So the 27.0 and 27.2 builds have the same absence.

## 2. Every added compare/branch in 27.3 (instruction level)

From the 27.3 graph (`zword decompile 12fe62e1… 0xfffffff008d614b0 --detail full` → graph
artifact `e19a3b52…7bdde73`, read back by artifact id).

### 2a. Plane-relative checks (refusal block at `0xfffffff008d62640` → string `0xfffffff007495c91`)

`0xfffffff007495c91` resolves (read-native-bytes) to
`[ERROR] %s: %s: Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`.

```
0xfffffff008d61fcc  bl $+0x74bb0        ; v128 = getter(surface, plane)   (planeOffset candidate)
0xfffffff008d61fe0  bl $+0x74bec        ; v129 = getter(...)             (dataOffset)
0xfffffff008d61ff4  bl $+0x74bc8        ; v130 = getter(...)             (metaOffset)
0xfffffff008d61ffc  cmp w24, w23
0xfffffff008d62000  ldr x12, [sp, #0x98] ; planeSize
0xfffffff008d62004  b.lo $+0x638       ; if (w24 < w23) -> 0xfffffff008d62640
0xfffffff008d62008  cmp w0, w23
0xfffffff008d6200c  b.lo $+0x630       ; if (w0  < w23) -> 0xfffffff008d62640
0xfffffff008d62010  sub x23, x25, x27  ; v135 = dataOffset - planeOffset
0xfffffff008d62014  cmp x23, w12
0xfffffff008d62018  b.hs $+0x624       ; if (v135 >= planeSize) -> 0xfffffff008d62640
0xfffffff008d6201c  mov w9, w12
0xfffffff008d62020  sub x24, x8, x27   ; v136 = metaOffset - planeOffset
0xfffffff008d62024  cmp x24, x9
0xfffffff008d62028  b.hs $+0x614       ; if (v136 >= planeSize) -> 0xfffffff008d62640
```

### 2b. Surface check (refusal block at `0xfffffff008d62878` → string `0xfffffff007495dd4`)

`0xfffffff007495dd4` resolves to
`[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`.

```
0xfffffff008d62164  add w23, w21, w23   ; v107 = base106 + v135
0xfffffff008d62168  add w21, w21, w24   ; v124 = base106 + v136
0xfffffff008d6216c  add x9, x28, w21
0xfffffff008d62170  ldr x8, [x20, #0x88] ; surfaceSize
0xfffffff008d62174  cmp x9, x8
0xfffffff008d62178  b.hi $+0x6fc       ; if (v28 + v124 > surfaceSize) -> 0xfffffff008d62878
0xfffffff008d6217c  add x9, x27, w23
0xfffffff008d62180  cmp x9, x8
0xfffffff008d62184  b.hi $+0x6f0       ; if (v27 + v107 > surfaceSize) -> 0xfffffff008d62878
```

Both sums are 32-bit adds (`w`), zero-extended into the 64-bit compare (`add x9, x28, w21`) —
so the sums themselves can wrap before the compare (a residual weakness, noted in §7).

## 3. Origin of each checked quantity

| quantity | origin |
|---|---|
| planeOffset / dataOffset / metaOffset | three getter calls on the surface/plane object at `0xfffffff008d61fcc/fe0/ff4` (thunks `$+0x74bb0/74bec/74bc8`); plane metadata is IOSurface plane info |
| planeSize (`x12`, `local_178`) | same object, loaded to the stack at `[sp, #0x98]`; 27.3 log calls it planeSize |
| surfaceSize (`x8`, `v146`) | `[x20, #0x88]` (resource object field, loaded at `0xfffffff008d614dc` into x22 and re-read at `0xfffffff008d62170`) |
| tile data/meta sizes | request/resource descriptor fields, added into the sums at `0xfffffff008d62164/68` |

## 4. Downstream sink

The checked values are packed into a parameter block and handed to the ClientResource
create/map sink:

```
27.3 (0xfffffff008d614b0):
  *(uint64_t*)(sp - 0x108) = (uint32_t)v123;     // plane-relative length 1
  *(uint64_t*)(sp - 0x100) = (uint32_t)v107;     // plane-relative length 2
  …
  sub_fffffff008d972e4(v117, sp - 0x108, 0)      // sink
27.2 (0xfffffff008d26fd8):
  *(uint64_t*)(sp - 0x108) = (uint32_t)v115;
  …
  sub_fffffff008d58ab0(v109, sp - 0x108, 0)      // sink counterpart
```

Sink validation exists in BOTH builds (decompiled, same structure):

```
27.3 sub_fffffff008d972e4 ("create"):       27.2 sub_fffffff008d58ab0:
  if ((int32_t)x1->field_40 >= 0x1021) refuse;  if ((int32_t)x1->field_40 >= 0x1021) refuse;
  if (x1->field_0 > *(uint64_t*)(x0[0xa] + 0x20)) refuse;
                                               if (x1->field_0 > *(uint64_t*)(x0[5] + 0x20)) refuse;
```

So `field_0` (= the first plane-relative length) is bounded against a resource size in the
vulnerable build too. The second value (`sp-0x100`) is not read by this sink frame
(`pad_8[0x38]`), but `x1` is forwarded to `sub_fffffff008d96e04(v15, x0, x1)`; its deeper use is
NOT pinned in this session.

No DART IOVA store, HW register write, memcpy destination, kalloc size or array index has been
instruction-proven to consume the unchecked tile offsets in this session. The destination object
is the ClientResource create parameter block → memory descriptor / map setup.

## 5. What 27.2 did instead (both-side)

- 27.2 pseudocode of the paired region (pair diff `-` side, `0xfffffff008d26fd8`): the tile
  arithmetic and the plane/resource field reads are present, but there is no `cmp` against
  planeSize or surfaceSize anywhere in the paired region; the values are copied into locals and
  forwarded to the sink (`v112 = local_150; … local_208 = v112;`).
- 27.2 strings: all four 27.3 checks are absent (grep count 0).
- 27.0 (`0xfffffff008c2cf00`): same string absence (0), i.e. the checks never existed before 27.3.

## 6. Verdict

- **Missing checks: PROVEN** (27.3 instructions and refusal strings above; absent in 27.2/27.0).
- **OOB write: NOT PROVEN.** No unchecked kernel write consuming the tile offsets is pinned.
  The one value that reaches a validated sink is re-bounded in 27.2 as well.
- **Destination object:** ClientResource create parameter block → memory descriptor / DART map
  (`sub_fffffff008d972e4` 27.3 / `sub_fffffff008d58ab0` 27.2).
- **CVE fit:** CVE-2026-132465 (termination) is the defensible floor (bounds refusal paths).
  CVE-2026-113923 ("corrupt kernel memory") stays **SHAPE only** for the second quantity
  (`sp-0x100`) until its deeper consumer is pinned.
- **Attacker influence:** planeOffset/planeSize/plane info are settable through the public
  IOSurface API (`kIOSurfacePlaneInfo` with `kIOSurfacePlaneOffset`/`Size`/`BytesPerRow`/
  `Width`/`Height`); the tile offsets are ANE request fields (HYPOTHESIS-grade).

## 7. Residual observations (not fixes, not claims)

- The surface compare uses 32-bit sums zero-extended into a 64-bit compare
  (`add w23, w21, w23`), so a wrap of `base + offset` could still pass the 27.3 check.
- The plane checks compare `w` (32-bit) getters against `w` plane fields; a plane offset above
  4 GiB is truncated by the getter's return type if it is 32-bit.
- Both are candidate unfixed siblings for a future report, not CVE assignments.

## 8. Falsifiers

- If `sub_fffffff008d96e04` uses `x1+8` (the second length) as a pointer/size without a bound,
  the 113923 grade rises; if it bounds it, 113923 drops to UNMAPPED for this family.
- If a device oracle shows a panic/data-abort inside this function's mapping path with the
  trigger values of `amskiy/poc_a1_tile_surface.m`, the OOB-write verdict flips to PROVEN.

## 9. Sink analysis

### 9a. What the sink does (both builds, decompiled)

Sink is the static `create` factory: 27.2 `sub_fffffff008d58ab0` ↔ 27.3 `sub_fffffff008d972e4`
(same structure, same line numbers in the decompiled text):

```
if ((int32_t)x1->field_40 >= 0x1021) refuse;            // count (log line 0x79)
if (x0 == 0) refuse;                                    // (log line 0x7a)
if (x1->field_0 > *(uint64_t*)(x0[5]  + 0x20)) refuse;  // 27.2 (log line 0x7c)
if (x1->field_0 > *(uint64_t*)(x0[0xa]+ 0x20)) refuse;  // 27.3, same check, x0 layout moved
uint64_t *v11 = sub_fffffff008da1b24(0x228);           // FIXED 0x228-byte allocation (kalloc)
*v11 = __aarch64_pointer_auth_da_sign__(0xfffffff008004810, …);   // vtable
sub_fffffff008d585d0(v11 + 3, x0, x1);                  // 27.3: sub_fffffff008d96e04(v15, x0, x1)
```

No `memcpy`, no allocation sized by `x1->field_0`/`x1->field_8`, no HW-register write of the
lengths inside the sink frame. The allocation is a constant 0x228 bytes.

### 9b. Where the lengths go (constructor, 27.2 `sub_fffffff008d585d0`)

```
v1->field_70 = x2->field_0;     // first length
v1->field_60 = x2->field_8;     // second length   ← the quantity the 27.3 caller checks less
v1->field_40 = x2->field_40;    // count
x0->field_88 = x2->field_88;    // surfaceSize (the value 27.3 compares against)
```

They are stored in the ClientResource object, not dereferenced. The consumers of the object's
`+0x60`/`+0x70` fields (the map phase) were NOT pinned in this session.

### 9c. The pre-existing 27.2 bound

`x1->field_0 > *(x0[5]+0x20)` bounds the FIRST length against a size reached through the
resource manager at `x0[5]` (27.3: `x0[0xa]`). It does **not** bound `x1->field_8` (second
length), nor the plane-relative relationship (`offset < planeOffset`,
`offset - planeOffset` vs `planeSize`) that the 27.3 caller adds.

### 9d. Does the second quantity reach a write or read past an allocation?

**No receipt supports it.** The arithmetic at the 27.3 check is
`v107 = (uint32_t)base106 + v135`, `v124 = (uint32_t)base106 + v136`, compared as
`x28 + w21 > surfaceSize` and `x27 + w23 > surfaceSize`. The values are then packed into the
params block (`sp-0x108`, `sp-0x100`) and stored in the resource object. No instruction that
uses them as a pointer, index, copy destination or DMA address was pinned. The honest verdict
is therefore **map / termination, not kernel-memory corruption**: the family fits
CVE-2026-132465 (bounds refusal / unexpected termination) and does **not** fit
CVE-2026-113923 ("corrupt kernel memory") on the current receipts.

### 9e. DART

The same kext logs `dartMap[aneId=%u surfaceID=%u usageType=%u]: dartAddress=0x%llx
offset=0x%llx finalAddr=0x%llx mapper=%p`, and the surfaceSize stored at the resource's `+0x88`
is exactly the value the 27.3 check compares against. If the lengths reach the DART map as
IOVA offsets, an out-of-range IOVA has no DART translation and faults (termination), which is
the mechanism reason for the 132465 fit. This is not fully proven because the consumer is
unpinned; it is the recorded reason the OOB is not reachable, not a proof that the values reach
DART.

### 9f. Verdict per quantity

| quantity | 27.2 receipt | 27.3 receipt | verdict | CVE fit |
|---|---|---|---|---|
| planeOffset vs dataOffset/metaOffset | `0xfffffff008d26fd8` pseudocode, no compare | `0xfffffff008d62004/0c b.lo` | **PROVEN** new check; refusal only | 132465 |
| dataOffset/metaOffset − planeOffset vs planeSize | same | `0xfffffff008d62018/28 b.hs` | **PROVEN** new check; refusal only | 132465 |
| first length (`field_0`) | bounded at sink `0xfffffff008d58ab0` (`x0[5]+0x20`) | bounded at caller `0xfffffff008d62178 b.hi` + sink | **PROVEN** bounded both builds | 132465 |
| second length (`field_8`) | no bound at sink | caller `0xfffffff008d62184 b.hi` vs surfaceSize | **SHAPE**: consumer unpinned, no write receipt | 113923 NOT SUPPORTED |

### 9g. field_8 consumer

**Method.** The ClientResource is the object initialised by `sub_fffffff008d58308(x0)` (27.2), which
signs its vtable at `*x0 = auth_da_sign(0xfffffff008004778, …)`. That vtable was decoded from the
27.2 binary (auth rebase: target = `0xfffffff007000000 + (raw & 0xffffffff)`): 30 code slots,
`0xfffffff008d54974` … `0xfffffff008d88554`. All 30 methods were decompiled
(`zword decompile <27.2> <VA> --text`).

**Result.** No method reads the object's `+0x60` / `+0x70` / `+0x88` fields (no `#0x60]`,
`#0x70]`, `#0x88]` access in any of the 30), and none uses the constructor's struct shape
(`s_fffffff008d585d0_1`: `field_3c/40/48/58/60/68/70/88/160`). The only stores of the two lengths
remain the constructor's (27.2 `0xfffffff008d585d0`: `v1->field_70 = x2->field_0;`
`v1->field_60 = x2->field_8;`; 27.3 `sub_fffffff008d96e04` counterpart). No later consumer was
located in the virtual-method set.

**Apple's fix placement.** The 27.3 checks sit in the caller that validates the request before
the object is built (`0xfffffff008d62178` / `0xfffffff008d62184 b.hi`), not at a consumer site.
So the fix validates where the values enter, not where they are used.

**Checked surface / limits.** Checked: the two create factories (`0xfffffff008d58ab0` /
`0xfffffff008d972e4`), their constructors (`0xfffffff008d585d0` / `sub_fffffff008d96e04`), and all
30 ClientResource vtable methods in 27.2. Not checked: non-virtual helpers reached from those
methods, and the 27.0 vtable (the same analysis would need a second sweep). A full reference
index (`sweep-run --all` + `xref-build --include-data`) over the kext is the next step that could
overturn this.

**Verdict.** `field_8` has no located consumer that uses it as a pointer, size, index or DMA
address. The final OOB answer is **no** on the current receipts: the tile family is a
map/termination bug (CVE-2026-132465), not kernel-memory corruption (CVE-2026-113923). The
113923 grade stays NOT SUPPORTED (only reversible by finding a consumer that uses `field_8`).

### 9h. Full reference index

**Indexes built** (zword v0.2.2, `sweep-prepare` → `sweep-run --all --workers 4` →
`xref-build --include-data`):

| build | binary_id | sweep_id | reference index_id | graphs | instructions | references | data refs |
|---|---|---|---|---|---|---|---|
| 27.2 | `68cb3651…e072f` | `b8e1682c…f13c` | `dc34cd72acfc125e929428b3ee7e18be7a632522ccdbbfabaa1e78d5a6f9cd6d` | 5391 | 439189 | 106021 | 37229 |
| 27.0 | `b951012f…d27b` | `b8e1682c…f13c` | `b35f4cfc39a3dbdd427f53e63a542cfdd9f4f83d49b1834e7fce2eba817f2d4c` | 5248 | 427628 | 103157 | 36077 |

Both indexes are `partial` (discovery leaves ~4688 unexplored bytes; 2477–2572 partial graphs), which
is the discoverable surface limit, recorded for auditability.

**Consumers of `+0x60` / `+0x70` / `+0x88` found: 0.**
- 27.2 ClientResource vtable (`0xfffffff008004778`, 30 code slots): none reads raw offsets
  0x60/0x70/0x88 (all 30 decompiled).
- 27.0 ClientResource vtable (`0xfffffff007fec000`, same 30-slot layout; the vtable address is
  signed in `0xfffffff008c5c8bc`, 27.2 twin `0xfffffff008d58308`): none reads them (all 30
  decompiled).
- 27.2 callers of the create factory `0xfffffff008d58ab0` (5, from the reference index:
  `0xfffffff008d26fd8`, `0xfffffff008d2cdc4`, `0xfffffff008d58db0`, `0xfffffff008d59768`,
  `0xfffffff008d59c84`): no read of the constructed object's fields; `0xfffffff008d26fd8`
  reads `field_88` of its *parameter* struct (the surfaceSize input), and
  `0xfffffff008d58db0` *writes* `v5->field_60` on another object.

**Why the negative is bounded, not absolute.** `zword search-insns "ldr reg, mem:disp=0x60"`
finds `total_at_least 300` sites in the kext (first page: 32 hits, e.g. `0xfffffff008c55d90
ldr x0, [sp, #0x60]`). Without RTTI or type information no offset-only site can be attributed to
this object, so the auditable claim is restricted to the reachable sets above (the object's own
vtable in 27.0/27.2 plus every 27.2 entry point that obtains it from the factory).

**Both-side receipts for the key instructions.**
```
27.2 0xfffffff008d58308: *x0 = auth_da_sign(0xfffffff008004778, …)   // ClientResource vtable
27.0 0xfffffff008c5c8bc: *x0 = auth_da_sign(0xfffffff007fec000, …)   // 27.0 twin, same slots
27.2 0xfffffff008d585d0: v1->field_70 = x2->field_0;  v1->field_60 = x2->field_8;
                        x0->field_88 = x2->field_88;
27.3 0xfffffff008d62170: ldr x8, [x20, #0x88]   // surfaceSize
27.3 0xfffffff008d62178: b.hi → "Tile regions exceed surface"
```

**Final verdict.** OOB write: **no** (no consumer uses `field_8` as a pointer, size, index, DMA
address or copy length in the checked surface). CVE fit: **CVE-2026-132465** (map/termination);
CVE-2026-113923 is **NOT SUPPORTED**. The family is **closed** for the checked surface; reopening
requires a typed attribution of one of the ~300 offset-only load sites to this object (or a
device crash inside the mapping path).
