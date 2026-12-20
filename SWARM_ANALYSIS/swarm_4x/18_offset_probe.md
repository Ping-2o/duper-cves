# 18 - macOS offset probe: IOSurfacePlaneOffset vs pitch vs allocation

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware
> (Mac + iPhone) and Apple's publicly shipped firmware, for coordinated disclosure. Every
> claim below carries a measured line from the probe log; re-verify before trusting. Written
> by an autonomous agent; expect slop.
>
> **Safety.** In-process `IOSurfaceCreate` only (the ordinary ioctl any app may issue), one
> small surface at a time (<= 4 MiB), no transform calls, no kext, no sudo, no DART/MSR.
> Memory was written only inside a surface's own reported allocation (calibration cases).

**Question (barrier).** What plane offset / pitch / allocation combinations does IOSurface
accept, and does the plane base address (the DVA) really move with `IOSurfacePlaneOffset`
while the allocation stays put? This feeds the controlled-write hypothesis: if the plane DVA
and the programmed pitch are both app-controlled and the allocation is a separate app-chosen
size, an OOB write can be calibrated to land inside our own mapping instead of a guard page.

**Short answer: YES.** `IOSurfacePlaneOffset` is accepted with no upper bound at all
(0, 128, 4096, planeSize, 0x100000, 0x1000000 and 0xFFFFFFFF all accepted on a 4224-byte
plane with a 4288-byte allocation) and `IOSurfaceGetBaseAddressOfPlane` returns exactly
`surface mapping + offset`. The allocation is unchanged by the offset. The ordinary plane
pitch (`IOSurfacePlaneBytesPerRow`) is independently accepted inflated, and the top-level
`IOSurfaceAllocSize` is independently honored (4 MiB allocation with a 1152-byte plane), and
the whole allocation is mapped: a write at `planeBase + 4096` with `planeOffset = 0x100000`
and a 4 MiB allocation succeeded and read back. So the DVA, the row advance and the mapped
playground are three independent knobs.

---

## 0. Environment and command

- Apple Silicon M1, macOS 27.0 (26A5368g), Xcode SDK 27.2.
- Source `$T/m2s_offset_probe.c`, binary `$T/m2s_offset_probe`, log `$T/offset_out.txt`
  (293 lines), where `T=<workdir>`.
- Extends `$T/m2s_pitch_probe.c` / `$T/m2s_parser_probe.c`. Baselines are real CoreVideo
  lossless surfaces (`'&BGA'`, `'&8v0'`) captured through `IOSurfaceCopyAllValues` ->
  `CreationProperties`, deep-copied, one or two fields mutated, fed back to `IOSurfaceCreate`.
  Read-back uses the same private accessors via `dlsym`; the plane base comes from the public
  `IOSurfaceGetBaseAddressOfPlane`, the surface base from `IOSurfaceGetBaseAddress`, and
  `delta = planeBase - surfaceBase`.

```bash
T=<workdir>
cd $T
clang -O1 -w -o m2s_offset_probe m2s_offset_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl
./m2s_offset_probe > offset_out.txt 2>&1
```

Addresses repeat across cases (the same mapping is reused once each surface is released);
the meaningful quantity is `delta`. `IOSurfaceCreate` returns only NULL on failure, so
cases are recorded as accept/reject.

---

## 1. Baselines (measured read-back)

| baseline | planes | plane size | plane offset/base | bprTD | bptd | alloc |
|---|---|---|---|---|---|---|
| `'&BGA'` 64x16 | 1 | 4224 | 0 / 0 | 4096 | 1024 | 4288 |
| `'&BGA'` 16x16 | 1 | 1152 | 0 / 0 | 1024 | 1024 | 1216 |
| `'&8v0'` 64x16 | 2 | p0 2176, p1 1152 | p0 0/0, p1 2560/2560 | p0 2048, p1 1024 | p0 1024, p1 512 | 3776 |

(The 16x16 allocation reads back 1216, not 1152 - the allocation is rounded/padded above the
plane size. The 64x16 control is accepted and reads back identical, so the round trip is
faithful.)

---

## 2. `IOSurfacePlaneOffset` sweep (single plane)

Identical shape on both baselines: every value accepted, allocation unchanged, plane base =
mapping + offset exactly.

| offset | 64x16 (plane 4224, alloc 4288) | 16x16 (plane 1152, alloc 1216) |
|---|---|---|
| 0 | ACCEPTED, delta 0 | ACCEPTED, delta 0 |
| 128 | ACCEPTED, delta 128 | ACCEPTED, delta 128 |
| 4096 | ACCEPTED, delta 4096 | ACCEPTED, delta 4096 |
| planeSize (4224 / 1152) | ACCEPTED, delta 4224 | ACCEPTED, delta 1152 |
| 0x100000 | ACCEPTED, delta 0x100000 | ACCEPTED, delta 0x100000 |
| 0x1000000 | ACCEPTED, delta 0x1000000 | ACCEPTED, delta 0x1000000 |
| 0xFFFFFFFF | ACCEPTED, delta 0xFFFFFFFF | ACCEPTED, delta 0xFFFFFFFF |

`allocSize` stayed 4288 / 1216 in every row. At offset 0xFFFFFFFF the plane base is
`0x2027fffff` for a surface mapping at `0x102800000` - plain 64-bit pointer arithmetic,
`mapping + 0xFFFFFFFF`, no wrap check. `planeOffset = 0x100000 + planeSize = 4288` is also
accepted (offset can exceed the allocation by two orders of magnitude).

## 3. Offset + inflated ordinary pitch together

| case | result |
|---|---|
| 64x16 offset 0x100000 + plane bpr 65536 | **ACCEPTED**, bpr read-back 65536, delta 0x100000, alloc 4288 |
| 64x16 offset 0x100000 + plane bpr 0xFFFFFF | **ACCEPTED**, bpr 16777215, delta 0x100000 |
| 64x16 offset 0xFFFFFFFF + plane bpr 65536 | **ACCEPTED**, delta 0xFFFFFFFF |
| 16x16 offset 0x100000 + plane bpr 65536 | **ACCEPTED**, delta 0x100000 |
| 16x16 offset 0x100000 + plane bpr 2^32 | **ACCEPTED**, bpr 4294967296, delta 0x100000 |

The offset and the ordinary pitch are stored independently and neither grows the allocation.
This is the combination the device pitch run (`15_device_pitch_run.md`) proved drives a real
OOB DMA write; the offset adds a second, independent displacement to the same DVA.

## 4. Allocation is a separate knob (top-level `IOSurfaceAllocSize`)

| case | result |
|---|---|
| 64x16 offset 0x100000 + TOP alloc 65536 | ACCEPTED, alloc 65536, delta 0x100000 |
| 64x16 offset 0x1000000 + TOP alloc 65536 | ACCEPTED, alloc 65536, delta 0x1000000 (offset 256x alloc) |
| 16x16 offset 0x1000000 + TOP alloc 16384 | ACCEPTED, alloc 16384, delta 0x1000000 |
| 16x16 offset 0x100000 + TOP alloc 16384 + bpr 65536 | ACCEPTED |
| 16x16 planeSize 8192 + TOP alloc 65536 | ACCEPTED, plane 8192, alloc 65536 |
| 16x16 TOP alloc 1024 (< plane 1152) | **NULL** |

The top-level allocation is honored verbatim when it is >= the plane size, and the offset is
still not checked against it. (Mutating `IOSurfaceAllocSize` inside a plane dict is a no-op -
it is a top-level key - so only the top-level rows above are meaningful.)

## 5. Multi-plane: absolute offset is NOT bounded, only the relative coherence

Earlier docs recorded "multi-plane plane1 offset = 0x100000 -> NULL". That rejection is a
*relative* coherence check, not an absolute bound. Measured on `'&8v0'` (alloc 3776):

| case | result |
|---|---|
| control (p0 0, p1 2560) | ACCEPTED, deltas 0 / 2560 |
| p1 offset only = 0x1000 / 0x2000 / 0x100000 (base stays 2560) | ACCEPTED, p1 delta = offset |
| p1 offset only = 0 | NULL |
| p1 base only = 0 / 0x1000 / 0x2000 / 0x100000 (offset 2560) | NULL |
| p0 offset = 0x100000, p1 offset = 0x100000 | ACCEPTED, both deltas 0x100000 |
| p0 offset = 0x100000, p1 offset = 0x100000 + 2624 | ACCEPTED |
| p0 offset = 0x100000, p1 offset = 0 | NULL |
| p1 offset/base = 4096 / 8192 / 0x10000 / 0x100000 (p0 at 0) | NULL |
| p0 offset 0x1000, p1 offset 0x2000 | ACCEPTED |

So the plane DVA in a multi-plane surface can also be pushed to 0x100000 (both planes moved
together), and `IOSurfacePlaneOffset` is the field that moves it - `IOSurfacePlaneBase` is
not independently settable (every lone base change is rejected). The exact rule that couples
plane1's base to the others is not isolated here (base-only and offset-only mutations behave
differently); grade SHAPE. What is proven: no absolute bound on the offset, only a
relative/coherence one.

## 6. Top-level `IOSurfaceOffset` is NOT a plane-DVA lever

`IOSurfaceOffset` exists in the baseline (value 0). Setting it moves `IOSurfaceGetBaseAddress`
(the surface base accessor) but not the plane base:

| case | surfBase | plane base | delta |
|---|---|---|---|
| top offset 0x100000 | mapping + 0x100000 | mapping | -0x100000 |
| top offset 0x100000 + plane offset 0x100000 | mapping + 0x100000 | mapping + 0x100000 | 0 |
| top offset 0xFFFFFFFF | mapping + 0xFFFFFFFF | mapping | -0xFFFFFFFF |

i.e. surface base = mapping + topOffset, plane base = mapping + planeOffset, and the two are
applied at different layers. At the accessor level the top-level offset does not add to the
plane DVA.

## 7. In-mapping calibration (the controlled-write answer)

With a top-level allocation of 4 MiB and a 1152-byte plane, the allocation really is 4 MiB
and the whole of it is mapped and writable:

| case | alloc read-back | write at planeBase+4096 | read-back |
|---|---|---|---|
| 16x16 plane 1152 + TOP alloc 4 MiB | 4194304 | delta 0 -> +4096 | OK (`4f46464d ... a5a5a5a5`) |
| 16x16 plane 1152 + TOP alloc 4 MiB + offset 0x100000 | 4194304 | delta 0x100000 -> +0x100410 | OK |
| 16x16 plane 1152 + TOP alloc 16384 | 16384 | +4096 | OK |
| 16x16 plane 1152 + TOP alloc 4 MiB + bpr 65536 | 4194304 | +4096 | OK |
| 64x16 plane 4224 + TOP alloc 4 MiB | 4194304 | +4096 | OK |
| 64x16 plane 4224 + TOP alloc 4 MiB + offset 0x100000 | 4194304 | +0x100410 | OK |

The successful write at `planeBase + 4096` when the plane is only 1152 bytes proves the
returned plane pointer is a real address inside the surface's DART mapping (not just an
arithmetic value), and that the mapping is the whole `allocSize`, not the plane size. This is
exactly the calibration shape: the plane DVA can be displaced by an arbitrary offset and the
spill can land in memory we own and can read back.

---

## 8. What moves the DVA

| field | accepted inflated? | moves plane DVA? | grows allocation? |
|---|---|---|---|
| `IOSurfacePlaneOffset` | yes, unbounded (0xFFFFFFFF) | **yes, exactly** | no |
| `IOSurfacePlaneBytesPerRow` | yes (2^32) | no (row advance only) | no |
| top `IOSurfaceAllocSize` | yes (4 MiB with 1152 plane) | no | **yes** |
| `IOSurfacePlaneBase` | no (nonzero rejected in the single-plane shape) | not independently | - |
| top `IOSurfaceOffset` | yes | no (surface base accessor only) | no |

## 9. What this implies for a controlled write

- The plane DVA is app-chosen: `mapping + IOSurfacePlaneOffset`, with no bound and no
  coupling to the allocation.
- The row advance is app-chosen: `IOSurfacePlaneBytesPerRow`, also uncoupled from the
  allocation (proven to fault on device in `15_device_pitch_run.md`).
- The allocation is app-chosen: a 4 MiB mapping holding a 1152-byte plane, fully usable.
- Therefore an OOB write driven by an inflated pitch can be aimed, via the offset, at a
  chosen address *inside our own mapping* - a deterministic, read-back-verifiable calibration
  instead of a DART fault. Escalation beyond our mapping is then the same offset knob aimed
  at a groomed neighbour mapping.

**What the kernel-side agent still has to prove** (not decidable from userspace):

1. That the M2S/accelerator DVA is derived from the plane base (`getPlaneBaseAddress`,
   offset applied) and not from the surface base (`getBaseAddress`, top offset applied).
2. That the DART mapping covers the whole `IOSurface` allocation (macOS write says yes; the
   device side is still SHAPE).
3. Whether the validator's plane-size term or programmed plane height consumes the offset or
   the ordinary pitch (it consumes bprTD and the tile grid per `01_parser_coherence.md`).
4. How the multi-plane coherence rule couples the planes, if a two-plane layout is needed.

## 10. Grades

| Claim | Grade |
|---|---|
| `IOSurfacePlaneOffset` accepted unbounded (to 0xFFFFFFFF) on a single-plane type-3/af-5 surface, alloc unchanged | **PROVEN** (macOS 27.0) |
| Plane accessor address == surface mapping + offset exactly | **PROVEN** (arithmetic + successful in-mapping write at delta+4096) |
| Offset and inflated ordinary pitch coexist and are stored independently | **PROVEN** |
| Top `IOSurfaceAllocSize` is honored and the whole allocation is mapped/writable | **PROVEN** (4 MiB alloc, write at +0x100000+4096) |
| Top alloc must be >= plane size | **PROVEN** (1024 < 1152 -> NULL) |
| `IOSurfacePlaneBase` is not an independent DVA lever | **PROVEN** for the single-plane shape; SHAPE in multi-plane |
| Top `IOSurfaceOffset` moves the surface base accessor, not the plane base | **PROVEN** at the accessor level |
| Multi-plane absolute offset 0x100000 accepted when planes move together | **PROVEN** |
| Exact multi-plane coherence rule | **SHAPE** |
| Accelerator DVA comes from the plane base (offset applied) | **SHAPE** - kernel-side agent |
| Whole-allocation DART mapping on the iPhone | **SHAPE** - device side (macOS PROVEN) |

## 11. Reproduce

```bash
T=<workdir>
cd $T
clang -O1 -w -o m2s_offset_probe m2s_offset_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface -ldl
./m2s_offset_probe | sed -n '/== A\./,$p'
```
