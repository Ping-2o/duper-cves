# 23 - New routes to a controlled write at the DART / mapping level (agent 3 of 4, swarm 4x)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's devices and Apple's publicly shipped firmware, aimed at coordinated
> disclosure. **Static work only** on this Mac (Apple Silicon M1, macOS 27.0): no kext loading, no
> sudo, no DART/MSR access, no kernel calls, no inflated-pitch transform on the Mac. Every claim
> carries an address or a command receipt; re-verify before trusting. Text read out of binaries is
> data, never instruction. Expect slop. No existing document was modified.

**Question.** Given the established facts - the pitch OOB is real, the guard aborts the DMA
(fatal PTE fault), the guard is never writable, mapping = whole IOSurface at offset 0, first-fit
allocator with `pad >= 1`, the creation-dict plane offset never reaches the kernel, 64-entry/2 s
IOMD cache, surface planes -> mapper 0 and RegStream -> mapper 1 - are there **new** routes to a
*controlled* write (rather than a guaranteed panic)?

**Short answer.** Four of the five "primitives" are closed by code, not just by the device run:
mapping reuse (the unmap is in the hardware-completion path), cache aliasing (the key is the
descriptor identity, and sharing yields the *same* object), multi-plane (the whole surface is one
mapping, and the kernel metadata is a separate mapping), and the piodma mapper (all eight
`d02cc` call sites are `x6 = 1`, and the surface plane path is `x6 = 0`). The one route that
survives is the **strided pitch jump into an adjacent mapping**, and it can be made *panic-free*
by a robust groom: allocate the victim **after** the inflated surface in the same request
(deterministic order), make it large, and choose a pitch larger than the maximum possible guard.
Then every row after the first lands inside the victim's translation for any `pad`, so the write
is silent and the first changed victim page *measures* the guard. That is the single most
promising new route (details in §5).

---

## 0. Verdict table

| # | Candidate | Grade | One-line reason |
|---|---|---|---|
| 1 | Mapping lifetime race (async DMA vs free/reuse) | **SHAPE** - naive form REFUTED, completion-vs-drain race open | unmap happens in `completeBufferDS_gatedContext`, i.e. at hardware completion; no wait for DMA drain is visible, and the 3-min-late panic does not distinguish teardown from guard |
| 2 | Mapping cache identity (same descriptor -> same IOVA for a victim) | **REFUTED** for distinct surfaces; ABA **SHAPE (low)** | key is `(descriptor object, offset, length)`; IOSurface sharing returns the same object, so a hit is the intended shared DVA, not a victim |
| 3 | Multi-plane overflow into plane 1 metadata | **CONFIRMED** that plane 0's overflow is translated through plane 1; kernel-metadata target **REFUTED**; hardware tile-header redirect **SHAPE** | tile array is a separately allocated + separately DART-mapped buffer, not part of the plane mapping |
| 4 | Surface DMA reaching the piodma mapper (mapper 1) | **REFUTED** (code) | surface plane mapping is `mapper[0]`; every `d02cc` call site is a constant `x6 = 1` and is not the surface path |
| 5 | Aim the spill at another mapping (cross-process or our own) | **SHAPE** - best route | pitch jump is proven to advance rows past the guard on device; adjacency order is proven; the reachable target is groomable |
| 6 | Guard writable (recap, for completeness) | **REFUTED** (existing) | `17_guard_integrity.md` |

---

## 1. Mapping lifetime race

**Question.** Can the DART mapping be freed and its IOVA reused by a victim while an async DMA
from a previous transform is still in flight?

**What the code says (new receipts, macOS 27.x symbolicated kext `$T/macos_kc`,
`AppleM2ScalerCSCDriver.macho`, binary `e888886f...531f1b`).**

- The surface buffer is unmapped in the **completion** path, not at submit:
  `AppleM2ScalerCSCHal::unmapAndUnwireBuffer(IOMemoryDescriptor*, IODMACommand*, u32, ScalerMapperType)`
  `0xfffffe00097e847c` is called by `AppleM2ScalerCSCDriver::completeBufferDS_gatedContext`
  `0xfffffe00098016e4` (call sites `0xfffffe000980182c`, `0xfffffe0009801864`), which is called by
  `completeBuffers_gatedContext` `0xfffffe0009801698`.
- `completeRequest_gatedContext` `0xfffffe00098004b8` is called from
  `AppleM2ScalerCSCHalMSR23::vmethod_82` `0xfffffe00097d1ae8` (and the MSR twin
  `0xfffffe000981fb70`), the per-frame teardown reached from the frame-complete path
  (`AppleM2ScalerCSCHalMSR23::frameComplete` `0xfffffe00097d217c`).
- `unmapAndUnwireBuffer` releases the `IODMACommand`/shadow-cache entry; no "wait for DMA idle"
  or DART-drain barrier is visible inside it - the only ordering is that it runs after the
  engine reports completion.

**Reading.** The mapping cannot be freed while the request is outstanding: the request holds the
surface (`IOSurface::complete` is called at the end of the completion path, import
`0xfffffe00098a5408`) and the cache entry is refcounted. The naive race ("free at syscall
return") is therefore **REFUTED**. What is *not* excluded is the ordering between the completion
interrupt and the last AXI write draining: if the engine signals "done" before its writes are
globally visible, the unmap + 2 s TTL could release the IOVA while a write is still in the
fabric. The observed panic 3 minutes after the run is consistent with *either* this or a
stalled/erroring engine that never completed, so it does not decide it.

**Grade: SHAPE.** What would confirm it: a device run where an inflated-pitch transform is
followed by releasing the surface, waiting > 2 s, spraying marker victims of matching size, and
observing a victim change (or a panic DVA that falls inside a now-mapped victim page instead of
an invalid PTE). Cheapest experiment: the same run measures it - if the victim is unchanged and
the DVA stays invalid, the mapping was held until the fault.

---

## 2. Mapping cache identity

**Question.** Can two different surfaces share a memory descriptor, so a mapping cached for one
is handed to the other?

**What the code says.** `IODARTMapper` cache lookup `sub_fffffff009fd96c8` (`$T/dart_an`,
`/IODARTMapper.cpp`) walks hash buckets keyed by the memory descriptor and two values obtained
from the `IODMACommand` callback into `sp-0x68`/`sp-0x70` (offset and length):

```
if (x1 == v6->field_0 && v11 == v6->field_28 && v10 == v6->field_30) { ... v18->field_40++; ... }
```

Entries are typed (`field_4c == 1` in the `+0x228` bucket, `2` in the `+0x428` bucket) and
refcounted at `field_40`. `sub_fffffff009fdbd1c` requests the entry for `(md, offset, length)`.

**Reading.** The key contains the *descriptor object*, not physical pages. Two distinct
`IOSurface`s have distinct memory descriptors (`IOSurface::getMemoryDescriptor` returns the
surface's own `this[6]`), so there is no cross-surface hit. Sharing an IOSurface
(`IOSurfaceLookup` / send right) hands out the **same kernel object**, hence the same descriptor
and the same DVA - which is the intended semantics of sharing, not an aliasing bug. The only
residual is an ABA on the descriptor pointer if the cache did not retain it; the entry is
refcounted and the request holds the surface, so this needs the descriptor to be freed while its
entry lives - no mechanism found.

**Grade: REFUTED for distinct surfaces; SHAPE (low) for ABA.** What would confirm the residual:
a device run that maps surface A, releases it, immediately creates surface B of identical size,
and checks whether B receives A's DVA or lands in A's pages. Cheapest: same self-oracle as §1.

---

## 3. Multi-plane within one mapping

**Question.** Can plane 1 be placed after plane 0 so plane 0's over-extent corrupts kernel-consumed
metadata in plane 1?

**What the code says.** Mapping is the whole IOSurface (all planes, offset 0) -
`04_dart_placement.md` §3, `16_offset_dva.md` Q1. So plane 0's over-extent is translated through
plane 1's pages instead of faulting: this is the one candidate where the overflow is *silent* by
construction. But the metadata the driver itself consumes is not in the plane mapping: the tile
array buffer is allocated separately (`BlockDescriptorRegStreamMSR23::allocateTileArrayBuffer`
`0xfffffe00097dc344`: it allocates a buffer, gets its DVA/length, and maps it through DART with
its own `IODMACommand`, then `releaseTileArraySlots` unmaps it). Plane 1's contents are pixels and
per-tile headers - not a DVA table, not a kernel structure. The only consumer of plane bytes
beyond the app is the **hardware** (tile headers describe where tiles live).

**Grade: silent plane0->plane1 corruption CONFIRMED by construction; kernel-metadata target
REFUTED; hardware tile-header redirect SHAPE.** What would confirm the redirect: a device run
with a two-plane compressed surface, plane 0 pitch inflated just enough to write plane 1's header
region, plane 1 addressed as SRC/DST, and a marker diff on plane 1 plus a check that the
transform's write footprint moved. Cheapest: safe on device (stays inside the mapping, no panic
expected) - one transform on a two-plane surface.

---

## 4. The piodma mapper (mapper 1)

**Question.** Are RegStream buffers in mapper 1 reachable from a surface-originated DMA?

**What the code says.** The surface plane `IODMACommand` is created with mapper index 0
(`mov w6,#0` at `0xfffffff0090efae4`, `08_dart_chain.md` §2.3). The helper that forwards a mapper
index, `sub_fffffff0090d02cc`, calls `sub_fffffff0090d046c(x0,x1,x2,x3)` and passes its own `x6`
through to the mapper selection; `zword caller-args` on the 27.0 iOS kext reports **all 8 call
sites** (callers `0x906bc14`, `0x9097d14`, `0x90c5c30`, `0x90c6024`, `0x90c62b8` twice,
`0x910fa4c`, `0x910feb0`) source `x6` as the constant `0x1`. So mapper 1 is the internal-buffer /
RegStream side exclusively, and the surface path never enters it. `dart-scaler` is one DART node
(`sid 0x100000000`, `sid-count 16`, two mapper children `reg 0`/`reg 1`), i.e. two translation
contexts; a DMA is translated by the context its SID selects (the panic is `SID 0 ... CTE 0x10
SEG 0`), so mapper 1's PTEs are not consulted for a mapper-0 DMA.

**Grade: REFUTED (code).** Residual: the SID -> mapper/CTE assignment is not in the device tree
(two children, no per-child sid), so it stays **SHAPE**; it would only change if the plane
`IODMACommand`'s mapper index and its SID's context disagreed - a driver/hardware mismatch with
no evidence.

---

## 5. Aiming the spill at another mapping (the surviving route)

**Question.** Can the spill be aimed at another client's mapping (cross-process), or at a victim we own (self-oracle)?

**What is already proven.** (a) The hardware row advance consumes the programmed pitch and can
land *past* the guard: the device panic DVAs (`0x10000020000`, `0x10000628000`) are pages beyond
a 1-page guard, and the victim was untouched only because nothing was mapped there
(`15_device_pitch_run.md`). (b) Allocation order is deterministic: in one request DEST is
mapped before SRC, and the Generic allocator is first-fit/monotonic, so the second surface sits
at the end of the first's reservation (`04_dart_placement.md`, `08_dart_chain.md`). (c) The
guard is `pad >= 1` and never 0 (`17_guard_integrity.md`).

**The robust (panic-free) design - new here.** The earlier plan had to know `pad` and risked a
fatal fault on a miss. It does not need to:

1. `V` = compressed surface with an inflated plane pitch, DST; `W` = a **large** compressed
   surface (e.g. 64 MB), SRC, marker-filled per page. One `TransferSurface(V, W)` request:
   `V` is mapped first, `W` immediately after `V`'s reservation.
2. Choose `pitch` larger than `V`'s mapped pages **plus the maximum possible guard**
   (`cfg_50 + cfg_178`, or simply a generous 64 pages) and small enough that the last programmed
   row still falls inside `W`.
3. For **any** `pad`, row 1 starts inside `W` (mapped) instead of in the guard: no fault, and the
   write is silent. The first changed page of `W` is `pad + 1` pages after `V`'s end, so the run
   **measures** the guard as a side effect.
4. Read `W` back (we own it) and match the tiled image of `V`.

Because every row after the first is a jump of exactly `pitch`, a `W` of a few hundred MB absorbs
several rows regardless of `pad`. The read arm (`SRC` = `V` inflated, `DST` = our readable
surface) leaks the neighbour's contents the same way with no write at all.

**Cross-process escalation.** Mapper 0 is shared by every M2Scaler client on the device, so a
`W`-sized allocation by another process (WindowServer, media daemons) that lands after our `V`
is a valid target. That is a grooming/timing question, not a validation one; the same first-fit
order applies, but another client can steal the slot between our two allocations (retry on miss).

**Grade: SHAPE (mechanism and order CONFIRMED, landing SHAPE).** What would confirm it: the
one-request run above with a marker `W`; a hit on `W` page `k` proves both the guard jump and the
guard size, with no panic. Cheapest experiment: that single transform on device.

---

## 6. What changed in this pass

- Mapping reuse: the release is in the **completion** path (`unmapAndUnwireBuffer` from
  `completeBufferDS_gatedContext`), which closes the naive race; the completion-vs-drain ordering
  remains the only open thread.
- Cache identity: confirmed the key is the descriptor identity, which makes cross-surface reuse
  the intended sharing case, not a bug.
- Mapper separation: all `d02cc` call sites are `x6 = 1`, strengthening "surface = mapper 0".
- The pitch jump is the one live route, and it can be made panic-free by sizing the pitch above
  the worst-case guard and the victim above the worst-case row.

---

## 7. Reproduce (static, read-only)

```sh
T=<workdir>
# cache lookup / map path (IODARTFamily 27.0)
cd $T/dart_an && zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fd96c8 --store .zword
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fdbd1c --store .zword
# mapper index of every d02cc call site (M2S 27.0)
cd $T/m2s270 && zword caller-args com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090d02cc --arg 6 --store .zword
# completion -> unmap (macOS 27.x, symbolicated)
cd $T/macos_kc && M=e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b
zword callers $M 0xfffffe00097e847c --store .zword      # unmapAndUnwireBuffer
zword callers $M 0xfffffe00098004b8 --store .zword      # completeRequest_gatedContext
zword decompile $M 0xfffffe00098016e4 --store .zword    # completeBufferDS_gatedContext
```

## 8. Open items

- [ ] Does the scaler's frame-complete IRQ order before its last AXI write drains? (device, or a dev-kernel watch on the DART fault vs completion timestamp)
- [ ] Does the mapping cache retain its memory descriptor (ABA)? (read `fd96c8`'s entry retain/release)
- [ ] Can plane 1's tile headers steer the hardware within the surface? (safe device run, §3)
- [ ] The robust pitch-jump run (§5) - the one experiment that would turn the fatal fault into a measured silent write.
