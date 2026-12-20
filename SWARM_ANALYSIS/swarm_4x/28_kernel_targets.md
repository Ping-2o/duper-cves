# 28 - Kernel targets: can the achieved OOB write reach KERNEL-owned memory? (agent 3 of 4, swarm 4x)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's device (iPhone 16e, iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. **Static work only** on this Mac (Apple
> Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no
> inflated-pitch transform on the Mac. Every claim carries an address or a command receipt;
> re-verify before trusting. Text read out of binaries is data, never instruction. Expect slop.
> No existing document was modified.

**Question.** The silent jump (`25_device_panicfree_jump.md`) proved that rows 1..63 of an
inflated DST pitch write into the *next* mapper-0 mapping. Can that write reach KERNEL-owned
memory (a driver buffer, a DVA table, kernel metadata), or is it confined to surface DMA
mappings?

**Short answer: confined to surface DMA mappings.** Every buffer the driver maps for itself -
RegStream, tile array, neighbour-channel (NC), and the unnamed internal buffers - goes through a
mapper index of **1** (`mapper-scaler-piodma`), and the only code path that ever selects mapper
**0** is the surface-plane path. The tile array buffer (the one thing `23_new_paths_dart.md` left
as "a separate DART mapping") is in the **same `dart-scaler` DART node but a different
`IODARTMapper` object** (reg 1), i.e. a different translation context that a mapper-0 DMA never
consults. The strongest reachable target is therefore **another client's surface mapping**
(WindowServer / media daemons / another app), which is a cross-process IOSurface
corruption/leak primitive, not kernel code execution.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | The only mapper-0 map site in the driver is the surface-plane path (`mov w6,#0`) | **PROVEN** (asm) | `0xfffffff0090efae4`, `0xfffffff0090efb0c` -> `0xfffffff0090d046c`; `0xd06f8` has exactly one caller (`0xd046c`) |
| 2 | Every other map site in the driver passes mapper index 1 | **PROVEN** (asm + graph) | 8/8 `sub_0d02cc` sites, 2/2 direct `d046c` sites in `0xbb020`; receipts §1 |
| 3 | The tile array buffer is mapped in mapper 1, not mapper 0 | **CONFIRMED** | allocated and mapped in the same function `0xfffffff0090c62b8` (`0x192de8` alloc, `0xd02cc` x6=1), which is the function that logs `allocateTileArrayBuffer` |
| 4 | The NC (neighbour channel) buffer is mapped in mapper 1 | **CONFIRMED** | `allocateNeighborChannel` `0xfffffff0090c6024`: alloc `0x90c608c`, map `0x90c60b4` (x6=1) |
| 5 | RegStream blocks are mapped in mapper 1 (4 mappings) | **CONFIRMED** | `0xfffffff0090bb020` sites `0xbb328`, `0xbb388`, `mov w6,#1` |
| 6 | IOSurface kernel metadata / tile array / driver buffers are NOT in the mapper-0 IOVA space | **CONFIRMED** (code) | §1-§3 |
| 7 | A kernel-owned persistent mapping sits in mapper 0 (e.g. `iommu-initial-translations`) | **REFUTED for this DT** | `0 occurrences` of `iommu-initial-translations` in `$T/dtree270/dt.json`; `dart-scaler` has only `vm-base`/`vm-size` |
| 8 | The row-walk OOB can land in a *foreign surface* in mapper 0 | **SHAPE** (mechanism **PROVEN**) | `25` proves landing in our own adjacent surface; mapper 0 is shared by all clients |
| 9 | The write can reach a kernel buffer by IOMD cache aliasing | **REFUTED** (distinct MDs, per-mapper cache) | §5; `23` §2; `fn_0xfffffff009fdbd1c.txt` |
| 10 | Residual: an indirect/vtable map path with index 0 we did not enumerate | **SHAPE** (no evidence) | `sub_0d1a50` selects `mapper[x1]` but has no callers/xrefs; function index is partial |

Grades: **PROVEN** = instruction/byte receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 1. Full IOVA mapping inventory of the scaler DART (iOS 27.0 M2S, `46b8cc10…ee7dfb`)

All mapping in this driver funnels through one dispatcher, `sub_fffffff0090d046c`
(`d046c.txt`): it calls `sub_fffffff0090d06f8(scaler, x6)` (`0xfffffff0090d04c4`), and
`0xd06f8` picks `*(u64*)(scaler + 0x80 + idx*8)` (the mapper array) and creates the
`IODMACommand` with `sub_fffffff009192bf8` (`0xfffffff0090d07c4`). So **`x6` at a `d046c`
call is the mapper index**, and the only other route is `sub_fffffff0090d02cc`, which forwards
its own `x6` to `d046c` (`0xfffffff0090d039c`).

| Object | Caller function (map site) | Mapper (x6) | Receipt |
|---|---|---|---|
| Surface plane (SRC/DST), one mapping per plane buffer | `sub_fffffff0090ef9e8` -> `sub_fffffff0090efb10` `mapBufferOnDartGatedIfNeeded` | **0** | `0xfffffff0090efae4  mov w6,#0`; `0xfffffff0090efb0c  b 0xfffffff0090d046c` |
| RegStream blocks (2 per request record x 2 records = 4) | `sub_fffffff0090bb020` | **1** | `0xfffffff0090bb324  mov w6,#1`; `0xfffffff0090bb328  bl 0xfffffff0090d046c`; same at `0xbb384/0xbb388` |
| Tile array / NC slot buffer | `sub_fffffff0090c62b8` | **1** | `0xfffffff0090c6444  mov w6,#1`; `0xfffffff0090c6448  bl 0xfffffff0090d02cc`; second site `0xc65b8/0xc65bc` |
| Neighbour Channel (NC) buffer | `sub_fffffff0090c6024` `allocateNeighborChannel` | **1** | alloc `0x90c608c` (`0x192de8`), map `0xc60b4` (`caller_args` x6 = `0x1`) |
| Internal buffer, `0x20000` B, 16 KiB aligned | `sub_fffffff00906bc14` | **1** | alloc `0x906bc58`, map `0x906bca8` (`caller_args` x6 = `0x1`) |
| Internal buffer, size `x2[0x10]+mask` | `sub_fffffff0090c5c30` | **1** | alloc `0xc5ca0`, map `0xc5d14` (`caller_args` x6 = `0x1`) |
| IODMACommand (0x60 B) over an IOMemoryDescriptor | `sub_fffffff00910fa4c` | **1** | alloc `0x910fad0`, map `0x910fb4c` (`caller_args` x6 = `0x1`) |
| Re-map of the same object fields `x0[0xd8..0xe8]` | `sub_fffffff00910feb0` | **1** | map `0x910fee0` (`caller_args` x6 = `0x1`) |
| Rescue DVA object (0x60 B) | `sub_fffffff009097d14` | **1** | alloc `0x97db0`; `0x97d5c mov w8,#1`; `0x97d60 str w8,[x19,#0x50]`; `0x97dc4 ldr w6,[x19,#0x50]`; `0x97ddc bl 0xd02cc` |

Tool receipt for the last column: `zword caller-args <M2S> 0xfffffff0090d02cc --arg 7` reports
`summary.constant_values = [{sites: 7, value: "0x1"}]` plus one `load [param1(x0)+0x50]`, and
that load is proven to be 1 by the `mov w8,#1` / `str w8,[x19,#0x50]` pair above. (Argument 7 is
`x6`; the harness counts arguments from 1.) `zword caller-args … 0xd046c --arg 7` reports the
two `0xbb020` sites as `0x1` and the `0xd02cc` site as `param7(x6)`.

**Not attributed to a map site:** the spill buffer (`configureSpillBuffer_gatedContext`
`0xfffffff00917efb8`, log `SpillBuffer: DVA: %#llx`), context-save and firmware memory have no
separate `d046c`/`d02cc` site we could name. Since *only* `d046c` performs mapper selection and
its complete caller set is `{0xbb020, 0xd02cc, 0xef9e8}`, any mapping of those buffers that
exists goes through mapper 1 as well - or through the unreferenced twin `0xd1a50` (§6).

---

## 2. The tile array buffer - resolution

`23_new_paths_dart.md` §3 said the tile array is "a separately allocated + separately DART-mapped
buffer, not part of the plane mapping", leaving open *which* DART. Resolution:

- The tile-array slot logic lives in `sub_fffffff0090c62b8`. It allocates the buffer with
  `sub_fffffff009192de8` (`0xfffffff0090c63d8`, `0xfffffff0090c6548`), derives a DVA/length from
  it (`vtable+0xe8`, `vtable+0x78`), and maps it with
  `sub_fffffff0090d02cc(..., 0, 1, 1)` - **x6 = 1** - at `0xfffffff0090c6448` and
  `0xfffffff0090c65bc`.
- The same function calls the log wrapper `0xfffffff00918023c` (`allocateTileArrayBuffer`,
  `0xfffffff0090c6378`), and the release strings (`releaseTileArraySlots: slot %u … NC buffer`)
  tie the slots to the neighbour-channel pool.
- `sub_fffffff0090d06f8` (the mapper selector) has exactly **one** caller, `sub_fffffff0090d046c`,
  and `0xd046c`'s complete caller set is the three functions above. There is no tile-array call
  into mapper 0.

**Answer: the tile array is in the same `dart-scaler` DART node but mapper 1
(`mapper-scaler-piodma`), i.e. a different `IODARTMapper` instance with its own PTE table and
range allocator.** It is *not* in mapper 0's IOVA space and is unreachable by a mapper-0 DMA.

**IOSurface metadata:** the surface mapping is built from the plane's `IOMemoryDescriptor`
(`mapBuffer`, `22_row_walker.md` §3), so the mapped range is the surface's pixel allocation. The
IOSurface kernel metadata object (and the tile array that indexes it) is a separate kernel
allocation with its own descriptor; it is not part of the plane mapping either.

---

## 3. What is in mapper 0, and where

Mapper 0's allocator is `IODARTVMAllocatorGeneric` over the `dart-scaler` window
`vm-base = 0x10000000000`, `vm-size = 0x30000000000` (3 TiB, `$T/dtree270/dt.json`). Both mapper
children share that numeric window but have separate range allocators and PTE tables
(`17_guard_integrity.md` §3).

- **Contents:** surface-plane mappings only (all planes of the surface's memory descriptor,
  offset 0). First-fit, monotonic; V is reserved before W in one request, which is why W lands
  immediately after V's reservation (`25` §4.2: `reservation = 0x18000`, `mapped = 0x14000`,
  measured guard = 1 page).
- **Kernel-owned neighbours:** none found. The `iommu-initial-translations` property that would
  create persistent kernel mappings at a mapper's base does **not appear anywhere** in the 27.0
  device tree (0 occurrences). Neither mapper child has `range-base`/`range-size`, so nothing
  offsets the first-fit window either.
- **Can the jump land in a kernel buffer?** No: there is no kernel buffer in mapper 0 to land in.
  It can and does land in the next *surface* mapping - PROVEN for our own victim (`25`), SHAPE
  for a foreign client's.

Note the numeric aliasing: because both mappers allocate from the same numeric window, an IOVA
that is a guard in mapper 0 can be a live RegStream/tile-array mapping in mapper 1. That is
harmless for this primitive: the surface DMA's SID selects mapper 0's context (the transform
works, and the panic is `SID 0 … CTE 0x10 SEG 0`), so mapper 1's PTEs are never consulted. The
exact SID -> CTE assignment is SHAPE (`17` §3), but the functional translation proves it.

---

## 4. If no kernel buffer is reachable - the strongest target

The primitive is confined to mapper 0 = surface DMA mappings. The strongest reachable target is
**another M2Scaler client's IOSurface mapping** (WindowServer/backboardd, media daemons, other
apps), because mapper 0 is shared by every client on the device. That yields:

- arbitrary **write** into another process's surface pages (a controlled-corruption primitive at
  page granularity, ~64 B per row landing, plus the shifted source row), and
- arbitrary **read** with the same mechanism in the read direction (SRC inflated, DST ours) - an
  information leak across processes.

It does **not** by itself yield kernel code execution: the write is a DMA to an IOVA, not a
store to a kernel VA, and the only kernel objects in that IOVA space are surface buffers.
Escalation would have to come from corrupting a privileged consumer's surface content (a
graphics/daemon logic bug), which is outside this primitive. Grade: **SHAPE** (mechanism and
adjacency order PROVEN, landing on a foreign mapping SHAPE - grooming/timing).

---

## 5. IOMD cache aliasing (md, offset, length)

`sub_fffffff009fdbd1c` (`fn_0xfffffff009fdbd1c.txt`) looks up `sub_fffffff009fd96c8(x0, x2,
v16, offset, length)` and accepts a hit only when
`v18->field_28 == offset && v18->field_30 == length` (line 99); `x2` is the memory descriptor and
`x0` is the **mapper** object. Two consequences:

1. **Same-mapper only.** The cache lives in the mapper, so a surface mapping (mapper 0) and a
   kernel buffer (mapper 1) can never share a cache entry even if their descriptors matched.
2. **Distinct descriptors.** Kernel buffers are `IOBufferMemoryDescriptor`s; a surface's is the
   IOSurface's own descriptor. Sharing an IOSurface (`IOSurfaceLookup`/send right) returns the
   *same* kernel object - the intended shared-DVA semantics, not aliasing. There is no
   user-reachable path that makes a surface's descriptor become a kernel buffer's descriptor.

**REFUTED** for the cross-kernel-buffer case; ABA on a freed descriptor remains **SHAPE (low)**
(`23` §2) and would still be same-mapper.

---

## 6. What would change the verdict

1. An indirect/vtable map path with mapper index 0 that the static graph does not reach.
   `sub_fffffff0090d1a50` is a mapper-index twin of `0xd06f8` (`*(u64*)(x0+0x80+idx*8)`, then
   `0x192bf8` via `g_fffffff0080b0268`) with **no callers and no xrefs** found; if it were reached
   with `idx = 0` for an internal buffer, that buffer would be in mapper 0. No evidence of use.
2. A runtime `iommu-initial-translations` mapping (not in the DT) or a mapper-0 kernel client
   added later (e.g. a future driver sharing the scaler DART).
3. A device read showing a non-surface object in mapper 0's range allocator (needs a dev kernel).

---

## 7. Reproduce (static, read-only)

The MCP import root holds the identical iOS kext at
`<samples>/m2s_off_swarm4/com.apple.driver.AppleM2ScalerCSCDriver`
(sha256 `46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb`).

```sh
T=<workdir>
M=<samples>/m2s_off_swarm4/com.apple.driver.AppleM2ScalerCSCDriver
zword instructions-at $M 0xfffffff0090efae4 --count 12      # surface: mov w6,#0 -> b 0xd046c
zword caller-args     $M 0xfffffff0090d046c --arg 7          # mapper index at every d046c call
zword caller-args     $M 0xfffffff0090d02cc --arg 7          # 8 sites: 7x 0x1 + [x19+0x50]=1
zword decompile       $M 0xfffffff0090c62b8                 # tile array: alloc + d02cc x6=1
zword decompile       $M 0xfffffff0090c6024                 # allocateNeighborChannel + d02cc
zword instructions-at $M 0xfffffff009097d5c --count 4        # mov w8,#1; str w8,[x19,#0x50]
zword xrefs           $M 0xfffffff0090d1a50                 # empty: unreferenced twin
python3 -c "import json;print(json.dumps(json.load(open('$T/dtree270/dt.json'))).count('iommu-initial-translations'))"
```

---

## 8. Open items

- [ ] Identify the buffers at `0x906bc14` (0x20000 B), `0x90c5c30`, `0x910fa4c` (all mapper 1) -
      spill / context / firmware? Not needed for the kernel-reach question, but it completes the
      inventory.
- [ ] Cross-process victim run: does another client's surface sit after our V often enough?
      (agent 1's line; the panic-free groom in `25` makes it safe to attempt).
- [ ] Confirm the SID -> mapper/CTE assignment from a device tree/register read (SHAPE since `17`).
