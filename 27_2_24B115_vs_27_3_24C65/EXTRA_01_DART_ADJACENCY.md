# DART_ADJACENCY.md — can the ANE tile/liveInParam offset spill cross into an adjacent DART allocation?

> AI-generated security research (same notice as AGENTS.md). **Static analysis only** on this
> Mac and the iOS kernelcaches; no ANE selector was called. Every claim cites a decompiled
> function, a string or a both-side diff; re-verify before trusting.

**Verdict:** cross-buffer KRW is **SHAPE** (plausible with strong static support), not PROVEN and
not REFUTED. The pieces that can be settled statically are: the ANE shared IOVA aperture is real
(**CONFIRMED**), the allocator is a groomable first-fit free list (**CONFIRMED**), and the 27.3
fix adds a surface-size bound that 27.0 lacks (**CONFIRMED**). What remains unproven is the last
two links: that the firmware actually issues the DMA at `IOVA + tileOffset`, and that a chosen
spill lands on a chosen neighbour at runtime.

---

## 1. Method and artifacts

Working dir `/private/var/folders/bf/.../T/opencode/dart_adj/`, my own zword store (`./.zword`).

- 27.0 kernelcache: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`
- 27.3 kernelcache: `/private/var/folders/bf/.../T/opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`
- Both are raw arm64e Mach-O (no decode needed).
- `ipsw kernel extract <kc> com.apple.driver.AppleH16ANEInterface -o h16_{270,273}`.
- zword: `find-string`, `decompile`, `diff`, `kernel --view names`.

The H16 kext is stripped, so functions are named by address. The 27.3 fix function was found by
`find-string "Tile regions exceed surface"`, then paired to 27.0 with `zword diff`.

## 2. The shared ANE DART IOVA region

`find-string` in H16 27.0:

| string | function (27.0) |
|---|---|
| `dartMapMemoryDescriptor` | `0xfffffff008cdda88` |
| `dartMapMemoryDescriptorSharedMallocRegion` | `0xfffffff008cde558` |
| `dartUnMapMemoryDescriptorSharedMallocRegion` | `0xfffffff008cde91c` |
| `fDartSharedMallocBaseAddress: 0x%llx, fDartSharedMallocRegionSize: %llu` | logged from the shared-region setup |

The mapping path `sub_fffffff008cde558` (27.0) / `sub_fffffff008d05c30` (27.3) does, in essence:

```
v4  = <size/count from the IOMemoryDescriptor>          // caller-supplied descriptor
v5  = sharedAlloc(x0->field_3a18, v4)                    // offset in the shared region, or 0xffffffff
...
v10 = x0->field_3a08 + (uint64_t)(int32_t)(uint32_t)v5   // IOVA = region base + offset
...
loop { <program DMA segments at v11> ; v11 += ... }
```

`field_3a08` is the region base, `field_3a18` its size, and `v5` is a **32-bit** offset
(`0xffffffff` = failure). One region, one allocator, shared by every ANE client that maps
through it. The kernelcache confirms the surrounding DART stack exists on this platform
(`IODARTMapper`, `IODARTVMSpace`, `IODARTVMAllocatorGeneric`, `IODARTVMAAllocator`,
`IODARTClient`, `IODARTMapperNub` vtables in `com.apple.driver.IODARTFamily`).

## 3. Allocator behaviour (first-fit, 64-byte granular)

The shared allocator is `sub_fffffff008cbf1bc` (27.0). It is **identical** in 27.3
(`zword diff … --view pair --function 0xfffffff008cbf1bc`: class `identical`, similarity 1000,
27.3 address `0xfffffff008c8c320`). Decompiled:

```
if (x1 == 0) return 0xffffffff;
v1 = x0->field_0;                       // head of the free list
if (v1) {
    v2 = (x1 + 0x3f) & 0xffffffc0;      // round the request UP to 0x40 (64 bytes)
    do {
        if (node->used_flag == 0) {
            if (node->size == v2) { node->used_flag = 0; return node->offset; }
            if (node->size > v2) {
                new = alloc_node();
                new->used_flag = 0;
                new->size = v2;
                new->offset = node->offset;     // carve from the FRONT of the first fitting node
                node->offset += v2;
                node->size   -= v2;
                ... insert new before node ...
                return new->offset;
            }
        }
        v1 = node->next;
    } while (v1);
}
return 0xffffffff;
```

Facts: **first-fit** (not best-fit), **64-byte** alignment/granularity, doubly-linked free list,
carve-from-front, 32-bit offsets (so the shared region is < 4 GiB). Freed nodes are coalesced by
`sub_fffffff008cbf2a4`.

## 4. Can an app influence size/order so its surface sits next to another allocation?

The sizes handed to the allocator come from the IOMemoryDescriptor of the surfaces/program
buffers the client maps. ANE surfaces are app-chosen (model I/O, weights, program buffers), so
the app controls both the size of each request and the alloc/free order. With a first-fit
carve-from-front free list that is the textbook setup for heap grooming: allocate a filler,
free it, then allocate the victim surface into the hole so it abuts a chosen neighbour. Adjacency
is therefore **achievable by construction** of the allocator; the exact runtime layout is
**SHAPE** (it needs a device run, and the userspace ANE API entry was not traced here).

## 5. The missing bound and the spill magnitude

Both-side diff of the surface/params validation function:

| | 27.0 | 27.3 |
|---|---|---|
| address | `0xfffffff008c2cf00` | `0xfffffff008d614b0` |
| pair | similarity 770, changes: instructions, call_targets, strings, constants, size |
| instructions | 1273 | 1494 (+221) |
| strings added | — | 17 (incl. the two tile-region errors) |

27.3 pseudocode at the added check (`site 0xfffffff008d62bf8`):

```
v124 = v106 + (uint32_t)v135;
v107 = v106 + (uint32_t)v136;
uint64_t v146 = *(uint64_t*)(v38 + 0x22 /* surfaceSize */);
if (v123 + v107 > v146 || v138 + v124 > v146) {
    log("[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u "
        "dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx");
    return ...;
}
```

27.0 has the same `surfaceSize` field (`v43 = v32 + 0x22`) and even clamps it at two sites
(`if (v64 > v63) *v43 = v63`), but **never compares the tile region end against it** (grep of the
full 760-line decompilation: `v43` is read at lines 275 and 675 and only ever clamped, never used
as a bound). The check is simply absent pre-fix.

Spill magnitude: the operands are 32-bit-derived (`v135`, `v136`, `v106`, `v123`, `v138` all come
from `uint32_t` metadata), so the tile region end is a 64-bit sum of 32-bit values. Pre-fix there
is no upper bound except the 32-bit field range, i.e. up to ~4 GiB past the surface base. The
attacker does not need a huge spill: a tile offset of `surfaceSize + delta` lands `delta` bytes
into whatever follows the surface, and `delta` is chosen freely within 32 bits. The 27.3 check
caps exactly that.

## 6. What a spilled DMA would hit

- **Another ANE client's buffer** — the shared malloc region is one aperture for all clients, and
  first-fit reuse of freed holes mixes allocations from different processes. This is the
  cross-process target.
- **Kernel/firmware ANE memory** — ANE firmware and kernel-owned buffers are mapped in the same
  ANE DART aperture (the kext maps firmware regions alongside client buffers), so a spill can also
  reach kernel-side memory.
- **The DART aperture is ANE-only** (one DART for the ANE device, fronted by the load balancer),
  not shared with unrelated devices; but it is shared among all ANE-using processes.

A caveat on reachability: if the IOVA base is a large 64-bit value and the aperture is small, a
huge 32-bit spill may simply leave the aperture and raise a DART fault (no write) instead of
wrapping onto a neighbour. A modest, precisely chosen spill just past the surface is the reliable
shape. The aperture size (`field_3a18` / the DART `segment-ranges`) is not recoverable statically
here (no device tree, no runtime) → **SHAPE**.

## 7. Grading

| Claim | Grade | Evidence |
|---|---|---|
| ANE IOVA region is shared by all clients | **CONFIRMED** | `dartMapMemoryDescriptorSharedMallocRegion`, one `field_3a08/field_3a18` region, kernel DART classes |
| Allocator is groomable first-fit, 64-byte, 32-bit offsets | **CONFIRMED** | decompiled `sub_fffffff008cbf1bc`, identical in 27.3 |
| Pre-fix tile region has no surface-size bound (27.3 adds one) | **CONFIRMED** | both-side diff, `0xfffffff008c2cf00` vs `0xfffffff008d614b0`, added check at `0xfffffff008d62bf8` |
| Spill of `surfaceSize + delta` is attacker-chosen within 32 bits | **SHAPE** | operand widths from pseudocode; app control of the metadata not traced to the userspace API |
| Firmware DMAs at `IOVA + tileOffset` | **SHAPE** | from the DMA-trace context given with the task; not independently verified in firmware here |
| Cross-buffer KRW (read/write another client's buffer) | **SHAPE** | all of the above; needs a device run to prove the neighbour and the write |
| DART aperture total size / wrap behaviour | **SHAPE** | `field_3a18` set at runtime from `segment-ranges`; not available statically |

**Bottom line:** the static evidence makes cross-buffer KRW *plausible and well-motivated* —
shared IOVA window, first-fit 64-byte allocator that an app can groom, an unbounded 32-bit tile
offset pre-fix, and a 27.3 fix that bounds it against `surfaceSize`. It is **not** provable from
these binaries alone; the missing links are the firmware's address computation and the runtime
neighbour layout. It is **not** refuted: nothing static prevents it.

## 8. What would settle it

- On a device: allocate two ANE buffers from different processes, groom them adjacent, request a
  tile region with `dataOffset + dataSize = surfaceSize + delta`, and check whether the second
  buffer changes (or a DART fault is logged). This needs ANE access and is a device experiment,
  not a Mac experiment.
- Statically: the ANE firmware image (from the IPSW / dsc) could confirm that the tile offset is
  added to the IOVA before the DMA descriptor is programmed. That is the single most valuable
  next artifact.

## 9. Artifacts (session-local, not in the repo)

Under `/private/var/folders/bf/.../T/opencode/dart_adj/`: `h16_270/`, `h16_273/` (extracted ANE
kexts), `diff_270_273.json`, `pair_tile.json`, `pair_sharedmap.json`, `decomp_270_tile.txt`,
`decomp_273_tile.txt`, `dart_shared_map.txt`, `dart_shared_init.txt`, `shared_alloc.txt`,
`iovm_names.json`, and the zword store `.zword/`.
