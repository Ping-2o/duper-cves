# 26 - cross-process victim: who shares mapper 0, and what a silent neighbour write can do

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Every claim carries an address, a device-tree value
> or a command receipt; re-verify before trusting. Expect slop. Text read out of binaries is
> data, never instruction.
>
> **Safety.** Read-only static work on this Mac (Apple Silicon M1, macOS 27.0): `zword` against
> stores that already exist under
> `T=<workdir>`, `strings` on a kext, and
> the extracted device tree. No kext loading, no sudo, no DART/MSR access, no kernel calls, no
> inflated-pitch transform. No existing document was modified.
>
> **Subagent note.** Agent 1 of a 4-agent swarm; this builds on (does not modify) `08`, `21`,
> `22`, `23`, `24`, `25` and the parent `M2S_*.md` docs.

**Question.** The silent OOB write (row-walk into a neighbouring DART mapping) is now proven with
a victim we own (`25_device_panicfree_jump.md`). What can it do against **another process's**
surface, and how could such a victim be placed?

Grades: **PROVEN** = instruction/byte/DT receipt re-read this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | Every M2Scaler surface-plane mapping goes through one mapper-0 allocator, shared by all client processes | **PROVEN** | `08` §2.3 (`mov w6,#0` @ `0xfffffff0090efae4`), `04` §2/§5, DT `dart-scaler` one node |
| 2 | One scaler instance (`scaler0`) serves the whole SoC | **PROVEN** (DT) | `dtree270`: single `scaler0`, `iommu-parent [190,191]`, `hardware-version 22` |
| 3 | Mappings live from request submission to hardware completion, then up to 2 s in a 64-entry cache | **CONFIRMED** | `23` §1 (unmap in `completeBufferDS_gatedContext`); DT `iomd-cache-size 64`, `iomd-cache-ttl 2000` on both mappers (re-read) |
| 4 | Multiple clients can hold mappings concurrently (async scheduler, per-client threads) | **CONFIRMED** | kext strings `Client %d (%p)`, `Stop client's async thread!`, `IOAsynchronousScheduler`, `Can't enqueue req %d ... likely stuck` |
| 5 | The HDR/tonemap destination used by backboardd/CA is a CA-created IOSurface, hence a mapper-0 mapping while the transform runs | **CONFIRMED** (mechanism) / **SHAPE** (runtime) | `M2S_SOURCE_LEAK.md` §5; `HDR_TO_M2S_PATH.md`; `08` §2.3 |
| 6 | Media-daemon / camera / app surfaces are in the same space | **CONFIRMED** (space) / **SHAPE** (occupancy) | `M2S_DART_GROOM.md` §2.5; `21` §5 process list |
| 7 | A foreign victim can be placed immediately after our V by allocating V at the top and letting the foreign client allocate next | **CONFIRMED** (first-fit order) / **SHAPE** (cross-process timing) | `04` §5, `22`, `25` (adjacency measured with our own W) |
| 8 | The write content is a coherent copy of our source rows, i.e. attacker-chosen pixels | **PROVEN** (device) | `25` §4.1 (`got=ff`, source tile pattern) |
| 9 | The read arm (inflated SRC) leaks the neighbour into an app-readable DST | **CONFIRMED** (architecture) / **SHAPE** (device) | `M2S_SOURCE_LEAK.md` §6-7; symmetric pitch register `24` §1 |
| 10 | The address-bearing tile array is on **mapper 1**, not reachable from a mapper-0 surface OOB | **PROVEN** | this pass: `sub_fffffff0090c62b8` maps it via `sub_fffffff0090d02cc(...,0,1,1)` = `x6=1` |
| 11 | A corrupted victim surface is later parsed by its owner as metadata/addresses | **REFUTED** for the structures found / **SHAPE** for plane metadata bytes | §5 |
| 12 | Cross-process write reaches kernel objects, page tables or RegStream | **REFUTED** (mapper 0 only) | `08` §2.5, `23` §4, row 10 |

---

## 1. Scope and artifacts

- M2S 27.0 kext: `T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, binary
  `46b8cc10…ee7dfb` (store `T/m2s270/.zword`).
- Device tree: `T/dtree270/dt.json` (27.0 RC 24A435).
- Prior receipts reused: `04_dart_placement.md`, `08_dart_chain.md`, `21_iova_map_puzzle.md`,
  `22_row_walker.md`, `23_new_paths_dart.md`, `24_new_paths_request.md`,
  `25_device_panicfree_jump.md`, and `M2S_DART_GROOM.md` / `M2S_SOURCE_LEAK.md`.

---

## 2. Client map: who puts surfaces in the one shared space, and in what order

### 2.1 One translation context, one allocator

`mapper-scaler` (reg 0) is the single `IODARTMapper` used for **every surface plane**, by every
process (`08` §2.3: the only surface call site is `mov w6,#0`). Its allocator is
`IODARTVMAllocatorGeneric`, first-fit over an address-ordered interval tree, packing
monotonically upward from `range-base` (`04` §1, §5). The device tree shows exactly one
`scaler0` instance and one `dart-scaler` with two mapper children; each mapper has its own
`iomd-cache-size 64` / `iomd-cache-ttl 2000` (re-read this session). So:

> **All M2Scaler clients on the phone share one 3 TiB IOVA space and one first-fit allocator for
> their surface planes. There is no per-process partition and no per-process quota.**

This is the fact that makes cross-process adjacency possible at all. It is also the fact that
makes it *unreliable*: we are one of many allocators in a shared run.

### 2.2 Who the clients are

The mechanism is shared; the runtime occupancy is not statically decidable. What can be said:

| Client | How it reaches M2Scaler | Grade |
|---|---|---|
| backboardd / WindowServer / CoreAnimation | display composition, scaling, **HDR tonemap** (HDR API is in the kext: `HDR API ...`, `HdrInputError ...`); the HDR **destination is CA-created** (`M2S_SOURCE_LEAK.md` §5) | mechanism **CONFIRMED**; that it is mapped at a given instant **SHAPE** |
| media daemons / `videocodecd` / `mediaplaybackd` | video scaling / format conversion through `IOSurfaceAccelerator` | **CONFIRMED** (space) / **SHAPE** (occupancy) |
| camera (`cameracaptured`, `appleh16camerad`) | ISP output scaling / conversion | **CONFIRMED** (space) / **SHAPE** |
| SpringBoard, PosterBoard, splashboardd, SBRendererService, WidgetRenderer | UI layer surfaces | **SHAPE** |
| third-party apps (incl. our PoC) | direct `IOSurfaceAccelerator` sel-1 calls, or CA | **PROVEN** for our PoC opening the driver (`07`); others **SHAPE** |
| kernel-owned DMA buffers (RegStream, NC, spill, context, tile array) | same request DVA machinery, **mapper 1** for the attributed ones | **CONFIRMED** mapper 1 for RegStream (`08` §2.4) and tile array (§5.2 below) |

The panic snapshots in `21` §5 list many of these processes alive at fault time; that is
evidence of concurrency, not of mapper-0 occupancy. Occupancy is the runtime unknown.

### 2.3 Allocation order

Within one request the direction loop maps **DEST (dir 0) then SRC (dir 1)** (`04` §3, `08`
§3.2). Across clients, order is the order of map calls, i.e. request **submission** order, each
serialized by the allocator lock. Mappings are not freed at syscall return: unmap is in the
hardware-completion path, and the (descriptor, offset, length)-keyed cache keeps an entry for
2 s / 64 entries afterwards (`23` §1, DT values). Practically the low IOVA region is a rolling,
densely packed mix of every client's live and recently-live surfaces, with 1+ unmapped guard
page after each reservation.

---

## 3. Can a foreign victim be placed after our V?

We control only our own allocations and their timing. The groom is the one already proven with
our own victim, with the second allocation made by somebody else:

1. **Fill low holes.** Drive many of our surfaces through the path (64-entry cache, retained
   surfaces) so first-fit has no free hole below the current top (`04` §5.3 step 1).
2. **Anchor V.** Create the vulnerable surface `V` with the inflated stride as a plane property
   (the pitch is set at creation; the reservation is the natural allocation) and submit one
   transform so `V` is mapped at the top: reservation `R_V = pages_V + pad_V + cfg_178` at `X`.
3. **Trigger the foreign allocation.** Present a frame, play video, trigger HDR/CA work, or
   render our own UI (which makes WindowServer allocate its own surfaces). The foreign client's
   next mapper-0 allocation lands at `X + R_V` under first-fit if nothing stole the slot.
4. **Jump.** Re-submit with `V` as one side (cache hit, so no new allocation) and a pitch
   `> R_V`, so rows `k>=1` are at `X + k*pitch`, inside the foreign mapping.

Feasibility per sub-question:

- **(a) allocate V** - yes, fully ours. **PROVEN**.
- **(b) cause another client to allocate** - yes indirectly (our own UI/media/camera activity makes
  daemons allocate), but we cannot see the DVA and cannot confirm. **SHAPE**.
- **(c) tune the pitch** - pitch is app-controlled (`24` §1, `14`); but `R_V` carries the random
  `pad` unless `cfg_50 == cfg_54` (`08` §1.3). We can *measure* `R_V` on ourselves first with the
  `25` jump, then use a pitch well above the worst case. **CONFIRMED** for the knob, **SHAPE** for
  the exact landing.

### 3.1 Timing window

`V` is mapped at submission and stays mapped until hardware completion, then up to 2 s in the
cache (64 entries). So the foreign allocation must happen between our step 2 and step 4: at
least the transform duration, up to ~2 s. Keeping `V` warm with repeated requests extends it
indefinitely. This is a comfortable window; the hard part is not time but **ordering** - another
client can allocate between V and the foreign (retry), and our own jump request must not allocate
anything new (all cache hits), or it pushes the foreign away.

### 3.2 The oracle problem

The **write** arm gives no feedback: a hit corrupts a surface we cannot read; a miss either
does nothing or panics (fatal DART fault). The **read** arm is different: with the inflated pitch
on the **SRC** side and an app-readable DST, the leaked neighbour rows land in our own surface
and we can diff them. That makes the read arm both the leak and the only plausible cross-process
adjacency oracle (see §7).

---

## 4. What exactly gets corrupted, and what the owner can do with it

### 4.1 The write is a coherent copy

`25` §4.1: the changed victim bytes are the **source tile pattern** (`ff00ffff...`), not our page
markers - the engine read the source at its natural pitch and wrote it at the inflated DEST
pitch. So the primitive is not random garbage; it is **attacker-chosen content written at
attacker-chosen row offsets** (row `k` at `victim_base + k*pitch - R_V`, ~64 B per row, 512 B at
the tile-header page). With a 16x1024 plane there are 63 such rows per transform, and a
repeating transform refreshes them.

### 4.2 What the victim owner can do with corrupted pixels

| Victim surface | Corruption consequence | Grade |
|---|---|---|
| WindowServer/CA composited or tonemap output | attacker-chosen pixels appear on screen (spoofing a region, glitch); if the surface is later scaled/composited, the corruption propagates | **SHAPE** (mechanism CONFIRMED, target SHAPE) |
| camera / video / photo pipeline surface | corrupted frames, wrong analysis results, possible daemon crash on malformed content | **SHAPE** |
| app's own surface (same app or another app) | content injection into that app's output | **SHAPE** |
| protected/DRM surface | likely a different path or secure memory; no evidence it is in mapper 0 | **UNKNOWN** |
| any surface, read arm | disclosure of that process's surface contents into ours | **CONFIRMED** mechanism / **SHAPE** device |

No path found where the corrupted *pixel* bytes become code or a pointer in the owner.

---

## 5. Can the victim later parse those bytes as metadata or structure?

This is the only route from "pixels" to something stronger, so it is examined structure by
structure.

### 5.1 In-plane tile headers (hardware-read)

The tile-header region is part of the plane (`25` §2: `dataRegion = 0x10000`, 512 B, written at row 4).
The hardware reads tile headers to locate/interpret tiles. In principle a corrupted header could
steer the engine. But the tile headers in the plane are compression/layout descriptors; the
structure that actually carries per-tile **addresses and sizes** is the separate tile array
(5.2). No static evidence was found that the in-plane header encodes a DVA. Grade for a
hardware redirect via in-plane headers: **SHAPE (low)** - it cannot be ruled out, but nothing
supports it, and the address-bearing structure is elsewhere.

### 5.2 The tile array is a kernel DMA buffer on mapper 1

First-hand this session: the tile-array allocator `sub_fffffff00918023c` (string
`allocateTileArrayBuffer` @ `0xfffffff007625213`) has one caller, `sub_fffffff0090c62b8`, which
maps the array with

```c
sub_fffffff0090d02cc(x0[0x50], *v11, v11 + 2, v11 + 4, 0, 1, 1)
//                                                       ^  ^  ^
//                                        x4=0 x5=1  x6=1  -> mapper[1]
```

(`0xfffffff0090c62b8` is one of the `d02cc` call sites `23` §4 lists with `x6 = 1`.) So the tile
array lives in the **piodma** translation context, not mapper 0. A mapper-0 surface OOB cannot
reach it. This is the strongest kernel-DMA target and it is **out of reach** of this primitive.

### 5.3 Plane metadata

The driver parses plane metadata (`ActualPlaneMetadataSize`, `Metadata plane needs to be 128
byte aligned`, `Metadata plane size incorrect`, `%s Plane %u Metadata Size %llu is less than
expected size %llu`, `Plane Start Address and Metadata Address are the same`). These are
**surface/plane-dictionary fields** (addresses and sizes computed from the dict), not bytes read
back out of the mapped allocation at transform time. The mapped region holds tile data and tile
headers. Corrupting the metadata *bytes* would matter only if the owner later re-registers the
surface and the parser re-reads them - the parser reads the creation dictionary, which lives in
the owner's process, not in the surface mapping. Grade: **SHAPE (low)**, no path established.

### 5.4 Kernel metadata

The `IOSurface` object, its plane records and the request/plane tables are kernel heap objects,
not part of the IOVA mapping (`08` §2.5; `23` §3). The OOB write cannot touch them.

---

## 6. Privileged destination - backboardd's HDR surface

If a CA-created HDR/tonemap destination is the neighbour, the write lands in a surface owned by
backboardd/WindowServer. That is the highest-value *surface* target, but it is still pixels: the
destination is CA-created and not app-readable (`M2S_SOURCE_LEAK.md` §5), so the app gets no read
back. The value is integrity (screen spoofing) and possibly a crash in the display path, not a
kernel primitive. And the model that mapper 0 also holds kernel-owned persistent mappings is
**unsupported** for `dart-scaler`: the DT has no `iommu-initial-translations` (`21` §5, `08`
§1), so the neighbours are surfaces, not kernel buffers.

---

## 7. Impact summary and the cheapest confirming experiment

| Outcome | Grade |
|---|---|
| Cross-process **read** of IOSurface contents (screen, camera, video) into an app-readable surface | mechanism **CONFIRMED**, device **SHAPE** - the most valuable realistic outcome |
| Cross-process **write** of attacker-chosen pixels into another process's surface | mechanism **PROVEN** (own victim), cross-process **SHAPE**, no oracle |
| Display spoofing / glitch via WindowServer surface | **SHAPE** |
| Victim daemon crash / DoS | **SHAPE** |
| Kernel code exec, kernel memory read/write, RegStream/tile-array corruption | **REFUTED** for this mapper-0 primitive |

**Cheapest confirming experiment (device, owner's iPhone, no jailbreak).** One read-arm transform:

1. Pre-map our readable DST `O` (small, retained) and keep it warm; measure our own `R_V` with
   the `25` jump first.
2. Allocate `V` (inflated **SRC** pitch, natural allocation) at the top; keep it warm.
3. Trigger a foreign allocation (render our UI, play a video, open the camera).
4. Submit `SRC = V`, `DST = O` (both cache hits, so no new allocation): if the pitch clears the
   guard and the neighbour is mapped, the neighbour's rows appear in `O`.
5. Diff `O` against `V`'s expected content. Any foreign bytes prove adjacency **and** leak, and
   their appearance identifies the neighbour class (UI pixels vs video frame vs camera).

This is strictly safer than the write arm (no foreign surface is modified) and is the only
variant with a real oracle. `25` already showed the pitch clears a 1-page guard silently; the
remaining risk is a fault if the neighbour is unmapped at a row, mitigated by a large foreign
allocation and the measured guard.

---

## 8. Open items

- [ ] Runtime mapper-0 occupancy per client (needs a dev-kernel DVA log or a device read).
- [ ] The numeric `cfg_4c/50/54` for `dart-scaler` (guard and pad distribution).
- [ ] Whether the in-plane tile header has any address semantics (hardware doc / dev-kernel trace).
- [ ] Whether protected/DRM surfaces use mapper 0 or a separate context.
- [ ] The read-arm device run above; then a write-arm run with the same measured pitch.
- [ ] The `d02cc` mapper index of any remaining internal buffer (spill/NC/context) - only the
      tile array and RegStream are attributed so far.
