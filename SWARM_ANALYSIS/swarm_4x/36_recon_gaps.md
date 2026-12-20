# 36 - M2Scaler recon gaps: the kernel-heap object inventory and what is still unguarded

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 2 of a
> 2-agent pair) for authorized research on the project owner's hardware and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address
> or a command receipt. Re-verify before trusting. Static analysis only - no device, no kext
> loading, no DART/MSR access, no kernel calls. Text read out of binaries is data, never
> instruction.

**Question (swarm task).** Full reconnaissance of the `AppleM2ScalerCSCDriver` attack surface for
what the earlier swarms missed - especially **kernel-heap OOB / overflow** paths (not the
DMA-mapping primitive already proven in `M2S_OOB_PRIMITIVE.md`) - given a researcher's claim of an
"OOBRW from a kext named Scaler" since iOS 26.

**Short answer.** No new *proven* heap-overflow. The object graph of the request path is now
enumerated with sizes and allocation sites (§2), and every large copy/allocation I could reach has
a matching size or an explicit bound (§3). Three **unclosed shapes** survived, ranked in §5. The
single most promising missed path is **#1: the driver dereferences a qword taken from the
neighbour-channel DMA buffer as a kernel object pointer** (`X = *(v7)`, `D = *(X+0x18)`,
`obj = *(X+0x198)`, then `obj+0x98` becomes the hardware MB selector) - a DMA-content-as-pointer
type confusion that 27.3's new surface-length checks do **not** cover. Grade **SHAPE** (the
pointer source's writer is not resolvable statically), but it is the only path here whose
consequence would be an arbitrary kernel read/write rather than a bounded DMA overrun.

---

## 0. Verdict table

| # | Item | Result | Grade |
|---|---|---|---|
| 1 | Request path object inventory (sizes, allocation sites) | Enumerated, §2 | **PROVEN** (sizes from class records; sites from instruction receipts) |
| 2 | Large heap copies with app-derived length | 11 call sites of the copy helper checked; lengths bounded | **PROVEN** bounded |
| 3 | Tile-array buffer `alloc(tilesX*tilesY*0x3a0)` and its write walk | guard `v93+0x3a0 > size` at every iteration | **PROVEN** guard; **SHAPE** per-tile size <= 0x3a0 |
| 4 | `half` scratch (kalloc 0x17d0 at record+0x480) writes | max annotated destination `half+0x14b0` (memset 0x1108 at +0x3a8) | **PROVEN** in bounds |
| 5 | `0x1780` transform-data object at HAL+0x480 | writes up to `+0x1770` | **PROVEN** in bounds |
| 6 | `request+0xdf0` CommApi outbound size `+0x20` | **unbounded in 27.0/27.2**; 27.3 rejects `>= 0x1009` | **PROVEN** (check absent / check added); consequence **SHAPE** |
| 7 | CommApi type/slot coherence | 27.3 adds `type %d in wrong slot %d (canonical %d)`; 27.0 accepts any type 1..6 in any slot | **PROVEN**; consequence **SHAPE** |
| 8 | `AppleM2ScalerCSCDriverFilters::vmethod_28` record index | three 32-bit selectors, **no array bound**; unchanged in 27.3 | **PROVEN** missing bound; reachability **SHAPE** |
| 9 | `X = *(v7)` from the neighbour-channel DMA buffer used as a pointer | §5 #1 | **PROVEN** instruction chain; **SHAPE** control of the buffer |
| 10 | Plane index into `record+0x2a8` (8 x 0x38) | no explicit bound; source is the HAL plane call (<= 3 for video formats) | **CONFIRMED** not app-controlled |
| 11 | `kalloc_type` typed allocations | `__DATA_CONST.__kalloc_type` (20096 B) + `__kalloc_var` (5040 B) present, so cross-type confusion is segregated by XNU | **PROVEN** section presence |

---

## 1. Binaries and method

| Tag | Build | File | sha256 |
|---|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver` | `46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb` |
| M2S-272 | iOS 27.2 RC 24B115 | `$T/m2s272/...` | `297f41239a7a4dd75c4ac37c6779377af9db1c329c79466fabccd2215f0fed2f` |
| M2S-273 | iOS 27.3 24C65 | `$T/m2s273/...` | `94b5d17d86271af950ff5fee6243cadaf38826009422e775b0f0fedefa448960` |

`T=<workdir>`. Tool: `zword` MCP
(decompile, instructions_at, caller_args, find_string, search_instructions, list_store). The
iOS kext is fully stripped (`nsyms 0`, all indirect entries LOCAL), so class and vtable names come
from the kernel-analysis record in `$T/zw_m2s_v7/.zword/kernel-analysis-v1/3558...fb1d.json`
(3994 named functions fall inside this kext's `__text`; its sizes are reproduced in §2) and
semantic method names come from the macOS M2Scaler symbol dump
`$T/macos_kc/mac_names.txt` (18388 names). String->function attribution uses `zword find_string`
(strings index built on demand); function->call-site attribution uses `zword search_instructions`
on the direct `bl`.

Grades: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent static facts
agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does
not exist.

---

## 2. Kernel-heap object inventory of the request path

Sizes are from the class records (`$T/zw_m2s_v7/...json`), allocation sites from instruction
receipts in this session or from the cited swarm doc where noted. `request` is an `OSObject`
subclass allocated through its MetaClass (`kalloc_type`), not `IOMalloc`.

| Object | Size | Allocated at | Key fields written from app input | Indexes/counts from app data |
|---|---|---|---|---|
| `M2ScalerCSCRequest` | `0x2380` | MetaClass::alloc (kalloc_type) | `+0x58..0x207` = memcpy(TransformSurfaceData, `0x1b0`) `0xe9998:42`; `+0x4b8/+0x4d0/+0x4e8/+0x4f8`; `+0xa38/+0xfb8` surface ids; `+0xdf0..0xe8f` = 4x CommApi entries `0x28`; `+0x2018` film-grain attachment | CommApi entry fields `+0x0/+0x8/+0x10/+0x18/+0x14/+0x20`; transform rects |
| request plane descriptor SRC | `0x2c0` inline @ `+0x490` | part of request | `+0x10` B index, `+0x18` stride, `+0x90` surface, `+0x200` MB array | stride, MB selector (see #1) |
| request plane descriptor DST | `0x2c0` inline @ `+0x750` | part of request | same | same |
| `BlockDescriptorRegStreamMSR23` | `0x7c0` | MetaClass::alloc | `+0x750` array (see below) | - |
| `RegStream` | `0x2c0` | - | - | - |
| `ApiodmaRegStream(MSR* )` | `0x540` | MetaClass::alloc | arena pages via `arenaAllocate(task*)` | packet counts |
| per-request `record` | `0x4c0` | `alloc(0x4c0)` in `BlockDescriptorRegStream::vmethod_38` `0x9095034` (05 §4.1) | `+0x470` plane count from HAL; `+0x2a8+n*0x38` copied from `stream+0x750` | plane index (HAL) |
| `stream+0x750` entry array | `(planes*8)*0x38` | `vmethod_51` `0x90c760c`: `alloc((v4<<3)*0x38)` (05 §4.2) | DMA buffer records | `(plane + flag*8)` |
| `half` scratch | `0x17d0` | `kalloc(0x17d0)` at `record+0x480`, size `record+0x488` (`0xb932c..0xb9348`) | `half+0x00..0x1f = D[0..1]`; `+0x100..0x180`; `+0x184..0x1e4`; `+0x1e8..0x21f`; sub-init `+0x3a8..0x14b0` | D-derived (see #1) |
| transform-data object | `0x1780` | `alloc(0x1780)` at `HAL_obj+0x480` (`0x90dd4e8`) | `+0x1400/+0x1402` tile counts (u16), `+0x1408` tag, `+0x1760/+0x1768` frame id | tile counts derive from surface/formats |
| tile array buffer | `(tilesX*tilesY*0x3a0) & 0xffffffe0` | `alloc(...)` `0x90dd820` | tile descriptors written by `pa_create_next_tile` | loop count `tilesX*tilesY` (32-bit product) |
| neighbour-channel buffer | `record+0xd0` (default `0x20000`) + `0x8000` | `allocateNeighborChannel` `0x90c6024` via `sub_192de8` | firmware/tile content | offset `record+0xd0` |
| `IosaTiledCompressedMemMSR8` | `0x30` | MetaClass::alloc | - | - |
| `AppleM2ScalerCSCDriverFilters` | `0x990` | MetaClass::alloc | table at `+0x28` of `0x28`-byte records | three 32-bit selectors (see #8) |
| `IOSurfaceAcceleratorClient` | `0x178` | MetaClass::alloc | external-method args | struct sizes |

The two `0x2c0` descriptors at `+0x490`/`+0x750` are exactly `RegStream`-sized and `0x2c0` apart
(`sub_914d764`: `x0 + (x1==1 ? 0x490 : 0x750)`).

### 2.1 The 0x17d0 scratch is fully in bounds

`IosaFirmwareControlMSR29Rtk::vmethod_60` (`0xb92ac`) initializes the tail of `half` through
`sub_90974e4(half+0x3a8)`, which does `memset(x0, 0x1108)` then writes up to `x0+0xf70`:
`0x3a8 + 0x1108 = 0x14b0`, `0x3a8 + 0xf70 = 0x1318`, both `< 0x17d0`. Every other annotated
destination touching `half` in `vm60.txt` is `<= 0x3a8`. **No overflow of the scratch.**

---

## 3. What was checked and is bounded (negative results)

Coverage list - each row is a check I performed this session, not a summary of prior work:

1. **All 11 call sites of the memcpy helper `sub_193468`** (`search_instructions`), length
   provenance via `caller_args(arg 3)`:
   - `0x906d128`: `param3(x2) << 2` (caller computes both sides),
   - `0x9081a84`: `result(alloc)+0x10`,
   - `0x90a4518`: `select(0x3c, 0xb4)` - constant,
   - `0x90a7cd0`: `param1(x0)+0x148` - K2K kernel-client path only,
   - `0x90a81d0`: `select([param3(x2)], 0x298)` - see below,
   - `0x90a9848`: `0x1c4` - constant,
   - `0x90b050c` / `0x90b05d8`: `min(count, 0x40000000) << 2` - alloc and copy use the *same*
     expression in the same function (`0x90b04b8`, `0x90b0544`), so no mismatch,
   - `0x90e9a84`: `0x1b0` - constant (the app struct),
   - `0x9176ebc` / `0x9176f18`: lengths from object fields (`entry+0x80`, `param3+0x28`).
2. **`sub_90a8170`** (external-method getter): `if (v1 >= 0x299) memset(x1+0x298, v1-0x298);
   memcpy(x1, src, min(v1,0x298))`. This is the classic "zero the tail of an output struct" idiom;
   it is only safe if `x1` is as large as the caller-declared `v1`. The function has **no direct
   caller** (vtable dispatch; `callers` empty), so the allocation of `x1` could not be tied to `v1`
   statically. Flagged as **open**, not as a bug: if `x1` is a fixed `0x298` buffer while `v1` is
   the caller's size, the tail memset is a kernel heap overflow. (The IOKit external-method
   convention - `structureOutput` is sized by `structureOutputSize` - makes this likely safe.)
3. **`mapAPIParams` inbound path** (`0x914eb58`): `field_10` is validated against
   `[min,max]` per API version (V1/V2 `[0x3dc,0x76390]`, V3 `[0x28,0x2000]`, V4 `[8,0x2000]`)
   before it is used as both allocation and map length. **Bounded.**
4. **Tile-array write walk** (`0x90dd464`): `size = (tilesX*tilesY*0x3a0)&0xffffffe0` is the
   allocation; every iteration checks `if (v93 + 0x3a0 > size) { log "Insufficient memory!"; return 0; }`
   before writing. The cursor advance is `v93 += v104<<2` with `v104` the words produced by
   `pa_create_next_tile`. The guard is correct **iff** a single tile never produces more than
   `0x3a0` bytes (`v104 <= 0xe8`); a `v104 > 0xe8` only logs (`0x9183448`) and does not reject, so a
   tile descriptor larger than `0x3a0` would overrun by the excess on that iteration. Grade:
   **SHAPE**, needs the max of `v104`.
5. **`fixupApGeneratedTileDesc`** (`0x90ddb48`): walks tile descriptors in the neighbour buffer,
   advancing by `((u16 at tile+0xa) << 2) + 0xc`, and rejects when `offset > entry[5]`. The bound is
   checked *after* the advance and *before* the next write, so writes stay within `entry[5]`
   provided `entry[5]` is the buffer length (it is set by the tile-array path). The first tile is
   written without a preceding check but at offset 0. **Guard present.**
6. **Vector growth** `0x908181c` (`alloc(count<<3/<<2/<<4)`): count is an internal vector size,
   shifted in 64-bit, no truncation. **Bounded.**
7. **Per-driver tables** `0x90a66c4` (`alloc(field_15c*12)`) and `0x907b880` (`alloc(field_13c*12)`):
   counts come from HAL/driver config (`AppleM2ScalerCSCHal` fields), not from the request.

---

## 4. The 27.2 -> 27.3 diff: Apple's receipts of tightened counts

`comm` of `strings` between M2S-272 and M2S-273 (both in `$T`) gives the new validation messages
in 27.3. Beyond the plane/tile/surface-length family already recorded in `M2S_OOB_PRIMITIVE.md`
§7 and `m2scaler_27_2_fixmap.md`, these are new and relevant to the heap hunt:

| New 27.3 string | Where (27.3) | Meaning |
|---|---|---|
| `Comm API outbound size %u exceeds max %zu` (max `0x1008`) | check at `0x91c0c5c` in `mapAPIParams` `0x91c088c`; log thunk `0x9202ab0` sets `local_18 = 0x1008` | the outbound size was **unbounded before 27.3** |
| `Comm API type %d in wrong slot %d (canonical %d)` | `0x92027f0` from the same function | type/slot coherence was unchecked |
| `HCU API bad buffer: type=%s addr=%p len=%llu` / `entry header past end of buffer` / `entry too small` | `0x9202e30` family | HCU entry bounds |
| `Interchange tile %ux%u is not a supported square tile size` | `0x91fcf20` | tile geometry |
| `received zero-size TransformSurfaceData` | - | ingest |
| `SDR loadWritePointer: out-of-range write pointer from FW` | - | firmware-facing |
| `[MSRCPU] %s log ring out of bounds` / `flush exceeded iteration cap` | - | log ring |

The first row is the only one that bounds a *heap allocation size*.

---

## 5. Ranked candidate findings

### #1 - DMA buffer content used as a kernel object pointer (`X = *(v7)`) - SHAPE, highest impact

**Receipts** (`IosaFirmwareControlMSR29Rtk::vmethod_60` = `generateTileDescriptor`, `0xb92ac`):

```
0xb9538  add  x9, x22, #0x2a8          ; record plane-entry array
0xb9544  cmp  x8, w8, sxtw             ; 32-bit range guard only (not an array bound)
0xb9558  ldr  x22, [x24, #0x18]        ; v7 = entry+0x18  (= record+0xc8 = NC base + offset)
0xb9590  ldr  x9, [x22]                ; X  = *(v7)      <-- qword read OUT OF THE DMA BUFFER
0xb9594  ldr  x9, [x9, #0x18]          ; D  = *(X+0x18)  <-- dereference as a kernel pointer
0xb95c8  ldp  q0, q1, [x9]             ; read 0x100 bytes from D
0xb95d4  stp  q0, q1, [x21]            ; into half, later programmed into MSR registers
0xb9654  ldr  x10, [x22]               ; X again
0xb9658  ldr  x10, [x10, #0x198]       ; obj = *(X+0x198)
0xb9660  ldur q1, [x10, #0x8c]         ; obj+0x8c -> half+0x1f4 (address-format array)
0xb9668  str  q0, [x9]                 ; obj+0x80 -> half+0x1e8
```

`v7` is `record+0xc8`, the neighbour-channel buffer at `base + offset` (`0x90c6104..0x90c6110`,
`11_d_writer_static.md` §3.2). The tile-descriptor walk in `fixupApGeneratedTileDesc` starts at the
same address and treats its first word as a tag and a half-word at `+0xa` as a length - i.e. this
buffer holds tile descriptors produced by the firmware from the submitted tile stream. The driver
then reads its first qword as `X` and dereferences `X+0x18`, `X+0x198`, `X+0x48`, `X+0x2b8`.

- If `X` is a driver/firmware-owned kernel object pointer, this is normal.
- If any byte of `X` can be influenced by app tile data, this is a **type confusion with
  attacker-influenced pointer**: arbitrary kernel read (the 0x100-byte block is copied into `half`
  and then into MSR registers / the MB selector) and possibly a write through `obj`.
- Static resolution failed: `11_d_writer_static.md` §3.2 proves the driver's own code never
  stores to `record+0xc0/+0xc8` outside `sub_90c6024`; who writes `*(v7)` is unresolved.
- **Not covered by 27.3's fixes**: those bound plane/tile offsets against the *surface length*;
  none validates a pointer read out of a DMA buffer.

What would close it: a device watchpoint on `record+0xc8` during a transfer with a crafted tile
stream, or firmware-command tracing of `pa_create_next_tile`.

### #2 - CommApi outbound size unbounded before 27.3 - PROVEN absence, SHAPE consequence

27.0 `mapAPIParams` (`0x914eb58`), instruction-exact:

```
0x914ed58  ldr  w8, [x25, #0x14]     ; entry+0x14 (outbound flag)
0x914ed5c  cbz  w8, ...
0x914ed60  ldr  w0, [x25, #0x20]     ; entry+0x20 (outbound size)  <-- NO BOUND
0x914ed64  bl   alloc
0x914ed68  str  x0, [x24, x28, lsl #4]  ; request+0xed0 slot
0x914ed74  ldr  w1, [x25, #0x20]
0x914ed78  str  x1, [x8, #0x8]       ; stored length
0x914ed7c  ldr  x0, [x25, #0x18]     ; app-supplied address
0x914ed8c  bl   sub_192d38            ; address-range prepare, size = x1 (callee name inferred)
```

27.3 (`0x91c088c`) inserts `if (v4[8] >= 0x1009) { log "Comm API outbound size %u exceeds max
%zu" (max 0x1008); return 0xe00002c2; }` at `0x91c0c5c`. The entry is app-copied (ingest
`0xe9998` lines 164-181 copy the app struct's `+0x110..+0x1b0` into `request+0xdf0`), so this is an
app-reachable, unbounded size in 27.0/27.2. The allocation and the map use the same size, so this
function alone does not overflow; the consequence depends on a later consumer that assumes the
`0x1008` maximum. Grade **PROVEN** for the missing check, **SHAPE** for memory unsafety.

### #3 - CommApi type/slot confusion - PROVEN missing check, SHAPE consequence

27.0 accepts an entry of type 1..6 in any of the four slots (`0x914eb58`: `field_0 < 7` is the only
type test; the min/max come from the API version, not the type). 27.3 adds
`if (v5 > 4 || slot != v5-1) reject`. Combined with #2, a type/outbound mix-up could route an
outbound buffer through the inbound mapping or vice versa. No concrete corruption path found;
grade **SHAPE**.

### #4 - `AppleM2ScalerCSCDriverFilters::vmethod_28` (`0x915a2d8`): unvalidated 3-level index

```
0x915a2ec  add  x8, x0, #0x28
0x915a2f0  mov  w9, #0x190
0x915a2f4  umull  x9, w3, w9        ; x3 * 0x190
0x915a2f8  mov  w10, #0x4b0
0x915a2fc  umaddl x9, w2, w10, x9   ; + x2 * 0x4b0
0x915a304  umaddl x9, w1, w10(0x28), x9
0x915a308  cmp  x9, w9, sxtw        ; only a 32-bit range guard
0x915a30c  add  x19, x8, w9, sxtw
0x915a31c  ldr  x8, [x19, #0x18]    ; record+0x18
0x915a330  ldp  w8, w9, [x19]       ; record dims
0x915a334  mul  w8, w9, w8          ; 32-bit product
0x915a33c  bl   alloc(w8 << 2)
0x915a340  str  x0, [x19, #0x18]    ; <-- WRITE of a heap pointer 0x20 bytes past the index
0x915a348  strb w8(1), [x19, #0x20]
```

`x0` is `AppleM2ScalerCSCDriverFilters` (size `0x990`); the record table starts at `+0x28`, so a
selector triple beyond the table is an OOB read *and* an OOB write of a heap pointer plus a flag
byte. The 27.3 twin (`0x91cc104`) is **identical** - Apple did not add a bound, so either the
selectors are internally bounded or the path is not considered reachable. The callers are
indirect (vtable slot 28), so the selector origin was not resolved. Grade **PROVEN** missing
bound, **SHAPE** reachability. If any selector traces to an IOSurface property (pixel format, tile
size, component type), this is a kernel heap write primitive.

### #5 - Plane index into `record+0x2a8` has no explicit bound

`0xb9538..0xb9558` indexes an 8-entry `0x38` array with `plane` from the HAL plane call
(`vmethod_608`). The `cmp/csel` there is a pointer-range guard, not an array bound. For every
video format on this SoC the plane count is <= 3 (`validateXYOffsets` loops `0..2`), and the array
holds 8, so it is not reachable - **CONFIRMED** not app-controlled. Listed for completeness because
the code shape is an unbounded index.

---

## 6. Negative results (coverage list)

- No plane-index OOB from app input (`0..2` loop counter in the validator; HAL plane count in the
  record path).
- No unchecked `memcpy` length from app input among the 11 copy-helper call sites.
- No overflow of `half` (0x17d0), the `0x1780` transform object, the `0x4c0` record, or the
  `0x2380` request by fixed-offset writes.
- The CommApi inbound size is validated; the outbound size is not, but is self-consistent within
  `mapAPIParams` (#2).
- The tile-array write walk is guard-checked; the residual is the per-tile maximum (#4 in §3).
- `kalloc_type` is in use (`__kalloc_type`/`__kalloc_var` sections), so cross-type heap confusion
  between different typed allocations is mitigated by XNU's zone segregation; the surviving
  confusion shapes are of the "pointer inside a DMA buffer" kind (#1).

## 7. Open items

- [ ] Max of `v104` (words per tile) from `pa_create_next_tile` `0x916ef48`, to close §3 #4.
- [ ] Caller of vtable slot 28 of `AppleM2ScalerCSCDriverFilters` and the origin of `x1..x3`.
- [ ] Caller of `sub_90a8170` and whether its output buffer is sized by the caller's length.
- [ ] Writer of `*(record+0xc8)` (the qword read as `X`) - device watchpoint or firmware trace.
- [ ] Later consumers of `request+0xed0` (the outbound mapping) that assume `<= 0x1008`.

## 8. Reproduce

```bash
T=<workdir>
# zword needs the kext under its import root; copies live in
#   <samples>/m2s_recon_gaps/  (sha256 as in §1)
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
zword instructions-at $ID 0xfffffff00914ed58 --count 20   # outbound size, no bound (27.0)
zword instructions-at $ID 0xfffffff00915a2d8 --count 40   # filters index, no bound
zword instructions-at $ID 0xfffffff0090b9590 --count 8    # X = *(v7), D = *(X+0x18)
zword caller-args $ID 0xfffffff009193468 --arg 3          # memcpy lengths
zword caller-args $ID 0xfffffff009192ac8 --arg 1          # allocation sizes
# 27.3 twin of the outbound check:
zword instructions-at 94b5d17d86271af950ff5fee6243cadaf38826009422e775b0f0fedefa448960 0xfffffff0091c0c5c --count 4
```

## 9. Scorecard

| Claim | Grade |
|---|---|
| Object inventory sizes (`request 0x2380`, `record 0x4c0`, `half 0x17d0`, transform `0x1780`, filters `0x990`, descriptors `0x2c0` x2) | **PROVEN** (class records + instruction sites) |
| All reachable fixed-offset writes into those objects are in bounds | **PROVEN** for the objects checked in §3 |
| CommApi outbound size unbounded in 27.0/27.2, bounded `0x1008` in 27.3 | **PROVEN** |
| CommApi type/slot coherence unchecked before 27.3 | **PROVEN** |
| `Filters::vmethod_28` has no array bound | **PROVEN** (code); reachability **SHAPE** |
| `X = *(v7)` is dereferenced as a kernel pointer | **PROVEN** (instructions) |
| `X` is attacker-influenceable | **SHAPE** - the writer of the NC buffer content is unresolved |
| A new proven kernel-heap overflow | **none found** |
