# 08 - DART grooming chain: config values, mapper assignment, exact sequence, oracle

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. **Static analysis only** - no
> device, no kext loading, no DART/MSR access. Every claim carries an address or a command
> receipt; re-verify before trusting. Written by an autonomous agent; expect slop.
>
> Builds on (does not modify) `swarm_4x/04_dart_placement.md` and `../M2S_DART_GROOM.md`.
> Artifacts: `$T/dart_an` (IODARTFamily 27.0 + `.zword`), `$T/m2s270` (AppleM2ScalerCSCDriver
> 27.0), `$T/dart_t8110` (com.apple.driver.AppleT8110DART from the local
> `ipsw-27.2-beta1/24B5084k__iPhone17,5/kexts`, standalone + `.zword`), device tree
> `$T/dtree270/dt.json` (27.0 RC 24A435).

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Where is `cfg_178` read | `*(u32*)(mapper + 0x178)` in `_iovmAlloc` (`0xfffffff009fdc3d4`), **not** `mapper+0x120+0x178` | **PROVEN** (code) |
| 1b | What sets `cfg_178` | Device-tree property **`tail-padding`** read in `IODARTMapper::start`, stored at `mapper+0x178` (`str w8,[x19,#0x178]` @ `0xfffffff009fd73a8`) | **PROVEN** (code + string `0xfffffff0079751e6`) |
| 1c | Value of `cfg_178` for `dart-scaler` | **0** - neither `mapper-scaler` nor `mapper-scaler-piodma` has a `tail-padding` property in the 27.0 DT (only `dart-jpeg-h17a`'s two mappers have `tail-padding = 1`) | **PROVEN** (DT) |
| 1d | Where `cfg_4c/50/54` come from | `config+0x4c/0x50/0x54` (`config = *(u64*)(mapper+0x120)`); copied in AppleT8110DART from one per-mapper record: `rec+0x218->4c`, `rec+0x220->50`, `rec+0x224->54` (and `rec+0x404/408` feed `rec+0x220/224` in another path) | **PROVEN** (copy sites) |
| 1e | Numeric `cfg_4c/50/54` | **Not statically resolvable** - no store to `rec+0x400/404/408` exists in AppleT8110DART (27.2b1) or IODARTFamily (27.0); they are runtime values. Need a device read | **UNRESOLVED** |
| 1f | Guard size in pages | `guard = reservation - mapped = pad + align-slack`, `pad >= 1` always, `pad in [max(1,cfg_54), max(1,cfg_50)]` when `cfg_50 > cfg_54`; mapped pages = client pages **+ tail-padding** | **CONFIRMED** (code), number **SHAPE** |
| 1g | Likely default | If the record is zero when nothing supplies it: `cfg_4c = 0`, `cfg_50 = cfg_54 = 0` -> `pad = 1`, no alignment -> **guard = 1 page = 16 KiB, deterministic** | **SHAPE** |
| 2 | Mapper children | Two `IODARTMapper` objects at `scaler+0x80` (index 0 = `mapper-scaler`, reg 0) and `scaler+0x88` (index 1 = `mapper-scaler-piodma`, reg 1), both from `iommu-parent` | **PROVEN** (code) |
| 2b | Mapper used by surface plane mappings | **mapper 0**, `x6=0` at the only surface call site (`mov w6,#0` @ `0xfffffff0090efae4` -> `b 0xfffffff0090d046c` @ `0xfffffff0090efb0c`) | **PROVEN** (code) |
| 2c | Mapper used by the RegStream-block mappings | **mapper 1**, `x6=1` at `0xfffffff0090bb328` and `0xfffffff0090bb388` (4 mappings: `v40[6]`, `v40[9]` for `v38=0,1`) | **CONFIRMED** (code); block identity **SHAPE** |
| 2d | Mapper used by spill / NC / context buffers | Not resolved; the same request DVA table tracks them, but no call site ties them to an index | **SHAPE** |
| 2e | The driver's `DVA ... mapper[%d]` log | The mapper argument is a **hardcoded zero** (`stp x8, xzr, [sp,#0x20]` @ `0xfffffff0090efc94`) - it always prints `mapper[0]` and must not be used as evidence | **PROVEN** (asm) |

---

## 1. Allocator config fields (`cfg_44/48/4c/50/54/178`)

### 1.1 The read sites (PROVEN)

`_iovmAlloc` (`0xfffffff009fdc3d4`, decompiled to `$T/dart_an/iovmAlloc.txt`):

```c
struct s_fffffff009fdc3d4_1 *v9 = (struct ... *)*(uint64_t*)(x0 + 0x120);  // config
uint32_t v10 = v9->field_50;        // cfg_50
uint32_t v11 = v9->field_54;        // cfg_54
uint32_t v12 = v10 > 1 ? v10 : 1;
uint32_t v14 = v11 > 1 ? v11 : 1;
if (v14 != v12) {
    ... krandom32(&r) ...
    if (v10 > v14) v13 = r % (v12 - v14 + 1) + v14;   // pad in [max(1,54), max(1,50)]
    else REQUIRE_FAIL;                                // cfg_50 < cfg_54 traps
}
uint32_t v19 = *(uint32_t*)(x0 + 0x178);               // cfg_178  (mapper field!)
if ((uint32_t)x1 >= v9->field_3c - (v19 + v9->field_4c) - (uint32_t)v13) return 0;
uint64_t v20 = sub_fffffff009fde67c(x0, x1, v13, v19); // reserve = align(x1+pad+cfg_178, cfg_4c)
...
v22 = v30(v28 /*alloc*/, v20 /*reserve*/, x1 /*translate*/, 0, x2, 0, *(uint32_t*)(x0+0x178), 0);
```

`_iovmInsert` (`0xfffffff009fde67c`) is exactly `reserve = pad ? align_up(len+pad+cfg_178, cfg_4c) : ...`.

`cfg_178` is a **mapper** field, not a config field. `IODARTMapper::start` reads the property
`tail-padding` (`0xfffffff0079751e6`) and stores it there:

```
0xfffffff009fd73a8   str w8, [x19, #0x178]      ; function 0xfffffff009fd65bc
```

`cfg_4c/50/54` are fields of the object at `mapper+0x120`. That object is obtained in `start`
from the DART object (`x0[0x24] = vtable+0x550(x0[0x1d])`, `start.txt` line 103), and is also
the object `sub_fffffff009fd8598` reads `range-base`/`range-size` through (`field_120 + 0x30`
= page size, `+0x38` = base pages, `+0x3c` = size pages).

`IODARTVMAllocatorGeneric::init` (`0xfffffff009fe2130`) additionally uses `cfg_4c` to size the
range allocator it creates from `range-size` and `cfg_48` to offset the window:

```c
v10  = (1 << shift) / pageSize;
v11  = *(uint32_t*)(mapper_config + 0x4c) * v10;      // cfg_4c multiplies the range table size
v12  = sub_fffffff009fe6838(0, v11, 8, 0);
... v12->vtable+0xc0(v12, basePages + cfg_48, sizePages - cfg_48);
```

### 1.2 Where `cfg_4c/50/54` are filled (PROVEN)

In AppleT8110DART (24B5084k), function `0xfffffff009845be0` copies a per-mapper record into the
mapper config object (config `x23`, record `x8`):

```
0xfffffff009846308  ldr w9,[x8,#0xa0]  ; str w9,[x23,#0x38]
0xfffffff009846310  ldr w9,[x8,#0x200] ; str w9,[x23,#0x3c]   ; range size pages
0xfffffff009846318  ldr w9,[x8,#0x208] ; str w9,[x23,#0x40]
0xfffffff009846320  ldr w9,[x8,#0x20c] ; str w9,[x23,#0x44]
0xfffffff009846328  ldr w9,[x8,#0x210] ; str w9,[x23,#0x48]   ; cfg_48
0xfffffff009846330  ldr w9,[x8,#0x218] ; str w9,[x23,#0x4c]   ; cfg_4c
0xfffffff009846338  ldr w9,[x8,#0x220] ; str w9,[x23,#0x50]   ; cfg_50
0xfffffff00984633c  ldr w8,[x8,#0x224] ; str w8,[x23,#0x54]   ; cfg_54
```

The record fields themselves are partly copied from further record fields:

```
0xfffffff009847488  ldr w9,[x8,#0x4204]; str w9,[x24,#0x218]
0xfffffff009847498  ldr w9,[x8,#0x404] ; str w9,[x24,#0x220]
0xfffffff0098474a0  ldr w9,[x8,#0x408] ; str w9,[x24,#0x224]
```

so `cfg_50/54` can trace back to record `+0x404/+0x408` in that path, but the chain is
record-to-record, not record-to-config.

### 1.3 Numeric values are runtime (UNRESOLVED)

Exhaustive instruction searches over the standalone AppleT8110DART and IODARTFamily images find
**no store** to the record fields that feed `cfg_50/54` (`+0x404/+0x408`), nor to `+0x400`:

```
zword search-insns <T8110DART> "str reg, mem:disp=0x400"   -> 0 hits
zword search-insns <T8110DART> "str reg, mem:disp=0x404"   -> 0 hits
zword search-insns <T8110DART> "str reg, mem:disp=0x408"   -> 0 hits
zword search-insns <IODARTFamily> "str reg, mem:disp=0x400"-> 0 hits
```

They are therefore supplied by something outside these two images (hardware register read, a
const template copied by a path the decoder does not reach, or another kext). We cannot close
the number statically. What the code *does* guarantee:

- `cfg_50 >= max(1,cfg_54)` at runtime, else `_iovmAlloc` hits a `REQUIRE failed` (trap) - the
  device boots, so the relation holds.
- `pad >= 1` always -> **guard >= 1 page (16 KiB) always**.
- If `cfg_50 == cfg_54`, `pad` is deterministic (`max(1,cfg_50)`), so the layout is fully
  deterministic. If `cfg_50 > cfg_54`, `pad` is uniform in `[cfg_54, cfg_50]` per allocation.
- `cfg_4c >= 2` additionally rounds the reservation up to a multiple of `cfg_4c` pages.

Worked guard table for a 507-page surface (1920x1080 BGRA, probe-measured):

| `cfg_4c` | `cfg_50/cfg_54` | `pad` | `tail` | reservation | guard |
|---|---|---|---|---|---|
| 1 | 0/0 | 1 | 0 | 508 | **1 page (16 KiB)** |
| 1 | 1/1 | 1 | 0 | 508 | 1 |
| 1 | 8/1 | 1..8 | 0 | 508..515 | 1..8 |
| 8 | 1/1 | 1 | 0 | 512 | 5 |
| 8 | 8/8 | 8 | 0 | 520 | 13 |
| 8 | 8/1 | 1..8 | 0 | 512..520 | 5..13 |

### 1.4 Mapped pages = client pages + tail-padding (new)

`_iovmFree` (`0xfffffff009fddbd8`, `$T/dart_an/free.txt`) shows the node layout
`{start @0x50, count @0x54, clientPages @0x58, tail @0x5c}` and unmaps `field_58 + field_5c`
pages:

```
v36 = v13->field_5c + v13->field_58;          // free.txt line 202
loop: sub_fffffff009fe17d0(v13, v43, 0, 1, 0, v33);   // per-page unmap, line 229
sub_fffffff009fe1c9c(v13, v38, v37);          // line 235
if (v34 != sub_fffffff009fde67c(x0, v35, v34 - v36, v13->field_5c)) REQUIRE;  // line 238
```

So `tail-padding` pages are **mapped** (they extend the translation), while `pad` is
**reserved and left unmapped**. For the scaler both mappers have `tail-padding` absent, so
mapped = client pages and the guard is exactly `pad` (+ alignment slack).

### 1.5 Consequence for the OOB (the important fork)

A forward over-extent leaves our translation, crosses `pad >= 1` **unmapped** pages, and only then
reaches the next mapping. Whether the DMA still writes the far side depends on DART fault
behaviour, which we cannot settle statically:

- If a translation fault aborts the whole DMA: the OOB stops in the guard -> the primitive is
  an intra-mapping corruption (still useful: plane-to-plane inside one surface mapping) plus a
  logged DART error, **not** a neighbour write.
- If faults are per-transaction (the engine keeps issuing later pages): the guard pages are
  dropped/logged and the write continues into the neighbour - the plan below works.

The self-oracle in section 4 is designed to distinguish exactly these two cases on the first run.

---

## 2. Mapper assignment

### 2.1 Two mappers per scaler (PROVEN)

`initMappers` (`0xfffffff0090c2418`, variant `0xfffffff0090d1784`) reads `iommu-parent` and
creates up to two mappers:

```c
// 0xfffffff0090d1784
v2 = (v1->field_1fe == 0) ? (v1->field_209 == 0 ? 1 : 2) : 2;
for (v8 = 0; v8 != v2; v8++) {
    v9 = sub_fffffff009192e48(x0[0xf], v8);       // get mapper child #v8
    *(uint64_t*)((uint64_t)(x0 + 0x10) + v8*8) = v9;   // scaler+0x80, scaler+0x88
    ...
    if (v8 == 1 && ...) log("histograms will not use spillbuffer!");
}
log("Mapper: SID[0]: %p, SID[1]: %p");   // string 0xfffffff007624a96
```

Device tree (`$T/dtree270/dt.json`): `dart-scaler` children `mapper-scaler` (reg 0) and
`mapper-scaler-piodma` (reg 1); `scaler0.iommu-parent = [190, 191]` = those two phandles.

### 2.2 The map helper indexes the mapper array (PROVEN)

`sub_fffffff0090d06f8(scaler, idx)`:

```c
uint64_t v12 = *(uint64_t*)(x0 + 0x80 + idx*8);   // mapper[idx]
...
sub_fffffff009192bf8(fn, type, 0,0,0, 0x1000, v12, 0);   // IODMACommand against that mapper
```

### 2.3 Surface planes -> mapper 0 (PROVEN)

`mapBufferOnDartGatedIfNeeded` (`0xfffffff0090efb10`) tail-jumps to `0xd046c` with
`mov w6, #0x0` (`0xfffffff0090efae4`, branch at `0xfffffff0090efb0c`), and `0xd046c` calls
`0xd06f8(x0, x6)`. So every surface-plane DVA allocation in this path uses `mapper[0]`
(`mapper-scaler`, reg 0).

### 2.4 RegStream blocks -> mapper 1 (CONFIRMED)

In `sub_fffffff0090bb020` (per-request programming), the loop over the two request records at
`request+0xa20 + v38*0x80` calls:

```c
sub_fffffff0090d046c(x0, v40[6], v40+7, v40+8, 0, 1, 1);   // 0xfffffff0090bb328
sub_fffffff0090d046c(x0, v40[9], v40+0xa, v40+0xb, 0, 1, 1); // 0xfffffff0090bb388
```

`x6 = 1` -> `mapper[1]` (`mapper-scaler-piodma`, reg 1). Four mappings total (two per record,
two records). The blocks are the register-stream/command buffers; the "histograms will not use
spillbuffer" log ties SID[1] to the spill buffer.

A third call site exists: `sub_fffffff0090d02cc` calls `0xd046c(x0, x1, x2, x3)` and forwards its
own `x4/x5/x6` registers implicitly, so its mapper index is decided by its callers - not
resolved here.

### 2.5 What this means for the primitive

A surface-plane OOB stays inside mapper 0's address space. Its possible neighbours are **other
surface mappings on mapper 0** (other M2Scaler clients: WindowServer/backboardd, media daemons,
apps), not the kernel RegStream/spill/NC buffers - those are on mapper 1 (for the ones we can
attribute), i.e. a different IOVA space and allocator. That lowers the escalation value of the
surface OOB from "kernel DMA buffer" to "cross-process IOSurface corruption/leak" unless a
kernel buffer is also mapped on mapper 0 (persistent `iommu-initial-translations` mappings are
reserved in *each* mapper, so mapper 0 may still hold some kernel-owned persistent mappings at
its base - unknown which).

---

## 3. Grooming sequence (exact numbers)

Page unit 16 KiB. Probe-measured surface sizes: 64x16 BG = 4288 B = **1 page**;
1920x1080 BGRA = **507 pages**; 420v10 = **380 pages**; 4K BGRA = **2025 pages**.

### 3.1 Spill arithmetic

`rows = ceil((MBH + P - 1)/MBH)`, `extent = rows*stride*MBH`, `spill = extent - planeSize`
(MBH = 32 for BGRA, `P` = the validator's plane value - **UNRESOLVED**, examples below use the
plane height, matching `M2S_DART_GROOM.md` §11.4):

| surface | stride | rows | extent (B) | plane (B) | spill (B) | spill pages |
|---|---|---|---|---|---|---|
| 1080p BGRA | 7680 (nominal) | 35 | 8,601,600 | 8,294,400 | 307,200 | **19** |
| 1080p BGRA | 15360 (2x) | 35 | 17,203,200 | 8,294,400 | 8,908,800 | **544** |
| 1080p BGRA | 30720 (4x) | 35 | 34,406,400 | 8,294,400 | 26,112,000 | **1594** |
| 4K BGRA | 15360 | 69 | 33,914,880 | 33,177,600 | 737,280 | **45** |
| 4K BGRA | 61440 (4x) | 69 | 135,659,520 | 33,177,600 | 102,481,920 | **6255** |
| 64x16 BG | 1024 (4x) | 2 | 65,536 | 4,096 | 61,440 | **4** |

Even the nominal stride spills 19 pages - far more than any plausible guard (`pad <= cfg_50`,
expected 1..16). Crossing the guard is never the limiting factor; *fault behaviour* is.

### 3.2 Sequence (write variant, single request)

Preconditions: mapper 0's allocator exists (first present), the 64-entry mapper cache is warm
with our own 1-page filler surfaces (keeps eviction of our entries), all surfaces retained.

1. `V` = 1920x1080 BGRA surface, descriptor with inflated stride (e.g. 2x = 15360), DEST.
2. `W` = 1920x1080 BGRA victim surface, SRC, filled with a page-stamped marker
   (`magic ^ page_index` in the first 16 bytes of every 16 KiB page, plus a per-page counter).
3. One transform request with `DEST = V`, `SRC = W`, 1:1 geometry, no rotation.
   - Direction loop: DEST (dir 0) is mapped first, SRC (dir 1) second (`M2S_SOURCE_LEAK.md` §2.2).
   - `V` gets reservation `R_V = align(507 + pad + 0, cfg_4c)` at address `X`.
   - `W` gets `X + R_V` (first-fit, monotonic packing).
4. The DEST plane write with `extent = 17,203,200` B covers 507 mapped `V` pages, then
   `pad` guard pages, then 543 pages of `W` (for `pad=1`): `544 - 1 = 543` pages, i.e. all 507
   pages of `W` and 36 pages past its reservation.
5. Read `W` back from the CPU (we own it) and compare against the marker.

Expected page offsets: first possible corruption at `W` page `0`, which is `R_V - 507 = pad`
pages after `V`'s translation end. With `pad = 1`: `V` last page index 506, guard page 507,
`W` page 0 at IOVA page 508 relative to `V`.

To keep the spill inside `W`, pick a smaller stride: e.g. stride 7744 gives
`extent = 35*7744*32 = 8,673,280`, spill = 378,880 B = 24 pages (still > any guard).

### 3.3 Sequence (read/leak variant, two requests, uses the 2 s cache)

The SRC mapping is allocated second, so to put the victim *after* the over-reading surface:

1. Request A: `DEST = V`, `SRC = V` (both cache entries for `V`; `V` is allocated first).
2. Request B: `DEST = W`, `SRC = V` (V hits the cache, `W` is allocated after `V`).
3. The SRC over-read of `V` walks forward into `W`, and the scaled output lands in `W` (app-owned,
   readable). With a 1:1 copy transform the leaked bytes appear nearly verbatim in `W`.

### 3.4 Determinism

- **Order**: deterministic (first-fit, monotonic). `V` before `W` always.
- **Distance**: `R_V - 507 = pad + align-slack`. Deterministic iff `cfg_50 == cfg_54`; otherwise
  uniform over at most `cfg_50 - cfg_54` pages per attempt. Since detection scans all of `W`,
  the distance only shifts *which* pages of `W` are hit, not whether a hit is seen.
- **Steal risk**: another mapper-0 client (WindowServer, media daemons) can allocate between
  steps 1 and 3. Retry on miss; a wrong placement faults or corrupts only our own surfaces.

---

## 4. Adjacency detection without a DVA leak

Primary (write variant):

- Marker-fill `W` per page: `[0x51D4_0000 | page_index, counter, 0xDEADBEEF ...]`.
- After the request, hash each 16 KiB page of `W` and compare to the pre-image.
- **Hit**: page(s) `0..k` changed and the new bytes match the tiled image of `V`'s source
  content (set `V`'s content to a unique gradient/constant before the run). First changed page
  index `p` gives the measured guard `p + 507 - R_V`... i.e. `p = 0` means guard fully crossed.
- **Miss**: `W` intact.
- **Fault**: request returns an error and the kernel log/.ips shows a DART error for this
  request (also a positive signal that the extent was accepted and the guard was hit).

Secondary (self-oracle, read variant): `W` is the DEST and receives the leaked bytes; check for
`V`'s post-mapping content (markers we planted in filler surfaces) in `W`.

Retry: recreate `W` per attempt (or use a ring of victims); hold `V` and fillers so the cache
stays ours; one attempt within a few hundred ms to stay inside the 2 s TTL. Record per attempt:
`pad`-implied first-hit page, hit/miss/fault.

---

## 5. Device-run checklist

Log (app side):
- IOSurfaceID, width/height/format/bytesPerRow/plane dict for `V`, `W`, fillers.
- The exact descriptor words sent (`field_8`/`field_18` of each CommApi entry) and the request rc.
- Transform return code, and the per-request time (to stay under the 2 s cache TTL).
- Per-page hash of `W` before/after; first changed page index; first 256 bytes of each changed page.

Dump (device side):
- `.ips` / panic log around the run: look for `Dart Error req %d, ...` (Plane / RegStream /
  NC column / NC row / Spill / DartAddrType), `mapBufferOnDartGatedIfNeeded` DVA lines (note:
  the `mapper[%d]` field is hardcoded 0), `mapShadowMapperCacheEntry_gated`,
  `startDartFlush mapper (%d)`.
- Kernel logs for `IODARTMapper` REQUIRE failures or DART translation faults.
- 20-50 attempts, saved as a CSV: `attempt, rc, first_hit_page, hit/miss/fault, dart_error`.

Single most valuable first run: **one** attempt of 3.2 with `pad`-agnostic detection. It answers:
(a) does the inflated descriptor pass the precheck, (b) does the write continue past the guard
(fault semantics), (c) the effective guard in pages.

---

## 6. Open items (updated)

- [ ] Numeric `cfg_4c/50/54` for `dart-scaler` (mapper config at `mapper+0x120`; also `cfg_44/48`).
      Needs a dev-kernel read of the `IODARTMapper` object or the AppleT8110DART record.
- [ ] Whether a DART translation fault aborts the DMA or only drops the page (device run, §4).
- [ ] Whether the reservation (`pad`) is inserted into the tree as reserved (code strongly
      suggests yes: `_iovmFree` field_54 = align(client+pad+tail)); confirm on device by the
      measured first-hit page.
- [ ] Identity of the four mapper-1 mappings in `0xbb020` (RegStream vs spill vs NC).
- [ ] Mapper for spill/NC/context buffers, and which persistent `iommu-initial-translations`
      mappings exist on mapper 0 (kernel-owned neighbours?).
- [ ] The validator's `P` value and a legal inverting surface descriptor.

---

## 7. Reproduce

```bash
T=<workdir>
cd $T/dart_an
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fdc3d4 --store .zword  # _iovmAlloc
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fde67c --store .zword  # _iovmInsert
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fddbd8 --store .zword  # _iovmFree
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fe2354 --store .zword  # Generic::vmAlloc
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fe2130 --store .zword  # Generic::init
zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fd65bc --store .zword  # mapper start

cd $T/m2s270
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090efb10 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090d06f8 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090bb020 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090c2418 --store .zword
zword decompile com.apple.driver.AppleM2ScalerCSCDriver 0xfffffff0090c2984 --store .zword

cd $T/dart_t8110
B=<repo>/ipsw-27.2-beta1/24B5084k__iPhone17,5/kexts/com.apple.driver.AppleT8110DART
zword decompile "$B" 0xfffffff009845be0 --store .zword
zword decompile "$B" 0xfffffff00983c798 --store .zword   # vm-alignment parser
```
