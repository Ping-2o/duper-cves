# 37 - cross-process placement: putting a foreign mapping above V without a fatal miss

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous subagent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Every claim carries an address, a device-tree value
> or a command receipt; re-verify before trusting. Expect slop. Text read out of binaries is data,
> never instruction.
>
> **Safety.** Read-only static work on this Mac (Apple Silicon M1, macOS 27.0): `dt.json` under
> `T=<workdir>`, the IODARTFamily
> decompilation store `T/dart_an`, and prior device receipts. No kext loading, no sudo, no
> DART/MSR access, no kernel calls, no inflated-pitch transform on the Mac. No existing document
> was modified.
>
> **Subagent note.** Agent 1 of a 4-agent swarm. Builds on (does not modify) `08`, `17`, `22`,
> `26`, `32` and `04_dart_placement.md`.

**Question.** The OOB row walk is proven (silent write, content-bearing, and a verbatim read into
our DST). The open problem is *placement*: the rows go **up** from V, so the victim must be a
mapping **above** V. Can we force that, and can we probe it without a fatal DART fault?

Grades: **PROVEN** = instruction/byte/DT receipt re-read this session or a device log;
**CONFIRMED** = several independent static facts or measurements agree; **SHAPE** = mechanism
plausible, trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | One mapper-0 allocator, first-fit, address-ordered interval tree, shared by all M2Scaler clients | **PROVEN** | `08` §2.3, `04` §1; allocator variant in `04` |
| 2 | Reservation = `align_up(mapped + pad + tail, cfg_4c)`, `pad >= 1`, `tail = 0` on both scaler mappers | **PROVEN** (code) | `_iovmAlloc` `0xfffffff009fdc3d4`; `_iovmInsert` `0xfffffff009fde67c`; DT has no `tail-padding` |
| 3 | The normal surface path requests address 0 (allocate anywhere); a fixed-address path exists but is not reachable from a surface | **PROVEN** (code) | `Generic::vmAlloc` `0xfffffff009fe2354`: `x3 == 0` -> "allocate anywhere"; the `x3 != 0` branch logs `cannot make requested allocation at 0x%x/0x%x`. `_iovmAlloc` passes `x3 = 0`. |
| 4 | Our 5-page V reserves 6 pages (`R_V = 0x18000`), measured twice | **PROVEN** (device) | `32` §4 landing at `0x68000` with pitch `0x80000`; same in `26`/`25` |
| 5 | From #4: `pad = 1`, align slack 0, hence `cfg_4c` divides 6 and `cfg_50 == cfg_54 <= 1` (or a 1/64 fluke) | **CONFIRMED** | §1.2 arithmetic |
| 6 | A freed reservation is released only after its PTEs are unmapped; no split/shrink keeps a reservation alive | **PROVEN** (code) | `17` §2.1, `free.txt` order |
| 7 | The live mapper-0 space is small (tens of MB, fault seen at `vm-base + 0x628000`) | **CONFIRMED** (one panic) | `22` §6: DVA `0x10000628000`, PTE `0x18a` |
| 8 | A foreign mapping can be forced to start exactly at `V + R_V` | **SHAPE** | §3, §4 |
| 9 | A one-row probe that always lands on a mapped page (no fatal miss) can be built | **CONFIRMED** | §5 bracket design |
| 10 | The read arm identifies a foreign occupant by content, without a fault | **CONFIRMED** (mechanism) / **SHAPE** (device) | `32` §7, `30` §3, §6 below |
| 11 | A multi-row ladder into an unknown foreign mapping can be made fault-free | **SHAPE** (probabilistic only) | §5.4 |
| 12 | The app can observe an IOVA / DVA | **REFUTED** | `21`, `32` §7; no userspace path |
| 13 | The guard page can be made writable | **REFUTED** | `17` |

**Short answer.** Placement cannot be made deterministic, but it can be made **safe**. The decisive
trick is to put our own allocation immediately after the foreign-window slot: then row 1 always
lands on a mapped page - foreign if the foreign client won the race, ours if it did not - and the
read arm tells us which, by content. That converts the "blind, fatal" probe into a repeatable
one-bit oracle, and it is the only scheme in this document that never panics.

---

## 1. Allocator arithmetic, re-derived first-hand

Page `Pg = 0x4000` (16 KiB). `dart-scaler` in `T/dtree270/dt.json` (re-read this session):
`page-size 16384`, `vm-base 0x10000000000`, `vm-size 0x30000000000`, `flush-by-dva 1`,
`dart-options 37`; both `mapper-scaler` (reg 0) and `mapper-scaler-piodma` (reg 1) carry
`iomd-cache-size 64`, `iomd-cache-ttl 2000`, no `tail-padding`, no `range-base`/`range-size`.

### 1.1 What the allocator does

`_iovmAlloc` (`0xfffffff009fdc3d4`, `$T/dart_an/iovmAlloc.txt`):

```
pad  = 1..cfg_50            (or max(1,cfg_50) when cfg_50 == cfg_54)
reserve = align_up(len + pad + tail, cfg_4c)          // _iovmInsert
v30(rangeAlloc, reserve, len, 0, ..., tail, 0)        // x3 = 0 -> allocate anywhere
```

`Generic::vmAlloc` (`0xfffffff009fe2354`, `$T/dart_an/generic_vmAlloc.txt`) confirms the
`x3` argument is a requested address: with `x3 == 0` it takes the "allocate anywhere" vtable
entry (`+0xb0`) and stores the returned start in `sp-0x58`; with `x3 != 0` it calls the
at-address entry (`+0xb8`) and logs `cannot make requested allocation at 0x%x/0x%x`.
`_iovmAlloc` always passes 0, so surfaces are first-fit from the bottom.

Consequences, all **PROVEN** in code:

- reservations are whole nodes; free unmaps `mapped = len + tail` pages first and then releases
  `reserve` (`free.txt` lines 202-245);
- there is no split, shrink or "keep the rest reserved" operation;
- a hole is reusable only after the freeing allocation's PTEs are gone.

### 1.2 The measured reservation and what it pins down

A 5-page V (16x1024 type-3 BGRA, `alloc = 0x10240`) reserved 6 pages: `R_V = 0x18000`
(two independent device runs, `32` §4 and `26` §3). Therefore `pad + align_slack = 1`:

- `pad >= 1` and `align_slack >= 0` -> `pad = 1`, `align_slack = 0`;
- `align_up(6, cfg_4c) = 6` -> `cfg_4c ∈ {1, 2, 3, 6}`;
- `pad = 1` with `pad ∈ [max(1,cfg_54), max(1,cfg_50)]` -> `cfg_54 <= 1 <= cfg_50`.
  If `cfg_50 > cfg_54` the draw is uniform, and getting 1 twice has probability
  `1/(cfg_50)^2`; even for `cfg_50 = 8` that is 1.6 %. So deterministic `pad = 1`
  (`cfg_50 == cfg_54 ∈ {0,1}`) is the overwhelmingly likely reading. **CONFIRMED**, not proven -
  the numeric `cfg_*` remain runtime values (`08` §1.3).

**Design rule that falls out of this.** Choose V's allocation so that `pages_V ≡ 5 (mod 6)`. Then
`pages_V + 1` is divisible by 1, 2, 3 and 6 alike, so

> `R_V = pages_V + 1` for every `cfg_4c ∈ {1,2,3,6}` - the reservation is *known exactly* without
> knowing `cfg_4c`.

The 5-page V satisfies this (`R_V = 6`). The allocation is the natural plane size, not `bpr*height`
(16x1024 BGRA = 4 pages of pixels + `0x240` -> 5 pages, independent of the inflated `bpr`), so rows
and pages can be chosen independently: `pages = ceil((W*H*4 + 0x240)/0x4000)`, `tileRows = H/16`.

| V geometry | pages | `R_V` | tile rows (= jumps + 1) | row bytes |
|---|---|---|---|---|
| 16x1024 | 5 | 6 | 64 | 64 |
| 64x256 | 5 | 6 | 16 | 256 |
| 128x128 | 5 | 6 | 8 | 512 |
| 500x32 | 5 | 6 | 2 | 2000 |

---

## 2. The placement problem, stated exactly

Let V's reservation start at `X_V`, `R_V` pages long, `M_V = pages_V` mapped. Rows are at
`X_V + k*P` (`P` = the plane `bytesPerRow`, page-aligned when chosen as a multiple of `Pg`, so a
row never straddles a page boundary and never touches a page it does not start in).

- Row 0 is inside V.
- Row `k` is **safe** iff `X_V + k*P` is a mapped page of *some* mapper-0 allocation.
- Row `k` is in the **guard** iff it falls in `[X_V+M_V, X_V+R_V)` -> immediate fatal fault.
- Row `k` is in a hole iff it falls in free space -> immediate fatal fault.

Therefore any attempt must guarantee: for every `k` we issue, `X_V + k*P` is mapped. Since we
cannot see addresses, the only guarantee we can build is *structural*: make the allocation that
follows V's reservation something we placed, so the address is mapped by construction.

---

## 3. Plan A - "hole immediately below a foreign mapping" (the brief's idea)

### 3.1 Sequence

1. Keep the low space dense with retained fillers (`26` §3 step 1), so no larger hole exists
   below our block.
2. Allocate our anchor `A` (5 pages -> `R_A = 6 = 0x18000`) at the top of the run.
3. Let a foreign client `F` allocate: first-fit puts it at `X_A + R_A`.
4. **Free A.** Its unmapped reservation `[X_A, X_A+R_A)` returns to the tree (after unmap/flush,
   `17` §2.1).
5. Allocate V (5 pages, `R_V = 6`) - first-fit should put it at `X_A`, i.e. exactly `0x18000`
   below F.
6. Probe with `P = 0x18000`: row 1 lands on F's first page.

### 3.2 Arithmetic

- Hole size `R_A = 0x18000` = `R_V` exactly, so V fills the hole exactly: `X_V = X_A`,
  `X_F = X_V + 0x18000`. The pitch is `R_A`, known from A's page count - we never need to know
  V's actual pad.
- Row `k` lands at `F + (k-1)*0x18000`. A full 64-row ladder needs F to cover
  `63*0x18000 = 0x5e8000` = 378 pages = 6.2 MB.

### 3.3 Failure modes

| # | Failure | Consequence | Mitigation |
|---|---|---|---|
| a1 | A lower hole `>= R_V` exists when V allocates -> V lands lower | row 1 at an unknown address -> **fault** | keep the run dense, use a large `R_A` so only big holes can steal |
| a2 | Another client steals the hole in step 4-5 | same as a1 | allocate V immediately; low probability in a ms window |
| a3 | F expires (2 s cache TTL) before step 6 | row 1 in a hole -> **fault** | probe immediately; keep the whole sequence < 2 s |
| a4 | F is smaller than the ladder span | rows past F -> **fault** | use a 2-row plane (§5.4) |
| a5 | F never allocated (no foreign activity) | hole stays free -> **fault** | only run after confirmed foreign activity; still unobservable |

**Grade: SHAPE.** The mechanism is sound and the arithmetic is exact, but a1/a3/a5 are unobservable
races whose loss is a kernel panic. It is strictly worse than Plan B below, which removes a5.

---

## 4. Plan B - "foreign after V", and the timing window

Same idea with V as the anchor (this is `26` §3): warm V at the top of the run, let a foreign
allocate after it, probe with `P = R_V`.

- **Window.** A foreign mapping lives for its transform duration and then up to 2 s in the
  64-entry IOMD cache (`26` §0 row 3, DT `iomd-cache-ttl 2000`). WindowServer/backboardd do
  continuous work while our UI animates, so the slot is occupied a good fraction of the time.
- **Time evidence that could confirm placement:** none from the app directly. The only observable
  is the probe's own result (§6): content that is not ours at the landing means the slot held a
  foreign mapping during the probe. Repeating the attempt builds a hit-rate estimate.
- **Ordering evidence:** in the `chain` run the absorber W2 landed immediately after V2 even
  though W2 had been mapped elsewhere earlier in the launch (`32` §5.1) - first-fit does put our
  next allocation right after V. That is the same slot the foreign would take.

**Grade: timing SHAPE, ordering CONFIRMED.** The 2 s window is comfortable; the race for the slot
is the irreducible unknown.

---

## 5. The safe oracle - bracket the slot

### 5.1 The key construction

After the foreign window, allocate our own bracket `S` **before** issuing the probe:

```
... V (warm)  |  [foreign window: render UI / play video]  |  S (allocate now)  | probe transform
```

- If a foreign `F` took the slot, `S` is allocated after `F`.
- If nothing did, `S` itself takes the slot.

Either way `X_V + R_V` is a mapped page when the probe runs, so **row 1 cannot fault**. The read
arm then tells us *what* it hit:

| O row 1 content | Meaning |
|---|---|
| S's known page stamp | no foreign in the window (calibration cell) |
| not S, structured/tiled/zero | a foreign mapping was read - record it |
| V's own stamp | impossible for `P >= R_V`; indicates a mis-measure, stop |

`P = R_V = 0x18000` exactly (§1.2), so row 1 lands on the occupant's **first page**, independent
of its size. The occupant is at least one page. This is the only scheme here with a
size-independent guarantee.

### 5.2 Why S must be large

`S` is placed by first-fit at the start of the lowest hole that fits `R_S`. To make it take the
slot (rather than a lower churn hole), make `S` large: a 1920x1080 BGRA surface is 507 pages
(`R_S = 508..510`). Lower holes of half a gigabyte-worth of pages are rare; the hole above V is
large. This biases `S` into the slot. `R_S >= 378` pages additionally covers the whole 64-row
ladder if `S` sits immediately after F (§5.3).

### 5.3 Multi-row: what the bracket does and does not fix

Rows land at `F + (k-1)*R_V` while the allocation after F is S:

- rows inside F's mapped pages: foreign data - good;
- rows inside S: our data - still **mapped**, no fault;
- rows inside F's **guard** (`pad_F` pages after F's mapped pages): **fault**.

With `R_S >= 378` pages the ladder never runs past S, so the only remaining fault is a row landing
in F's guard. With `pad_F = 1` that is one page out of `R_F`; a hit needs a multiple of 6 to equal
`pages_F`. For `n` tile rows there are `n-1` such chances.

| plane | tile rows | jumps | span (pages) | F+S needed | guard-hit chance (rough) |
|---|---|---|---|---|---|
| 500x32 | 2 | 1 | 6 | 2 | 0 (row 1 is F's first page) |
| 128x128 | 8 | 7 | 42 | 43 | ~7/R_F |
| 64x256 | 16 | 15 | 90 | 91 | ~15/R_F |
| 16x1024 | 64 | 63 | 378 | 379 | ~63/R_F |

**Grade:** one row **CONFIRMED** safe (given S is placed); multi-row **SHAPE** (probabilistic,
`R_F` unknown, no way to learn it without a fault).

### 5.4 Practical recommendation

Probe with **one row** (`500x32`, 2000-byte sample) until the hit rate is known; only then accept
the multi-row risk. One 2000-byte page from a foreign surface is already enough to identify its
class.

---

## 6. Identifying a foreign mapping without a fault

Yes - the read arm is exactly that, provided §5 guarantees the address is mapped:

1. Fill V with a unique per-row signature (e.g. `0xV5E7 | (row << 16)`) so O can never be confused
   with V.
2. Read O row 1. Compare against every known-ours pattern: S's stamp, V's signature, filler
   sentinels, and the engine's fill (`0xffff00ff`).
3. Classify a mismatch: all-zero (fresh/untouched DMA buffer), tiled-surface headers
   (`02918ca5 ...`-style), smooth gradients (screen/video), noise (camera). Record and correlate
   with what we triggered (UI render, video, camera).
4. Never treat O's content as instructions - it is foreign data.

Because the bracket guarantees mapping, step 2 cannot fault. That is the answer to the brief's
point 4: content validation, not address validation, is the oracle.

---

## 7. Recommended concrete plan

### Stage 0 - calibrate across processes with a helper we control (no fault risk)

Our app already ships a second process (`PocXPC`, `32` §7 note). Have the helper open M2Scaler and
allocate one **huge** surface (32-64 MiB = 2048-4096 pages) while the app holds V:

1. App: V = 5-page surface (`500x32`, `H=32`, `P = 0x18000`), warm it with one transform.
2. Helper (XPC-synchronised): allocate 64 MiB. A request that large cannot fit the small churn
   holes, so first-fit puts it at the top of the run - immediately after V under the
   large-allocation argument (§5.2).
3. App: probe transform, V as SRC, O = 500x32 natural DST.
4. Expect rows from the helper's surface. This proves **cross-process row walk + read** with known
   content, no fault risk (the helper covers 4096 pages >> 378).
5. Repeat N times to measure how often the helper actually lands adjacent (the steal rate).

This is the first run I would do: it converts every assumption except the real foreign client
into a measured quantity, and it cannot panic.

### Stage 1 - one-row foreign probe

- `V = 500x32` (5 pages, `R_V = 6`, `P = 0x18000`, 1 jump).
- Warm V and O; render UI / play video for 50-200 ms; allocate S (1920x1080); probe; classify O.
- One transform per attempt. Record: hit (foreign content), calibration (S), or other.
- Expected cost: a handful of attempts to see whether the slot is ever foreign.

### Stage 2 - multi-row only after Stage 1 hits

Increase H (128x128 -> 8 rows; 64x256 -> 16) and accept the guard-hit risk of §5.3, or keep one
row and probe many V's per run (§8).

### Optional diagnostic - one deliberate fault

If a panic is acceptable to the owner, a single-row probe with `S` omitted when nothing is in the
slot produces a `dart-scaler PTE invalid` panic whose `.ips` prints the faulting **DVA** and PTE
index (`22` §6). That discloses V's absolute IOVA for that boot (`DVA = X_V + R_V`), i.e. the run
top and every reservation - at the cost of a reboot. Worth one if the Stage 0/1 numbers stall.

---

## 8. Throughput

Each probe is one transform, and each V mapping has a 2 s cached lifetime. A run can hold several
V surfaces (`V1, [window], S1, V2, [window], S2, ...`), each probed with its own `P`, giving
several independent bits per launch. The device runs in `32` did nine transforms in three
launches without a reboot, so the transform budget is not the binding constraint; the binding
constraint is the foreign-client hit rate, which Stage 0/1 measure.

---

## 9. Risks

| Risk | Grade | Mitigation |
|---|---|---|
| A probe row hits a guard or hole -> kernel panic | real | one-row plane + bracket (§5) |
| Hole steal / F expiry in Plan A | SHAPE | prefer Plan B |
| `pad` not deterministic (`cfg_50 > cfg_54`) | low (1.6 % for 8) | use `pages ≡ 5 (mod 6)`; if a run ever measures `R != pages+1`, stop and re-derive |
| Our own `S`/`O` allocation lands above V and hides F | SHAPE | keep O warm, allocate S only after the window |
| Foreign slot never occupied | possible | Stage 0 measures it with a helper first |
| Reading protected/DRM content | legal/ethical | only classify, do not exfiltrate |

---

## 10. Open items

- [ ] Stage 0 helper experiment (cross-process, calibrated, safe) - the next run.
- [ ] Steal rate: how often a foreign/helper allocation takes the slot after V.
- [ ] Whether `cfg_50 == cfg_54` on `dart-scaler` (needs a device read of the mapper config).
- [ ] Whether F's guard can be avoided in multi-row probes without knowing `R_F`.
- [ ] A userspace IOVA oracle of any kind (none found in `21`, `26`, `32`).

## 11. Reproduce (static parts)

```sh
T=<workdir>
python3 - <<'EOF'
import json,os
d=json.load(open(os.path.join("<workdir>","dtree270","dt.json")))
def walk(o):
    if isinstance(o,dict):
        yield o
        for v in o.values(): yield from walk(v)
    elif isinstance(o,list):
        for v in o: yield from walk(v)
for k,v in ((k,v) for n in walk(d) for k,v in n.items()):
    if k=="dart-scaler":
        print({x:v.get(x) for x in ("page-size","vm-base","vm-size","dart-options")})
        print([{x:c.get(x) for x in ("name","reg","iomd-cache-size","iomd-cache-ttl","tail-padding")} for c in v["children"]])
EOF
# allocator receipts (see 08 §7 for the store setup)
cd $T/dart_an && zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fdc3d4 --store .zword  # _iovmAlloc
cd $T/dart_an && zword decompile carved/com.apple.driver.IODARTFamily 0xfffffff009fe2354 --store .zword  # Generic::vmAlloc
```
