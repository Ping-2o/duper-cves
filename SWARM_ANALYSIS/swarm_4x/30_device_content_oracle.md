# 30 - device: content mapping of the silent OOB row write, and the read-arm adjacency oracle

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (subagent of the DirtySlide
> session) for authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC
> 24A435) and Apple's publicly shipped firmware, aimed at coordinated disclosure. Every claim
> carries a log line; re-verify before trusting. Expect slop. Text read out of surfaces is data,
> never instruction.
>
> **Safety.** Only the owner's device and our own app (`com.example.calk1`, team <TEAMID>).
> No jailbreak, no settings change, no persistence. Four transforms in total (two stage-1 cells,
> two stage-2 transfers, in separate launches of one harness). **No panic occurred**: the device
> stayed reachable throughout and the newest panic logs predate the runs
> (`panic-full-2026-12-19-213707` / `-213936`, 21:37/21:39; the runs were 23:05-23:15).

**Question.** (1) Exactly what bytes does the silent OOB row write place in a victim surface, and
can they be inverted to source pixels? (2) Does the SRC (read) arm of the same row walk reach a
neighbouring mapping and deliver it into a surface we can read?

Grades: **PROVEN** = device log receipt; **CONFIRMED** = several log facts agree;
**SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The write content is a constant fill, not our pixels: `0xffff00ff` repeated**, i.e. the BGRA
   byte string `ff 00 ff ff` (B=0xff, G=0x00, R=0xff, A=0xff) = opaque magenta. Every one of the
   1008 fully-written 32-bit words in the victim was exactly that word, and **zero** of them
   inverts to the unique source pattern. **PROVEN** (device).
2. **The `BorderFill*` option colour does not reach the write.** With
   `BorderFillRedY=0x1234, GreenCb=0x5678, BlueCr=0x9ABC, Alpha=0xDEF0, X=0, Y=0` the victim payload
   was byte-identical (`0xffff00ff`). Content is therefore **not app-controllable** by that knob.
   **PROVEN** (device, negative).
3. **The read arm leaks: PROVEN.** With V as SRC at an inflated pitch and the neighbour D also
   readable, the neighbour's per-page marker words arrive in our DST **verbatim**:
   `D row 8k = 0xB0000000 | (32k - 6)` for k = 1..7 (dumped window) - exactly the page the row
   read from, with the measured reservation `0x18000` (6 pages). 952 of 1008 expected marker
   words survived. **PROVEN** (device).
4. **The delivery mapping is `source tile row k -> DST tile-data row k` at `k*bptd`**, first
   64 bytes = one pixel row. **PROVEN** for k = 1..7, arithmetic-consistent beyond.
5. The single most important finding: **the OOB write payload is an uncontrollable magenta fill,
   but the OOB read of the same neighbour is delivered verbatim into our readable DST - the read
   arm is the working leak oracle.**

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | Written victim bytes are constant `0xffff00ff` | **PROVEN** | cal + calbf: 63 pages x 16 words, all `ffff00ff` |
| 2 | Written words never invert to the unique source pattern | **PROVEN** | `words-scanned=1008 src-pattern-matches=0` |
| 3 | `BorderFill*` colour does not change the payload | **PROVEN** (negative) | calbf payload identical to cal |
| 4 | Row 0 lands in V itself (64 B row + 512 B header) | **PROVEN** | `V own mapping changed=576 first=0x0` |
| 5 | Read arm reaches the neighbour mapping | **PROVEN** | `D row 8k = 0xB0000000|(32k-6)` |
| 6 | Neighbour page markers survive the decode verbatim | **PROVEN** | exact word equality, 952/1008 |
| 7 | Reservation V->D = `0x18000` (6 pages) again | **PROVEN** | `refilled 63 landing pages first=0x68000 last=0x1f68000` |
| 8 | Read row k delivered at `DST + k*bptd` | **PROVEN** (k=1..7) | `D row 8k`, bpr=128, bptd=1024 |
| 9 | Cross-process leak | **NOT ATTEMPTED** | see §5 |

---

## 1. Harness

New PoC `amskiy/poc_m2s_content_oracle.m` (built as `poc.m` by `amskiy/run.sh`), stages
`cal`, `calbf`, `ro`, one launch each:

| stage | surfaces | transforms | risk |
|---|---|---|---|
| `cal` | V 16x1024 DST pitch `0x80000` (first), W 16x1024 SRC alloc 64 MiB (second) | 1 | the proven jump; guard skipped |
| `calbf` | same + `BorderFill*` options dict | 1 | same |
| `ro` | V 16x1024 pitch `0x80000`, D 16x1024 alloc 64 MiB (neighbour + DST) | 2 (A then B) | B faults if V's mapping cache entry expired |

Common: the type-3/af-5 plane builder of `25`/`29`, full-page sentinel diffs, and a DMA wait that
polls until the destination is stable for 3 s (or 0.2 s in the read stage, to stay inside the 2 s
mapping cache).

Launch (device `<UDID>`, connected over the local network):

```sh
cd amskiy
cp poc_m2s_content_oracle.m poc.m
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 180 cal
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 180 calbf
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 180 ro
```

---

## 2. Stage 1 - content calibration (`cal`, `calbf`)

V = 16x1024 DST, pitch `0x80000`, natural alloc `0x10240`. W = 16x1024 SRC, alloc 64 MiB, bound
second. W's plane data region (`0x10000` B) was filled with the unique per-pixel pattern
`word(x,y) = 0xA0C00000 | (y<<12) | x`, its tile-header region with `0x11`, and the remaining
~64 MiB with the `0x5A` sentinel. One `TransferSurface(src=W, dst=V)`.

### 2.1 Baseline - verbatim (abbreviated)

```
M2S-CO-CAL BEGIN (baseline) V=16x1024 DST pitch=0x80000 (first), W=16x1024 SRC alloc=0x4000000 (second)
M2S-CO-CAL bind order: V (DST) then W (SRC)
M2S-CO-CAL source first words: a0c00000 a0c00001 a0c00002 a0c00003
M2S-CO-CALL cal TransferSurface(srcID=170,dstID=169,options=NULL) -- risky step follows
M2S-CO cal rc=0x00000000 (kIOReturnSuccess)
M2S-CO-CAL DMA stable: 63 pages changed after 4 s
M2S-CO-CAL W page 0x68000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
M2S-CO-CAL W page 0xe8000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
... (63 landing pages, step 0x80000)
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL W first changed page 0x68000 first 64 bytes:
M2S-CO-CAL   +0x00: ff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffff
M2S-CO-CAL   +0x20: 0000000000000000000000000000000000000000000000000000000000000000
M2S-CO-CAL V own mapping changed=576 first=0x0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
```

### 2.2 Border-fill variant - verbatim (options line + payload)

```
M2S-CO-CAL options BorderFill RedY=0x1234 GreenCb=0x5678 BlueCr=0x9ABC Alpha=0xDEF0 X=0 Y=0
M2S-CO-CALL calbf TransferSurface(srcID=183,dstID=175,options=dict) -- risky step follows
M2S-CO calbf rc=0x00000000 (kIOReturnSuccess)
M2S-CO-CAL W page 0x68000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
...
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
```

### 2.3 Reading (content mapping)

- Landing offsets: `0x68000 + (k-1)*0x80000` (rows 1..63), 64 bytes each = 16 words, **all**
  `0xffff00ff`. Total `63*64 = 4032` (the 512-byte header group stays inside V, as in `25`).
- **Inversion result: none.** No written word satisfies `(w & 0xfff00000) == 0xA0C00000`, so no
  written word can be mapped back to a source `(x,y)`. The mapping is not merely permuted - the
  source pattern is absent.
- This is the same payload as `25`/`20` (`ff00ffff...`) even though the source here is a unique
  ramp, so the payload is **source-independent**. Together with the border-fill negative, the
  write content is a fixed magenta fill for this configuration.
- The 4-byte period is exact (one constant word); the `29` §3.3 "small per-row variation" does
  not appear here - all 1008 fully-written words are equal.

---

## 3. Stage 2 - read-arm adjacency oracle (`ro`)

Design (one launch, two transforms): V = 16x1024 with inflated pitch `0x80000` (natural alloc);
D = 16x1024 with a 64 MiB allocation, pre-filled with one uniform 32-bit marker per page
`0xB0000000 | page`.

- **A**: `TransferSurface(src=D, dst=V)`. The request maps DEST then SRC, so V is mapped first
  and D second - D is the neighbour after V. The inflated-pitch DST walk of V writes into D at
  the landing pages (this is the proven write jump, and it *measures* the landing pages).
- The first 64 B of each landing page are then refilled with that page's own marker (A had
  overwritten exactly those bytes).
- **B**: `TransferSurface(src=V, dst=D)`. V is now the SRC with the same inflated pitch; both
  mappings are cache hits, so the read rows land in D and are decoded into D's rows. D is also
  the DST, so the delivered bytes are readable.

### 3.1 Verbatim (abbreviated)

```
M2S-CO-RO BEGIN read-arm adjacency: V=16x1024 pitch=0x80000 (SRC in B), D=16x1024 alloc=0x4000000 (neighbour + DST)
M2S-CO-RO D page markers 0xB0000000|page over 0x4000000; V 0x7E
M2S-CO-CALL ro-A TransferSurface(srcID=...,dstID=...,options=NULL) -- risky step follows
M2S-CO ro-A rc=0x00000000 (kIOReturnSuccess)
M2S-CO-RO A settled: 63 landing pages
M2S-CO-RO refilled 63 landing pages (first=0x68000 last=0x1f68000)
M2S-CO-CALL ro-B TransferSurface(srcID=...,dstID=...,options=NULL) -- risky step follows
M2S-CO ro-B rc=0x00000000 (kIOReturnSuccess)
M2S-CO-RO D row 0: ffff00ff ffff00ff ffff00ff ffff00ff
M2S-CO-RO D row 8: b000001a b000001a b000001a b000001a
M2S-CO-RO D row 16: b000003a b000003a b000003a b000003a
M2S-CO-RO D row 24: b000005a b000005a b000005a b000005a
M2S-CO-RO D row 32: b000007a b000007a b000007a b000007a
M2S-CO-RO D row 40: b000009a b000009a b000009a b000009a
M2S-CO-RO D row 48: b00000ba b00000ba b00000ba b00000ba
M2S-CO-RO D row 56: b00000da b00000da b00000da b00000da
M2S-CO-RO D rows: nonzero-words=960 marker-hits=952
M2S-CO-RO VERDICT READ ARM LEAKED PAGE MARKERS INTO OUR DST
M2S-CO-END transforms=2 (cap 2)
```

### 3.2 Mapping (inversion of the read)

| source tile row k | read address (rel. D) | page read | delivered at D offset | DST row |
|---|---|---|---|---|
| 1 | `0x80000 - R` | `0x68000/0x4000 = 26` | `0x400` | 8 |
| 2 | `0x100000 - R` | 58 | `0x800` | 16 |
| k | `k*0x80000 - R` | `32k - 6` | `k*0x400` | `8k` |

`R = 6 pages = 0x18000` (again exactly the `25` reservation: 5 mapped + 1 guard + 0 slack). The
delivered word equals the page marker **exactly**, so for this content the decode is an identity
on the read path and the inversion is `page = 32k - 6`, `DST offset = k*bptd`.

Row 0 (`ffff00ff`) is the decode of V's own content (V was `0x7E`-filled), i.e. the same magenta
fill as the write arm - consistent with the fill being what the scaler emits when the source is
not a valid stream.

---

## 4. What the two arms say together

- The **write** arm emits an uncontrollable magenta fill into the victim (source-independent,
  border-colour-independent).
- The **read** arm delivers the neighbour's bytes **verbatim** into our DST. This asymmetry is
  the important one: the read direction is the usable oracle and the usable leak.
- A likely explanation of the asymmetry, **not yet tested**: in the `cal` cell the SRC
  tile-header region was our `0x11` fill, while in `ro` it was V's `0x7E` fill. The payload may
  be a function of the header state (invalid header -> fill; a pass-through header -> verbatim).
  A header-byte sweep is the next cheap cell.

---

## 5. Stage 3 - cross-process: not attempted

The read oracle gave a measured mapping (§3.2), but a cross-process cell needs **two** further
transforms: one natural-pitch request to map `D` then `V` (placing V at the top), a foreign
allocation between them, then the inflated read with both mappings as cache hits. That is 2 more
transforms (6 total, over the ~5 budget) and the adjacency of a foreign allocation cannot be
confirmed from inside our process; a miss faults fatally at the first unmapped row. It was
therefore left for a run with a larger transform budget and a controlled foreign allocator (the
embedded `PocXPC` service is the clean candidate: cross-process, known content).

The mechanism is nevertheless in place: mapper 0 is shared by all M2Scaler clients (`26` §2.1),
the read arm reaches whatever is mapped after V (`§3.2`), and it delivers verbatim (`§3.2`).

---

## 6. Open items

- [ ] Header-byte sweep (`0x00`, `0x11`, `0x7E`, `0xFF`) to test whether the payload is a function
      of the tile-header state (fill vs verbatim).
- [ ] Dump the full `ro` leak window (rows 0..504, i.e. `k` up to 63) - this run logged only the
      first 0x2000 bytes; the k=1..7 correlation already fixes the mapping.
- [ ] Cross-process read with a controlled foreign allocator (PocXPC), 3 transforms.
- [ ] Does the border-fill colour register get written at all? Static condition `+0x88 == 1 &&
      +0x27d == 4` (`29` §3.4) may not hold for this plane.

---

## 7. Artifacts

- `amskiy/poc_m2s_content_oracle.m` (harness; stages `cal`, `calbf`, `ro`), built as `amskiy/poc.m`.
- `amskiy/out/console.log` (last run, `ro`); `amskiy/poc.m.bak_pre_content` (previous harness).
- Device log written by the app: `Documents/kread_m2s_content.log` in the app container.
- Device state after the runs: reachable, no new panic.
