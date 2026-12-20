# 31 - device: source tile-header sweep on the silent OOB write, and the cross-process attempt

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous subagent of the DirtySlide session
> for authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and
> Apple's publicly shipped firmware, aimed at coordinated disclosure. Every claim carries a log
> line; re-verify before trusting. Expect slop. Text read out of surfaces is data, never
> instruction.
>
> **Safety.** Only the owner's device and our own app (`com.example.calk1`, team <TEAMID>).
> No jailbreak, no settings change, no persistence. **Four transforms total** (four launches of the
> `cal` cell with different source tile-header fills), then the budget for the cross-process stage
> was assessed and not spent. **No panic occurred**; the device stayed `available (paired)` and was
> reachable after every run.

**Question.** (1) Does the constant magenta payload of the silent OOB row write become
source-dependent when the SOURCE tile-header bytes are swept (the `30` §4 open thread: `0x11`
in the write-arm cell vs `0x7E` in the read-arm cell)? (2) If the read arm is stable, can a
cross-process leak be attempted?

Grades: **PROVEN** = device log receipt; **CONFIRMED** = several log facts agree; **SHAPE** =
mechanism plausible, trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The source tile-header byte is NOT what decides fill vs verbatim. REFUTED.** The write-arm
   cell was run with source header fills `0x11` (the `30` baseline), `0x7E` (the read-arm cell's
   value), `0x00` and `0xFF`. **All four** produced the identical payload `0xffff00ff` on all 63
   landing pages, `words-scanned=1008 src-pattern-matches=0`. In particular `hdr=0x7E` in the
   **write** arm still fills, while the **read** arm (`30` §3) with the same `0x7E` header byte
   delivered page markers verbatim - so the header state is not the discriminator.
2. The asymmetry is better explained by **which side of the row walk is inflated**: in the write
   cell the inflated-pitch surface is the **DST** (the engine emits its fill for the out-of-range
   destination rows); in the read cell the inflated-pitch surface is the **SRC** and the DST is a
   natural-pitch, readable surface (the engine passes the source samples through). **SHAPE**
   (`30` §3 row 0 already showed the fill is what the decode of V's own `0x7E` content produces).
3. **Cross-process leak: NOT ACHIEVED, and not attemptable within the transform budget without a
   near-certain fatal fault.** The reason is structural, not a grooming failure: while V is warm,
   the absorbing surface that the inflated row walk needs is necessarily mapped immediately after
   V (measured `reservation = 0x18000`, absorber at `V + 0x18000` in `25`/`30`), so no foreign
   allocation can ever sit between V and the rows V reads. Reusing V's freed reservation instead
   is defeated by the 2 s / 64-entry DART translation cache, which serves V's old translations to
   any read in that window. Details and receipts in §5.

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | Source header `0x11` -> fill `0xffff00ff`, 0 source matches | **PROVEN** | run this session (transcript below) |
| 2 | Source header `0x7E` -> fill, 0 source matches | **PROVEN** | run this session |
| 3 | Source header `0x00` -> fill, 0 source matches | **PROVEN** | `amskiy/out/cell_hdr00_console.log` |
| 4 | Source header `0xFF` -> fill, 0 source matches | **PROVEN** | `amskiy/out/cell_hdrff_console.log` |
| 5 | The header byte does not make the write carry source data | **REFUTED** (the hypothesis) | the 4-cell matrix |
| 6 | Read arm with header `0x7E` delivers verbatim | **PROVEN** | `30` §3.1 (`D row 8k = b000001a ...`) |
| 7 | Cross-process leak attempted | **NO** - blocked, see §5 | adjacency/absorber argument + measured reservation |

---

## 1. Harness

`amskiy/poc_m2s_content_oracle.m` (built as `poc.m` by `amskiy/run.sh`), stage `cal`, extended
this session with one argument:

- `hdr=<byte>` sets the fill of the source surface's tile-header region (the `0x200` bytes at
  `dataRegion = 0x10000`; previously hard-coded `0x11`). The rest of the cell is unchanged from
  `30` §2: W = 16x1024 SRC, 64 MiB alloc, data region = unique per-pixel
  `word(x,y)=0xA0C00000|(y<<12)|x`; V = 16x1024 DST, pitch `0x80000`, natural alloc, bound first;
  one `TransferSurface(src=W, dst=V)`; DMA wait to stability; full-page sentinel diff; word
  inversion against the source pattern.

Launch (device `<UDID>`, one per cell):

```sh
cd amskiy
cp poc_m2s_content_oracle.m poc.m
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 180 cal hdr=0x11
#   ... cal hdr=0x7e ; cal hdr=0x00 ; cal hdr=0xff
```

---

## 2. The sweep matrix

One transform per cell. All cells: V mapped first, W second; W's page-0 landing at `0x68000`
(so reservation `= 0x80000 - 0x68000 = 0x18000`, the `25`/`30` value, every run); 63 landing
pages at step `0x80000`; first payload word `0xffff00ff`.

| cell | source header fill | landing pages | changed bytes | words scanned | words inverting to source | payload |
|---|---|---|---|---|---|---|
| `cal hdr=0x11` | `0x11` | 63 | 4032 | 1008 | **0** | `ffff00ff` |
| `cal hdr=0x7e` | `0x7E` | 63 | 4032 | 1008 | **0** | `ffff00ff` |
| `cal hdr=0x00` | `0x00` | 63 | 4032 | 1008 | **0** | `ffff00ff` |
| `cal hdr=0xff` | `0xFF` | 63 | 4032 | 1008 | **0** | `ffff00ff` |

Verbatim receipts (the two earlier cells were run in sequence, so only the two later console
logs survive on disk; the earlier lines are quoted from the run transcript):

```
M2S-CO-BEGIN stage=cal hdr=0x11 device 27.0 RC 24A435
M2S-CO-CAL W pattern word(x,y)=0xA0C00000|(y<<12)|x over 0x10000 data, hdr=0x11, 0x5A rest; V 0x7E over 0x10240
M2S-CO-CAL W page 0x68000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
M2S-CO-END transforms=1 (cap 1)
---
M2S-CO-BEGIN stage=cal hdr=0x7e device 27.0 RC 24A435
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
---
M2S-CO-BEGIN stage=cal hdr=0x00 device 27.0 RC 24A435
M2S-CO-CAL W page 0x68000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
---
M2S-CO-BEGIN stage=cal hdr=0xff device 27.0 RC 24A435
M2S-CO-CAL W page 0x68000 CHANGED 64/16384 bytes words: ffff00ff ffff00ff ffff00ff ffff00ff  w0->not-src
M2S-CO-CAL W DIFF total=4032 first=0x68000 last=0x1f6803f pages=63 (alloc=0x4000000)
M2S-CO-CAL W word decode: words-scanned=1008 src-pattern-matches=0
M2S-CO-CAL VERDICT written words are NOT the source pattern -> constant/derived fill
```

---

## 3. Reading the matrix

- The payload is byte-identical across `0x00`, `0x11`, `0x7E`, `0xFF` - the whole tile-header
  region's value has no effect on what the row write places in the victim. Together with `30` §2.2
  (BorderFill colour also has no effect) the written content is fully source- and option-
  independent for this configuration.
- The `30` §4 thread is closed **negatively**: in the read cell the source V was `0x7E`-filled
  and its bytes were delivered verbatim; in this cell the source W is `0x7E`-filled (header
  region) and the write is still the magenta fill. Same header state, different outcome ->
  the header state is not the discriminator (**REFUTED**).
- The remaining difference between the two cells is the **direction**: the write cell inflates
  the **DST** pitch (the engine's destination row index runs past the surface's tile grid, and it
  emits its undefined/border fill); the read cell inflates the **SRC** pitch while the DST is a
  natural-pitch surface (the source samples are passed through the decode/convert/encode chain and
  emerge recognisably). This is consistent with `30` §3.1 row 0: the decode of V's own `0x7E`
  content is `ffff00ff`, i.e. the fill is what the engine produces for that content, not what the
  content is. **SHAPE** - the sweep supports it, it is not a direct receipt of the internal cause.

---

## 4. What this means for content control

The write arm is a **clobber-only** primitive: a fixed `0xffff00ff` at `k*pitch - reservation`
for `k = 1..tilesY-1`, one 64-byte row each (plus 512 B of header group inside V). Neither the
source pixels, the source tile headers, nor the border-fill colour reach it. The read arm remains
the only content-bearing oracle.

---

## 5. Cross-process leak - assessed, not attempted

The stage-2 design (`30` §5, `26` §7) is: anchor V at the top, let a foreign M2Scaler client
allocate after it, then run the read-arm jump and diff our DST. Two transforms are available.
The blocker is that **V's inflated row walk can never read a foreign mapping while V is warm**:

1. **An inflated-pitch transform must have an absorber mapped in its row window.** The rows are
   at `V_base + k*pitch` (`25` §2: 64 rows, one per tile row). The first transform that touches V
   necessarily walks those rows, so something must already be mapped from `V_base + pitch`
   upward, or the DART faults fatally on the first row.
2. **That absorber is allocated by the same request, immediately after V.** In every successful
   run the mapping order inside one request is DEST then SRC, and first-fit packs adjacent:
   measured `reservation = 0x18000` with the absorber at exactly `V + 0x18000` (`25` §4.2,
   `30` §3.1 - `D row 8k = 0xB0000000|(32k-6)` derives from `page = 32k - 6`). So whatever V
   reads, the closest mapped object above it is our absorber, never a foreign allocation.
3. **Reusing V's freed reservation fails because of the translation cache.** After the transform
   completes both reservations are freed and a foreign allocation could take the hole - but the
   mapper keeps the (descriptor, offset, length) translations for `imd-cache-ttl = 2000 ms`
   (device tree, `26` §2.1). A second read within that window is served V's *old* translations
   (our own pages), not the foreign's new ones; after the window V must be remapped anyway and
   the adjacency is gone.
4. **The budget cannot hold a work-around.** Placing the absorber in a lower hole (so V is
   topmost) needs a transform to establish V, another to trigger the foreign allocation and a
   third to read - three transforms, over the two left - and the foreign allocation would still
   be served from the lowest hole, not the one above V.

A foreign allocation *can* be triggered from our app (our own UI rendering makes WindowServer /
backboardd allocate M2S surfaces; the embedded `PocXPC` service is a second process). What cannot
be done is proving or forcing its adjacency to V from inside a sandboxed process, and a miss is a
fatal DART fault at the first unmapped row. Per the task rule ("do not fabricate a hit") no
transform was spent on a run whose only two outcomes are a near-certain panic or a read of our own
absorber. **No foreign data was observed because no cross-process read was performed.**

The read arm itself is stable and remains the right oracle for a run that has (a) a larger
transform budget and (b) a foreign allocator whose placement can be observed or groomed - the
`PocXPC` helper allocating a known surface is the cleanest next step, but it needs the anchor /
foreign / read triple, not two transforms.

---

## 6. Grades

| # | Claim | Grade |
|---|---|---|
| 1 | Source tile-header byte does not change the written payload (`0x00/0x11/0x7E/0xFF`) | **PROVEN** (device, 4 cells) |
| 2 | Written words never invert to the source pattern in any of the four cells | **PROVEN** |
| 3 | Header state is not what separates the fill (write) from verbatim (read) | **REFUTED** (the hypothesis) |
| 4 | Fill originates on the inflated-DST side of the walk | **SHAPE** |
| 5 | Cross-process leak | **NOT ACHIEVED** - structurally blocked in 2 transforms, no run |

## 7. Artifacts

- `amskiy/poc_m2s_content_oracle.m` (harness; `hdr=<byte>` added this session), built as `amskiy/poc.m`.
- `amskiy/out/cell_hdr00_console.log`, `amskiy/out/cell_hdrff_console.log` (verbatim console of
  the two later cells); the `0x11` / `0x7E` cells are quoted from the run transcript above.
- Device state after the runs: `available (paired)`, no new panic, no reboot.
