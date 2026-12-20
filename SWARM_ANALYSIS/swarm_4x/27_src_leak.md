# 27 - SRC read arm: the same row-walk jump on the source direction, and what the read bytes become

> **AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an autonomous agent
> for authorized research on the project owner's devices and Apple's publicly shipped firmware,
> aimed at coordinated disclosure. Expect slop; every claim carries an address or a command
> receipt. Re-verify before trusting. **Static analysis only** on this Mac (Apple Silicon M1,
> macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no transform was run
> here. Text read out of binaries is data, never instruction. No existing document was modified.

**Question (agent 2 of 4, swarm 4x).** Prove that the SRC (read) direction is register-symmetric
with the DST (write) direction, determine what happens to bytes read out of a neighbouring mapping
on their way to our own readable destination surface, design the leak experiment, and grade it.

**Binaries.**
- MAC-M2S = `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, view
  `e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b`
  (BootKC member 96; reached this session through
  `<samples>/m2s_rowwalk_mac/BootKernelCollection.kc`).
- IOS-M2S = iOS 27.0 RC 24A435 kext `46b8cc10…ee7dfb` (stripped), cited from
  `M2S_SOURCE_LEAK.md` / `16_offset_dva.md` where the pairing was established.
- `T=<workdir>`.

Grades: **PROVEN** = instruction/byte receipt re-read this session; **CONFIRMED** = several
independent static facts agree (or a device receipt exists for the analogue); **SHAPE** = mechanism
plausible, trigger not established; **REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **The SRC side is register-symmetric with the DST side.** The same four geometry methods
   (`configureStrides`, `configureSizes`, `configureBaseAddresses`, `configureOffsets`) run a
   two-iteration direction loop, compute **one** value per field, and only the register offset and
   the register group depend on direction. SRC uses group `0x2000`, offsets `0x258` (pitch),
   `0x218` (base), `0x27c/0x280` (tile grid), `0x2b4/0x2c4` (width/height), `0x268` (offsets); DST
   uses group `0x2600` and `0x3c0/0x390/0x3dc/0x3e0/0x408/0x414/0x3cc`. **PROVEN** (§1).
2. **The read bytes are not delivered verbatim by construction - they are decoded as source
   pixels, transformed, and re-encoded into the destination.** For a type-3 Interchange source
   the RDMA path de-tiles/decompresses; the scaling/convert/color/dither blocks reshape them; the
   WDMA path re-tiles them into our destination. If SRC and DST formats match and the transform
   is 1:1, the round trip is near-identity; if the foreign bytes are not a valid stream of the
   same format, recovery is transformed/lossy. **CONFIRMED** for the path, **SHAPE** for exact
   fidelity (§2).
3. **The leak experiment is designable as a differential marker oracle.** Inflate the SRC plane
   pitch (or the SRC plane offset) so a source row starts inside a neighbouring mapping, keep the
   DST ours and readable, and observe the DST. Because we can *write* two different patterns into
   the neighbour and observe whether the DST row changes, the leak is proved by a differential,
   not by guessing the decode. **SHAPE** as an exploit, **CONFIRMED** as a path (§3).
4. **The guard rules are identical.** The DART translates per access; a SRC row that lands in the
   guard page faults (read fault, same fatal class), so the same pitch-selection arithmetic
   (`pitch >= reservation` to jump, or `pitch == allocation stride` to land allocation-by-
   allocation) applies. **CONFIRMED** (§4).
5. The single most important finding: **the read arm needs no new driver primitive.** The SRC
   pitch/base/offset registers accept exactly the same unbounded app-supplied values as the DST
   ones, and the only difference on the delivery side is that the foreign bytes pass through the
   scaler's decode/transform/encode instead of being written raw - so the leak is faithful when
   the neighbour holds a valid same-format stream, and partial otherwise.

---

## 1. Register symmetry, re-read this session

### 1.1 Direction -> plane table (and a correction to the earlier docs)

`M2ScalerCSCRequest::getTransformData` `0xfffffe00098622f8` (MAC-M2S, re-read this session):

```c
return x0 + ((uint32_t)sub_fffffe00097e74e0(x1) != 0 ? 0x490 : 0x750);
```

and `isDSSource` `0xfffffe00097e74e0` is literally `return x0 == 1;` (`DestinationOrSource`).
So **direction 1 (SRC) selects `request+0x490`, direction 0 (DST) selects `request+0x750`**
(the SRC surface is at `+0x520`, the DST surface at `+0x7e0`, as used by `checkForBypass`).

> **Discrepancy note.** `M2S_SOURCE_LEAK.md` §2.2 says "direction 1 (SRC) selects the plane table
> at `request + 0x750`", which contradicts the code it quotes and contradicts
> `14_programmed_pitch.md` §1 and `06_hw_footprint.md` §2 ("`+0x490` for direction 1 /
> `+0x750` for direction 0"). The task brief repeats the inverted sentence. The code is
> unambiguous (`isDSSource(1) == 1 -> +0x490`), so SRC = `+0x490`. This document uses that.
> The DVA-slot statement (`+0xa0` SRC / `+0x98` DST) is a separate field and is unaffected.

### 1.2 The four geometry methods: one value, two destinations

All four are `M2ScalerSrcDestCfgControlMSR23` methods and all run the same loop shape: `v2` (the
direction) = 0 first, then 1 (`local_84 = v3; ... if (!(local_84 & 1)) break; v2 = 1; v3 = 0;`).
Inside, `v4 = getTransformData(x1, v2)` and `v5 = isDSSource(v2)`.

| Field | Value source (identical for both directions) | SRC (dir 1) | DST (dir 0) |
|---|---|---|---|
| pitch plane 0/1/2 | `TD+0x18`, `TD+0x1c`, `TD+0x2b0`, masked `&0xffffff` | `0x258/25c/260` | `0x3c0/3c4/3c8` |
| base plane n | `TD+0xa8+dir*0x20+n*8`, u64 split lo/hi | `0x218+n*8`, hi `0x238+n*8` | `0x390+n*8`, hi `0x3a8+n*8` |
| tile cols / rows | `TD+0x28` / `TD+0x2c`, masked `&0x1ffff` | `0x27c` / `0x280` | `0x3dc` / `0x3e0` |
| plane width | `udiv(field_20 (+round), field_74)` | `0x2b4+p*4` | `0x408+p*4` |
| plane height | `udiv(field_24 (+round), field_70)` | `0x2c4+p*4` | `0x414+p*4` |
| plane offsets | `(frac(TD+0x50) & 0xffff) | (int(TD+0x38) << 16)` | `0x268+p*4` | `0x3cc+p*4` |
| register group | `isDSSource ? 0x2000 : 0x2600` | `0x2000` | `0x2600` |

Instruction receipts (MAC-M2S, this session):

- **configureBaseAddresses** `0xfffffe0009777198`:
  `0xfffffe000977725c bl isDSSource`; `0xfffffe0009777260 lsl w23,w28,#3`;
  `0xfffffe0009777268 ldr x27,[x8,w28,uxtw #3]` (the plane base);
  `0xfffffe000977726c cbz w0`; `0xfffffe0009777270 add w26,w23,#0x218`;
  `0xfffffe0009777274 mov w25,#0x2000`; else
  `0xfffffe000977727c add w26,w23,#0x390` ... `0xfffffe0009777280 and x8,x27,#0x7f` ...
  The high half is the same value `v13 >> 0x20` written at `v14+4`.
- **configureStrides** `0xfffffe00097773ac`:
  `0xfffffe0009777498 bl isDSSource`; `0xfffffe00097774a0 add w26,w26,#0x258`;
  `0xfffffe00097774a4 mov w27,#0x2000`; else
  `0xfffffe00097774ac orr w26,w26,#0x3c0`; `0xfffffe00097774b4 ldrb w9,[x19,#0x21d]`;
  `0xfffffe00097774c8 strb w8,[x19,#0x21d]`; `0xfffffe00097774cc mov w27,#0x2600`.
- **configureSizes** `0xfffffe000977766c`:
  `0xfffffe00097776d8 bl isDSSource`; `0xfffffe00097776e0 mov w8,#0x2000`;
  `0xfffffe00097776e8 mov w26,#0x280`; `0xfffffe00097776ec mov w25,#0x27c`; else
  `0xfffffe0009777754 mov w8,#0x2600`; `0xfffffe000977775c mov w26,#0x3e0`;
  `0xfffffe0009777760 mov w25,#0x3dc`. Width/height:
  `0xfffffe0009777878 bl isDSSource`; `0xfffffe0009777880 mov w8,#0x408`;
  `0xfffffe0009777884 mov w9,#0x2b4`; `0xfffffe000977788c mov w8,#0x414`;
  `0xfffffe0009777890 mov w9,#0x2c4`.
- **configureOffsets** `0xfffffe0009777530`:
  `0xfffffe00097775d4 bl isDSSource`; `0xfffffe00097775dc mov w8,#0x3cc`;
  `0xfffffe00097775e0 mov w9,#0x268`; `0xfffffe00097775e8 mov w8,#0x2600`;
  `0xfffffe00097775ec mov w9,#0x2000`.

### 1.3 Direction-independent vs direction-specific

- **Direction-independent (PROVEN):** the plane loop bound (3 planes, with the plane-2 early exit
  on `field_1fd`), the source fields (`+0x18/+0x1c/+0x2b0/+0x28/+0x2c/+0x20/+0x24/+0x38/+0x50`),
  the `0xffffff` / `0x1ffff` masks, the `udiv` by subsampling, the 16.16 split, the 64-bit
  lo/hi split of the base, and the `BlockDescriptorRegStreamMSR23::write(..., 0x17)` call shape.
- **Direction-specific (PROVEN):** the register offset (table above), the register group
  (`0x2000` SRC / `0x2600` DST), a **DST-only** update of `x1[0x21d]` in `configureStrides`
  (`0xfffffe00097774c8`), and a **DST-only** geometry-adjustment block plus a `0x2500/0xf000`
  write in `configureSizes` (`field_d0b` / `field_c48` / `field_c54/c58` branches, and the
  `local_90`-gated call at the end). None of these touches the pitch/base/grid/width/height of
  the SRC plane.

The validator runs on the same table with the same direction argument (`M2S_SOURCE_LEAK.md` §2,
`0xfffffff0090ec46c mov x1,x23; ... blraa validateCompressedTileBuffers`), and the plane offset
is added to the base for both directions (`16_offset_dva.md` §2, `+0xa8+dir*0x20`).

**Conclusion.** Every register that carries the source plane's address, pitch, tile grid, width
and height is programmed by the same code with the same app-influenceable values as the
destination's. The read arm starts from the same primitive as the write arm.

---

## 2. What the read bytes become

### 2.1 The pipeline, as far as it is static

A source read is not a raw copy. The blocks visible in MAC-M2S between the source plane and the
destination plane are:

| Stage | Class / method (example address) | Effect on the bytes |
|---|---|---|
| RDMA format + tile decode | `IosaRdmaControlMSR23::programFormat` `0xfffffe0009825338`, `programDMA` `0xfffffe0009825420` | interprets the source as the declared SW format / Interchange tile stream and produces pixels |
| convert pipe | `IosaInternalPipeMSR23::configureConvert` `0xfffffe000976b7e0`, `commitConvert` `0xfffffe000976b298` | format conversion / map config |
| color management | `IosaColorManagerMSR23*` (`convertToLinear`, `convertToGamma`) | gamma / color-space conversion |
| scaling filter | `M2ScalerScalingControlMSR23::vmethod_42` `0xfffffe000982b9bc`, `commitFilters` `0xfffffe000982d258`, `getNumberOfTaps` `0xfffffe000982d240` (returns 9) | polyphase resampling in x and y |
| dither | `DitherControlMSR23::vmethod_40` `0xfffffe000978d954`, `isDitherUseful` `0xfffffe000978de9c` | bit-depth reduction noise |
| WDMA format + tile encode | `IosaWdmaControlMSR23::programFormat` `0xfffffe0009815f6c` | re-encodes into our destination |

So the answer to "what do the read bytes become" is: **source pixels, then destination pixels.**
The app never receives the read bytes directly; it receives the destination surface after the
whole chain. (The same architecture is stated as CONFIRMED in `M2S_SOURCE_LEAK.md` §3.)

### 2.2 What survives

Let `S` be the foreign source bytes and `D` the destination bytes we read.

- **Valid stream, matching format, 1:1, no rotation/crop/color change.** RDMA decode is the
  inverse of WDMA encode for the same plane format, the DDA step is 1.0, and the phase is the
  centre tap. Then `D ~= S` up to the filter's centre coefficient and dither. This is the
  best case: **recoverable, effectively verbatim** for a same-format tile stream.
  **CONFIRMED** by architecture; **SHAPE** for exact bit identity.
- **Valid stream, different format.** Decode -> convert -> encode: recoverable as *pixels*
  (lossy only by the format conversion). **SHAPE**.
- **Invalid / arbitrary bytes.** The tile decoder interprets them as an Interchange stream. The
  output is a deterministic but non-invertible function of the input; individual bytes do not
  survive. You can still leak *content* (structure, statistics, partial bit patterns) but not a
  verbatim copy. **CONFIRMED** as a decode (the RDMA is a decoder), fidelity **SHAPE**.

The one device data point on fidelity is `25_device_panicfree_jump.md` §4: in a 1:1 16x1024
transform the bytes written at the inflated DST pitch were "the source tile pattern
(`ff00ffffff…`), not our page markers" - a coherent copy of source-derived data, not random
garbage (verdict #9, **CONFIRMED**). That run had SRC = W natural and DST = V inflated, i.e. the
mirror of the leak arm, and it is evidence that the read value reaches the destination
recognisably at 1:1.

### 2.3 Best transform configuration for fidelity

1. **Same SW colour format and same bit depth** on SRC and DST (both BGRA8, or both the same
   10-bit format). This makes the convert stage an identity and the dither amplitude zero.
2. **1:1 width and height**, source rectangle = full plane, no crop, no flip/rotation. The DDA
   step is then 1 and every source row maps to the same destination row.
3. **Same colour space / range**, no HDR, no tonemap, no gamma change (avoid `convertToLinear`
   on one side only).
4. **Linear (address format 0) destination** so the app reads pixels directly with
   `IOSurfaceLock` / `GetBaseAddressOfPlane` instead of having to de-tile. If a linear DST is
   rejected for a type-3 SRC, use a type-3 DST with the same tiling and read the raw tile bytes.
5. Keep dither in its no-op regime: equal dimensions and equal depths. `isDitherUseful`
   (`0xfffffe000978de9c`) is `(any srcWidth > dstWidth) | flag`, then `x1[0xd0b] ^ 1`; at equal
   dimensions the width term is 0, and the depth term is a format property. The static result is
   "dither may still be programmed", so verify by a round-trip, do not assume.
6. Do not set options bit 45 (`NoPowerEarlyBail`): it did not enlarge the footprint
   (`25` §3), and it is not needed.

---

## 3. Leak experiment design

Notation as in `22_row_walker.md` §5: `Pg = 0x4000`, `M = ceil(alloc/Pg)` mapped pages,
`p = guard pages (>= 1)`, `R = M + p` reservation pages. From `25` §4.2 the measured case was
`M=5`, `R=6` (`0x18000`), `p=1` for a 16x1024 type-3/af-5 plane of alloc `0x10240`.

### 3.0 Common harness

- **V** = SRC surface, 16x1024 type-3 af-5, app-owned, with the manipulated field
  (`IOSurfacePlaneBytesPerRow = 0x80000` for the row walk, or `IOSurfacePlaneOffset = 0x80000`
  for the dense variant).
- **W** = neighbour surface, allocated *after* V so first-fit places it immediately after V's
  reservation; 64 MiB, page-indexed markers `Wpage[j] = pattern(j)`.
- **D** = DST surface, ours, 16x1024, linear BGRA (or type-3 same tiling), filled with sentinel
  `0xCC`.
- Bind order V then W; one transform `TransferSurface(src=V, dst=D)`; then read D.
- Request option bit 30 (`zeroFill`) must be **0** (the proven device path, `16` §3).
- Reboot between sweeps and stay under the 24/commit epoch cap (`AGENTS.md`).

### 3.1 L0 - dense variant (plane offset; cheapest and safest)

`V` SRC with `IOSurfacePlaneOffset = 0x80000`, natural pitch. Then:

```
source DVA = V_base + 0x80000 = W_base + (0x80000 - R*Pg) = W_base + 0x68000   (R=6)
row k read  = source DVA + k * pitch_natural
```

Every source row is inside W's 64 MiB mapping (no guard touched, no fault expected), and the read
is dense rather than one row per 32 pages. This is the same lever as `16_offset_dva.md` (offset
unbounded, `zeroFill` off), applied to SRC. It directly exercises "read a neighbour, deliver to our
DST".

### 3.2 L1 - row-walk variant (the task's primary)

`V` SRC with `IOSurfacePlaneBytesPerRow = 0x80000`, plane offset 0:

```
row k start = V_base + k*0x80000
W offset    = k*0x80000 - R*0x4000
k=1 -> 0x68000, k=2 -> 0xe8000, ... k=63 -> 0x1f68000
```

Row 0 reads V itself; rows 1..63 read W. This mirrors `25`'s run exactly, but with the inflated
pitch on SRC and the DST natural. Expected: D rows 1..63 change, D row 0 holds V's decode.

### 3.3 Hit signature and how a leak is distinguished from our own data

1. **Differential (the definitive oracle).** Run twice with only `Wpage[j]` changed
   (`pattern A` vs `pattern B`, both written by us into W). If D row `k(j)` changes between the
   runs, the source row `k` was read from `Wpage[j]`. This is independent of the decode and of
   the filter, so it proves the read reached W even if the bytes are transformed.
2. **Page-index correlation.** With `Wpage[j] = f(j)` and D rows logged per row, a leak shows
   D row `k` as a function of `j = (k*0x80000 - R*0x4000)/0x4000`; our own V data would make
   every D row identical (V is uniform) or track V's pattern, not `j`.
3. **Negative control.** Same request with pitch/offset 0: all rows stay in V, D rows are all the
   same decode of V. If the inflated run's D rows differ from this baseline, the difference is
   the jump.
4. **Own-surface exclusion.** V and W are both ours here, so a W hit is a *self-oracle*; it
   proves the mechanism. For a true leak, replace W by a mapping we do not own (a second process
   of our app, or another client's surface) - D content that is neither V's nor sentinel is then
   foreign. Mapper 0 is shared by all M2Scaler clients (`25` §5, `17` §3).

### 3.4 L3 - foreign mapping

After L1 is positive, swap W for a neighbour we do not own. Because we cannot write it, the
oracle becomes "D contains content that is neither V's decode nor the D sentinel", and if the
neighbour is a valid Interchange surface of the same format the content is its pixels. The
cleanest authorized version is a helper process of our own app that allocates a known surface:
cross-process, known content, fully controlled.

---

## 4. The guard on the read side

The guard is not a separate object: it is `reservation - mapped` of the same `dart-scaler`
mapper, `>= 1` page always (`17_guard_integrity.md` §1, PROVEN), and the DART translates only the
addresses an engine actually issues (`17` §4). A SRC row that starts at `V_base + k*pitch` with
`k*pitch >= R*0x4000` never touches the guard and is translated on its own; a SRC row that starts
inside the guard raises the same fatal translation exception - on a read rather than a write
(the panic's PTE/DVA fields are the same, only the access type differs). Consequences:

- the pitch-selection rules are unchanged: either `pitch > R*Pg` (jump; every sampled row must
  stay inside the neighbour), or `pitch == allocation stride` (land allocation by allocation,
  guard never touched);
- a row that starts in the guard is fatal, so the first experiment should use a pitch comfortably
  larger than the reservation, or the offset variant (which points past the guard by
  construction);
- rows must not *cross* from a mapped page into the guard: keep the per-row payload
  (`activeWidth * bpp`) within a page, or align the landing so the row fits.

Grade: same DART, same per-access translation **CONFIRMED**; the SRC-specific fault type and the
SRC row walk are **SHAPE** until a device run (the row-walk device receipt in `25` is on DST).

---

## 5. Grades

| # | Claim | Grade |
|---|---|---|
| 1 | Direction loop programs both directions in every geometry method | **PROVEN** (re-read) |
| 2 | SRC = direction 1 = plane table `+0x490`; DST = direction 0 = `+0x750` | **PROVEN** (code); earlier doc sentence inverted |
| 3 | Pitch SRC `0x258/25c/260` from `TD+0x18/+0x1c/+0x2b0 & 0xffffff`, same as DST `0x3c0…` | **PROVEN** |
| 4 | Base SRC `0x218` from `TD+0xa8+0x20+n*8`, same value as DST `0x390` | **PROVEN** |
| 5 | Tile grid SRC `0x27c/0x280`, width `0x2b4`, height `0x2c4`; same value computation as DST | **PROVEN** |
| 6 | Plane offsets SRC `0x268` from the same 16.16 pair as DST `0x3cc` | **PROVEN** |
| 7 | Only offset/group (and a DST-only `0x21d` bit + DST-only geometry block) depend on direction | **PROVEN** |
| 8 | Validator runs on the SRC table with the same direction argument | **PROVEN** (`M2S_SOURCE_LEAK.md` §2) |
| 9 | SRC DVA = whole-surface mapping + unbounded plane offset; `zeroFill` is the only bound and is gated off | **PROVEN** (`16_offset_dva.md`) |
| 10 | Source bytes are decoded/transformed and delivered to the DST surface (not verbatim by construction) | **CONFIRMED** |
| 11 | 1:1 same-format round trip is near-identity / recoverable | **SHAPE**, one device pattern match supports it (`25` #9) |
| 12 | SRC row walk advances at the SRC pitch register | **CONFIRMED** (register symmetry + 2-D generator); device **SHAPE** |
| 13 | A SRC row landing past the guard in a neighbour is read normally | **CONFIRMED** (DART per-access) / exploit **SHAPE** |
| 14 | SRC guard hit is fatal (read fault) | **CONFIRMED** (same DART); exact panic string **SHAPE** |
| 15 | Foreign bytes reach the app-readable DST | **SHAPE** - mechanism complete, one device run missing |

---

## 6. Cheapest confirming experiment

**L0, one transform, no panic expected:** V = SRC 16x1024 type-3/af-5 with
`IOSurfacePlaneOffset = 0x80000`, natural pitch; W = our 64 MiB neighbour bound second;
D = our linear 16x1024 BGRA sentinel surface; one `TransferSurface(src=V, dst=D)`; read D.

- If D contains W's page-indexed content (differential: changing `Wpage[j]` changes D), the read
  arm is **PROVEN** and the delivery is at least partially faithful.
- If D is all sentinel, either the offset did not reach the SRC base (contradicts `16`) or the
  read was suppressed.
- If the device panics with a read PTE fault, the offset landed in the guard (increase it).

This is cheaper and safer than the row-walk variant because the offset points past the guard by
construction, and it answers the one question the static work cannot: does the SRC read of a
neighbouring mapping deliver into our surface.

---

## 7. Reproduce (static)

```bash
# zword MCP, MAC-M2S view e888886f…31f1b (via samples/m2s_rowwalk_mac/BootKernelCollection.kc)
#   decompile 0xfffffe00098622f8   # getTransformData: dir 1 -> +0x490, dir 0 -> +0x750
#   decompile 0xfffffe00097e74e0   # isDSSource: return x0 == 1
#   decompile 0xfffffe00097773ac   # configureStrides  (0x258 SRC / 0x3c0 DST)
#   decompile 0xfffffe000977766c   # configureSizes    (0x27c/0x280 and 0x2b4/0x2c4 SRC)
#   decompile 0xfffffe0009777198   # configureBaseAddresses (0x218 SRC / 0x390 DST)
#   decompile 0xfffffe0009777530   # configureOffsets  (0x268 SRC / 0x3cc DST)
#   instructions_at 0xfffffe0009777498  # bl isDSSource ; add w26,w26,#0x258 ; mov w27,#0x2000
#   instructions_at 0xfffffe0009777878  # bl isDSSource ; mov w8,#0x408 ; mov w9,#0x2b4 ; …
#   decompile 0xfffffe0009813404   # checkForBypass (compares SRC/DST surface attributes)
#   decompile 0xfffffe000978de9c   # DitherControlMSR23::isDitherUseful
```
