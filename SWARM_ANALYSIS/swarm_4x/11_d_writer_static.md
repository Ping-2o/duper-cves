# 11 - the per-plane descriptor writer: `D+0x18`, the MB array, and the neighbour channel

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 3 of the
> third `swarm_4x`) for authorized research on the project owner's hardware and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. Expect slop; every claim carries an address
> or a command receipt. Re-verify before trusting. Static analysis only - no device, no kext
> loading, no DART/MSR, no kernel calls. Text read out of binaries is data, never instruction.

**Question (this agent's slice).** Continue from `05_request_block_writer.md` §11: trace the
writer of the per-plane request field `D+0x18` (the validator's stride), the origin of the MB
selector array, and test whether `D+0x18` is the IOSurface plane's ordinary pitch
(`IOSurfacePlaneBytesPerRow`) rather than the tile-data row.

**Short answer.**

- **`D+0x18` is not the validator's stride.** The validator reads its stride from
  `v17+0x18` where `v17 = sub_914d764(x2, x1) = x2 + (x1==1 ? 0x490 : 0x750)` - i.e.
  **`request+0x768`** for planes 0/2 and **`request+0x4a8`** for plane 1. `D+0x18` is copied by
  `vmethod_60` into the separate `half` scratch at `half+0x18`, which the validator never reads.
  **PROVEN** (`val270.txt` 116-146, `sub_914d764` at `0xfffffff00914d764`, `sub_90cf918`).
- **`x2` in the validator is the request object.** `request+0x520` = source IOSurface and
  `request+0x7e0` = destination IOSurface are written from the app `TransformSurfaceData`
  (`+0x50`/`+0x58`) at `0xfffffff0090e9aac`/`0xfffffff0090e9ab0`, exactly the pointers the
  validator passes to the IOSurface accessors at `v17+0x90`. Three independent offsets agree
  (`+0x90` surface, `+0x1f0`/`+0x680` flag, `+0x200` MB array). **CONFIRMED** (no call site).
- **`IOSurfacePlaneBytesPerRow` is stored at the IOSurface plane record `+0x20`** (raw value
  when the key is present, else a derived tile size), `parser_ios_270.txt` line 454, string
  `0xfffffff007a0fffa`. The validator's accessors read only `+0x180` record `+0x00`/`+0x08`
  (width/height) and fields of the `+0x308` compressed-tile array. **No accessor reads
  `+0x20`.** The hypothesis "`D+0x18` is the plane's ordinary pitch" is therefore **REFUTED as
  a direct structural identity** and unsupported as a value route.
- **`v7` is an address in the neighbour-channel DMA buffer**, not an owned descriptor:
  `record+0xc0` = mapped base, `record+0xd0` = offset, `record+0xc8 = +0xc0 + +0xd0`
  (`0xfffffff0090c6104..0xfffffff0090c6110`), and `v7` is copied from `record+0xc8` into the
  `0x2a8` entry by slot 52 (`0xfffffff0090c6bf4`). Who writes the qword at that address is
  **not resolved** statically.
- **App steerability of the validator stride / MB: no route proven.** The CommApi descriptors go
  to `request+0xdf0`, not to the `+0x750` descriptor (PROVEN, `e9998.txt` lines 166-176:
  `v42 = x1 + 0x110 + i*0x28`, `v44 = v1 + 0xdf0 + i*0x28`, four entries). The `+0x750`/`+0x490` descriptor is filled by a firmware-control
  vtable method (slot `+0x80` of `x0[0x1a]`, called at `0xfffffff0090d39b8` for plane 1 and
  `0xfffffff0090d3a54` for plane 0) whose body was not resolved. **SHAPE.**

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Is `half+0x18` the validator's stride | No - the validator reads `x2+0x768`/`x2+0x4a8` | **PROVEN** |
| 2 | Is `x2` the request object | Yes by three matching offsets (`+0x90`, `+0x1f0`, `+0x200`) | **CONFIRMED** |
| 3 | Where is `request+0x520`/`+0x7e0` set | src/dst IOSurface from app struct `+0x50`/`+0x58` | **PROVEN** |
| 4 | Where does `IOSurfacePlaneBytesPerRow` land | plane record `+0x20` (or derived) | **PROVEN** |
| 5 | Does any validator accessor read plane record `+0x20` | No | **PROVEN** (accessor set) |
| 6 | Is `D+0x18` the plane's ordinary pitch | No evidence; structural identity refuted | **REFUTED** (identity) |
| 7 | What is `v7` | `record+0xc8` = neighbour-channel base + offset | **PROVEN** |
| 8 | Who writes `*(v7)` | not resolved (DMA buffer content) | **SHAPE** |
| 9 | What is `sub_90d0894` | DMA map/unmap helper + DART record | **PROVEN** (code) |
| 10 | What fills `request+0x750/+0x490` | vtable method `x0[0x1a]+0x80` (plane 0/1) | **CONFIRMED** (call site) |
| 11 | Can the app make an MB entry 1 independently of tiles | not shown | **SHAPE** |

---

## 1. Binaries and method

| Tag | Build | File |
|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, id `46b8cc10…ee7dfb` |
| IOS-270 | 27.0 kernelcache fileset view of `com.apple.iokit.IOSurface` | ordinal 264, view id `31007a96…401c30` |

`T=<workdir>`. Tool `zword` 0.2.3, existing
stores `$T/m2s270/.zword` and `$T/zw_swarm3/.zword`. Class/slot names come from
`$T/zw_m2s_v7/.zword/kernel-analysis-v1/3558…fb1d.json` (its vtable targets match this 27.0 kext
exactly, e.g. `BlockDescriptorRegStreamMSR23 vmethod_51@0xfffffff0090c760c`). Every register
claim below was re-read from stored instructions or pseudocode; the decompiler's `/* N bytes */`
annotations are kept.

Grades: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent static facts
agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does
not exist.

---

## 2. The request descriptor is what the validator reads

### 2.1 The validator's access

`val270.txt` (27.0 validator `0xfffffff009090ec8`), lines 116-146:

```
local_78 = x2                                  // line 14: the validator's third argument
v17 = sub_914d764(local_78, local_c4)           // line 116, local_c4 = x1
local_98 = v17 + 0x200                          // MB selector array
local_9c = *(u32*)(v17 + 0x10)                  // B index
v21  = *(u32*)(local_98 + 4*plane) == 1         // MB selector
v23  = sub_193128(v17[0x12], plane)             // P  = plane height
v32  = *(u32*)(v17 + 0x18)                      // stride
```

`sub_fffffff00914d764` is

```
return x0 + (sub_fffffff0090cf918(x1) != 0 ? 0x490 : 0x750);
```

and `sub_fffffff0090cf918` is literally `return x0 == 1;`. So for plane 1 the descriptor is at
`x2+0x490`, for planes 0/2 at `x2+0x750`. The same descriptor is also validated by
`sub_90eb93c(x0, x2+0x750, x2+0x490)` (`0xfffffff0090ea6dc..0xfffffff0090ea6e4`), which reads the
surface pointers at each descriptor's `+0x90`.

### 2.2 `x2` is the request object (CONFIRMED)

`sub_fffffff0090e9998` ingests the app's `TransformSurfaceData` (`x1`, 0x1b0 bytes) into the
request `v1`:

```
0xfffffff0090e9aa8  ldp  x8, x9, [x21, #0x50]     ; app struct +0x50 / +0x58
0xfffffff0090e9aac  str  x8, [x19, #0x520]        ; request+0x520 = source IOSurface*
0xfffffff0090e9ab0  str  x9, [x19, #0x7e0]        ; request+0x7e0 = destination IOSurface*
```

`M2S_DART_GROOM.md` §10.2 already maps `+0x50`/`+0x58` to the kernel's IOSurface lookups by ID.
The validator passes exactly `v17+0x90` (= `request+0x7e0` for planes 0/2, `request+0x520` for
plane 1) to the IOSurface accessors. Two more coincidences: `sub_90eb93c` tests
`x2[0x1f0]` = `request+0x680`, a flag the ingest sets (`*(uint8_t*)(v1 + 0x1a0) = 1`,
`e9998.txt` line 124), and the MB array sits at `request+0x950`/`request+0x690` inside the
descriptor region the firmware method is handed. Identity is inferred, not proved at a call
site, hence CONFIRMED.

**Correction to `03_validator_arith.md` §2 and `05_request_block_writer.md` §2.2.** Those docs
equate the validator's stride with `half+0x18` (the qword `vmethod_60` copies from `D+0x18`).
With the descriptor at `x2+0x750`/`x2+0x490`, the two are different addresses unless
`x2 == half`, and `half` is a 0x17d0-byte scratch allocated and stored at `record+0x480`
(`0xfffffff0090b932c..0xfffffff0090b9348`) with no writer at `half+0x7e0` found, whereas
`request+0x7e0` has one. The `half+0x90 = surface` claim falls with it.

### 2.3 Who fills the descriptor

`sub_fffffff0090ea094` (the tail of the ingest) reaches
`0xfffffff0090ea6dc add x1, x19, #0x750; add x2, x19, #0x490` and calls `sub_90eb93c`, which only
*validates* the two descriptors (`sub_1931b8` on each surface, a flag at `x2+0x1f0`, a global
`sub_192cd8(1)`).

The fields themselves are written through a virtual method of the object at `x0[0x1a]`:

```
0xfffffff0090d39a8  add x3, x19, #0x490      ; plane 1 descriptor
0xfffffff0090d39b0  mov w2, #0x1
0xfffffff0090d39b4  movk x16, #0x1153, lsl #48
0xfffffff0090d39b8  blraa x8, x16            ; x8 = [x0[0x1a] + 0x80]
...
0xfffffff0090d3a44  add x3, x19, #0x750      ; plane 0 descriptor
0xfffffff0090d3a4c  mov w2, #0x0
0xfffffff0090d3a54  blraa x8, x16
```

So the descriptor is produced by the firmware-control HAL/plane-setup method `slot +0x80` with
`(request, plane, descriptor)`. Its inputs are the request (surfaces, transform rect, options),
but its body was not resolved - **SHAPE** for which surface field becomes `+0x18`.

**A lead on a 0x38-entry filler.** Scanning every `str …, [xN, #0x18]` (397 sites, first 256
paged) gives one 0x38-entry fill in the stream class:
`sub_fffffff009095f5c` (BlockDescriptorRegStream slot 36) writes

```
x2[3] = x2[1] + x1->field_a0      // entry+0x18 = entry+0x08 + src+0xa0
x2[4] = x1->field_a8 + x2[1]      // entry+0x20
x2[5] = 0                        // entry+0x28
sub_193388(x2[3], x2[2])          // memset-ish over (entry+0x18, entry+0x10)
x2->u32 |= 2
```

which is the same three-qword pattern (`+0x18/+0x20/+0x28`) that slot 33 clears and slot 52
copies. Whether this filler is ever reached with `x2 = request+0x750` is **not** established -
**SHAPE** lead, worth a watchpoint if the work ever goes dynamic.

---

## 3. `D+0x18` and the neighbour channel

### 3.1 The chain (PROVEN)

`IosaFirmwareControlMSR29Rtk::vmethod_60` (`0xfffffff0090b92ac`):

```
0xfffffff0090b9324  blraa → BlockDescriptorRegStream::vmethod_30(stream, request)  ; v4 = record
0xfffffff0090b932c  ldr  x21, [x0, #0x480]      ; half = record+0x480
0xfffffff0090b9344  str  x0,  [x22, #0x480]     ; record+0x480 = this
0xfffffff0090b9348  str  x25, [x22, #0x488]     ; size = 0x17d0 (when freshly allocated)
...
0xfffffff0090b9558  ldr  x22, [x24, #0x18]      ; v7 = entry+0x18
0xfffffff0090b9590  ldr  x9,  [x22]             ; X = *(v7)
0xfffffff0090b9594  ldr  x9,  [x9, #0x18]       ; D = *(X+0x18)
0xfffffff0090b95c8  ldp  q0, q1, [x9]
0xfffffff0090b95d4  stp  q0, q1, [x21]          ; half+0x00..0x1f = D[0..1]
```

### 3.2 `v7` is a neighbour-channel address (PROVEN)

Slot 40 `sub_fffffff0090c6024` ("allocateNeighborChannel",
`MsrBlockDescriptorRegisterStreamMSR23.cpp`) does:

```
x3[0x1a] = size      (record+0xd0, default 0x20000)
x3[0x1b] = extra     (record+0xd8, default 0x8000)
v4 = sub_192de8(...)                  ; buffer object -> record+0xb0
sub_90d02cc(HAL, v4, x3+0x17, x3+0x18, 0, 1, 1)   ; -> record+0xb8, record+0xc0 (mapped base)
x3[0x19] = x3[0x1a] + x3[0x18]        ; record+0xc8 = offset + base
```

Instruction receipt for the last line (`sub_90c6024`):

```
0xfffffff0090c6104  ldr x8, [x19, #0xc0]
0xfffffff0090c6108  ldr x9, [x19, #0xd0]
0xfffffff0090c610c  add x8, x9, x8
0xfffffff0090c6110  str x8, [x19, #0xc8]
```

Slot 52 `sub_fffffff0090c6bf4` then moves the eight qwords at `record+0xb0..0xe8` into the
`0x2a8` entry (`v9`):

```
*v9      = record+0xb0   (buffer object)
v9[1]    = record+0xc0   (mapped base)
v9[2]    = record+0xd0   (offset)
*(v9+0x30 bytes) = record+0xe0
```

so `entry+0x18` (the second qword of `v9[1]`) = `record+0xc8` = base + offset. Slot 53
`sub_fffffff0090c7408` programs the hardware with the same numbers:

```
HW 0x200/0xd0 = record+0xc0 (lo)   HW 0x200/0xd4 = record+0xc4 (hi)
HW 0x200/0xd8 = record+0xc8 (lo)   HW 0x200/0xdc = record+0xcc (hi)
HW 0x200/0x16c = sizes
```

Slot 33 `sub_fffffff0090959e8` clears `entry+0x18/+0x20/+0x28` on teardown
(`*(uint64_t*)(v15 + 0x18) = 0; ...`), which matches `+0x18` not being an owned reference.

**Consequence.** `X = *(v7)` is a qword stored inside the neighbour-channel DMA buffer at
`base+offset`. The driver's own code does not write it through `record+0xc0/0xc8` (the only
loads/stores of `+0xc8` in the kext are in `sub_90c6024` itself, and the only `+0xc0` users are
`sub_90c6024`, `sub_90c6bf4` and `sub_90c7408`). Whether the qword is placed there by firmware
DMA or through another alias of the buffer is **not established statically** - **SHAPE**. A
live watch on `record+0xc8` would settle it; static work cannot.

---

## 4. `sub_90d0894` - what it maps

Decompiled (`0xfffffff0090d0894`, 14 call sites, all in teardown paths):

```
sub_90d0894(HAL x0, x1, x2, x3, x4):
    if (x2) { sub_90d062c(x0, x2, &local_48); x2->vtable[0x90](x2, 1); }
    if (x1) {
        sub_90ef95c(*(x0+0x70), x4 /*dir*/, x1, 0, x0);   // DART map/unmap
        v = x1->vtable[0xb0](x1);
        x1->vtable[0xe0](x1, x3);
    }
    v18 = (u32)x4<<8 | local_48.field_0<<16 | *(u32*)(x0+0x68);
    ... global DART record g_fffffff00b8e1050: [0x14]=0x11a, [0x18]=v18, [0xc]=...
```

- The length/offset are **not** passed in from the surface. `x2` is the DMA memory object
  (`entry+0x10`) and `sub_90d062c` derives the DMA command fields from it; `x4` is a direction
  (always 1 at every call site of the entry teardown: `sub_90d0894(HAL, entry[0], entry[2], 0, 1)`).
- It is a **release/unmap** helper (called from `slot 43`, `sub_90c5ec4`, `sub_90c61ac`,
  `sub_90c684c`, `sub_90c62b8`, `sub_90c760c` on teardown), not the mapper that creates the
  neighbour entries. Grade **PROVEN** for the code, **CONFIRMED** for "unmap of an existing DMA
  buffer".

So this function does not explain where `D+0x18`'s bytes come from; it only releases the DMA
object referenced by the entries.

---

## 5. `IOSurfacePlaneBytesPerRow` - where it actually goes

In the IOSurface parser (`sub_fffffff00a354234`, view `31007a96…401c30`), the key string
`IOSurfacePlaneBytesPerRow` is at `0xfffffff007a0fffa` and is looked up once
(`parser_ios_270.txt` line 454):

```
if (sub_fffffff00a359358(dict, &g_fffffff007a0fffa, sp - 0x78) == 0) {
    ...  // derive: (tileCols+tileRows) * bytesPerElement + hdr, aligned
    *(uint64_t*)(v28 + 0x20) = v91;
} else {
    v91 = *(uint64_t*)(sp - 0x78);          // raw dict value
    *(uint64_t*)(v28 + 0x20) = v91;
}
```

`v28` is a `+0x180` plane record (its `+0x30` is read as the u16 bytes-per-element). So the
ordinary plane pitch lives at **plane record `+0x20`** (a qword), raw when supplied.

The accessors the validator uses were resolved from their `__DATA_CONST` fixups
(`0x8011_0000_<low32>` -> `0xfffffff007004000 + low32`):

| stub | target | reads |
|---|---|---|
| `sub_19130d8` | `0xfffffff00a35b67c` | `x0[4]` (surface field) |
| `sub_19130f8` | `0xfffffff00a35b9a0` | plane record `+0x00` (`PlaneWidth`) |
| `sub_1913128` | `0xfffffff00a35ba6c` | plane record `+0x08` (`PlaneHeight`) |
| `sub_19131f8` | `0xfffffff00a3621c8` | `+0x308` array fields (`+0x21/+0x22/+0x28`) |
| `sub_1913208` | `0xfffffff00a362288` | same |
| `sub_1913228` | `0xfffffff00a3627c8` | same |
| `sub_19132a8` | `0xfffffff00a3624c8` | same |
| `sub_19132d8` | `0xfffffff00a362588` | same |

**None reads plane record `+0x20`.** Therefore the ordinary pitch is stored but not consumed by
the validator's geometry accessors. The hypothesis in `05_request_block_writer.md` §7 - that
`IOSurfacePlaneBytesPerRow` could be `D+0x18` while `planeSize` stays tile-based - has no
supporting data path: the value is in a record the validator only reads at `+0x00`/`+0x08`.
Grade **REFUTED** for the direct identity, **SHAPE** for any indirect copy.

---

## 6. App steerability

| app input | where it lands | reaches the validator stride/MB? |
|---|---|---|
| plane dict: `BytesPerRowOfTileData`, tile keys | `+0x308` plane array, pinned `bprTD = tilesX*bptd` (agent 1) | It feeds `planeSize` and geometry, not `+0x18` |
| plane dict: `IOSurfacePlaneBytesPerRow` | plane record `+0x20` | Not read by any validator accessor (PROVEN) |
| dimensions W/H, tile size | plane record `+0x00/+0x08`, `+0x308` | Yes, as `P` and `B` - they scale the plane side too |
| options: `IOSurfaceAcceleratorCommApi` descriptors | `request+0x110` -> copied to `request+0xdf0` (`e9998.txt` loop over `x1+0x110`) | Not the `+0x750` descriptor (PROVEN) |
| request key `+0xd2c` | kernel counter `sub_192b28` | Not app-selectable (05 §6) |

What remains is the HAL plane-setup method (`x0[0x1a]+0x80`) that fills
`request+0x750/+0x490`. Its inputs include the app-controlled surfaces and transform rect, so
the stride *may* be a surface-derived pitch, but which surface field it copies is not resolved.
**No app-settable key is proven to reach `request+0x768` or the MB array at `request+0x950`;
none is proven not to either.** Grade **SHAPE**, with the plane-pitch and CommApi routes
explicitly closed.

---

## 7. Grades

| Claim | Grade |
|---|---|
| validator stride = `*(u32*)(v17+0x18)`, `v17 = x2+(x1==1?0x490:0x750)` | **PROVEN** (`val270.txt` 116-146; `0xfffffff00914d764`; `0xfffffff0090cf918`) |
| `request+0x520`/`+0x7e0` = src/dst IOSurface from app struct `+0x50`/`+0x58` | **PROVEN** (`0xfffffff0090e9aa8..0xfffffff0090e9ab0`) |
| `x2` = the request object | **CONFIRMED** (offsets `+0x90`, `+0x1f0`, `+0x200`) |
| `half+0x18` is the validator stride | **REFUTED** |
| `IOSurfacePlaneBytesPerRow` stored at plane record `+0x20` | **PROVEN** (`parser_ios_270.txt` 454, `g_fffffff007a0fffa`) |
| validator accessors never read plane record `+0x20` | **PROVEN** (fixup table §5) |
| `v7 = record+0xc8 = neighbour base + offset` | **PROVEN** (`0xfffffff0090c6104..0xfffffff0090c6110`, slot 52) |
| neighbour buffer allocated/mapped by slot 40, programmed by slot 53 | **PROVEN** (`0xfffffff0090c6024`, `0xfffffff0090c7408`) |
| `sub_90d0894` is a DMA unmap/release helper | **PROVEN** (code) / **CONFIRMED** (meaning) |
| writer of `*(v7)` / of `X+0x18` | **SHAPE** - not located statically |
| descriptor `+0x750/+0x490` filled by `x0[0x1a]+0x80` | **CONFIRMED** (`0xfffffff0090d39b8`, `0xfffffff0090d3a54`) |
| app can steer validator stride or MB | **SHAPE** - no route proven, two routes closed |

---

## 8. Reproduce

```bash
T=<workdir>
cd $T/m2s270
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
zword instructions-at $ID 0xfffffff0090e9aa8 --count 4 --store .zword
zword instructions-at $ID 0xfffffff0090ea6d8 --count 4 --store .zword
zword instructions-at $ID 0xfffffff0090d39a8 --count 5 --store .zword
zword instructions-at $ID 0xfffffff0090d3a44 --count 5 --store .zword
zword instructions-at $ID 0xfffffff0090c6104 --count 4 --store .zword
zword decompile $ID 0xfffffff0090e9998 --store .zword      # request ingest
zword decompile $ID 0xfffffff0090ea094 --store .zword      # pipeline -> sub_90eb93c
zword decompile $ID 0xfffffff0090d381c --store .zword      # plane descriptor vtable calls
zword decompile $ID 0xfffffff0090c6024 --store .zword      # allocateNeighborChannel
zword decompile $ID 0xfffffff0090d0894 --store .zword      # DMA unmap
cd $T/zw_swarm3
zword fileset-select 81809bdf30bd19ef61fee53345621cb171a34c7dafcc7ab122cd5ff67e1ac672 264 --store .zword
zword decompile 31007a9652f057c9cc2a2df1505a0dfa9cc60f376c2e2f2de256906d6d401c30 0xfffffff00a354234 --store .zword
# plane pitch: parser_ios_270.txt line 454 (g_fffffff007a0fffa)
```

---

## 9. Open items

1. **Body of `x0[0x1a]+0x80`** - the plane-setup method that writes `request+0x750/+0x490`
   (`+0x10` B index, `+0x18` stride, `+0x200` MB array). Identifying its class (via the vtable
   of `x0[0x1a]`) and decompiling it is the direct way to name the source of the stride.
2. **Writer of `*(record+0xc8)`** - the neighbour-channel buffer content. Needs a live
   watch or the firmware command generator; static aliasing was not found.
3. **Whether the MB array at `request+0x950` can be 1** for a plane independently of tile
   geometry - same unresolved method.
