# M2S_OOB_PRIMITIVE - what `validateCompressedTileBuffers` lets through when extent > plane size

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Static analysis only - nothing
> was run on a device. Every claim carries an address or a command receipt; re-verify before
> trusting. Written by an autonomous agent; expect slop.

**Question (from the parent session).** `AppleM2ScalerCSCDriver` 27.0
`validateCompressedTileBuffers` (`0xfffffff009090ec8`, vtable slot 18 of
`IosaTiledCompressedMemMSR8`) computes a tiled extent and, in 27.0/27.2, rejects only when
`extent < plane size` - so `extent > plane size` passes. 27.3 flips the comparison
(`0xfffffff00910205c`, `b.hi`) and adds region checks. Characterise the memory primitive that
the accepted case produces: what the validated numbers are used for, what memory the extent
covers, read or write, magnitude, content control, and whether 27.3 closes it.

**Short answer.** The extent is the **tiled DMA extent of a plane**, and the accepted case lets
the MSR scaler **write (DEST) / read (SRC) past the plane's tile-data region** while the only
mapping behind it is the IOSurface's DART mapping. The validator gates the register programming
that carries the plane DVA; nothing else bounds the extent against the surface. Direction:
**WRITE for the destination plane, READ for the source plane**. Magnitude: `extent - plane size`
in bytes, unbounded by any surface length in 27.0. Content: for a write, our own scaled output
(attacker-chosen source image); for a read, whatever adjacent DART memory holds. Grade:
**PROVEN** for the inverted check and the write extent, **CONFIRMED** for the DART-mapped
downstream and the source read, **SHAPE** for full exploitability (adjacent-mapping placement)
and for one residual in 27.3.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | After the check passes, what are the values used for? | The validator gates the per-direction plane programming in `0xfffffff0090ec2d0`: HAL register writes `0x31b200ec` (geometry) and `0x31b400ec` (DVA + id), after `mapBufferOnDartGatedIfNeeded` mapped the surface. No copy in the validator itself. | **CONFIRMED** (call sites PROVEN, HAL semantics inferred) |
| 2 | What memory does the extent cover vs the plane? | The plane's tile-data region inside the IOSurface's single DART mapping. `extent` may run past the plane into the rest of the surface and past the surface into adjacent DART mappings. 27.0 has **no** check against the surface length at all. | **PROVEN** (code), **CONFIRMED** (mapping = surface) |
| 3 | WRITE or READ? | **WRITE** for the destination plane (`tiled write extent`, Apple's own 27.3 string); **READ** for the source plane - the same validator runs for both directions. | **PROVEN** (write), **CONFIRMED** (read) |
| 4 | Max overflow / control / where it lands | `extent - plane size`; extent = `mbRows * stride * tileDim` in 64-bit, stride 32-bit and mbRows ~ height/16..32, so the arithmetic admits GB-scale overflows. Content controlled for the write via the source image. Lands in another DART mapping (corruption / leak) or faults. | **CONFIRMED** (arithmetic), **SHAPE** (placement) |
| 5 | Do 27.3's new checks close it? | For the plane-vs-extent edge, **yes** (three independent checks). One residual: the first new check computes "bytes available" from a request-table size field that is not itself proven `<= surface length`. | **CONFIRMED** with a **SHAPE** residual |
| 6 | Is the plane part of the IOSurface's DART mapping? | Yes - the surface buffer is mapped once per direction (`mapBufferOnDartGatedIfNeeded`), and 27.3's own fix bounds the extent by surface length, which only makes sense if the mapping is surface-sized. | **CONFIRMED** |

---

## 1. Binaries and receipts

| Tag | Build | File |
|---|---|---|
| M2S-270 | iOS 27.0 RC (24A435) | `$TMPDIR/opencode/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, sha256 `46b8cc10…ee7dfb` |
| M2S-273 | iOS 27.3 (24C65) | `$TMPDIR/opencode/m2s273/com.apple.driver.AppleM2ScalerCSCDriver`, sha256 `94b5d17d…a448960` |

Carved from the kernelcaches with
`ipsw kernel extract <kc> com.apple.driver.AppleM2ScalerCSCDriver --imports -o .`
(27.0: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`;
27.3: `<firmware>/k273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`).
Decompiled with `zword decompile … --store ./.zword` (private store per build).

The validator is in source file `IosaTiledCompressedMemMSR8.cpp` (string `0xfffffff00761ca13` in
27.0, `0xfffffff007631ec2` in 27.3). The 27.0 extent check is at source line `0x24c` (588);
the 27.3 rewrite at `0x2a0` (672), the new region checks at `0x208`/`0x21b`.

Reachability (selector 1 `user_transform_surface` `0xfffffff0090a74f8`, and CA's HDR tonemap in
backboardd) is inherited from `HDR_TO_M2S_PATH.md` §0 - proven there, not re-proven here.

---

## 2. The check, instruction-exact

### 2.1 27.0 - `b.lo`, inverted (validator `0xfffffff009090ec8`)

```
0xfffffff009091240  ldur w9,  [x29, #-0x6c]   ; plane height-ish (from surface accessor 0xfffffff009193128)
0xfffffff009091244  ldr  x10, [sp, #0x68]     ; tile dim T = 0x10 or 0x20 (from 0xfffffff00905e8c0)
0xfffffff009091248  add  x9, x10, w9
0xfffffff00909124c  sub  x9, x9, #0x1
0xfffffff009091250  udiv x19, x9, x10         ; mbRows = ceil((T + h) / T)
0xfffffff009091254  mul  x9, x19, x28         ; mbRows * stride        (x28 = w28 = [request+0x18])
0xfffffff009091258  ldur x10, [x29, #-0x60]   ; T again
0xfffffff00909125c  mul  x9, x9, x10          ; extent = mbRows * stride * T
0xfffffff009091260  cmp  x9, x25              ; vs plane size (x25 = 0xfffffff0091930b8(surface object))
0xfffffff009091264  b.lo 0xfffffff0090913f4   ; REJECT only if extent < plane size
```

The failure path logs `Plane %u Size %llu cannot support a stride of %llu for macroblocks height
%llu` (string `0xfffffff00761cbeb`). The whole block sits after
`if (g_fffffff00b8e1fac == 0) return;` - i.e. it only runs when the device-tree property
`msr_compressed_buffer_validation` (string `0xfffffff00762c575`, read at
`0xfffffff0090e4798`) is non-zero. It runs per plane whose compression type
(`0xfffffff009193228(surface, plane)`) is 3 (Interchange).

**The inverted edge**: `extent == plane size` passes (`b.lo` not taken), and every
`extent > plane size` passes. Only the harmless `extent < plane size` (slack in the plane) is
rejected.

### 2.2 27.3 - `b.hi`, corrected (validator `0xfffffff009101aa4`)

```
0xfffffff009102048  add  x9, x22, w25        ; T + h
0xfffffff00910204c  sub  x9, x9, #0x1
0xfffffff009102050  udiv x25, x9, x22        ; mbRows
0xfffffff009102054  mul  x22, x25, x20       ; extent = mbRows * stride   (no *T)
0xfffffff009102058  cmp  x22, x19            ; vs plane tile-data size
0xfffffff00910205c  b.hi 0xfffffff009102174  ; REJECT if extent > plane size
```

Message: `Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu
macroblock rows)` (`0xfffffff007632180`). Two independent facts fall out of the fix itself:

- Apple calls the quantity a **`tiled write extent`** - the hardware writes this many bytes.
- The comparand is the **`plane tile-data size`** - the legitimate region.

---

## 3. Downstream use (Q1)

The validator is a pure check: it computes locals and returns `0`/`0xe00002d1`; it writes
nothing to the request or to hardware. It is called from `0xfffffff0090ec2d0`:

```
0xfffffff0090ec3b8  ldr  x21, [x21, #0x190]
0xfffffff0090ec450  ldr  x0,  [x21, #0xf0]        ; IosaTiledCompressedMemMSR8 object
0xfffffff0090ec45c  movk x17, #0xcda1, lsl #48
0xfffffff0090ec468  ldr  x8,  [x16, #0x90]!       ; vtable slot 18
0xfffffff0090ec46c  mov  x1,  x23                  ; direction (0 = DEST, 1 = SRC)
0xfffffff0090ec470  mov  x2,  x20                  ; client request
0xfffffff0090ec478  blraa x8, x16                  ; validateCompressedTileBuffers
0xfffffff0090ec47c  cbnz w0, <abort transfer>
```

On success the same function continues to program the scaler:

```
0xfffffff0090ec2fc  mov  x25, x0
0xfffffff0090ec310  bl   0xfffffff00914d764       ; request plane table (request + 0x490 or 0x750)
0xfffffff0090ec314  ldr  x22, [x0, #0x90]          ; surface object
0xfffffff0090ec318  ldr  w19, [x20, #0x428]         ; request field 0x428
0xfffffff0090ec31c  ldrsw x1, [x20, #0xd2c]         ; request field 0xd2c
0xfffffff0090ec320  ldr  w8,  [x0, #0x8c]
0xfffffff0090ec324  ldrh w9,  [x0, #0x10]
0xfffffff0090ec328  orr  w2,  w9, w8, lsl #16      ; plane width/height pair
0xfffffff0090ec32c  ldr  w8,  [x0, #0x28]
0xfffffff0090ec330  ldrh w9,  [x0, #0x2c]
0xfffffff0090ec334  orr  w3,  w9, w8, lsl #16
0xfffffff0090ec338  mov  w0,  #0xec
0xfffffff0090ec33c  movk w0,  #0x31b2, lsl #16    ; register block 0x31b200ec
0xfffffff0090ec348  bl   0xfffffff009193408       ; HAL write(0x31b200ec, req+0xd2c, w2, w3, req+0x428, 0)
0xfffffff0090ec398  bl   0xfffffff0090efb10       ; mapBufferOnDartGatedIfNeeded -> DVA
0xfffffff0090ec3c0  bl   0xfffffff009193168       ; surface-object accessor
0xfffffff0090ec3d4  ldr  x8,  [x16, #0xb0]!
0xfffffff0090ec3dc  blraa x8, x16                  ; returns plane base DVA
0xfffffff0090ec3e4  add  w0,  w26, #0x20, lsl #12  ; w26 = 0x31b200ec -> 0x31b400ec
0xfffffff0090ec3f8  bl   0xfffffff009193408       ; HAL write(0x31b400ec, req+0xd2c, req+0x190, DVA, req+0x428, 0)
```

`mapBufferOnDartGatedIfNeeded` (`0xfffffff0090efb10`) logs
`Scaler[%d] Request %d, %s Surface %d DVA 0x%llx mapper[%d] %dx%d` (string
`0xfffffff00762dc95`, `%s` = `DEST`/`SRC` chosen by the direction argument) and stores the DVA
into the request plane table at `+0x98` (DEST) or `+0xa0` (SRC)
(`0xfffffff0090ef9e8`: `v5 = v1 + (x2[0x10a] == ... ? 0x98 : 0xa0); *(uint64_t*)v5 = DVA`).

`0xfffffff0090ec2d0` is called twice from `0xfffffff0090ea094` - `w2 = 0` at
`0xfffffff0090ea7d8`, then `w2 = 1` at the same site after success (`0xfffffff0090ea7c0` /
`0xfffffff0090ea7e4`). So the same validator runs for **DEST (0)** and **SRC (1)**.

Conclusion: the validated geometry is not copied anywhere; it is a gate in front of the MSR
register programming that consumes the plane DVA and dimensions. The extent is what the
hardware will transfer.

---

## 4. What memory the extent covers (Q2)

- **The plane is inside the IOSurface's DART mapping.** The surface buffer is mapped once per
  direction by `mapBufferOnDartGatedIfNeeded` -> `0xfffffff0090d06f8` ->
  `0xfffffff009192bf8` (IODMACommand prepare), and the resulting DVA is stored per direction.
  Planes are subranges of that one surface buffer.
- **27.0 never compares the extent to the surface length.** The validator's only size checks
  are plane tile-data size, metadata size and stride alignment. There is no
  `offset + extent <= surface length` check anywhere in the function.
- **27.3 says exactly that this was the problem.** Its new messages are
  `Plane %u tile-data offset %llu is outside the %llu byte surface` and
  `tiled write extent %llu exceeds the %llu bytes available at offset %llu` - i.e. the plane
  offset and the extent had to be bounded by the *surface*, not only by the plane.
- **What lies past the plane**: the rest of the same surface (other planes / metadata) while
  the extent is still inside the surface; past the surface, adjacent entries of the same
  device DART address space - other mappings of this process or of other clients (the DART is
  per-device, shared across all M2Scaler users). The 27.3 check "available at offset" is
  computed from the surface length, which is the strongest statement Apple makes about the
  mapping's valid range.
- **Data written/read there**: for a DEST write, the tile-encoded scaled output of our source
  image (bytes we choose by choosing the image); for a SRC read, whatever the adjacent mapping
  holds - not ours, and it comes back to us through the output surface.

---

## 5. Direction (Q3)

- **WRITE** for the destination plane: the 27.3 string names the quantity `tiled write extent`
  and the comparand `plane tile-data size`; the extent is the DMA write length into the plane.
- **READ** for the source plane: the identical validator runs with direction 1
  (`0xfffffff0090ea7d8` loop, plane table `+0x750`), and the source plane is DMA-read by the
  scaler. The same oversize extent then reads past the source plane; the bytes are consumed as
  input pixels and land in the output surface the caller can read back - an OOB **read/leak**,
  not just corruption. (Apple's message only says "write"; that it applies to the read side is
  inferred from the shared check, hence CONFIRMED rather than PROVEN.)

---

## 6. Magnitude, control, landing (Q4)

**Extent**: `mbRows * stride * T` (27.0), all 64-bit multiplies:
- `stride` = zero-extended 32-bit `[request+0x18]` (up to `0xffffffff`),
- `mbRows = ceil((T + h)/T)` with `h` a 32-bit plane height and `T` in {16,32},
- so `extent` can be tens of GB before wrapping - far beyond any plane.

**Overflow** = `extent - plane size` (and in 27.0, unchecked against the surface, so
`extent - (surface length - offset)` reaches the DART neighbours).

**Content control**: high for the write. The written bytes are the scaler output of a source
surface we own and fill; we choose the image, hence (almost) arbitrary tile-encoded payload.
Not arbitrary *kernel* bytes, but attacker-chosen data. For the read, the leaked bytes are not
chosen - that is the point.

**Where it lands**: either
1. inside the same IOSurface (still mapped - silent corruption of another plane/metadata), or
2. in the next DART mapping (corruption of another buffer, possibly another process's - the
   strong case), or
3. in an unmapped DART page -> fault (transfer error / possible panic).

Which one happens is a DART-layout question not decidable from this kext; hence SHAPE for
placement.

**Not quantified here**: which fields a sandboxed client can actually steer (stride is a
request-table field, PROVEN; whether it is set from client input or copied from the IOSurface
is not established in this pass).

---

## 7. Do 27.3's checks close it? (Q5)

27.3 adds, in the same validator:

| Check | Address | What it enforces |
|---|---|---|
| tile-data offset inside surface | `0xfffffff009101d74` `subs x8, x0, x28` / `b.ls` | `offset < surface length` (strict) |
| extent <= available at offset | `0xfffffff009101db0` `cmp x27, x23` / `b.hi` | `mbRows * pitch <= (planeTileDataSize > offset ? planeTileDataSize - offset : surfaceLen - offset)` |
| extent <= plane tile-data size | `0xfffffff009102058` `cmp x22, x19` / `b.hi` | the corrected check |
| stride >= minimum stride | `0xfffffff009102008` `cmp x28, x20` / `b.ls` | stride floor |
| stride tile-aligned | `0xfffffff009102028` `udiv`/`msub` | alignment |

and, in `validateBufferRegions` (`0xfffffff00913f6ac`, `AppleM2ScalerCSCHalMSR25.cpp`), the
`region offset + yOffset rows exceeds plane limit / surface length` check
(`0xfffffff00913f8f4`), which also rejects a plane limit larger than the surface length
(`v16 > local_68` in the decompile).

**Verdict: the inverted edge is closed PROVEN** (the `b.hi` at `0x10205c` plus the two new
region checks). The only residual I can see is in the *first* new check: `available` is
`planeTileDataSize - offset` whenever `planeTileDataSize > offset`
(`0xfffffff009101da4 subs w9, w9, w28` / `csel x23, x9, x8, hi`, 32-bit), and nothing there
proves `planeTileDataSize <= surface length`. If that request-table field can exceed the
surface length, the "available" bound is overestimated. The second extent check
(`0x10205c`, against the surface-derived plane size) is the backstop, so the residual only
matters if that value can also exceed the true mapping. Grade: **SHAPE**, not a proven bypass.

---

## 8. Bottom line for the parent

- Downstream: validator gates MSR plane register programming (`0x31b200ec` geometry,
  `0x31b400ec` DVA); surface DVA comes from `mapBufferOnDartGatedIfNeeded`.
- OOB direction: **write** (DEST), **read** (SRC - same check).
- Magnitude: `extent - plane size`, 64-bit, GB-scale possible; bounded in practice by the DART
  window that is mapped.
- Control: write content attacker-chosen via the source image; target not chosen.
- Grade: **PROVEN** inverted check + write extent; **CONFIRMED** DART-mapped downstream and
  source read; **SHAPE** for placement/exploitability and the 27.3 residual.
