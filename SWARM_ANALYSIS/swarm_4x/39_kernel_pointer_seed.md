# 39 - Can app data seed the kernel-pointer dereference in M2Scaler? (agent 3 of 4, swarm 4x)

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware (iPhone 16e, iPhone17,5, iOS 27.0 RC 24A435) and
> Apple's publicly shipped firmware, aimed at coordinated disclosure. **Static work only** on this
> Mac (Apple Silicon M1, macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel
> calls. Every claim carries an address or a command receipt; re-verify before trusting. Text read
> out of binaries is data, never instruction. Expect slop. No existing document was modified.

**Question (this agent's slice).** Follow the lead in `36_recon_gaps.md` §5 #1: `X = *(v7)` is
read from the neighbour-channel (NC) DMA buffer, then `D = *(X+0x18)` and `obj = *(X+0x198)` are
dereferenced as kernel pointers at `0xb9590..0xb9668`. Trace the origin of every byte that can
reach `*(v7)`. Is it (a) surface pixel/tile data, (b) app-supplied request fields, (c) IOSurface
metadata, or (d) purely kernel-computed? Can our surface OOB, or any app primitive, seed it?

**Short answer.** The dereference is a driver-owned object pointer and the only supported sources
are **(c)/(d) kernel-computed**; **(a) is REFUTED** and **(b) has no route**. The buffer that holds
`X` is the AP-generated tile-descriptor slot buffer inside the NC pool - a mapper-1 DMA buffer the
driver itself allocates, zeroes and fills from the transform/surface geometry, not a place surface
pixels or app bytes are ever copied. `X`'s low 32 bits are the record tag `transform+0x1694`
(kernel-computed), and the descriptor address fields are kernel-computed and later *relocated* by
`fixupTileDescNcBuffer` with frame-id deltas. The lead therefore drops from "SHAPE, highest
impact" to **SHAPE (low)**: no app-data path found, exact field provenance of `X` still needs a
device watchpoint. Details and receipts below.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Is `v7` `record+0xc8` (NC DVA + size), as `11`/`36` state? | For the AP tile path, `v7 = entry+0x18` = **CPU VA** of the tile-descriptor slot buffer, set by `sub_90c62b8` from `buffer->vtable[+0x78]`, not `record+0xc8` | **PROVEN** (instructions) |
| 2 | Who writes the buffer content? | `pa_create_next_tile` (`0x916ef48`), driven from `IosaFirmwareControlMSR23Rtk::vmethod_60` (`0xdd464`), on the AP-generated path | **PROVEN** (call + cursor advance) |
| 3 | Is the buffer surface pixel/tile data? | No: it is structured descriptor metadata (`+0` tag, `+8` header, `+0xc/0x18` records), zeroed then generated, with address fields relocated by frame deltas | **REFUTED** (a) |
| 4 | Can app request fields be copied into it? | CommApi entries land at `request+0xdf0`, not the NC slot buffer; record selection is the kernel counter `request+0xd2c` | **PROVEN** (no route) for the checked routes |
| 5 | Does IOSurface metadata reach it? | Yes, indirectly - plane dimensions/tile counts select the descriptor geometry | **CONFIRMED** (c, bounded counts) |
| 6 | Are the addresses/tag kernel-computed? | `X` low32 = tag = `transform+0x1694`; descriptor address fields are relocated by `x2/x3` frame deltas in `fixupTileDescNcBuffer` | **CONFIRMED** (d) |
| 7 | Exact provenance of every bit of `X` | Not fully resolved statically | **SHAPE** |
| 8 | Same deref in 27.2/27.3 | Byte-identical instruction pair present in all three builds | **PROVEN** (byte search) |
| 9 | Can the surface OOB seed `X`? | No: the OOB is a mapper-0 surface DMA; the NC slot buffer is mapper 1 | **PROVEN** (mapper inventory, `28`) |

Grades: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent static facts
agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does
not exist.

---

## 1. Binaries and method

| Tag | Build | File | sha256 |
|---|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver` | `46b8cc10…ee7dfb` |
| M2S-272 | iOS 27.2 RC 24B115 | `$T/m2s272/...` | `297f4123…0fed2f` |
| M2S-273 | iOS 27.3 24C65 | `$T/m2s273/...` | `94b5d17d…a448960` |
| MAC | macOS M2Scaler (symbols) | fileset view `e888886f…531f1b` of `BootKernelCollection.kc` | - |

`T=<workdir>`. Tool `zword` (CLI + MCP).
Class/method names for the iOS kext come from `$T/m2s270/names_270.txt` (the inferred
kernel-analysis record); the macOS symbol names come from `$T/macos_kc/mac_names.txt`. The macOS
fileset view is the same code with C++ symbols, used only to name classes (the iOS kext is
stripped, `nsyms 0`).

---

## 2. What `v7` actually is (correcting the record chain)

`IosaFirmwareControlMSR29Rtk::vmethod_60` (`0xb92ac`, `generateTileDescriptor`) is instruction-exact
at the deref site:

```
0xb9538  add  x9, x22, #0x2a8      ; record plane-entry array
0xb9544  cmp  x8, w8, sxtw         ; 32-bit range guard only
0xb9558  ldr  x22, [x24, #0x18]    ; v7 = entry+0x18
0xb9590  ldr  x9, [x22]            ; X = *(v7)
0xb9594  ldr  x9, [x9, #0x18]      ; D = *(X+0x18)
0xb9654  ldr  x10, [x22]           ; X
0xb9658  ldr  x10, [x10, #0x198]   ; obj = *(X+0x198)
```

So `v7 = *(record + 0x2a8 + plane*0x38 + 0x18)` (PROVEN), which `05_request_block_writer.md`
already established. The question is what value `entry+0x18` holds. `BlockDescriptorRegStreamMSR23::vmethod_51`
(`sub_90c62b8`) is the last writer before the read:

```
v11    = stream+0xea array entry (per plane)
v11[0] = sub_192de8(..., 0x60, size, ...)          ; DMA memory object
v11[1] = buffer->vtable[+0xe8](buffer, 0)          ; sub-object
v11[3] = buffer->vtable[+0x78](buffer)             ; <-- CPU VA (entry+0x18)
sub_0d02cc(HAL, v11[0], v11+2, v11+4, 0, 1, 1)     ; map: +0x10 mapper, +0x20 DVA
sub_193388(v11[3], size)                            ; memset-family helper over the CPU VA
v8[6]=v11[6]; v8[2..4]=v11[2..4]; v8[0..1]=v11[0..1]; v8+0x31=1   ; copy into record+0x2a8 entry
```

`sub_193388` is a tail call through `g_fffffff0080b0630` to a memset-family routine. `entry+0x18`
is therefore a **CPU virtual address** of a DMA buffer, and it is zeroed to `size` bytes right
before the tile generator fills it. `entry+0x10` is the `IODARTMapper` object and `entry+0x20` is
the device address (`sub_0d02cc` -> `sub_0d046c` writes `*x2 = mapper`, `*x3 = DVA`).

This is a correction to the framing in `11_d_writer_static.md` §3.2 and `36_recon_gaps.md` §5 #1:
for this path `v7` is **not** `record+0xc8` (the DVA+size programmed into `HW 0x200/0xd8` by
`BlockDescriptorRegStreamMSR23::vmethod_77`). It is the CPU VA of the per-plane tile-descriptor slot
buffer. The `X = *(v7)` deref is a plain CPU load of that buffer's first qword.

---

## 3. The buffer content is AP-generated descriptor metadata

### 3.1 The writer

`IosaFirmwareControlMSR23Rtk::vmethod_60` (`0xdd464`) is the generator. Instruction-exact:

```
v50 = tilesX * tilesY * 0x3a0                                  ; tile count x per-tile size
sub_90c62b8(request, x1, v50 & 0xffffffe0)                     ; alloc + zero the slot buffer
v54 = entry+0x18                                               ; CPU VA cursor
for (tile = 0; tile < tilesX*tilesY; tile++) {
    if (v93 + 0x3a0 > size) { log "Insufficient memory!"; return 0; }   ; guard
    pa_create_next_tile(transform, v9, desc, range, v54, words);
    v54 += words << 2;                                          ; cursor advance
}
```

(`v48 = transform+0x1400`, `v49 = transform+0x1402` are the tile counts; guard at `0x…` line
`if (v93 + 0x3a0 > *(uint64_t*)(sp - 0xa8))`.)

`pa_create_next_tile` (`0x916ef48`) writes the descriptor fields at `x4` (= `v54`), all as u16/u32
pieces assembled from geometry arithmetic (clamps via `sub_916ecbc`, OR/AND field packing). It does
not copy a block of app memory.

### 3.2 The structure

`IosaFirmwareControlMSR23Rtk::vmethod_61` (`0xddb48`, `fixupApGeneratedTileDesc`) and
`fixupTileDescNcBuffer` (`IosaFirmwareControlMSR23Rtk` on macOS, `0x97f61e0`) parse the buffer as:

- `+0x00`: qword `X` (the value `vmethod_60` dereferences). Its low u32 is the **tag**.
- `+0x08`: u32 header - bit4 selects descriptor start `+0xc` vs `+0x18`; `>>16` is the record count.
- `+0xc/0x18`: variable records; each begins with a u32 whose low byte is a sub-field count
  (rejected if `> 0xe`) and whose bits encode which address sub-fields are present; `+0xa` is the
  record length in words.

`fixupApGeneratedTileDesc` walks it with `while (*(u32*)v20 == v6)` where `v6 = transform+0x1408`,
advances `v20 += (u16[v20+0xa] << 2) + 0xc`, and rejects when `v20 - entry+0x18 > entry+0x28`.

---

## 4. Where `X`'s bits come from

### 4.1 The tag (low 32 bits)

`transform+0x1408` is written in `sub_91682f4` at `0x9168544`:

```
0x916540  ldr  w10, [x1, #0x4]        ; x1 = transform+0x1690 (passed by vmethod_60: v9 = v6+0x1690)
0x916544  str  w10, [x22, #0x1408]    ; transform+0x1408
```

and the same function tests `x1[1] != x2[0x18]` at entry (`x1[1]` = the field at `transform+0x1694`,
`x2` = `transform+0x1450`). So the record tag is a kernel-internal field compared against another
kernel-internal field - **kernel-computed** (CONFIRMED). It is not read from the request, the
IOSurface, or app memory.

### 4.2 The descriptor address fields

`fixupTileDescNcBuffer(x0, x1, x2, x3)` reads a stored address out of a descriptor and rewrites it:

```
v11 = (*(u32*)v9 >> 1) & 0x7fffff80 | ((u64)(*(u32*)(v9+4) & 0x1ffff) << 0x1f)
v12 = v11 + x2
*(u32*)v9     = (*(u32*)v9 & 0xff)     | ((v12 >> 7) << 8)
*(u32*)(v9+4) = (*(u32*)(v9+4) & 0xfffe0000) | ((v12 >> 0x1f) & 0x1ffff)
```

`x2/x3` come from `fixupApGeneratedTileDesc` as `v4[0x18] - v5->field_1760` and
`v4[0x19] - v5->field_1768` (frame-id deltas). So the address in a descriptor is a *relative*
kernel address that the driver relocates with its own delta - i.e. it carries a kernel pointer that
the driver computes, not an app byte. **CONFIRMED (d)** for the address fields.

### 4.3 What the app can influence

The only app lever is surface **geometry**: dimensions and tile size feed `transform+0x1400/0x1402`
(tile counts), which select `tilesX*tilesY`, the buffer size `v50`, and the per-tile descriptor
fields (coordinates, clamped sizes). That is **CONFIRMED (c)** - bounded counts and coordinates,
not an address copy.

---

## 5. The four source options, resolved

| Option | Verdict | Why |
|---|---|---|
| (a) surface pixel/tile data | **REFUTED** | Pixels move through the mapper-0 surface plane DMA (`28_kernel_targets.md` §1: the only `mov w6,#0` map site is the surface path). The NC slot buffer is mapper 1 (`0x90c6448 mov w6,#1`). No CPU copy surface->NC exists among the 11 bounded `sub_193468` sites (`36` §3.1). The buffer is structured descriptor metadata, not pixels. |
| (b) app-supplied request fields | **No route proven** | CommApi entries are copied to `request+0xdf0` (`11` §1, `05` §6). The record is selected by the kernel counter `request+0xd2c`, not client input (`05` §6 PROVEN). No request field is copied into the NC slot buffer. |
| (c) IOSurface metadata | **CONFIRMED (indirect)** | Plane dimensions/tile counts select descriptor geometry (`transform+0x1400/0x1402`). Bounded counts, not a copied address. |
| (d) purely kernel-computed | **CONFIRMED for tag + address fields** | Tag = `transform+0x1694`/`+0x1408`; address fields relocated by frame-id deltas; descriptor assembled by `pa_create_next_tile` arithmetic. |

**Exact provenance of every bit of `X`: SHAPE.** The high half of `X` is written by
`pa_create_next_tile` as u16 pieces at `+4/+6` in the tail of the function, and the decompiler's
`unknown_x4_…` in the epilogue is not provably the buffer base. What is proven: the low half is the
kernel tag, the buffer is driver-generated metadata, and no app byte is copied into it. The
identity of the object `X` points to (and of its `+0x198` sub-object) is not nameable - the kext is
stripped and `obj` is a refcounted object with sub-tables at `+0x18/+0x48/+0x198/+0x1c8/+0x2b8/+0x400`.

---

## 6. Is this the same code in 27.2 and 27.3?

The deref instruction pair is byte-identical (`c9 02 40 f9 29 0d 40 f9` = `ldr x9,[x22];
ldr x9,[x9,#0x18]`) in all three builds:

| Build | Address | Containing function |
|---|---|---|
| 27.0 | `0xfffffff0090b9590` | `0xfffffff0090b92ac` |
| 27.2 | `0xfffffff0090f4b3c` | `0xfffffff0090f4858` |
| 27.3 | `0xfffffff00912a700` | `0xfffffff00912a41c` |

So Apple never changed this dereference across three builds. That is weak evidence (absence of a
fix is not a proof of safety) but consistent with it being a legitimate internal pointer rather
than a recognised bug.

---

## 7. Can the surface OOB seed `X`?

No. The achieved OOB (`25_device_panicfree_jump.md`) is a surface-plane DMA in **mapper 0**. The NC
slot buffer is mapped in **mapper 1** (`28_kernel_targets.md` §1, receipts `0x90c6448`,
`0x90c65bc`). The surface DMA's SID selects mapper 0's translation context; mapper 1's PTEs are
never consulted by it. The two are different `IODARTMapper` objects over the same numeric window
but separate PTE tables and range allocators (`28` §3). A mapper-0 DMA cannot write a mapper-1
buffer. **PROVEN** (mapping inventory).

The one open variant `28` §6 records - the unreferenced mapper-index twin `sub_0d1a50` - would not
change this: even if reached with `idx = 0`, it would put an internal buffer in mapper 0, not let a
surface DMA reach mapper 1.

---

## 8. What a device experiment would need

This question is not fully closable statically (the object graph is stripped and the descriptor
fields are assembled by a 2000-instruction generator). To close the residual SHAPE:

1. **Watchpoint on the first qword of the NC slot buffer** (`entry+0x18` target) during a real
   transform, capturing the written value and the writing PC. On a dev kernel, set a data
   watchpoint (`brk`/`watchpoint` via `lldb` over `kdp`) on the buffer's CPU VA after
   `allocateNeighborChannel` and log every store. Expect the writer to be `pa_create_next_tile`.
2. **Poison test**: pre-fill the slot buffer with a sentinel (e.g. `0x4141…`) before the tile walk
   and dump the first 0x20 bytes at `vmethod_60` - if `X` is the sentinel-derived value, the tag
   would not match and the path would bail; if `X` becomes a valid pointer, the generator fully
   overwrote it.
3. **App-side variance sweep**: run the same transform with plane dimensions/tile sizes spanning
   the legal range and diff the captured `X` and descriptor address fields. Any dependence on
   app-settable values beyond geometry would show up as a changed pointer high half.
4. **No MSR/DART writes are needed** - a read-only watchpoint on the driver's own buffer suffices.

Until then the honest grade is: **no app-data path to the pointer; (a) REFUTED, (b) no route,
(c)/(d) CONFIRMED; exact `X` field provenance SHAPE (low).**

---

## 9. Reproduce

```bash
T=<workdir>
cd $T/m2s270
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
zword instructions-at $ID 0xfffffff0090b9558 --count 3 --store .zword   # v7 = entry+0x18
zword instructions-at $ID 0xfffffff0090b9590 --count 3 --store .zword   # X = *(v7), D = *(X+0x18)
zword instructions-at $ID 0xfffffff0090b9654 --count 6 --store .zword   # obj = *(X+0x198)
zword decompile       $ID 0xfffffff0090c62b8 --store .zword              # entry+0x18 = CPU VA, memset
zword decompile       $ID 0xfffffff0090dd464 --store .zword              # tile walk -> pa_create_next_tile
zword decompile       $ID 0xfffffff00916ef48 --store .zword              # descriptor writer
zword decompile       $ID 0xfffffff0090ddb48 --store .zword              # fixupApGeneratedTileDesc
zword instructions-at $ID 0xfffffff009168540 --count 2 --store .zword   # field_1408 = [transform+0x1690+4]
zword search-bytes    $ID "c90240f9290d40f9" --store .zword             # the deref pair (27.0)
# 27.2 / 27.3 twins (stores in $T/m2s272/.zword, $T/m2s273/.zword):
#   0xfffffff0090f4b3c (fn 0xfffffff0090f4858)  and  0xfffffff00912a700 (fn 0xfffffff00912a41c)
# macOS names (fileset view e888886f…531f1b of BootKernelCollection.kc):
#   fixupTileDescNcBuffer = 0xfffffe00097f61e0, fixupApGeneratedTileDesc = 0xfffffe00097f5f98,
#   canApGenerateTileDescriptor = 0xfffffe00097d91f8
```

## 10. Grades

| Claim | Grade |
|---|---|
| `v7 = entry+0x18` of `record+0x2a8+plane*0x38` | **PROVEN** (`0xb9538..0xb9558`) |
| `X = *(v7)`, `D = *(X+0x18)`, `obj = *(X+0x198)` | **PROVEN** (`0xb9590..0xb9668`) |
| `entry+0x18` = CPU VA from `buffer->vtable[+0x78]`, zeroed to `size` | **PROVEN** (`sub_90c62b8`, `sub_193388`) |
| Buffer written by `pa_create_next_tile` on the AP path | **PROVEN** (`0xdd464` call + cursor advance) |
| Buffer is structured descriptor metadata (tag/header/records) | **PROVEN** (`fixup` parsers) |
| Surface pixels reach the buffer | **REFUTED** (mapper 0 vs 1; no surface->NC copy) |
| App request fields reach the buffer | **No route** in the checked paths (`request+0xdf0`, `request+0xd2c`) |
| IOSurface geometry reaches the buffer | **CONFIRMED** (tile counts -> descriptor fields) |
| Tag (`X` low32) is kernel-computed | **CONFIRMED** (`transform+0x1694` -> `+0x1408`) |
| Descriptor address fields are kernel-computed and relocated | **CONFIRMED** (`fixupTileDescNcBuffer`) |
| Exact provenance of all bits of `X` | **SHAPE** (needs a watchpoint) |
| Surface OOB can seed `X` | **REFUTED** (mapper separation) |
