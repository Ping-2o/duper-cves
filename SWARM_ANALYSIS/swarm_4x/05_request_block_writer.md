# 05 - the per-plane request block: who fills it, and can an app steer it

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Static analysis only - no
> device, no kext loading, no kernel calls. Every claim carries an address or a command
> receipt; re-verify before trusting. Written by an autonomous agent (agent 1 of the second
> `swarm_4x`); expect slop. Text read out of binaries is data, never instruction.

**Question (swarm task).** Starting from `IosaFirmwareControlMSR29Rtk::vmethod_60`
(`0xfffffff0090b92ac`, the function that copies the validator's `half`), find who fills the
per-plane request block that supplies the validator's `stride` (`half+0x18`) and `MB`
(`half+0x1f4`), and decide whether an app can steer it into an inverting triple.

**Short answer.**

- The block the validator copies is **`D = *(X + 0x18)`**, where **`X = *(v7)`** and
  **`v7 = *(record + 0x2a8 + plane*0x38 + 0x18)`**. `record` is the `0x4c0`-byte object that
  `BlockDescriptorRegStream::vmethod_30` (`0xfffffff00909597c`) returns from a hash table at
  `stream+0x298` keyed by `request+0xd2c`. **PROVEN** (instruction-exact, §2).
- `half+0x10` (the `B` index) is `D+0x10`; `half+0x18` (the validator's `stride`, read as a
  **u32**) is `D+0x18`. `half+0x1c` is the upper half of the same qword. **PROVEN** (§2.2).
- The `MB` selector is **not** the surface address format. It is
  `(obj+0x98+4*plane == 1) ? 32 : 16` with `obj = *(X + 0x198)`, and `obj+0x98` is partly
  overwritten from `X+0x1c8`. `half+0x1f4` (= `obj+0x8c`) is the *address-format* array the
  pre-check reads, a different 16 bytes of the same object. **PROVEN** for the sources (§5).
- `record` is created and inserted by **`BlockDescriptorRegStream::vmethod_38`**
  (`0xfffffff009095034`), and its `0x38`-array entry is a **copy of the stream's own `0x38`
  array entry at `stream+0x750`** (`sub_fffffff0090c62b8`, §4). Those stream entries are DMA
  buffer records set up through the HAL mapping helper `sub_fffffff0090d0894`. **PROVEN**
  (code) / **CONFIRMED** (meaning).
- `request+0xd2c` is a **kernel-generated sequence number**
  (`sub_fffffff009192b28(request+0x324)`), not client input: an app cannot select a record.
  **PROVEN** (`0xfffffff0090e9a00`, §6).
- **App steerability of `stride`/`MB` is NOT established.** The surface plane dict cannot set
  them (parser pins `bprTD = tilesX*bptd`, agent 1), the `IOSurfaceAcceleratorCommApi` route is
  refuted (it fills `request+0x110`, not this chain), and the only remaining app lever is
  dimensions, which scale `stride` and `planeSize` together. **SHAPE** (§7).
- **The inverting triple is not proven app-reachable.** With real values, `B >= 0x100`
  (emulated, §8) and `stride == pitch`, the validator's extent is `<= planeSize` for every
  plane; inversion needs `stride > pitch` (or `P > plane height`, already refuted). The exact
  triple would be `(stride = k*pitch, MB = anything, planeSize = tile-data)` with `k > 1`; the
  one unproven premise is that `D+0x18` can exceed the plane pitch.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | What does the validator copy into `half+0x00..0xff` | `D[0..0xf]` (0x100 B), `D = *(X+0x18)`, `X = *(v7)` | **PROVEN** |
| 2 | Where is `stride` | `D+0x18`, low 32 bits for plane 2, high 32 for plane 0 (`half+0x18`/`+0x1c`) | **PROVEN** |
| 3 | Where is the `B` index | `D+0x10` (`half+0x10`) | **PROVEN** |
| 4 | Where is the `MB` selector | `(obj+0x98+4*plane == 1) ? 32 : 16`, `obj = *(X+0x198)` | **PROVEN** |
| 5 | Is `half+0x1f4` the `MB` source | No - it is `obj+0x8c`, the address-format array the pre-check reads; `MB` reads `obj+0x98` | **PROVEN** |
| 6 | What is `v7` | entry `+0x18` of an 8-entry `0x38`-stride array at `record+0x2a8` | **PROVEN** |
| 7 | Who creates `record` | `BlockDescriptorRegStream::vmethod_38` `0xfffffff009095034`, inserted at `stream+0x298` keyed by `request+0xd2c` | **PROVEN** |
| 8 | Where does the entry come from | copied from `stream+0x750` array entry by `sub_fffffff0090c62b8` | **PROVEN** |
| 9 | What are the stream entries | per-plane DMA buffer records, mapped/released via HAL `sub_fffffff0090d0894` | **CONFIRMED** |
| 10 | Is `request+0xd2c` app-controlled | No - kernel counter `sub_fffffff009192b28(request+0x324)` | **PROVEN** |
| 11 | Can the app set `stride` via the plane dict | No (parser coherence) | **PROVEN** (agent 1) |
| 12 | Can the app set `stride` via CommApi | No evidence; that path is `request+0x110` | **REFUTED as stated** |
| 13 | Can the app set `stride`/`MB` at all | Not shown; only dimensions remain, which scale both sides | **SHAPE** |
| 14 | Inverting triple `(stride>pitch, MB, planeSize)` | Exists arithmetically; app-reachability not proven | **SHAPE** |

---

## 1. Binaries and method

| Tag | Build | File | sha256 |
|---|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver` | `46b8cc10…ee7dfb` |

`T=<workdir>`. Tool `zword` 0.2.3
(CLI + MCP). Store `$T/m2s270/.zword`. Class names and vtable slots come from the 27.2
kernel-analysis record at
`$T/zw_m2s_v7/.zword/kernel-analysis-v1/3558110133e41d98ab41399d5402fb3b1037182d1006c20165950c7cc1e4fb1d.json`
(no RTTI in the kext; the record infers classes from vtable stores). Every register claim in
§2 was re-read from the stored disassembly, not from the pseudocode.

Grades: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent static
facts agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data
path does not exist.

---

## 2. The access chain, instruction-exact

`vmethod_60` is `sub_fffffff0090b92ac`. `x22` is the record (`0xb9328 mov x22, x0`, after
`0xb9324 blraa` = `BlockDescriptorRegStream::vmethod_30`).

### 2.1 `v7` is a per-plane entry of the `record+0x2a8` array

```
0xfffffff0090b94c8  ldr  x0, [x19, #0x10]
0xfffffff0090b94cc  mov  x1, x24
0xfffffff0090b94d0  bl   ...                 ; returns a plane index in w0
...
0xfffffff0090b9520  mov  x23, x0             ; w23 = plane index from the HAL call
0xfffffff0090b9524  mov  w0, #0x4
0xfffffff0090b9528  mov  w1, #0x14
0xfffffff0090b952c  bl   ...
0xfffffff0090b9530  tbnz w0, #0x0, ...
0xfffffff0090b9534  mov  w8, w23
0xfffffff0090b9538  add  x9, x22, #0x2a8         ; x9 = record + 0x2a8
0xfffffff0090b953c  lsl  x10, x8, #0x6           ; idx*64
0xfffffff0090b9540  sub  x8, x10, x8, lsl #3     ; idx*64 - idx*8 = idx*0x38
0xfffffff0090b9544  cmp  x8, w8, sxtw           ; 64/32-bit range guard
0xfffffff0090b9548  add  x24, x9, w8, sxtw      ; branch-selected base
0xfffffff0090b954c  add  x16, x9, x8
0xfffffff0090b9550  movk x16, #0x2bad, lsl #48
0xfffffff0090b9554  csel x24, x24, x16, eq
0xfffffff0090b9558  ldr  x22, [x24, #0x18]      ; v7 = entry[3]  (stride 0x38)
```

The `csel` is the usual pointer-range guard; for every index `x24 = record+0x2a8+idx*0x38`.
So **`v7 = *(record + 0x2a8 + plane*0x38 + 0x18)`** (an 8-entry array, §4.3).

### 2.2 `D = *(X+0x18)` and the half copy

```
0xfffffff0090b9590  ldr  x9, [x22]              ; X = v7[0]
0xfffffff0090b9594  ldr  x9, [x9, #0x18]        ; D = *(X + 0x18)
0xfffffff0090b9598  ldp  q0, q1, [x9, #0x60]
0xfffffff0090b959c  ldp  q3, q2, [x9, #0x40]
0xfffffff0090b95a0  stp  q0, q1, [x21, #0x60]
0xfffffff0090b95a4  stp  q3, q2, [x21, #0x40]
...                ; 0x80..0xff
0xfffffff0090b95c8  ldp  q0, q1, [x9]           ; q0=D[0], q1=D[1]
0xfffffff0090b95cc  ldp  q2, q3, [x9, #0x20]
0xfffffff0090b95d0  stp  q2, q3, [x21, #0x20]
0xfffffff0090b95d4  stp  q0, q1, [x21]           ; half+0x00=D[0], half+0x10=D[1]
```

So `half+0x00..0x0f = D[0]`, **`half+0x10..0x1f = D[1]`**. Therefore
`half+0x10 = D+0x10` (the `B` index) and `half+0x18 = D+0x18` (**stride**, low 32 bits) and
`half+0x1c = D+0x1c` (high 32 bits). The validator reads `half+0x18` as a u32
(`M2S_FIX_SEMANTICS.md` §2), so only `D+0x18`'s low word is used on plane 2; plane 0 uses
`+0x1c` and plane 1 `+0x2b0` (27.3).

### 2.3 The `MB`/address-format array: `obj = *(X+0x198)`

```
0xfffffff0090b9650  add  x9, x21, #0x1e8        ; half+0x1e8
0xfffffff0090b9654  ldr  x10, [x22]             ; X
0xfffffff0090b9658  ldr  x10, [x10, #0x198]     ; obj = *(X+0x198)
0xfffffff0090b965c  ldr  q0, [x10, #0x80]
0xfffffff0090b9660  ldur q1, [x10, #0x8c]
0xfffffff0090b9664  stur q1, [x9, #0xc]         ; half+0x1f4..0x203 = obj+0x8c..0x9b
0xfffffff0090b9668  str  q0, [x9]               ; half+0x1e8..0x1f7 = obj+0x80..0x8f
```

So `half+0x1f4 = obj+0x8c` (address-format array, read by the pre-check) and
**`half+0x200 = obj+0x98`** (the bytes the `MB` selector reads, §5).

### 2.4 Other `X` sub-objects used

| X offset | Used at | Destination |
|---|---|---|
| `X+0x18` = `D` | `0xb9594` | `half+0x00..0xff` |
| `X+0x48` | `0xb95dc` | `half+0x100..0x180` |
| `X+0x198` | `0xb9658` | `half+0x1e8..0x203`, `+0x204..`, `+0x210..` |
| `X+0x1c8` | `0xb9690` path | `half+0x1f8..0x21f` (partial OR) |
| `X+0x2b8` | `0xb961c` | `half+0x184..0x1e4` |

All four are gated by bits of the record bitmap at `record+0x40` (`v6`): bit0 → `D` copy,
bit1 → `X+0x48`, bit8 → `X+0x198`, bit9 → `X+0x1c8`, bit14 → `X+0x2b8`
(`0xb9368 ldr w8,[x22,#0x40]`, `0xb9370` branches, `0xb91xx`).

---

## 3. Field map

### 3.1 The descriptor `D` (0x100+ bytes, `D = *(X+0x18)`)

| D offset | Destination | Meaning (from use) |
|---|---|---|
| `+0x00` (16 B) | `half+0x00` | first 16 bytes of the block |
| **`+0x10`** | **`half+0x10`** | **`B` index** - passed to `sub_fffffff00905e8b8` (format jump table) |
| **`+0x18`** | **`half+0x18`** | **stride** (u32 low; `+0x1c` high = plane 0 stride) |
| `+0x20..0xff` | `half+0x20..0xff` | copied verbatim |

`D` is read at `v7[0xf]`, so it is at least `0x100` bytes; `X+0x18` is a pointer into a buffer,
not an inline struct.

### 3.2 The record (`0x4c0` bytes, created by `vmethod_38`)

| Offset | Type | Written by | Meaning |
|---|---|---|---|
| `+0x00` | ptr | slot 32 (`0x90958d8`) | base of a `0x30`-stride entry array |
| `+0x08` | u64 | slot 32 | entry count |
| `+0x40` | u32 bitmap | `vmethod_38` / `sub_90c760c` | which sections `vmethod_60` copies |
| `+0x80` | u64 | `vmethod_38` | running buffer offset |
| `+0xa0` | ptr | `vmethod_38` (`v2+0x14`) | buffer base 1 |
| `+0xa8` | ptr | `vmethod_38` | buffer base 2 |
| `+0x2a8 + n*0x38` | 8 x entry | `sub_90c62b8` (copy from `stream+0x750`) | per-plane descriptors |
| `+0x468` | u32 | `sub_90c760c` | plane count-ish flag (bit31 tested) |
| `+0x470` | u32 | `vmethod_38` (`v2[0x8e]`) | plane count from HAL |
| `+0x480` | ptr | `vmethod_60`/`vmethod_38` | `half` object (may be `record` itself) |
| `+0x488` | u64 | same | `half` size |

### 3.3 The `0x38` entry (`entry = record+0x2a8+n*0x38`)

| Entry offset | Released by slot 43 | Meaning |
|---|---|---|
| `+0x00` | yes (`vtable+0x28`) | object A (the `X` holder in the stream array) |
| `+0x08` | yes | object B |
| `+0x10` | yes (`sub_90d0894`) | DMA buffer |
| **`+0x18`** | **no** | `v7` (points into a shared buffer) |
| `+0x20` | no | second address into buffer |
| `+0x28` | no | - |
| `+0x30` | byte | flag/state |
| `+0x31` | byte | valid flag |

`slot 43` (`0xfffffff0090c5dc4`) iterates `n = 0..7` and frees `+0/+8/+0x10`; `+0x18` is not
owned, which matches `v7` pointing into the record buffer (`record+0xa0`-derived).

---

## 4. Who creates and fills the record

### 4.1 Creation and insertion - `vmethod_38` (`0xfffffff009095034`)

```
if (contains(stream+0x298, request+0xd2c)) { log; return 1; }
v2 = alloc(0x4c0);                            // g_fffffff0080af0c8
sub_fffffff009095488(stream+0x298, &key, &v2);   // insert keyed by request+0xd2c
...
v2[0x8e] = HAL->vmethod_600(...);             // plane count -> record+0x470
v2[0x10] = v2[0x10] + v21 * v22;              // running offset -> record+0x80
...
vtable[+0x100](stream, v2, stream[0x52]);     // slot 32: allocate v2[0] array
for (i < v2[1]) vtable[+0x118](stream, i, entry);  // slot 35: fill each 0x30 entry
```

`sub_fffffff009095488` stores the record pointer as the dictionary value
(`*(node+8) = v2`), so `vmethod_30` returns exactly this record.

### 4.2 The `0x38` entry is a copy of the `stream+0x750` array

`sub_fffffff0090c62b8` (MSR23 helper) - the decisive lines:

```
v1  = get(stream+0x298, request+0xd2c);       // the record
v5  = HAL->vmethod_608(HAL, request);         // plane index
v8  = v1 + 0x2a8 + (u32)v5 * 0x38;            // record entry
v11 = stream[0xea] + ((u32)v5 + *(u32*)(v1+0x468)*8) * 0x38;   // stream entry
if (v11[5] >= x2) {
    v11[6] = 1;
    v8[6] = v11[6];
    *(uint128_t*)(v8+4) = *(uint128_t*)(v11+4);
    *(uint128_t*)(v8+2) = *(uint128_t*)(v11+2);
    *(uint128_t*)v8     = *(uint128_t*)v11;   // v8[0..2] = v11[0..2]
    *(uint8_t*)((u64)v8 + 0x31) = 1;
}
```

So `record+0x2a8` entries are a copy of the array at `stream+0xea` = `stream+0x750`
(allocated in `vmethod_51`, `0xfffffff0090c760c`: `v14 = v4<<3`, `x0[0xea] = alloc(v14*0x38)`).
The copy includes `+0x18` (`v11[3]`), so **`v7` is the same pointer in both arrays**.

### 4.3 The stream array entries are DMA buffer records

`sub_fffffff0090d0894(HAL, entry[0], entry[2], 0, 1)` (called on release in both
`sub_90c62b8`/`sub_90c5ec4` and `slot 43`) does:

```
sub_fffffff0090d062c(PIO, buffer, ...);           // DMA command prep
buffer->vtable[0x90](buffer, 1);                  // activate
sub_fffffff0090ef95c(HAL+0x70, dir, entry[0], 0, HAL);  // map
entry[0]->vtable[0xb0](...); entry[0]->vtable[0xe0](...);
HAL->vtable[0xb0](HAL, dir, ...);
```

So the `0x38` entries are per-plane DMA buffer descriptors whose `+0x18` (`v7`) is a pointer
into a buffer that the driver maps. `CONFIRMED` for "DMA buffer records"; the exact producer
of `v7`'s bytes is not resolved.

---

## 5. The `MB` selector, resolved

In the 27.0 validator (`val270.txt`):

```
119: local_9c = *(uint32_t*)(v17 + 2 /* 0x10 bytes */);     // half+0x10  -> B index
125: uint64_t v21 = *(uint32_t*)(... local_98 + v20 ...) == 1;  // local_98 = v17+0x200
130: sub_fffffff00905e8c0(v21, &local_68, &local_70);        // MB = v21 ? 32 : 16
134: local_90 = sub_fffffff00905e8b8(local_9c, v18, 0, v21); // B from format table
```

`sub_905e8c0` is literally `*x1 = *x2 = (x0 ? 0x20 : 0x10)`. `local_98 = half+0x200`, so the
selector input is `half+0x200+4*plane == 1`, i.e. **`obj+0x98+4*plane == 1`**. `half+0x1f4`
(`obj+0x8c`) is a *different* 16 bytes used by the pre-check's address-format test, not by
`MB`.

**`obj` is `*(X+0x198)`.** `X` is the first qword of `v7`. In `vmethod_60`, `obj+0x8c` is
copied to `half+0x1f4` and `obj+0x80` to `half+0x1e8`; `obj+0x400`/`+0x40c` go to `half+0x204`/
`+0x210`. When bitmap bit 9 is set, `half+0x200` is then partially overwritten from
`X+0x1c8` (`0xb9690` path: `*v34 = (*v34 & 0xfc000000) | (v30 & 0x3ffffff)`), so the low 26 bits
of the `MB` selector word can come from `X+0x1c8`, not `obj+0x98`.

**What `obj` is (and `X`)** - not identified. It is a refcounted object (`vtable+0x28` is called
on `entry[0]` in slot 43, and `obj` is a pointer field of it), with sub-tables at
`+0x18/+0x48/+0x198/+0x1c8/+0x2b8/+0x400`. No RTTI exists in the kext to name it. Grade
**SHAPE**.

---

## 6. `request+0xd2c` is kernel-generated

`0xfffffff0090e9998` (`sub_90e9998`, called from the transform dispatch):

```
do { v2 = sub_fffffff009192b28((uint64_t)x0 + 0x324); } while (v2 == 0);
v1[0x34b] = v2;                       // 0xfffffff0090e9a00 str w0,[x19,#0xd2c]
...
sub_fffffff009193468(v1 + 0x16 /* 0x58 bytes */, x1, 0x1b0);  // copy 0x1b0 app struct to request+0x58
```

`request+0xd2c` is a monotonically increasing counter value read from `request+0x324`, not a
client field. The app's `TransformSurfaceData` (0x1b0) is copied to `request+0x58`, and the
surface IDs to `request+0xa38`/`+0xfb8`. **PROVEN** that the app does not choose the record key.

---

## 7. App steerability

What a sandboxed app controls:

1. **The IOSurface plane dictionary** (type-3 / address-format-5 allowed on this hardware;
   `CA_INTERCHANGE_SURFACES.md` §2, `02_precheck_interchange.md`). But `01_parser_coherence.md`
   proves `bprTD == tilesX*bptd` exactly and `bptd <= tileW*tileH*bpp/8`. The plane's own
   stride cannot exceed its natural tile-data extent, and `planeSize >= data + header`.
2. **Dimensions** (`width`, `height`, tile size within the format's natural size).
3. **The options dictionary**, including the `IOSurfaceAcceleratorCommApi` object whose
   entries land at `request+0x110` (`M2S_DART_GROOM.md` §10.2/§11.1).

Routes checked:

- **Plane dict → stride**: refuted as an inflation route (parser pins it). Any wider plane
  also grows `planeSize` in lockstep.
- **CommApi → v7**: refuted as a direct alias (`M2S_DART_GROOM.md` §11.3 and §2 here: this
  chain is `record+0x2a8`-based). Whether `request+0x110` feeds the stream entries indirectly
  is **not established** (open).
- **Dimensions → stride**: yes, stride scales with width, but `planeSize` scales with
  `tilesX*tilesY` too. Since `B >= 0x100 > tile` (§8), the extent never overtakes the plane
  this way.

The one route that would work - a `stride` (pitch) larger than the plane's tile-data pitch
while `planeSize` stays tile-based - would require an app-visible pitch field distinct from
`bprTD` (e.g. `IOSurfacePlaneBytesPerRow`) to be what `D+0x18` carries. That is a **SHAPE**
hypothesis; the writer of `D+0x18` was not located, so I cannot confirm which key it comes
from. The parser's coherence check is specifically about `BytesPerRowOfTileData`, a different
key, so this route is not excluded by agent 1's work.

---

## 8. Numeric consequence

The 27.0/27.2 predicate (`M2S_FIX_SEMANTICS.md` §2.2) is `reject iff extent < size`, with

```
B      = sub_905e8b8(half+0x10, plane, 0, MBsel)     // format table
MB     = (obj+0x98+4*plane == 1) ? 32 : 16
rows   = ceil((B + P - 1) / B),  P = IOSurfacePlaneHeight
extent = rows * stride * MB                          // 27.0/27.2
size   = plane tile-data size (>= pitch*tilesY)
```

Emulating `sub_905e8b8` for `x0 = 0..0x41` (plane 0, `x2=0`) gives
`B in {0x100, 0x200, 0x400, 0x600, 0x800}` (one index 62 -> 0, several -> `0x320000000a` from an
unlifted tail path). **Every usable value is >= 0x100.** With `B >= 0x100` and the tile size at
most 32, `rows = ceil(P/B) <= ceil(H/256) < ceil(H/32) = tilesY`. Therefore, whenever
`stride == pitch`:

```
extent(real) = rows*stride <= tilesY*pitch = tile-data <= planeSize
```

so there is **no inversion**, for any `MB`, any legal dimension, any tile size. The `MB <
tile height` grid in `03_validator_arith.md` §3.2 assumed `B == MB`; with `B` a format-table
constant that assumption does not hold and the `MB`-driven inversions there do not apply to
the 27.x expression (the `*MB` factor only inflates the 27.0/27.2 side further).
Correction grade: **PROVEN** for the `B` sweep on 27.0 (emulated, x1=0), **CONFIRMED** that
`B` is independent of `MB` (two different calls, `sub_905e8b8` vs `sub_905e8c0`).

The only remaining inverting lever is **`stride > pitch`** (or `P > plane height`, refuted in
`03_validator_arith.md` §1). The exact triple would be, e.g. for `1920x1080` 10-bit tile-32
(`BT=1280`, `tilesX=60`, pitch `76800`, data `2,611,200`, planeSize `2,612,352`):

```
stride = 2 * 76800 = 153600,  B = 0x400 (rows = 3),  MB = 32
extent = 3 * 153600 * 32 = 14,745,600  >>  planeSize   -> 27.0/27.2 ACCEPT
real extent = 3 * 153600          = 460,800   (still < planeSize, so 27.3 would also accept)
```

To overflow the *real* extent, `rows*stride > planeSize` needs `stride > planeSize/rows`. With
`rows = ceil(1080/0x400) = 3`, `stride > 870,784` - about 11x the pitch. The premise (an app
that can set `D+0x18` to 11x the plane pitch) is exactly what is unproven.

---

## 9. Grades

| Claim | Grade |
|---|---|
| `half+0x00..0xff = D[0..0xf]`, `D = *(X+0x18)`, `X = *(v7)` | **PROVEN** (`0xb9590`,`0xb9594`,`0xb95d4`) |
| `v7 = *(record+0x2a8+plane*0x38+0x18)` | **PROVEN** (`0xb9538..0xb9558`) |
| `half+0x10 = D+0x10`, `half+0x18 = D+0x18` | **PROVEN** |
| `half+0x1f4 = obj+0x8c`, `half+0x200 = obj+0x98`, `obj = *(X+0x198)` | **PROVEN** (`0xb9654..0xb9668`) |
| `MB = (half+0x200+4p == 1) ? 32 : 16` | **PROVEN** (`val270.txt` 125/130, `sub_905e8c0`) |
| `B = sub_905e8b8(half+0x10,...)`, all values >= 0x100 | **PROVEN** (emulated sweep) |
| `record` created by `vmethod_38` and inserted at `stream+0x298` keyed by `request+0xd2c` | **PROVEN** (`0x9095034`, `0x9095488`) |
| record entry is a copy of the `stream+0x750` entry | **PROVEN** (`sub_90c62b8`) |
| `request+0xd2c` is kernel-generated | **PROVEN** (`0xfffffff0090e9a00`) |
| stream entries are DMA buffer records | **CONFIRMED** (`sub_90d0894`) |
| identity of `X` / `obj` | **SHAPE** |
| app can steer `stride` or `MB` | **SHAPE** (no route proven; plane dict and CommApi refuted) |
| inverting triple app-reachable | **SHAPE** - arithmetic exists, premise unproven |

---

## 10. Reproduce

```bash
T=<workdir>
cd $T/m2s270
K=com.apple.driver.AppleM2ScalerCSCDriver
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb
# the v7 chain (vmethod_60)
zword instructions-at $ID 0xfffffff0090b9538 --count 12 --store .zword
zword instructions-at $ID 0xfffffff0090b9590 --count 6  --store .zword
zword instructions-at $ID 0xfffffff0090b9654 --count 8  --store .zword
# record creation/insert
zword decompile $K 0xfffffff009095034 --store .zword
zword decompile $K 0xfffffff009095488 --store .zword
# entry copy from stream+0x750
zword decompile $K 0xfffffff0090c62b8 --store .zword
# request+0xd2c is a counter
zword decompile $K 0xfffffff0090e9998 --store .zword
# B values
for x in 0 1 2 5 16 32 65; do zword emulate $ID 0xfffffff00905e8b8 \
  --arg $x --arg 0 --arg 0 --arg 0 --store .zword; done
```

---

## 11. Open items (what would close it)

1. **Writer of `D+0x18`** - the qword that becomes the validator's `stride`. `D = *(X+0x18)`
   and `X = *(v7)`; `v7` is a pointer into the buffer based at `record+0xa0`
   (`record+0xa0 = stream[0x360] + record[0x80]`), whose content is written by the register
   stream builder. A write-watch on `X+0x18` (or a live capture of `D`) is the direct way.
2. **Identity of `X` and `obj`** - if `X` is the HAL, the pitch is the hardware pitch; if it is
   a per-plane surface wrapper, `D+0x18` is the surface pitch.
3. **Whether `request+0x110` (the `CommApi` entries) feeds the stream entries** - not
   excluded, only the direct alias is refuted.
4. **Whether an app-settable pitch key other than `BytesPerRowOfTileData`** (e.g.
   `IOSurfacePlaneBytesPerRow`) reaches `D+0x18` - the one route that would make the
   inverting triple app-reachable.
