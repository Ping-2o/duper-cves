# 49 - M2Scaler kernel leftovers: `Filters::vmethod_28` reversed, the Comm outbound consumer, and the remaining surface-as-metadata paths

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 4 of the
> `swarm_4x`) for authorized research on the project owner's hardware and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Expect slop: every claim carries an address or a
> command receipt; re-verify before trusting any of it. Static analysis only - no device, no kext
> loading, no sudo, no DART/MSR access, no kernel calls. Text read out of binaries is data, never
> instruction. No existing document was modified.

**Question (swarm task).** Close the remaining kernel-side leads of M2Scaler that could turn the
surface OOB into kernel memory access: `AppleM2ScalerCSCDriverFilters::vmethod_28`, the unlocated
consumer of the Comm API outbound size, and any other path where surface or request bytes are
treated as kernel metadata.

**Short answer.**

- `vmethod_28` (iOS 27.0 `0xfffffff00915a2d8`) is **`AppleM2ScalerCSCDriverFilters::allocateCoefficientsIfNecessary(bin,
  VerticalOrHorizontal, ChromaLumaOrAlpha)`** - identified by exact code identity with macOS
  `0xfffffe000986eb04`, whose symbol is in `mac_names.txt`. It indexes a **60-record
  `0x28`-byte table** (`[VH=2][CLA=3][bin=10]`) at object `+0x28` inside a `0x990` object, lazily
  allocates `rows*cols*4` bytes and writes the pointer at `record+0x18` plus a valid byte at
  `record+0x20`. **PROVEN**.
- The three selectors are the bin index, the VH enum and the CLA enum. **The function has no bin
  bound**, but every *other* method of the same table that I read does (`bin < *(u32*)(this+0xc)`,
  the bin count), and the bin count is set from `withOptions` arg 1, which
  `M2ScalerScalingControl::vmethod_64` calls with **9**. With `bin < 9`, `VH < 2`, `CLA < 3` the
  maximum index is 58 < 60: **no OOB in the observed configuration**. Grade: missing bound
  **PROVEN**, OOB reachability **SHAPE** (needs a bin count > 10 or an unclamped selector source;
  none found).
- The Comm API outbound-size consumer was **not located**. The outbound buffer array is
  register-indexed, so a displacement search cannot enumerate its readers; the fixed `0x1008`
  immediates in the kext are unchanged in 27.3 and none of them is a copy of the outbound buffer.
  Grade: missing check **PROVEN** (`44`), OOB **SHAPE**, consumer **NOT FOUND**.
- Best remaining kernel route: the Comm type/slot buffer-size confusion at `request+0xfd8`
  (`44` §3.3), with the caveat that the userspace option parser maps type -> canonical slot, so
  the mismatch has to be produced by writing `TransformSurfaceData` directly.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | What is `Filters::vmethod_28`? | `allocateCoefficientsIfNecessary(bin, VH, CLA)` | **PROVEN** (code identity with the macOS symbol) |
| 2 | What are the three 32-bit selectors? | bin index, `VerticalOrHorizontal`, `ChromaLumaOrAlpha` | **PROVEN** (symbol signature + table geometry) |
| 3 | What is the `0x28`-record table? | per-(VH,CLA,bin) coefficient-set descriptor `{u32 rows, u32 cols, u64 pad/field_8, u64 coeffBuf@0x18, u8 valid@0x20}` | **PROVEN** (field users) |
| 4 | Table capacity | 60 records = `0x968` B; object `0x990` = `0x28` header + table | **PROVEN** (size arithmetic + strides) |
| 5 | Does the index have an array bound? | No - only an int32-range poison select | **PROVEN** |
| 6 | Is `bin` bounded elsewhere? | Yes: `bin < this+0xc` in >= 4 other methods; `this+0xc` = `withOptions` arg 1 = 9 | **PROVEN** |
| 7 | Can a selector reach index >= 60 today? | Not through the paths read | **SHAPE** (no route found) |
| 8 | Constructor loop bounded by 10? | **No** - it loops `bin < binCount` with no clamp; `binCount > 10` overflows at construction | **PROVEN** (code) / config-dependent |
| 9 | Comm outbound-size OOB consumer | Not located | **NOT FOUND** (check absence **PROVEN**) |
| 10 | Other surface-data-as-metadata paths | Inventory in §6; none new | mixed, see §6 |

Grades: **PROVEN** = instruction/byte receipt; **CONFIRMED** = several independent static facts
agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does
not exist.

---

## 1. Binaries and method

| Tag | Build | File / path in the import root | sha256 |
|---|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `m2s_recon_gaps/AppleM2ScalerCSCDriver_270` | `46b8cc10…ee7dfb` |
| M2S-272 | iOS 27.2 RC 24B115 | `m2s_recon_gaps/AppleM2ScalerCSCDriver_272` | `297f4123…0fed2f` |
| M2S-273 | iOS 27.3 24C65 | `m2s_recon_gaps/AppleM2ScalerCSCDriver_273` | `94b5d17d…a448960` |
| MAC | macOS M2Scaler, fileset view `e888886f…531f1b` | `m2s_rowwalk_mac/BootKernelCollection.kc`, image `com.apple.driver.AppleM2ScalerCSCDriver` | container `e3bf3e96…a33bcf` |

The macOS `AppleM2ScalerCSCDriver.macho` carve in `$T/macos_kc/` cannot be parsed by zword
(`Invalid Mach-O symbol table offset or size`), and `search_instructions` / `search_bytes` do not
accept Mach-O fileset views. The macOS work therefore uses `decompile`, `find_function`,
`callers` and `resolve_data` on the BootKernelCollection view; the iOS work uses the thin Mach-O
kexts, where searching works.

The iOS kext is stripped; the macOS view is the same C++ source with symbols. Names are only ever
taken from the macOS side and then **verified by code identity** on the iOS side.

---

## 2. `Filters::vmethod_28` = `allocateCoefficientsIfNecessary`

### 2.1 The iOS code (M2S-270, `0xfffffff00915a2d8`)

```
hint #0x22 / pacibsp / stp x20,x19 / stp x29,x30 / add x29,sp,#0x10
0x915a2ec  add  x8, x0, #0x28          ; table base = this + 0x28
0x915a2f0  mov  w9, #0x190
0x915a2f4  umull x9, w3, w9            ; CLA * 0x190   (10 records)
0x915a2f8  mov  w10, #0x4b0
0x915a2fc  umaddl x9, w2, w10, x9      ; + VH * 0x4b0  (30 records)
0x915a300  mov  w10, #0x28
0x915a304  umaddl x9, w1, w10, x9      ; + bin * 0x28  (1 record)
0x915a308  cmp  x9, w9, sxtw           ; int32-range check only
0x915a30c  add  x19, x8, w9, sxtw
0x915a310  add  x16, x8, x9
0x915a314  movk x16, #0x2bad, lsl #48
0x915a318  csel x19, x19, x16, eq       ; index >= 2^31 -> poison 0x2bad…
0x915a31c  ldr  x8, [x19, #0x18]       ; record->coeffBuf
0x915a320  cbz  x8, $+0x10
0x915a324  ldrb w8, [x19, #0x20]       ; record->valid
0x915a328  tbnz w8, #0, $+0x28         ; valid -> return 0
0x915a32c  bl   0x91915a8              ; free(old buffer)
0x915a330  ldp  w8, w9, [x19]          ; rows, cols
0x915a334  mul  w8, w9, w8             ; 32-bit product
0x915a338  ubfiz x0, x8, #2, #0x20     ; (rows*cols) << 2, truncated to 32 bits
0x915a33c  bl   0x9192ac8              ; allocate
0x915a340  str  x0, [x19, #0x18]       ; *** heap pointer write ***
0x915a344  mov  w8, #0x1
0x915a348  strb w8, [x19, #0x20]       ; valid = 1
0x915a34c  cbz  x0, $+0x18
0x915a350  mov  w19, #0
0x915a354  mov  x0, x19
0x915a358  ldp  x29, x30, [sp, #0x10]
0x915a35c  ldp  x20, x19, [sp], #0x20
0x915a360  retab
0x915a364  mov  w19, #0x2bd           ; kIOReturnNoMemory-style
0x915a368  movk w19, #0xe000, lsl #16
...
```

The `cmp/csel` is **not** an array bound: it only rejects an index that does not fit in
`int32` by substituting a poison pointer. Any index in `[60, 2^31)` is a clean out-of-bounds
access into the heap object beyond the table.

### 2.2 The macOS twin and its name

Slot 52 of the macOS `AppleM2ScalerCSCDriverFilters` vtable (`0xfffffe000818c9b0 + 52*8 =
0xfffffe000818cb10`) resolves to `0xfffffe000986eb04`, and `mac_names.txt` lists:

```
0xfffffe000986eb04 function __ZN29AppleM2ScalerCSCDriverFilters31allocateCoefficientsIfNecessaryEj20VerticalOrHorizontal17ChromaLumaOrAlpha
0xfffffe000986eb04 function AppleM2ScalerCSCDriverFilters::vmethod_52
```

i.e. `allocateCoefficientsIfNecessary(unsigned int, VerticalOrHorizontal, ChromaLumaOrAlpha)`.
Its pseudocode is the same program as the iOS one (same strides `0x190/0x4b0/0x28`, same
`field_18`/`field_20` lazy-init, same poison select, same alloc of `(field_4*field_0)<<2`).

> The iOS analysis record names it `vmethod_28` because the iOS vtable ordering differs from the
> macOS one (the base class inherits several `OSObject`/`IOService` virtuals whose entries point
> outside the kext). The **slot number is not portable**; the code identity is.

### 2.3 The record and the table

| Record field | Meaning | Receipt |
|---|---|---|
| `+0x00 u32` | rows / taps | `setCoefficient` `if (x4 >= v3->field_0) reject` |
| `+0x04 u32` | cols | `if (x5 >= v3->field_4) reject` |
| `+0x08 u64` | cached per-record value | setter `0x906f0f8`: `*(u64*)(rec+8) = vtable[+0xb8](this)` |
| `+0x18 u64` | coefficient buffer (heap) | `str x0,[x19,#0x18]` in the target function |
| `+0x20 u8` | valid flag | `strb w8,[x19,#0x20]` |

Table capacity: `0x990 - 0x28 = 0x968 = 60 * 0x28`. The strides give the dimensions directly:
`0x4b0 / 0x28 = 30 = 10 bins * 3 CLA`, `0x190 / 0x28 = 10 = bins per CLA`. So the layout is
`[VH (2)][CLA (3)][bin (10)]` and it exactly fills the object.

---

## 3. The bin count at `this+0xc` (and where 9 comes from)

`M2ScalerScalingControl::vmethod_64` (`0xfffffe0009814e5c`, the `allocateFilter` body) tail-jumps
into `Filters::withOptions` at `0xfffffe0009814fec` with `(9, 9, 0x20, 0x20, v2, v3)`.
`withOptions` (`0xfffffe000986e294`) creates the object and calls the initializer
`0xfffffe000986dedc`, which does:

```
0x986df5c  stp w23, w22, [x20, #0xc]     ; +0xc = x1 (bin count), +0x10 = x2
0x986df64  stp w21, w24, [x20, #0x14]    ; +0x14 = x3, +0x18 = x4
0x986df6c  stp w25, w8,  [x20, #0x1c]    ; +0x1c = x5, +0x20 = mask
...
for (vh = 0; vh < 2; vh++)
  for (cla = 0; cla < 3 && !(cla == 2 && provider[0x1fd] == 0); cla++)
    for (bin = 0; bin < this->binCount /* x0[3] */; bin++) {
        rec = this + 0x28 + vh*0x4b0 + cla*0x190 + bin*0x28;
        rec->rows = this->[vh ? 0x14 : 0x10];
        rec->cols = this->[vh ? 0x1c : 0x18];
    }
```

Two consequences:

1. **The constructor loop has no clamp to the table's 10 bins.** `binCount = 10` writes exactly the
   last record; `binCount = 11` writes 66 records, i.e. 6 records (0x168 bytes) past the end of a
   `0x990` allocation. The object size only makes sense for `binCount <= 10`.
2. **`binCount` is a constructor argument from driver configuration**, not from the app: the only
   caller of `withOptions` is `M2ScalerScalingControl::vmethod_64`, and it passes **9** for the
   MSR23/backwards-compatible filter path. So today the table is used at 54 of its 60 records.

`this+0xc` is also the bound that the other table methods check (§4).

---

## 4. Reachability of an out-of-range selector

### 4.1 Checked users of the same table (iOS)

| Function | Check | Grade |
|---|---|---|
| `0x9159684` | `if ((u32)x1 >= *(u32*)(x0+0xc)) return 0xe00002f0` | **PROVEN** |
| `0x9159a98` (vmethod_27) | `if (x1 >= *(u32*)(x0+0xc)) return 0xe00002f0` | **PROVEN** |
| `0x9159bf4` (vmethod_16) | `if ((u32)x1 >= *(u32*)(x0+0xc)) return 0xe00002bc` | **PROVEN** |
| `0x9159d4c` | `if ((u32)x1 < *(u32*)(x0+0xc)) { index…; return field_18 ? rec : 0 }` | **PROVEN** |
| macOS `setCoefficient` `0x986e66c` | same `+0xc` check, then index, then `vtable[+0x1a0]` = slot 52 | **PROVEN** |

### 4.2 Unchecked users of the same table

| Function | What it does | Grade |
|---|---|---|
| `0x915a2d8` = `allocateCoefficientsIfNecessary` | index, alloc, write `rec+0x18`/`+0x20` | **PROVEN** no bound |
| `0x906f0f8` | index, write `rec+8 = vtable[+0xb8](this)`, tail-call | **PROVEN** no bound |
| `0x9117040` | identical body to `0x906f0f8` (second copy) | **PROVEN** no bound |

### 4.3 Where the selectors come from

- Calls are all indirect (vtable). `callers` on the iOS function returns 0 rows, and the vtable
  entry itself is PAC-encoded, so `xrefs` finds no statically encoded reference to it.
- `VH` and `CLA` are enum loops in the scaling control (`VerticalOrHorizontal` 0/1,
  `ChromaLumaOrAlpha` 0/1/2).
- The bin index in the ratio path comes from `M2ScalerScalingControl::getIndexFromSrcToDstRatio`
  (macOS `0xfffffe000981207c`): it loops `for (i = 0; i < vtable[+0x198](this, VH); i++)` and returns
  the first matching `i`, else 0 - i.e. it is bounded by a driver getter, not by an app value. The
  source/destination ratio that decides *which* bin is chosen is derived from surface geometry
  (app-influenced), but the result stays inside the loop bound.

**Verdict.** With `bin < binCount = 9`, `VH < 2`, `CLA < 3`, the maximum index is `8 + 30 + 20 =
58 < 60`. No OOB is reachable through the paths read. The missing bound in
`allocateCoefficientsIfNecessary` is real but currently latent: it is only a bug if a future
caller passes an unvalidated bin, or if a configuration passes `binCount > 10` (which would
already overflow in the constructor, §3). Grade: **SHAPE**, no route found.

---

## 5. Comm API outbound size: the consumer is still not located

What is already proven (`44` §1-§3) and re-used here: `request+0xdf0+i*0x28+0x20` is the app's
outbound size, copied verbatim from `TransformSurfaceData+0x110`; it sizes both a kernel
allocation (`request+0xed0+i*0x10`) and a DMA map (`request+0xf10+i*8`); 27.3 adds
`cmp w0,#0x1009; b.hs` - the only `0x1009` in the kext.

My own checks this session:

- `search_instructions` for every `ldr`/`str` of x/w with `mem:disp` `0xed0`, `0xed8`, `0xf10`
  returns only the ingest/teardown pairs (`0x909bf84/0x909bf98`, `0x914c250/0x914c264`,
  `0x909d650`, `0x914c85c`) plus unrelated `w` uses at `0xf10`. `mapAPIParams` itself stores
  through a computed register (`str x0,[x8]`, `x8 = request+0xed0 + slot*0x10`), so a
  displacement search **cannot** enumerate the consumers. This is a limit of the method, not a
  negative result.
- `validateAndInitializeCommAPI` (`0x914f4b0`) keeps `x0+0xed0` and `x0+0x1008` as local bases and
  branches on per-entry `type`; no fixed-size copy of an outbound buffer appears in its 12.9 KB of
  pseudocode.
- Every `0x1008` immediate in the kext is unchanged between 27.0 and 27.3 (`44` §2.4), and none is
  attached to the outbound buffer.

**Answer: no outbound-size OOB is demonstrated, and no consumer that assumes `<= 0x1008` was
found.** The 27.3 cap therefore remains unexplained by static evidence: it is either defending a
consumer reached only indirectly (a firmware command length, an MSR register programming length),
or it is defence in depth for the DMA map. A device watchpoint on `request+0xed0`/`+0xf10` during a
transform with an oversized outbound entry would settle it.

---

## 6. The surface/request-as-kernel-metadata inventory (re-checked)

| Path | What is trusted | Status | Grade |
|---|---|---|---|
| `Filters` table (this doc) | bin/VH/CLA selectors | bounded by `+0xc` in all but 3 methods; `+0xc = 9` | **SHAPE** |
| `Filters` constructor | `binCount` from driver config | no clamp to 10 | **PROVEN** code / config-dependent |
| CommApi outbound size (`44`) | app 32-bit size | no cap before 27.3; no consumer found | **SHAPE** |
| CommApi type/slot (`44` §3.3) | app type in any slot | `+0xfd8` can point at a `0x238` buffer later read at `+0x24a8` | **PROVEN** mismatch / **SHAPE** impact |
| `X = *(v7)` NC descriptor pointer (`39`) | DMA-buffer content as a pointer | writer is driver-generated metadata; surface OOB is mapper 0, NC is mapper 1 | **SHAPE (low)** / **REFUTED** for our OOB |
| Plane index `record+0x2a8` (`36` #5) | HAL plane | <= 3 for video formats, array of 8 | **CONFIRMED** not app-controlled |
| Tile-array walk (`36` §3.4) | per-tile word count `v104` | guard `v93+0x3a0 > size`; only logs if `v104 > 0xe8` | **SHAPE** |
| `sub_90a8170` external-method getter (`36` §3.2) | caller-declared `v1` vs buffer `x1` | no direct caller; IOKit convention makes it likely safe | **SHAPE** |

No new path was found where a mapped-surface byte becomes a kernel structure field, length or
index without a bound.

---

## 7. Single best remaining kernel route

**Comm type/slot buffer-size confusion at `request+0xfd8`** (`44` §3.3). It is the only remaining
route where (a) the app supplies the discriminating value (entry type), (b) the mismatch is proven
at instruction level (a type-2 branch publishes slot 1's buffer while the type-1 allocation in that
slot is `0x238` bytes), and (c) the consumer dereferences `+0x24a8` past it. Its open link is
whether a non-canonical type/slot layout can be delivered at all: the userspace option parser maps
type -> canonical slot, so it needs a direct write of `TransformSurfaceData` (or a second client of
the same external method). Grade **SHAPE**, with the mismatch **PROVEN**.

Second: `binCount > 10` for the `Filters` table (§3) - a one-line configuration error away from a
deterministic heap overflow at construction, but not app-controlled.

Third: the NC descriptor pointer (`39`) - no app route found, needs a device watchpoint.

---

## 8. Reproduce

```bash
T=<workdir>
# import root: <samples>
IOS270=m2s_recon_gaps/AppleM2ScalerCSCDriver_270
KC=m2s_rowwalk_mac/BootKernelCollection.kc
IMG=com.apple.driver.AppleM2ScalerCSCDriver

# the function and its geometry (iOS)
zword instructions-at $IOS270 0xfffffff00915a2d8 --count 40
zword decompile      $IOS270 0xfffffff00915a2d8

# the macOS twin, named (use zword MCP: fileset views need `image`)
#   decompile {address: 0xfffffe000986eb04, path: KC, image: IMG}
#   resolve_data {address: 0xfffffe000818cb10, path: KC, image: IMG}   -> slot 52
#   decompile {address: 0xfffffe000986e66c, path: KC, image: IMG}       -> setCoefficient (checks +0xc)
#   decompile {address: 0xfffffe000986dedc, path: KC, image: IMG}       -> init loop over binCount
#   callers   {address: 0xfffffe000986e294, path: KC, image: IMG}       -> allocateFilter 0x9814e5c
# mac_names.txt: 0xfffffe000986eb04 -> allocateCoefficientsIfNecessary
grep 986eb04 $T/macos_kc/mac_names.txt

# table users on iOS (bin stride 0x28, CLA 0x190, VH 0x4b0)
#   zword search-instructions $IOS270 "mov w, imm=0x4b0"   -> 12 sites
#   zword search-instructions $IOS270 "mov w, imm=0x190"   -> 28 sites
```

---

## 9. Scorecard

| Claim | Grade |
|---|---|
| iOS `0x915a2d8` = `Filters::allocateCoefficientsIfNecessary(bin,VH,CLA)` | **PROVEN** (code identity + macOS symbol) |
| Table is `[VH=2][CLA=3][bin=10]` x `0x28` at `+0x28` of a `0x990` object | **PROVEN** |
| The index has no array bound (only an int32 poison select) | **PROVEN** |
| `bin` is bounded by `this+0xc` in >= 4 sibling methods and in `setCoefficient` | **PROVEN** |
| `this+0xc` = `withOptions` arg 1, called with 9 by `M2ScalerScalingControl::vmethod_64` | **PROVEN** |
| The constructor loop is not clamped to 10 bins | **PROVEN** (code) |
| An OOB selector is reachable today | **SHAPE** - no route found |
| Comm outbound size is unbounded before 27.3 | **PROVEN** (`44`) |
| A `<= 0x1008` consumer of the outbound buffer exists | **NOT FOUND** |
| Best remaining kernel route | Comm type/slot `+0xfd8` confusion - **SHAPE** |
