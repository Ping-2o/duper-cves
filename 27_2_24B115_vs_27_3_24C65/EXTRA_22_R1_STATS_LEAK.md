# R1_STATS_LEAK.md — does the `processStatsBuffer` OOB write leak kernel data back to the app?

> **AI-generated security research.** Authorized research on the owner's device and Apple's
> publicly-shipped firmware, for coordinated disclosure. Crash-oracle only; no weaponized PoC.
> Every claim cites a binary_id + VA + instruction (or a named companion report); re-verify
> before trusting.
>
> **Subagent report** spawned from the DirtySlide session. Companion of
> `analysis/fixdiff_27_2_vs_27_3/21_ane_stats/STATS_BUFFER_WRITE.md` (the OOB-write proof).
> Same function, same builds; this pass asks the *read* side: is the value written back to the
> OOB element derived from reading that OOB kernel memory, and can the app read it afterwards?

---

## 0. Verdict

| Question | Answer | Grade |
|---|---|---|
| Is the value stored to an OOB element derived from the memory read at that element? | **YES.** `0x201`: `bfi w24,w0,#0x18,#0x8` keeps the **low 24 bits** of the dword read at `[elem]`; `0x101`: `and w8,w20,#0xffff0000; orr` keeps the **high 16 bits** of the dword read at `[elem+8]`. The 8-byte stores are a scaled double conversion of an unresolved helper applied to the qword read at `[elem+8]` / `[elem+0xc]`. | **PROVEN** (3 builds, instruction-level) |
| Does the normalization **move** OOB data into memory the app could not already read? | **NO.** Every load is paired with a store to the **same register + same offset**. The write address *is* the read address, by construction. | **PROVEN** |
| Can the app afterwards read kernel-derived bytes from its own mapped buffer? | **Only for OOB addresses that were already inside the app's mapping** — and there the app could read the same bytes *before* the call, so the normalization adds no disclosure. Beyond the mapping there is no read-back: the store is kernel-only. | **PROVEN negative** for the direct read-back; aggregate channel **SHAPE** |
| Where is `end`? | The end of the **`statsBufferMap`** (27.0 and 27.3 error strings, §3). The OOB is past the map's declared length, not merely past a sub-buffer. | **PROVEN** |
| Residual disclosure channel | `processStatsBuffer` returns `max-min` and logs element-derived values; OOB elements feed those aggregates. A lossy oracle, not a buffer read-back. | **SHAPE** |

**One-line answer:** the write-back is genuinely derived from the OOB read (3 or 2 bytes
preserved verbatim per element, plus a lossy 8-byte transform), but it is a
read-modify-*write-back-in-place*: the store address equals the load address in every one of
the four element stores. It therefore cannot carry kernel data across the mapping boundary.
If the OOB address is app-readable the app already had those bytes; if it is not, the
store lands in kernel memory and the app cannot read it. The only surviving disclosure route
is the aggregate/return value computed from OOB elements (§6), which is lossy and whose
app-reachability is unproven.

---

## 1. Builds and functions

| Firmware | binary_id | `processStatsBuffer` | decompilation artifact |
|---|---|---|---|
| 27.0 (24A435) | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` | `0xfffffff008d2cdb8` | `d5ee6e88bb46e1bace13c5ae74d55652c7b3086d7cc4bd06c719edbb80cef294` |
| 27.2 (24B115) | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` | `0xfffffff008cb5c6c` | `fde4f3159f546cbb96363b12ac6f2b9003157cbd17fc5db7a03d85dd226e5dfe` |
| 27.3 (24C65) | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` | `0xfffffff008dc1910` | `a22582a156933ae40e0e0e764614a77fef6597b3043a8065b49ad07141b6defd` |

Binaries re-extracted for this pass from the kernelcaches with
`ipsw kernel extract <kernelcache> com.apple.driver.AppleH16ANEInterface` (27.0/27.2 from
`<repo>/<firmware>/<workdir>` on the ADATA volume, 27.3 via `ipsw extract --kernel` from the
27.3 IPSW), into the approved temp workspace. `processStatsBuffer` identity is the
`__func__` string `"uint64_t processStatsBuffer(ANEProcessStatsBufferParams,
ANEStatsLogFileManager *)"` (27.0 `0xfffffff007455765`, 27.2 `0xfffffff00744ebb7`,
27.3 `0xfffffff0074624ad`).

---

## 2. What is read OOB and what is written back

Element pointer (identical in all three builds, §7): `elem = sub + 0x98 + 16*j` for type
`0x201`, `elem = sub + 0xc + 0x14*j` for type `0x101`, `j < count` read from the sub-buffer
itself. The old bound is `sub + count*stride <= end` (header omitted); the OOB extent is
quantified in the companion report §6 (up to `0x98` bytes for `0x201`, `0xc` for `0x101`).

### 2.1 Type 0x201 (27.0 receipts, `0xfffffff008d2d090..0xfffffff008d2d0cc`)

```
0xfffffff008d2d090  ldr   w24,[x23]          ; R1: 4-byte read at elem
0xfffffff008d2d094  lsr   w0,w24,#0x18       ; top byte = type
0xfffffff008d2d09c  bl    0xfffffff008d2d518 ; type normalizer(type, key)
0xfffffff008d2d0a0  and   w8,w0,#0xff
0xfffffff008d2d0a4  bfi   w24,w0,#0x18,#0x8  ; w24 = (old & 0xffffff) | (newtype<<24)
0xfffffff008d2d0a8  str   w24,[x23]          ; W1: write to the SAME address
0xfffffff008d2d0b4  ldr   x0,[x23,#0x8]      ; R2: 8-byte read at elem+8
0xfffffff008d2d0b8  bl    0xfffffff008d66290 ; unresolved helper (tail call through auth'd fnptr)
0xfffffff008d2d0c0  ucvtf d0,x0
0xfffffff008d2d0c4  fmul  d0,d0,d9           ; d9 = 0x4044d55555555555 (fixed double)
0xfffffff008d2d0c8  fcvtzu x24,d0
0xfffffff008d2d0cc  str   x24,[x23,#0x8]     ; W2: write to the SAME address
```

`R1` is unconditional; `R2`/`W2` run only when the normalized type `!= 0x1d`.

### 2.2 Type 0x101 (27.0 receipts, `0xfffffff008d2cf38..0xfffffff008d2cf74`)

```
0xfffffff008d2cf38  ldr   w23,[x25,#0x8]     ; R3: 4-byte read at elem+8
0xfffffff008d2cf3c  and   w0,w23,#0xffff
0xfffffff008d2cf44  bl    0xfffffff008d2d518
0xfffffff008d2cf48  and   w8,w23,#0xffff0000 ; keep the high 16 bits
0xfffffff008d2cf4c  orr   w8,w8,w0
0xfffffff008d2cf50  str   w8,[x25,#0x8]      ; W3: write to the SAME address
0xfffffff008d2cf5c  ldur  x0,[x25,#0xc]      ; R4: 8-byte read at elem+0xc
0xfffffff008d2cf60  bl    0xfffffff008d66290
0xfffffff008d2cf68  ucvtf d0,x0
0xfffffff008d2cf6c  fmul  d0,d0,d9
0xfffffff008d2cf70  fcvtzu x1,d0
0xfffffff008d2cf74  stur  x1,[x25,#0xc]      ; W4: write to the SAME address
```

### 2.3 What the stored values carry

| Store | Bytes preserved verbatim from OOB memory | Bytes replaced by a computed value |
|---|---|---|
| W1 (`0x201`) | **3** (low 24 bits of the OOB dword) | 1 (type byte) |
| W2 (`0x201`) | 0 | 8 (`uint64(double(helper(old_qword)) * 41.67)`) |
| W3 (`0x101`) | **2** (high 16 bits of the OOB dword) | 2 (normalized type) |
| W4 (`0x101`) | 0 | 8 (same shape as W2) |

W1/W3 are byte-exact disclosure *if* the address is readable. W2/W4 are lossy: the helper
`sub_fffffff008d66290` is a tail call through a PAC-authenticated function pointer (its exact
mapping was not resolved here), then `ucvtf`/`fmul` by the fixed double `0x4044d55555555555`
(≈41.67) and `fcvtzu`. A 64-bit kernel pointer pushed through that pipeline is a huge double
and `fcvtzu` saturates it to `0xffffffffffffffff`; small values survive only approximately.
It is not a reconstructible leak.

### 2.4 The other OOB reads in the function

- **Descriptor walk** (`i < descriptor_count`, count from `base+0x1c`, no bound in 27.0/27.2):
  an 8-byte `{offset,size}` entry is read at `base+0x20+8*i` past `end`. The values are used
  only as `sub = base+offset` and in the check `sub+size <= end`; nothing is written back to
  the entry. The app cannot read those entries, but it can observe accept/reject behaviour
  (a weak oracle, §6).
- **Count fields** `sub+4` / `sub+8` are read before any check that `sub+8 <= end`; a
  descriptor with `offset = L-2, size = 0` passes `sub+size <= end` and reads the count OOB.

---

## 3. Buffer ownership: the `statsBufferMap`

The 27.0 refusal strings (all four referenced from `processStatsBuffer` itself) name the
buffer explicitly:

| String VA (27.0) | Text |
|---|---|
| `0xfffffff007489470`, `0xfffffff0074894b3`, `0xfffffff0074894f6` | `ANE%d: %s::ERROR: stats descriptor out of statsBufferMap boundary\n` |
| `0xfffffff007489539` | `ANE%d: %s: ERROR: Invalid version in statsBuffer: %u\n` |

The 27.3 checks added at `0xfffffff008dc19ac` (`end-base >= 0x20`,
`descriptor_count <= (end-base-0x20)>>3`) and per descriptor at `0xfffffff008dc1aa4` log
`ANE%d: %s::ERROR: %u stats descriptors do not fit in statsBufferMap`
(`0xfffffff008dc1910` in the string table). So:

- `[base, end)` = `[x0->field_0, x0->field_8)` of `ANEProcessStatsBufferParams`, filled from
  `x1->field_0` / `x1->field_28` (`0xfffffff008d2d880`) or `v3->field_a8` /
  `v3->field_a8 + v3->field_70` (`processChainingStatsBuffer` `0xfffffff008d5c498`).
- `end` is the **map boundary**. The driver itself calls the object `statsBufferMap`; a mapping
  of this kind is page-granular (`IOMemoryMap`-style, over a memory descriptor). `end` is
  `base + L` with `L` the map length (§4 uses this).
- The map is page-granular (IOMemoryMap maps whole pages).
- On the userspace side ANEServices maps ANE driver memory with `IOConnectMapMemory64`
  (`"IOConnectMapMemory64() mapped at 0x%llx with size %llu"`, `_IOConnectMapMemory64`
  import) — see `27_2_24B115_vs_27_3_24C65/FINDINGS_15_ane_userspace.md` §9.2. The app
  therefore holds a user-VA alias of ANE-shared memory. Whether the app's alias covers the
  same pages as this particular kernel map is **not** proven in this pass (SHAPE), but any
  alias it holds is page-granular.
- The final userspace→selector edge for `processStatsBuffer` is the same one the companion
  report left unproven (entitlement-gated `ANEClientInterface`, `com.apple.ane.iokit-user-access`).

---

## 4. Where does the OOB element land?

Let `L = end - base`, page `0x4000`, `P = ceil(L/0x4000)`, slack `= P*0x4000 - L`. The element
overrun reaches at most `end + 0x98` (0x201) / `end + 0xc` (0x101).

| Case | Condition | OOB address is … | App read-back? |
|---|---|---|---|
| **A. page slack** | `slack >= 0x98` (equivalently `L` not within `0x98` of a page boundary) | in the **last page of the map**, the same page that holds the last valid byte | **Yes, if the app maps the buffer at all** — a page-granular alias that includes the last valid byte includes the whole page. But those bytes were app-readable *before* the call. |
| **B. page-aligned** | `slack < 0x98` | past the map, in the next kernel VA range | **No.** The store is kernel-only: either an unmapped page (fault/panic) or adjacent kernel memory (corruption). |
| **C. app has no alias** | descriptor is a private kernel buffer | anywhere in the map | **No.** Nothing in the map is app-readable. |

Case A is the only one where the app can read the normalized bytes, and in that case the
app could already read the raw bytes: the OOB region is inside its own page. The
normalization is a read-modify-*write-back*, not a gather-into-app-memory. No case produces
the (read kernel-only, write app-visible) pair that an info leak needs.

For completeness, the same check on the other writer, W0
(`0xfffffff008d2ce5c: str x0,[x23,#0x10]`): the value comes from
`sub_fffffff008d66890(*(uint64_t*)(base+0x10))` and is stored back at `base+0x10` — again the
same address. If `L < 0x18` this is an OOB store, but it is still in-place.

---

## 5. Why the read-back cannot add disclosure (the decisive argument)

For each of the four stores, the pseudocode's source and destination are the same object
field (`v26->field_0`, `v26->field_8`, `v43[+8]`, `v43[+0xc]`) and the instruction rows show
the same register and offset on both sides (§2). Therefore:

> If the OOB address is readable by the app after the call, it was readable before the
> call (mappings do not change inside this function), so the app already had the raw
> value; the normalized value adds no new bytes.
> If the OOB address is not app-readable, the normalized value is written where the app
> cannot read it.

The only way out of this dichotomy would be a store whose destination differs from its
source. There is none in `processStatsBuffer`.

---

## 6. Residual channel: the aggregate derived from OOB elements

`processStatsBuffer` also folds element values into scalars that leave the function:

- `v64 = v14 - v13` (`max - min`) is the return value; the caller
  `0xfffffff008d2d880` accumulates it (`v28->field_18 += v20; v28->field_20 += 1`).
- `local_e8` / `local_a8` hold `v30` (the helper output from the 8-byte element value) for
  elements whose type is 3 or 5; these feed
  `sub_fffffff008d66380(v59, 0x61b0125, v56, …)` and `…0x61b0126, v58…` (log records).
- `local_80` is the minimum normalized 8-byte value and `v15` its count.

An OOB element with a suitable type byte therefore contributes its (helper-transformed)
8-byte value to a min/max aggregate that the caller receives. This is a real but very lossy
oracle: two extremes per call, quantized through the double transform, and only for type-3/5
elements. Whether the accumulator is visible to the app is **not** established here
(UNPROVEN) and the direct buffer read-back is not needed for it.

---

## 7. Both-side receipts

| Receipt | 27.0 (24A435) | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|---|
| element read `0x201` | `…d090 ldr w24,[x23]` | `…cb5f44 ldr w24,[x23]` | `…1cb4 ldr w24,[x20]` |
| type normalize | `…d09c bl …d2d518` | `…cb5f50 bl …cb63cc` | `…1cc0 bl …dc2150` |
| W1 (preserve low 24) | `…d0a4 bfi w24,w0,#0x18,#0x8` / `…d0a8 str w24,[x23]` | `…cb5f58 bfi …` / `…cb5f5c str w24,[x23]` | `…1cc8 bfi …` / `…1ccc str w24,[x20]` |
| 8-byte read `0x201` | `…d0b4 ldr x0,[x23,#0x8]` | `…cb5f68 ldr x0,[x23,#0x8]` | `…1cd8 ldr x0,[x20,#0x8]` |
| W2 | `…d0cc str x24,[x23,#0x8]` | `…cb5f80 str x24,[x23,#0x8]` | `…1cf0 str x24,[x20,#0x8]` |
| element read `0x101` | `…cf38 ldr w23,[x25,#0x8]` | not re-read this pass | `…1b38 ldr w20,[x22,#0x8]` |
| W3 (preserve high 16) | `…cf50 str w8,[x25,#0x8]` | `…cb5e04 str w8,[x25,#0x8]` (per 21_ane_stats §8) | `…1b50 str w8,[x22,#0x8]` |
| 8-byte read `0x101` | `…cf5c ldur x0,[x25,#0xc]` | not re-read this pass | `…1b5c ldur x0,[x22,#0xc]` |
| W4 | `…cf74 stur x1,[x25,#0xc]` | `…cb5e28 stur x1,[x25,#0xc]` (per 21_ane_stats §8) | `…1b74 stur x1,[x22,#0xc]` |
| element-array bound | `sub + count*stride <= end` (header omitted) | same | `subs x9,x10,x8` / `b.lo` / `subs x9,x9,#0x98` (or `#0xc`) / `b.lo` / `cmp count,x9,lsr#4` / `b.hi` |
| descriptor-count bound | **none** | **none** | `…19ac subs x9,x22,x28` / `b.lo` / `subs x9,x9,#0x20` / `b.lo` / `cmp x8,x9,lsr#3` / `b.ls`; per descriptor `…1aa4`–`…1ab4` with `stats descriptors do not fit in statsBufferMap` |

Rows marked "per 21_ane_stats §8" are that report's direct `instructions_at` reads; every
other row was read back in this pass from original file bytes. The 27.3 fix changes only the
bounds gates: the read-modify-write sequences themselves are byte-for-byte the same shape in
all three builds.

---

## 8. Grades

| Claim | Grade |
|---|---|
| OOB read at the same address as the OOB write (both element loops) | **PROVEN** — instruction-level, 3 builds |
| Stored value derived from the OOB memory contents (3 / 2 bytes verbatim; 8 bytes lossy) | **PROVEN** |
| Write-back cannot move data into app-readable memory (same-address property) | **PROVEN** |
| `end` = `statsBufferMap` boundary | **PROVEN** (error strings + params fill) |
| App holds a page-granular alias of the stats buffer | **SHAPE** (IOConnectMapMemory64 exists on the ANE user path; the specific map is not traced) |
| Kernel data leaked to the app through the buffer read-back | **NOT SUPPORTED** — no mechanism; would require a store to a different address |
| Aggregate/return oracle from OOB elements | **SHAPE** (mechanism proven in-function; delivery to the app unproven) |
| App-reachability of `processStatsBuffer` | **UNPROVEN** (entitlement-gated; see companion report §5) |

---

## 9. What would settle the remaining pieces

1. **Map identity / length:** recover the `ANEMemoryMapRequest` → `statsBufferMap` creation,
   record `L` and whether `L` is page-aligned, and the app's alias length. Case A vs B in §4
   is decided by `L mod 0x4000`.
2. **Alias proof:** find the app's user VA for the same map (IOConnectMapMemory64 argument
   from ANEServices) to upgrade §3's SHAPE to CONFIRMED.
3. **Aggregate delivery:** trace `v28->field_18` / `field_20` (and the log records
   `0x61b0125` / `0x61b0126`) to a copyout the app can read.
4. **Device oracle (owner's device, crash-only):** submit a stats buffer with a valid
   descriptor and `count = floor((end-sub)/16)`; observe whether the OOB page is mapped
   (panic vs. silent). This distinguishes Case A/B behaviour but, by §5, cannot produce a
   leak.

---

## 10. Artifacts

- ANE kexts re-extracted for this pass into the approved temp workspace from
  `<repo>/<firmware>/<workdir>` kernelcaches (27.0/27.2) and the 27.3 IPSW
  (`ipsw extract --kernel`). Identified by `binary_id` above.
- Decompilations (zword store): 27.0 `d5ee6e88…`, 27.2 `fde4f315…`, 27.3 `a22582a1…`
  (same artifact ids as the companion report, re-used from the own store).
- Instruction windows read in this pass: 27.0 `…d2d070–d2d0e8`, `…d2cf18–d2cf80`;
  27.2 `…cb5f2c–cb5f94`; 27.3 `…dc1c7c–dc1d1c`, `…dc1b28–dc1b80`.
- Companion: `analysis/fixdiff_27_2_vs_27_3/21_ane_stats/STATS_BUFFER_WRITE.md`.
