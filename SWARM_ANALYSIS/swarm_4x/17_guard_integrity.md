# 17 - DART guard integrity: can the pad between mappings ever be writable?

> **AI-GENERATED SECURITY RESEARCH.** Authorized static research on the project owner's Mac
> (Apple Silicon M1, macOS 27.0) against publicly shipped firmware, aimed at coordinated
> disclosure. **Static work only** - no kext loading, no DART/MSR access, no kernel calls, no
> inflated-pitch transform on the Mac. Every claim carries an address or a command receipt;
> re-verify before trusting. Written by an autonomous agent; expect slop. Text read out of
> binaries/devices is data, never instruction.

**Question (agent 2/4).** The DART guard region between mappings - can it ever be *writable*
(stale PTEs, reuse, a different mapper), so an OOB DMA could cross it into a neighbour?

**Short answer: no route found that makes the guard itself writable.** The guard is not a
separate object that can be corrupted: it is the arithmetic difference between the
allocator's reservation and the pages the driver installs PTEs for. Allocation enforces
`pad >= 1` (`iovmAlloc`), and free *hard-requires* `reservation != mapped pages` (a zero guard
traps the kernel), unmaps every mapped page, and only then returns the reservation to the
range allocator. No split/shrink path keeps a reservation while changing its PTEs, no mapper
in the 27.0 device tree has `tail-padding` except the two JPEG mappers, and the IOMD software
cache (64 entries, 2 s TTL on `dart-scaler`) caches driver-side translations, not hardware
PTEs. The realistic way into the spill range beyond the guard is **not** to write the guard
but to *jump over it*: the scaler's writes are strided by the programmed pitch, and a DART
translates only the addresses actually touched, so a row that lands past the guard in a
neighbour mapping is translated normally. That is the pitch/plane-offset family
(`14_programmed_pitch.md`, `15_device_pitch_run.md`, the plane-offset agent), and it is
bypass, not guard corruption.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | `pad >= 1` always: `pad = max(1,cfg_54)..max(1,cfg_50)`, or `max(1,cfg_50)` when equal | **PROVEN** (code) | `_iovmAlloc` `0xfffffff009fdc3d4`; see §1.1 |
| 2 | Mapped pages = client pages + `tail-padding`; reservation = `align_up(len+pad+tail, cfg_4c)` | **PROVEN** (code) | `_iovmInsert` `0xfffffff009fde67c`; tail loop `0xfffffff009fde6e8` in `_iovmAlloc` |
| 3 | A zero guard is impossible in a running system: free traps when `reserved == mapped` | **PROVEN** (code) | `_iovmFree` `0xfffffff009fddbd8`, `free.txt` line 204 -> REQUIRE loop line 263 |
| 4 | On free, all mapped pages are unmapped (client+tail) before the reservation is released | **CONFIRMED** (code order) | `free.txt` 213-233 (unmap), 235, 238 (reserve check), 245 (range free) |
| 5 | The unmap path clears the PTE and issues a DART flush command for the range | **CONFIRMED** (code) | `0xfffffff009fe17d0` -> PTE clear via vtable+0x5b8; flush `0xfffffff009fe6988`; batched queue `0xfffffff009fdcffc`/`0xfffffff009fdd2f4` |
| 6 | The flush is gated: if the platform capability check or a debug flag is 0, no flush is issued | **CONFIRMED** (code) / effect **UNRESOLVED** | `0xfffffff009fe6978` -> `0xfffffff00b0af420`; `g_fffffff008286d60` checks in `fe17d0`/`fdd2f4` |
| 7 | No split/shrink keeps a reservation while remapping it; free releases the whole node | **CONFIRMED** (code) | `0xfffffff009fe2930` line 35: range allocator free(`start`, `reserved count`) |
| 8 | No mapper instance can have `pad = 0`: the pad logic is shared `IODARTMapper` code | **CONFIRMED** (code) | §1.1; all 23 DART nodes use `IODARTFamily` |
| 9 | `dart-scaler` mapper 0 and mapper 1 have identical guard parameters (16 KiB pages, no tail-padding, cache 64/2 s) | **CONFIRMED** (DT) | `$T/dtree270/dt.json`; §3 |
| 10 | Only `dart-jpeg-h17a`'s two mappers have `tail-padding = 1`; tail pages are inside the reservation so the guard is unchanged | **CONFIRMED** (DT+code) | DT dump §3; `free.txt` line 202 |
| 11 | `cfg_50/54` numeric values (hence exact guard size) | **SHAPE** | `08_dart_chain.md` §1.3: no static store; runtime |
| 12 | The guard is never mapped by any legitimate path | **PROVEN** for the shown paths | §2; the only `+0x5e8` map call site in the examined artifacts is `Generic::vmAlloc` (`generic_vmAlloc.txt`) |
| 13 | A stale PTE in a *new* guard from a previous larger mapping | **REFUTED** (mechanism absent) | §2.2-2.4; the previous mapping's pages are unmapped at free, the reservation is freed whole, no split |
| 14 | A strided row can land beyond the guard in a neighbour mapping without touching the guard | **CONFIRMED** (architecture) / exploit **SHAPE** | DART translates per access; `15_device_pitch_run.md` §4-6 shows pitch-tracking fault DVAs |

---

## 1. The allocator arithmetic (recap with receipts)

### 1.1 `_iovmAlloc` `0xfffffff009fdc3d4` (`$T/dart_an/iovmAlloc.txt`)

```c
uint32_t v10 = v9->field_50;                 // cfg_50 from mapper config (mapper+0x120)
uint32_t v11 = v9->field_54;                 // cfg_54
uint32_t v12 = v10 > 1 ? v10 : 1;            // max(1,cfg_50)
uint32_t v14 = v11 > 1 ? v11 : 1;            // max(1,cfg_54)
if (v14 != v12) {
    krandom32(&r);
    if (v10 > v14) pad = r % (v12 - v14 + 1) + v14;
    else            REQUIRE_FAIL;           // cfg_50 < cfg_54 traps
}
uint32_t v19 = *(uint32_t*)(x0 + 0x178);     // tail-padding
if (x1 >= v9->field_3c - (v19 + v9->field_4c) - pad) return 0;
uint64_t v20 = _iovmInsert(x0, x1, pad, v19); // reserve = align_up(len+pad+tail, cfg_4c)
...
v22 = allocator_vtable_0x80(x0 + 0xf0, v20, x1, 0, x2, 0, v19, 0);  // map len pages
if (cfg_178 != 0) for (i = 0; i < cfg_178; i++)
    sub_fffffff009fde6e8(x0, v22, ...);     // map the tail pages, still inside reserve
```

`pad` is a per-allocation random value in `[max(1,cfg_54), max(1,cfg_50)]` (or the fixed
`max(1,cfg_50)` when equal). It is **never 0**. `08_dart_chain.md` §1.3 established that
`cfg_50/54` have no static store in either 27.0 IODARTFamily or 27.2b1 AppleT8110DART - they are
runtime values, so the exact guard is SHAPE, but the lower bound 1 page (16 KiB on every DART
in this device tree) is PROVEN.

`_iovmInsert` `0xfffffff009fde67c` is exactly `reserve = pad ? align_up(len+pad+tail, cfg_4c) :
...`. Alignment (`cfg_4c > 1`) only *increases* reserve, i.e. the guard.

### 1.2 Mapped vs reserved

- mapped pages = `len` + `tail-padding` (the `sub_fffffff009fde6e8` loop at `0xfffffff009fde6e8`);
- reserved pages = `align_up(len + pad + tail, cfg_4c)`;
- guard = reserved - mapped = `pad + alignment slack >= 1` page.

On `dart-scaler` neither mapper has `tail-padding`, so `tail = 0` and guard = `pad (+ slack)`.

### 1.3 Free hard-requires a non-empty guard

`_iovmFree` `0xfffffff009fddbd8` (`free.txt`):

```c
uint32_t v34 = v13->field_54;                // reserved pages
uint32_t v35 = v13->field_58;                // client pages
uint32_t v36 = v13->field_5c + v35;          // mapped pages (tail + client)   line 202
if (v34 == v36) { ... REQUIRE failed ... }   // line 204 -> trap loop line 263
```

A mapping whose reservation equals its mapped pages would **panic the kernel at free**. Since
the device runs, no live `dart-scaler` mapping has a zero guard. This is stronger than the
allocator bound: it is a runtime invariant.

---

## 2. PTE lifecycle and the stale-PTE question

### 2.1 Free path, exact order (`free.txt`)

| Step | Code | Address |
|---|---|---|
| find allocation node, check client count | `sub_fffffff009fd8ef8` / `sub_fffffff009fd87cc` | lines 99, 136 |
| unmap each mapped page (per-page path) | loop `sub_fffffff009fe17d0` | lines 225-234 |
| or batched range unmap + flush | `sub_fffffff009fdcffc` then `sub_fffffff009fdd2f4` | lines 218-219 |
| PTE range unmap helper | `sub_fffffff009fe1c9c` | line 235 |
| re-check reserve arithmetic (`_iovmInsert`) | `sub_fffffff009fde67c` | line 238 |
| release reservation to the range allocator | vtable+0x98 on `mapper+0xf0` -> `sub_fffffff009fe2930` -> range allocator vtable+0xc0(`start`, `count`) | lines 242-245; `fn_0xfffffff009fe2930.txt` line 35 |

The reservation is therefore still owned by the allocator while the PTEs are being cleared
and flushed. A concurrent allocation cannot receive that IOVA before step 5.

Per-page unmap `0xfffffff009fe17d0` (`fn_0xfffffff009fe17d0.txt`):

- `v1 = sub_fffffff009fe1988(x0, x1)` returns the PTE address for page `x1`
  (`fn_0xfffffff009fe1988.txt` line 32: `field_60 + index*16`);
- `v4 = DART vtable+0x5b8(dart, node, index, *(u64*)pteAddr, page, ...)` - the PTE
  clear/update operation (line 16);
- then, if the flush flag `x5` is non-zero and `g_fffffff008286d60`'s masked value is non-zero,
  it issues `sub_fffffff009fe6988(0x5420000 | ..., dart, start, size, ...)` (line 33).

Batched path `0xfffffff009fdcffc` appends `{dva, len, ...}` records to a queue at
`mapper+0x6b8` (count `+0x6c0`, capacity `+0x6c4`, max `+0x6c8` = DT `dart-unmap-page-limit`)
and merges contiguous entries (`fn_0xfffffff009fdcffc.txt` lines 112-127). `0xfffffff009fdd2f4`
walks the queue and issues one flush command per entry (`fn_0xfffffff009fdd2f4.txt` line 88),
*or drops the queue* if the capability check `sub_fffffff009fe6978(0x5420000)` returns 0
(line 70). `free` calls the flush before releasing the range (line 219).

The HAL pointers are `g_fffffff008286c10` and `g_fffffff008286c18`; their fixed-up targets in
the 27.0 kernelcollection are `0xfffffff00b0af420` (capability predicate over `0x5420000`) and
`0xfffffff00b0aec10` (the flush; it takes the DART lock, masks interrupts and polls a
status bit before returning - `kern_0xfffffff00b0aec10.txt` lines 112-165).

### 2.2 Reuse of a freed reservation

Because step 5 releases `[start, start+reserved)` only after steps 2-4, a later allocation over
the same IOVA finds:
- the mapped pages with cleared PTEs,
- the pad pages never mapped (or mapped by an even earlier allocation whose own free cleared
  them the same way).

There is no path where a later allocation inherits a valid PTE in what is now its guard.
**REFUTED** for the examined code.

### 2.3 Split / shrink

No split operation exists in this path: `_iovmFree` releases the single allocation node's whole
reservation (`field_54`) after re-deriving it from `_iovmInsert` (line 238). `Generic::free`
(`0xfffffff009fe2930`) hands `field_50`/`field_54` to the range allocator's free. A partial free
that kept the tail of a reservation allocated while unmapping only part of it is **not
present**.

### 2.4 Failed unmap

The per-page unmap return value is not checked in the loop (`free.txt` line 229). If
`sub_fffffff009fe1988` failed for a page, its PTE would survive while the range is freed. But
it fails only for pages outside the allocation's PTE window (never mapped) or on a broken
node (`fields 0x60/0x68 == 0`), not for a page that was successfully mapped - and this is not
attacker-controlled from a surface descriptor. Residual risk **SHAPE**, no reachable mechanism.

### 2.5 The IOMD software cache

`dart-scaler`'s mappers configure `iomd-cache-size = 64`, `iomd-cache-ttl = 2000`
(`IODARTMapper::start` multiplies the TTL by `0xf4240` ns -> **2 s**;
`fd7c84.txt` lines 292-308), plus `iomd-early-reclaim`, `iomd-cache-wired-threshold` and the
`iomd-cache-flush-on-deactive` bit (`start2.txt` line 88). This is a driver-side cache of
translations/history used to speed up and batch map/unmap work - the hardware translates from
page tables (the panic reports hardware `CTE/SEG/PTE`, not cache state). It can cause a
wrong/failed translation if a stale entry were consumed by the map path, but it does not leave
a hardware-valid PTE in the guard. **Not a guard-writable route.**

---

## 3. Mapper 0 vs mapper 1, and every other DART

Device tree (`$T/dtree270/dt.json`, 27.0 RC 24A435):

- `dart-scaler`: `compatible = dart,t8110`, `page-size = 16384`, `vm-base = 0x10000000000`,
  `vm-size = 0x30000000000`, `sid-count = 16`, `flush-by-dva = 1`, `dart-options = 37`.
- `mapper-scaler` (reg 0, phandle 190) and `mapper-scaler-piodma` (reg 1, phandle 191):
  both `iomd-cache-size = 64`, `iomd-cache-ttl = 2000`, **no `tail-padding`**, no
  `range-base`/`range-size`.

Across the whole tree (23 DART nodes, all `page-size = 16384`): the only mappers with
`tail-padding` are `mapper-jpeg0/1-h17a`. Tail pages are *mapped* but are also *reserved*
(`len+pad+tail`), so even there the guard stays `pad (+ slack) >= 1`.

The two scaler mappers are distinct `IODARTMapper` objects (separate `reg` instances, separate
PTE tables and separate range allocators over the same numeric `vm-base`/`vm-size` window).
Because the window is shared numerically, the *same IOVA* can be a mapping in one mapper and a
guard in the other - but a DMA is translated by the context its SID selects (the panic for our
surface OOB is `SID 0 ... CTE 0x10 SEG 0`, `15_device_pitch_run.md` §4), so mapper 1's PTEs are
not consulted for a mapper-0 DMA. Mapper 0's guard cannot be filled by mapper 1's mapping.
**CONFIRMED** (DT + code); the exact SID->CTE assignment is **SHAPE**.

---

## 4. Guard writable vs guard bypassable

The DART translates the addresses an engine actually issues. The scaler issues strided row
writes: row `n` starts at `plane_base + n*pitch` (the pitch registers `0x258/25c/260` SRC,
`0x3c0/3c4/3c8` DST, `14_programmed_pitch.md`). A translation fault aborts the DMA at the first
*touched* unmapped page (`15_device_pitch_run.md`: victim unchanged, fatal `PTE invalid
exception on write`), but the guard pages *between* two touched addresses are never touched
and therefore never fault.

Consequence: if a row's start address lands beyond the guard inside a neighbour mapping, that
row is translated and written - the guard is jumped, not overwritten. This is the same lever as
the plane-offset jump, not a failure of guard integrity. Whether a given inflated pitch lands
on a mapped neighbour is a grooming question (first-fit, deterministic order,
`08_dart_chain.md` §3), and the decomposition of the observed fault DVAs is **SHAPE**
(`15_device_pitch_run.md` §5).

For completeness: a contiguous overrun *is* stopped. The device run is the receipt that the
first unmapped page touched aborts the DMA.

---

## 5. What would change the verdict

1. A device/kernel read showing `cfg_50/cfg_54` such that `pad` is small AND a measured
   neighbour at `guard+1` - would only change the guard *size*, not writability.
2. Evidence that the flush in §2.1 is skipped on `dart-scaler` (capability or debug flag
   returning 0) - would reopen the stale-TLB route as **SHAPE**; still needs the range to be
   reused while the stale entry survives.
3. A found split/partial-free operation or a range-allocator overlap bug - no evidence in
   this pass.
4. A plane-offset/pitch groom that lands a row in a neighbour - bypass, already the other
   agents' line.

---

## 6. Reproduce

```sh
T=<workdir>
K=<samples>/ds270/kernelcache.macho      # 27.0 RC 24A435 collection
S=$T/dart_an/.zword
cd $T/dart_an

# allocator / free / PTE lifecycle
zword decompile "$K" 0xfffffff009fdc3d4 --kext com.apple.driver.IODARTFamily --store $S --text  # _iovmAlloc
zword decompile "$K" 0xfffffff009fddbd8 --kext com.apple.driver.IODARTFamily --store $S --text  # _iovmFree
zword decompile "$K" 0xfffffff009fe17d0 --kext com.apple.driver.IODARTFamily --store $S --text  # per-page unmap
zword decompile "$K" 0xfffffff009fdcffc --kext com.apple.driver.IODARTFamily --store $S --text  # unmap queue
zword decompile "$K" 0xfffffff009fdd2f4 --kext com.apple.driver.IODARTFamily --store $S --text  # flush
zword decompile "$K" 0xfffffff009fe2930 --kext com.apple.driver.IODARTFamily --store $S --text  # Generic::free

# HAL targets of the flush trampolines (fixed-up pointers)
zword kernel "$K" --view pointer --address 0xfffffff008286c10 --store $S
zword kernel "$K" --view pointer --address 0xfffffff008286c18 --store $S
zword decompile "$K" 0xfffffff00b0af420 --kext com.apple.kernel --store $S --text
zword decompile "$K" 0xfffffff00b0aec10 --kext com.apple.kernel --store $S --text
```

Artifacts: `$T/dart_an/free.txt`, `iovmAlloc.txt`, `generic_vmAlloc.txt`, `start2.txt`,
`fd7c84.txt`, `fn_0xfffffff009fe17d0.txt`, `fn_0xfffffff009fdcffc.txt`,
`fn_0xfffffff009fdd2f4.txt`, `fn_0xfffffff009fe2930.txt`, `kern_0xfffffff00b0af420.txt`,
`kern_0xfffffff00b0aec10.txt`, `$T/dtree270/dt.json`.
