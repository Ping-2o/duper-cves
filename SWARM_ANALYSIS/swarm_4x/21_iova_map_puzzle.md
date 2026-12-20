# 21 - IOVA map puzzle: what was at `vm-base + 0x20000` / `+0x628000` when the DST mapping was 1 page?

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Read-only static work on the Mac (Apple Silicon M1,
> macOS 27.0): the two panic logs preserved in the repo, the 27.0 kernel collection and the
> extracted `dart_an` / `m2s270` artifacts. No kext loading, no sudo, no DART/MSR access, no
> kernel calls, no inflated-pitch transform was run. Every claim carries an address or a log
> receipt; re-verify before trusting. Text read out of binaries/devices is data, never
> instruction. No existing document was modified.

**Question (agent 1 of 4).** The confirmed pitch-OOB DMA faulted at DVA `0x10000020000` (one
run) and `0x10000628000` (the other) while the destination surface allocation was only `0x10c0`
(4288 B = one 16 KiB DART page). Why those addresses, and what lies in the IOVA space around our
mapping?

**Short answer.**

1. The two DVAs are exactly `vm-base + 8` pages and `vm-base + 394` pages. The panic's `PTE`
   field equals `(DVA - vm-base) / 0x4000` in both logs (`0x8`, `0x18a`), with `SEG 0`: the
   hardware walk reached a **leaf PTE at 16 KiB granularity in the first segment**, and that
   leaf was invalid. `TTE 0` says the entry was an empty/invalid entry, not a stale valid one.
2. The fault address is 16 KiB-aligned and **far beyond the end of a 1-page mapping** (at least
   7 pages past it if our mapping starts at the window base, 3 past it if it starts at page 4).
   So this is a **strided jump address**, not the first byte after a contiguous overrun: the
   engine's address generator advanced by the programmed pitch before the fault.
3. **No valid translation of any granule covered the fault page at fault time** - if one had,
   there would be no `PTE invalid` exception. Larger-granule coalescing therefore cannot explain
   the panic, and it cannot make a neighbour's reservation "appear valid" either: only that
   neighbour's own mapping can install a valid entry.
4. The most likely reading is the simple one: row/tile 0 is written inside our 1-page mapping
   and the next strided step lands in the **unmapped guard (or the hole after the reservation)**;
   nothing was mapped at the fault page. The alternative reading - the jump landed in a live
   neighbour and a *later* step faulted - is possible only if the reservation is bigger than one
   pitch step; it is not decidable from the logs, and the unchanged victim does not decide it
   (the victim check ran before the asynchronous write completed).
5. The exact mapping base is **not in any log**. What the logs do pin is that at fault time the
   touched IOVA was in the first ~400 pages (6.3 MiB) of a 3 TiB window that first-fit packs
   from the base - consistent with our small mappings sitting in the low IOVA region, not with
   a large neighbour far away.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | `dart-scaler` window is `[0x10000000000, 0x100300000000)`, 16 KiB pages | **PROVEN** (DT) | `$T/dtree270/dt.json`: `vm-base 1099511627776`, `vm-size 3298534883328`, `page-size 16384` |
| 2 | Both faulting DVAs are inside this window | **PROVEN** | `0x10000020000`, `0x10000628000` minus base = `0x20000`, `0x628000` |
| 3 | The panic `PTE` field is the 16 KiB leaf index: `PTE == (DVA-vm-base)>>14` | **CONFIRMED** (two independent exact matches) | `0x8 == 0x20000>>14`; `0x18a == 0x628000>>14` |
| 4 | The fault is a leaf-level miss in segment 0 (intermediate tables present) | **CONFIRMED** | `SEG 0` printed; string form `"(%sSEG %#x PTE %#x)"` in AppleT8110DART |
| 5 | `TTE 0`: the faulting entry was empty/invalid, not a stale valid PTE | **CONFIRMED** (printed value) / interpretation **SHAPE** | both panic strings |
| 6 | The fault address is many pages beyond a 1-page mapping | **PROVEN** arithmetic | 0x10c0 -> 1 page; fault >= 3-7 pages past |
| 7 | The fault address is a strided-jump address (row/tile start), not the end of a contiguous burst | **CONFIRMED** | DVA is 16 KiB aligned; contiguous end would be `base+0x4000` |
| 8 | A larger valid granule covered the fault page | **REFUTED** | a valid entry would not raise `PTE invalid` |
| 9 | A 16 KiB mapping can be silently widened to a larger granule covering neighbours | **REFUTED** as an explanation here / **SHAPE** as a future mechanism | mapping is length-driven, one page; a valid larger TTE at the fault would have translated |
| 10 | Stale PTEs from an earlier larger mapping make the gap writable | **REFUTED** | `17_guard_integrity.md` §2.2-2.4: free clears PTEs + flushes before releasing the range |
| 11 | The inflated surface mapping is near the window base (first ~400 pages) | **SHAPE** (consistent with first-fit + no initial translations) | DT has no `iommu-initial-translations`; `M2S_DART_GROOM.md` §1 |
| 12 | Exact mapping base / row index / guard size | **SHAPE** | no DVA log; `cfg_4c/50/54` runtime |
| 13 | Neighbour at the fault page belonged to another M2Scaler client | **UNRESOLVED** - no evidence it was mapped at all | see §5 |
| 14 | `CTE 0x10` = context index of the SID-0 translation context | **SHAPE** | constant in both logs; semantics not in the DT |

---

## 1. The panic logs (verbatim fields)

Both are `bug_type 210`, iPhone17,5, 27.0 (24A435), kernel `xnu-13432.2.10~2`.

`amskiy/out/panic-full-2026-12-19-213707.0002.ips`:

```
dart-scaler (0xffffffdd362be000): DART(DART) error: SID 0 PTE invalid exception on write
of DVA 0x10000628000 (CTE 0x10 SEG 0 PTE 0x18a) ERROR_SID_SUMMARY 0x00003100
TIME 0x494664aeb3426 TTE 0 AXI_ID 0x10009
Panicked task ... pid 55: biomed
```

`amskiy/out/panic-full-2026-12-19-213936.0002.ips`:

```
dart-scaler (0xffffffe2280d2000): DART(DART) error: SID 0 PTE invalid exception on write
of DVA 0x10000020000 (CTE 0x10 SEG 0 PTE 0x8) ERROR_SID_SUMMARY 0x00003100
TIME 0x1fd59500ca TTE 0 AXI_ID 0x10009
Panicked task ... pid 555: splashboardd
```

Additional facts pulled from the same JSON bodies:

- `Poc` is present in both snapshots: pid 47239 `processUptime 0.817 s` in panic 1, pid 554
  `processUptime 0.577 s` in panic 2. So a `Poc` process was **alive at panic time** (0.6-0.8 s
  old), i.e. the panic is not necessarily a delayed teardown of the previous run; it can be the
  in-flight transform of the run that was executing. This is new relative to
  `15_device_pitch_run.md` §6 and weakens the "trails run 1 by a minute" reading (the doc's
  pairing was by timeline, already **CONFIRMED** only).
- `Panicked task` names (`biomed`, `splashboardd`) are the threads that happened to be running
  when the DART interrupt fired; they are not the DMA's client (`15_device_pitch_run.md` §4).
- `ERROR_SID_SUMMARY 0x3100`, `AXI_ID 0x10009` and `CTE 0x10` are identical in both logs: the
  same translation context and the same error class.

---

## 2. Address decomposition

Page unit 0x4000. The panic string format is (AppleT8110DART, 27.0 kernel):

```
"%s (%p): %s(%s) error: SID %u %s exception%s on %s of DVA %#llx (%sSEG %#x PTE %#x)
 ERROR_SID_SUMMARY 0x%08x TIME %#llx TTE %#llx AXI_ID %#x"
```

(`%s` before `SEG` is `"CTE %#x "` when the CTE is reported - string at `0xfffffff007798403`,
function `0xfffffff009782abc`, found with `zword find_string` on the 27.0 `ds270` kernel
collection, image `com.apple.driver.AppleT8110DART`.)

| panic | DVA | DVA - vm-base | /0x4000 | PTE field | SEG | CTE |
|---|---|---|---|---|---|---|
| 21:39:36 | `0x10000020000` | `0x20000` | **8** | **0x8** | 0 | 0x10 |
| 21:37:07 | `0x10000628000` | `0x628000` | **394 (0x18a)** | **0x18a** | 0 | 0x10 |

Both DVAs are exactly page-aligned. The `PTE` equality in both logs is the strongest new fact
of this pass: the leaf index is counted **from the window base** and `SEG 0` covers at least
394 pages (6.3 MiB). It also means the walk did not stop at a missing intermediate table (that
would be a different exception class); the leaf PTE itself was invalid.

`CTE 0x10` is printed in both logs, constant across DVAs. Candidate readings - **(a)** a
(chunk-table-entry) index that is either masked to a page of entries or relative to the SID's
context, or **(b)** the index of the per-SID translation context (TTBR) for SID 0 - are listed
only as **SHAPE**: the register-field semantics are not in the device tree, and the string
`"SID %u persistent L2 entries must be within the first CTE, found %u L2 entries in CTE %p
index %#x"` shows CTE is a table object with an index, not necessarily a flat index from the
window base. `SID 0` is printed by the hardware; the DT `sid = 0x100000000` is an encoding, not
the printed number.

`TTE 0` in both logs: the printed TTE value is zero. Read as "the entry the walk used was an
empty invalid entry", that agrees with `17_guard_integrity.md`'s conclusion that the guard is
never left mapped with a stale valid PTE - but the register is not documented here, so the
interpretation stays **SHAPE**.

---

## 3. Translation granularity

### 3.1 What the logs prove

- The leaf index is 16 KiB-based (§2). Whatever larger granule the DART can encode, the walk for
  this DVA resolved to a **16 KiB leaf PTE** and found it invalid.
- If any valid entry - a 16 KiB PTE or a larger-granule TTE covering that address - had been
  present, the write would have been translated. It was not. So the fault page was **not covered
  by any valid translation of any size at fault time**. This is a proof from the exception
  itself, not an assumption.

### 3.2 What the code adds

- `IODARTMapper::start` (`0xfffffff009fd65bc`) reads `mapper-protection-granularity`
  (`0xfffffff007974f89`, reference at `0xfffffff009fd682c`) and validates it against the DART
  page size (`config+0x30` = `0x4000`) and a multiple-of-4 test. `mapper-scaler` has **no** such
  property in the 27.0 device tree, so the granularity defaults to the DART page size,
  **16 KiB** (`$T/dtree270/dt.json`; `M2S_DART_GROOM.md` §1, `08_dart_chain.md` §1).
- `allow-subpage-mapping` exists as a property in `IODARTFamily` (`strings`: `"subpage mapping
  not supported by %s"`), again absent on the scaler mappers.
- The allocator is page-based: `_iovmAlloc` reserves `align_up(len + pad + tail, cfg_4c)` pages
  and `Generic::vmAlloc` (`0xfffffff009fe2354`) maps `len` pages (`08_dart_chain.md` §1.1,
  `17_guard_integrity.md` §1).
- The DART TTE has a size encoding that the error handler also decodes - in
  `sub_fffffff009782abc` the TTE word at `+0x10` is decoded as `(tte>>0xc)&3` with `(tte&0xf)`,
  leading to size values `1/2/4/8` and a fallback `0x4000`. Read literally as page counts, that
  would be 16K/32K/64K/128K leaves - but this is the error formatter, not the map path, and the
  constant table at `0xfffffff009783644` is data. Grade for "the DART supports leaves larger
  than 16 KiB": **SHAPE, not proven**. What is proven is that none was valid at our fault page.

### 3.3 Could a neighbour's reservation "appear valid" because of a larger granule?

Only if a valid TTE of that larger size was installed covering it. A larger TTE belongs to
whoever mapped that range; our 1-page mapping cannot install one that covers a neighbour
(mapping length is 1 page and the reservation pages are deliberately left untranslated -
`_iovmFree` unmaps `client+tail` pages, `_iovmInsert` reserves `len+pad+tail`). No code path was
found that installs translation for guard pages (`17_guard_integrity.md` §2, verdict 12-13), and
a valid larger TTE at the fault address is **refuted by the exception**. So: **no**.

---

## 4. Why a 1-page mapping reaches page 8 / page 394

The only mechanism that produces a 16 KiB-aligned address many pages past a 1-page mapping is
the **programmed strided advance** (ordinary pitch at `0x258/25c/260` SRC, `0x3c0/3c4/3c8` DST ->
`configureStrides` -> `IOSurface::getPlaneBytesPerRow`, `14_programmed_pitch.md` §0). The
validator's extent and the programmed pitch are different quantities; the hardware walks rows
(or tiles) with the programmed pitch, not with the plane's natural size.

Let `b` be our mapping's base page, `s` the advance in pages per step (`s = pitch/0x4000`), and
`k` the step index at which the fault occurred. Then `fault_page = b + k*s`. Known:
`s = 4` for a 64 KiB pitch, `s = 64` for 1 MiB, `s = 256` for 4 MiB.

| panic | fault page | pitch | possible `(b, k)` | note |
|---|---|---|---|---|
| 2 (21:39) | 8 | 64 KiB (`s=4`) | (0,2), (4,1) | only 64 KiB fits: with `s=64`, `b = 8-64k < 0` |
| 1 (21:37) | 394 | 64 KiB (`s=4`) | `b = 394-4k`, k<=rows | e.g. (390,1), (386,2) ... |
| 1 (21:37) | 394 | 1 MiB (`s=64`) | `b = 394-64k` = 330, 266, 202, 138, 74, 10 | e.g. (10,6), (330,1) |

Two readings, both consistent with the arithmetic:

- **R1 (simplest): the fault is the first strided step, `k=1`.** Row/tile 0 writes inside our
  page, the next step jumps `s` pages and finds nothing. Then `b = fault_page - s`: panic 2
  `b = 4`; panic 1 `b = 390` (64 KiB) or `330` (1 MiB). This needs no mapped neighbour at all
  and explains why every such run ends in a panic instead of silent corruption.
- **R2: the first step landed in a live mapping and a later step faulted** (`k >= 2`). Then a
  neighbour (another M2Scaler client, or another of our own surfaces) was mapped at
  `b + s`. The victim marker check cannot see this: it ran immediately after
  `TransferSurface` returned, while the scaler completes the DMA asynchronously
  (`15_device_pitch_run.md` §6; `23_new_paths_dart.md` §1). So "victim unchanged" is
  consistent with both R1 and R2 - it rules out a *synchronous, visible* neighbour write, not
  adjacency.

What is **not** a viable explanation: a stale PTE from a previous larger mapping (free clears
and flushes; `17_guard_integrity.md` §2), a mapper-1 mapping (separate context; the surface path
is `mapper[0]`, `08_dart_chain.md` §2.3), or a larger granule silently covering the gap (§3.3).

---

## 5. What lies around our mapping - the static map

The aperture is shared, not per-process: every IOSurface that passes through M2Scaler for every
client process is mapped into the same `mapper-scaler` IOVA space (`M2S_DART_GROOM.md` §2.5;
`mapBufferOnDartGatedIfNeeded` is called from the single request-programming function
`0xfffffff0090ec2d0` for DEST and SRC).

Known occupants/layers of the numeric window:

1. **mapper 0 (surface planes, SID 0 / CTE 0x10)** - our mappings and every other M2Scaler
   client's IOSurface mappings, allocated first-fit from the low end
   (`IODARTVMAllocatorGeneric`; `04_dart_placement.md` §1, `M2S_DART_GROOM.md` §2).
2. **Guards** - `pad >= 1` unmapped pages after every reservation, plus alignment slack
   (`17_guard_integrity.md` §1). They are part of the reservation, so the next allocation starts
   after them.
3. **mapper 1 (`mapper-scaler-piodma`, separate allocator over the same numeric window)** -
   RegStream/command buffers (`08_dart_chain.md` §2.4). Its mappings are *not* consulted by a
   SID-0/mapper-0 DMA; the same numeric IOVA can be mapped there and invalid here.
4. **Persistent initial translations** - `iommu-initial-translations` is reserved in the
   allocator at mapper registration, but the 27.0 device tree has **no** such property for
   `dart-scaler`, so none are known to exist for it (`dtree270/dt.json` parsed: zero hits).
5. **Other clients** - the panic snapshots show many plausible M2Scaler users alive:
   `backboardd`, `SpringBoard`, `PosterBoard`, `splashboardd`, `SBRendererService`,
   `WidgetRenderer_Default`, `videocodecd`, `cameracaptured`, `appleh16camerad`,
   `mediaanalysisd`, `photoanalysisd`, `mediaplaybackd`, `avconferenced`, `Gboard`, plus `Poc`.
   That they actually hold mapper-0 mappings at that moment is **SHAPE** (the DART is shared by
   design; per-process occupancy is runtime).

At fault time nothing valid was at the fault page (§3.1). Whether the page belonged to our
reservation's guard, to a neighbour's reservation not yet (or no longer) mapped, or to a plain
hole is exactly what the logs cannot distinguish. The small page numbers only tell us the
inflated mapping is in the low region of the window.

Note that a mapping can be reserved and unmapped at the same time only transiently: `map` is
synchronous with the transform submission, and `unmap` happens in the hardware-completion path
(`23_new_paths_dart.md` §1). So a neighbouring reservation is normally mapped while live; an
invalid PTE at a neighbour's *reservation* means either the neighbour is in its guard, or the
neighbour was freed (or never existed), or the fault page is our own guard.

---

## 6. Most likely explanation

Ranked, with the evidence for/against:

| rank | explanation | for | against | grade |
|---|---|---|---|---|
| 1 | Strided step 1 lands in our own guard/next hole (R1, `k=1`) | no neighbour needed; explains panic on every inflated run; `pad>=1` guarantees at least one unmapped page; `TTE 0` (empty entry) | needs reservation < pitch, i.e. `pad+slack < s`; `cfg_50/4c` unknown | **SHAPE (most likely)** |
| 2 | Strided step 1 hit a live neighbour; a later step hit a guard/hole (R2) | mapped pages between our mapping and the fault are possible with packed reservations (e.g. `cfg_4c=4`: DEST, SRC, ... at 4-page spacing); async write hides it from the victim check | no direct evidence of a neighbour; requires a specific packing | **SHAPE** |
| 3 | Stale/large-granule entry made the gap valid | - | refuted by §3.3 and `17_guard_integrity.md` | **REFUTED** |
| 4 | mapper-1 (piodma) mapping involved | same numeric window | separate translation context; surface path is mapper 0 | **REFUTED** for translation |

The single most likely finding, stated narrowly: **the fault page was an unmapped leaf in mapper 0's low IOVA region; the write had already jumped past our 1-page mapping by at least 3 pages, so the first strided step(s) must have been either into our guard (most likely) or into other live low-page mappings, and the panic fired at the first touched page with no translation.**

---

## 7. What would decide it

1. **A DVA log line.** `mapBufferOnDartGatedIfNeeded` logs the DVA; a device console capture (or the `DVA ... mapper[%d]` line - remembering the mapper field is hardcoded 0) for the inflated DEST and the SRC in the same request would give `b` for both, hence `pad` and the exact row that faulted. This is the cheapest decisive datum.
2. **A panic with a bigger dump.** The same panic plus the TTE value, the full CTE/SEG/PTE indices and `ERROR_ADDRESS`, or the mapper's `cfg_48/4c/50/54` object read (requires a dev-kernel read), would settle the guard and the segment geometry.
3. **The robust groom of `23_new_paths_dart.md` §5**: inflated DST first, a large marker victim mapped immediately after in the same request, pitch larger than the maximum plausible guard. A silent hit measures `pad+1`; a panic proves the guard is larger than the pitch. The first changed victim page would directly answer "was the gap partly mapped".
4. **A 1-page pitch control** (`pitch = 0x4000`): if the engine still advances one page per step, the fault should occur at `b+1` and prove `pad` from the DVA alone.

---

## 8. Artifacts and receipts

- Panics: `amskiy/out/panic-full-2026-12-19-213707.0002.ips`,
  `amskiy/out/panic-full-2026-12-19-213936.0002.ips` (sha256 in `15_device_pitch_run.md` §4).
- Run log: `amskiy/out/kread_m2s_pitch_run1.log` (`alloc=0x10c0` for every surface).
- Device tree: `$T/dtree270/dt.json` (`dart-scaler` and both mapper children, quoted in §1/§3).
- DART code: `$T/dart_an/` (`start.txt`, `iovmAlloc.txt`, `free.txt`, `generic_vmAlloc.txt`),
  `$T/m2s270/` (M2Scaler), 27.0 kernel collection `ds270/kernelcache.macho`.
- zword receipts:
  - `find_string` on `ds270/kernelcache.macho`, image `com.apple.driver.AppleT8110DART`,
    text `CTE %#x` -> string `0xfffffff007798403`, referencing functions
    `0xfffffff009782abc`, `0xfffffff00978367c`, `0xfffffff009784acc`.
  - `decompile` of `0xfffffff009782abc` (error formatter; the `(CTE/SEG/PTE)` field build and
    the TTE size decode cited in §2/§3.2).
  - `find_string` on the same collection, image `com.apple.driver.IODARTFamily`, text
    `mapper-protection-granularity` -> reference `0xfffffff009fd682c` inside
    `IODARTMapper::start` `0xfffffff009fd65bc`.
  - `instructions_at` `0xfffffff009fd67f0..0xfffffff009fd68ec` (the granularity read/validation
    against `config+0x30` and the `tst #3` / page-size compare).

## 9. Conflicts / corrections to earlier docs

- `15_device_pitch_run.md` §6 pairs panic 1 with run 1 by timeline. The panic JSONs show a
  `Poc` process 0.8 s / 0.6 s old at each panic, so at least one panic fired while a PoC was
  executing. This does not change the DVA analysis; it weakens the "delayed teardown" reading
  and is recorded here as **CONFIRMED (process uptime) vs SHAPE (which run)**.
- `15_device_pitch_run.md` §5's "2 x 64 KiB rows past a mapping at/near the window base" is a
  **SHAPE** guess; §4 here replaces it with the arithmetic table (which shows that only the
  64 KiB pitch can produce page 8, and that page 394 admits several `(base, step)` pairs).
