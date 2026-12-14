# FINDINGS - iosurface accelerator

Group source: `06_iosurface_accelerator`. One file per category; each section below is one agent report.


---

## IOSURFACE_ACCEL.md

# IOSurfaceAccelerator (CVE-2026-132377 / CVE-2026-145423) — instruction-level fix diff, 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous AI agent; expect slop and
> re-verify before trusting any line. Authorized research on the owner's devices and Apple's
> publicly-shipped firmware, aimed at coordinated disclosure. Every claim below cites a checkable
> artifact (bundle, version, vmaddr, both-side instruction excerpt). No PoC artifact is included.

**Scope:** iOS 27.2 RC (24B115) → 27.3 (24C65), iPhone17,5. Advisory
<https://support.apple.com/en-us/150141>:
`IOSurfaceAccelerator` — **CVE-2026-132377** and **CVE-2026-145423**: *OOB write, bounds checking;
an app may cause system termination or corrupt kernel memory.* Additional recognition: Josh Maine
of Calif.io.

Grades (same convention as `03_surface_and_video_codecs/FINDINGS.md`):
**PROVEN** = both-side instruction receipt for the exact check; **CONFIRMED** = both-side function
receipt + the named refusal string; **SHAPE** = fix-shape and impact match, exact CVE assignment
not provable; **UNMAPPED** = no site localized.

---

## 0. TL;DR

| item | result |
|---|---|
| Where `IOSurfaceAccelerator` lives on iOS | **`com.apple.driver.AppleM2ScalerCSCDriver`** in the kernelcache (its cstrings carry `/Sources/IOSurfaceAccelerator_kexts/...`). There is no `IOSurfaceAccelerator` kext and no `IOSurfaceAccelerator` class in `com.apple.iokit.IOSurface`. |
| Previous pass's kext (`com.apple.iokit.IOSurface` 403.1 → 403.1.3) | re-diffed at instruction level: **7 changed pairs, all churn** (log line numbers, build-path UUIDs, PAC/TBI masking). Not the fix location. |
| Userspace `IOSurfaceAccelerator.framework` (200.69 → 200.75) | 15 changed, 3 added; real changes in `_IOSurfaceAcceleratorParavirtProcessGuestData`, `_IOSurfaceAcceleratorGetHistogram` (+ new block), `_IOSurfaceAcceleratorCreate`, new `_applyGuestIOSurfaceBulkAttachmentKeys`. Hardening/refactor shaped; **SHAPE** at best. |
| **AppleM2ScalerCSCDriver 265.0.0 → 265.0.0** (same version, binary differs by 56 B) | **2 PROVEN bounds fixes**, both matching "OOB write / bounds checking": |
| **C1** | `validateCompressedTileBuffers` plane extent compare was **inverted** (`b.lo` → `b.hi`) — 27.2 rejected the *safe* under-run and let an over-run through to HW programming. |
| **C2** | `loadWritePointer` (SDR): FW-reported write pointer stored into the ring object **with no bound**; 27.3 compares it against `fLength` and drops it (`out-of-range write pointer from FW ... ignoring`). |
| CVE assignment | The *set* {132377, 145423} maps to this component at **CONFIRMED** level; which number is C1 and which is C2 is **UNMAPPED** (the advisory gives both lines identical text). |
| Reachability | **SHAPE**: `IOSurfaceAcceleratorClient` is openable from a sandboxed app with zero entitlements (prior campaign, `analysis/m2scaler_27_2_fixmap.md` §Reachability); the selector→function path for C1/C2 was not re-proven in this pass. |

---

## 1. Binaries examined

| binary | 27.2 | 27.3 | note |
|---|---|---|---|
| `com.apple.iokit.IOSurface` kext | 403.1 | 403.1.3 | the previous pass's target; contains `IOSurfaceRoot`, `IOSurfaceSharedEvent`, … **no** `IOSurfaceAccelerator` class |
| `IOSurfaceAccelerator.framework` (dyld cache) | 200.69.0.0.0 | 200.75.0.0.0 | `/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator` |
| **`com.apple.driver.AppleM2ScalerCSCDriver`** | **265.0.0** | **265.0.0** | kernelcache built-in; sources are `IOSurfaceAccelerator_kexts/*.cpp`. Version **not** bumped while the code changed. |

Kernelcaches: `.../24B115__iPhone17,5/kernelcache.release.v59.decompressed` and
`.../opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`.
Dyld caches: `.../24B115__iPhone17,5/dyld_shared_cache_arm64e` and
`.../ios-critical-bounty/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e`.

How the component was identified (checkable):

```
strings -a kernelcache.release.iPhone17,5 | grep IOSurfaceAccelerator
  /Library/Caches/BA4B4442-.../Sources/IOSurfaceAccelerator_kexts/IosaTiledCompressedMemMSR8.cpp
  /Library/Caches/BA4B4442-.../Sources/IOSurfaceAccelerator_kexts/StatusDescriptorRingMSR23.cpp
  ...
ipsw kernel kexts <kc> | grep -i scaler
  0xfffffff0075661a0: com.apple.driver.AppleM2ScalerCSCDriver (265.0.0)
```

`com.apple.iokit.IOSurface`'s own cstrings never contain `IOSurfaceAccelerator`.

---

## 2. `com.apple.iokit.IOSurface` 403.1 → 403.1.3 — re-diff, negative

`zword diff` sweep: **1329 matched, 7 changed, 0 added, 0 removed**, 139/139 unmatched,
66 ambiguous groups, 1468 functions each side, 54233 instructions each side.

All 7 changed pairs, with the instruction-level verdict:

| 27.2 vmaddr | 27.3 vmaddr | sim | what actually changed |
|---|---|---|---|
| `0xfffffff00a39d1fc` | `0xfffffff00a3dc9dc` | 831 | register renaming (`x2`→`x0`, `x22`→`x20`, …) plus `and x, #0xf0ffffffffffffff` on the three pointer arguments before list-range compares. No new compare, no new bound. |
| `0xfffffff00a3c41b4` | `0xfffffff00a403994` | 916 | panic-site line number `0x220`→`0x22f`, string address moved |
| `0xfffffff00a3c41e4` | `0xfffffff00a4039c4` | 916 | line `0x23a`→`0x249` |
| `0xfffffff00a3c4388` | `0xfffffff00a403b68` | 916 | line `0x1bff`→`0x1c16` |
| `0xfffffff00a3a3b80` | `0xfffffff00a3e3360` | 970 | line `0x1943`→`0x195a` |
| `0xfffffff00a39aa20` | `0xfffffff00a3da200` | 973 | four panic sites, lines `0x259/0x25e/0x262/0x26c` → `0x268/0x26d/0x271/0x27b` |
| `0xfffffff00a3a1e28` | `0xfffffff00a3e1608` | 986 | line `0x165f`→`0x1676`, `0x168f`→`0x16a6` |

Whole-file byte diff: `__TEXT` 76 / `__TEXT_EXEC` 12809 / `__DATA` 48 / `__DATA_CONST` 5701 /
`__LINKEDIT` 3 differing bytes — all consistent with a rebuild at a shifted address, and the
`strings` sets are **identical** (`diff s272.txt s273.txt` yields one artifact: a non-string byte
run). Verdict: **UNMAPPED / not the fix**, confirming the previous pass.

---

## 3. `IOSurfaceAccelerator.framework` 200.69 → 200.75 (userspace) — SHAPE only

Sweep: 86 matched, **15 changed, 3 added, 0 removed**, 0 unmatched.

Real (non-build-path) changes:

| 27.2 | 27.3 | sim | function | substance |
|---|---|---|---|---|
| `0x28ce27318` | `0x2931d93d8` | 402 | `_IOSurfaceAcceleratorParavirtProcessGuestData` | **new** `cmp x20, #0xa10` gate before reading a trailer descriptor at `x1+x2-0x400`; validates its pointer shape (`and x9,x9,#0xfffffffffffbb81f; cbnz`); new helper calls. Also `ldr w8,[x21,#0x24]; cbz w8` hoisted. |
| `0x28ce27064` | `0x2931d906c` | 248 | `_IOSurfaceAcceleratorGetHistogram` | bin count now read from the object field `[x20+0x38]` with a `cbz` non-zero gate, instead of an IORegistry property (`getProperty("IOService")` + 3-arg getter) whose value was used unchecked |
| `0x28ce25bb8` | `0x2931d7bb8` | 975 | `_IOSurfaceAcceleratorCreate` | `_CFRuntimeCreateInstance(..., 0x20, ...)` → `0x30` extra bytes; new fields at `+0x2c..+0x37` zeroed (`str xzr,[x21,#0x2c]!`, `stur xzr,[x0,#0x34]`) — the object grew to hold the count at `+0x38` |
| — | `0x2931d9170` | added | `___IOSurfaceAcceleratorGetHistogram_block_invoke` | companion of the histogram rewrite |
| — | `0x2931d9524` | added | `_applyGuestIOSurfaceBulkAttachmentKeys` | reads key bytes at `keys + count + {8,0xa,…,0x16}` and forwards them |

The remaining 10 changed pairs are `.cold`/outlined stubs whose only delta is the build-path
UUID in a `__FILE__` assertion string.

Assessment: these are coherent hardening/refactor edits (a checked cached bin count; a size gate
on the paravirt guest blob). None is an OOB-write bound on an app-supplied length with a
before/after instruction receipt. The paravirt path additionally runs only in the VM-guest
configuration. Grade **SHAPE** at best, and see §6.

---

## 4. `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0 → 265.0.0 — the fix

Sweep (`zword diff`, 2.6 MB kext): 8714 matched, **1360 changed, 346 added, 313 removed**,
7354 identical. A large builder-churn baseline (every `__FILE__`-bearing stub changed), so the
fixes were localized by the **new cstrings** first, then confirmed at instruction level.

### 4.1 New refusal strings in 27.3 (absent in 27.2)

From `diff` of `strings -a` of the two kext binaries (build-path lines elided):

```
> loadWritePointer
> SDR loadWritePointer: out-of-range write pointer from FW (ptr_value=%u -> %zu bytes, fLength=%zu); ignoring
> [IOSA] Discarding needs-reset SD frame_id %u, no outstanding request
> validateBufferRegions
> %s no memory descriptor
> %s plane %d tile data offset 0x%llx (plane limit 0x%llx) or metadata offset 0x%llx/size 0x%llx exceeds surface length 0x%llx
> %s Plane %u tile-data offset %llu is outside the %llu byte surface
> %s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu (pitch %llu x %llu macroblock rows, plane height %llu, macroblock %llux%llu)
> %s Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu macroblock rows)
> received zero-size TransformSurfaceData
> GetDiag denied: diagnostics are debug-only
> %s plane %d region offset 0x%llx + yOffset %lld rows exceeds plane limit 0x%llx / surface length 0x%llx
> [MSRCPU] main log flush exceeded iteration cap; aborting
> [MSRCPU] prof log flush exceeded iteration cap; aborting
> [MSRCPU] %s log ring out of bounds (offset=%08X, size=%08X); disabling
> setProperties denied: runtime properties are debug-only
> %s %s dimension (%u) + offset (%u) > buffer (%u)
> Interchange tile %ux%u is not a supported square tile size
> Comm API type %d in wrong slot %d (canonical %d)
> Comm API outbound size %u exceeds max %zu
> HCU API bad buffer: type=%s addr=%p len=%llu
> HCU API entry header past end of buffer: headerEnd=%p bufferEnd=%p
> HCU API entry too small: size=%u min=%zu type=%s
< %s Plane %u Size %llu cannot support a stride of %llu for macroblocks height %llu
< given size (%llu) doesn't match TransformSurfaceData's (%lu)
< HCU API bad entry header: headerEnd=%p bufferEnd=%p size=%u min=%zu type=%s
```

The two strongest OOB-write-shaped items are C1 and C2 below.

### 4.2 C1 — `validateCompressedTileBuffers`: plane tiled-write extent compare was **inverted**

Function: **27.2 `0xfffffff0090cc408`** (1768 B) → **27.3 `0xfffffff009101aa4`** (2396 B),
similarity 574, source file `IosaTiledCompressedMemMSR8.cpp`.

**27.2 side** (`0xfffffff0090cc408`, decompilation + instructions):

```
v42 = __aarch64_divide_bits64__x19(x10=local_88, x9=local_88 + local_7c - 1);   // macroblock rows
if (v42 * v32 * local_70 < v31) {                                              // <-- '<'
    ... log line 0x24c "%s Plane %u Size %llu cannot support a stride of %llu for macroblocks height %llu" ...
    goto L_fffffff0090cc944;      // the error path: logs Expected/Actual and returns 0xe00002d1
}
if ((v35 & 1) == 0) goto L_fffffff0090cc944;
goto L_fffffff0090cc7ac;          // next plane / continue

0xfffffff0090cc794  mul x9, x19, x28     697e1c9b
0xfffffff0090cc79c  mul x9, x9,  x10     297d0a9b
0xfffffff0090cc7a0  cmp x9,  x25        3f0119eb     ; extent  vs  plane tile-data size
0xfffffff0090cc7a4  b.lo $+0x190        830c0054     ; extent <  size  -> ERROR
```

**27.3 side** (`0xfffffff009101aa4`):

```
v67 = __aarch64_divide_bits64__x25(x22=v48, x9=v48 + v47 - 1);
uint64_t v68 = v67 * v58;
if (v68 > v59) {                                                              // > : fixed direction
    ... log line 0x2a0 "%s Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu macroblock rows)" ...
    goto L_fffffff009102184;      // error path -> returns 0xe00002d1
}
if ((v60 & 1) == 0) goto L_fffffff009102184;
goto L_fffffff009102064;

0xfffffff009102054  mul x22, x25, x20    367f149b
0xfffffff009102058  cmp x22, x19        df0213eb
0xfffffff00910205c  b.hi $+0x118       c8080054     ; extent >  size  -> ERROR
```

**What the bound protects:** the tiled-output write extent (`macroblocks × stride`) into the
plane's tile-data buffer. In 27.2 the kext *rejected the safe under-run* and *accepted an
over-run*, then programmed the MSR hardware with it → OOB write of tiled output into/behind the
plane allocation. The 27.3 code rejects the over-run, and adds two checks 27.2 did not have at
all (no corresponding strings exist in 27.2):

* line `0x208`: plane tile-data offset must be `<` the surface length
  (`%s Plane %u tile-data offset %llu is outside the %llu byte surface`);
* line `0x21b`: the tiled write extent must fit the bytes available from that offset
  (`%s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu ...`).

**Grade: PROVEN** for the bounds fix (both-side instruction receipt, inverted predicate shown on
each side). CVE-number split: **UNMAPPED** (see §5).

### 4.3 C2 — `loadWritePointer` (SDR): FW write pointer used without a bound

Function: **27.2 `0xfffffff0090a1a2c`** → **27.3 `0xfffffff0090d6df0`**, similarity 752.
The 27.3 code logs through the helper at `0xfffffff0091e4380` with `__func__`
`"loadWritePointer"` and the message
`SDR loadWritePointer: out-of-range write pointer from FW (ptr_value=%u -> %zu bytes, fLength=%zu); ignoring`.

**27.2 side:**

```
v12 = ((uint64_t (*)())v11)(v9, 0x30008);   // read SDR state from the ring
uint64_t v13 = (v12 & 0x7fffffff) << 2;     // FW write pointer, masked, in bytes
x0->field_38 = v13;                         // stored with NO range check
if ((x0->field_58 & 1) != ((uint32_t)v12 >> 0x1f)) { ... }

0xfffffff0090a1b08  str x8, [x19, #0x38]   681e00f9
0xfffffff0090a1b14  cmp w9, w0, lsr #31    3f7d406b
```

**27.3 side:**

```
uint64_t v13 = (v12 & 0x7fffffff) << 2;
if (v13 >= x0[3]) {                          // x0[3] = fLength (bytes)
    v7 = sub_fffffff0090d91c0(1, 0x14);
    if ((uint32_t)v7 == 0) return v7;
    return sub_fffffff0091e4380(x0 + 3, (uint32_t)v12 & 0x7fffffff, v13);  // log + ignore
}
x0[7] = v13;

0xfffffff0090d6ec8  cmp x20, x8            9f0208eb
0xfffffff0090d6ecc  b.hs $+0x70           82030054     ; ptr_bytes >= fLength -> log, do not store
0xfffffff0090d6ed0  str x20, [x19, #0x38]  741e00f9
0xfffffff0090d6edc  cmp w8, w21, lsr #31  1f7d556b
```

**What the bound protects:** the status-descriptor-ring bookkeeping object (offset `+0x38` is the
write pointer consumed by the ring walker). A firmware-reported pointer beyond `fLength` in 27.2
was stored and later consumed as a ring index → OOB access in kernel memory. 27.3 refuses it.

**Grade: PROVEN** for the bounds fix (both-side receipt + the named refusal string). CVE-number
split: **UNMAPPED**.

### 4.4 Other 27.3 M2Scaler hardening (surface, not individually receipted)

Same kext, same release, new checks that are plausible companions but were not given a
both-side instruction receipt in this pass: `validateBufferRegions` (plane tile-data offset /
metadata offset+size vs surface length; "no memory descriptor"), region `offset + yOffset rows`
vs plane limit, `Comm API outbound size %u exceeds max %zu` and `Comm API type %d in wrong slot`,
HCU entry header/size validation, `[MSRCPU] %s log ring out of bounds ...; disabling`,
`Interchange tile %ux%u is not a supported square tile size`, and the sel-8/sel-10 gates
(`GetDiag denied`, `setProperties denied`).

---

## 5. CVE mapping

The advisory gives CVE-2026-132377 and CVE-2026-145423 **identical** text ("OOB write, bounds
checking; app may cause system termination or corrupt kernel memory") for the same component.
Nothing in either kernelcache names a CVE, and no PoC is public. Therefore:

| claim | grade |
|---|---|
| Both CVEs are in the IOSurfaceAccelerator component = `AppleM2ScalerCSCDriver` | **CONFIRMED** (component identity from source paths; two independent OOB-write bounds fixes landed 27.2→27.3 in it) |
| C1 (inverted plane extent compare) is one of the two CVEs | **SHAPE** — exact OOB-write bounds-check shape, number not assignable |
| C2 (SDR FW write pointer) is one of the two CVEs | **SHAPE** — same, number not assignable |
| CVE-2026-132377 = C1 and CVE-2026-145423 = C2 (or the reverse) | **UNMAPPED** |
| `com.apple.iokit.IOSurface` 403.1→403.1.3 carries either CVE | **UNMAPPED** (no bounds change at all; §2) |
| `IOSurfaceAccelerator.framework` 200.69→200.75 carries either CVE | **UNMAPPED / SHAPE-at-best** (§3) |

## 6. Reachability

* `IOSurfaceAcceleratorClient` is the `IOUserClient` of `AppleM2ScalerCSCDriver` and is
  **openable from a sandboxed app with zero entitlements and zero daemon epoch** (established on
  device in the project's v164–v173 campaign; see `analysis/m2scaler_27_2_fixmap.md`
  §Reachability). Both fixes are in code of that kext.
* C1 runs in the surface/plane validation path before the MSR program is built; C2 runs in the
  status-descriptor-ring pointer load. Neither function has a direct `bl` caller in the binary
  (they are virtual/indirect methods), so the exact selector→function edge was **not** re-proven
  in this pass. Grade for the specific edge: **SHAPE**.
* C2's pointer originates in firmware ("from FW"), so an app reaches it indirectly (drive the
  ring into that state) rather than by passing the value.

---

## 7. Checked surface / search terms

* Sweeps: `com.apple.iokit.IOSurface` (1468 fns ×2), `IOSurfaceAccelerator.framework`
  (89 fns), `AppleM2ScalerCSCDriver` (8714 matched, 1360 changed, 346 added, 313 removed).
* Every changed pair of the first two binaries was opened with
  `--view pair --function <addr> --side new --detail full` and read as block/instruction diffs
  (§2, §3).
* For M2Scaler, the new-cstring set was diffed first (§4.1) and every new message was then
  resolved to its referencing function via an ADRP+ADD scan; the two functions with
  OOB-write semantics were decompiled on both sides and their guarding compares located
  instruction by instruction (§4.2, §4.3).
* Search terms used across strings: `IOSurface`, `Accelerator`, `UserClient`, `plane`, `tile`,
  `extent`, `stride`, `offset`, `length`, `out-of-range`, `exceeds`, `bounds`, `invalid`.
* Tooling: `zword 0.2.2` (`diff`, `decompile-at`, `read-decompilation`, `instructions-at`,
  `strings`, `strings-xrefs`, `function-at`, `sweep-prepare`), `ipsw` (`kernel kexts/extract`,
  `dyld info/extract`), plus a local ADRP+ADD / BL scanner for xrefs (kext fixups are chained, so
  raw pointer search does not work).

## 8. Not checked / limits

* The selector→function call path from `IOSurfaceAcceleratorClient` into C1/C2 (indirect
  dispatch through PAC-signed vtable slots) was not resolved; a Binja/Ghidra pass with the
  dispatch tables loaded would close it.
* The 346 added / 313 removed M2Scaler functions were not individually triaged beyond the
  string-driven localization; other 27.3 hardening items in §4.4 may also be CVE-worthy.
* The 27.0 reference build (24A435) was not diffed here; when the inverted compare was
  introduced is unknown.

## 9. Reproduce

```bash
KC272="<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed"
KC273="<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5"
ipsw kernel extract "$KC272" com.apple.driver.AppleM2ScalerCSCDriver -o m2s272
ipsw kernel extract "$KC273" com.apple.driver.AppleM2ScalerCSCDriver -o m2s273
zword diff m2s272/com.apple.driver.AppleM2ScalerCSCDriver m2s273/com.apple.driver.AppleM2ScalerCSCDriver --store <store> --view summary
# C1 (inverted compare)  old 0xfffffff0090cc794..a4   new 0xfffffff009102054..5c
# C2 (SDR write pointer) old 0xfffffff0090a1b08       new 0xfffffff0090d6ec8..d0
zword instructions-at <new-binary-id> 0xfffffff009102054 --store <store> --count 4
zword instructions-at <old-binary-id> 0xfffffff0090cc794 --store <store> --count 5
```
