# FINDINGS - tails

Group source: `13_tails`. One file per category; each section below is one agent report.


---

## MISC_TAILS.md

# Misc tails (Always-On Processor, APFS, CoreIO, WebRTC, libxslt) — iOS 27.2 (24B115) → 27.3 (24C65)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent. Every claim
> cites a checkable artifact (version, vmaddr, instruction bytes, both-build pseudocode).
> Nothing here is a weapon; no seed files are included. Re-verify before trusting.
> Target device: the project owner's iPhone17,5. Purpose: coordinated disclosure.

Advisory: https://support.apple.com/en-us/150141 (iOS 27.3, released 2026-12-14).
Group 13 of the `fixdiff_27_2_vs_27_3` campaign: the remaining advisory lines with no
assigned group.

## Scope and inputs

| Input | Value |
|---|---|
| Old build | iOS 27.2 RC, `24B115`, iPhone17,5 |
| New build | iOS 27.3, `24C65`, iPhone17,5 |
| Kernelcaches | 27.2: `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed`; 27.3: `/private/var/.../opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` |
| Userspace caches | 27.2: `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*`; 27.3: `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e*` |
| CStrings diff source | `Ping-2o/ipsw-diffs`, `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/` (`KEXTS/`, `DYLIBS/`, `MACHOS/`) |
| Tooling | `ipsw` 3.1.748 (`kernel extract`, `dyld extract`), `zword` 0.2.2 (`diff`, `find-string`, `instructions-at`, `decompile`, `search-insns`), own `--store` |

Kernel version 13432.42.3~28 → 13432.62.1~10. The 81 updated kexts are listed in the
ipsw-diffs `README.md`; of those, the ones that matter here are `com.apple.filesystems.apfs`,
`com.apple.driver.AppleUSBLightningAdapter`, `com.apple.iokit.IOUSBHostFamily`,
`com.apple.driver.usb.cdc.ncm`, `com.apple.driver.AppleAOPAudio`. In the dyld cache the
targets are `libwebrtc.dylib` (under WebCore) and `/usr/lib/libxslt.1.dylib`.

## Shortlist

| CVE | Component | Candidate fix site | Grade |
|---|---|---|---|
| **CVE-2026-113928** | APFS | `spaceman_iterate_free_extents_internal` — new `chunk_info_index > chunk_info_count` rejection before the chunk-info copy loop | fix **PROVEN**; CVE **CONFIRMED** |
| **CVE-2026-132539** | CoreIO | `AppleUSBLightningAdapterBOS::_getCapabilityData` — platform-descriptor `bLength` validated against the required 0x37/0x51 before reading capability fields | fix **PROVEN**; CVE **CONFIRMED** (component-name caveat below) |
| **CVE-2026-132513** | WebRTC | `webrtc::video_coding::H264SpsPpsTracker::CopyAndFixBitstream` (+ `H26xPacketBuffer::FixH264Packet`) — new `sps_id <= 0xff`, `sps_id < 32`, `pps_id < 32` bounds checks | fix **PROVEN**; CVE **CONFIRMED** |
| **CVE-2026-125350** | libxslt | `xsltTestCompMatchDirect` — template-match cache slot re-read and freed before overwrite (double free) | fix **PROVEN**; CVE **CONFIRMED** |
| **CVE-2026-132547** | Always-On Processor | none localizable | **UNMAPPED** |
| **CVE-2026-145399** | Always-On Processor | none localizable | **UNMAPPED** |

Grades: **PROVEN** = both-side instruction-level receipt of the missing check and the fix;
**CONFIRMED** = fixed-side guard + changed function plus old-side absence, CVE attribution by
component/impact shape; **SHAPE** = fix family identified, exact CVE/function assignment not
instruction-proven; **UNMAPPED** = no candidate.

---

## 1. APFS — CVE-2026-113928 (OOB write, input validation) [PROVEN]

`com.apple.filesystems.apfs` **3288.42.1** → **3288.60.11.0.1**. `zword diff` census:
matched 2832, **changed 309**, added 3, removed 0, identical 2523, 47 ambiguous groups
(function index partial on both sides).

The CStrings diff has exactly one new APFS error string, and it names the function:

```
+ "%s:%d: %s error: chunk info index %u out of range for cib %u chunk info count %u\n"
```

`zword find-string` on the 27.3 kext resolves it to `0xfffffff007dbbf3c`, referenced from
`0xfffffff00ab0216c` inside the function at **`0xfffffff00ab0113c`** (27.2 counterpart
**`0xfffffff00aac04d0`**, matched by `zword diff` as a changed pair). The function logs its own
name: `spaceman_iterate_free_extents_internal`, and the error site passes source line `0xeb4`.

### 27.2 (vulnerable) — the wrapped subtraction

`0xfffffff00aac098c` (APFS 3288.42.1):

```
0xfffffff00aac098c  lsl     x1, x8, #3
0xfffffff00aac0990  ldr     x0, [sp, #0xf8]
0xfffffff00aac0994  bl      0xfffffff00aad916c
0xfffffff00aac0998  ldr     w8, [x21, #0x24]      ; chunk-info count
0xfffffff00aac099c  sub     w8, w8, w27          ; count - index  (unsigned, wraps)
0xfffffff00aac09a0  cmp     w28, w8
0xfffffff00aac09a4  csel    w28, w28, w8, lo     ; n = min(dest_room, count-index)
0xfffffff00aac09a8  str     x27, [sp, #0xa0]
0xfffffff00aac09ac  cbz     w28, 0xfffffff00aac0a44
```

Pseudocode (27.2):

```c
uint32_t v64 = *(uint32_t*)(v58 + 0x24) - v63;   // no index<=count check
v65 = v61 < v64 ? v61 : v64;
...
do {
    uint64_t v70 = (v63 & 0xffffffff) << 5;
    struct ... *v72 = (v70 == (int32_t)(uint32_t)v70
                       ? v58 + 0x28 + v70
                       : ((v58 + 0x28 + v70) & 0xffffffffffff) | 0x2bad000000000000);
    v75->field_0 = v63;
    v75->field_8 = v72->field_18;
    ...
    v63 = v76 + 1; v69++;
} while (v69 != v65);
```

If the chunk-info *index* exceeds the *count* read from the same object, `count - index`
wraps to a huge 32-bit value, `min()` selects the destination-room operand, and the loop
walks chunk records at `base + 0x28 + index*0x20` past the end of the chunk-info array,
copying `field_18` out of each into the destination. Only the destination-room operand still
bounds the write; the source index is unchecked.

### 27.3 (fixed) — the added rejection

`0xfffffff00ab01608` (APFS 3288.60.11.0.1):

```
0xfffffff00ab01604  bl      0xfffffff00ab19e5c
0xfffffff00ab01608  ldr     x8, [sp, #0x80]      ; cib
0xfffffff00ab0160c  ldr     w8, [x8, #0x24]      ; chunk-info count
0xfffffff00ab01610  str     x21, [sp, #0xb8]     ; index
0xfffffff00ab01614  subs    w9, w8, w21          ; count - index, sets flags
0xfffffff00ab01618  b.lo    0xfffffff00ab02140   ; count < index -> error path
0xfffffff00ab0161c  str     x23, [sp, #0x98]
0xfffffff00ab01620  msub    w23, w20, w19, w25
0xfffffff00ab01624  ldr     w8, [sp, #0xa4]
0xfffffff00ab01628  cmp     w8, w9
0xfffffff00ab0162c  csel    w20, w8, w9, lo
```

Error path `0xfffffff00ab02140`: builds the log arguments (`"spaceman_iterate_free_extents_internal"`
at `0xfffffff007dbbe7a`, line `0xeb4`, format at `0xfffffff007dbbf3c`), calls the logger at
`0xfffffff00ab02170`, then sets `w25 = 0x16` (`EINVAL`, `0xfffffff00ab02178`) and returns.

Pseudocode (27.3):

```c
uint32_t v59 = *(uint32_t*)(*(uint64_t*)(sp - 0x1f0) + 0x24);
*(uint64_t*)(sp - 0x1b8) = v58;
uint32_t v60 = v59 - v58;
if (v59 < (uint32_t)v58) {
    ... "chunk info index %u out of range for cib %u chunk info count %u\n" ...
    v20 = 0x16; v27 = 1; ...
}
```

The fix is exactly the missing `index <= count` predicate (the same value pair that 27.2
subtracted). Apple's advisory calls it an OOB write addressed with improved input
validation; the 27.2 defect is the unchecked chunk-info index feeding both the source walk
and the copy bound.

## 2. CoreIO — CVE-2026-132539 (OOB read, USB device) [PROVEN fix, CONFIRMED CVE]

**Name caveat:** "CoreIO" is an advisory component name, not a binary name. There is no
`CoreIO` kext, dylib or string in either build (`zword kernel --view kexts --query Core` and a
`strings` grep over both caches and the 27.3 kernelcache return nothing). The only USB-stack
fix in this window with a descriptor-length validation shape is in
`com.apple.driver.AppleUSBLightningAdapter` (the USB host-side Lightning adapter kext), so
that is the candidate. `com.apple.driver.usb.cdc.ncm` is a secondary candidate (see negatives).

`zword diff` census for the kext: matched 137, **changed 5**, identical 132, 9 ambiguous
groups. The changed pair carrying the fix:

- 27.2 `0xfffffff009b45c78` → 27.3 `0xfffffff009b81f58`
  (`AppleUSBLightningAdapterBOS::_getCapabilityData(StandardUSB::BOSDescriptor const*)`,
  name from the ipsw-diffs function list; the extracted kext is stripped).

### 27.2 (vulnerable) — only a 0x52 gate

`0xfffffff009b45dac`:

```
0xfffffff009b45dac  cmp     w9, #0x52          ; bLength
0xfffffff009b45db0  b.lo    0xfffffff009b45de0 ; shorter -> log path
0xfffffff009b45db4  mov     w8, #0x51
...
```

The descriptor's `bLength` was compared only against `0x52` before reading the capability
word at `+0x14`; the `0x37..0x51` range fell through to a log path that still consumed the
capability word (and the MikeyBus sub-descriptor fields) with no length agreement. The base
length `0x37` was never enforced, and the bit-3-dependent length (`0x51`) was only logged
after the fact.

### 27.3 (fixed) — required length computed and enforced

`0xfffffff009b82040`:

```
0xfffffff009b82040  ldrb    w0, [x19]          ; bLength
0xfffffff009b82044  cmp     w0, #0x36
0xfffffff009b82048  b.ls    0xfffffff009b82114 ; <= 0x36 -> log "expectedDescriptorBaseLength 0x37"
0xfffffff009b8204c  ldr     w8, [x19, #0x14]!  ; capability word
0xfffffff009b82050  tst     w8, #0x8
0xfffffff009b82054  mov     w9, #0x51
0xfffffff009b82058  mov     w10, #0x37
0xfffffff009b8205c  csel    w9, w10, w9, eq    ; required = (cap & 8) ? 0x51 : 0x37
0xfffffff009b82060  cmp     w9, w0
0xfffffff009b82064  b.hi    0xfffffff009b82120 ; required > bLength -> log
```

New log strings (27.3): `"Invalid platform descriptor length! (bLength: %u,
expectedDescriptorBaseLength: %u)"` and `"Invalid platform descriptor length for MikeyBus
info! (bLength: %u, expectedDescriptorLength: %u)"`. The small helper at
`0xfffffff009b847ec` (27.2 `0xfffffff009b48510`, 44 → 60 bytes) is the base-length logger:
new-side it takes `bLength` and stores `0x37` as the expected value.

This is an attacker-controlled USB descriptor length used to gate reads of capability data
— the OOB-read shape of the advisory line.

## 3. WebRTC — CVE-2026-132513 (improved checks → process memory disclosure) [PROVEN]

`libwebrtc.dylib` belongs to WebKit **625.2.8.10.6** → **626.1.17.10.7** (WebCore subframework;
the whole library is version churn, so only the named fix is usable as evidence).

`zword find-string` on 27.3 resolves the new bounds strings to
`webrtc::video_coding::H264SpsPpsTracker::CopyAndFixBitstream` (**27.3 `0x2c505fa74`**,
27.2 `0x2be694964`) and `webrtc::H26xPacketBuffer::FixH264Packet` (27.3 `0x2c506b0ec`):

```
"PPS or SPS id out of bounds: pps_id="  0x2c5a88076
"SPS id out of bounds: "               0x2c5a8805f
" sps_id="                             0x2c5a8809b
```

### 27.3 (fixed) — three new predicates

In `CopyAndFixBitstream`:

```
0x2c505fbe4  cmp     w8, #0xff
0x2c505fbe8  b.hi    0x2c505fea8       ; sps_id > 0xff -> log
0x2c505fbf0  cmp     w19, #0x20
0x2c505fbf4  b.hs    0x2c505fea8       ; sps_id >= 32 -> log
...
0x2c505fb44  cmp     w8, #0x20
0x2c505fb48  b.hs    0x2c506038c       ; pps_id >= 32 -> log
```

The `0x20` bound is the fixed 32-entry SPS/PPS table; the ids come straight from the H.264
NAL (`nal[1]` / `nal[2]`), i.e. from the media stream.

### 27.2 (vulnerable) — no bounds check

In the 27.2 function (`0x2be694964`) there is **no `cmp w?, #0x20` and no `cmp w?, #0xff`
anywhere**: an instruction dump of the whole function contains zero such compares, and the
`zword diff --view pair` between the builds lists the new predicate blocks
(`0x2c505fb40`, `0x2c505fbe0`, `0x2c505fbec`) as *added* with no old counterpart. 27.2
loads `nal[1]`/`nal[2]` and uses them to index the tracker's fixed arrays directly (only the
`"No PPS id in IDR nalu."` check existed).

## 4. libxslt — CVE-2026-125350 (double free → memory corruption) [PROVEN]

`/usr/lib/libxslt.1.dylib` **22.0.0.0.0** → **22.1.0.0.0**. `zword diff`: matched 389,
**changed 11**, identical 378. The only function whose *size* changed is
`_xsltTestCompMatchDirect` (**27.2 `0x2ca95caf0`** 560 B → **27.3 `0x2d14f2af0`** 568 B);
ten more functions changed in place (the extension-registry lookups
`_xsltExtModuleFunctionLookup`, `_xsltExtModuleTopLevelLookup`,
`_xsltExtModuleElementLookup`, `_xsltExtModuleElementPreComputeLookup`,
`_xsltExtModuleRegisterDynamic`, `_xsltRegisterExtPrefix`, `_xsltRegisterExtModuleFull`,
plus `_xsltCompileAttr`, `_xsltNumberComp`, `_xsltRunStylesheetUser`).

### 27.2 (vulnerable) — store over a possibly-populated cache slot

`0x2ca95cc44`:

```
0x2ca95cc44  ldr     x10, [x21, #0x100]    ; template-match cache
0x2ca95cc48  ldrsw   x11, [x23, #0x30]
0x2ca95cc4c  add     x11, x11, x11, lsl #1
0x2ca95cc50  str     x20, [x10, x11, lsl #3] ; cache[idx] = new  (no check of old value)
```

and the only free is on the exit path, guarded by a predicate computed at function entry:

```
0x2ca95ccd4  cbnz    w8, 0x2ca95cce4        ; w8 = (cache[idx] was NULL) from entry
0x2ca95ccd8  b       0x2ca95ccec
0x2ca95ccdc  mov     w19, #0x0
0x2ca95cce0  tbz     w8, #0x0, 0x2ca95ccec
0x2ca95cce4  mov     x0, x20
0x2ca95cce8  bl      0x2d00284b0            ; free()
```

The slot can be repopulated during the recursive pattern match call inside the function
(`sub_2d0028480`), so the entry-time predicate no longer describes the slot at store time:
the overwritten entry leaks, and the same object can be freed twice / used after free.

### 27.3 (fixed) — re-read the slot, free what is actually there

`0x2d14f2c2c`:

```
0x2d14f2c2c  ldr     x10, [x21, #0x100]
0x2d14f2c30  ldrsw   x11, [x23, #0x30]
0x2d14f2c34  add     x8, x11, x11, lsl #1
0x2d14f2c38  ldr     x0, [x10, x8, lsl #3]   ; slot value NOW
0x2d14f2c3c  cbz     x0, 0x2d14f2c4c
0x2d14f2c40  bl      0x2d8029570            ; free(slot)
0x2d14f2c44  ldr     x10, [x21, #0x100]     ; reload after free
0x2d14f2c48  ldrsw   x11, [x23, #0x30]
0x2d14f2c4c  mov     w8, #0x0
0x2d14f2c50  mov     w9, #0x0
0x2d14f2c54  add     x11, x11, x11, lsl #1
0x2d14f2c58  str     x20, [x10, x11, lsl #3] ; cache[idx] = new
```

This is exactly the double-free class the advisory names (WebKit Bugzilla 330608), and
libxslt is the only xslt carrier in the window.

## 5. Always-On Processor — CVE-2026-132547, CVE-2026-145399 [UNMAPPED]

Checked surface (both builds):

| Image | 27.2 | 27.3 | Result |
|---|---|---|---|
| `com.apple.driver.AppleAOPAudio` (kext) | 600.1 | 600.1 | CStrings diff is timestamps only (`20:57:12/14` → `20:22:04/16`, `Oct 13` → `Nov 17`); no code change |
| `com.apple.driver.AppleAOPHaptics` (kext) | 1010.2 | 1020.2 | `zword diff`: 158 matched, **4 changed**, 154 identical; all four are `changes:["strings"]` at 950–991 confidence (version/build strings), no instruction change |
| `com.apple.driver.AppleAOPAD5860` (kext) | 1010.2 | 1020.2 | `zword diff`: 119 matched, **0 changed**, 119 identical |
| `com.apple.driver.AppleAOP2` (kext) | 1.0 | 1.0 | unchanged |
| `com.apple.driver.AOPTouchKext` (kext) | 314 | 314 | unchanged |
| `Firmware/AOP/aopfw-v59aop.RELEASE.im4p` | 3,321,881 B | 3,330,073 B | payload 3,321,856 → 3,330,048 B (8192 B larger). `aopf` payload is an encrypted `DNUB` container: no plaintext strings, no Mach-O header, nothing static to diff. |

The AOP processor firmware is the only AOP artifact that actually changed, and it is
encrypted; the host-side kexts carry no security-relevant code change. Both CVE lines stay
unmapped. Falsifier: a decrypted `aopfw-v59aop` payload would let the same sweep run; the
AOP firmware is not covered by the ipsw-diffs CStrings set.

---

## Negatives and the rest of the census

- **IOUSBHostFamily** (`1617.40.10.0.0` → `1617.60.7.0.0`): `zword diff` matched 1956,
  changed 16, added 1, removed 1, 105 ambiguous groups. The 16 changed functions are
  dominated by the `IOUSBHostDevice::setConfigurationGated` refactor (log-argument layout and
  call-target renumbering); no descriptor-length or index bounds predicate was added. Honest
  negative for the CoreIO line.
- **`com.apple.driver.usb.cdc.ncm`** (`404.40.4.0.0` → `404.60.4.0.0`): +5 functions and
  one new string `"enableExtendedCapabilityMode"`; a capability-mode feature, not a bounds
  check. Secondary candidate only.
- **`com.apple.driver.AppleUSBDeviceMux`**, **`com.apple.driver.AppleUSBLightningAdapter`**'s
  siblings in `USB/`, **`AppleSynopsysUSBXHCI`** / **`USB40XHCI`**: CStrings changes are
  timestamps and log strings (XHCI adds DART error handling strings); no OOB-shape fix.
- **APFS userland** `slurpAPFSMeta` also changed in the window (`MACHOS/filesystem/.../apfs.fs`),
  but the kext carries the only new bounds-style error string; the userland tool is not
  app-reachable input in the same way.

## How to reproduce

```bash
# kernel kexts
ipsw kernel extract <kernelcache-27.2> com.apple.filesystems.apfs -o old
ipsw kernel extract <kernelcache-27.3> com.apple.filesystems.apfs -o new
zword diff old/com.apple.filesystems.apfs new/com.apple.filesystems.apfs --view summary
zword find-string new/com.apple.filesystems.apfs "chunk info index"
zword decompile new/com.apple.filesystems.apfs 0xfffffff00ab0113c --text
zword decompile old/com.apple.filesystems.apfs 0xfffffff00aac04d0 --text
zword instructions-at <binary-id> 0xfffffff00ab01608 --count 8

# userspace
ipsw dyld extract <dsc-27.2> /usr/lib/libxslt.1.dylib -o old
ipsw dyld extract <dsc-27.3> /usr/lib/libxslt.1.dylib -o new
zword diff old/libxslt.1.dylib new/libxslt.1.dylib --view changed
zword decompile old/libxslt.1.dylib _xsltTestCompMatchDirect --text
zword decompile new/libxslt.1.dylib _xsltTestCompMatchDirect --text
```

Addresses are preferred vmaddrs in each extracted image; they are stable per image and
version but not comparable across builds.
