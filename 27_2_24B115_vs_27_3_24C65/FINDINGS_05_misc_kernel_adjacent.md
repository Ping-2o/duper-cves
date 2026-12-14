# FINDINGS - misc kernel adjacent

Group source: `05_misc_kernel_adjacent`. One file per category; each section below is one agent report.


---

## MISC_KERNEL.md

# MISC_KERNEL.md — Kernel-adjacent misc: Logging / IOHIDFamily / SMB / IOThunderboltFamily / CoreAccessories / Pro Res, 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by autonomous AI agents; expect slop and
> re-verify before trusting any line. Authorized research on the owner's devices and Apple's
> publicly-shipped firmware, aimed at coordinated disclosure. Every claim cites a checkable
> artifact (bundle, version, vmaddr, both-side excerpt) or carries an explicit lower grade.
> Nothing here is a weapon; no PoC artifact is included.

**Scope:** iOS 27.2 RC (24B115) → 27.3 (24C65), iPhone17,5. Advisory
<https://support.apple.com/en-us/150141> lines for Logging, IOHIDFamily, SMB,
IOThunderboltFamily, CoreAccessories and Pro Res. Grades: **PROVEN** = both-side instruction
receipt for the exact check; **CONFIRMED** = both-side function receipt + the named refusal
string; **SHAPE** = fix-shape and impact match, exact CVE assignment not provable;
**UNMAPPED** = no site localized.

---

## 0. Assets and version receipts

Binaries were pulled from the two kernelcaches (`ipsw kernel extract`) and the two dyld shared
caches (`ipsw dyld extract`), then diffed with `zword diff` (zword 0.2.2, own `--store`).
Kernelcaches: `.../24B115__iPhone17,5/kernelcache.release.v59.decompressed` and
`.../ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`. Dyld caches:
`.../24B115__iPhone17,5/dyld_shared_cache_arm64e` and `.../273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e`.

| Component | Binary | 27.2 (24B115) | 27.3 (24C65) | Receipt |
|---|---|---|---|---|
| Logging | `libsystem_trace.dylib` | 1966.40.15.0.2 | **1966.60.8** | `ipsw dyld info --dylibs`; `@(#)PROGRAM:trace PROJECT:libtrace-…` string |
| Logging | `LoggingSupport` | 1966.40.15.0.2 | **1966.60.8** | same |
| Logging | `liblog_location.dylib` | 3186.0.22.0.0 | **3188.0.11.0.2** | same |
| IOHIDFamily | `com.apple.iokit.IOHIDFamily` | 2.0.0 | 2.0.0 | `ipsw kernel kexts` |
| SMB | `SMBClientEngine` | 155.0.0.0.0 | 155.0.0.0.0 | `ipsw dyld info --dylibs` (no bump) |
| SMB | `SMBClientProvider` / `SMBSearch` | 249.0.0.0.0 | 249.0.0.0.0 | same |
| IOThunderboltFamily | `com.apple.iokit.IOThunderboltFamily` | 9.3.3 | 9.3.3 | `ipsw kernel kexts` |
| CoreAccessories | `CoreAccessories` (+ all CoreAccessories plugins) | 1219.42.3.0.0 | **1219.60.11.0.0** | `ipsw dyld info --dylibs` |
| Pro Res | `AppleProResHWDecoder.videodecoder` | 600.53.0.0.0 | **602.0.0.0.0** | `ipsw dyld info --dylibs` |
| Pro Res | `AppleProResHWEncoder.videoencoder` | 600.53.0.0.0 | **602.0.0.0.0** | same |
| Pro Res | `AppleProResSWDecoder/SWEncoder` | 60623.0.0.0.0 | 60623.0.0.0.0 | same (no bump) |
| Kernel | `com.apple.kernel` | 13432.42.3.0.0 | 13432.62.1.0.0 | ipsw-diffs `com.apple.kernel.md` |

There is **no smbfs kext** in the iPhone17,5 kernelcache (318 kexts listed; only
`com.apple.filesystems.apfs/lifs/tmpfs`). SMB is userspace (`smbclientd` + SMBClientEngine/
Provider/Search); `smbclientd` itself is not in the dyld shared cache.

---

## 1. Advisory lines (verbatim)

| Component | CVE | Apple impact / fix line |
|---|---|---|
| Logging | CVE-2026-132508 (Stefan Esser, Calif) | **race condition**, improved state handling; unexpected system termination or **read kernel memory** |
| IOHIDFamily | CVE-2026-113927 | **redaction of sensitive information**; app may leak sensitive kernel state |
| SMB | CVE-2026-145387 (Apple) | **use after free**, memory management; termination or **corrupt kernel memory** |
| SMB | CVE-2026-132557 (Roman Zabicki) | **integer overflow**, input validation; termination or **read kernel memory** |
| IOThunderboltFamily | CVE-2026-132555 (yarshure) | **use after free**, memory management; unexpected system termination |
| CoreAccessories | CVE-2026-132467 (Apple, Jonghoon Han, Harrison Schmidt, Andrey Chernykh) | **heap buffer overflow**, bounds checking; termination or corrupt process memory |
| Pro Res | CVE-2026-132434 (Aviv Grafi, Meta Product Security, HajiM, 章鱼哥@aipy) | **out-of-bounds write**, input validation; termination or corrupt process memory |

Priority by wording: Pro Res (OOB write) and SMB 145387 (UAF → kernel memory) > Logging
(read kernel memory) > IOHIDFamily (kernel state leak) > Thunderbolt (UAF, termination).

---

## 2. Pro Res — `AppleProResHWDecoder.videodecoder` 600.53 → 602.0 (CVE-2026-132434, PROVEN)

The HW decoder is the carrier: it is the only Pro Res binary with new refusal strings
(SW decoder/encoder versions did not bump; the HW encoder bumped but its strings diff is empty).
Two independent input-validation checks were added, both matching "OOB write addressed with
improved input validation".

### 2.1 Subframe slice extent vs frameSize

| | 27.2 | 27.3 |
|---|---|---|
| Function | `ProResDecoder_GetSubFrameInfo` | same |
| vmaddr | `0x2c58392cc` | `0x2cc3e0354` |
| Pair similarity | 466 (`instructions,call_targets,strings,constants,size`) | |

27.2 computed the slice extent and, when it overran the frame, **only logged** and kept writing:

```
if (*(uint32_t*)(sp - 0x60 + v12) + ((uint64_t)*(uint32_t*)((uint64_t)(x4 + 7) + v12) << 1) + 8 > (uint32_t)x3) {
    v13 = <log>(g_2d8097a28, 0x10);
    ...
    v16 = x3;
    if (v1 != 0) {
        uint32_t v17 = v3 + 8;          // <-- continues into the write loop
        v18 = 0; v19 = 0;
```

27.3 turns the same compare into a bail-out that sets an error flag and stops:

```
if (*(uint32_t*)(sp - 0x70 + v12) + ((uint64_t)*(uint32_t*)((uint64_t)(x4 + 7) + v12) << 1) + 8 > (uint32_t)x3) {
    v13 = <log>(g_2d80f9238, 0x10);
    ...
    if (v1 == 0) {
        v13 = x0;
        *(uint8_t*)x4 = 1;             // <-- error flag
        v14 = 0; v15 = x5;
        break;                        // <-- no write
    }
```

New string (27.3 only): `ERROR AppleProResHW (0x%x): %d: %s(): Slice data for subframe %d picture %d exceeds frameSize %u`
at `0x2cc462fc8`, referenced from `0x2cc3e0650` in `0x2cc3e0354` (`zword find-string`).

### 2.2 Subframe count cap

| | 27.2 | 27.3 |
|---|---|---|
| Function | `ProResDecoder_GetSubFramePictureSliceInfo` | same |
| vmaddr | `0x2c583a0a0` | `0x2cc3e1214` |
| Pair similarity | 330 (`instructions,call_targets,constants,size`) | |

27.2 divided a wrap-prone sum with no upper bound on the resulting count:

```
uint32_t v6 = v2 - 1 + v5;
uint64_t v7 = udiv(v6, v5);
...
if (v6 >= v2 - 1) { ... }
```

27.3 caps the count at 8 and returns an error (`0xe00002d1`, a new constant):

```
uint32_t v6 = v2 + v5 - 1;
uint64_t v7 = udiv(v6, v5);
if ((uint32_t)v7 > 8) {
    if (<log>(...) == 0) return 0xe00002d1;
    ProResDecoder_GetSubFramePictureSliceInfo(x6, v7);
    return 0xe00002d1;
}
if (v5 <= v6) { ... }
```

New string (27.3 only): `ERROR AppleProResHW (0x%x): %d: %s(): number of subframes (%d) exceeds maximum limit`
at `0x2cc462f1b`, referenced from `0x2cc3e9a70` in `ProResDecoder_GetSubFramePictureSliceInfo.cold.1`
(`0x2cc3e9a3c`).

**Grade PROVEN** for "ProRes HW decoder added input validation on subframe count and slice
extent"; the CVE-to-site assignment is direct because the advisory names Pro Res and the only
Pro Res changes are these two gates.

---

## 3. CoreAccessories — `CoreAccessories` 1219.42.3 → 1219.60.11 (CVE-2026-132467, SHAPE)

Every CoreAccessories plugin in the cache was extracted and diffed. The framework itself has
only 5 changed functions (none bounds-related; the only new strings are `ACCHWComponentAuth
displayAuth*` feature work). The only plugin with size-changing (real code) functions is the NFC
transport, and the only genuine validation gate in the whole set is:

| | 27.2 | 27.3 |
|---|---|---|
| Function | `-[AccessoryTransportPluginNFC _getAccessoryType:]` | same |
| vmaddr | `0x246e52e80` | `0x24be142e8` |
| Pair similarity | 702 (`instructions,call_targets,size`) | |

27.2 returned the accessory-supplied type byte unchanged (`return v2;`). 27.3 validates it
against the known set before returning:

```
uint8_t v6 = (uint8_t)local_34;
if (v6 <= 0x40) {
    if (v6 == 3) { ... }
    else if (v6 != 0x16) { if (v6 != 0x39) v2 = 0; }
    return v2 & 0xff;
}
```

The advisory's heap overflow is "improved bounds checking" on accessory data; this is a
type-value whitelist on the NFC transport, the closest match in the component. It is **not** a
receipted heap-capacity compare, so the grade is SHAPE (strong), not CONFIRMED.

Other checked surfaces with negatives: `CoreAccessories` framework (5 changed, none bounds),
`HID.feature` (1 changed, address churn), `USBHost.transport` (9 changed, churn),
`IOAccessoryManager.transport` (51 changed, all ≥968 similarity = relocation churn),
`Platform-Bluetooth` (4), `Communications-iOS` (3), `IOKit.platform` (5), `System.platform` (3),
`BLEPairing-iOS` (5), `OOBBTPairing-iOS` (1), `CoreAccessoriesFeatures` (1). `AssistiveTouch-iOS`,
`Navigation-iOS`, `WiFiSharing` and `liblog_coreacc` are identical.

---

## 4. IOHIDFamily — `com.apple.iokit.IOHIDFamily` 2.0.0 → 2.0.0 (CVE-2026-113927, SHAPE)

`zword diff`: 2543 matched, **11 changed**, 2 added (16-byte thunks at `0xfffffff00a1cc4d0`/
`0xfffffff00a1cc4e0`), 0 removed, 185 ambiguous groups, 427/428 unmatched.

Strings delta: `+ MaxEventSize`, `+ isApprovedCarPlayDevice`, `− isApprovedCarPlayDeviceHIDRMDeviceState`
(a rename). `MaxEventSize` is referenced from the changed pair `0xfffffff00a142938 →
0xfffffff00a1805b8`; `QueueSize` from seven functions including `0xfffffff00a1805b8` and
`0xfffffff00a1829cc`.

The 11 changed pairs are dominated by global-address churn (the kext's whole data section
moved); the property-table builders gained `QueueSize`/`MaxEventSize` entries, and one dispatch
pair (`0xfffffff00a173b74 → 0xfffffff00a1b187c`) changed a callee argument from a fixed index to
a computed value. No store-masking / zero-fill site that would implement "redaction of sensitive
information" was isolated, so the grade is SHAPE: the kext changed, the new property names are
receipted, but the redaction primitive is not proven.

---

## 5. IOThunderboltFamily — `com.apple.iokit.IOThunderboltFamily` 9.3.3 → 9.3.3 (CVE-2026-132555, SHAPE)

`zword diff`: 5219 matched, **121 changed**, 2 added, 0 removed, 307 ambiguous groups.

Exactly one pair has real code added:

| | 27.2 | 27.3 |
|---|---|---|
| Function | `IOThunderboltConfigCommand` worker (stripped) | same |
| vmaddr | `0xfffffff00a43d404` | `0xfffffff00a47cc14` |
| Pair similarity | 783 (`instructions,call_targets,strings,constants,size`) | |

New strings (27.3 only) add `foreign_topology_id = %d` to the config-command status log and a
new line: `IOThunderboltConfigCommand - route mismatch on foreign topology ID for a topology
discovery probe - treating as inconclusive, not rejecting`. Constants 0x310/0x804 removed,
0x128 added.

This is route/topology matching hardening, not an obvious use-after-free primitive (no
retain/release or null-after-free delta was isolated). The remaining 120 changed pairs are
relocation churn (similarity ≥ 937 except this one). Grade SHAPE: the kext changed and the one
semantic change is localized, but the UAF itself is not reconstructed.

---

## 6. SMB — `SMBClientEngine`/`SMBClientProvider`/`SMBSearch` (CVE-2026-145387, CVE-2026-132557, UNMAPPED)

Checked surface, with the negatives:

| Binary | Versions | zword result |
|---|---|---|
| `SMBClientEngine` | 155.0.0.0.0 → 155.0.0.0.0 | 1284 matched, **1 changed** (`_smb2fs_smb_copyfile_stream` 0x2a7f50830→0x2af1b8830, sim 998); its only hunks are relocated call targets/globals — same instruction sequence |
| `SMBClientProvider` | 249.0.0.0.0 → 249.0.0.0.0 | 45 matched, **0 changed** (all identical) |
| `SMBSearch` | 249.0.0.0.0 → 249.0.0.0.0 | 1410 matched, **2 changed** (`-[wspQueryIn makePrimaryCnodeRestriction]` 0x2a7f84efc→0x2af1ecefc sim 992, `-[wspQueryIn makeSecondaryCnodeRestriction]` 0x2a7f85348→0x2af1ed348 sim 998); both are pure relocation churn |

No smbfs kext exists in the kernelcache; `smbclientd` (the SMB daemon named in the kernel's
sandbox strings) is not in the dyld cache and was not in the provided sources. The two CVE lines
are therefore **UNMAPPED** with an honest negative: every SMB binary reachable in these builds is
semantically unchanged. This is not a claim that SMB is unfixed.

---

## 7. Logging (CVE-2026-132508, UNMAPPED)

Checked surface:

- `libsystem_trace.dylib` 1966.40.15.0.2 → 1966.60.8: `zword diff` 385 matched, **8 changed**,
  0 added/removed, 0 unmatched. The eight pairs (`_os_log_impl_flatten_and_send` sim 998,
  `_os_state_request_for_self` 991, `_os_state_request_for_self_block_invoke` 994,
  `_os_log_type_enabled` 985, `_os_trace_info_enabled` 985, `_os_signpost_id_make_with_pointer`
  979, `__os_log_preferences_load_base_sysprefs_file` 988, `-[OS__os_metric dealloc]` 958) differ
  only by relocated globals/call targets; no added lock, atomic or bounds compare was isolated.
- `LoggingSupport` 1966.40.15.0.2 → 1966.60.8: 1821 matched, **112 changed**; the largest real
  restructure is `_uuidpath_resolve_fd` `0x1c30c3c98 → 0x1c42cccb8` (sim 736), where 27.3 moves
  the `_uuidpath_pathcache_add` under the freshly-mapped-header path and reworks the error
  return. `_uuidpath_map_header_fd` and `__resolve_uuid_slow_single` also changed size. This is
  race-shaped (log-archive path/header cache) but is userspace log reading, not kernel memory.
- `liblog_location.dylib` 3186.0.22 → 3188.0.11: 83 matched, 3 changed, one formatter
  (`-[CLLogFormatter JSONObjectWith_CLSensorRecorder_Types__DataType:info:]`, sim 922).
- `com.apple.kernel` 13432.42.3 → 13432.62.1: the kernel proper also changed (21809 functions,
  +146 CStrings incl. `oslog_metadata_version` / `site.struct os_log_metadata_entry`), but a
  whole-kernel function diff was not attempted; the kernel's OSLog changes were not localized.

Grade **UNMAPPED**: the Logging binaries all bumped, but the exact race-condition check was not
isolated with a both-side receipt.

---

## 8. Mapping table

| CVE | Component | Assigned site(s) | Grade |
|---|---|---|---|
| CVE-2026-132434 | Pro Res | `ProResDecoder_GetSubFrameInfo` `0x2c58392cc`→`0x2cc3e0354`; `ProResDecoder_GetSubFramePictureSliceInfo` `0x2c583a0a0`→`0x2cc3e1214` | **PROVEN** |
| CVE-2026-132467 | CoreAccessories | `-[AccessoryTransportPluginNFC _getAccessoryType:]` `0x246e52e80`→`0x24be142e8` (type whitelist) | SHAPE |
| CVE-2026-113927 | IOHIDFamily | kext changed (11 pairs); `MaxEventSize`/`QueueSize` properties `0xfffffff00a1805b8`; no redaction site isolated | SHAPE |
| CVE-2026-132555 | IOThunderboltFamily | `IOThunderboltConfigCommand` `0xfffffff00a43d404`→`0xfffffff00a47cc14` (foreign-topology route logic) | SHAPE |
| CVE-2026-145387 | SMB | none localized (all SMB dylibs semantically unchanged; no smbfs kext) | UNMAPPED |
| CVE-2026-132557 | SMB | none localized (same checked surface) | UNMAPPED |
| CVE-2026-132508 | Logging | none localized (libsystem_trace churn only; LoggingSupport resolver restructured) | UNMAPPED |

---

## 9. Craft recipes (crash-oracle only)

- **132434 (Pro Res HW decoder):** a ProRes frame whose picture header declares more subframes
  than 8, or whose per-subframe slice offsets/sizes overrun the declared frameSize. Vulnerable
  27.2 divides the subframe count with a wrap-prone sum and writes the slice payload anyway;
  27.3 refuses with "number of subframes (%d) exceeds maximum limit" / "Slice data for subframe
  %d picture %d exceeds frameSize %u". Feed through the VideoToolbox ProRes decoder
  (`AppleProResHWDecoder`) with a crafted `.mov`.
- **132467 (CoreAccessories NFC):** an NFC accessory/tag whose accessory-type byte is outside
  {3, 0x16, 0x39} (or > 0x40). 27.3 normalizes it to 0; 27.2 propagated it downstream. Exact
  sink not proven.
- **132555 (Thunderbolt):** a topology-discovery probe against a foreign topology ID whose
  route mismatches. 27.3 treats it as inconclusive instead of rejecting; the UAF itself is not
  reconstructed.
- **113927 (IOHIDFamily):** not enough localized data; would be exercised through HID event /
  property reads from an app client.
- **SMB / Logging:** no recipe possible from the localized data (no semantic fix localized).

---

## 10. Honest negatives

- SMB: both CVE lines UNMAPPED. SMBClientEngine/Provider/Search are semantically unchanged
  between builds (only address churn); there is no smbfs kext; `smbclientd` was not in the
  provided sources.
- Logging: UNMAPPED. All carriers bumped, but libsystem_trace's 8 changed functions are
  relocation churn and the LoggingSupport resolver restructure could not be tied to the race by
  a both-side receipt.
- IOHIDFamily: no redaction primitive isolated; only property-name changes are receipted.
- IOThunderboltFamily: the single semantic change is route-matching logic, not a UAF site.
- CoreAccessories: the NFC type whitelist is the only added validation; it is not a receipted
  heap-capacity compare.
- `zword diff` function indexes were reported partial for the kexts, so functions it missed are
  in neither the identical nor the changed list.
- Addresses are image vmaddrs from these extractions and will not match a differently based
  extraction.
