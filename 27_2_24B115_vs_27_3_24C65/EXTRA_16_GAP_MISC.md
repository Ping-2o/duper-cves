# GAP_MISC.md — ANE-relevant hits in the non-KEXTS/DYLIBS/FIRMWARE parts of the 27.2 → 27.3 diff repo

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware; coordinated
> disclosure. Every claim cites a checkable artifact (repo file + line, version string, symbol or
> string). Re-verify before trusting.

**Question:** in the `Ping-2o/ipsw-diffs` 27.2 (`24B115`) → 27.3 (`24C65`) diff for iPhone17,5,
what ANE-related changes exist outside `KEXTS/`, `DYLIBS/` and `FIRMWARE/`, and are they already
accounted for by `01_apple_neural_engine/` and `15_ane_userspace/`?

**Repo:** `https://api.github.com/repos/Ping-2o/ipsw-diffs/contents/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17%2C5`
Files swept: `README.md`, `Entitlements.md`, `status.json` (`complete:true`, no failed/skipped
sections), and the listings/diffs under `FILES/`, `IBOOT/`, `MACHOS/`, `FEATURES/` (the
`MACHOS/filesystem.Updated.md`, `FILES/filesystem.NEW.md`, `FILES/filesystem.Removed.md`,
`FILES/SystemOS.NEW.md`, `FILES/AppOS.NEW.md` aggregates were downloaded in full and grepped).

**Search terms:** `ANE`, `Neural`, `Espresso`, `CoreML`, `H16`, `H11`, `aned`, `ANECompiler`,
`ANEServices`, `ane` (case-insensitive, then false positives filtered: `lane`, `plane`, `mean`,
`language`, `MFAANetwork`, `Octane`, `LighthouseCoreML`, …).

---

## 1. Hit summary

| # | Source | Hit | Kind | Verdict |
|---|--------|-----|------|---------|
| H1 | `README.md` §Firmware | ANE firmware renamed `h17_ane_fw_theia_d9x.im4p` → `h17_ane_fw_theia_d9x_release.im4p` | firmware packaging | **no** — accounted in `01/ANE_FIRMWARE.md` |
| H2 | `MACHOS/filesystem.Updated.md` | `aned`, `ANECompilerService`, `ANELargeModelCompilerService`, `ANEStorageMaintainer` updated 382.101.2 → 382.200.3 | userspace ANE stack | **security-relevant (hardening)** — only partially accounted |
| H3 | `MACHOS/filesystem.Updated.md` | `CoreMLOdie/…/CostModelSegmenter` 3605.3.1 → 3610.3.1 | CoreML cost model | **no** — 1 function, size-only change |
| H4 | `Entitlements.md` | NEW `MagnifierAngelExtension` carries ANE entitlements (`aned.private.*`, `appleneuralengine[.private]`, `ts.ane-client`) and `H15ANEInDirectPathClient` | new ANE client | **feature / attack surface** — not in 01/15 |
| H5 | `Entitlements.md` | NEW `perceptiond`, `wirelessperceptiond` carry `H11ANEInDirectPathClient` | new ANE client | **feature / attack surface** — not in 01/15 |
| H6 | `FILES/filesystem.NEW.md` | ANE-compiled model assets (`…/H17.bundle/ane_compile/…/model.hwx`, `*.espresso.*`, `coremldata.bin`) for EmbeddingCore md8→md10, MediaAnalysis, PerceptionDaemon | model data | **no** — asset/model churn |
| H7 | `FILES/filesystem.NEW.md` | NEW `/System/Library/SpaceAttribution/com.apple.aned.plist` | accounting config | **no** |
| H8 | `FEATURES/filesystem` | NEW `Perception.plist`, `ParavirtualizedCoreAI.plist`, `Unified/Domain/FoundationModels.plist` | feature flags | **feature** — no ANE flag toggles |
| H9 | `IBOOT/NEW` + `IBOOT/Removed` | `iboot`, `iboot_blob10/27/38.bin`, `AppleSMCFirmware.bin`, `RTKit.bin` | boot components | **no** — no ANE hits |
| H10 | `MACHOS/SystemOS`, `MACHOS/AppOS` | Safari/Moments/Nodes/libobjc images only | — | **no** — no ANE hits |
| H11 | `README.md` §Kexts | `com.apple.driver.AppleH16ANEInterface` updated | kext | out of scope here (covered by `01/`) |

No ANE binary was added or removed in `FILES/`; no existing binary gained or lost an ANE
entitlement (`grep '^[+-].*(aned|appleneuralengine|ane-client|ANEInDirectPath)' Entitlements.md`
returns nothing).

---

## 2. Detail

### H1. ANE firmware rename (`README.md` §Firmware, lines ~228-234, 377, 397)

```
### 🆕 NEW (1)
- `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p`
### ❌ Removed (1)
- `Firmware/ane/h17_ane_fw_theia_d9x.im4p`
```

This is the same ANE firmware image under the `_release` suffix (also in `FILES` §IPSW). It is a
`FIRMWARE/` entry, so out of scope here, but it is ANE and it is **already accounted for**:
`01_apple_neural_engine/ANE_FIRMWARE.md` compares `24A435` vs `24C65`, both 1,556,505 B, and names
the `_release` file explicitly. `ANE_FIRMWARE_COMMANDS.md` likewise states the command path is
unchanged in 27.3.

### H2. ANE userspace stack 382.101.2 → 382.200.3 (the main gap)

`MACHOS/filesystem.Updated.md` lines 1102-1104 and 1932 list four ANE binaries as **updated**:

| binary | version | functions | symbols | CStrings |
|---|---|---|---|---|
| `/usr/libexec/aned` | 382.101.2 → 382.200.3 | 2789 → 2853 | 4034 → 4187 | 1752 → 1858 |
| `ANECompilerService` | 382.101.2 → 382.200.3 | 313 → 369 | 959 → 1102 | 877 → 976 |
| `ANELargeModelCompilerService` | 382.101.2 → 382.200.3 | 313 → 369 | 959 → 1102 | 877 → 976 |
| `ANEStorageMaintainer` | 382.101.2 → 382.200.3 | 112 → 123 | 392 → 422 | 338 → 359 |

The diff adds a whole **compiled-model equivalence / cache subsystem** (new ObjC classes in all
four binaries, verbatim from `<repo>/<firmware>/MACHOS/filesystem/…/aned.md` etc.):

- `_ANECacheMaintenance` — `accessTimeForPath:`, `setAccessTime:forPath:`,
  `updateAccessTimeForPath:`, `isPath:safelyWithinDirectory:`,
  `removeEntriesAtPath:notAccessedFor:` (xattr-based access-time + `.trash` reclamation; replaces
  the old `setAccessTime:forModelFilePath:`).
- `_ANECompileContentKey` — `contentKeyForInputPath:options:modelType:`,
  `inputsDigestForPath:`, `inputsFingerprintForPath:`, `optionsDigestForOptions:`,
  `optionsToSkipList`.
- `_ANEEquivalenceIndex` / `_ANEEquivalenceResolution` — persistent index at
  `com.apple.ane.aned.equivalenceIndex`, `resolveContentKey:`, `recordContentKey:leafName:`,
  `evictContentKey:`, `_safeLeafPathForName:`, `_loadLocked`/`_saveLocked:`.
- `_ANEModelCacheManager` methods `equivalentCompiledModelForModel:csIdentity:options:modelAttributes:contentKey:inputsFingerprint:`,
  `recordEquivalenceForModel:…leafPath:`, `evictEquivalenceForModel:…`, `modelIdentityDirectoryForModel:bundleID:useSourceURL:`.
- `_ANEServer` `cacheEquivalenceEnabled`, `cacheEquivalenceApplicableForOptions:`.

New strings that mark it as explicitly hardened (all `+` lines):

```
"%@: identity path traversal rejected: %@"
"%@: refusing unsafe leafName=%{public}@"
"equivalence index entry rejected: unsafe leaf name %{public}@ in %{public}@"
"%@: procedures[%u] claims %u inputs / %u outputs, above the kANEMaxBuffers bound of %u; refusing the descriptor"
"%@: refusing the program descriptor: %@"
"%@: Model patching is only permitted on internal builds"
"compile-cache equivalence DISABLED by boot-arg %{public}@"
"compile-cache equivalence not enabled on %{public}@"
"Recovered compiled model by equivalence: leaf=%{public}@ dups=%lu csIdentity=%{public}@"
"%@: compile inputs changed while compiling; not recording leaf=%{public}@"
"%@: atomic write unavailable (%{public}@); writing the index in place from now on. A torn index is tolerable because an unparseable one is read as empty."
```

`_ANEProgramForLoad createSymbolMappingForProgram:error:` also replaced `createSymbolMapping`
(reordering to validate the program before building the symbol map).

**Why it is security-relevant:** the equivalence index maps attacker-influenced model
inputs/options to a compiled leaf on disk. The code's own new defences (leaf-name containment,
path-traversal rejection, input-fingerprint re-check, `kANEMaxBuffers` descriptor bound) are the
shape of a cache-poisoning / path-traversal / malformed-descriptor hardening, not a plain feature.
No CVE is claimed here: the strings are hardening evidence, not a named advisory.

**Why it is a gap:** `15_ane_userspace/ANE_USERSPACE.md` §2 acknowledges only a one-line
"asset-staging/cache-maintenance subsystem" for AppleNeuralEngine 382.101.2 → 382.200.3. Neither
`_ANEEquivalenceIndex`, `_ANECompileContentKey`, `cacheEquivalence*` nor the `kANEMaxBuffers`
descriptor bound appear in any `01/` or `15/` deliverable (grep for
`ANEEquivalence|contentKey|kANEMaxBuffers|cacheEquivalence|CacheMaintenance` → 0 hits in the
analysis bodies).

### H3. CostModelSegmenter (`CoreMLOdie`, 3605.3.1 → 3610.3.1)

Only `sub_1000024e4 : 256 -> 280` and same-size/changed-content sections. No strings, no new
symbols. The CoreML/Espresso dylibs themselves are unchanged semantically per
`15/ANE_USERSPACE.md` §2. **Verdict: no.** Not worth follow-up.

### H4. New ANE-entitled `MagnifierAngelExtension` (Entitlements.md ~491-651)

New in 27.3 (`/Applications/MagnifierAngel.app/Extensions/MagnifierAngelExtension.appex/…`).
Full entitlement plist includes:

```
com.apple.aned.private.ANEAccess.allow       com.apple.appleneuralengine
com.apple.aned.private.adapterWeight.allow   com.apple.appleneuralengine.private.allow
com.apple.aned.private.allow                 com.apple.security.ts.ane-client
com.apple.security.exception.iokit-user-client-class:
    IOSurfaceRootUserClient, H15ANEInDirectPathClient, IOSurfaceAcceleratorClient
com.apple.modelmanager.inference
```

This is an accessibility (Magnifier) extension that becomes an ANE and IOSurface/IOSurfaceAccelerator
client. **Verdict: feature / attack-surface expansion, not a fix.** It is not a gap in 01/15
(those cover the ANE kext/daemons/frameworks, not every entitled consumer), but it belongs in the
ANE client map if we maintain one. Note the entitlement names `H15ANEInDirectPathClient` on this
H16-class device — the user-client class string is legacy generation naming, as with `H11…` below.

### H5. New `perceptiond` / `wirelessperceptiond` with `H11ANEInDirectPathClient`

New binaries in 27.3 (`/usr/libexec/perceptiond`, `/usr/libexec/wirelessperceptiond`), each with
`H11ANEInDirectPathClient` in `com.apple.security.exception.iokit-user-client-class` (plus
`IOSurfaceRootUserClient`, `IOSurfaceAcceleratorClient`, `AGXDeviceUserClient`). These pair with
the NEW `Perception.plist` feature flags (§H8) and the new PerceptionDaemon ANE model assets
(§H6). **Verdict: feature / attack surface.** Same caveat as H4: the `H11…` class name is legacy
naming on an H16 device, not evidence of H11 silicon.

### H6. ANE-compiled model assets in `FILES/filesystem.NEW.md`

Examples (all `-` lines in the NEW list):

```
/System/Library/PrivateFrameworks/EmbeddingCore.framework/SystemSearch/v10.0.0/md10-text-encoder.mlmodelc/
    model.specialization.bundle/H17.bundle/ane_compile/multiprocedure/model.hwx
/System/Library/PrivateFrameworks/EmbeddingCore.framework/text_safety_md10_v1.espresso.{net,shape,weights}
/System/Library/PrivateFrameworks/MediaAnalysis.framework/mubb_md10.bundle/H17.bundle/ane_compile/multiprocedure/model.hwx
/System/Library/PrivateFrameworks/PerceptionDaemon.framework/face-landmarks.mlmodelc/model0.bundle/H17.bundle/main/main_ane/model.hwx
/System/Library/PrivateFrameworks/WirelessPerceptionRuntime.framework/{J255,Rave}MotionModel.mlmodelc/…
```

The matching md8/v8 assets are in `filesystem.Removed.md` (e.g. `v8.0.0/md8-*`,
`mubb_md8.bundle`, `text_safety_md8_v1.espresso.*`). This is model-version churn (md8 → md10), not
ANE code. **Verdict: no.** One naming note for later: the specialization bundle is `H17.bundle`
while our device analysis names the ANE `H16`; these bundles are shared across the whole rootfs
and are not device-specific, so this does not contradict the H16 finding — but do not use it as
evidence either way.

### H7. `com.apple.aned.plist` under SpaceAttribution

NEW data file. Space-attribution/accounting metadata for `aned`, not code. **Verdict: no.**

### H8. Feature flags (`FEATURES/filesystem`)

ANE-adjacent NEW flags fetched and read:

- `Domain/Perception.plist` — `antiSpoofing`, `applySpoofCheck`, `modelManagerAntiSpoofing`,
  `orchestrator`, all `FeatureComplete`. Pairs with H5/H6. **Feature.**
- `Domain/ParavirtualizedCoreAI.plist` — `enable_pv_delegate` = `FeatureComplete`. This is the
  feature side of `ParavirtualizedANE` (whose binary diff is covered by `15/`). **Feature.**
- `Unified/Domain/FoundationModels.plist` — empty `<dict/>`. No ANE flag.
- `Domain/FoundationModels.plist` (updated) adds only `PCCMetering` = `FeatureComplete` (private
  cloud compute metering, not ANE).

No new ANE/E5/H16/H17 feature toggles exist in the flag diff. **Verdict: feature, no ANE gap.**

### H9/H10. iBoot and the SystemOS/AppOS MachO sets

`IBOOT/NEW` = `AppleSMCFirmware.bin`, `RTKit.bin`, `iboot`, `iboot_blob10/27/38.bin` (mBoot
20457.42.5 → 20457.62.1); `IBOOT/Removed` = the 5 older counterparts. No ANE strings in the names.
`MACHOS/SystemOS` (21 updated) and `MACHOS/AppOS` (7 updated) are Safari/Moments/Nodes/libobjc
images. **Verdict: no.**

---

## 3. Cross-check against our deliverables

| hit | in `01_apple_neural_engine/`? | in `15_ane_userspace/`? | gap? |
|---|---|---|---|
| H1 firmware rename | YES (`ANE_FIRMWARE.md` §1, `ANE_FIRMWARE_COMMANDS.md`) | n/a | no |
| H2 382.200.3 ANE stack | no (kext/firmware scope) | **PARTIAL** — one-line mention of "asset-staging/cache-maintenance subsystem" in `ANE_USERSPACE.md` §2; no class/string detail | **YES (detail)** |
| H3 CostModelSegmenter | no | no | no (trivial) |
| H4 MagnifierAngelExtension ANE entitlements | no | no | not a 01/15 gap; add to client map if we keep one |
| H5 perceptiond/wirelessperceptiond ANE entitlements | no | no | same as H4 |
| H6 ANE model assets | no | no | no (model churn) |
| H7 aned SpaceAttribution plist | no | no | no |
| H8 feature flags | no | ParavirtualizedANE binary covered in `15/` | no |

One methodological gap: `15_ane_userspace/ANE_USERSPACE.md` §12.2 records `aned` as **not
obtainable** ("`/usr/libexec/aned` was not found … the dyld cache does not carry executables").
The diff repo now supplies aned's symbol/string diff for 27.2 → 27.3, so that limitation can be
lifted for the *diff* at least, even though the full aned binary is still unavailable locally
(it lives in the encrypted rootfs; only the dyld cache is extracted).

---

## 4. Gap list with verdicts

1. **G1 (security-relevant): ANE 382.200.3 equivalence/cache subsystem + descriptor bound is not
   documented in our ANE userspace deliverable.** Evidence: H2. The `kANEMaxBuffers` check
   (`procedures[%u] claims %u inputs / %u outputs, above the kANEMaxBuffers bound of %u; refusing
   the descriptor`) and the equivalence-index containment checks are the security-shaped parts.
   Action: extend `15_ane_userspace/` with a section on `_ANEEquivalenceIndex`,
   `_ANECompileContentKey`, `_ANECacheMaintenance`, `_ANEServer cacheEquivalence*`, and check
   whether the 27.2 side had an unguarded equivalent (the diff shows these as all-new symbols, so
   it is new code, not a patched old function).

2. **G2 (methodology): aned is now diffable from the public repo.** Update the "aned
   unavailable" statement in `15/ANE_USERSPACE.md` §12.2 to point at
   `<repo>/<firmware>/MACHOS/filesystem/usr/libexec/aned.md`.

3. **G3 (feature / attack surface): three new ANE-entitled processes in 27.3** —
   `MagnifierAngelExtension` (H15ANEInDirectPathClient + aned private + ts.ane-client),
   `perceptiond`, `wirelessperceptiond` (H11ANEInDirectPathClient). Not a fix; relevant only if
   we want a complete ANE client map. Verdict: feature.

4. **G4 (no):** ANE firmware rename (H1), model assets (H6), aned SpaceAttribution plist (H7),
   feature flags (H8), CostModelSegmenter (H3), iBoot/SystemOS/AppOS (H9/H10),
   LighthouseCoreML* removals (telemetry, not ANE).

---

## 5. Reproduction

```bash
# fetch the aggregate diffs (placeholders: <repo> = Ping-2o/ipsw-diffs, <firmware> = iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5)
BASE="https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/<firmware>"
for f in README.md Entitlements.md status.json \
         FILES/filesystem.NEW.md FILES/filesystem.Removed.md FILES/SystemOS.NEW.md \
         FILES/AppOS.NEW.md MACHOS/filesystem.Updated.md; do
  curl -sSL "$BASE/$f" -o "$(basename "$f")"
done
grep -niE 'ANE|Neural|Espresso|CoreML|H16|H11|aned' README.md Entitlements.md filesystem.NEW.md \
  filesystem.Removed.md filesystem.Updated.md | grep -viE 'lane|plane|clean|mean|language|MFAANetwork|Octane|LighthouseCoreML'

# the ANE binaries' own diffs
for b in \
  MACHOS/filesystem/usr/libexec/aned.md \
  MACHOS/filesystem/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/XPCServices/ANECompilerService.xpc/ANECompilerService.md \
  MACHOS/filesystem/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/XPCServices/ANELargeModelCompilerService.xpc/ANELargeModelCompilerService.md \
  MACHOS/filesystem/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/XPCServices/ANEStorageMaintainer.xpc/ANEStorageMaintainer.md ; do
  curl -sSL "$BASE/$b" -o "$(basename "$b")"
done

# local zword spot-check (optional): extract the 24C65 AppleNeuralEngine from the dyld cache
DSC="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
ipsw dyld extract "$DSC" /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine -o <workdir>
# in the zword MCP (import root <home>/zword/samples):
#   find_string  text="equivalenceIndex"  ->  "+[_ANEStrings equivalenceIndexName]" @0x2f41ac4e8
#   (the equivalence logic itself lives in aned/ANECompilerService, not in the framework dylib)
```
