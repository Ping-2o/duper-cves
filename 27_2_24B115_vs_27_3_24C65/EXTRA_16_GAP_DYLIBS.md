# GAP_DYLIBS.md — ANE userspace gap audit, 27.2 (`24B115`) → 27.3 (`24C65`)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim
> cites a checkable artifact (diff-repo file, string, symbol, function VA, pseudocode).
> Re-verify before trusting any of it.
>
> Purpose: audit **every ANE-related userspace image** in the 27.2→27.3 diff repo against the
> U1..U5 map of `15_ane_userspace/` and `01_apple_neural_engine/`, and analyze the changes that
> the map does not account for.
>
> Advisory (iOS 27.3): https://support.apple.com/en-us/150141
> **CVE-2026-132465** (OOB write, bounds checking → termination) ·
> **CVE-2026-113923** (OOB write, bounds checking → termination or corrupt kernel memory).

Grades: **MATCHED** = a pre-existing code path got a real check (fix-shaped) · **ADDED** = new
feature / new subsystem whose checks are built in · **PRE-EXISTING** = the check already existed
in 27.2 (not a 27.3 fix) · **UNMAPPED** = no defensible CVE assignment.

---

## 1. Scope, sources and work dirs

Diff repo (read with a partial git clone, `--filter=blob:none`, then `git show HEAD:<path>`):

```
<repo>/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/
    DYLIBS/...  MACHOS/filesystem/...  KEXTS/...
```

Dyld caches (both sides) and rootfs:

```
<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e            # 27.2
<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e     # 27.3
<firmware>/iPhone17,5_27.2_24B115_Restore/141-10228-212.dmg       # 27.2 rootfs, unencrypted APFS (aned)
<firmware>/iPhone17,5_27.3_24C65_Restore.ipsw                     # 27.3 rootfs is AEA-encrypted
```

Tools: `ipsw` 3.1.748 (`dyld extract`), zword 0.2.2 MCP. Extracted images live in
`<workdir>/ane272|ane273/<image>` (copied into the zword import root). Image addresses are the
dyld-cache vmaddrs preserved in the extracted Mach-O.

---

## 2. Inventory of ANE-related userspace images (19)

ANE = Apple Neural Engine and its model/compile stack. `MPSNeuralNetwork` is included as the one
tangential "NeuralNetwork" image; the camera/ISP/MFA/SetupAssistant images in the same diff repo
are not ANE and are out of scope. The kext `AppleH16ANEInterface` is kernel-side and belongs to
`01_apple_neural_engine/`, not this audit.

| # | image | kind | 27.2 → 27.3 version | semantic change | U1..U5 status |
|---|---|---|---|---|---|
| 1 | ANEServices | dylib | 10.102.4 → 10.205.3 | **yes** (overflow checks, plane id, `uANEHWDevice`) | U1, U3; **uANEHWDevice unaccounted** |
| 2 | ANECompiler | dylib | 10.205.4 → 10.305.1 | **yes** (huge; Zin checks, LUT, const section, heap accounting) | U1, U3, U4; **4+ items unaccounted** |
| 3 | AppleNeuralEngine | dylib | 382.101.2 → 382.200.3 | **yes** (IOSurface checks, scratchpad, asset staging, model state) | U2, R1; **scratchPad / driver-I-O-count / error surface unaccounted** |
| 4 | ParavirtualizedANE | dylib | 382.101.2 → 382.200.3 | **yes** (staging subsystem rewrite) | U5; **path-escape checks unaccounted** |
| 5 | CoreML | dylib | 3600.25.2 → 3610.2.3 | **yes** (bonded-network switch) | none (prior doc said "no semantic change") |
| 6 | Espresso | dylib | 3605.3.2 → 3610.2.4 | **yes** (bonded-network switch) | none (prior doc said "no semantic change") |
| 7 | aned | daemon | 382.101.2 → 382.200.3 | **yes** (descriptor bound check, equivalence index) | **none** (prior doc: "aned unavailable") |
| 8 | ANECompilerService | XPC | 382.101.2 → 382.200.3 | **yes** (equivalence index) | **none** |
| 9 | ANELargeModelCompilerService | XPC | 382.101.2 → 382.200.3 | **yes** (equivalence index) | **none** |
| 10 | ANEStorageMaintainer | XPC | 382.101.2 → 382.200.3 | **yes** (cache maintenance) | **none** |
| 11 | NeuralNetworks | dylib | 150.0.0 (same) | small (autodiff error enum) | none |
| 12 | MLModelAsset | dylib | 3605.6.4 → 3610.5.4 | small (11 functions resized) | none |
| 13 | MLModelCache | dylib | 3605.6.4 → 3610.5.4 | small (1 function) | none |
| 14 | MLModelSpecification | dylib | 107.40.2 (same) | small (+23 Swift functions) | none |
| 15 | CoreMLOdie | dylib | 3605.3.1 → 3610.3.1 | small (1 function) | none |
| 16 | MPSNeuralNetwork | dylib | 130.1.4 (same) | small (1 symbol rename) | none |
| 17 | CostModelSegmenter | XPC | 3605.3.1 → 3610.3.1 | small (1 function) | none |
| 18 | DTMLModelRunnerService | XPC | 64578.209.1 → 64579.9.1 | small (tooling) | none |
| 19 | MLModelPreview | appex | 158.0.0 (same) | small (1 symbol) | none |

Images named in the task that are **not** in the diff repo (unchanged between the two builds, or
not shipped): MilAneflow, DANECPWrapper, ANEClientSignals, libORTools.dylib. They are present in
the dyld caches on both sides (per `15_ane_userspace/ANE_USERSPACE.md` §2: MilAneflow 1.104,
DANECPWrapper 2701.6→2702.8.1.1, ANEClientSignals 10.102.4→10.205.3, libORTools
10.205.4→10.305.1), but have no entry in the 27.2→27.3 diff tree, i.e. no text change worth an
.md. That document already records them as no-symbol-change (DANECPWrapper/ANEClientSignals) or
build-path-only (libORTools).

---

## 3. What U1..U5 already accounts for

| id | image(s) | change |
|---|---|---|
| U1 | ANEServices, ANECompiler (+ kernel kext) | wrapping add/sub/mul/add-imm in `ZinRtDeserializeUtil` lambdas → overflow checks |
| U2 | AppleNeuralEngine | `createCFDictionaryFromIOSurface:dataLength:`: alloc-size bound + `bplist00` magic |
| U3 | ANEServices, ANECompiler | `HandleOperationCommand` opcode `0x581`: plane-id range refusal |
| U4 | ANECompiler | const-symbol bounds (`BuildConstTensorSection`), palette-LUT 32-bit offset |
| U5 | ParavirtualizedANE | staged-transfer manifest `entryCount` range check |

Everything below is **not** in that map.

---

## 4. Unaccounted changes, classified

### 4.1 ANEServices (bounds-relevant, not a fix)

- **New virtualized-ANE hardware service**: strings `"uANEHWDevice"` and
  `"Found matching service: uANEHWDevice\n"` (27.3 only), symbols
  `ANE::uANEHWDeviceDebug::~uANEHWDeviceDebug`, `ANEL::UANEInstanceArrivedCallback`,
  `ANEL::ReleaseUANEUnitObject`, `ANEL::UANEUnitObject` removed/renamed from
  `ANE::ANEHWDeviceDebug::ANE_ShowSharedMemoryAllocations`.
- The U1/U3 overflow and plane-id strings are the rest of the delta: accounted.

### 4.2 ANECompiler

- **Heap accounting / owned-allocation subsystem** (new in 27.3):
  `details::ZinIrMappedDataBase_Impl::{ReserveHeapBytes, ReleaseHeapBytes, HeapBytesInUse,
  HeapBytesPeak, ResetHeapBytesPeak}` and `details::ZinIrMappedData_Impl<T>::AllocateOwned(size,
  Storage)` for 10 element types, plus `heap_bytes_E`, `heap_bytes_cap_E`, `heap_bytes_peak_E`.
  New string `"Small-buffer heap cap of %zu MiB reached; further small buffers go to the swap
  file"`.
- **Other 27.3-only bounds strings**:
  - `"Layer %s src %zu: DRAM child alias of %s would be in a CONST section, whose static_offset is not section-relative"` (`ZinCompilerCoreLLIROnline::SetL2AndDramSrcSymbols`)
  - `"SetBestInterleaveForMatMul: kernel of %s exceeds KMEM per OCG at every interleave (W=%zd, bit depth=%zd)"` (`MirOpt::SetBestInterleaveForLayer.cold.1`)
  - `"TID %zd of HW network %zu out of range"` (`LLIR::AneHloCodegenImpl::GetTaskTokens`)
  - `"WARNING: ArgMinMax over a dimension of %zd exceeds %d; the NE returns the index as an FP16 value, so indices above %d are not exactly representable."` (`ZinGlobalArgMinMaxLayer::Lower.cold.1`)
  - `"MergeConstTensorsRejectionReason"`, `setMergeConstTensors` (feature switch)

### 4.3 AppleNeuralEngine

- **Bounded copy of the VM interface strings** (`copyBoundedCString(char*, size_t, NSString*)`,
  27.3 only): uuid/function into 0x28-byte fields, scratchPadPath into 0xff.
- **New driver I/O limit message**: `"Program declares more inputs or outputs than the driver
  supports"` (27.3 only).
- **Error-surface decode**: new strings `"could not read error surface"`, `"could not unarchive
  error string: %@"`, `"error string decoded to nil"`, `"host wrote no error string"`,
  `"%@: errorIOSurface is nil!"`, `"%@: errorLength is 0!"`.
- **Shared-asset cache / staging / hashing** (`_ANEIncrementalHash`, `_ANEAtomicPublish`,
  `_ANECacheMaintenance`, `_ANEModelLoadedState`, `_ANEHashEncoding`, manifest transfer) and the
  `_ANEVirtualClient transferAssetsToHost…` rewrite.

### 4.4 ParavirtualizedANE

- Staging path containment: `"%@: ERROR staged chunk path=%@ escapes staging directory=%@"`,
  `"%@: manifest empty directory escapes staging directory: %@"`,
  `"%@: manifest empty directory rejected: %@"`, `"%@: manifest file rejected: %@"`,
  `"%@: ERROR staged chunk for uuid=%@ names path=%@ which the manifest did not declare!"`.
- Content hashing / digest and shared-cache publishing (`_ANEIncrementalHash`,
  `_ANEAtomicPublish`, `.staging`, `.write-probe.%d`).
- `createModelFileAtPath:fromIOSID:withDataLength:shouldAppend:` →
  `…:shouldAppend:hashingInto:` (signature change).

### 4.5 CoreML and Espresso (bonded networks)

- CoreML 27.3: `"DisableBondedNetworks=true"`, `"disable_bonded_networks"`,
  `"Unable to disable bonded ANE networks: %d"`.
- Espresso 27.3: `"DisableBondedNetworks"`, `"disable_bonded_networks"`.

### 4.6 aned / ANECompilerService / ANELargeModelCompilerService / ANEStorageMaintainer

- aned: `"%@: procedures[%u] claims %u inputs / %u outputs, above the kANEMaxBuffers bound of %u;
  refusing the descriptor"` and the whole compile-cache equivalence index
  (`_ANEEquivalenceIndex`, `_ANECompileContentKey`, `_ANECacheMaintenance`).
- Both compiler services: the same equivalence-index classes.
- ANEStorageMaintainer: `_ANECacheMaintenance` only.

---

## 5. Deep checks (zword receipts)

Each item: what was pinned, both sides, verdict.

### G1. aned: program-descriptor input/output bound  → MATCHED-shaped, **one-side only**

- 27.3 (`aned.md`, AppleNeuralEngine 382.200.3): new string
  `"%@: procedures[%u] claims %u inputs / %u outputs, above the kANEMaxBuffers bound of %u; refusing the descriptor"`.
- 27.2 binary receipt (`<workdir>/aned_272`, from the 27.2 rootfs):
  `strings -a aned_272 | grep -cF 'kANEMaxBuffers'` = **0**; `grep -c 'claims %u inputs'` = **0**.
  The 27.2 binary only logs `"%@: procedures[%d]=%p, AnalyticsBufferSize=%uBytes"`.
- Context: the same `kANEMaxBuffers` bound already exists in **ANEServices on both sides**:
  `ANE::ANERequestReceiver::ProgramProcessRequest` cold paths, 27.2 `0x253ccc844/0x253ccc891/0x253ccc8e9`
  → 27.3 `0x257f74f68/0x257f74fb5/0x257f7500d`
  (`numInputBuffers = 0 or > kANEMaxBuffers`, `numOutputBuffers …`, `numInputBuffers + numOutputBuffers …`).
- Verdict: the 27.3 aned check is a **new refusal of an oversized program descriptor**, consistent
  with a bounds fix (CVE-2026-132465 shape: termination by rejection) and defense-in-depth on a
  bound that ANEServices already enforced. It is **not** a new feature. The 27.3 aned binary
  could not be analyzed: the 27.3 rootfs is the AEA-encrypted 8.99 GB dmg inside the IPSW, so no
  function VA / both-side pseudocode is claimed. No OOB read/write receipt.

### G2. ANEServices: `uANEHWDevice`  → **ADDED (feature)**

- 27.3 only: `"uANEHWDevice"` @ `0x257f7b03e`, `"Found matching service: uANEHWDevice\n"` @
  `0x257f74ca7`, referenced from `ANE::ANEDeviceController::SetupDeviceController()` @ `0x257f27280`.
- 27.2: `find_string "uANEHWDevice"` = 0 matches.
- This is the virtualized-ANE hardware device discovery (UANE unit objects), the same
  virtualization theme as ParavirtualizedANE/`uANE`. No bound, no copy: **feature**, no CVE.

### G3. ANECompiler: heap accounting / `AllocateOwned`  → **ADDED (feature)**

- 27.3 only symbols (27.2: `find_function "AllocateOwned"` and `"ReserveHeapBytes"` = 0 matches).
- 27.3 `ZinIrMappedData_Impl<float>::AllocateOwned(size, Storage)` body: page size obtained
  through `sub_1b0125470(0x1d)` (the `sysconf(_SC_PAGESIZE)` shape, cached in
  `page_size`); if the byte size (`size << 2`) is below one page → `AllocateElems`;
  else `ReserveHeapBytes(bytes)`, then an allocation helper `sub_1b01369d0(bytes, 0x40, …)`
  (alignment 0x40), `ReleaseHeapBytes` on failure.
- `ReserveHeapBytes` @ `0x1adc8b964`: cap check and
  `"Small-buffer heap cap of %zu MiB reached; further small buffers go to the swap file"`
  (absent in 27.2 ANECompiler: 0 matches). `ReleaseHeapBytes` @ `0x1adc8ba78` decrements and
  reports a mismatch via `.cold.1` @ `0x1add8a1f8`.
- Verdict: a new small-buffer heap accounting + swap fallback. No pre-fix code is being corrected
  → **ADDED**, no CVE. (It could only become interesting if the accounting were used as a bound.)

### G4. ANECompiler: `GetTaskTokens` TID assert  → **MATCHED (check already existed)**

- 27.3 `LLIR::AneHloCodegenImpl::GetTaskTokens` @ `0x1ac721ef4`:
  `if (networkId >= networks.size() || TID < 0) ZinAssertImpl("TID %zd of HW network %zu out of range")`.
- 27.2 counterpart `LLIR::AneHloCodegenImpl::GetTaskTokensByLayer` @ `0x1abfb292c` already asserts
  `"Producer TID %zd out of range (task_tokens_ size %zu)"` twice (negative and `>= size`).
- The 27.3 function adds the network-id level because the data structure gained a per-network
  nesting. Same assert discipline, no newly-fixed OOB: **MATCHED**, no CVE.

### G5. CoreML / Espresso: bonded networks  → **ADDED (feature)**

- CoreML 27.3: `"disable_bonded_networks"` referenced from
  `-[MLNeuralNetworkEngine _setupContextAndPlanWithConfiguration:usingCPU:priority:reshapeWithContainer:error:]`
  @ `0x195eb4538`; `"DisableBondedNetworks=true"` is a CFString with no decoded reference.
- Espresso 27.3: `"disable_bonded_networks"` referenced from
  `Espresso::abstract_context::set_generic_option(char const*, int)` @ `0x1950f4744`.
- 27.2: 0 matches in both images.
- A configuration switch that disables ANE bonded execution: **feature**, no CVE. It corrects the
  earlier "CoreML/Espresso: no semantic change" line in `15_ane_userspace/ANE_USERSPACE.md` §2.

### G6. AppleNeuralEngine: bounded VM-interface strings  → **ADDED (validation)**

- 27.3 `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]`
  @ `0x1be66d350` uses `copyBoundedCString(dst, 0x28, uuid)`, `(dst, 0x28, function)`,
  `(dst, 0xff, scratchPadPath)`; the three new messages are at `0x1be69a38e`, `0x1be69a404`,
  `0x1be69a43b`. The mangled name `__ZL18copyBoundedCStringPcmP8NSString` (string @
  `0x2f41c5293`) is 27.3 only.
- 27.2 counterpart of the method @ `0x1bdaa8418` fills the same fields with `std::string`-style
  assignment helpers and has none of the length messages.
- Verdict: a fixed-width protocol struct now gets width-checked before the copy. This is
  validation of a host/VM interface, no proven overflow in 27.2 (the surrounding struct is
  zeroed with 0x7f0 bytes on both sides), so **ADDED**; CVE fit at most SHAPE for 132465.

### G7. ParavirtualizedANE: `dataLength` vs IOSurface alloc size  → **PRE-EXISTING (not a fix)**

- 27.3 `-[_ANEVirtualPlatformClient createModelFileAtPath:fromIOSID:withDataLength:shouldAppend:hashingInto:]`
  @ `0x2a43f7460`: `if (dataLength > IOSurfaceGetAllocSize(surface)) → "Passed in dataLength exceeds surface alloc size %llu > %zu"`.
- 27.2 `…:shouldAppend:` @ `0x29e2f5420`: the **same** `if (x4 > v17)` check and the **same**
  message (`0x29e30ac7e`).
- This is the reverse (IOSurface → file) copy that U2's falsifier asked for; it was already
  bounded in 27.2, so it does not promote U2 to an OOB write. It remains an OOB **read** shape at
  most if the check were wrong.

---

## 6. Coverage summary

| metric | value |
|---|---|
| ANE-related userspace images in the diff repo | **19** |
| images with a semantic change | **10** (ANEServices, ANECompiler, AppleNeuralEngine, ParavirtualizedANE, CoreML, Espresso, aned, ANECompilerService, ANELargeModelCompilerService, ANEStorageMaintainer) |
| images with every security-relevant change mapped to U1..U5 | **0** |
| images partly mapped | **4** (ANEServices, ANECompiler, AppleNeuralEngine, ParavirtualizedANE) |
| images not covered at all | **6** (CoreML, Espresso, aned, ANECompilerService, ANELargeModelCompilerService, ANEStorageMaintainer) |
| unaccounted items deep-checked | **7** (G1..G7) |
| verdicts | 2 MATCHED-shaped (G1 one-side, G4 already existed) · 3 ADDED features (G2, G3, G5) · 1 ADDED validation (G6) · 1 PRE-EXISTING (G7) |
| CVE movement | **none**: no item promotes 132465 or 113923 beyond SHAPE |

---

## 7. Verdict

- The U1..U5 map covers the **CVE-shaped** ANE fixes (Zin overflow, plane id, IOSurface plist
  copy, const/LUT bounds, staging entry count) but is **incomplete**: 6 of the 10 changed ANE
  images are not covered at all, and the remaining 4 have unaccounted hardening.
- The most security-relevant unaccounted item is **G1**, the new `kANEMaxBuffers` descriptor
  refusal in 27.3 `aned`. It is a bound/refusal in the daemon that consumes app-submitted ANE
  programs, i.e. the same input class as both CVEs. It cannot be promoted because the 27.3
  `aned` binary is not obtainable from the AEA-encrypted rootfs; the 27.2 binary proves the
  string was absent.
- Everything else is feature work (virtualized ANE device, bonded-network switch, compile-cache
  equivalence index, heap accounting) or pre-existing validation. None of it is a both-side
  OOB-read/write receipt.

## 8. Limitations

- 27.3 rootfs is AEA-encrypted; `aned` (and the three XPC services) were analyzed from the diff
  `.md` only. 27.2 `aned` was analyzed from the decrypted rootfs dmg.
- zword's function/reference indexes are partial (`unreached_executable_bytes`, indirect calls);
  an empty xref is inconclusive, not a negative.
- String presence/absence across builds was checked with `find_string` (dyld images) and
  `strings -a` (aned), not by full function matching for every item.

## 9. Reproduction (placeholders)

```bash
# diff repo
cd <workdir> && git clone --filter=blob:none --no-checkout --depth 1 https://github.com/Ping-2o/ipsw-diffs
git -C ipsw-diffs show HEAD:"<repo>/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/DYLIBS/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine.md"

# images from both caches
C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"
C273="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
for p in /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine \
         /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices \
         /System/Library/PrivateFrameworks/ANECompiler.framework/ANECompiler \
         /System/Library/PrivateFrameworks/ParavirtualizedANE.framework/ParavirtualizedANE \
         /System/Library/Frameworks/CoreML.framework/CoreML \
         /System/Library/PrivateFrameworks/Espresso.framework/Espresso; do
  ipsw dyld extract "$C272" "$p" -o <workdir>/ane272
  ipsw dyld extract "$C273" "$p" -o <workdir>/ane273
done

# aned 27.2 (27.3 is AEA-encrypted)
hdiutil attach -readonly -nobrowse -mountpoint <workdir>/rfs272 "<firmware>/iPhone17,5_27.2_24B115_Restore/141-10228-212.dmg"
cp <workdir>/rfs272/usr/libexec/aned <workdir>/aned_272
strings -a <workdir>/aned_272 | grep -cF 'kANEMaxBuffers'     # 0

# zword (examples)
zword find-string <workdir>/ane273/ANEServices "uANEHWDevice"
zword find-string <workdir>/ane273/AppleNeuralEngine "scratchPadPath"
zword find-string <workdir>/ane272/ANECompiler "Small-buffer heap cap"
zword decompile  <workdir>/ane273/ANECompiler '__ZN7details20ZinIrMappedData_ImplIfE13AllocateOwnedEmRNS1_7StorageE'
```
