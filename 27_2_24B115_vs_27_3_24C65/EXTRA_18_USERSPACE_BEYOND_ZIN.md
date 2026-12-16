# 18_ane_113923 / USERSPACE_BEYOND_ZIN

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices; coordinated disclosure. Every claim below
> cites a checkable artifact (image, vmaddr, resolved stub, pseudocode line). Re-verify before
> trusting any of it.
>
> Advisory (iOS 27.3): https://support.apple.com/en-us/150141
> **CVE-2026-132465** (OOB write, bounds checking → unexpected termination) ·
> **CVE-2026-113923** (OOB write, bounds checking → termination **or corrupt kernel memory**).
>
> Scope: the userspace ANE stack **outside** the Zin deserializer family
> (`15_ane_userspace/ANE_USERSPACE.md` U1/U3, `ZIN_ALL_OPS.md`, `U1_EMULATION.md`). The Zin
> evaluator overflow fix is taken as already covered and is excluded from the candidate ranking;
> it is referenced only where it is the one path that provably moves a value toward ANEDriver.

Grades (project convention): **PROVEN** = both-side instruction/pseudocode decisive for the
defect *and* the CVE impact · **CONFIRMED** = fix site proven, impact matches the CVE wording ·
**SHAPE** = fix proven, CVE assigned by shape only · **UNMAPPED** = no defensible assignment.

---

## 1. Inputs and builds

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` (extracted from `iPhone17,5_27.3_24C65_Restore.ipsw` with `ipsw extract --dyld`) |
| extracted images | `<workdir>/272/<image>` | `<workdir>/273/<image>` |
| tool | zword 0.2.2 MCP (`decompile`, `find_function`, `find_string`, `xrefs`, `search_instructions`), `ipsw dyld a2s` / `zword dyld-cache resolve` for stub resolution | same |

Extracted-image SHA-256 (first 16 hex). Every image differs byte-wise because it is a new
build; "changed" below therefore always means **semantic** change.

| image | 27.2 | 27.3 | symbol-set delta (noise-filtered) |
|---|---|---|---|
| ANEServices | `4c0fdd7d45472bbc` | `e99133f0e571e71a` | +10 / −1 |
| AppleNeuralEngine | `230688e9d5b4854b` | `afdc99d90811fecc` | +145 / −59 |
| ANECompiler | `ebcae1f7099a3204` | `f5ceb4d10136b1dc` | +731 / −374 |
| ParavirtualizedANE | `611fde3374c9f1de` | `d0d36f87e99fc5d8` | +93 / −33 |
| CoreML | `33cbae7bf5f57ea0` | `10be4f5e4fd51eaa` | +88 / −87 |
| Espresso | `d07d2b2f24b9f898` | `d32793bf9172541b` | +53 / −53 |
| NeuralNetworks | `b9095a77f753cb25` | `c2aa882886cf39f4` | +3 / 0 |
| DANECPWrapper | `26486a25ff7015be` | `9662e00bb0a0d188` | 0 |
| ANEClientSignals | `959e5291866519b2` | `df306304b58743f4` | 0 |
| MLModelAsset | `0bce65c69335ebf5` | `37000a7ffabdda0f` | 0 |
| MLModelCache | `3ddd569cb5a76cd9` | `6d38c67a03ef61b7` | 0 |
| MilAneflow | `484031854bfe7644` | `0f234156eade9ca6` | 0 |
| libORTools.dylib | `db3b8c5c8fdd13b7` | `2008bca1a43581df` | 0 |

---

## 2. Method

1. `nm -a` symbol sets per image, `.cold.N` folded, compiler locals / exception tables / block
   literals / ObjC metadata filtered, then set-diffed (script kept in `<workdir>/symdiff.py`).
2. `strings -a` set difference filtered to bounds/size/length/overflow vocabulary
   (`<workdir>/strdiff.py`), so a new refusal or clamp message is not lost.
3. For each surviving item: `find_string` to pin the message to its function, then
   `decompile` of **both** sides at the corresponding addresses.
4. Stub operands in decompiled output (`sub_<addr>`) were resolved against the cache with
   `zword dyld-cache <cache> resolve --address <addr>` / `ipsw dyld a2s`, because the image
   imports libc/libc++/libobjc through stubs and the pseudocode alone cannot tell `memmove`
   from `strlcpy`. This resolution is what turns several "validation added" items into a real
   both-side memory-safety receipt.
5. Zin `ZinRtDeserializeUtil` functions were excluded by name (see §3).

Checked surface for the negative rows: symbol-set diff, new-string vocabulary scan, and (for
the images with a semantic delta) a targeted decompile of every bounds-shaped item. zword's
function/reference index is partial (`unreached_executable_bytes`, indirect calls), so an empty
xref is inconclusive, never a negative by itself.

---

## 3. Per-image diff, Zin filtered

| image | semantic delta outside Zin | result |
|---|---|---|
| **ANEServices** | none. New symbols are the four Zin overflow lambdas' `.cold` + `ZinAccessWithinResource`/`ZinCheckedMulAddS64` (Zin) and the `uANEHWDevice` feature (`ANEHWDeviceDebug`, `UANEUnitObject`, `UANEInstanceArrivedCallback`). New strings are only the Zin overflow/plane-id messages. | **negative** (Zin + feature) |
| **ANECompiler** | huge churn: Zin runtime copy (excluded), the new `FunctionProcedureScheduler` / `DynamicThreadPool` / `CompileStatsLogger` threading work, `AllocateOwned` / `ReserveHeapBytes` heap accounting, `_CC_SHA256`, plus the const/LUT/DRAM/interleave asserts of §5.6. | **UNMAPPED** (see §5.6) |
| **AppleNeuralEngine** | VM-interface bounded copies, IOSurface plist copy, asset staging/cache/equivalence, model-loaded-state. | **candidates N1–N4** |
| **ParavirtualizedANE** | staged asset transfer subsystem (`_ANEAssetStagingState`, `beginStagedTransfer…`, `publishStagedAssetForUUID:`, per-file digests/sizes) and `…:hashingInto:` on the two file-creation methods. | **UNMAPPED** feature (§5.5) |
| CoreML / Espresso | only SDK build-path strings and the bonded-network switch (`disable_bonded_networks`). | **negative** |
| NeuralNetworks | 3 Swift symbols (`BackpropagationError`, `operationName_t`, `swift_release_x10`); no bounds string. | **negative** |
| DANECPWrapper / ANEClientSignals / MLModelAsset / MLModelCache / MilAneflow / libORTools | no symbol-set change, no new bounds string. | **negative** |

`ANEBufferStruct` does not exist by name in any of the 13 images on either side
(`nm -a | grep` = 0). `ANEMemoryMappingParams` exists only as the parameter of
`-[_ANEProgramIOSurfacesMapper prepareANEMemoryMappingParams:request:]` (AppleNeuralEngine,
27.2 `0x1bda7d1bc` → 27.3 `0x1be63e02c`); that function is N2 below.

---

## 4. Ranked candidates

### N1. `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]` — unbounded `memmove` of uuid/function/scratchPadPath into a fixed 0x7f0 struct, replaced by bounded `strlcpy`  (CONFIRMED OOB write; 113923 SHAPE)

**Where:** AppleNeuralEngine. 27.2 `0x1bdaa8418` → 27.3 `0x1be66d350`. Helper
`copyBoundedCString` is 27.3-only: `__ZL18copyBoundedCStringPcmP8NSString` @ `0x1be66db5c`.

**27.2 (vulnerable) @ `0x1bdaa8418`:**

```c
sub_1c0113230(sp - 0x868, 0x7f0);                    // bzero(0x7f0)  -> one stack struct
...
sub_1c0111100(sp - 0x868, v13, sub_1c0113730(v13));  // memmove(field_uuid,       uuid.UTF8String, strlen)
sub_1c0111100(sp - 0x840, v14, sub_1c0113730(v14));  // memmove(field_function,   function.UTF8String, strlen)
sub_1c0111100(sp - 0x818, v15, sub_1c0113730(v15));  // memmove(field_scratchPad, scratchPadPath.UTF8String, strlen)
```

Stub resolution against the 27.2 cache (not an inference from the pseudocode):

| stub | resolved target |
|---|---|
| `0x1c0111100` | `libsystem_platform.dylib!__platform_memmove` |
| `0x1c0113730` | `libsystem_platform.dylib!__platform_strlen` |
| `0x1c0113230` | `libsystem_platform.dylib!___bzero` |
| `0x1c0001430` (source of `v13/v14/v15`) | `libobjcMsgSend7.dylib!_objc_msgSend$UTF8String` |

There is **no length cap** on any of the three copies.

**27.3 (fixed) @ `0x1be66d350`:**

```c
sub_1c00e2440(sp - 0x868, 0x7f0);                       // same bzero(0x7f0), same struct
...
v29 = copyBoundedCString(sp - 0x868, 0x28, uuid);
if (v29 == 0 ||
    (v29 = copyBoundedCString(sp - 0x840, 0x28, function), v29 == 0) ||
    (v29 = copyBoundedCString(sp - 0x818, 0xff, scratchPadPath), (v29 & 1) == 0))
{
    log("%@: uuid, function or scratchPadPath too long for the VM interface: "
        "uuid=%@ function=%@ scratchPadPath=%@");        // 0x1be69a43b
    return 0;                                           // refuse
}
```

`copyBoundedCString(dst, cap, NSString*)` @ `0x1be66db5c` gets `UTF8String`, calls
`__platform_strlcpy(dst, src, cap)` (stub resolved) and returns `copied < cap`, i.e. success only
when the whole string fit.

**Object/field:** the host/VM interface network-create message: a 0x7f0-byte stack struct with
fixed-width string fields at `+0x0` (uuid, cap 0x28), `+0x28` (function, cap 0x28) and `+0x50`
(scratchPadPath, cap 0xff). The field offsets are identical in both builds (same bzero size, same
three destination addresses); the 27.3 caps are what prove the field widths.

**Impact:** a uuid/function string longer than 0x28 bytes overflows the field and the adjacent
struct fields / stack in 27.2. Both are `NSString`s supplied to the virtual client; the function
name is model metadata and is app-influenced. This is an OOB **write** in userspace that 27.3
fixes with an explicit refusal.

**CVE fit:** the bounds-checking wording and the OOB-write class fit both ANE CVEs. It is **not**
proven that the corrupted struct or stack is later consumed by `ANEDriver`, so the
"corrupt kernel memory" clause of **CVE-2026-113923** is **SHAPE**, not CONFIRMED. If the
corrupted object is a driver input struct (or the process is the privileged ANE daemon), the
kernel-memory claim becomes plausible; that link is unproven here.

**Falsifier:** show that uuid/function are always internally generated with ≤0x28 bytes (e.g.
canonical UUID text + short mangled name) and never carry model-controlled text; or show the 27.2
struct field at `sp-0x868` is not 0x28 bytes (then the copy was bounded by construction). Also
falsified for 113923 specifically if the struct never leaves the process.

---

### N2. `-[_ANEProgramIOSurfacesMapper prepareANEMemoryMappingParams:request:]` — descriptor struct grew 0xc18 → 0x1018, entry stride 0x18 → 0x20, capacity unchanged at 128  (UNMAPPED: changed allocation size, no new bound)

**Where:** AppleNeuralEngine 27.2 `0x1bda7d1bc` → 27.3 `0x1be63e02c`.

| | 27.2 | 27.3 |
|---|---|---|
| struct zeroed | `bzero(x2, 0xc18)` | `bzero(x2, 0x1018)` |
| entry stride | `x2 + (i + (i<<1))` = 24 B | `x2 + (i << 5)` = 32 B |
| entry fields | `+0` surface, `+8` u32, `+0x10` u32 type (1 = input, 2 = output, 8 = ?) | same at `+0/+8/+0x10` |
| header | count at `+0xc08`, `+0xc0c`, pointer at `+0xc00` | `+0x1008`, `+0x100c`, `+0x1000` |
| array capacity | `0xc00 / 0x18` = **128** | `0x1000 / 0x20` = **128** |
| bound before the fill loops | none | none |

Both builds fill `n_inputs` entries, then `n_outputs`, then one extra, at the stride above, with
no check that the sum is ≤ 128. The 27.3 change is a protocol/layout growth (each entry gained
8 bytes, the header moved), **not** a fix: the overflow capacity is identical on both sides.
Whether the counts can exceed 128 is a pre-existing question, not a 27.2→27.3 regression.

**CVE fit:** UNMAPPED. It does not explain either CVE because 27.3 changes nothing about the
bound. **Falsifier for "it matters":** show the count sources (procedure input/output lists) can
exceed 128; then both builds overflow and 27.3 is not fixed. If the counts are capped upstream,
it is a feature-only layout change.

---

### N3. `+[_ANEVirtualClient createCFDictionaryFromIOSurface:dataLength:]` — no IOSurface alloc-size check and no plist magic check → alloc-size check + `bplist00` check  (CONFIRMED OOB read fix; 132465 SHAPE)

**Where:** AppleNeuralEngine 27.2 `0x1bdab0ad8` → 27.3 `0x1be675cac` (already documented as U2 in
`15_ane_userspace/ANE_USERSPACE.md`; re-verified here for completeness).

- 27.2: `buf = malloc(dataLength); memmove(buf, IOSurfaceGetBaseAddress(surface), dataLength);`
  with **no** comparison of `dataLength` against the surface size, then
  `CFPropertyListCreateWithData(buf, dataLength, …)`.
- 27.3: `if (dataLength == 0) refuse; if (surface == NULL) refuse; allocSize =
  IOSurfaceGetAllocSize(surface); if (dataLength > allocSize) { log(
  "dataLength %llu exceeds IOSurface alloc size %llu"); refuse; } … if (dataLength < 8 ||
  *(u64*)buf != "bplist00") { log("data (length %llu) is not a binary plist"); refuse; }`.

**Impact:** OOB **read** of the IOSurface mapping when `dataLength > allocSize`, then parsing of
attacker bytes as a plist. Not an OOB write at this site. The reverse copy (IOSurface → file) was
already bounded in 27.2 (`16_ane_gap/GAP_DYLIBS.md` G7), so there is no write receipt.

**CVE fit:** SHAPE for **CVE-2026-132465** (termination), poor fit for 113923 (no write).
**Falsifier:** find a reverse copy (plist bytes into the IOSurface) with unchecked `dataLength`.

---

### N4. AppleNeuralEngine asset-staging / cache-equivalence counts and scratchPad clamp  (ADDED: feature with checks)

New in 27.3 (all in the staging/hashing subsystem, not in a pre-existing memory path):

- `-[_ANEVirtualClient transferAssetManifestToHost:fileSizes:emptyDirectories:withUUID:]`
  (`0x1be65ace4`): `"%@: ERROR : BAD_ARGUMENT : relativeFilePaths.count=%lu does not match
  fileSizes.count=%lu"` and `"%@: ERROR asset has %lu entries, exceeding the manifest limit of %u"`
  (`.cold.6` @ `0x1be6882d8`). These are count guards before the entry loop.
- `scratchPadPath:fittingLength:` @ `0x1be66d128` and `canSendScratchPadPath:fittingLength:toHostInterfaceVersion:`
  @ `0x1be66d2d4`: the scratchPad path is clamped to the host interface version's limit;
  27.3 logs `"scratchPadPath (%zu bytes) exceeds %zu, sending %@"` (truncated) or
  `"… cannot survive an unparseable program; not sending"`.
- `_ANECacheMaintenance isPath:safelyWithinDirectory:`, `_ANEIncrementalHash
  updateWithBytes:length:` / `updateWithData:`, `_ANEAtomicPublish`, `equivalenceIndexName`,
  `disableCacheEquivalenceBootArg`, `fingerprintForFilesAtPaths:`, `accessTime`/`setxattr`
  bookkeeping: compile-cache equivalence index (also seen in aned / ANECompilerService /
  ANEStorageMaintainer per `16_ane_gap/GAP_DYLIBS.md`).

**Both-side receipt:** the 27.2 image has the older `transferAssetsToHostAtPath:withUUID:modelType:`
and no manifest-limit message (`strings` = 0); the 27.3 code is a subsystem rewrite, so an
"absent → present" check in identical code cannot be isolated. This is the same situation as U5.

**CVE fit:** UNMAPPED / feature. A count guard in new code is not a pre-fix bug. The path clamp is
a robustness measure (truncation), not a memory bound. **Falsifier:** show the 27.2 manifest path
had the same loop without the count guard; then it is a real fix, but it is still a host/VM staging
path, not the ANEDriver submission.

---

### N5. ParavirtualizedANE staged transfer (`_ANEAssetStagingState`)  (UNMAPPED: feature)

`beginStagedTransferWithManifest:publishedDirectory:uuid:]` @ `0x2a43f4e24` (27.3) with
`"%@: ERROR manifest entryCount=%lu out of range"` (`.cold.5` @ `0x2a4405780`), plus
`publishStagedAssetForUUID:`, `expectedFileSizes`, `receivedByteCounts`, `fileDigests`,
`isComplete`, and `…:hashingInto:` added to `createAssetOnHost:…` and
`createModelFileAtPath:fromIOSID:withDataLength:shouldAppend:`. The 27.2 manifest handling lived
inside `-[_ANEVirtualPlatformClient assetReceivedFromGuest:]` (`0x29e2f4ecc` → `0x2a43f67a0`), a
subsystem rewrite. The `dataLength > IOSurfaceGetAllocSize(surface)` check in
`createModelFileAtPath…` is **pre-existing** (GAP_DYLIBS G7), so it is not a 27.3 fix.

**CVE fit:** UNMAPPED. Host/virtualization asset staging, not the ANE driver path. **Falsifier:**
a guest-supplied digest/size that is written back into a fixed buffer without a bound; none was
observed.

---

### N6. ANECompiler non-Zin bounds asserts  (UNMAPPED)

New 27.3 messages and their class (Zin runtime overflow/plane-id messages excluded):

| message | function | class |
|---|---|---|
| `Const symbol %s names bytes outside its procedure's buffer` | `ZinIrConstManager::BuildConstTensorSection` @ `0x1ad8f1d48` | real bound; 27.2 body not pinned (see `ANE_USERSPACE.md` U4) |
| `PaletteLutBaseAddr offset exceeds 32 bits` | `ZinAneTd<19/20/24/26>::HandleCustomCodegen` | truncation assert; guarding branch not isolated (shared assert block) |
| `Layer %s src %zu: DRAM child alias of %s would be in a CONST section, whose static_offset is not section-relative` | `ZinCompilerCoreLLIROnline::SetL2AndDramSrcSymbols` | compile-time consistency assert |
| `SetBestInterleaveForMatMul: kernel of %s exceeds KMEM per OCG at every interleave …` | `MirOpt::SetBestInterleaveForLayer.cold.1` | resource check |
| `TID %zd of HW network %zu out of range` | `LLIR::AneHloCodegenImpl::GetTaskTokens` | pre-existing assert discipline, see GAP_DYLIBS G4 |
| `WARNING: ArgMinMax over a dimension of %zd exceeds %d …` | `ZinGlobalArgMinMaxLayer::Lower.cold.1` | warning only |
| `EmitGlobalBackedCoalescedLutTensor: total_cout … multiple of num_lut_per_group …` | LUT tensor emitter | input-consistency assert |
| `Small-buffer heap cap of %zu MiB reached …` | `ZinIrMappedDataBase_Impl::ReserveHeapBytes` | feature (heap accounting / swap fallback) |

None has a both-side receipt of "check absent → present" with a pinned guarding condition except
the LUT/const items already recorded as UNMAPPED. The compiler consumes app models, but these are
compile-time asserts on program layout; no value was traced to an ANEDriver submission field.

**CVE fit:** UNMAPPED. **Falsifier:** pin the 27.2 body of `BuildConstTensorSection` and show the
pre-fix `offset + size` wrapping into a memcpy into the mutable program section; then it is a real
compiler OOB (still needing the kernel-consumption link).

---

## 5. Does any non-Zin change prevent a kernel-memory OOB?

Decision rule: a candidate counts only if (a) the check is new in 27.3 on a pre-existing path,
(b) the guarded value is a length/count/offset, and (c) that value is submitted to `ANEDriver`
(`IOConnectCallMethod` / `IOConnectMapMemory64` in ANEServices / AppleNeuralEngine).

| candidate | (a) new on old path | (b) length/count/offset | (c) submitted to ANEDriver | verdict |
|---|---|---|---|---|
| N1 VM bounded strings | **yes** (memmove → strlcpy, same struct) | string length into fixed fields | not shown (host/VM interface) | **OOB write fix, not proven kernel OOB** |
| N2 mapping params | no (layout growth only) | entry count | struct is a mapping descriptor | **no** |
| N3 plist copy | **yes** | dataLength (read) | IOSurface is ANE-shared | **OOB read fix, not a write** |
| N4 staging counts | new subsystem | entry counts | no | **no (feature)** |
| N5 staged transfer | new subsystem | entry count | no | **no (feature)** |
| N6 compiler asserts | partly | offsets/sizes | not traced | **UNMAPPED** |

Only the excluded Zin evaluator family (U1) has a documented path where a wrapped userspace value is
known to cross into the kernel program object, and even there the final consumer
(`RtContext+0x20`) is unresolved. Outside Zin, **no 27.3 bounds change was shown to feed
`ANEDriver`**.

---

## 6. CVE mapping verdict

| CVE | best userspace evidence beyond Zin | grade |
|---|---|---|
| **CVE-2026-132465** (OOB write → termination) | N3 (OOB read + plist parse), N1 (OOB write, refusal added) | SHAPE |
| **CVE-2026-113923** (OOB write → corrupt kernel memory) | N1 (proven OOB write, kernel link unproven); Zin U1 remains the only kernel-crossing shape | **SHAPE** |

N1 is the strongest new non-Zin receipt: a real unbounded string copy into fixed-width fields,
fixed in 27.3 with explicit caps and a refusal. It raises the userspace side of the ANE OOB-write
family, but it does **not** prove that kernel memory is corrupted, so 113923 does not move from
SHAPE.

---

## 7. Falsifiers / next steps

- **N1 → 113923:** identify the caller of `validateNetworkCreate` and the lifetime of the 0x7f0
  struct; if it is copied into an `ANEDriver` user-client input struct, or if the caller runs in
  the privileged ANE daemon, the kernel-memory claim strengthens. If uuid/function are internal
  fixed-length values, the overflow demotes.
- **N1 → drop:** show 27.2 field widths are ≥ the supplied strings (no overflow).
- **N2:** find the count sources and whether they can exceed 128; both builds are affected if so.
- **N3 → 113923:** find a reverse copy into the IOSurface with unchecked `dataLength`.
- **N6:** pin the 27.2 `BuildConstTensorSection` body.
- **aned:** not in the dyld cache; the 27.3 rootfs is AEA-encrypted. Its new
  `kANEMaxBuffers` descriptor refusal (`16_ane_gap/GAP_DYLIBS.md` G1) stays one-side only.

## 8. Reproduction

```bash
W=<workdir>; mkdir -p $W/272 $W/273
C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"
C273="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
for p in /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine \
         /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices \
         /System/Library/PrivateFrameworks/ParavirtualizedANE.framework/ParavirtualizedANE \
         /System/Library/PrivateFrameworks/DANECPWrapper.framework/DANECPWrapper \
         /System/Library/PrivateFrameworks/ANEClientSignals.framework/ANEClientSignals \
         /System/Library/PrivateFrameworks/NeuralNetworks.framework/NeuralNetworks \
         /System/Library/PrivateFrameworks/MLModelAsset.framework/MLModelAsset \
         /System/Library/PrivateFrameworks/MLModelCache.framework/MLModelCache \
         /System/Library/PrivateFrameworks/MilAneflow.framework/MilAneflow \
         /System/Library/PrivateFrameworks/ANECompiler.framework/libORTools.dylib; do
  ipsw dyld extract "$C272" "$p" -o $W/272
  ipsw dyld extract "$C273" "$p" -o $W/273
done
python3 $W/symdiff.py          # symbol-set diff per image
python3 $W/strdiff.py          # new 27.3 bounds-vocabulary strings per image

# N1: both sides
zword dyld-cache "$C272" resolve --address 0x1c0111100     # -> __platform_memmove
zword dyld-cache "$C272" resolve --address 0x1c0113730     # -> __platform_strlen
# decompile 0x1bdaa8418 (27.2) and 0x1be66d350 (27.3)

# N2: both sides
# decompile 0x1bda7d1bc (27.2) and 0x1be63e02c (27.3); compare bzero size and entry stride
```

---

## 9. N1 continuation: context, overflow math, 27.0, and the PoC

### 9.1 Where the method runs (static, best effort)

What is proven:

- `-[_ANEVirtualClient validateNetworkCreate:…]` is an AppleNeuralEngine method, and
  AppleNeuralEngine is an ANE framework image shared by the ANE services. The 27.2/27.3 image
  inventory (`16_ane_gap/GAP_DYLIBS.md` §2) lists `aned`, `ANECompilerService`,
  `ANELargeModelCompilerService` and `ANEStorageMaintainer` at the same 382.x version as the
  framework, i.e. the compile/validation code is hosted by those daemons.
- The method is a sibling of `createValidationResultForNetworkCreateMLIR:validation_params:`
  (`0x1be66cc88`), the network-create validation entry that takes the `validation_params`
  dictionary, and the `…:directoryPath:scratchPadPath:…` arguments are exactly the compiler's
  model directory and scratch directory.
- The standard app flow is `MLModel` compile → XPC → `ANECompilerService` (the service an app's
  compile request is sent to), so the method executes in a **privileged XPC daemon**, not in the
  app process. An app reaches it with the model URL and the model's function name.

What is **not** proven: the exact `objc_msgSend` caller. `zword callers` on `0x1be66d350`
returns 0 rows (the reference index is partial), and the selector slot in `__objc_selrefs`
(`0x1e15f2898`, from `zword dyld-cache <cache> objc --image AppleNeuralEngine`) has no direct
`adrp`/`ldr` load that the linear decoder resolves. So "ANECompilerService" is an architectural
statement, not an instruction-level one. If an app links AppleNeuralEngine in-process (it is a
private framework, not a normal app dependency), the same overflow would be app-local.

`directoryPath` / `scratchPadPath` provenance: they are fields of the validation parameters
(model directory, compiler scratch directory). The app controls its model URL path (arbitrary
length is possible through nested directories) and the function name in the model spec; the
scratch path is normally chosen by the daemon. Per-field app control is not proven at a call
site, which is why the PoC drives both a public long-path compile and a direct private call.

### 9.2 Overflow math

Frame facts from §N1: `bzero(S, 0x7f0)` with `S = sp-0x868`, struct end `E = sp-0x78`, stack
canary at `sp-0x70` (8 bytes above `E`).

| field | dst | bytes to struct end (`E-dst`) | bytes to canary |
|---|---|---|---|
| uuid | `S+0x00` | `0x7f0` | `0x7f8` |
| function | `S+0x28` | `0x7c8` | `0x7d0` |
| scratchPadPath | `S+0x50` | `0x7a0` | `0x7a8` |

For a string of length `L`, bytes written past the struct end = `max(0, L - (E-dst))`; with
`L = 0x1000`:

| field | overflow past struct | overflow past canary |
|---|---|---|
| uuid | `0x810` | `0x808` |
| function | `0x838` | `0x830` |
| scratchPadPath | `0x860` | `0x858` |

Even before leaving the struct, `uuid > 0x28` clobbers the function field, `uuid > 0x50`
clobbers the scratchPad field, and `function > 0x28` clobbers the scratchPad field. Once the
canary is overwritten, the expected signature is `SIGABRT` from `__stack_chk_fail` at return
(or `SIGSEGV` for a much larger overwrite); the caller's frame and return address lie above the
canary.

### 9.3 Is it in 27.0?

**Yes.** AppleNeuralEngine 27.0 (`24A435`) `0x1bd30c02c` has the same shape:

```
sub_1c01185c0(sp - 0x868, 0x7f0)                  // ___bzero
sub_1c01186d0(sp - 0x868, v13, sub_1c011e380(v13)) // __platform_memmove(dst, s, __platform_strlen(s))
sub_1c01186d0(sp - 0x840, v14, sub_1c011e380(v14))
sub_1c01186d0(sp - 0x818, v15, sub_1c011e380(v15))
```

Stub resolution against the 27.0 cache: `0x1c01186d0` = `libsystem_platform.dylib!__platform_memmove`,
`0x1c011e380` = `__platform_strlen`, `0x1c01185c0` = `___bzero`. So the unbounded copy is present
in 27.0, 27.2, and fixed in 27.3.

### 9.4 The PoC: `amskiy/poc_ane_paths.m`

New file only; no project edits; bundle id stays `com.example.calk1` (set by `run.sh`).

**Device receipt for the first version (log `amskiy/out/kread_ane_paths.pulled`).**
Variant A with one long path component was rejected by the filesystem before
ANECompilerService saw it: `A[0x100]` reached compile and returned "A valid manifest does not
exist"; `A[0x400]…A[0x4000]` failed at the file write itself with `NSCocoaErrorDomain 514`
("file name is invalid") - the absolute path crossed `PATH_MAX` (~1024) and the single 255+ byte
component / over-long path was refused. Variant B produced no log lines at all, because A ran
first and consumed the run. Neither reached the overflow.

**Fixed design (this version).**

- **B runs first.** `run_private_variants` is called before A and is wrapped in its own
  `@try/@catch`, so an A failure or crash cannot hide it. It `dlopen`s AppleNeuralEngine,
  resolves `_ANEVirtualClient` with `objc_getClass`, the
  `validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:` selector and
  `initWithSingletonAccess`, then calls the method with a network dictionary (plus `nil` and
  `NSArray` shapes), a short baseline, one field long at a time
  (`fn_`, `uuid_`, `scratch_`, `dir_`) for `0x100, 0x400, 0x7a0, 0x7f0, 0x800, 0x1000, 0x4000`,
  and all fields `0x1000` long. Every call logs `pre` (lengths and argument classes) and
  `post (survived)` or the caught exception, fsync'd before the call.
- **A uses a real nested path.** `make_nested_dir` creates 200-byte components one at a time with
  `mkdir` + `chdir`, so each syscall path stays short and the total depth is not capped by
  `PATH_MAX`; the model file is written through the same relative walk (`walk_into`). The
  conceptual absolute path therefore exceeds `0x7f0`: for `0x4000` it is the temp base plus
  ~82 components of 200 bytes (~16.4 KB). The leaf gets `m.mlmodel`: copied from a model in
  Documents (`ane_wide.mlmodelc` etc.) when present, otherwise a 64-byte placeholder (logged).
  `+[MLModel compileModelAtURL:error:]` is then called with the long URL and its return/error
  logged.
- Crash oracle only: no payload, no kread/kwrite.

**Check result:**

```
$ xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
    -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_ane_paths.m
$ echo $?
0
```

On-device run (not executed here; needs the owner's iPhone 17,5):

```
cp amskiy/poc_ane_paths.m amskiy/poc.m && cd amskiy && \
  TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 30
```

Expected: a `SIGABRT` (`__stack_chk_fail`) or `SIGSEGV` after the last logged `B[...]: pre` line
for a long `fn_`/`uuid_`/`scratch_` variant. A clean run that logs `post (survived)` for every
variant is an honest negative (the method may return before the copies for the supplied
arguments, or the strings may be pre-truncated upstream).

---

## 10. N1 executed on this Mac (macOS 27.0) - overflow confirmed

> Scope: variant B only, in a child process of the PoC binary, 30 s timeout. No ANEDriver
> selector is invoked and no system process is touched. The Public-path variant A was skipped
> (`-B`) because it would compile through the system ANECompilerService.

### 10.1 Mac framework: vulnerable

| | value |
|---|---|
| OS | macOS 27.0, build `26A5368g`, arm64 |
| AppleNeuralEngine | **382.9.0.0.0**, from the macOS dyld cache (`/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e`) |
| `-[_ANEVirtualClient validateNetworkCreate:…]` | `0x1a26b43f4` |
| struct | `bzero(sp-0x868, 0x7f0)` |
| copies | `__platform_memmove(sp-0x868, s, __platform_strlen(s))`, same at `sp-0x840` and `sp-0x818` |

Stub resolution on the macOS cache (`zword dyld-cache <cache> resolve --address`):
`0x1a81193b0` = `libsystem_platform.dylib!__platform_memmove`, `0x1a811c710` =
`__platform_strlen`, `0x1a81191a0` = `___bzero`. So the Mac has the **same unbounded copy as
iOS 27.0/27.2** - no `copyBoundedCString`/`strlcpy` cap.

### 10.2 Child runs

Built with:

```
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML \
  amskiy/poc_ane_paths.m -o <workdir>/n1_mac
```

The PoC gained `-B` (B only), `-raw` (`class_createInstance`, no `-init`), `-init` and
`-singleton` switches (iOS syntax check still exits 0). Each strategy ran in its own child:

| strategy | result |
|---|---|
| `-singleton` | **SIGSEGV** inside `initWithSingletonAccess` before any `validateNetworkCreate` call (0x20 null deref) - not the N1 overflow |
| `-init` | `init` returns nil, `responds=0`, no calls, exit 0 |
| `-raw` | method runs with the network dictionary; `ret=(nil)` for every call; lengths `0x100, 0x400, 0x7a0` for each of `fn_/uuid_/scratch_/dir_` **survive**, then **`fn_0x7f0` → SIGABRT** |

Crash report (`~/Library/Logs/DiagnosticReports/n1_mac-2026-12-16-155530.ips`, pid 25754)
shows `"termination": Abort trap: 6` and the triggered thread frames:

```
__pthread_kill ← pthread_kill ← __abort ← __stack_chk_fail
← -[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]
   (symbolLocation 1332)
← call_validate ← try_validate ← run_private_variants ← main
```

### 10.3 Interpretation

The overflow is **real on macOS 27.0 as well**. `fn_0x7a0` (1952) survives and `fn_0x7f0`
(2032) aborts in `__stack_chk_fail` called directly from `validateNetworkCreate` - exactly the
predicted boundary (canary distance for the function field is `0x7d0`; `0x7a0 < 0x7d0 < 0x7f0`).
The canary is overwritten, which is only possible if the `memmove` wrote past the 0x7f0 struct.
The `uuid_`/`scratch_`/`dir_` variants at `0x7f0` were not reached because the process aborted
first, but the copy primitive is identical for all three fields.

After the abort the framework is at fault in our own process; nothing else was affected. The
fix is present only in the 27.3 build, so macOS 27.0 is in the vulnerable range and a macOS
27.3+ check would be the confirming counterpart.

---

## 11. ACE feasibility

> Question: can the confirmed stack OOB write (N1) become arbitrary code execution, and does
> the same call chain exist on iOS? Research-grade characterization only; no weaponized exploit.

### 11.1 Post-copy uses of the overwritten struct (macOS 27.0, `0x1a26b43f4`)

The three `memmove`s fill a struct at `sp-0x868` (0x7f0 bytes, end `sp-0x78`). Every later read of
that region in the function:

| line (pseudocode) | use | reads |
|---|---|---|
| 101 | `IOConnectCallMethod(v26, 0x11, 0, 0, sp-0x870, 0x7f8, sp-0x878, sp-0x87c)` (call site `0x1a26b477c`; stub resolves to `IOKit!_IOConnectCallMethod`) | the whole `[sp-0x870, sp-0x78)` buffer as a byte array - the network argument at `sp-0x870` plus the full 0x7f0 struct |
| 128 | `…_cold_4(v12, sp-0x870, objc_msgSend(x0), v4)` | the struct address handed to an error-formatting cold path (logging only) |
| 144 | `if (*(g_1e023cc88) == *(sp-0x70)) return v14;` | the canary, compared once at the epilogue |

There is **no userspace dereference of a field of the struct as a pointer or length**. The only
consumer that matters is `IOConnectCallMethod`, which copies the 0x7f8 bytes into the kernel as
the input struct for ANE user-client selector `0x11`.

### 11.2 Canary

- Canary stored at `sp-0x70` at entry, compared at `sp-0x70` at line 144, on the normal epilogue.
  No other read of it; it is never logged, formatted or copied into the output struct
  (`sp-0x878`/`sp-0x87c`).
- The struct ends at `sp-0x78`: **8 bytes below the canary**. A string length that stops at or
  before `sp-0x78` corrupts the entire kernel input struct **without touching the canary**, so the
  kernel-visible corruption needs no canary bypass.
- Beyond the canary: `sp-0x68…sp-0x10` are locals, `sp-0x10` holds saved `x29`, and the saved LR
  is above it. Overwriting them and passing the canary check requires the exact canary value.

### 11.3 Layout between struct end and saved state

`[struct sp-0x868 … sp-0x78][8-byte pad sp-0x78…sp-0x70][canary sp-0x70][locals sp-0x68…sp-0x18]
[saved x29 sp-0x10][saved LR sp-0x8]`. There is no saved object pointer between the struct and
the canary; the only saved control data are x29/LR, both above the canary.

### 11.4 Verdict

| claim | grade |
|---|---|
| the overflowed struct is submitted to ANEDriver before the canary check | **PROVEN** (`IOConnectCallMethod`, selector 0x11, count 0x7f8, at `0x1a26b477c`) |
| userspace ACE by corrupting a pointer field | **blocked**: no pointer dereference of the struct; the struct is consumed as bytes |
| userspace ACE by smashing saved LR | **requires a canary leak** (not present in this function; the canary is only compared) |
| kernel memory corruption from the corrupted input struct | **plausible, not proven**: the primitive is proven, the driver's parsing of the corrupted fields is not |

Additional constraint on any ACE attempt: the write is the UTF-8 bytes of an `NSString` without
its terminating NUL. It cannot contain `0x00` and only valid UTF-8 sequences, which makes forging
a canonical arm64 pointer in the overflow data hard even with a canary leak.

So: **ACE plausible only with a canary leak or a second primitive; the realistic impact of N1 is
corruption of the ANEDriver input message, not userspace control-flow hijack.**

### 11.4.1 Direct-call caveat

On the Mac the overflow was executed by calling the method on a `class_createInstance` object
(`-raw`), because `initWithSingletonAccess` itself crashes (`SIGSEGV`) and `-init` returns nil.
The copy and the IOConnect call are on the method's own path, but the real caller supplies a
properly initialized client and network object; whether it reaches the same branch with the same
arguments is not proven. That is the remaining gap between the executed primitive and a
production trigger.

### 11.5 iOS parity

| build | `validateNetworkCreate` | copies | send after the copies |
|---|---|---|---|
| iOS 27.0 (`24A435`) | `0x1bd30c02c` | `__platform_memmove(dst, s, __platform_strlen(s))` at `sp-0x868/0x840/0x818`, `bzero(0x7f0)` | `IOConnectCallMethod(…, 0x11, 0, 0, sp-0x870, 0x7f8, …)` (stub `0x1c0132f70` → `IOKit!_IOConnectCallMethod`) |
| iOS 27.2 (`24B115`) | `0x1bdaa8418` | same unbounded memmoves, same `bzero(0x7f0)` | same call, `0x11` / `0x7f8` (stub `0x1c0131f90` → `IOKit!_IOConnectCallMethod`) |
| iOS 27.3 (`24C65`) | `0x1be66d350` | `copyBoundedCString(…, 0x28/0x28/0xff)` (strlcpy) | **unchanged**: `IOConnectCallMethod(…, 0x11, 0, 0, sp-0x870, 0x7f8, …)` (stub `0x1c00fdc90` → `IOKit!_IOConnectCallMethod`) |

iOS parity: **yes**. The same function, the same three unbounded copies and the same
`IOConnectCallMethod(selector 0x11, 0x7f8)` exist in 27.0 and 27.2 at the addresses above. In 27.3
**only the copies changed**; the post-copy send is identical (same selector, same size, same
buffer address).

### 11.6 Where it runs on iOS

`ANECompilerService` is an XPC service of AppleNeuralEngine.framework
(`/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/XPCServices/ANECompilerService.xpc/ANECompilerService`,
present on the 27.2 rootfs). Its entitlements (27.2 rootfs, `codesign -d --entitlements`):

```
platform-application                     = true
com.apple.developer.hardened-process      = true
com.apple.private.coreml.decypt_allowed   = true
com.apple.rootless.storage.ane_model_cache= true
com.apple.rootless.storage.triald         = true
com.apple.PerfPowerServices.data-donation= true
com.apple.private.security.storage.MobileAssetGenerativeModels = true
com.apple.security.exception.mach-lookup.global-name = [powerlog, PerfPowerTelemetry…]
seatbelt-profiles                        = [ANECompilerService]
```

`platform-application` plus a named seatbelt profile means a privileged platform daemon; the
profile itself is not shipped as a readable file in the 27.2 rootfs. Entitlements alone do not
prove ANE driver access, but a platform daemon with the ANE model cache is the right context for
the selector-0x11 client. Combined with the app → XPC compile flow, the overflow is in a
privileged daemon, so corrupting its stack or its kernel input message has more weight than an
app-local overflow.

### 11.7 What would settle ACE

- A canary leak from the same process (not present in this function) or a second primitive that
  writes the canary value.
- A kernel-side parse of selector 0x11 that uses a field after the string fields as a length,
  count or offset (this would promote 113923 from SHAPE to CONFIRMED without any canary
  bypass).
- A debugger/probe on the real `ANECompilerService` call site to show the arguments the method
  receives from a production compile request (the direct-call caveat of §11.4.1).

---

## 12. Kernel side of selector 0x11

> Question: trace the 0x7f8-byte ANE user-client input that N1 can corrupt into the kernel
> handler, and decide whether a kernel OOB is reachable.

### 12.1 Result: no selector-0x11 handler exists in AppleH16ANEInterface

The two `externalMethod` implementations in the kext are:

| build | client | externalMethod | dispatch table | entry count |
|---|---|---|---|---|
| 27.0 `24A435` | `H11ANEInUserClient` | `0xfffffff008cbb994` | `0xfffffff007ff0148` | **0x10 (16)** |
| 27.0 `24A435` | `H11ANEInDirectPathClient` | `0xfffffff008cbbb98` | `0xfffffff007ff03c8` | **0xb (11)** |
| 27.2 `24B115` | `H11ANEInUserClient` | `0xfffffff008caee2c` | (same role) | **0x10** |
| 27.3 `24C65` | `H11ANEInUserClient` | `0xfffffff008d22d70` | (same role) | **0x10** |

Evidence: `mov w4, #0x10` next to `adrp x3, 0xfffffff007ff0000; add x3, x3, #0x148` at
`0xfffffff008cbb9cc..0xfffffff008cbb9d4` (27.0); the 27.2/27.3 pseudocode shows the same
`dispatchExternalMethod(self, selector, args, &table, 0x10, self->field_198, 0)`.

The dispatch arrays are `IOExternalMethodDispatch2022` records (0x28 bytes each) consumed by
`IOUserClient2022::dispatchExternalMethod` (`xnu/iokit/Kernel/IOUserClient.cpp:6607`), which
starts with:

```c
if (selector >= dispatchArrayCount) {
    return kIOReturnBadArgument;
}
```

Selector `0x11` = 17 is **greater than both counts** (16 and 11), so the kernel returns
`kIOReturnBadArgument` before reading any field of the 0x7f8-byte input. There is therefore **no
handler and no field of the struct that the kernel trusts** through these two user clients.

Decoded entry counts (27.0, plain u32 fields of each 0x28-byte record):

- `H11ANEInUserClient`: structIn/structOut are 0x88/0x88 (sel 0), 0x20, 0x20, 0x38/0x38,
  0x38, 0x10, 0x00/0x80, 0x20, 0x20, 0x10/0x18; selectors 0xb..0xf are zeroed entries.
  **No entry has structIn = 0x7f8.**
- `H11ANEInDirectPathClient`: structIn up to 0xc50 (sel 2), 0x828 (sel 5, 6), 0xc20 (sel 4),
  0x208 (sel 9). **No entry has structIn = 0x7f8.**

### 12.2 Execution receipt on the Mac: the send is not reached by the direct-call oracle

Child process, variant B `-raw`, lldb breakpoint on `IOConnectCallMethod` (our own process
only): the breakpoint **never fired** during the baseline calls. The overflow still aborted at
`fn_0x7f0` through `__stack_chk_fail` (report §10). So with a fabricated `NSDictionary` network
argument the method takes the early-error branch (`if ((v11 & 1) == 0) { log; return; }` in the
27.2 pseudocode) and the 0x7f8 send is **not executed**. A conditional breakpoint
`$x1 == 0x11` also never fired. No IOReturn from selector 0x11 was observed.

### 12.3 iOS parity of the send

The send is emitted by the same function in every build:

| build | send |
|---|---|
| iOS 27.0 `0x1bd30c02c` | `IOConnectCallMethod(…, 0x11, 0, 0, sp-0x870, 0x7f8, …)` (stub `0x1c0132f70`) |
| iOS 27.2 `0x1bdaa8418` | same (stub `0x1c0131f90`) |
| iOS 27.3 `0x1be66d350` | same (stub `0x1c00fdc90`) |
| macOS 27.0 `0x1a26b43f4` | same (stub `0x1a8120c90`) |

All four stubs resolve to `IOKit!_IOConnectCallMethod`. The 27.3 fix changed only the copies,
not the send. But the selector is not dispatched by either AppleH16ANEInterface user client, so
the send cannot be shown to reach an H16 kernel handler.

### 12.4 Verdict

| claim | grade |
|---|---|
| N1 is a real stack OOB write (canary abort executed on macOS 27.0) | **PROVEN** |
| the overflowed buffer is passed to `IOConnectCallMethod(0x11, 0x7f8)` before the canary check | **PROVEN** as code (decompile + stub resolution) |
| selector 0x11 reaches a handler in AppleH16ANEInterface | **REFUTED** by the dispatch counts and the XNU bound check |
| a kernel OOB from a controllable struct field | **not reachable by the evidence** - no handler reads the struct; no field can be trusted because none is read |
| CVE-2026-113923 via N1 | **UNMAPPED** (the userspace canary abort fits CVE-2026-132465's termination shape) |

The send likely belongs to the virtualized/host ANE interface (`_ANEVirtualClient`), not to the
local H16 driver; its kernel side is not in the analyzed artifacts. A future check would need the
VM host-side driver or a runtime trace showing which connection receives selector 0x11. Until
then, N1 does not supply a kernel-memory corruption primitive.
