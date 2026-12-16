# 19_n1_ace / N1_ALL_SITES

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices; coordinated disclosure. Every claim below cites
> a checkable artifact (image, vmaddr, stub resolution, pseudocode). Re-verify before trusting it.
>
> Question: find **every** site in the ANE userspace stack that 27.3 fixed with the same
> bounded-copy pattern as N1 (`copyBoundedCString` / cap + refusal), and rank them for ACE.
>
> Continuation of `18_ane_113923/USERSPACE_BEYOND_ZIN.md` (§N1, §9–§12). It does not re-decide
> those findings; it widens the call-site search and records the negatives.

Grades (project convention): **PROVEN** = both-side instruction/pseudocode decisive for the defect
*and* the impact · **CONFIRMED** = fix site proven, impact matches the CVE wording · **SHAPE** =
fix proven, CVE assigned by shape only · **UNMAPPED** = no defensible assignment.

---

## 1. Inputs and builds

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` |
| extracted images | `<workdir>/272/<image>` | `<workdir>/273/<image>` |
| tools | `otool -tv`, `nm -a`, `strings -a`, `zword dyld-cache … resolve/stubs/strings/callers`, zword MCP `decompile`/`find_string` | same |

Images scanned (12): ANECompiler, AppleNeuralEngine, ANEServices, ParavirtualizedANE,
DANECPWrapper, ANEClientSignals, NeuralNetworks, MLModelAsset, MLModelCache,
MLModelSpecification, MilAneflow, libORTools.dylib.

The 27.3 rootfs is AEA-encrypted, so the XPC service executables (`ANECompilerService`,
`ANELargeModelCompilerService`, `aned`, …) were not re-extracted. The code analysed here lives in
the cache frameworks they link (`AppleNeuralEngine.framework`), so the call-site search is
complete for the shared framework image; a statically linked copy inside an XPC service is not
excluded, only not present in the analysed artifacts.

---

## 2. Method

1. **Symbol census.** `nm -a` on all 24 extracted images: `copyBoundedCString`
   (`__ZL18copyBoundedCStringPcmP8NSString`) exists **only** in 27.3 AppleNeuralEngine
   (`t`, `0x1be66db5c`). No other image, either build, defines a bounded-copy helper.
2. **Stub map.** For each cache, every `bl` target of every extracted image was filtered to the
   cache's stub islands and resolved with `zword dyld-cache <cache> resolve --address`.
   2666/2666 (27.2) and 2746/2746 (27.3) resolved with 0 unknowns, so
   `__platform_memmove` / `__platform_strlen` / `__platform_strlcpy` / `___bzero` / `__platform_memcmp`
   are identified by resolution, not by decompiler guess.
3. **Copy-primitive census.** Each image's `__text` was BL-decoded, each call attributed to its
   enclosing function (`nm -n`), and per-function counts of the copy primitives
   (memmove, memcpy, strlen, strlcpy, strlcat, strcpy, strcat, bcopy, bzero, memset, memcmp)
   compared 27.2 ↔ 27.3. Function-level pairing is unreliable for stripped images (address-based
   names shift), so the **image-wide totals** are the primary signal and the per-function diff the
   locator.
4. **String vocabulary.** `strings -a` set difference per image filtered to
   bounds/size/overflow vocabulary, to catch a fix that keeps `memmove` but adds an explicit check.
5. **Both-side decompile** of every surviving item with the zword MCP.

The reference index is partial (`unreached_executable_bytes`, indirect calls), so "no xref" is
inconclusive, never a negative by itself; the BL census does not depend on it for direct calls.

---

## 3. `copyBoundedCString` call sites: exactly three, all in N1

`-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]`
AppleNeuralEngine, 27.2 `0x1bdaa8418` → 27.3 `0x1be66d350`.

The helper is not address-taken: no `adrp/add` to `0x1be66db5c` exists in the image (only
`0x…db8/0x…dc4/0x…dc8` are materialized as authenticated continuations). All uses are the three
direct `bl` below.

Helper @ `0x1be66db5c` (decompiled): `dst=x0, cap=x1, NSString*=x2` →
`utf8 = objc_msgSend(x2, UTF8String)`; if `utf8 == 0` return false; `n = strlcpy(dst, utf8, cap)`;
return `n < cap` (success only if the whole string fit). `strlcpy` stub resolved to
`libsystem_platform.dylib!__platform_strlcpy`.

### 3.1 The three sites, both sides

Struct: `bzero(base, 0x7f0)` in both builds. Fields at the same offsets.

| # | field | 27.2 site | 27.2 copy (unbounded) | 27.3 site | 27.3 cap | 27.3 dst |
|---|---|---|---|---|---|---|
| S1 | uuid | `0x1bdaa85c4` | `memmove(base+0x00, uuid.cStringUsingEncoding:4, strlen(...))` | `0x1be66d588` | **0x28** | `sp+0x98` = base+0x00 |
| S2 | function | `0x1bdaa85f4` | `memmove(base+0x28, function.cStringUsingEncoding:4, strlen(...))` | `0x1be66d5a0` | **0x28** | `sp+0xc0` = base+0x28 |
| S3 | scratchPadPath | `0x1bdaa8624` | `memmove(base+0x50, scratchPadPath.cStringUsingEncoding:4, strlen(...))` | `0x1be66d5b8` | **0xff** | `sp+0xe8` = base+0x50 |

Stub resolutions (27.2): `0x1c0111100` = `libsystem_platform.dylib!__platform_memmove`,
`0x1c0113730` = `__platform_strlen`, `0x1c0113230` = `___bzero`,
`0x1c0001430` = `libobjcMsgSend7.dylib!_objc_msgSend$cStringUsingEncoding:`.
Source arguments are the retained method arguments: 27.2 prologue `x22=x5, x23=x4, x21=x6` and
the copies read `x3/x4/x6` (uuid / function / scratchPadPath); 27.3 prologue
`x19=x7, x20=x6, x21=x5, x22=x4` with `[sp+0x48]=retain(x3)`, `[sp+0x40]=retain(x4)`,
`[sp+0x18]=+[_ANEVirtualClient scratchPadPath:fittingLength:](x6, 0xff)`.
So the field↔argument mapping is identical across the builds; only the copy primitive changed.

27.3 additionally clamps S3 first: `+[_ANEVirtualClient canSendScratchPadPath:fittingLength:toHostInterfaceVersion:]`
can refuse to send (`"… cannot survive an unparseable program"`), and
`scratchPadPath:fittingLength:` truncates to the host interface limit.

### 3.2 Frame facts and overflow arithmetic (27.2, `0x1bdaa8418`)

- `sub sp, sp, #0x880` after a 0x60 push; `x29 = sp+0x50`; struct base `sp+0x78`;
  `bzero(sp+0x78, 0x7f0)`; struct end `sp+0x868`.
- canary stored at `[x29,#-0x60]` = `sp+0x870` (8 bytes above the struct end), compared once at the
  epilogue.
- kernel message: `IOConnectCallMethod(self, 0x11, 0, 0, sp+0x70, 0x7f8, …)` at `0x1bdaa8788`
  (stub `0x1c0131f90` → `IOKit!_IOConnectCallMethod`). The 0x7f8-byte input is
  `[network pointer @ sp+0x70][struct sp+0x78 … sp+0x868]` and ends exactly 8 bytes below the canary.
- 27.3: `sub sp, sp, #0x8a0`; struct base `sp+0x98`; canary `[x29,#-0x68]` = `sp+0x888`;
  the same `IOConnectCallMethod(…, 0x11, …, sp+0x90, 0x7f8, …)` at `0x1be66d918`
  (stub `0x1c00fdc90` → `IOKit!_IOConnectCallMethod`) - the send is unchanged by the fix.

| field | dst | to struct end | to canary | past struct for L=0x1000 | past canary for L=0x1000 |
|---|---|---|---|---|---|
| S1 uuid | base+0x00 | 0x7f0 | 0x7f8 | 0x810 | 0x808 |
| S2 function | base+0x28 | 0x7c8 | 0x7d0 | 0x838 | 0x830 |
| S3 scratchPad | base+0x50 | 0x7a0 | 0x7a8 | 0x860 | 0x858 |

`L` is the byte length of the UTF-8 C string (no NUL written). Any `L` above the "to struct end"
column corrupts the *next* fields first (uuid>0x28 clobbers function, uuid>0x50 clobbers
scratchPad, function>0x28 clobbers scratchPad), then the rest of the struct, then the canary.
**Any `L` in (field width, to-canary] corrupts the entire kernel input message without touching the
canary** - the kernel-visible corruption needs no canary bypass.

### 3.3 Grades

| # | OOB write | grade | receipt |
|---|---|---|---|
| S1 uuid | dst field 0x28 B, copy unbounded | **PROVEN** | both-side disassembly + stub resolution; same primitive as S2 |
| S2 function | dst field 0x28 B | **PROVEN** | + executed: macOS 27.0 child run aborted in `__stack_chk_fail` from this function at `fn_0x7f0` (prior doc §10, crash report `n1_mac-2026-12-16-155530.ips`) |
| S3 scratchPad | dst field 0xff B | **PROVEN** | both-side disassembly; not reached in the run (process aborted first) |

The three are one defect with three copies. S2 is the only one with an executed abort receipt; S1
has the largest canary-free window (0x7f8) and is therefore the more interesting primitive.

---

## 4. Other bounded-copy-shaped fixes in the same stack

### 4.1 N3 `+[_ANEVirtualClient createCFDictionaryFromIOSurface:dataLength:]` - source bound added around a memmove (OOB **read**)

27.2 `0x1bdab0ad8` → 27.3 `0x1be675cac`.

- 27.2: `buf = malloc(dataLength)`; `memmove(buf, IOSurfaceGetBaseAddress(surface), dataLength)`
  (`sub_1c0111100` = `__platform_memmove`), **no** comparison against the surface's alloc size,
  then the buffer is parsed as a property list.
- 27.3: `if (dataLength == 0) refuse; if (surface == NULL) refuse; alloc = IOSurfaceGetAllocSize(surface);
  if (dataLength > alloc) { log("dataLength %llu exceeds IOSurface alloc size %llu"); refuse; }
  … if (dataLength < 8 || *(u64*)buf != "bplist00") { log("data (length %llu) is not a binary plist"); refuse; }`
  The `memmove` itself is unchanged (`sub_1c00e2ac0`, now over a bounded source).

It is the same *shape* as N1 (unbounded copy → explicit bound + refusal) but bounds the **source read**, and the destination is a heap allocation of exactly `dataLength`, so there is no write overflow. Grade for an OOB write: negative. For CVE-2026-132465 (termination): SHAPE.

### 4.2 ScratchPad clamp helpers (feature, not a pre-fix bug)

`scratchPadPath:fittingLength:` / `canSendScratchPadPath:fittingLength:toHostInterfaceVersion:` are 27.3-new (`strlen` 0→2 and 0→1, no 27.2 counterpart). They are robustness/protocol measures feeding S3; the memory bound itself is the 0xff cap of S3. UNMAPPED as a standalone bug.

### 4.3 Zin overflow lambdas (excluded family)

`ZinCheckedMulAddS64` @ ANEServices 27.3 `0x257f35d80` and `ZinAccessWithinResource` @ `0x257f35db0`
are exported (`T`) but have **no direct caller in any of the 12 extracted images** (BL census) and
`zword dyld-cache callers --cross-image` from ANECompiler returns none. The new strings
("Addition overflow", "Multiplication overflow", "Add immediate overflow",
"%s: plane id %u out of range") resolve to
`std::__function::__func<CreateMultiplyOperation()::$_0…>` and
`ZinRtDeserializeUtil::HandleOperationCommand(...).cold.7` - the Zin runtime deserializer family
already covered as U1 in `15_ane_userspace`. They are not copy sites and are not counted again here.

---

## 5. Ranked by ACE potential

| rank | site | primitive | reaches kernel? | ACE assessment |
|---|---|---|---|---|
| **1** | **S1 uuid** | unbounded UTF-8 write into base+0x00; up to 0x7f8 bytes corrupt the whole 0x7f8 kernel message and stop short of the canary | yes: the struct *is* the selector-0x11 input | top candidate: full control of the kernel message with no canary bypass. userspace ACE still blocked (see below) |
| 2 | S2 function | same, window 0x7d0 | yes | executed abort receipt; smaller canary-free window |
| 3 | S3 scratchPad | same, window 0x7a8 | yes | same, but 27.3 also clamps the source |
| 4 | N3 plist copy | OOB read + parse | IOSurface is ANE-shared | no write; information leak / termination at most |

### 5.1 Why userspace ACE is blocked (both builds)

Reads of the struct after the copies and before the send, in 27.2 `0x1bdaa8418`:

- `copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:` (`0x1bdaa8628`) uses
  `self`, `[sp+0x28]` (directoryPath) and the three arrays - **no field of the string struct**.
- the table-fill loop (`0x1bdaa8654`…`0x1bdaa86e4`) **writes** into the struct
  (`str x0,[+0x1e8+i*8]`, `str w0,[+0x15c+i*4]`, `strlcpy(+0x2e8+i*0x28, s, 0x28)`) and writes
  scalars at `+0x1c8`, `+0x250`; it reads only `[sp+0x858]` (an array count), never attacker bytes
  as a pointer or length.
- `IOConnectCallMethod(…, 0x11, …)` consumes the struct **as bytes**.
- the canary is compared once at the epilogue and never logged or copied to the output.

No pointer dereference of the corrupted region exists, the canary is only compared, and the
overflow bytes are constrained to non-NUL UTF-8, so a forged arm64 pointer is hard even with a
canary leak. Userspace ACE: **blocked without a second primitive or a canary leak**.

### 5.2 Kernel side

The corrupted buffer is the selector-0x11 ANE user-client input. The prior doc (§12) decoded both
`H11ANEInUserClient` (0x10 entries) and `H11ANEInDirectPathClient` (0xb entries) dispatch tables in
`AppleH16ANEInterface` and showed `IOUserClient2022::dispatchExternalMethod` rejects
`selector >= count`, so **no H16 kernel handler reads selector 0x11**. Unless the receiver is the
virtualized/host ANE driver (not in the analysed artifacts), the kernel-memory clause stays
unproven. CVE-2026-113923 via N1: **UNMAPPED**; the canary abort fits 132465's termination shape.

### 5.3 Secondary observation (pre-existing, not a 27.3 fix)

The same struct holds a table of 0x28-byte names at `+0x2e8` filled with a bounded `strlcpy(…, 0x28)`
for `count` entries read from an NSArray (`[sp+0x858]`). Capacity is `(0x7f0-0x2e8)/0x28 ≈ 32`
entries and there is no bound check on `count` in either build. This is not a 27.2→27.3 regression
(identical on both sides) but it is a second way to fill the same kernel message if `count` can
exceed 32. Falsifier: show the array count is capped at the source.

---

## 6. Checked surface and negatives

Copy-primitive totals per image, 27.2 → 27.3 (BL census, stub-resolved):

| image | functions with stub calls | copy-primitive delta | verdict |
|---|---|---|---|
| **AppleNeuralEngine** | 238 → 250 | memmove **24→21**, strlcpy **11→12**, strlen 10→12, bzero 32→33 | **N1 only** (3 memmove+strlen removed = S1–S3; +1 helper strlcpy; the rest are the clamp helpers) |
| ANECompiler | 51048 → 51206 | memmove 4919→4931, strlen 485→487, bzero 726→742, memcmp 1113→1116, **strlcpy 0→0** | **negative for bounded copies**: no strlcpy/strcpy/strcat on either side; churn is feature/inlining. New bound strings are asserts (LUT 32-bit, interleave, small-buffer heap cap, TID, ArgMinMax warning) plus the shared Zin overflow lambdas |
| ANEServices | 924 → 947 | bzero 33→34 only | **negative** (Zin overflow strings only; `ANE_ProgramMemoryMapRequest` bzero) |
| ParavirtualizedANE | 36 → 41 | identical | **negative**: staging rewrite; `"manifest entryCount=%lu out of range"` is a count guard in `beginStagedTransferWithManifest:…` (`.cold.5` @ `0x2a4405780`), not a copy into a fixed field |
| DANECPWrapper | 1 → 1 | identical | **negative** |
| ANEClientSignals | 10 → 10 | identical | **negative** |
| NeuralNetworks | 486 → 491 | identical | **negative** (3 Swift symbols, outlined-function shifts) |
| MLModelAsset | 1227 → 1227 | identical | **negative** |
| MLModelCache | 703 → 703 | identical | **negative** |
| MLModelSpecification | 136 → 130 | memmove 39→37, memcmp 1→0 | **negative**: all deltas in `_OUTLINED_FUNCTION_*` address shifts plus one Swift enum accessor; no bounds string, no strlcpy |
| MilAneflow | 1262 → 1262 | identical | **negative** |
| libORTools.dylib | 5403 → 5403 | identical | **negative** |

Also checked and negative:

- `strlcpy` is used **only** in AppleNeuralEngine among these images (0 in every other image, both
  builds). 27.2 already has 11 direct strlcpy sites, the same 11 functions as 27.3; the only new
  one is inside `copyBoundedCString`.
- No second bounded-copy helper exists: `nm -a` for `Bounded`/`CopyString`/`Utf8Copy`/`Clamp` finds
  only MLIR/`ClampedReLU`-style unrelated names.
- ANECompiler's `"Const symbol %s names bytes outside its procedure's buffer"` (0 strings in 27.2,
  1 in 27.3) is in `ZinIrConstManager::BuildConstTensorSection.cold.2` @ `0x1add7d394`
  (site `0x1add7d3c8`). It is a range check on a const symbol, not a cap added to a copy; the 27.2
  body is not pinned (same UNMAPPED status as `18_ane_113923` §N6).
- AppleNeuralEngine 27.3 also adds `"%@ (inputIndexArray[%u]=%u out of range, numInputs=%u)"` and
  the output variant (`0x1be69e864`). No function reference is resolvable in the partial reference
  index and no `add #0x864` exists in the decoded text; recorded **UNMAPPED**, not counted as a
  copy site.
- Zin exported helpers: see §4.3.

---

## 7. Reproduction

```bash
W=<workdir>; mkdir -p $W/272 $W/273
C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"
C273="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
for p in /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine \
         /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices \
         /System/Library/PrivateFrameworks/ANECompiler.framework/ANECompiler \
         /System/Library/PrivateFrameworks/ParavirtualizedANE.framework/ParavirtualizedANE \
         /System/Library/PrivateFrameworks/DANECPWrapper.framework/DANECPWrapper \
         /System/Library/PrivateFrameworks/ANEClientSignals.framework/ANEClientSignals \
         /System/Library/PrivateFrameworks/NeuralNetworks.framework/NeuralNetworks \
         /System/Library/PrivateFrameworks/MLModelAsset.framework/MLModelAsset \
         /System/Library/PrivateFrameworks/MLModelCache.framework/MLModelCache \
         /System/Library/PrivateFrameworks/MLModelSpecification.framework/MLModelSpecification \
         /System/Library/PrivateFrameworks/MilAneflow.framework/MilAneflow \
         /System/Library/PrivateFrameworks/ANECompiler.framework/libORTools.dylib; do
  ipsw dyld extract "$C272" "$p" -o $W/272
  ipsw dyld extract "$C273" "$p" -o $W/273
done

# the only definition of the helper
nm -a $W/273/AppleNeuralEngine | grep copyBoundedCString        # 0x1be66db5c t

# its call sites (otool names the local symbol at every direct bl)
otool -tv $W/273/AppleNeuralEngine | grep copyBoundedCString   # 0x1be66d588, 0x1be66d5a0, 0x1be66d5b8

# the 27.2 unbounded copies and their source selectors
otool -tv $W/272/AppleNeuralEngine | sed -n '/validateNetworkCreate:uuid:/,/^$/p' | grep -E 'memmove|strlen|1430'
zword dyld-cache "$C272" resolve --address 0x1c0111100     # __platform_memmove
zword dyld-cache "$C272" resolve --address 0x1c0001430     # objc_msgSend$cStringUsingEncoding:

# 27.3 side: caps in w1 immediately before each bl
otool -tv $W/273/AppleNeuralEngine | sed -n '0x1be66d57c,0x1be66d5bcp'
```

---

## 8. Falsifiers / next steps

- **S1 → 113923:** identify the production caller of `validateNetworkCreate` and whether the
  0x7f8 input reaches a kernel handler. If the receiver is the virtualized/host ANE driver rather
  than `AppleH16ANEInterface`, the kernel-memory clause becomes arguable.
- **S1 → drop:** show uuid/function are always internally generated with ≤0x27 bytes (canonical
  UUID text is 36 = 0x24 chars, which *fits* 0x28; a mangled function name does not always fit).
  This would demote the practical trigger, not the code defect.
- **§5.3:** show the table count is capped at ≤32 at the source, or that it can exceed 32; if not
  capped, it is a second pre-existing fill of the same kernel message.
- **UNMAPPED index-array messages:** pin the function referencing `0x1be69e864` with a full
  reference index on a non-partial artifact.
