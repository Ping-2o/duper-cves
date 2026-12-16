# 15_ane_userspace — ANE userspace stack, 27.2 (`24B115`) → 27.3 (`24C65`)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim
> below cites a checkable artifact (image, vmaddr, pseudocode). Re-verify before trusting.
>
> Parent work: `01_apple_neural_engine/` (ANE **kernel** kext only). This file covers the
> **userspace** ANE stack, which had not been analyzed before.
>
> Advisory (iOS 27.3): https://support.apple.com/en-us/150141
> - **CVE-2026-132465**: OOB write, bounds checking; app may cause unexpected system termination.
> - **CVE-2026-113923**: OOB write, bounds checking; app may cause unexpected system termination
>   or **corrupt kernel memory**.

Grades (project convention): **PROVEN** = both-side instruction/pseudocode decisive for the
defect *and* the CVE impact · **CONFIRMED** = fix site proven, impact matches the CVE wording ·
**SHAPE** = fix proven, CVE assigned by shape only · **UNMAPPED** = no defensible assignment.

---

## 1. Inputs and builds

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `.../24B115__iPhone17,5/dyld_shared_cache_arm64e*` | `.../273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e*` (extracted from `iPhone17,5_27.3_24C65_Restore.ipsw` with `ipsw extract --dyld`) |

Images were carved with `ipsw dyld extract <cache> <install-path> -o <dir>`; all vmaddrs below
are the dyld-cache vmaddrs preserved in the extracted Mach-O. Tool: **zword 0.2.2** (`diff`,
`decompile`, `find-string`, `callers`).

Extracted-image SHA-256 (first 16 hex):

| image | 27.2 | 27.3 |
|---|---|---|
| ANEServices | `4c0fdd7d45472bbc` | `e99133f0e571e71a` |
| AppleNeuralEngine | `230688e9d5b4854b` | `afdc99d90811fecc` |
| ANECompiler | `ebcae1f7099a3204` | `f5ceb4d10136b1dc` |
| ParavirtualizedANE | `611fde3374c9f1de` | `d0d36f87e99fc5d8` |
| MilAneflow | `484031854bfe7644` | `0f234156eade9ca6` |
| CoreML | `33cbae7bf5f57ea0` | `10be4f5e4fd51eaa` |
| Espresso | `d07d2b2f24b9f898` | `d32793bf9172541b` |
| DANECPWrapper | `26486a25ff7015be` | `9662e00bb0a0d188` |
| ANEClientSignals | `959e5291866519b2` | `df306304b58743f4` |
| MLModelAsset | `0bce65c69335ebf5` | `37000a7ffabdda0f` |
| MLModelCache | `3ddd569cb5a76cd9` | `6d38c67a03ef61b7` |
| libORTools.dylib | `db3b8c5c8fdd13b7` | `2008bca1a43581df` |

Every image differs byte-wise (new build), so "changed" below means **semantic** change.

---

## 2. Inventory and what changed

| image | 27.2 → 27.3 version | semantic change |
|---|---|---|
| **ANEServices** | 10.102.4 → 10.205.3 | **yes** — new exported bounds helpers, overflow checks in Zin runtime deserializer, plane-id check, ANEL unit-object APIs |
| **AppleNeuralEngine** | 382.101.2 → 382.200.3 | **yes** — IOSurface data-length check, plist magic check, asset-staging/cache-maintenance subsystem, `_ANEModelLoadedState` refactor |
| **ANECompiler** | 10.205.4 → 10.305.1 | **yes** (huge churn) — same Zin overflow checks, const-symbol bounds check, palette-LUT 32-bit check, latency legalizer |
| **ParavirtualizedANE** | 382.101.2 → 382.200.3 | **yes** — staged asset transfer subsystem with manifest entry-count check |
| CoreML | 3600.25.2 → 3610.2.3 | no (local-symbol numbering only) |
| Espresso | 3605.3.2 → 3610.2.4 | no (SDK build-path strings + numbering only) |
| MilAneflow | 1.104 (same) | no |
| DANECPWrapper | 2701.6 → 2702.8.1.1 | no symbol change |
| ANEClientSignals | 10.102.4 → 10.205.3 | no symbol change |
| MLModelAsset / MLModelCache | 3605.6.4 → 3610.5.4 | no symbol change |
| libORTools.dylib | 10.205.4 → 10.305.1 | no (build path only) |

The ANE-relevant semantic work is concentrated in **ANEServices + ANECompiler** (one shared
`ZinRtDeserializeUtil` runtime, duplicated in both images) and **AppleNeuralEngine**.

---

## 3. Method

1. `nm -a` symbol sets per image, joined by name → added/removed symbols
   (`.cold.N` suffixes folded; exception tables and block literals filtered).
2. `strings -a` set difference, filtered to bounds/size/length/overflow vocabulary.
3. `zword find-string <image> "<msg>"` to pin each new message to its referencing function.
4. `zword decompile` of each candidate on **both** sides; address/struct churn normalized
   (`sub_<addr>` → `F<n>`, `s_<addr>_<n>` → `struct_<n>`) before a unified diff.
5. `zword diff <old> <new>` as a cross-check for whole-image match/change counts.

---

## 4. Ranked candidates

### U1. Zin runtime deserializer: unchecked wrapping arithmetic in operation arguments  (PROVEN fix)

**Where:** `ZinRtDeserializeUtil::HandleOperationCommand` builds `RtOperationDescription`
objects from a serialized ANE program. The per-opcode argument arithmetic is implemented as
`std::function` lambdas (`CreateAddOperation`, `CreateMultiplyOperation`,
`CreateSubtractOperation`, `CreateAddImmediateOperation`). The same lambda code exists in
**ANEServices** and **ANECompiler**.

**27.2 (vulnerable) — ANEServices `__ZNSt3__110__function...Multiply...cl` @ `0x253c99414`:**

```c
uint64_t ...Multiply...(uint64_t x0, uint64_t *x1, uint64_t *x2, uint64_t *x3) {
    *x3 = *x2 * *x1;      // 64-bit multiply, wraps silently
    return 0;            // success
}
```

**27.3 (fixed) — same symbol @ `0x257f416c0`:**

```c
uint64_t v1 = *x1, v2 = *x2;
*x3 = v1 * v2;
if (__multiply_high_64(v1, v2) == 0) return 0;   // high half nonzero => overflow
if (loggerEnabled) ..._cold_1(v1, v2);           // "Multiplication overflow: 0x%llx * 0x%llx"
return 3;                                       // error status
```

The same both-side change is present for the other three lambdas:

| op | 27.2 (ANEServices) | 27.3 (ANEServices) | 27.2 check | 27.3 check |
|---|---|---|---|---|
| Add | `0x253c98fec` | `0x257f41208` | none (wrap) | `if (sum >= a) ok; else return 3` + "Addition overflow" |
| Subtract | `0x253c99308` | `0x257f4156c` | none (wrap) | `if (a >= b) ok; else return 3` |
| Multiply | `0x253c99414` | `0x257f416c0` | none (wrap) | `__multiply_high_64(a,b)==0` else return 3 |
| AddImmediate | `0x253c98ee0` | `0x257f4109c` | none (wrap) | signed-overflow check else return 3 + "Add immediate overflow" |

Second-image corroboration (ANECompiler): Multiply `0x1abcf2e68` → `0x1ac458784`, identical
shape (`*x3 = *x2 * *x1; return 0;` → `__multiply_high_64` guard, `return 3`).

New generic helpers, **exported, 27.3 ANEServices only** (`T` symbols, absent in 27.2):

- `ZinCheckedMulAddS64` @ `0x257f35d80` — `a + b*c` with multiply and add overflow detection.
- `ZinAccessWithinResource` @ `0x257f35db0`:
  `return offset >= 0 && offset <= resourceSize && size <= resourceSize - offset;`

**Object/field:** the 64-bit argument words of an ANE operation descriptor (address/size
pairs), written through the lambdas' `x3`/`x2` out-pointers into `RtOperationDescription`.

**Impact:** before the fix a wrapped product/sum was accepted as a valid descriptor value; the
descriptor is later consumed as an address or length. A wrapped length is the classic
"small allocation, large write" OOB-write primitive. Because ANEServices submits these
descriptors to the kernel, the wrapped value can be consumed **in kernel context**.

**CVE fit:** bounds-checking wording matches both entries. The kernel-memory wording fits
**CVE-2026-113923**. There is no instruction-level write receipt in userspace (the consumer is
in the kernel/daemon), so the CVE assignment is by shape: **SHAPE (113923)**.

**Falsifier:** if the `RtOperationDescription` fields written by these lambdas are re-validated
against the allocation bounds before `IOConnectCallMethod` (or in the kext), the corrupt-kernel
claim dies and the family demotes to 132465 (termination).

---

### U2. `+[_ANEVirtualClient createCFDictionaryFromIOSurface:dataLength:]`  (PROVEN fix)

**Where:** AppleNeuralEngine. 27.2 `0x1bdab0ad8` → 27.3 `0x1be675cac`.

**27.2 (vulnerable):**

```c
if (dataLength == 0) return 0;
IOSurfaceLock(surface, 0, 0);
buf = malloc(dataLength);                  // dest sized by caller's dataLength
if (dataLength && !buf) { ... }
base = IOSurfaceGetBaseAddress(surface);   // or equivalent
if (!base) { ... }
memcpy(buf, base, dataLength);             // NO check that dataLength <= surface size
IOSurfaceUnlock(surface, 0, 0);
dict = CFPropertyListCreateWithData(kCFAllocatorDefault, buf, dataLength, ...);
```

**27.3 (fixed):**

```c
if (dataLength == 0) return 0;
if (surface == NULL) return 0;
allocSize = IOSurfaceGetAllocSize(surface);
if (dataLength > allocSize) {                       // <-- NEW
    log("_ANEVirtualClient createCFDictionaryFromIOSurface : "
        "dataLength %llu exceeds IOSurface alloc size %llu");
    return 0;
}
buf = malloc(dataLength);
...
memcpy(buf, IOSurfaceGetBaseAddress(surface), dataLength);
if (dataLength < 8 || *(uint64_t*)buf != 0x30307473696c7062) {   // "bplist00" <-- NEW
    log("data (length %llu) is not a binary plist");
    return 0;
}
dict = CFPropertyListCreateWithData(...);
```

New `.cold` paths: 5 in 27.2 → 9 in 27.3; the four extra are the length/magic/parse checks.

**Object/field:** the IOSurface-backed serialized property-list blob and its caller-supplied
`dataLength`.

**Impact:** OOB **read** of the IOSurface mapping (source of the memcpy) when
`dataLength > allocSize`, followed by parsing of attacker-controlled bytes as a plist. It is not
an OOB write at this site. Termination (crash) fits; kernel memory corruption does not.

**CVE fit:** **SHAPE (CVE-2026-132465)**. Falsifier for a write: find a second call site where
the same blob is copied *into* the IOSurface with `dataLength` unchecked (none observed in this
image).

---

### U3. `HandleOperationCommand` opcode `0x581`: unchecked plane id  (PROVEN fix)

**Where:** ANEServices `ZinRtDeserializeUtil::HandleOperationCommand` 27.2 `0x253ca22ac` →
27.3 `0x257f4a5b0` (also in ANECompiler, message @ `0x1adca1824`).

**27.2:** opcode `0x581` falls straight into the normal field processing; the upper command bits
(plane id) are not inspected.

**27.3** (normalized diff of the function):

```c
if ((uint32_t)opcode == 0x581) {
    if ((opcode >> 0x22) != 0) {              // <-- NEW: plane id must be 0
        log("%s: plane id %u out of range", ...);
        return 2;
    }
    if (v18 == 0) { ... }
```

The 27.2 pseudocode has no such block at the `0x581` branch; it is the only semantic addition
in an otherwise identical function (struct renames aside).

**CVE fit:** a rejection path (bounds refusal), no write receipt → **SHAPE (132465)**. This
mirrors the kernel plane-id family already documented in `01_apple_neural_engine/PLANE_ID_FAMILY.md`.

---

### U4. ANECompiler: const-symbol bounds and palette-LUT offset checks  (UNMAPPED)

New in 27.3 ANECompiler:

- `ZinIrConstManager::BuildConstTensorSection` @ `0x1ad8f1d48`: `.cold.2` logs
  `"Const symbol %s names bytes outside its procedure's buffer"` — a new check that a const
  tensor's symbol range lies inside the procedure buffer.
- `ZinAneTd<{19,20,24,26}>::HandleCustomCodegen` @ `0x1ad48e6f4`, `0x1ad49ab4c`, `0x1ad4a7174`,
  `0x1ad4b3590`: `"PaletteLutBaseAddr offset exceeds 32 bits"` — a truncation check before the
  base address is narrowed.

Both are bounds-checking hardening in the compiler, which processes app-supplied models.
`BuildConstTensorSection` does not exist under that name in 27.2 (renamed or split), so no
one-to-one pre-fix body could be pinned → **UNMAPPED** for the CVE, though the checks are real.

---

### U5. ParavirtualizedANE staged asset transfer  (UNMAPPED)

`-[_ANEVirtualPlatformClient beginStagedTransferWithManifest:publishedDirectory:uuid:]`
27.3 @ `0x2a43f4e24` (not found by that name in 27.2) is part of a new staged-asset subsystem
(`_ANEAssetStagingState`, `publishStagedAssetForUUID:`, …). Its `.cold.5` logs
`"manifest entryCount=%lu out of range"`.

This is a **new feature with a check built in**, not a bound added to pre-existing code, and it
is the host/virtualization path (`_ANEVirtualPlatformClient`). **UNMAPPED** for the ANE CVEs.

---

### R1. Refuted: `-[_ANEProgramForEvaluation validateRequest:model:method:error:]` is a refactor

It is new in 27.3 (`0x1be646bb4`) and bounds-checks `inputIndexArray[i] < numInputs` /
`outputIndexArray[i] < numOutputs`. But the same check already existed in 27.2 inside
`-[_ANEProgramForEvaluation processRequest:model:qos:qIndex:modelStringID:options:returnValue:error:]`
@ `0x1bda70030` (`"%@: inputIndexArray[%u]=%u >= lModel.numInputs=%u"`). The 27.3 code only moved
it into a dedicated method (`"%@: inputIndexArray[%u]=%u >= model.numInputs=%u"`). Not a fix site.

Likewise `_ANEModelLoadedState` and `_ANEIncrementalHash` are new plumbing classes, and
`_ANECacheMaintenance isPath:safelyWithinDirectory:` is path-traversal hardening (not the ANE
memory-safety CVEs).

---

## 5. Is the kext's private interface constructed in userspace with unchecked sizes?

Partly yes, and U1 is the receipt:

- ANEServices contains the userspace half of the ANE program pipeline: `ZinRtDeserializeUtil`
  deserializes a program into `RtOperationDescription` objects whose address/size words come
  from opcode arguments. In 27.2 those words were computed with **wrapping** add/sub/mul.
- ANEServices then talks to the kernel driver: strings `"%s: IOConnectCallMethod() ERROR
  status=%x"`, `"IOConnectMapMemory64() mapped at 0x%llx with size %llu"`, `"ANEDriver Device
  Open succeeded..."` — i.e. the descriptors cross to `AppleH11ANEInterface` via a user client.
- 27.3 adds overflow rejection at exactly those constructions and a plane-id check in the
  command word, plus the shared `ZinAccessWithinResource` bounds helper.

What is **not** proven: that the specific endpoint-message fields analyzed on the kext side
(`liveInParam`, tile/plane/surface offsets) are filled from these lambdas. No user-space string
ties to `pInferenceCallPropertyBuf` was found (`strings | grep -i InferenceCallPropertyBuf`
is empty in both ANEServices builds), so the link is architectural (same program object crosses
the user client), not field-level. Grade for the linkage: **SHAPE**.

---

## 6. CVE mapping verdict

| CVE | kernel kext (prior work) | userspace (this file) | best userspace candidate |
|---|---|---|---|
| CVE-2026-132465 (termination) | SUPPORTED (tile/plane/surface) | SHAPE | U2 (IOSurface dataLength OOB read), U3 (plane id) |
| CVE-2026-113923 (corrupt kernel memory) | UNMAPPED | SHAPE | **U1** (wrapped sizes in program descriptors sent to the kernel) |

**Answer to "does either ANE CVE map to userspace?":** not decisively. Both userspace families
prove the *fix* (both-side pseudocode), but neither proves the CVE *impact* (a write into kernel
memory) on the userspace side. U1 is the best-supported userspace candidate for
**CVE-2026-113923** and raises it from UNMAPPED to SHAPE; U2/U3 fit the termination shape of
**CVE-2026-132465**. The two advisory entries cannot be uniquely assigned from diffs alone; the
27.3 GM credits / Calif disclosure remain the resolution path.

---

## 7. Falsifiers / next steps

- U1 → PROVEN: trace an `RtOperationDescription` field written by a checked lambda into the
  `IOConnectCallMethod` input struct, and show the kernel consumer uses it as a length without
  re-validation. (Would need the ANEDriver input struct definition + kext consume site.)
- U1 → drop: find a re-validation of the same fields in `ANEServicesDevice` before the trap.
- U2 → 113923: find a reverse copy (into the IOSurface) with unchecked `dataLength`.
- U4: locate the 27.2 body that became `BuildConstTensorSection` and diff the const-offset
  computation there.

## 8. Reproduction

```bash
W=<scratch>; mkdir -p $W/272 $W/273
C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"
C273="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
ipsw dyld extract "$C272" /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices -o $W/272
ipsw dyld extract "$C273" /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices -o $W/273
zword diff $W/272/ANEServices $W/273/ANEServices
zword decompile $W/272/ANEServices -- '__ZNSt3__110__function6__funcIZ23CreateMultiplyOperationvE3$_0F23ZinComputeProgramStatusyyRyEEclEOyS7_S4_'
zword decompile $W/273/ANEServices -- '__ZNSt3__110__function6__funcIZ23CreateMultiplyOperationvE3$_0F23ZinComputeProgramStatusyyRyEEclEOyS7_S4_'
```

---

## 9. U1 to kernel — descriptor field, submission path, kernel consumer

Status of this section: the **fix is proven on both sides (userspace and kernel)**; the **kernel
OOB consumer is not pinned**. Grade for the CVE impact stays **SHAPE (CVE-2026-113923)**.

### 9.1 Which descriptor fields the U1 lambdas compute

The lambdas are the arithmetic targets of
`std::function<ZinComputeProgramStatus(uint64_t, uint64_t, uint64_t&)>` stored in
**`RtBinaryExpressionOperationDescription`** (vtable `__ZTV38RtBinaryExpressionOperationDescription`
@ `0x26e0ac268`, ANEServices 27.3). They are built by
`CreateExpressionOperation(RtExpressionType)` @ `0x257f3b1dc`, reached from
`ZinRtDeserializeUtil::AllocateOperationDescription(...)` @ `0x257f49acc` (i.e. from the program
deserializer, not from the model parser).

Layout observed in the dyld-cache symbols and pseudocode:

| field | how it is seen | meaning |
|---|---|---|
| `+0x2c` | `Clone` @ `0x257f3dad4` writes `x0[0xb]` | `RtExpressionType` (add / subtract / multiply / add-immediate / …) |
| `+0x30` | read as `x0[0xc]` by `RtGraphGetExpressionOpSizeInTable` @ `0x257f4d070` | expression op kind/size class |
| `+0x38`, `+0x48` | `VisitBinaryExpressionOp` @ `0x257f3889c` visits `x1[7]`, `x1[9]` | the two operand keys (looked up in the runtime operation hash map) |
| `+0x58` | `VisitBinaryExpressionOp` calls `std::function<...>::operator()(x1 + 0xb, v5, v8, &local_38)` | the U1 `std::function` |
| result | `local_38.field_0` passed to `RtContext[0x20](ctx, desc, value)` | computed expression value |

Attacker-controlled inputs are the **operands and expression type**, which are program image
words parsed by `HandleOperationCommand` from the `ZinComputeProgram` buffer (the compiled ANE
program the app causes to be submitted). The wrapped value is written through the `uint64_t&`
out-reference, then handed to the context callback.

### 9.2 Submission path to ANEDriver

ANEServices is the driver client in this image:

- `"%s: IOConnectCallMethod() ERROR status=%x"`, `"IOConnectMapMemory64() mapped at 0x%llx with size %llu"`, `"ANEDriver Device Open succeeded with usage type: %d"`, `"ANEServicesDevice::ANEServicesDeviceOpen kANEUserClientCommand_DeviceOpen call failed result=0x%x"`.
- `_IOConnectCallMethod` / `_IOConnectCallStructMethod` / `_IOConnectCallAsyncMethod` / `_IOConnectMapMemory64` are imports of the image.

The ANE program object is handed to the user client over this connection. **The numeric
selector and the exact struct offsets are not pinned here**: Mach-O import slots are not named
in the function index, so `caller-args` cannot recover the selector immediate. That is a stated
gap, not a negative result.

### 9.3 Kernel side (AppleH16ANEInterface)

The kext carries its **own copy of the Zin runtime deserializer** (demangled C++ name strings,
e.g. `"ZinComputeProgramStatus ZinRtDeserializeUtil::HandleOperationCommand(const ZinComputeProgramRT *const, RtProcedureGraphNode *, RtOperationDescription *, ZinRtDeserializeUtil::ZinRtCommandIterator &)"`).

| item | 27.2 (`24B115`) | 27.3 (`24C65`) |
|---|---|---|
| `HandleOperationCommand` | `0xfffffff008d0713c` | `0xfffffff008cd4ed0` |
| Multiply lambda | `0xfffffff008cfed90` | `0xfffffff008cccad4` |
| Add lambda | `0xfffffff008cfec00` | `0xfffffff008ccc8ac` |
| Add-immediate lambda | `0xfffffff008cfe91c` | `0xfffffff008ccc564` |

Both-side receipt (Multiply):

```
27.2 @0xfffffff008cfed90:
    *x3 = *x2 * *x1;
    return 0;

27.3 @0xfffffff008cccad4:
    *x3 = v1 * v2;
    if (__multiply_high_64(v1, v2) == 0) return 0;
    sub_fffffff008dd6c2c(&g_fffffff00744d7c0, g_fffffff00802d9b8, 0x10,
                         &g_fffffff00747689d);   // "Multiplication overflow: 0x%llx * 0x%llx"
    return 3;
```

The plane-id check was also added to the kernel `HandleOperationCommand` (normalized pair diff,
27.2 `0xfffffff008d0713c` vs 27.3 `0xfffffff008cd4ed0`):

```
+ if ((v19 >> 0x22) != 0) {
+     ... "ZinComputeProgramStatus ZinRtDeserializeUtil::HandleOperationCommand(...)"
+     return 2;
+ }
```

**Consuming instruction: not pinned.** The computed value is consumed by the function pointer
at `RtContext+0x20`, invoked as `ctx->[0x20](ctx, description, value)`. That pointer is
installed at runtime; no static store to it (and no `blr` targeting it) was resolved in either
build. Therefore I cannot yet show the value used as a `kalloc` size, `memcpy` length, mapping
offset or loop bound. OOB: **not proven**.

### 9.4 Was a kernel-side check added in 27.3?

**Yes.** The overflow guards and the plane-id check are present in the 27.3 kext and absent from
both 27.2 and 27.0 kexts (`strings -a <kext> | grep -c "Multiplication overflow"` = 1 / 0 / 0).
The fix is **not userspace-only**; the same arithmetic is hardened in the kernel copy.

### 9.5 Grade

| claim | grade |
|---|---|
| 27.2 wraps, 27.3 rejects on both userspace and kernel copies | **PROVEN** (instruction-level both sides) |
| the wrapped value reaches a kernel size/count/offset (OOB write) | **SHAPE** — consumer callback unresolved |
| CVE fit | **CVE-2026-113923** by shape (kernel-side arithmetic, bounds-checking wording); **CVE-2026-132465** not excluded |

Falsifier for the OOB claim: resolve `RtContext+0x20` to a setter that stores the value into a
descriptor field later used as a length, or show it is only logged/compared (then the family
demotes to 132465, termination).

---

## 10. U1 to kernel, continued — the `RtContext[0x20]` callback

Result: **the callback was not resolved.** The invoke site and the descriptor slots were
resolved further; the callback target is a virtual method of an unnamed, stripped class whose
vtable is in `__AUTH_CONST`. Details and receipts below.

### 10.1 Resolved: the invoke site and the descriptor slots

`VisitBinaryExpressionOp(RtContext*, RtBinaryExpressionOperationDescription const*)`
(27.2 `0x253c906e0` → 27.3 `0x257f3889c`, ANEServices) is unchanged between builds and shows
the exact call chain:

```c
uint64_t v5 = VisitAnyOp(ctx, x1[7]);          // operand 1 at desc+0x38
uint64_t v8 = VisitAnyOp(ctx, x1[9]);          // operand 2 at desc+0x48
uint64_t v4 = ctx->vtable[0x18](ctx, x1[7]);   // operand 1 value
uint64_t v6 = ctx->vtable[0x18](ctx, x1[9]);   // operand 2 value
uint64_t local_38 = 0;
if (std::function<Status(uint64_t,uint64_t,uint64_t&)>::operator()(
        x1 + 0xb /* desc+0x58 */, v4, v6, &local_38) == 0)   // <-- the U1 lambdas
    ctx->vtable[0x20](ctx, x1, local_38);                    // <-- unresolved callback
```

So the U1 result is written to a stack slot and immediately passed as the third argument of a
virtual call on the same `RtContext` object. The `std::function` lives at **description+0x58**
(not +0x48; +0x48 is operand 2).

### 10.2 Vtable enumeration (what was checked)

`RtContext` is a polymorphic class: `*ctx` is its vptr and the slots are virtual methods. The
extracted Mach-O keeps fixups encoded, so vtables were decoded from the cache itself with
`zword dyld-cache <cache> pointers`:

- `__DATA_CONST` (`0x26945e608`, 0x4000): 1499 decoded pointer slots, 76 groups — no group has
  three or more code slots inside ANEServices.
- `__AUTH_CONST` (`0x26e0ab348`, 0x4000): 1356 decoded slots, 253 groups. Every
  `Rt*OperationDescription` vtable is there, e.g. `RtBinaryExpressionOperationDescription`
  @`0x26e0ac268` with slots `+0x8=Clone 0x257f3dad4`, `+0x10=0x257f3f678`, `+0x18=0x257f3f6bc`,
  `+0x20=0x257f3e7b8`.

No group could be shown to be `RtContext`'s vtable: the class has no RTTI name in the image, the
constructor that installs the vptr cannot be distinguished from ~200 other vptr installs, and
slot `+0x20` differs per class. Decompiling the plausible shared slot targets
(`0x257f3e7b8`, `0x257f3e68c`, `0x257f3f4d8`, `0x257f3f3a0`) returned other
`Rt*OperationDescription::UpdateDataDependency`-style methods, not a setter for the U1 value.

### 10.3 Kernel side (same code, same fix)

The kernel copy of `ZinRtDeserializeUtil` has the same structure, and 27.3 hardened it
identically. Both-side kernel receipts (from §9.3): Multiply lambda 27.2
`0xfffffff008cfed90` (`*x3 = *x2 * *x1; return 0;`) → 27.3 `0xfffffff008cccad4` (overflow check,
return 3). `HandleOperationCommand` 27.2 `0xfffffff008d0713c` → 27.3 `0xfffffff008cd4ed0`, which
also gained the plane-id check. The 27.3 kernel has the same `"Multiplication overflow"`,
`"Addition overflow"`, `"Add immediate overflow"` and `"plane id %u out of range"` strings;
27.0 and 27.2 have none.

### 10.4 Does the value reach a kernel size/count/offset?

**Not proven.** The chain that is proven: program words → `HandleOperationCommand` →
`RtBinaryExpressionOperationDescription` operands → U1 arithmetic (wrap in 27.2, reject in
27.3) → `RtContext[0x20](ctx, desc, value)`. The last hop is a virtual call whose target is
unresolved in both userspace and kernel builds, so there is no receipt of `value` becoming a
`kalloc` size, `memcpy` length, mapping offset or loop bound.

What can be said about the value's likely role: the operands are keys into the
vmaddr→operation table used by `RtGraphGetExpressionOpSizeInTable` (`0x257f4d070`), and the
nearby passes are `ValidateVmaddresses` and `RtGraphCreateVmAddrToOperationDescriptionMap`,
i.e. the value is in the vmaddr/size domain. A wrapped vmaddr that passes validation would be
the OOB primitive; a wrapped one that fails validation is only a termination.

### 10.5 Grade and CVE fit

| claim | grade |
|---|---|
| kernel and userspace copies wrap in 27.2 and reject in 27.3 | **PROVEN** |
| U1 value is consumed as a kernel size/count/offset (OOB write) | **not proven** |
| CVE-2026-113923 (corrupt kernel memory) | **SHAPE only** |
| CVE-2026-132465 (termination) | supported by the rejection path (SHAPE) |

**Final userspace verdict for the family:** the fix is real and duplicated across the stack, but
the OOB impact is unproven. On current receipts the defensible CVE fit is
**CVE-2026-132465 (termination)**; **CVE-2026-113923 stays SHAPE** until `RtContext+0x20` is
resolved.

How to resolve it next (static resolution is exhausted): run the CAL-K1-style harness on the
owner's device with a breakpoint or log on the virtual call and read the callback address from
the vtable at runtime; then decompile that address and check whether `value` is stored into a
length field.

Falsifier: if the runtime callback only logs or compares the value, the family demotes to
132465. If it stores it into a field later used as a length, the family promotes to CONFIRMED
for 113923.

---

## 11. U4 and U5, and one more angle on the §10 callback

### 11.1 U4a — ANECompiler const-symbol bounds (`ZinIrConstManager::BuildConstTensorSection`)

**27.3:** `0x1ad8f1d48`; `.cold.2` @ `0x1add7d394` logs
`"Const symbol %s names bytes outside its procedure's buffer"`. The check bounds a const
symbol's byte range against the procedure's buffer before the symbol is placed in the const
tensor section.

**27.2 counterpart:** none by that name. `nm -a 272/ANECompiler | grep BuildConstTensorSection`
is empty; the only `BuildConst*` symbol is `KernelAndConstTensorFunctionBuilder::BuildConstTensorRasterFunc`.
The caller exists in both (`ZinIrConstManager::BuildMachO`: 27.2 `0x1ad17d5e8` → 27.3
`0x1ad8f19ec`), and in 27.3 it calls the new function at `0x1ad8f1c58`. So in 27.2 the
const-tensor placement was inline in `BuildMachO`, but the check condition could not be pinned
in a bounded pass (the assert block is merged and the 27.2 inline body is large). No both-side
receipt is claimed.

**What is bounded:** a const tensor's `offset + size` against the procedure buffer. Source of
the value: the compiled program's const section (model/program image, i.e. attacker-influenced
through the compiled model). Guarded access: the const-tensor placement / memcpy into the
mutable program section.

**Kernel consumer:** not traced. The const section is embedded in the program submitted to
ANEDriver, but no selector/struct offset was pinned for it (same limitation as §9.2).

**Grade: UNMAPPED** (check is real, pre-fix side not pinned).

### 11.2 U4b — palette-LUT 32-bit offset check

**27.3:** `"PaletteLutBaseAddr offset exceeds 32 bits"` is referenced from
`ZinAneTd<19>::HandleCustomCodegen` @ `0x1ad48e6f4` (site `0x1ad48ef48`; the assert is at
`0x1ad48ef4c`), and from the `<20>`, `<24>`, `<26>` instantiations (`0x1ad49ab4c`,
`0x1ad4a7174`, `0x1ad4b3590`).

**27.2:** the same function exists (`0x1acd207a0`) but the string is absent
(`strings -a 272/ANECompiler | grep "exceeds 32 bits"` is empty). 27.2 does have the sibling
check `"Incorrect alignment for PaletteLutBaseAddrLo offset"`.

**What is bounded:** the 64-bit palette-LUT base-address offset before it is narrowed to 32
bits. The value comes from the compiled kernel's LUT symbol placement (program image). The
guarded access is the field write of the narrowed address used by the codegen.

**Caveat:** the assert block is shared with unrelated asserts (the block entered by
`b.ne 0x1ad48ef20` after `cmp w8, #0x81`), so the exact compare guarding this assert could not
be isolated; the check's existence and its 32-bit-narrowing subject are from the string and its
call site, not from a pinned branch receipt.

**Kernel consumer:** the LUT address is part of the ANE program; not traced to a kext consumer.

**Grade: UNMAPPED** (single-side string receipt; no pinned condition).

### 11.3 U5 — ParavirtualizedANE staged-transfer manifest entry count

**27.3:** `-[_ANEVirtualPlatformClient beginStagedTransferWithManifest:publishedDirectory:uuid:]`
@ `0x2a43f4e24`; `.cold.5` @ `0x2a4405780` logs `"%@: ERROR manifest entryCount=%lu out of range"`.
The function is new (not found by name in 27.2) and belongs to a new staging subsystem
(`_ANEAssetStagingState` with `expectedFileSizes`, `receivedByteCounts`, `fileDigests`,
`isComplete`, `publishStagedAssetForUUID:`, …).

**27.2 counterpart:** the manifest handling was inside
`-[_ANEVirtualPlatformClient assetReceivedFromGuest:]` (`0x29e2f4ecc` → 27.3 `0x2a43f67a0`,
237 → 722 pseudocode lines). That is a subsystem rewrite, not a check added to existing code;
a both-side receipt of "check absent → present" cannot be isolated from the rewrite.

**What is bounded:** the number of entries in the guest-supplied asset manifest against a
fixed manifest limit before the entries are iterated. Source: the guest (virtualized host)
manifest dictionary. Guarded access: the per-entry loop / dictionary lookup (an array-bound
style guard, not a memcpy length).

**Kernel consumer:** none in `AppleH16ANEInterface`; this is the host-side virtualization
client in the guest, not the ANE driver path.

**Grade: UNMAPPED** (new feature with a built-in check; no pre-fix counterpart).

### 11.4 One more angle on the §10 callback: match vtable slots to constructors

Attempted as suggested. The decoded `__AUTH_CONST` groups are vtables; constructors install
`vptr = group_start + 8` (verified: `RtBinaryExpressionOperationDescription` vtable symbol
`0x26e0ac268`, group `0x26e0ac270`, constructor store `0x26e0ac278`). Matching every group
against every vptr-install store associates each vtable with its constructor, but the
constructors are unnamed and the class with slots `+0x18` (get operand value) / `+0x20` (consume
result) cannot be told apart from the other 252 groups: no group has a slot `+0x20` whose
decompilation stores its third argument into the object named by its second.

An additional observation: `RtContext` may not even be defined in ANEServices. If the object is
created by the ANE daemon (aned) or by AppleNeuralEngine and passed in, its vtable lives in that
other image, which would explain why nothing in ANEServices' `__AUTH_CONST` matches. That
hypothesis is untested.

### 11.5 Final ANE CVE fit after §11

| CVE | best evidence | grade |
|---|---|---|
| **CVE-2026-132465** (OOB write → termination) | kernel tile/plane/surface family (`01_apple_neural_engine`), plus userspace U2/U3 rejection paths | **SHAPE** (fix proven, write not proven) |
| **CVE-2026-113923** (OOB write → corrupt kernel memory) | U1: kernel and userspace copies wrap in 27.2, reject in 27.3; value crosses into the kernel program object | **SHAPE** (consumer callback unresolved) |

**113923 did not move.** U4 and U5 added no mapping (both UNMAPPED), and the callback angle was
inconclusive, so the family stays where §10 left it: the fix is PROVEN on both sides, the OOB
consumer is not. Nothing in this pass demotes the family either; the 27.3 rejection paths are
consistent with both CVE wordings.

---

## 12. Testing the hypothesis: is `RtContext` constructed outside ANEServices?

**Result: no evidence for the hypothesis, and the callback still could not be resolved.
`aned` is not available in the artifacts on hand, so the search stops here as instructed.**

### 12.1 Search for `RtContext` across the ANE userspace images

`nm -a <image> | grep -c RtContext` and `strings -a <image> | grep -c RtContext`, both builds
(27.2 `24B115`, 27.3 `24C65`) unless noted:

| image | symbols | strings |
|---|---|---|
| **ANEServices** | **16** | **4** |
| AppleNeuralEngine | 0 | 0 |
| ANECompiler | 0 | 0 |
| Espresso | 0 | 0 |
| CoreML | 0 | 0 |
| MilAneflow | 0 | 0 |
| ParavirtualizedANE | 0 | 0 |
| DANECPWrapper | 0 | 0 |
| ANEClientSignals | 0 | 0 |
| MLModelAsset / MLModelCache | 0 | 0 |
| libORTools.dylib | 0 | 0 |
| NeuralNetworks (27.3 only, extracted for this check) | 0 | 0 |

The only `RtContext` occurrences in the whole ANE userspace stack are the four Visit functions
in ANEServices (`VisitAnyOp`, `VisitBinaryExpressionOp`, `VisitRangeExpressionOp`,
`ZinComputeProgramEvalExpressionNode`). No other image mentions the type.

### 12.2 `aned`

Not obtainable: `/usr/libexec/aned` was not found under
`<firmware>` (bounded `find`), `rootfs_24A435` is a 628 KB
partial tree, and `rootfs_24A435_full` is the IPSW extraction (Firmware plus an encrypted root
filesystem AEA dmg), not a mounted rootfs. The dyld cache does not carry executables.

### 12.3 Additional test: does `EvalExpressionNode` appear in any decoded vtable?

Decoded pointer slots: `__DATA_CONST` (27.3, 1499 slots) and `__AUTH_CONST` (27.3, 1356 slots).
None of `ZinComputeProgramEvalExpressionNode` (`0x257f384f0`), `VisitAnyOp` (`0x257f3861c`) or
`VisitBinaryExpressionOp` (`0x257f3889c`) appears in any slot. So no vtable in those two
segments references the expression visitor. If `RtContext`'s vtable exists at all, it is either
in writable `__DATA`/`__DATA_DIRTY` (not exhaustively scanned) or is installed at runtime, or
the object comes from another process.

### 12.4 Slot `+0x20` target and what `value` becomes

Not resolved. Unchanged from §10: `value` is the overflow-checked result of the U1 arithmetic
over two expression operands; it is passed as the third argument of a virtual call on
`RtContext`. No descriptor field, size, count or offset was proven for it.

### 12.5 Did 113923 move?

No. CVE-2026-113923 stays **SHAPE**: the wrap→reject fix is PROVEN on both userspace and
kernel sides, but the OOB consumer is not. CVE-2026-132465 remains the defensible floor
(rejection/termination shape).

Searched surface, in summary: every ANE-related dyld image in both builds; `__DATA_CONST` and
`__AUTH_CONST` pointer tables; symbol/string indexes; the kernel kext's own copy of the
deserializer. Not searched: writable `__DATA`/`__DATA_DIRTY` pointer tables, `aned` (unavailable),
and runtime state on device.

---

## 13. zword MCP retry on the `RtContext[0x20]` callback

**Result: no vtable and no constructor found. The callback target stays unresolved.**

Tool: the zword MCP (`tools.zword`) in this session, on the ANEServices images from both caches.
The MCP is confined to its import root, so the extracted images were copied to
`<home>/zword/samples/ane_{272,273}/` and queried there.

### 13.1 What the MCP returned

- `find_function` with `name: "RtContext", contains: true` (27.3): only the four Visit
  functions and `ZinRtProcedureGraphUtil::RtGraphParseTable` / `...Get*SizeInTable` - i.e. the
  same 16 symbols already known. No constructor, no class method.
- `xrefs` on `ZinComputeProgramEvalExpressionNode` (`0x257f384f0`): **0 references**.
- `xrefs` on `VisitAnyOp` (`0x257f3861c`): 5 call references, all from the Visit functions and
  `EvalExpressionNode` itself.
- `xrefs` on `VisitBinaryExpressionOp` (`0x257f3889c`): 1 call, from `VisitAnyOp` `0x257f3872c`.
- `xrefs` on `ZinRtProcedureGraphUtil::RtGraphParseTable` (`0x257f4c434`): **0 references**.
- `read_class` for `class: "RtContext"`: `not_found` (`"No class named RtContext"`). The same
  tool also returns `not_found` for the known
  `RtBinaryExpressionOperationDescription` and for its vtable addresses
  (`0x26e0ac268`, `0x26e0ac278`), because the class index needs a sweep and the MCP surface in
  this session exposes no sweep controls (`start_sweep` is not among the callable tools).

Preparing the CLI index (`zword prepare`) on the same image did not change the xref result:
the reference index stays partial because function discovery does not reach every executable
byte, and both `EvalExpressionNode` and `RtGraphParseTable` remain unreferenced inside the image.

### 13.2 Interpretation

The two functions that take `RtContext*` and are exported have no caller inside ANEServices.
That is consistent with §12's hypothesis: the `RtContext` object is constructed by the client of
ANEServices (the ANE daemon, `aned`), not by the library. `aned` is not in the available
artifacts (not in the dyld cache, and the rootfs available is an IPSW extraction with an
encrypted AEA root dmg), so its vtable cannot be read.

### 13.3 Slot +0x20 target and what `value` becomes

Not resolved. Unchanged from §10/§12: `value` is the overflow-checked result of the U1
arithmetic over two expression operands, passed as the third argument of the `RtContext`
virtual call. No descriptor field, size, count or offset is proven for it.
Grade for the callback: **UNMAPPED**.

### 13.4 Did 113923 move?

No. CVE-2026-113923 stays **SHAPE** (fix PROVEN both sides, OOB consumer unproven);
CVE-2026-132465 remains the defensible floor. Searched surface for this retry: the ANEServices
images via the zword MCP (symbols, xrefs, class facts), plus a prepared CLI index. Not searched:
`aned` (unavailable) and runtime state.
