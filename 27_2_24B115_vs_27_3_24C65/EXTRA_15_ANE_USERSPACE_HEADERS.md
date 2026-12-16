# 15_ane_userspace_headers — named class/method map of the ANE userspace stack (27.2 `24B115` → 27.3 `24C65`)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on the
> owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every row cites the
> artifact it was read from (image, vmaddr, symbol). Re-verify before trusting.
>
> Companion to **`ANE_USERSPACE.md`** (same directory): that file has the vulnerability analysis
> (U1–U5) and raw addresses; this file is the **name map** so later passes can say
> `RtBinaryExpressionOperationDescription::operand1Key` instead of `x1[7]` / `0x38`.
>
> Naming rule used here: a name is either **Apple's** (it appears in a Mach-O symbol or a
> class-dump header) or **assigned** (descriptive, invented in this document, marked `*`).
> An assigned name is a reading of the code, not a claimed Apple identifier.

---

## 1. Inputs, extraction, where the headers live

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/24C65__iPhone17,5/dyld_shared_cache_arm64e` (from `iPhone17,5_27.3_24C65_Restore.ipsw` via `ipsw extract --dyld`) |
| extracted images | `<workdir>/272/<image>` | `<workdir>/273/<image>` |
| ObjC headers | `<workdir>/hdr272/<framework>/<Class>.h` | `<workdir>/hdr273/<framework>/<Class>.h` |

Regeneration (one framework at a time; class-dump must read the cache directly, not the extracted
Mach-O — on an extracted image `ipsw class-dump` fails with
`failed to read objc_class_t at vmaddr ... no file data at address` because the ObjC lists are
chained-fixup encoded and only the cache reader decodes them):

```bash
W=<workdir>; C=<firmware>/<build>__iPhone17,5/dyld_shared_cache_arm64e
ipsw extract --dyld <ipsw> -o <dyld dir>                       # 27.3 only
for p in ANEServices AppleNeuralEngine ANECompiler ParavirtualizedANE MilAneflow \
         DANECPWrapper ANEClientSignals libORTools.dylib CoreML Espresso NeuralNetworks; do
  ipsw dyld extract "$C" "$(ipsw dyld info "$C" --dylibs | grep -i "/$p$" | awk '{print $2}')" -o $W/272
done
ipsw class-dump "$C" /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine \
     --headers -o $W/hdr272
```

ObjC header inventory (`find <dir> -name '*.h' | wc -l` per framework):

| framework | 27.2 | 27.3 | notes |
|---|---|---|---|
| AppleNeuralEngine | 43 | **47** | +`_ANEAtomicPublish`, `_ANECacheMaintenance`, `_ANEIncrementalHash`, `_ANEModelLoadedState` |
| ParavirtualizedANE | 4 | **5** | +`_ANEAssetStagingState` |
| ANEServices | 2 | 2 | only `ANEServicesLog` is ObjC; the rest is C++ |
| DANECPWrapper | 2 | 2 | unchanged |
| CoreML | 411 | 411 | unchanged |
| Espresso | 134 | 134 | unchanged |
| NeuralNetworks | 171 | 171 | unchanged |
| ANECompiler, MilAneflow, ANEClientSignals, libORTools | 0 | 0 | pure C++ / no ObjC classes |

Headers are generated artifacts and are **not committed**; the commands above reproduce them.

---

## 2. ObjC map (AppleNeuralEngine, ParavirtualizedANE, CoreML, Espresso)

The userspace ANE stack has two layers: a **driver client** (ANEServices C++ →
`ANE::ANEServicesDevice`, §3.1) and a **framework layer** (AppleNeuralEngine ObjC, which wraps the
client and talks to the `aned` daemon). Method names below are from
`hdr273/AppleNeuralEngine/*.h` unless marked otherwise.

### 2.1 Front door (apps / ML frameworks → ANE)

| class | role | key methods |
|---|---|---|
| `MLNeuralNetworkEngine` (CoreML) | CoreML engine that owns the compiled network | `+loadModelFromCompiledArchive:…`, `-predictionFromFeatures:options:error:`, `-_addCompiledNetworkOrProgramToPlan:plan error:` |
| `MLNeuralEngineComputeDevice` / `…Registry` (CoreML) | the ANE compute-device object | `+sharedRegistry`, `-initWithTotalCoreCount:` |
| `EspressoANEIOSurface` (Espresso) | IOSurface pool handed to ANE | `-ioSurfaceForMultiBufferFrame:`, `-setExternalStorage:ioSurface:`, `-resizeForMultipleAsyncBuffers:` |
| `_ANEAnalytics*` (Espresso) | compile/inference analytics | `_ANEAnalyticsProcedure`, `_ANEAnalyticsTask` |

### 2.2 (a) Creating a program / loading a model

| class | key methods |
|---|---|
| `_ANEClient` | `+sharedConnection`, `-compileModel:options:qos:error:`, `-loadModel:options:qos:error:`, `-loadModelNewInstance:options:modelInstParams:qos:error:`, `-doLoadModel:options:qos:error:`, `-connectionForLoadingModel:options:`, `-isVirtualClient` |
| `_ANEModel` | `+modelAtURL:key:` family (6 variants), `-proceduresCount`, `-procedureInfoForProcedureIndex:`, `-inputSymbolIndicesForProcedureIndex:`, `-outputSymbolIndicesForProcedureIndex:`, `-updateModelAttributes:state:programHandle:intermediateBufferHandle:queueDepth:numInputs:numOutputs:` |
| `_ANEProgramForEvaluation` | `+programWithController:intermediateBufferHandle:queueDepth:`, `+programWithHandle:intermediateBufferHandle:queueDepth:`, `-processRequest:model:qos:qIndex:modelStringID:options:returnValue:error:`, `-validateRequest:model:method:error:`, `-processInputBuffers:model:options:error:`, `-processOutputSet:model:options:error:`, `-processSessionHint:options:report:error:` |
| `_ANEInMemoryModel` | `-compileWithQoS:options:error:`, `-loadWithQoS:options:error:`, `-evaluateWithQoS:options:request:error:`, `-mapIOSurfacesWithRequest:cacheInference:error:` |
| `_ANEProcedureData`, `_ANEModelInstanceParameters` | per-procedure symbol/weight data carried into `loadModelNewInstance:` |
| `_ANEProgramIOSurfacesMapper` | `-mapIOSurfacesWithModel:request:cacheInference:error:`, `-prepareANEMemoryMappingParams:request:` (struct changed in 27.3, §6) |
| `_ANEDaemonConnection` | XPC to `aned`: `-loadModel:sandboxExtension:options:qos:withReply:`, `-compileModel:…`, `-loadModelNewInstance:…` |

### 2.3 (b) Submitting requests

| class | key methods |
|---|---|
| `_ANERequest` | `+requestWithInputs:inputIndices:outputs:outputIndices:procedureIndex:` (+ perfStats / weightsBuffer / sharedEvents / transaction variants), `-validate`, `-ioSurfacesCount` |
| `_ANEOutputSetEnqueue` | `+outputSetWithProcedureIndex:setIndex:signalValue:signalNotRequired:isOpenLoop:` |
| `_ANEIOSurfaceOutputSets`, `_ANEBuffer`, `_ANEIntermediateTensor`, `_ANEInputBuffersReady` | request payload pieces |
| `_ANEChainingRequest` | `-initWithInputs:outputs:lbInputSymbolId:lbOutputSymbolId:procedureIndex:signalEvents:transactionHandle:fwEnqueueDelay:…` |
| `_ANEProgramForEvaluation` | `-processRequest:…` → driver (§3.1) |
| `_ANEProgramIOSurfacesMapper` | `-unmapIOSurfacesWithModel:request:error:` |

### 2.4 Virtual / host path (`_ANEVirtualClient` in AppleNeuralEngine, `_ANEVirtualPlatformClient` in ParavirtualizedANE)

`_ANEVirtualClient` is the guest-side client of the ANE service when ANE is virtualized (no
hardware passthrough). Program/model path:
`-copyModel:options:vmData:`, `-copyOptions:options:vmData:`, `-validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:`,
`-createIOSurface:ioSID:`, `-copyDictionaryToIOSurface:copiedDataSize:createdIOSID:`,
`-callIOUserClient:inParams:outParams:`, `-checkKernReturnValue:selector:outParams:`,
`-loadModel:options:qos:error:`, `-doEvaluateWithModel:options:request:qos:completionEvent:error:`.
The structs crossing this boundary are visible in the headers: `struct VirtANEModel` (62 members, all unnamed: `x0…x61`) and `struct VMData { IOSurface *x0…x14; IOSurface *x15[32]; IOSurface *x16[32];
VirtANEModel x17; VirtANEModel x18; IOSurface *x19; IOSurface *x20; }` (all members unnamed —
the header is a class dump, no field names survive).
`_ANEVirtualPlatformClient` (ParavirtualizedANE) is the platform-side counterpart:
`-beginStagedTransferWithManifest:publishedDirectory:uuid:`, `-publishStagedAssetForUUID:`,
`-createModelFileAtPath:fromIOSID:withDataLength:shouldAppend:hashingInto:`.

`_ANEVirtualClient`'s asset-transfer methods were reworked in 27.3 (§6): the single
`-transferAssetsToHostAtPath:withUUID:modelType:` became a collect → manifest → transfer →
publish pipeline.

---

## 3. C++ map (ANEServices; the same Zin runtime classes are duplicated in ANECompiler)

`ANEServices` has 1977 indexed functions; the relevant families are `ANE::*` (driver client),
`ZinRtDeserializeUtil` (program deserializer), `Rt*` (runtime description/object model) and
`ZinRtProcedureGraphUtil` (graph passes).

### 3.1 Driver client: `ANE::ANEServicesDevice` (29 methods, identical set in both builds)

| group | methods |
|---|---|
| device | `ANEDeviceOpen`, `ANEDeviceClose`, `ANE_GetStatus`, `EnableDeviceMessages`, `DisableDeviceMessages`, `RegisterDeviceMessageNotificationProc` |
| program lifecycle | `ANE_ProgramCreate`, `ANE_ProgramCreateInstance`, `ANE_ProgramPrepare`, `ANE_ProgramUnprepare`, `ANE_ProgramDestroy`, `ANE_ProgramChainingPrepare`, `ANE_ProgramChainingSetActiveProcedure` |
| submission | `ANE_ProgramSendRequest`, `ANE_ProgramInputsReady`, `ANE_ProgramOutputSetEnqueue`, `ANE_ProgramMemoryMapRequest`, `ANE_ProgramMemoryUnMapRequest`, `ANE_CancelAllRequests`, `ANE_SessionHintRequest` |
| buffers | `ANE_MapMutableWeightsBuffer`, `ANE_UnmapMutableWeightsBuffer` |
| debug | `ANE_RegisterDebugWorkProcessor`, `ANE_UnregisterDebugWorkProcessor`, `ANE_GetDebugWorkProcessorItem`, `ANE_CompleteDebugWorkProcessorItem`, `ANE_ReleaseDebugWorkProcessorBuffers` |

Sibling client classes: `ANE::ANEHWDeviceDebug` (57 methods, debug/user-client surface),
`ANE::ANEDriverDebug` (11), `ANE::ANEDeviceController`, `ANE::ANERequestReceiver` (19),
`ANE::ANERequestReceiverBufferPool`, `ANE::ANEDebugWorkProcessor` (14).

### 3.2 (c) The Zin descriptor deserializer used by U1: `ZinRtDeserializeUtil`

Entry point:
`ZinRtDeserializeUtil::HandleOperationCommand(ZinComputeProgramRT const*, RtProcedureGraphNode*, RtOperationDescription*, ZinRtDeserializeUtil::ZinRtCommandIterator&)`
(27.2 `0x253ca22ac` → 27.3 `0x257f4a5b0`).

| method | role |
|---|---|
| `ZinRtCommandIterator::{IsValidCommand, NextValue, SizeInWords, FieldNumber, NumberOfRegistersSpecified}` | bit-field reader over the serialized command words |
| `HandleOperationCommand` | builds one `RtOperationDescription` per command; the U1 arithmetic is reached from here |
| `AllocateOperationDescription(RtOperationMode, bool, RtOperationOpcode, RtMapOperationType, RtExpressionType, RtParamType)` | factory; `RtOperationOpcode == 9` → `CreateExpressionOperation(RtExpressionType)` and stores `RtParamType` at `desc+0x30` |
| `ParseAdjacency<N, T>` (3 instantiations) | predecessor/successor lists |
| `ParseDataDependency`, `ResolveDataDependencyByVMAddress`, `FindDataDependentSourceByVmaddr` | data-dependency edges |
| `FindOperationDescriptionAtVMAddress`, `FindOperationGraphNodeByAddress`, `FindOperationGraphOperationDescriptionByAddress`, `FindBlockNodeAtVMAddress`, `FindOrderedBlockNodeAtVMAddress` | vmaddr → object lookups (the domain of the U1 operands) |
| `ExtractSymbolNameFromSymbolTableIndex` | symbol table helper |
| `SetLower32Bits` / `SetUpper32Bits` (2 overloads each) | 32-bit halves of the command arguments |
| `CheckRuntimeDataAccess(void const*, unsigned long, span<unsigned int const> const&)` | bounds check on the program buffer (27.2 `0x253ca0148` → 27.3 `0x257f4844c`) |

27.3 adds two **exported** helpers used by the hardened arithmetic (§6):
`ZinCheckedMulAddS64(a, b, c, &out)` @ `0x257f35d80` (signed `b*c` high-half check, then
saturating add check) and `ZinAccessWithinResource(offset, size, resourceSize)` @ `0x257f35db0`
(`offset >= 0 && offset <= resourceSize && size <= resourceSize - offset`).

### 3.3 The `Rt*` description family (the objects the deserializer fills)

Base: `RtOperationDescription` → `RtExpressionOperationDescription` →
`RtBinaryExpressionOperationDescription` / `RtUnaryExpressionOperationDescription` /
`RtRangeExpressionOperationDescription` / `RtImmediateExpressionOperationDescription` /
`RtUnaryImmediateExpressionOperationDescription`.
Runtime side: `RtRuntimeAllocOperationDescription`, `RtRuntimeBarrierOperationDescription`,
`RtRuntimeBufferMapOperationDescription`, `RtRuntimeLoadOperationDescription`,
`RtRuntimeLoadImmediateOperationDescription`, `RtRuntimeMapOperationDescription`,
`RtRuntimePaddingOperationDescription`, `RtRuntimeParamOperationDescription`,
`RtRuntimePatchMutableKernelOperationDescription`, `RtRuntimePlanarMapOperationDescription`,
`RtRuntimeRsyncOperationDescription`, `RtRuntimeStoreOperationDescription`,
`RtRuntimeStoreImmediateOperationDescription`, plus `RtANEOperationDescription(Private)`.
Graph side: `RtOperationGraph`, `RtOperationGraph{Node,BlockNode,ConditionNode,LoopNode,OperationNode,OrderedBlockNode}`, `RtOperationStorage`, `RtOperationAdjacencies`, `RtProcedureGraph`, `RtProcedureGraphNode`, `RtProcedureAdjacencies`.

`RtBinaryExpressionOperationDescription` vtable @ `0x26e0ac268` (27.3; object vptr
`0x26e0ac278`), slots: `+0x8` `Clone` `0x257f3dad4`, `+0x10` complete destructor `0x257f3f678`,
`+0x18` deleting destructor `0x257f3f6bc`, `+0x20` `UpdateDataDependency` `0x257f3e7b8`.
`sizeof(RtBinaryExpressionOperationDescription)` = `0x78` (allocation size in
`CreateExpressionOperation`, 27.3 `0x257f3b1dc`).

### 3.4 `RtContext` and the expression visitor

`RtContext` is an abstract, stripped class: only `VisitAnyOp`, `VisitBinaryExpressionOp`,
`VisitRangeExpressionOp`, `ZinComputeProgramEvalExpressionNode` take it in ANEServices (see §4.3
of `ANE_USERSPACE.md`). Nothing in the headers names it; it is not an ObjC class and has no RTTI.
`RtContext`'s virtual slots observed in `VisitBinaryExpressionOp`: `+0x18` = "operand key →
operand value", `+0x20` = "consume expression result".

---

## 4. U1: named fields of the expression descriptor

U1 is the wrapping add/sub/mul/add-immediate in `CreateAddOperation` / `CreateSubtractOperation` /
`CreateMultiplyOperation` / `CreateAddImmediateOperation` lambdas (`ANE_USERSPACE.md` §4 U1).
The fields below are what those lambdas and their consumers touch.

Layout evidence: `RtOperationDescription::Init` (27.3 `0x257f3a108`), `RtExpressionOperationDescription::Copy`
(`0x257f3d7d8`), `RtBinaryExpressionOperationDescription::Clone` (`0x257f3dad4`),
`VisitBinaryExpressionOp` (`0x257f3889c`), `RtGraphGetExpressionOpSizeInTable` (`0x257f4d070`),
`AllocateOperationDescription` (`0x257f49acc`), `CreateExpressionOperation` (`0x257f3b1dc`).

### 4.1 `RtOperationDescription` (base)

| offset | width | name | how it is seen |
|---|---|---|---|
| `+0x00` | 8 | vptr* | vtable `0x26e0ac268` (binary expression) |
| `+0x0c` | 4 | `operationID`* | `Init` writes its 3rd argument (`x0->field_c = x3`); `Clone` copies `x0[3]` |
| `+0x10` | 8 | `dataDependency`* | `Init` zeroes it; `Clone` zeroes it |
| `+0x18` | 8 | `name.data`* | `Init`: `x0->field_18 = x1` (string_view data) |
| `+0x20` | 8 | `name.size`* | `Init`: `x0->field_20 = x2`; `Clone` builds a `std::string` from `(+0x18, +0x20)` |
| `+0x28` | 4 | `opcode`* = `RtOperationOpcode` | every `AllocateOperationDescription` case stores a tag equal to its opcode argument; expression ops store `9` in `CreateExpressionOperation` |

### 4.2 `RtExpressionOperationDescription` / `RtBinaryExpressionOperationDescription`

| offset | width | name | how it is seen |
|---|---|---|---|
| `+0x2c` | 4 | `expressionType`* = `RtExpressionType` | `Clone` reads `x0[0xb]`, passes it to `CreateExpressionOperation`; `Copy` copies 8 bytes at `+0x2c`; `RtGraphGetExpressionOpSizeInTable` switches on `+0x30` and tests `+0x2c` for type 5 |
| `+0x30` | 4 | `paramType`* = `RtParamType` | `AllocateOperationDescription`: `*(uint32_t*)(expr + 0x30) = x5` where `x5` is the `RtParamType` argument; `RtGraphGetExpressionOpSizeInTable` maps it to element size (0→4 B, 1–3→8 B, 4→8 B, 5→table lookup, 6→1 B, 7→2 B, 8–15→8 B) |
| `+0x38` | 8 | `operand1Key`* | `VisitBinaryExpressionOp` passes `x1[7]` to `VisitAnyOp` and to `ctx->[0x18]`; `RtGraphGetExpressionOpSizeInTable` hashes `x0+0xe` into the vmaddr→`RtRuntimeOperationDescription` map |
| `+0x48` | 8 | `operand2Key`* | same, `x1[9]`; `RtGraphGetExpressionOpSizeInTable` checks it when type 5 and the op table misses |
| `+0x58` | 32 | `evaluator`* (`std::function<ZinComputeProgramStatus(uint64_t, uint64_t, uint64_t&)>`) | `VisitBinaryExpressionOp`: `std::function::operator()(x1 + 0xb, v5, v8, &local_38)` |

The 3-argument `std::function` signature is `ZinComputeProgramStatus (unsigned long long,
unsigned long long, unsigned long long&)`; the immediate/unary variant uses a 2-argument
`std::function` (`…(unsigned long long, unsigned long long&)`), stored in
`RtImmediateExpressionOperationDescription` / `RtUnaryExpressionOperationDescription`.

### 4.3 What the wrapped arithmetic feeds

Chain (all verified in 27.3 ANEServices):

```
program words ──> ZinRtDeserializeUtil::HandleOperationCommand
                 └─> AllocateOperationDescription(opcode 9, RtExpressionType, RtParamType)
                        └─> CreateExpressionOperation(expressionType)      // allocates 0x78
                              desc+0x2c = expressionType, desc+0x30 = paramType
                              desc+0x58 = evaluator lambda (table below)
adjacency parse ─> desc+0x38 = operand1Key, desc+0x48 = operand2Key
graph pass ─────> RtGraphGetExpressionOpSizeInTable  // reads +0x30, +0x2c, +0x38, +0x48
eval ───────────> VisitBinaryExpressionOp
                    v5 = ctx->[0x18](ctx, desc+0x38)   // operand 1 value
                    v8 = ctx->[0x18](ctx, desc+0x48)   // operand 2 value
                    desc->evaluator(+0x58)(v5, v8, &result)   // U1: wrap in 27.2, reject in 27.3
                    ctx->[0x20](ctx, desc, result)            // unresolved consumer
```

So the wrapped value is **not stored in a descriptor field**; it is a stack temporary
(`local_38`) handed to `RtContext` slot `+0x20`. The fields the arithmetic *reads* are
`operand1Key`/`operand2Key`, and the field that selects the arithmetic is `expressionType`.
`paramType` selects the element size used in the same table lookup, i.e. the value domain is
`vmaddr × element-size`, consistent with `ANE_USERSPACE.md` §10.4.

### 4.4 `RtExpressionType` → evaluator (from `CreateExpressionOperation`, 27.3)

Rows marked **CF** are control-flow receipts (the switch case literally `goto`s the named
`Create*Operation` symbol); rows marked **VT** are vtable-constant receipts inside the case block.

| type | evaluator | receipt |
|---|---|---|
| `0x00` | none (description only, vtable `0x26e0ac1e8`) | VT |
| `0x01` | `CreateDereferenceOperation` | CF (`return CreateDereferenceOperation(...)`) |
| `0x02` | `CreateAddOperation` | CF (`goto 0x257f3a47c`) |
| `0x03` | `CreateSubtractOperation` | CF (`goto 0x257f3a578`) |
| `0x04` | `CreateMultiplyOperation` | CF (`goto 0x257f3a674`) |
| `0x05` | `CreateDivideOperation` | CF (`goto 0x257f3a770`) |
| `0x06` | `CreateLeftShiftOperation` | CF (`goto 0x257f3a86c`) |
| `0x07` | `CreateRightShiftOperation` | CF (`goto 0x257f3a968`) |
| `0x08` | `CreateBitwiseAndOperation` | CF (`goto 0x257f3aa64`) |
| `0x09` | `CreateBitwiseOrOperation` | CF (`goto 0x257f3ab60`) |
| `0x0a` | `CreateModuloOperation` | CF (`goto 0x257f3ac58`) |
| `0x0b` | `CreateGreaterThanOperation` | CF (`goto 0x257f3ad54`) |
| `0x0c` | `CreateGreaterThanEqualOperation` | VT (`0x26e0abb10` = vtable `0x26e0abb00`+0x10) |
| `0x0d` | `CreateEqualOperation` | VT (`0x26e0abf88` = `0x26e0abf78`+0x10) |
| `0x0e` | `CreateNotEqualOperation` | CF (falls to `0x257f3b048`) |
| `0x0f` | range form (`CreateRangeOperation`), no `std::function` installed | VT (desc vtable `0x26e0ac2d8` only) |
| `0x10` | `CreateAddImmediateOperation` | VT (`0x26e0abb68` = `0x26e0abb58`+0x10) |

The four lambdas hardened by U1 are therefore types `0x02` Add, `0x03` Subtract, `0x04` Multiply
and `0x10` AddImmediate.

### 4.5 What the headers do NOT give

- No field names for `Rt*` structs: the dyld-cache images are stripped of DWARF, and these are C++
  classes, so class-dump emits nothing for them. Every `*` name above is assigned from code.
- `RtContext` is not in any header, has no RTTI name and no vtable in the ANEServices cache
  images (see `ANE_USERSPACE.md` §12–13): its slot `+0x20` consumer remains unmapped.
- `struct VirtANEModel` and `struct VMData` are dumped as `x0…x61` / `x0…x20`; no member names
  survive in the binary.

---

## 5. (b) `IOConnectCallMethod` call sites

The import stubs live in the shared cache stub region, not in the extracted image, so the
Mach-O has no symbol for them (`__auth_stubs` is size 0 in the extracted file, and the
`bl 0x2580…` targets are outside the image's segments). Call sites below are attributed by the
log strings each function builds, which `otool -tv` annotates (`literal pool for: "…"`).

| containing function | 27.2 | 27.3 | strings at the site |
|---|---|---|---|
| `ANE::ANEServicesDevice::~ANEServicesDevice()` | `0x253c841f8` | `0x257f2c2e8` | `%s: IOConnectCallMethod() ERROR status=%x`, `%s: IOConnectUnmapMemory64() ERROR status=0x%x` |
| `ANE::ANEServicesDevice::ANE_MapMutableWeightsBuffer(ANEProgramHandleArgs&, unsigned long long&, unsigned long long&)` | `0x253c866b8` | `0x257f2e82c` | `IOConnectCallMethod() ERROR`, `Unmapping on error IOConnectCallMethod() failed`, `IOConnectMapMemory64() mapped at 0x%llx with size %llu`, `IOConnectMapMemory64() ERROR status=0x%x` |
| `ANE::ANEServicesDevice::ANE_UnmapMutableWeightsBuffer(unsigned long long, char const*)` | `0x253c87e30` | `0x257f2ffa4` | `IOConnectCallMethod() ERROR`, `IOConnectUnmapMemory64() ERROR status=0x%x` |
| `ANE::ANEServicesDevice::ANEDeviceOpen(int (*)(ANE::ANEServicesDevice*, unsigned int, void*, void*), void*, ANEDeviceUsageType, ANEDeviceInfo*)` | `0x253c80230` | `0x257f282e4` | `kANEUserClientCommand_DeviceOpen call failed result=0x%x`, `ANEServicesDeviceOpen IOServiceOpen failed result=0x%x` |
| `ANEServicesHandleDeviceOpen(ANE::ANEServicesDevice*, ANEDeviceInfo*, ANEDeviceParametersStruct*, ANEDevicePriv*, ANE::ANERequestReceiver*)` | `0x253c7f49c` | `0x257f27630` | `ANEDriver Device Open succeeded with usage type: %d`, `ANEServices Device Open succeeded with usage type: %d` |
| `_ANEVirtualClient` `-checkKernReturnValue:selector:outParams:` (ObjC, AppleNeuralEngine) | header | header | selector is an explicit method argument |

Selector findings:

- The only **named** selector in the ANE userspace stack is
  `kANEUserClientCommand_DeviceOpen` (string, both builds, ANEServices).
- Other selectors are **not immediates**: in `ANE_MapMutableWeightsBuffer` the selector is loaded
  with `ldr w1, [x25, #0x40]` (27.2 `0x253c8420c`) from the driver-connection object before the
  call, and `_ANEVirtualClient` passes `selector` as a method argument to
  `-checkKernReturnValue:selector:outParams:`. Numeric selector values are therefore not
  recoverable statically from this image; the kext-side dispatch table is the place to enumerate
  them.

---

## 6. Version differences 27.2 → 27.3 (headers and symbols)

### 6.1 ObjC: classes added (27.3 only)

| framework | class | purpose (from methods) |
|---|---|---|
| AppleNeuralEngine | `_ANEAtomicPublish` | `+publishDirectory:to:label:renameExcl:rename:` — atomic asset publishing |
| AppleNeuralEngine | `_ANECacheMaintenance` | `+isPath:safelyWithinDirectory:`, `+removeEntriesAtPath:notAccessedFor:`, `+updateAccessTimeForPath:` |
| AppleNeuralEngine | `_ANEIncrementalHash` | `-updateWithBytes:length:`, `-updateWithData:`, `-hexString`, `-reset` |
| AppleNeuralEngine | `_ANEModelLoadedState` | shared-unload state holder |
| ParavirtualizedANE | `_ANEAssetStagingState` | `expectedFileSizes`, `receivedByteCounts`, `fileDigests`, `isComplete` |

### 6.2 ObjC: methods added/removed (selected; full list via `objcdiff.py`)

- `_ANEProgramIOSurfacesMapper -prepareANEMemoryMappingParams:request:` — **`struct ANEBufferStruct`
  gained a 6th member `unsigned long long x5`** (27.2: `{IOSurface *x00; unsigned x1; int x2; int x3; unsigned x4;}`,
  27.3: `…; unsigned long long x5;}` with `x[128]`). A layout change on the mapping path.
- `_ANEProgramForEvaluation` **+** `-validateRequest:model:method:error:` (the U1-adjacent
  refactor documented as R1 in `ANE_USERSPACE.md`).
- `_ANEModel` **+** `-loadedStateForSharedUnload`, `-restoreLoadedState:`.
- `_ANEVirtualClient` **+** `-collectAssetsAtPath:…shareable:`, `-assetLookupKeyForFilePaths:…`,
  `-transferAssetManifestToHost:fileSizes:emptyDirectories:withUUID:`,
  `-transferAssetsToHostForModel:assetDirectory:options:didTransfer:`, `-isSharedAssetCacheEnabled`,
  `+canSendScratchPadPath:fittingLength:toHostInterfaceVersion:`,
  `+fingerprintForFilesAtPaths:`, `+hostFileNameForWeightFilePath:`, `+scratchPadPath:fittingLength:`;
  **−** `-transferAssetsToHostAtPath:withUUID:modelType:` (replaced by the pipeline above).
- `_ANEVirtualPlatformClient` **+** `-beginStagedTransferWithManifest:publishedDirectory:uuid:`,
  `-publishStagedAssetForUUID:`, `-createModelFileAtPath:fromIOSID:withDataLength:shouldAppend:hashingInto:`,
  `-createAssetOnHost:dataSize:dataIOSID:filePathComplete:directoryPath:hashingInto:`,
  `+prepareSharedCacheDirectory:`, `+assetUUIDFromLookupKey:`, `-publishedDirectoryForLookupKey:`,
  `-setSharedCachePath:`; the `hashingInto:` parameter is new on the two create methods.
- `_ANEDeviceInfo` **+** `+hostBuildVersionStr`, `-negotiatedDataInterfaceVersion`, `-negotiatedCapabilityMask`.
- `_ANECloneHelper` **+** `+stageFileAtPath:toPath:`; `_ANEHashEncoding` **+** `+assetDigestForFileDigests:emptyDirectories:`.
- Unchanged in both builds: `_ANEProgramForEvaluation`'s process\* methods, `_ANERequest`,
  `_ANEOutputSetEnqueue`, `_ANEProcedureData`, `_ANEDaemonConnection`.

### 6.3 C++: ANEServices symbol diff

Only 7 named symbol changes in ANEServices:

```
+ ANE::ANEDriverDebug::ANE_ShowSharedMemoryAllocations()
+ ANE::ReleaseUANEUnitObject(__CFAllocator const*, void const*)
+ ANE::UANEInstanceArrivedCallback(void*, unsigned int)
+ ANE::uANEHWDeviceDebug::~uANEHWDeviceDebug()
+ _ZinAccessWithinResource           0x257f35db0   (exported, 27.3 only)
+ _ZinCheckedMulAddS64               0x257f35d80   (exported, 27.3 only)
- ANE::ANEHWDeviceDebug::ANE_ShowSharedMemoryAllocations()   (moved to ANEDriverDebug)
```

`ANE_USERSPACE.md`'s U1 fix (overflow rejection inside the lambdas) is **not** visible as a symbol
change: the symbols are the same, only the bodies changed.

### 6.4 C++: ANECompiler symbol diff

535 added / 318 removed demangled names (the largest churn of the stack). Concentrations:

- `ZinMirLatencyLegalizer` +20 methods (`EstimateLayerRunMs`, `EstimateHeightShardMs`,
  `EstimateChainedProducerRunMs`, `GetOrComputeChannelSplitProfile`, `IsLayerMemoryBound`,
  `RebuildL2FootprintCalculator`, `RunPerfModelMs`, …) with 1 removed.
- `ZinIrCompilerParameters` +6 (`getExternConstTable`, `getMPSConstantInfoMap`,
  `getSpatialSplitModeOptional`, `setMergeConstTensors`, `operator=`, `ProcedureSpecific::operator=`);
  `ZinIrConstManager` +3 (`MergeConstTensorsRejectionReason`, `BuildConstTensorSection`, …).
- New offline-compiler plumbing: `ANECompilerOffline::CompileAllTargetProcedures`,
  `CompileTargetModules`, `RetrieveProcedureInfos`, `VerifyAllLLIRFilesProduced`;
  `DynamicThreadPool` replacing `ThreadPool`; `ANECCompileStatsScope`.
- `LLIR::AneHloCodegenImpl` +10 (`AssignNetworkIds`, `GetNetworkId`, `GetTaskTokens`,
  `pushTaskScope`/`popTaskScope`, `CodegenNEConvOp`, `CodegenNEElementWise`).
- `ZinIrFileBacking` +5 (`SwapBytes`, `SwapBytesPeak`, `ResetSwapBytesPeak`), `MirOpt` +3,
  `ZinIrKernel::LowerKernelCoeff`, `ZinCodegen::DmaSourceBaseAddrLocator`.

The shared Zin runtime deserializer classes (`ZinRtDeserializeUtil`, `Rt*OperationDescription`)
keep the same names in ANECompiler; only their bodies changed, exactly as in ANEServices.

### 6.5 Unchanged

CoreML (3600.25.2 → 3610.2.3), Espresso (3605.3.2 → 3610.2.4), NeuralNetworks, MilAneflow,
DANECPWrapper, ANEClientSignals, MLModelAsset/MLModelCache, libORTools: no ObjC class/method
changes; the version bumps are local-symbol numbering and build-path strings only
(`ANE_USERSPACE.md` §2).

---

## 7. Key address table (ANEServices, both builds)

Generated with `symtab.py <272 image> <273 image> <regex…>`; demangled names. Full table
reproducible from the commands in §1. Selected rows:

| symbol | 27.2 | 27.3 |
|---|---|---|
| `ZinRtDeserializeUtil::HandleOperationCommand(...)` | `0x253ca22ac` | `0x257f4a5b0` |
| `ZinRtDeserializeUtil::AllocateOperationDescription(...)` | `0x253ca17c8` | `0x257f49acc` |
| `ZinRtDeserializeUtil::CheckRuntimeDataAccess(...)` | `0x253ca0148` | `0x257f4844c` |
| `ZinRtDeserializeUtil::ParseDataDependency(...)` | `0x253ca11cc` | `0x257f494d0` |
| `ZinRtDeserializeUtil::SetLower32Bits(unsigned long long&, unsigned int)` | `0x253ca228c` | `0x257f4a590` |
| `ZinRtDeserializeUtil::SetUpper32Bits(unsigned long long&, unsigned int)` | `0x253ca229c` | `0x257f4a5a0` |
| `RtOperationDescription::Init(string_view, unsigned int)` | `0x253c91f4c` | `0x257f3a108` |
| `RtExpressionOperationDescription::Copy(...)` | `0x253c9561c` | `0x257f3d7d8` |
| `RtBinaryExpressionOperationDescription::Clone(...)` | `0x253c95918` | `0x257f3dad4` |
| `RtBinaryExpressionOperationDescription::UpdateDataDependency(...)` | `0x253c965fc` | `0x257f3e7b8` |
| `VisitAnyOp(RtContext*, RtOperationDescription const*)` | `0x253c90460` | `0x257f3861c` |
| `VisitBinaryExpressionOp(RtContext*, RtBinaryExpressionOperationDescription const*)` | `0x253c906e0` | `0x257f3889c` |
| `VisitRangeExpressionOp(RtContext*, RtRangeExpressionOperationDescription const*)` | `0x253c907cc` | `0x257f38988` |
| `ZinComputeProgramEvalExpressionNode(RtContext*, RtOperationGraphBlockNode const*)` | `0x253c90334` | `0x257f384f0` |
| `ZinRtProcedureGraphUtil::RtGraphGetExpressionOpSizeInTable(...)` | `0x253ca4d30` | `0x257f4d070` |
| `ZinRtProcedureGraphUtil::RtGraphGetOperationSizeInTable(...)` | `0x253ca43c8` | `0x257f4c708` |
| `ZinRtProcedureGraphUtil::RtGraphCreateVmAddrToOperationDescriptionMap(...)` | `0x253ca3d68` | `0x257f4c0a8` |
| `ZinRtProcedureGraphUtil::ValidateVmaddresses(...)` | `0x253ca45d0` | `0x257f4c910` |
| `CreateExpressionOperation(RtExpressionType)` | `0x253c93020` | `0x257f3b1dc` |
| `CreateAddOperation()` | `0x253c922c0` | `0x257f3a47c` |
| `CreateSubtractOperation()` | `0x253c923bc` | `0x257f3a578` |
| `CreateMultiplyOperation()` | `0x253c924b8` | `0x257f3a674` |
| `CreateAddImmediateOperation(long long)` | `0x253c921c4` | `0x257f3a380` |
| `…__func<CreateMultiplyOperation()::$_0,…>::operator()(ull&&, ull&&, ull&)` | `0x253c99414` | `0x257f416c0` |
| `…__func<CreateAddOperation()::$_0,…>::operator()(ull&&, ull&&, ull&)` | `0x253c98fec` | `0x257f41208` |
| `…__func<CreateSubtractOperation()::$_0,…>::operator()(ull&&, ull&&, ull&)` | `0x253c99308` | `0x257f4156c` |
| `…__func<CreateAddImmediateOperation(long long)::$_0,…>::operator()(ull&&, ull&)` | `0x253c98ee0` | `0x257f4109c` |
| `vtable for …__func<CreateMultiplyOperation()::$_0,…>` | `0x26dffbf48` | `0x26e0abe70` |
| `vtable for …__func<CreateAddOperation()::$_0,…>` | `0x26dffc0a8` | `0x26e0abfd0` |
| `vtable for …__func<CreateSubtractOperation()::$_0,…>` | `0x26dffbe98` | `0x26e0abdc0` |
| `vtable for …__func<CreateAddImmediateOperation(long long)::$_0,…>` | `0x26dffbc30` | `0x26e0abb58` |
| `ANE::ANEServicesDevice::ANEDeviceOpen(...)` | `0x253c80230` | `0x257f282e4` |
| `ANE::ANEServicesDevice::ANE_ProgramSendRequest(...)` | `0x253c81528` | `0x257f295f0` |
| `ANE::ANEServicesDevice::ANE_MapMutableWeightsBuffer(...)` | `0x253c866b8` | `0x257f2e82c` |
| `ANE::ANEServicesDevice::ANE_UnmapMutableWeightsBuffer(...)` | `0x253c87e30` | `0x257f2ffa4` |
| `ZinCheckedMulAddS64` | — | `0x257f35d80` |
| `ZinAccessWithinResource` | — | `0x257f35db0` |

---

## 8. Gaps

- `RtContext` (and its `+0x20` slot) is not named by any artifact. Headers cannot help: it is a
  stripped C++ class with no RTTI. Resolve at runtime (see `ANE_USERSPACE.md` §10.5).
- Numeric `IOConnectCallMethod` selectors: stubs live in the shared cache stub region; only
  `kANEUserClientCommand_DeviceOpen` is named. Enumerate from the kext dispatch table or at runtime.
- `struct VirtANEModel` / `VMData` member names: not in the binary (class-dump gives `x0…x61`).
- ObjC header field offsets: class-dump does not print ivar offsets, so the `_ANEModel` /
  `_ANEProgramForEvaluation` ivar layout is not in this map.
