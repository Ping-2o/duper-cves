# ANE program-context path from userspace

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on the
> owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim below
> cites a checkable artifact (image, address, pseudocode, string). Re-verify before trusting.
>
> Parent work: `01_apple_neural_engine/` (ANE kernel kext) and `15_ane_userspace/ANE_USERSPACE.md`
> (userspace ANE stack, CVE mapping). This file answers a narrower question: **how a program
> context is created, what identifier comes back, who can reference it, and what an app (or a raw
> IOKit client) can actually do with it.**

Grades (project convention): **PROVEN** = both-side instruction/pseudocode decisive ·
**CONFIRMED** = one side decisive, the other consistent · **SHAPE** = structure only ·
**UNMAPPED** = no defensible assignment.

---

## 1. Inputs, builds, method

Builds: **27.0 `24A435`** (device build, pre-fix), **27.2 `24B115`**, **27.3 `24C65`**.

| artifact | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| ANEServices | dyld cache | dyld cache | dyld cache |
| AppleNeuralEngine | dyld cache | dyld cache | dyld cache |
| ANECompiler | dyld cache | dyld cache | dyld cache |
| kernelcache | `.../24A435__iPhone17,5/kernelcache.release.iPhone17,5` | `.../24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `.../ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` |

Images were carved with `ipsw dyld extract <cache> <install-path> -o <dir>`; kernelcache kexts were
addressed in place with zword's `image:` selector (`com.apple.driver.AppleH16ANEInterface`, fileset
ordinal 78). Tools: **zword 0.2.2** (`decompile`, `find_string`), `nm -a`, `strings -a`.

All work files below are under a scratch workdir
`<repo>/<firmware>/<workdir> = /private/var/.../T/opencode/ane_pc/{270,272,273}` (dyld images) and
`.../ane_pc/kc/{kc270,kc272,kc273}` (kernelcaches). The zword MCP is confined to its import root, so
the same files were copied to `<home>/zword/samples/ane_pc/`.

**Address convention:** dyld-cache vmaddrs are preserved in the extracted Mach-O. Kernelcache
addresses are the collection addresses. For `24A435` the kernel base `0xfffffff007004000` maps to
file offset 0, which is how the referenced C strings below were resolved with a small `python3`
seek (reproducible: `off = vmaddr - 0xfffffff007004000`).

---

## 2. The program object and its identifier

### 2.1 `programHandle` is a 64-bit **global monotonic counter** (PROVEN, both sides)

The kernel assigns the handle in `ANE_DoProgramCreate` (27.0 `0xfffffff008c1ce10`, 27.3
`0xfffffff008c69ba8`). In 27.0:

```c
if (x5 == 0 || (v19 = *x5) == 0) {
    v19 = g_fffffff00b8aee78;          // global counter
    g_fffffff00b8aee78 = v19 + 1;      // ++
}
...
*v20 = x4; v20[0x13] = x3; v20[2] = v19;   // program resource fields
sub_fffffff008c49300(x0->field_60, x1, x2, v20);   // register in the handle table
...
*x2 = v19;                            // returned to caller (output struct)
*(uint64_t*)(v22 + 0x1f20) = v19;      // also stored on the program object
```

27.3 is the same shape with a different global (`g_fffffff00b946f18`):

```c
v19 = g_fffffff00b946f18;
g_fffffff00b946f18 = v19 + 1;
...
*x2 = v19;
```

So a program handle is a small, sequential, process-independent integer, not a random capability.
The same object also carries:

- a **`programId`** (32-bit) and a **`cacheUrlId`** string, seen in
  `"%s: %s: DEBUG: getProgramResourceFromCacheUrlId: Found program! programHandle: 0x%llx, programId %d cacheUrlId:%s\n"`
  (`0xfffffff007458cf3`, referencing `0xfffffff008c17518` in 27.0);
- a per-program state machine: `"ANEProgram: Entered %s state with event %s [programHandle: 0x%llx] wireCount: %u dartMapCount: %u"`.

The `programHandle` is therefore an **index into a kernel program-resource table**, not a secret.

### 2.2 The userspace carriers of the handle

| object / field | receipt | note |
|---|---|---|
| `_ANEModel` ivar `+0x58` | `-[_ANEModel setProgramHandle:]` = `*(uint64_t*)(x0 + 0x58) = x2;` in **27.0** `0x1bd2dd0d0` and **27.3** `0x1be639f24` | PROVEN both sides |
| `_ANEModelLoadedState` `_programHandle` | `_OBJC_IVAR_$__ANEModelLoadedState._programHandle` (27.3 only) + `-[_ANEModelLoadedState programHandle]` `0x1be648f34` | 27.3 refactor; `_ANEModel` delegates to it |
| `_ANEDeviceController` `+0x20` | `-[_ANEDeviceController initWithProgramHandle:priviledged:]` `0x1be63b630` stores `x2` at `v2->field_20` | handle + privileged flag at `+0x8` |
| `_ANEProgramForEvaluation` | `+[_ANEProgramForEvaluation programWithHandle:intermediateBufferHandle:queueDepth:]` `0x1be646998`, `-[_ANEProgramForEvaluation programHandle]` | the object that actually evaluates |
| `_ANEProgramIOSurfacesMapper` | `+[... mapperWithProgramHandle:]` | maps model request IOSurfaces for the program |

The `programHandle` symbol count per AppleNeuralEngine build is 16 / 16 / 18 (27.0 / 27.2 / 27.3):
the two extra are `_ANEModelLoadedState`'s getter/setter. That is a refactor, not a fix.

---

## 3. How an app gets a program (the call chain)

### 3.1 Frameworks in the app process

`CoreML` → `Espresso` / `MilAneflow` → **AppleNeuralEngine** (`_ANEClient`, `_ANEModel`,
`_ANEProgramForEvaluation`, `_ANEDeviceController`) → **`_ANEDaemonConnection`** (XPC) → **aned**
(the ANE daemon, outside the app) → **ANEServices** (`ANE::ANEServicesDevice`) → `IOConnect…` on
the ANE user client → **AppleH16ANEInterface** (`ANE_DoProgramCreate`, `ANE_AddClientForProgram`).

Receipts for each hop:

- `_ANEClient compileModel:options:qos:error:`, `-[_ANEClient loadModel:options:qos:error:]`,
  `-[_ANEClient doLoadModel:options:qos:error:]` (`0x1be6338b0` in 27.3).
- `_ANEDaemonConnection` is the XPC client: `-[_ANEDaemonConnection initWithMachServiceName:restricted:]`,
  and one proxy method per daemon verb, e.g.
  `-[_ANEDaemonConnection loadModel:sandboxExtension:options:qos:withReply:]` `0x1be63a64c`,
  `-[_ANEDaemonConnection compileModel:sandboxExtension:options:qos:withReply:]`.
  The reply block `___73-[_ANEDaemonConnection loadModel:...]_block_invoke.13` `0x1be63ba80`
  logs `"[proxy loadModel:...] returned success=%d : attr=%@ : error=%@"`: **the daemon returns the
  model attributes**, and `-[_ANEModel updateModelAttributes:state:programHandle:...]` `0x1be63b4f4`
  installs them (it copies a `_ANEModelLoadedState` into `_ANEModel + 0x18`).
- `_ANEClient doLoadModel` logs `"%@: loadModel SUCCESS : model.programHandle=%llu model.cacheURLIdentifier=%@ model.string_id=0x%llx"`.

**Conclusion:** the program is compiled/created by **aned**, not by the app. The app receives a
`_ANEModel` whose `programHandle` (and `intermediateBufferHandle`, `queueDepth`) were produced by
the daemon. The app never passes a program image to the driver itself on the normal path.

### 3.2 ANEServices → kernel (the daemon's side)

`ANE::ANEServicesDevice` is the in-process driver client. The program lifecycle verbs are:

```
ANE_ProgramCreate(ANEProgramCreateArgs*, ANEProgramCreateArgsOutput*)          // 27.3 0x257f2abc8
ANE_ProgramCreateInstance(ANEClientProgramInstanceParams*, ...Output*)          // 27.3 0x257f2cb64
ANE_ProgramPrepare(ANEProgramPrepareArgs*)                                      // 27.3 0x257f27ff0
ANE_ProgramMemoryMapRequest(ANEMemoryMapParams*, bool)                          // 27.3 0x257f2d374
ANE_ProgramSendRequest(ANEProgramRequestArgs*, unsigned, bool, ANEReqCallbackData*) // 27.3 0x257f295f0
ANE_MapMutableWeightsBuffer(ANEProgramHandleArgs&, uint64_t&, uint64_t&)         // 27.3 0x257f2e82c
ANE_ProgramDestroy(ANEProgramDestroyArgs*)
```

`ANEServicesDevice::ANE_ProgramCreate` builds a 0x20-byte struct-method request
(`inputStruct = x1`, `inputStructCnt = 0xd88`, `outputStruct = x2`, `outputStructCnt = 0xe8`) and
issues it on the device connection `x0->field_38` with method indices **2** then **3**
(`sub_2580f1b60(x0->field_38, 2/3, sp-0x70, 0x20, 0, 0)`). The output struct `x2` is
`ANEProgramCreateArgsOutput`; `ANEProgramCreateArgsOutput_SetupPointers` sizes its per-buffer
metadata as `(numInputs + numOutputs) * 0x294 + numIOs * 0xb40` (27.3 `0x257f2abc8`).

Observed method indices at ANEServices call sites (27.3; the wrapper determines the `IOConnect…`
flavour, so treat these as per-connection indices, not one global table):

| call site | wrapper | index |
|---|---|---|
| `ANE_ProgramCreate` | `sub_2580f1b60` (struct method) | 2 then 3 |
| `ANE_ProgramPrepare` | `sub_2580f1b60` | 4 |
| `ANE_ProgramMemoryMapRequest` | `sub_2580a6ff0` (method) | 5 |
| `ANE_MapMutableWeightsBuffer` | `sub_2580a6ff0` | 9 (unmap 10) |
| `ANE_ProgramSendRequest` | `sub_2580a6fe0` (async method) | 2 |

`ANE_MapMutableWeightsBuffer` is the clearest receipt that the handle is the first field of the
kernel input struct: it logs `"programHandle=%llx, procedureSymbolName=%s"` and passes
`*x1` (programHandle) plus a symbol name in a 0x208-byte struct to index 9. On error
`0xe00002e2` it logs `"Client not permitted to map mutable weights buffer!"` (string present 1×
in each of the three ANEServices builds) - i.e. the kernel enforces the
`com.apple.private.ane.mappingMutableWeightsBuffer.allow` entitlement on that selector.

### 3.3 The `_ANEVirtualClient` (paravirtualized) variant

When ANE is virtualized, the same model/program exchange happens against the **host** instead of
the local daemon: `_ANEVirtualClient` sends dictionaries over shared IOSurfaces
(`"%@: ANEVirtualClient compileModel dictionary call succeeded"`,
`"%@: ANEVirtualClient loadModel dictionary Model Cache URL from Host %@"`,
`"%@: ANEVirtualClient loadModel success MODEL: %@"`). The host side is `ParavirtualizedANE`
(`_ANEVirtualPlatformClient`). The identifier that comes back is still the model object carrying
`programHandle`; the transport differs, not the object model. (The 27.3 asset-staging rewrite in
this path is documented in `ANE_USERSPACE.md` §U5.)

---

## 4. Is the handle returned to the caller, or kept private?

**Returned, in-process, but not discoverable from outside the object graph.**

| channel | finding | receipt |
|---|---|---|
| **XPC reply** | yes - the daemon returns the model attributes, which include `programHandle`; `_ANEClient` logs it | `loadModel:...withReply:` reply block `0x1be63ba80`; `"loadModel SUCCESS : model.programHandle=%llu"` |
| **ObjC property** | yes - `_ANEModel.programHandle`, `_ANEModelLoadedState.programHandle`, `_ANEProgramForEvaluation.programHandle`, `_ANEDeviceController.programHandle` | `nm -a` symbols, both builds |
| **Log** | yes - `loadModel SUCCESS` prints `%llu`; `"Calling ANEDeviceOpen( deviceUsageType=%u : programHandle=%llu )"`; `"%@: { programHandle=%llu : intermediateBufferHandle=%llu : queueDepth=%d }"` | AppleNeuralEngine strings |
| **Environment variable** | **no** - the only env read in AppleNeuralEngine is `_getenv` for `ANE_DEBUG` | `nm -a ... | grep getenv` → `U _getenv`; `strings | grep -E '^ANE_'` → `ANE_DEBUG` only |
| **Enumeration API** | **none** - no `allPrograms` / `programList` / `enumerate` / `handleFor` API in any of the three AppleNeuralEngine builds | `nm -a` grep |
| **ANEServices export** | **none** - every exported `Program` symbol is an operation on a caller-supplied handle/args, there is no "get handle" or "list programs" | `nm -a ... | grep ' T ' | grep Program` |

A process can therefore inspect **its own** `_ANEModel`/`_ANEProgramForEvaluation` objects (via the
private framework or by walking its own ObjC heap), but there is no documented or discoverable way
to learn another process's handle - and §5 shows knowledge of the number is not sufficient anyway.

---

## 5. Kernel binding: `ANE_AddClientForProgram`

### 5.1 What the function does

`ANE_AddClientForProgram` (27.0 `0xfffffff008c1ba7c`, 27.2 `0xfffffff008cc089c`,
27.3 `0xfffffff008c68b50`) is called from the program-binding path (27.0 caller
`0xfffffff008cb4bbc`, which fills `ANEProgramBindingInfo` and logs
`"[ERROR] %s: %s: ANE_AddClientForProgram failed for direct evaluate client programHandle=0x%llx result=0x%x"`).

Structure (27.0, 666 pseudocode lines):

1. `v4 = *x2;` - the **programHandle** is the first word of the handle-args struct.
2. `sub_fffffff008c17834(x0->field_60, v4, sp-0x210, 0)` - look the **program resource** up by
   handle in the table at `x0->field_60`. If not found → `0xe00002f0` and
   `"ERROR: cannot find client: %p programHandle: 0x%llx"` (`0xfffffff0074593be`).
3. `sub_fffffff008c17f04(x0->field_60, x1, sp-0x220)` - look up the **client** object by `x1`.
   If the returned flag bit is clear → the same "cannot find client" error.
4. Task identity is resolved from `x3` (the calling task):
   `sub_fffffff008d66300(x3)`, `sub_fffffff008d662c0`, `sub_fffffff008d662a0`,
   `sub_fffffff008d66260`, and the code-signing blob at **`proc + 0x6a2`, length 0x20**
   (`sub_fffffff008d66220(sp-0x90, *(uint64_t*)(sp-0x258) + 0x6a2, 0x20)`).
5. Entitlement check: `sub_fffffff008d65990(x3, "com.apple.private.ane.bonded.allow")`
   (`0xfffffff0074475bc`), compared against a global. The helper is a PAC-authenticated indirect
   tail call (`g_fffffff008009800` in 27.0), so the callee name is not statically resolved; the
   entitlement key is the string argument.
6. On success the binding info is filled from the program resource and the device, e.g.
   `x2[8] = *(uint32_t*)(v11 + 0x1fc0); *(x2+0x28) = *(v11 + 0x1fc8); x2[0x13] = v23->field_7c;
    ... *(x2+0x80) = sub_fffffff008c37030(v26);` and the client is added:
   `"Adding client %p:  %s to programHandle: 0x%llx, programResource: %p"` (`0xfffffff00745978f`).

Other paths in the same function log
`"WARN: client %p is being cleaned up - skip adding program to client (%s) programHandle: 0x%llx"`
(`0xfffffff0074593fa`) and `"[ERROR] ... ANE_AddClientForProgram: rejected — shutdown in progress"`
(`0xfffffff007459372`, ref. `0xfffffff008c1bbf8`).

### 5.2 Is the creator the same client that maps it?

**No hard "same client" identity is proven, but the handle alone is not a capability.** The
function looks the program up by number and then builds/attaches a *client* for the calling task,
validating that task's code-signing hash area and the bonded entitlement. The wording "Adding
client %p ... to programHandle" (`%p` client, one program) and the table lookup that can return
"cannot find client" show the model is **program resource (shared) + per-task client (validated)**,
not a single-owner object. Whether the `proc+0x6a2` comparison is against a hash recorded on the
program or against a global allow-list is **not proven** - `sub_fffffff008d66220` is another
PAC-authenticated indirect tail call (`g_fffffff008009c48`), so the comparison target is a
runtime-resolved kernel function.

**Grade:** program lookup by handle + client attach + bounded-path validation = **CONFIRMED**;
"the creator and mapper must be the same task" = **UNMAPPED** (neither proven nor refuted).

### 5.3 Program creation is itself gated

`ANE_DoProgramCreate` (`0xfffffff008c1ce10` in 27.0) rejects with
`"[ERROR] %s: %s: Not permitted to create program"` (`0xfffffff007459845`) and returns
`0xe00002e2` when a check on the user client fails, and rejects with
`"ANE_DoProgramCreate: rejected — shutdown in progress"` (`0xfffffff007459876`) → `0xe00002d7`.
It also validates the input size/shape:
`((*(uint64_t*)(x0->field_10 + 0x38) - 1) & x1->field_0) != 0` → `0xe00002c2`, and a size check
against `sub_fffffff008c1d45c(...)` → `0xe00002e1`.

So even a self-created program requires passing the create gate; an app cannot simply mint handles
on the driver connection without permission.

---

## 6. Conclusion: minimal app-side sequence, or impossible

**Obtainable (private-framework route, in the app process):**

1. `_ANEClient` → `loadModel:` (or `compileModel:` then `loadModel:`); the daemon returns a
   `_ANEModel` whose `programHandle` is set (`+0x58`, via `_ANEModelLoadedState` in 27.3).
2. `+[_ANEDeviceController controllerWithProgramHandle:]` (handle stored at controller `+0x20`).
3. `+[_ANEProgramForEvaluation programWithHandle:intermediateBufferHandle:queueDepth:]`.
4. `mapIOSurfacesWithModel:...` via `_ANEProgramIOSurfacesMapper`, then
   `processRequest:model:qos:qIndex:modelStringID:options:returnValue:error:`.

That is the minimal sequence to a program context that ANEServices will hand to the kernel
(`ANE_AddClientForProgram`, then the map/send selectors of §3.2).

**A raw IOKit client with no AppleNeuralEngine/ANEServices:**

- It can `IOServiceOpen` the ANE user client (device receipt: type 1 opens, selector 0 OK).
- It **cannot obtain a valid program handle**: handles are minted only inside `ANE_DoProgramCreate`
  (gated, §5.3) and are otherwise only delivered over the aned XPC reply (§4). There is no
  enumeration, env var or log channel that leaks another process's handle, and the number is not a
  secret anyway - it is a sequential counter.
- Even holding a valid number, it must pass `ANE_AddClientForProgram`'s task-identity and
  entitlement checks (§5.1). The owner's device receipt - a 1M-handle brute force that found no
  matching program handle - is **consistent** with this: with a sequential counter, brute force
  would collide with existing handles, so the failure indicates the client-binding checks, not
  handle secrecy.

**Verdict:** obtaining a program context *from the app's own connection* is possible only through
the daemon/private-framework path (or by creating one's own program if the create gate permits).
Attaching a raw client to an *existing* program by handle number is **not demonstrated and is
blocked by the identity checks**; the "same creator" question stays UNMAPPED.

**Concrete next experiment (on the owner's device):** in the CAL-K1 harness, hook
`-[_ANEModel setProgramHandle:]` (or read `_ANEModel + 0x58`) to log the real handle of a CoreML
model, then from a second process/connection call `ANE_AddClientForProgram` (via ANEServices) with
that number and record the return code. Expectation from §5: non-zero (identity/entitlement
rejection). A zero return would promote the "handle is a capability" model and is the interesting
negative result. Also test selector 2 (create) from a non-daemon client to pin the
"Not permitted to create program" gate.

---

## 7. Both-side receipts (27.0 vs 27.3) where a fix matters

There is **no security fix in the program-context path** across 27.0 / 27.2 / 27.3. The same
messages and the same handle assignment exist in all three kernelcaches:

| item | 27.0 | 27.2 | 27.3 | verdict |
|---|---|---|---|---|
| program handle = global counter, written to `*x2` | `0xfffffff008c1ce10` (`g_fffffff00b8aee78++`) | present | `0xfffffff008c69ba8` (`g_fffffff00b946f18++`) | **PROVEN both sides**, no fix |
| `ANE_AddClientForProgram` | `0xfffffff008c1ba7c` | `0xfffffff008cc089c` | `0xfffffff008c68b50` | same function, renamed addresses |
| `com.apple.private.ane.bonded.allow` | 1× | 1× | 1× | unchanged |
| `"cannot find client"` | 1× | 1× | 1× | unchanged |
| `"Not permitted to create program"` | 1× | 1× | 1× | unchanged |
| `"Adding client ... to programHandle"` | 3× | 3× | 3× | unchanged |
| `_ANEModel setProgramHandle:` → ivar `+0x58` | `0x1bd2dd0d0` | - | `0x1be639f24` | **PROVEN both sides** |
| AppleNeuralEngine `programHandle` symbols | 16 | 16 | 18 | 27.3 adds `_ANEModelLoadedState` getter/setter (refactor) |

The ANE memory-safety CVEs of the 27.3 advisory are in the **Zin runtime deserializer**, not here
(see `ANE_USERSPACE.md` §U1 and the kernel counterpart). This file's path is the *context* the
deserialized program lives in, not the boundary where the CVE is fixed.

---

## 8. Receipt index (addresses to re-check)

AppleNeuralEngine (27.3 unless noted)
- `-[_ANEModel setProgramHandle:]` `0x1be639f24` (27.0 `0x1bd2dd0d0`) → `*(x0+0x58)=x2`
- `-[_ANEModelLoadedState programHandle]` `0x1be648f34`
- `-[_ANEModel updateModelAttributes:state:programHandle:...]` `0x1be63b4f4`
- `-[_ANEDeviceController initWithProgramHandle:priviledged:]` `0x1be63b630` → `field_20 = x2`
- `+[_ANEProgramForEvaluation programWithHandle:intermediateBufferHandle:queueDepth:]` `0x1be646998`
- `-[_ANEClient doLoadModel:options:qos:error:]` `0x1be6338b0`
- `-[_ANEDaemonConnection loadModel:sandboxExtension:options:qos:withReply:]` `0x1be63a64c`

ANEServices (27.3)
- `ANE::ANEServicesDevice::ANE_ProgramCreate` `0x257f2abc8`
- `ANE::ANEServicesDevice::ANE_ProgramMemoryMapRequest` `0x257f2d374`
- `ANE::ANEServicesDevice::ANE_MapMutableWeightsBuffer` `0x257f2e82c`
- `ANE::ANEServicesDevice::ANE_ProgramSendRequest` `0x257f295f0`
- `ANE::ANEServicesDevice::ANEDeviceOpen` `0x257f282e4`

AppleH16ANEInterface (kernelcache; 27.0 unless noted)
- `ANE_DoProgramCreate` `0xfffffff008c1ce10` (27.3 `0xfffffff008c69ba8`)
- `ANE_AddClientForProgram` `0xfffffff008c1ba7c` (27.3 `0xfffffff008c68b50`)
- program-binding caller `0xfffffff008cb4bbc`
- program-handle counter `g_fffffff00b8aee78` (27.3 `g_fffffff00b946f18`)

Strings (27.0, resolved by `vmaddr - 0xfffffff007004000`)
- `0xfffffff0074475bc` `com.apple.private.ane.bonded.allow`
- `0xfffffff0074593be` `ERROR: cannot find client: %p programHandle: 0x%llx`
- `0xfffffff0074593fa` `WARN: client %p is being cleaned up - skip adding program to client`
- `0xfffffff00745978f` `Adding client %p:  %s to programHandle: 0x%llx, programResource: %p`
- `0xfffffff007459845` `Not permitted to create program`
- `0xfffffff007459876` `ANE_DoProgramCreate: rejected`
- `0xfffffff007458cf3` `getProgramResourceFromCacheUrlId: Found program! programHandle: 0x%llx, programId %d cacheUrlId:%s`

---

## 9. Reproduction

```bash
W=<workdir>; mkdir -p $W/{270,272,273}
C270=".../24A435__iPhone17,5/dyld_shared_cache_arm64e"
C273=".../273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
for b in 270 273; do eval C=\$C$b
  ipsw dyld extract "$C" /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine -o $W/$b
  ipsw dyld extract "$C" /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices -o $W/$b
done
# programHandle ivar (both builds)
zword decompile $W/270/AppleNeuralEngine -- 0x1bd2dd0d0
zword decompile $W/273/AppleNeuralEngine -- 0x1be639f24
# kernel: handle = global counter, both builds
zword decompile <kernelcache 27.0> --image com.apple.driver.AppleH16ANEInterface 0xfffffff008c1ce10
zword decompile <kernelcache 27.3> --image com.apple.driver.AppleH16ANEInterface 0xfffffff008c69ba8
# resolve a C string in the 24A435 kernelcache
python3 -c 'base=0xfffffff007004000;off=0xfffffff0074475bc-base;
import sys;f=open("<kernelcache 27.0>","rb");f.seek(off);print(f.read(64).split(b"\0")[0])'
```
