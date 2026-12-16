# 19_n1_ace / N1_REACH

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices/Mac; coordinated disclosure. Every claim below
> cites a checkable artifact (image, address, instruction, selector table, VM probe). Re-verify
> before trusting any of it. The Mac checks are local child processes of our own binary: no system
> process is attached to, no payload, no kread/kwrite.

Question this document answers:

> Is `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:
> milTextData:]` (N1) reachable at runtime from an app, with app-controlled strings - and what is
> the production call path from CoreML/ANECompilerService to it?

Short answer:

- **Production (daemon/XPC) path: REFUTED for iOS 27.0 (24A435) and 27.2 (24B115).** No binary in
  either rootfs that links `AppleNeuralEngine` sends the full selector, and `_ANEVirtualClient`
  itself cannot be instantiated on bare metal: `+sharedConnection` (the only creator) is gated on
  `+[_ANEDeviceInfo isVirtualMachine]` = `sysctlbyname("kern.hv_vmm_present")`, which is 0 on a
  physical iPhone.
- **In-process private-API path: YES.** An app that `dlopen`s AppleNeuralEngine can call the
  method directly on a `class_createInstance` object with completely app-controlled strings; that
  is what the PoC executes and it overflows the stack (proven on macOS 27.0, device parity static).
  It corrupts only the calling app's own process; it is not a cross-process primitive.
- The `-singleton` SIGSEGV is a **PoC/ARC over-release artifact**, not a crash of
  `initWithSingletonAccess`: the method returns nil cleanly on a non-VM machine. See §6.

Grades follow the project convention: **PROVEN** = instruction-level receipt on both the defect
and the consequence · **CONFIRMED** = fix/behaviour proven, impact matches · **SHAPE** = by shape
only · **UNMAPPED** = no defensible assignment.

---

## 1. Inputs

| item | value |
|---|---|
| iOS 27.2 | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` (AppleNeuralEngine `382.101.2`) |
| iOS 27.0 | `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e` (AppleNeuralEngine `382.9.0.0.0`) |
| iOS 27.2 rootfs | `<firmware>/iPhone17,5_27.2_24B115_Restore/141-10228-212.dmg` (unencrypted APFS, mounted read-only) |
| iOS 27.0 rootfs | `<firmware>/iPhone17,5_27.0_24A435_Restore/043-69214-654.dmg` (unencrypted APFS, mounted read-only) |
| macOS 27.0 | this Mac, `26A5368g`, AppleNeuralEngine `382.9.0.0.0` in the macOS dyld shared cache |
| tools | `zword` 0.2.2 (`decompile`, `find-function`, `metadata`, `dyld-cache resolve/pointers/objc`), `otool -tv/-l/-L/-Iv`, `nm -a`, `lldb -b` |

Work dirs: `<workdir>/ane113923` (27.2 cache store + extracted images),
`<workdir>/n1_reach` (Mac probe and the rootfs binaries copied out of the mounted DMGs),
`<workdir>/n1_ace` (the N1 dynamic oracle). On this Mac `<workdir>` is
`/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T/opencode`.

The two DMGs were attached read-only (`diskutil image attach --readOnly --mountOptions nobrowse`)
and nothing on them was modified.

---

## 2. The object: `_ANEVirtualClient` lifecycle

### 2.1 There is exactly one creator, and it needs a VM

`nm -a` on AppleNeuralEngine 27.2 lists only these init/creation methods:

```
+[_ANEVirtualClient sharedConnection]     0x1bda6e628
+[_ANEVirtualClient new]                   0x1bda95094
-[_ANEVirtualClient init]                  0x1bda9509c
-[_ANEVirtualClient initWithSingletonAccess] 0x1bda75eb0
```

- `+new` is `return 0;` (decompile; one instruction).
- `-init` calls one stub and `return 0;` (`0x1bda950a8 bl 0x1c01111b0` = `objc_release`, then
  `mov x0,#0`). It never returns an object.
- `+sharedConnection`'s `dispatch_once` block (`___37+[_ANEVirtualClient sharedConnection]_block_invoke`
  @ `0x1bda6e680`) is the only code that allocates the class:

  ```
  0x1bda6e68c  adrp x8, 0x1e15fb000
  0x1bda6e690  ldr  x0, [x8, #0xa0]        ; class ref _ANEVirtualClient (decoded: 0x1ee155258)
  0x1bda6e694  bl   _objc_alloc
  0x1bda6e698  bl   _objc_msgSend$initWithSingletonAccess
  0x1bda6e69c  adrp x8, 0x1ee155000
  0x1bda6e6a0  ldr  x1, [x8, #0x3b0]       ; old singleton value
  0x1bda6e6a4  str  x0, [x8, #0x3b0]       ; singleton = result
  0x1bda6e6bc  b    _objc_release_x1       ; releases the OLD value, not the new one
  ```

  So production creation is `[[_ANEVirtualClient alloc] initWithSingletonAccess]` inside
  `+sharedConnection`.

### 2.2 `initWithSingletonAccess` refuses to run outside a VM

`-[_ANEVirtualClient initWithSingletonAccess]` (27.2 `0x1bda75eb0`) begins with `[super init]`
(`objc_msgSendSuper2`, selector `init` at `0x1f60ce310`), then sends `isVirtualMachine` to the
`_ANEDeviceInfo` class (`0x1bda75f40 bl _objc_msgSend$isVirtualMachine`, class ref at
`0x1e15faff8`), and on false takes the failure path:

```
0x1bda75f44  tbz w0, #0, 0x1bda75fc0     ; !isVirtualMachine
0x1bda75fc0  ... log ...
0x1bda75fdc  mov x20, #0                 ; return value = nil
0x1bda75fe0  b   0x1bda76160
0x1bda76160  bl  _objc_release_x19       ; release self (init-failure contract)
0x1bda76164  ... canary check ...
0x1bda7617c  mov x0, x20
0x1bda76198  retab                     ; returns nil
```

`+[_ANEDeviceInfo isVirtualMachine]` is a cached bool (`0x1ee1553a8`) filled by a `dispatch_once`
block (`0x1bda6e92c`) that runs:

```c
sysctlbyname("kern.hv_vmm_present", &v, &len, 0, 0);
isVirtualMachine = (v != 0);
```

Receipts: string `kern.hv_vmm_present` @ `0x1bdad6f81`; `bl 0x1c011c9a0` resolves to
`libsystem_sysctl.dylib!sysctlbyname`; the `strb` to `_ZZ34__ANEDeviceInfo_isVirtualMachine_E16isVirtualMachine`
is at `0x1bda6e978`.

`kern.hv_vmm_present` is 0 on bare metal (this Mac: `sysctl -n kern.hv_vmm_present` = `0`). A
physical iPhone 16e does not run as a Hypervisor.framework guest, so the same value is 0 there and
`initWithSingletonAccess` returns nil.

### 2.3 Consequence for callers

`+sharedConnection` returns nil on bare metal. Framework callers tolerate that: e.g.
`+[_ANEDeviceInfo hasANE]` calls `sharedConnection`, tests the result, and falls back to local
hardware detection. The virtual client is an *optional alternative* used when ANE is
paravirtualized, not the normal ANE client (`_ANEClient` / ANEServices is the normal path, see
`15_ane_userspace/ANE_PROGRAM_CONTEXT.md` §3).

---

## 3. The production call path

### 3.1 What is proven in the framework

- `_ANEValidateNetworkCreate` (exported, 27.2 `0x1bda84524`) calls
  `[_ANEVirtualClient sharedConnection]` (`0x1bda845c8` → `bl 0x1c00439a0` =
  `_objc_msgSend$sharedConnection`), then `_ANECGetValidateNetworkSupportedVersion` and
  `_ANECValidateNetworkCreate` (`ANECompiler`).
- `_ANEValidateNetworkCreateVMHost` (exported, `0x1bda84b08`) builds a validation-parameters
  dictionary and calls `_ANEValidateNetworkCreate`.
- Espresso (cache image) imports `_ANEValidateNetworkCreate`; ANECompilerService and aned import
  `_ANEC*` compiler entry points (see §3.3).

So the *validation* entry points use the virtual client only as an optional object on a VM. None
of these functions calls the N1 method.

### 3.2 The N1 selector has no sender in the OS

`-[_ANEVirtualClient validateNetworkCreate:...]` is the only definition. The selector reference
(slot `0x1e15fa700` → selector string `0x1f56c2530`) exists in AppleNeuralEngine, but no
`adrp`/`ldr` in the image loads that slot (full disassembly scan), and there is no direct `bl` to
`0x1bdaa8418`. It is a metadata (protocol/interface) reference, not a call.

To find a sender elsewhere, every executable in the 27.0 and 27.2 rootfs that links
`AppleNeuralEngine.framework/AppleNeuralEngine` was enumerated by grepping the load-command
string, then its resolved selector list was read with `zword metadata … --kind selectors`:

| binary (both rootfs versions where present) | selectors referencing N1 / sharedConnection |
|---|---|
| `ANECompilerService` | none (338 selectors) |
| `ANELargeModelCompilerService` | none |
| `ANEStorageMaintainer` | none |
| `aned` | none |
| `CostModelSegmenter` (CoreMLOdie) | none |
| `AppleNeuralEngine` (cache image) | N1 slot exists, never loaded by code |
| `CoreML` (cache image, 3746 selector refs) | none |
| `ParavirtualizedANE` (cache image) | `sharedConnection`, and a **different** one-argument `validateNetworkCreate:` |
| `Espresso` (cache image) | `sharedConnection`, `validateNetworkWithParams:apiVersion:` |
| `MLModelAsset`, `MLModelCache`, `ANEServices`, `ANECompiler`, `NeuralNetworks`, `MilAneflow` | none |

No sender of `validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:` exists
in the analyzed userspace. The method is dead code in production in these builds (it may be kept
for a VM configuration whose guest components are not in the iPhone rootfs).

### 3.3 The architectural chain and where it stops

The documented app flow is CoreML `MLModel` compile → XPC → ANECompilerService (a privileged
platform daemon, entitlements in `18_ane_113923/USERSPACE_BEYOND_ZIN.md` §11.6). That daemon does
link AppleNeuralEngine and calls the `_ANEC*` compiler entry points, but it never sends the N1
selector (§3.2), and on a physical iPhone its `sharedConnection` is nil anyway (§2). The chain is
therefore:

```
app -> CoreML compile -> XPC ANECompilerService -> _ANEC* compile
                                                   (N1 method never called)
```

The exact XPC message names are in the daemon binary, not in the cache; the daemon is available
(we mounted the unencrypted rootfs DMG), so the "not in the analyzed artifacts" caveat of earlier
docs no longer applies to the 27.0/27.2 rootfs: the negative in §3.2 is a rootfs-wide search.

---

## 4. Which arguments come from the app

The 0x7f0 struct copies exactly three strings (`19_n1_ace/N1_ALL_SITES.md` §3.1):

| argument | destination | 27.3 cap | app control in a direct call | origin in a model-compile path |
|---|---|---|---|---|
| `uuid` | struct+0x00 | 0x28 | full (`NSString`) | `_ANEModel.UUID`, made by `+[_ANEModel uuidV5FromString:/uuidV5FromURL:]` - canonical UUID text is 36 = 0x24 bytes, fits 0x28 |
| `function` | struct+0x28 | 0x28 | full | model/procedure metadata (function or procedure symbol name); can exceed 40 bytes |
| `scratchPadPath` | struct+0x50 | 0xff | full | compiler scratch directory / model path; 27.3 added `scratchPadPath:fittingLength:` and `canSendScratchPadPath:fittingLength:toHostInterfaceVersion:` precisely because it can exceed the host limit |
| `directoryPath` | **not copied** - passed to `copyFilesInDirectoryToIOSurfaces:...` | - | full | model directory (the model URL path) |
| `milTextData` | **not copied** - only `strlen` stored at struct+0x7e8 | - | full | MIL text of the model |
| `network` | pointer at struct-8, then zeroed before the send; drives the fill loop | - | full (`NSDictionary`) | model attributes |

So only `uuid`, `function` and `scratchPadPath` are overflow sources. `directoryPath` and
`milTextData` are app-controlled but do not feed the three `memmove`s.

For the production path this table is **inferential**: with no sender (§3.2) there is no call site
to prove which string is bound to which argument. In the direct-call path it is proven: the
arguments are exactly the method's parameters.

---

## 5. Can app strings exceed the caps?

- **In the direct-call path: trivially yes.** There is no cap of any kind before the three
  `memmove`s (`__platform_memmove(dst, s, __platform_strlen(s))`). Any `NSString` length is
  accepted; the Mac oracle aborts in `__stack_chk_fail` at the canary boundary (`fn 0x7d0`
  survives, `0x7d1` aborts; `uuid 0x7f8/0x7f9`; `scratch 0x7a8/0x7a9`).
- **In the model-compile path:** CoreML/MLProgram imposes no 0x28/0xff limit. The only hard limits
  are the filesystem ones (`NAME_MAX` 255 per component, `PATH_MAX` 1024 for the absolute path)
  and protobuf string limits. A nested model directory can be ~1 KiB, i.e. four times the 0xff
  scratch cap; a MIL/procedure function name can easily exceed 40 bytes. The 27.3 clamp helpers
  (§4) are direct evidence that the scratch path was observed to exceed the limit.
- **The uuid is the weak one:** a canonical UUID string is 0x24 bytes, under the 0x28 cap. It only
  overflows if the caller passes a non-canonical uuid string. That is exactly the falsifier
  recorded in `18_ane_113923/USERSPACE_BEYOND_ZIN.md` §N1.

---

## 6. Why `-initWithSingletonAccess` SIGSEGVs on the Mac

The earlier note ("0x20 null deref") is the isa load inside `objc_release`, not a null dereference
in the method. Direct probe on this Mac (`<workdir>/n1_reach/probe`, dlopen + runtime calls):

```
dlopen=... err=(null)
class=... name=_ANEVirtualClient
  chain: _ANEVirtualClient
  chain: NSObject
isVM=0
alloc=... cls=_ANEVirtualClient
init=0x0
rc=0        (20/20 runs, no crash)
```

So `-[_ANEVirtualClient initWithSingletonAccess]` does **not** crash: with `isVirtualMachine` = 0
it logs, releases self and returns nil (§2.2). The `-singleton` crash comes from the PoC's call
style in `<repo>/amskiy/poc_ane_paths.m` (and its `<workdir>/n1_ace/n1_len.m` copy):

```c
id (*initSend)(id, SEL) = (id (*)(id, SEL))objc_msgSend;
gClientKeepAlive = initSend([cls alloc], @selector(initWithSingletonAccess));
```

Because `initSend` is an opaque function pointer, ARC does not apply the `init` family
ownership rule. It treats the return as +0 and releases the `[cls alloc]` receiver as a
temporary. `initWithSingletonAccess` already released self on its failure path, so the object is
released twice. lldb on the child stops at:

```
libobjc.A.dylib`objc_release + 16:  ldr x17, [x2, #0x20]     ; fault address was a garbage pointer
```

i.e. a use-after-free of the receiver's isa, not a null deref. With `-raw`
(`class_createInstance`) no init runs at all, which is why the method itself executes fine and
overflows (§5).

Device parity: the iOS 27.2 disassembly has the same `isVirtualMachine` gate and the same
release-self-then-return-nil epilogue (`0x1bda76160` / `0x1bda7617c`), so the explanation is
identical on the device. Production callers use `+sharedConnection` (a normal +0 class-method
return) and therefore do not double-release.

---

## 7. Verdict

| claim | grade | receipt |
|---|---|---|
| `_ANEVirtualClient` is created only by `+sharedConnection` → `initWithSingletonAccess` | **PROVEN** | §2.1 (nm + block instructions) |
| `-init`/`+new` never return an instance | **PROVEN** | §2.1 |
| `initWithSingletonAccess` requires `kern.hv_vmm_present` != 0 | **PROVEN** | §2.2 (sysctl string, stub, store) |
| On a bare-metal iPhone the virtual client is nil | **PROVEN for the gate, platform value by architecture** (Mac receipt: 0; no hypervisor on iPhone) | §2.2 |
| A production binary sends the N1 selector | **REFUTED** in 27.0 and 27.2 rootfs + cache images checked | §3.2 |
| N1 is reachable in-process by an app via private API with app-controlled strings | **YES (PROVEN on macOS 27.0 by execution; iOS parity static)** - self-process corruption only | §5, prior docs §10 |
| N1 is reachable through the CoreML/ANECompilerService XPC path | **NO** - no sender, and no virtual client on bare metal | §3 |
| App can make `uuid`/`function`/`scratchPadPath` exceed 0x28/0x28/0xff | **YES in-process**; **UNPROVEN in production** (no call site); path and function name can exceed the caps by their sources, canonical uuid cannot | §4, §5 |
| Kernel-memory corruption via N1 | **unchanged: SHAPE / unproven** (selector 0x11 has no H16 handler, `19_n1_ace/N1_HOST_SEL11.md`) | prior docs |

Bottom line: N1 is a genuine unbounded stack write that an app can trigger **in its own process**
with fully app-controlled strings, but it is **not reachable from an app through the ANE daemon /
CoreML compile path** on iOS 27.0/27.2, because `_ANEVirtualClient` is a VM-only singleton and no
binary in the OS sends the selector.

---

## 8. Falsifiers / what would change the verdict

- A sender of the full selector in an app binary or a VM-guest component (not in the iPhone
  rootfs). Then re-run §4 to bind the model strings to the arguments.
- Evidence that `kern.hv_vmm_present` is 1 on a physical iPhone (it would make
  `sharedConnection` non-nil). Not observed; the Mac on bare metal is 0 and the sysctl is a
  hypervisor-presence flag.
- A code path that calls N1 on an object made by `class_createInstance` (or otherwise
  uninitialized) outside the caller's own process - none exists in the OS; the only such object
  is the app's own.
- A non-canonical `uuid` string at a production call site - would make the uuid field the
  overflow (the 27.3 cap 0x28 exactly fits a canonical UUID plus NUL).

---

## 9. Reproduction

```bash
W=<workdir>; C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"

# object lifecycle
zword dyld-cache "$C272" select --image AppleNeuralEngine --store $W/ane113923/.zword
zword find-function <binary_id> initWithSingletonAccess --store $W/ane113923/.zword
zword decompile <binary_id> 0x1bda75eb0 --text --store $W/ane113923/.zword
zword dyld-cache "$C272" resolve --address 0x1c0089f70 --store $W/ane113923/.zword   # isVirtualMachine
zword dyld-cache "$C272" resolve --address 0x1c00439a0 --store $W/ane113923/.zword   # sharedConnection

# rootfs-wide selector search (read-only mount)
diskutil image attach --readOnly --mountOptions nobrowse \
  "<firmware>/iPhone17,5_27.2_24B115_Restore/141-10228-212.dmg"
R=<rootfs-mount>
grep -rl --binary-files=binary "AppleNeuralEngine.framework/AppleNeuralEngine" "$R/System" "$R/usr"
# for each hit: zword metadata <binary> --kind selectors (page it) | grep validateNetworkCreate

# Mac probe (child process, no system process)
xcrun -sdk macosx clang -fobjc-arc -framework Foundation $W/n1_reach/probe.m -o $W/n1_reach/probe
$W/n1_reach/probe        # isVM=0, chain _ANEVirtualClient -> NSObject, init=nil

# dynamic N1 oracle (abort boundary)
$W/n1_ace/n1_len -B -raw       # -field/-len switch in the workdir copy
```
