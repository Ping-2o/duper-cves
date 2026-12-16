# 19_n1_ace / N1_DEADCODE

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices; coordinated disclosure. Every claim below cites
> a checkable artifact (image, vmaddr, instruction, table bytes, string offset). Re-verify before
> trusting any of it.
>
> Question: is the N1 send path (`IOConnectCallMethod(conn, 0x11, …, 0x7f8)`) and the whole
> `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]`
> live or effectively dead? Where does `conn` come from, what dispatches selector 0x11, and is the
> result used?
>
> Answer (short): `conn` is `self->_connect`, an `io_connect_t` opened by
> `initWithSingletonAccess` on the IOService class **`AppleVirtIONeuralEngineDevice`** (the virtio
> ANE device, kext `com.apple.iokit.AppleVirtIONeuralEngineDevice` on macOS). That device does not
> exist in any iPhone 27.0/27.2/27.3 kernelcache, in the iPhone 16e device tree, or in the Mac boot
> KC examined here. **No dispatch table in any of those kernelcaches has a selector with
> `structureInputSize = 0x7f8`** (all kexts, not only ANE). The userspace overflow is real code,
> but on this hardware the function is effectively dead.

Grades (project convention): **PROVEN** = instruction/table-level receipt on both the defect and
the consequence · **CONFIRMED** = behaviour proven, impact matches · **SHAPE** = by shape only ·
**UNMAPPED** = no defensible assignment.

---

## 1. Where `conn` comes from

### 1.1 The send uses `[self connect]`

`-_ANEVirtualClient validateNetworkCreate:…` (27.0 `24A435`, AppleNeuralEngine
`0x1bd30c02c`; dsc `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e`):

```
00000001bd30c374  mov  x0, x28            ; x28 = self (prologue 0x1bd30c068)
00000001bd30c378  bl   0x1c004c430       ; objc_msgSend$connect
00000001bd30c37c  stp  xzr, xzr, [sp]
00000001bd30c380  add  x4, sp, #0x70
00000001bd30c384  add  x6, sp, #0x68
00000001bd30c388  add  x7, sp, #0x64
00000001bd30c38c  mov  w1, #0x11
00000001bd30c390  mov  x2, #0x0
00000001bd30c394  mov  w3, #0x0
00000001bd30c398  mov  w5, #0x7f8
00000001bd30c39c  bl   0x1c0132f70       ; IOKit!_IOConnectCallMethod
```

Stub resolutions (`zword dyld-cache <cache> resolve --address`):
`0x1c004c430 = libobjcMsgSend7.dylib!_objc_msgSend$connect`,
`0x1c0132f70 = IOKit!_IOConnectCallMethod`. Same shape in 27.2 (`0x1bdaa8788`, stub
`0x1c0131f90`) and 27.3 (`0x1be66d918`, stub `0x1c00fdc90`).

### 1.2 `connect` returns the `_connect` ivar

`-_ANEVirtualClient connect` (`0x1bd316c20`):

```
00000001bd316c20  ldr  w0, [x0, #0x30]
00000001bd316c24  ret
```

The ivar is `_connect` (`_OBJC_IVAR_$__ANEVirtualClient._connect` @ `0x1e598e328`), a 32-bit
`io_connect_t` at object offset `0x30`.

### 1.3 `_connect` is opened on `AppleVirtIONeuralEngineDevice`

`-[_ANEVirtualClient initWithSingletonAccess]` (`0x1bd2d9eb0`, decompiled with `zword
decompile <cache> 0x1bd2d9eb0 --image AppleNeuralEngine`):

- `*(uint32_t*)(v2 + 0x30) = 0;` then `IOServiceMatching`, `IOServiceGetMatchingServices`,
  `IOIteratorNext`, and
  `IOServiceOpen(service, mach_task_self, /*type*/ 0, (uint32_t*)(v2 + 0x30))`.
  Resolved stubs: `0x1c012d390 = IOKit!_IOServiceMatching`,
  `0x1c0132f90 = _IOServiceGetMatchingServices`, `0x1c0132f80 = _IOIteratorNext`,
  `0x1c012d3a0 = _IOServiceOpen`.
- The matching argument is the C string at `0x1bd33cefe` = **`"AppleVirtIONeuralEngineDevice"`**
  (`__cstring` file offset decoded from section addr `0x1bd33a55b` / fileoff `431451`).
- After opening it, an `IOConnectCallScalarMethod(connect, 0, 0, 0, &out, &cnt)` handshake
  (`0x1c012d2c0`) must succeed or init returns nil.
- `0x1bd33ceec` = `"com.apple.ane.avc"` is only the `dispatch_queue_create` label for the
  `_queue` ivar at `+0x38` (`0x1c011f480 = libdispatch.dylib!_dispatch_queue_create`); it is not
  the service/class name.

Factory: `+[_ANEVirtualClient new]` (`0x1bd2f9094`) is literally `mov x0, #0; ret` (returns nil);
`+[_ANEVirtualClient sharedConnection]` (`0x1bd2d2628`, singleton at `0x1e722b8f8`) is the only
production factory and it runs `initWithSingletonAccess`.

### 1.4 The driver that owns the service (macOS)

`/System/Library/Extensions/AppleVirtIONeuralEngineDevice.kext/Contents/Info.plist`
(macOS 27.0, `DTPlatformVersion 27.0`):

| key | value |
|---|---|
| CFBundleIdentifier | `com.apple.iokit.AppleVirtIONeuralEngineDevice` |
| IOClass | `AppleVirtIONeuralEngineDevice` |
| IOProviderClass | `AppleVirtIOTransport` |
| IOUserClientClass | `AppleVirtIONeuralEngineDeviceUserClient` |
| IOVirtIOPrimaryMatch | `0x1a02106b` (virtio PCI device id) |
| CFBundleSupportedPlatforms | `MacOSX` |

`version.plist`: `BuildAliasOf = AppleNeuralEngine`, `CFBundleVersion 1.2.0`. This is a
**paravirtualized / virtio** ANE device, i.e. a guest-side driver for a hypervisor-provided
device, not a chip-family driver.

### 1.5 The device is absent on iPhone 16e

- Device tree (`<firmware>/iPhone17,5_27.0_24A435_Restore/Firmware/all_flash/DeviceTree.v59ap.im4p`,
  `zword firmware devicetree`): the ANE nodes are `/arm-io/ane` (`compatible = ane,t8020`),
  `/arm-io/dart-ane` (`dart,t8110`), `/arm-io/dart-ane/mapper-ane`,
  `…/mapper-ane-mpm`. **No virtio node.**
- Kernelcache `24A435` / `24B115` / `24C65`: `strings -a | grep -c
  'com.apple.iokit.AppleVirtIONeuralEngineDevice'` = **0** in all three; `AppleVirtIOTransport`
  is **0** in all three. The class name `AppleVirtIONeuralEngineDevice` appears only inside
  `com.apple.security.sandbox` `__TEXT` (a list of IOKit class names), verified by reading the
  sandbox image's segment ranges: 27.0 `__TEXT` file range `0xb51190..0xd49192` contains
  `0xbecd76`/`0xcf719a`; 27.3 `__TEXT` `0xb68bd0..0xd67857` contains `0xc05a26`/`0xd1474a`.
  A name in a sandbox list is not a driver.
- Result: `IOServiceMatching("AppleVirtIONeuralEngineDevice")` cannot match, `_connect` stays 0,
  `initWithSingletonAccess` logs and returns nil, and `+sharedConnection` is nil. Messaging
  `validateNetworkCreate:…` on nil returns 0 without executing a single copy.

---

## 2. What happens at runtime when no selector 0x11 exists

`IOUserClient2022::dispatchExternalMethod` bounds-checks the selector first (XNU
`iokit/Kernel/IOUserClient.cpp`): `if (selector >= dispatchArrayCount) return
kIOReturnBadArgument;` and requires the supplied structure size to equal the table entry exactly.
Consequences established by the table scan in §3:

- selector 0x11 is out of range for the H16 user clients (counts 0x10 and 0xb; H11 on the Mac
  0x10/0xb/4), so the call returns `kIOReturnBadArgument` before any field of the 0x7f8 buffer is
  read;
- even if it were in range, **no dispatch entry anywhere has `structureInputSize = 0x7f8`**, so
  the size check would reject it too.

If `_connect == 0` (the normal case on our hardware), `IOConnectCallMethod(MACH_PORT_NULL, …)`
fails in the Mach send (`MACH_SEND_INVALID_DEST` / an IOKit error) and the method logs
`"%@: ANEVirtualClient validateNetworkCreate failed to call IOConnectCallMethod with kernResult :
0x%x"` (`cold.2`, string `0x1bd336c58`) and returns nil.

Guard/version facts read from the 27.0 pseudocode:

- A `negotiatedDataInterfaceVersion` check against **`0x20401`** exists near the top
  (`if ((uint32_t)[… negotiatedDataInterfaceVersion] < 0x20401) goto main; else log/cold.4`).
  It selects the interface layout / scratch-pad handling; it does **not** guard the copies or
  the send (the copies and `IOConnectCallMethod` are in the main block that both branches fall
  into).
- The 0x7f8 struct is `[network pointer @ sp+0x70][0x7f0 struct @ sp+0x78]`; the three
  unbounded `memmove`s (uuid → base+0x00, function → base+0x28, scratchPad → base+0x50) run
  **before** `[self connect]` and the send, so the stack overflow does not require the
  connection to exist - only a non-nil client object and long strings (the macOS oracle aborted
  in `__stack_chk_fail` this way).

So the path is neither a legacy chip path nor guarded off by a version check: it is the
**paravirtualized (virtio) ANE client**, live only where `AppleVirtIONeuralEngineDevice` is
instantiated (a VM guest with a virtio-ANE device).

---

## 3. Is the result used?

Inside the method (27.0 pseudocode):

```
v19 = IOConnectCallMethod([self connect], 0x11, 0, 0, sp-0x870, 0x7f8, …);
if ((uint32_t)v19 == 0) v20 = objc_msgSend(g_1e15c8c68);   // success -> validation dict
else { log cold.2; v20 = 0; }                              // failure -> nil
return v20;
```

So the IOReturn is checked and the method returns nil on failure. Caller chain:

- `_ANEValidateNetworkCreate` (exported, `0x1bd2e8524`) calls `+sharedConnection`, the ANE
  validation-result helpers (`_ANECreateValidationResultForMILNetworkOnHost`,
  `…ForMLIRNetworkOnHost`, `…ForNetworkCreateGenerateFailedGlobalIdentifier`), the external
  `_ANECValidateNetworkCreate` (ANECompiler `0x1aba94158`) and
  `vm_forceValidationOnGuestBootArg`. It is a **validation-result producer** (returns a
  CFDictionary), not the model compile.
- `_ANECValidateNetworkCreate` (ANECompiler) does MIL/Zin validation only. Its callees contain
  no `connect` and no `_ANEVirtualClient` call.
- `zword dyld-cache <cache> callers --image AppleNeuralEngine --function 0x1bd30c02c
  --cross-image` → **0 callers** (25 dependent images scanned). No
  `objc_msgSend$validateNetworkCreate:uuid:…` stub exists in `libobjcMsgSend7.dylib`
  (`symbols --query validateNetworkCreate` → 0), so there is no static call site in the
  analyzed cache at all; only generic dynamic dispatch could reach it.

Verdict on Q3: the return value gates only the validation result of whatever dynamic caller
sends it. It does **not** gate the ANE compile in any path visible in the artifacts, and no
caller is visible.

---

## 4. Where does selector 0x11 with a 0x7f8 structure size exist?

Method: in each kernelcache, every 0x28-byte `IOExternalMethodDispatch2022` record in
`__DATA_CONST`/`__DATA` whose PAC'd `action` decodes into `__TEXT_EXEC` was enumerated
(PAC base = the Mach-O `__TEXT` vmaddr; validated on the known H16 table at
`0xfffffff007ff0148`: 16 records, selectors 0..0xf, `structIn` 0x88/0x20/0x38/0x10/0x80/0x18,
selectors 0xb..0xf zeroed). Then every `structureInputSize` was checked. A separate raw scan
looked at every u32 `0x7f8` in the file and tested its record shape.

| kernelcache | dispatch tables decoded | entries with `structureInputSize = 0x7f8` |
|---|---|---|
| iPhone 27.0 `24A435` | 58 | **0** |
| iPhone 27.2 `24B115` | 58 | **0** |
| iPhone 27.3 `24C65` | 59 | **0** |
| Mac 27.0 `26A5368g` boot KC (`kernelcache.decompressed`, lzfse) | 73 | **0** |

Raw u32 `0x7f8` hits (`78` / `81` / `80` on the three iPhone caches) are all code immediates or
coincidental data, never a dispatch record (no valid `action` pointer with a small
`checkScalarInputCount`). Examples from 27.0: `0x29c740…` (AppleAVE2 perf-counter descriptor
table), `0xfffffff00800091c`/`0x…099c`/`0x…2c4` (`__DATA_CONST` property records
`[0x600000, 0x6c, 0x7f8, 0, …]`), `0xfffffff00b8af828` (`__DATA` perf-counter descriptor),
`0x41b1b0` (LC_SEGMENT `vmsize`/`filesize` fields inside the AppleEmbeddedTempSensor Mach-O
header). The same categories repeat in 27.2/27.3.

The only platform where a 0x7f8/selector-0x11 entry could plausibly exist is macOS when
`AppleVirtIONeuralEngineDevice.kext` is loaded (its `IOUserClientClass` is exactly the one N1
talks to). That kext is present in macOS 27.0 (Info.plist above) but its executable is an aux
kext that was **not** in the boot KC analyzed here (`AppleVirtIONeuralEngineDevice` and
`AppleVirtIOTransport` strings: 0 in the boot KC; only `AppleVirtIOAgentDevice` is present), so
its dispatch table is not decoded in this document. It is a virtio device, so the answer is a
**VM guest configuration, not a chip family** - any Apple silicon host that exposes virtio-ANE
PCI `0x1a02106b`.

---

## 5. Verdict

| claim | grade |
|---|---|
| `conn` = `_ANEVirtualClient._connect`, opened by `IOServiceOpen` on `AppleVirtIONeuralEngineDevice` | **PROVEN** |
| the service/driver exists on iPhone 16e (27.0/27.2/27.3) | **REFUTED** (no kext id, no class in any kext, no device-tree node) |
| any kernel handler dispatches selector 0x11 with a 0x7f8 structure | **REFUTED** in all four kernelcaches examined; no table entry with `structureInputSize = 0x7f8` |
| the 0x7f8 send has a kernel consumer / kernel OOB is reachable | **not reachable by the evidence** (dispatch bound check rejects before any field is read) |
| N1 is a real userspace stack OOB write | **PROVEN** (canary abort executed on macOS 27.0; bounded in 27.3) |
| N1 is reachable in a production path on iPhone 16e | **NO** - effectively dead: `+sharedConnection` is nil without the virtio device, and there is no static caller of the method in the dsc |
| CVE-2026-113923 via N1 | stays **UNMAPPED**; the canary abort fits CVE-2026-132465's termination shape |

If `AppleVirtIONeuralEngineDevice` is ever instantiated (VM guest), the path becomes live and the
27.0/27.2 copies are the vulnerable ones; 27.3 bounds them. On our hardware the bug is real code
but **not trippable**: nothing dispatches the message, and the only factory for the client cannot
succeed.

### What would change the verdict

- A runtime trace showing `AppleVirtIONeuralEngineDevice` (or any class matched by that name)
  instantiated on an iPhone, or a device-tree/hypervisor configuration exposing virtio-ANE.
- A dispatch table entry with `structureInputSize = 0x7f8` at selector 0x11 in a loaded driver -
  none exists in the four kernelcaches checked here.
- A static or runtime caller of `validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:`
  (none found; generic dynamic dispatch is not excluded by the partial index).

---

## 6. Reproduction

```bash
W=<workdir>; mkdir -p $W/{270,272,273,store}; chmod 700 $W/store
C270=<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e
C272=<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e
C273=<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e
for c in "$C270" "$C272" "$C273"; do
  ipsw dyld extract "$c" /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine -o $W/tmp
done

# conn origin
zword dyld-cache "$C270" resolve --address 0x1c004c430   # objc_msgSend$connect
zword decompile "$C270" 0x1bd2d9eb0 --image AppleNeuralEngine --store $W/store --text
zword decompile "$C270" 0x1bd316c20 --image AppleNeuralEngine --store $W/store --text

# no virtio ANE kext on iPhone
strings -a <kernelcache> | grep -c com.apple.iokit.AppleVirtIONeuralEngineDevice  # 0

# the 0x7f8 dispatch scan: enumerate __DATA_CONST/__DATA records whose action decodes to
# __TEXT_EXEC (PAC base = __TEXT vmaddr), check structureInputSize (record+0xc).
# Script used here: scan_tables3.py (0x28-byte IOExternalMethodDispatch2022 records).
python3 scan_tables3.py <kernelcache>          # 27.0/27.2/27.3: 58/58/59 tables, 0 with 0x7f8
python3 scan_tables3.py $W/mac270.kc/kernelcache.decompressed   # 73 tables, 0 with 0x7f8

# device tree
zword firmware devicetree <firmware>/…/DeviceTree.v59ap.im4p --store $W/store | grep -i 'virtio\|ane'
```
