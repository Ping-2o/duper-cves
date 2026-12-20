# 78 — The in-process route: can the app host the AVE plugin and reach UCInfo without the encode-in-process entitlement?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string or a named symbol; nothing here is a weapon.
> Swarm agent 1/4, **static only**: zword MCP over locally carved binaries + `ipsw dyld` symbol/stub
> lookups against the 24A435 shared cache, read-only Mac, no device, no kext loading, no sudo, no DART/MSR.
> No existing doc was modified.

Read-only inputs: `75_plugin_process.md`, `70_ucinfo_surface.md`, `74_iossurf_oracle.md`; project
context from `AGENTS.md`.

Binaries:
- `vt270` = `/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox` 3350.77.1 (24A435),
  `<samples>/ds270/VideoToolbox` (binary_id `b22724cc…51bbd4`, arm64e, base
  `0x18e8b4000`);
- `plug270` = `/System/Library/VideoCodecs/ave.videoencoder` 913.43 (24A435),
  `<samples>/dirtyslide/plug270`;
- AppleAVE2 kext 24A435 (`…/24A435__iPhone17,5/kexts/com.apple.driver.AppleAVE2`) for strings, and the
  27.x sample `<samples>/m145426/AppleAVE2` for the entitlement-check disassembly;
- cross-image call targets resolved with `ipsw dyld a2s/a2f/disass` on the 24A435 cache
  (`…/24A435__iPhone17,5/dyld_shared_cache_arm64e`).

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing; **SHAPE** the shape
fits but a data-flow link cannot be proven from the artifacts; **REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | What does `_VTShouldRunVideoEncodersInProcess` actually read? | A cached byte (`0x1e72522ac`) filled by a `dispatch_once` block that calls `_currentProcessHasTrueBooleanEntitlement(CFSTR("com.apple.videotoolbox.encode-in-process"))` → `SecTaskCopyValueForEntitlement` on self, boolean type required. | **PROVEN** (string length 40 at `0x18ee00b8c`, cfstring `0x1e9fcea50`, `0x18eb5e2f8` block) |
| 2 | Can an app set that byte **without** the entitlement? | **Yes, three ways, all exported SPIs**: `VTTestMode(0x29313274)` → 1; `VTApplyRestrictions(mask with bit 4)` → 1; and the private session option `kVTCompressionSessionOption_AllowClientProcessEncode == kCFBooleanTrue` passed through the exported `VTCompressionSessionCreateWithOptions`. | **PROVEN** (code writes / branch); **CONFIRMED** that the option survives into the checked dictionary |
| 3 | Does the byte actually change where the encoder runs? | Yes. In the client branch of `VTCompressionSessionCreateWithOptions`, `flag != 0` branches to `L_18eaa00e8` and **skips** the only `VTCompressionSessionRemote_Create` call in the function → the session is made locally in the app. | **PROVEN** |
| 4 | Does in-process hosting give the app the AVE plugin / UCInfo? | **No.** AVE session creation first opens the AppleAVE2 user client; the kext's user-client create runs `AVE_Entitlement_Check` (task entitlement, key `aocp-client`). Without it `IOServiceOpen` fails, `AVE_USL_Drv_Create` fails, and `AVE_USL_Drv_Start` (which creates UCInfo) is never reached. | **REFUTED** (for the app) |
| 5 | If the kext gate were absent, could the app reach UCInfo? | Yes: same-task `IOSurfaceLookup(id)` succeeds for a non-global surface (`74` §2, PROVEN on macOS 27.0), IDs are small/enumerable, and `+0x12c4` is then app-writable. | **SHAPE** (conditional on an impossible premise) |
| 6 | Is there an env var / launch arg / CFPreferences key for the gate? | **None.** The gate reads only the entitlement. The adjacent decisions read an `os_feature_enabled_impl("CoreMedia", "SeparateCodecProcess_Encode")` flag and `MGCopyAnswer("DeviceName")`, both system-owned and not app-settable. | **CONFIRMED** (negative over the decompiled gate and its call sites) |

**One sentence:** the VT-level gate is bypassable from an app (exported SPI + a private session
option), but hosting the AVE plugin in-process still dies at the AppleAVE2 user client, whose kext
entitlement check the app cannot pass, so UCInfo is never created in the app's task.

---

## 1. The gate, instruction by instruction

`_VTShouldRunVideoEncodersInProcess` @ `0x18eb5e2c0` (13 instructions, whole function):

```
0x18eb5e2c0  adrp x8, 0x1e7252000
0x18eb5e2c4  ldr  x8, [x8, #0x2a0]      ; _VTShouldRunVideoEncodersInProcess.entitlementCheckOnce
0x18eb5e2c8  cmn  x8, #0x1
0x18eb5e2cc  b.ne 0x18eb5e2dc
0x18eb5e2d0  adrp x8, 0x1e7252000
0x18eb5e2d4  ldrb w0, [x8, #0x2ac]      ; the cached flag
0x18eb5e2d8  ret
0x18eb5e2dc  pacibsp ; … bl 0x18edbd128 (cold: dispatch_once(&once, block))
```

`dispatch_once` (`0x1900cc2b0`) is called with the once-token `0x1e72522a0` and block literal
`__block_literal_global.7` @ `0x1e9fc2f38` (`__AUTH_CONST`); the literal's invoke pointer is
`___VTShouldRunVideoEncodersInProcess_block_invoke` @ `0x18eb5e2f8`:

```
0x18eb5e304  adrp x0, 0x1e9fce000
0x18eb5e308  add  x0, x0, #0xa50          ; CFString 0x1e9fcea50
0x18eb5e30c  bl   _currentProcessHasTrueBooleanEntitlement
0x18eb5e310  cbz  w0, 0x18eb5e320
0x18eb5e314  adrp x8, 0x1e7252000
0x18eb5e318  mov  w9, #0x1
0x18eb5e31c  strb w9, [x8, #0x2ac]        ; only ever writes 1
```

The CFString at `0x1e9fcea50` is `{cfstring, len 0x28}` whose byte pointer is `0x18ee00b8c` →
`"com.apple.videotoolbox.encode-in-process"` (40 chars). `_currentProcessHasTrueBooleanEntitlement`
@ `0x18eb5e20c`:

```
SecTaskCreateFromSelf(NULL)                       ; 0x1900d7770
SecTaskCopyValueForEntitlement(task, key, NULL)    ; 0x1900d5a50
CFGetTypeID(value) == CFBooleanGetTypeID()         ; 0x1900caaa0 / 0x1900cdb90
CFBooleanGetValue(value)                           ; 0x1900cdba0
CFRelease(...)                                    ; 0x1900caac0
```

So: **boolean entitlement only**, and the cached byte is sticky-true (the block never clears it).

---

## 2. Every writer of `0x1e72522ac` (complete static xref list)

`xrefs(0x1e72522ac)` returns exactly six references in `vt270`:

| Kind | Site | Function |
|---|---|---|
| read | `0x18eb5e2d4` | `_VTShouldRunVideoEncodersInProcess` |
| write 1 | `0x18eb5e31c` | `___VTShouldRunVideoEncodersInProcess_block_invoke` (entitlement) |
| write 1 | `0x18eb5e3f0` | `_VTApplyRestrictions` (`tbz w19,#4`) |
| write 1 | `0x18eb5e4f0` | `_VTTestMode` (code `0x29313274`) |
| write 0 | `0x18eb5e4fc` | `_VTTestMode` (code `0x47231392`) |
| read | `0x18edbcea0` | `_VTRestrictVideoDecoders` |

All three writer functions are **exported** (`nm -gU`: `T _VTApplyRestrictions`, `T _VTTestMode`),
i.e. an app that links VideoToolbox can `dlsym(RTLD_DEFAULT, "VTTestMode")` and call it.

### 2.1 `VTTestMode` @ `0x18eb5e438` (PROVEN)

Takes an `int` 4CC and switches on magic values (all compared as immediates, no entitlement check):

| Argument | Effect |
|---|---|
| `0x29313274` | `strb w9,[x8,#0x2ac]` → **in-process encode = 1** |
| `0x47231392` | `strb wzr,[x8,#0x2ac]` → in-process encode = 0 |
| `0x27429313` / `0x31392472` | decode flag `0x1e72522ab` = 1 / 0 |
| `0x72313934` / `0x39447231` | `sVTUseVeryShortTimeouts` = 1 / 0 |

The only prologue work is `os_variant_has_internal_content("com.apple.coremedia")`
(`0x1900cc9a0`); if that returns 0 it aborts. On a shipping device `has_internal_content` is false
→ **`VTTestMode` aborts before writing anything on retail hardware**. That is a runtime fact about
`os_variant`, not a proof from this binary, so the write is PROVEN but its practical availability is
**SHAPE** (it would work on an internal build).

### 2.2 `VTApplyRestrictions` @ `0x18eb5e3b4` (PROVEN)

```
VTHasVideoDecoderRegistryBeenCreated()  → if true: cold.1, return
VTHasVideoEncoderRegistryBeenCreated()  → if true: cold.2, return
VTSetVideoDecoderRestrictions(x0)
if ((x0 >> 4) & 1)  0x1e72522ac = 1        ; encode-in-process
if ((x0 >> 5) & 1)  0x1e72522ad = 1        ; decode-in-process
```

No entitlement check, and it is exported. Its only weakness is the early return: if the encoder
registry already exists in the process (it does as soon as any encode session was created) the
write is skipped. It is meant to be called by the codec host at startup.

### 2.3 `kVTCompressionSessionOption_AllowClientProcessEncode` (PROVEN code / CONFIRMED plumbing)

In `VTCompressionSessionCreateWithOptions` @ `0x18ea9f9a0`:

```
0x18ea9fdcc  adrp x21, 0x1e00e6000
0x18ea9fdc4  ldr  x21, [x21, #0x548]      ; slot holds kCFBooleanTrue (ipsw a2s: _ptr._kCFBooleanTrue)
…
             v26 = CFDictionaryGetValue(optionsDict, kVTCompressionSessionOption_AllowClientProcessEncode)
             if (v26 == kCFBooleanTrue) { inProcess = true; }      ; 0x18ea9fe00/0x18ea9fe14 region
             else { inProcess = (VTShouldRunVideoEncodersInProcess() == 0); }
```

The key and the entry point are both exported:
`S _kVTCompressionSessionOption_AllowClientProcessEncode` (`0x1e09f6f08`) and
`T _VTCompressionSessionCreateWithOptions` (`0x18ea9f9a0`), and the key's string
`"AllowClientProcessEncode"` exists at `0x18edf9b68` (siblings: `AllowClientProcessDecode`,
`AllowClientProcessEstimate`). Passing the singleton `kCFBooleanTrue` is what matters (pointer
compare). Whether the option dictionary the app passes is filtered before this read is not proven →
that one link is CONFIRMED, not PROVEN.

---

## 3. What the flag controls (the "does it matter" side)

`callers(_VTShouldRunVideoEncodersInProcess)`: `_VTCompressionSessionCreateWithOptions`,
`_VTTemporalFilterSessionCreate`, `_VTMotionEstimationSessionCreate`,
`_VTTileCompressionSessionCreateWithOptions`, `_VTCopyTemporalFilterList`.

In `VTCompressionSessionCreateWithOptions`:

1. `0x18ea9fdc8  bl VTVideoCodecService_ShouldUseSeparateCodecProcessForEncode`
2. if 0 → `FigServer_IsServerProcess()` (`0x1900f9e40`), else → `FigServer_IsVideocodecd()`
   (`0x1900f9e50`); both resolved from the cache stub island with `ipsw dyld disass`.
3. if that returned non-zero (we *are* the codec host) → jump to `L_18eaa00e8`; the in-process flag is
   not consulted.
4. else (the app) →
   `0x18ea9fe04  bl _VTShouldRunVideoEncodersInProcess; cmp w0,#0; cset w25,eq`
   and later `if (inProcess) goto L_18eaa00e8;` → **skips `VTCompressionSessionRemote_Create`**
   (the only such call, pseudo line 471). `FigDebugIsInternalBuild()` only gates the
   `"in"/"out-of"` log annotation (`0x18edf8819` / `0x18edf8820`).

So a set flag genuinely selects the local-session path. The `SeparateCodecProcess_Encode` feature
flag does **not** block it: on an iPhone both of its outcomes leave `v29 == 0` in the app.

### 3.1 The separate-codec-process decision @ `0x18ed51fd4` (context)

```
deviceName = MGCopyAnswer("DeviceName")                     ; 0x1900cb8a0, cfstr 0x1e9fd0cd0
isHomePod  = FigCFEqual(deviceName, "HomePod")               ; 0x1900f92f0, cfstr 0x1e9fd0cf0
if (isHomePod) flag = os_feature_enabled_impl("CoreMedia","SeparateCodecProcess_Encode")
else if (deviceIsDarwinOSProduct) flag = 0
else flag = os_feature_enabled_impl("CoreMedia","SeparateCodecProcess_Encode")
                || os_feature_enabled_impl("CoreMedia","SeparateCodecProcess_Encode_OnHomePod")
```

`os_feature_enabled_impl` (`0x1900ce9f0`) reads the system FeatureFlags store; an app cannot write it
(sandboxed, `/System` read-only, `/var/db` root-only). This is the "com.apple.coremedia test-mode"
knob named in `75` §1.3, and it only chooses *which* `FigServer_*` predicate runs.

---

## 4. The kext gate that actually stops it

Plugin session-create chain (PROVEN by call graph in `plug270`):

```
AVE_Plugin_HEVC_CreateInstance
  → AVE_Session_HEVC_Create            (0x2bd63bccc, call site 0x2bd63bdf8)
    → AVE_USL_Drv_Create              (0x2bd60c41c)
      → AVE_DAL::UCCreate             (0x2bd60bfac, call site 0x2bd60c71c)
        → AVE_UC_Create               (0x2bd60cd0c)
          → IOServiceGetMatchingService("AppleAVE2Driver")   (string 0x2bd7db3e8)
          → IOServiceOpen(connection, task, eClientType, &conn)
          → on failure: AVE_IOReturn2RetCode → non-zero
```

`AVE_USL_Drv_Create`:
```
0x2bd60c71c  bl AVE_DAL::UCCreate
0x2bd60c720  cbz w0, 0x2bd60c888     ; success path only
             … logs "fail to create UC …" and returns the error
```
`AVE_DAL::UCCreate` returns the `AVE_UC_Create` code, and `AVE_UC_Create` returns
`AVE_IOReturn2RetCode(IOServiceOpen result)` (pseudo line 123, `v11 = AVE_IOReturn2RetCode(v19)`).

Kext side (27.x sample, `0xfffffff00887e224` = user-client create per `75` §6):

```
0xfffffff00887e6d4  bl AVE_Entitlement_Check        (0xfffffff008880d84)
0xfffffff00887e744  tbz w27, #0x0, +0x80             ; failed → error return
```

Inside `AVE_Entitlement_Check` (pseudo): it obtains the *current task's* entitlements and checks
`"aocp-client"` (string `0xfffffff00732e5cc`), logging
`"%s feature 0x%x key %s expected %s result %d"`. The same string `aocp-client` is present in the
**24A435** kext (`strings`), together with `IOUserClientEntitlements`, `bEntitlementOK`,
`"entitlement check failed"` and `"faild to initialize userclient"`.

Consequences:
- `aocp-client` is an Apple-private entitlement; a third-party signed app cannot hold it, and the
  iOS sandbox additionally has no user-client allowance for the private `AppleAVE2Driver` service.
- `AVE_USL_Drv_Start` (and therefore `AVE_DAL::CreatePool` → `IOSurfaceCreate("UCInfo")`) runs after
  `AVE_USL_Drv_Create` in the same session-create, so **no UCInfo surface ever exists in the app**.

---

## 5. If the kext gate were absent

From `74` (PROVEN, macOS 27.0): the creating task can always `IOSurfaceLookup` its own non-global
surface by ID; IDs are small system-wide counters with immediate reuse; foreign lookups need
`IsGlobal` or a transferred mach port. If the plugin ran in the app, the app would be the creator
task, could enumerate IDs, obtain the `N*0x11d68` surface, and write `+0x12c4` (zero writers today,
`70` §3) while racing the plugin's `+0x12c0` store. That is the exact experiment path in `70` §6.
Grade for the premise: **REFUTED** by §4; the downstream consequence stays **SHAPE**.

---

## 6. Limits

- The entitlement-check disassembly is on the 27.x AppleAVE2 sample; only the `aocp-client` string,
  `AVE_Entitlement_Check` and the user-client strings were confirmed in the 24A435 kext.
- The identity of the options dictionary parameter in `VTCompressionSessionCreateWithOptions`
  (`x6`, later merged with a global defaults dict at `0x18ea9f9a0` line 85) is a decompiler
  inference; the key→branch link is exact, the "app can inject the key" link is CONFIRMED.
- `os_variant_has_internal_content` returning false on retail hardware is a platform assumption;
  the abort branch in `VTTestMode` is exact.
- No device run: the process attribution for our encodes still rests on the `videocodecd` crash
  receipt in `75` §1.2.
