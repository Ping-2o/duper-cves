# 75 — Which process hosts the AVE plugin, and can the app reach UCInfo?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string, a crash receipt or an existing doc.
> Swarm agent 2/4, **static only**: zword MCP over locally carved binaries + `otool`/`llvm-objdump`
> on dsc-extracted frameworks, read-only Mac, no device, no kext loading, no sudo, no DART/MSR access.
> No existing doc was modified.

Read-only inputs: `70_ucinfo_surface.md`, `66_submission_path.md`, `67_encode_unblock.md`;
project context from `AGENTS.md`, `docs/METHODOLOGY.md` §4a.

Binaries:
- `plug270` = `/System/Library/VideoCodecs/ave.videoencoder` 913.43 (24A435), from
  `<samples>/dirtyslide/`;
- `ave2_270` = AppleAVE2 913.43 (24A435);
- `/usr/libexec/videocodecd` (24A435 rootfs,) from
  `<firmware>/videocodecd`;
- VideoToolbox 3350.77.1 and MediaToolbox 3350.77.1, extracted read-only from the 24A435 dyld cache
  with `ipsw dyld extract` into the session temp dir.

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing;
**SHAPE** the shape fits but a data-flow link cannot be proven from the artifacts;
**REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Which process runs the AVE plugin for our app's encodes? | **`videocodecd`** (pid 19175 in the receipt below), not the app. VideoToolbox is the plugin loader and the VT compression-session *server* runs inside videocodecd. | **PROVEN** (device `.ips` + `videocodecd` imports the VT server API) |
| 2 | Is there an in-process encoder path? | Yes, but gated: `_VTShouldRunVideoEncodersInProcess` returns true only if the current process holds the boolean entitlement **`com.apple.videotoolbox.encode-in-process`** (or a `com.apple.coremedia` test-mode override sets the same flag). `DirtySlide.entitlements` contains only application groups. | **CONFIRMED** (gate + strings + app entitlements) |
| 3 | Do UCInfo surface creation and `UCStart`/`IOSurfaceGetID` happen in the same process as the encode? | **Yes.** Both are inside `AVE_USL_Drv_Start` (`0x2bd62e980`): `SetUpIPC → CreatePool → AVE_CreateUSurface → IOSurfaceCreate`, and `UCStart` (`0x2bd658460`) is called from the same function (`0x2bd62f900`). Wherever the encoder instance runs, the surface is created there. | **PROVEN** (call chain, 70 §1) |
| 4 | Does any API return the UCInfo surface or its ID to the app? | **No** in the VT property/attachment/port/shared-memory set. The only possible leak is a debug log line (`AVE_USurface::Print` prints the ID), which the app cannot read from the daemon. | **CONFIRMED** (negatives) / **SHAPE** (logs) |
| 5 | Does the app's `CVPixelBuffer` ever share a pool with UCInfo? | **No.** UCInfo is a fresh `IOSurfaceCreate` pool owned by the plugin; the app's buffers come from the app/VT transfer pool. No code links the two. | **PROVEN** (allocation sites) / no whole-binary proof |
| 6 | What would have to be true for the app to write UCInfo directly? | Either (a) the encoder instance runs in the app's task (requires the `encode-in-process` entitlement or test-mode override **and** a successful open of the AppleAVE2 user client, which performs its own entitlement check), or (b) the surface becomes global / its ID leaks **and** cross-process lookup succeeds (it is not global). | **SHAPE** |

**One sentence:** on this device the AVE plugin executes inside `videocodecd` (proven by a
videocodecd crash report whose stack is `AVE_Plugin_HEVC_EncodeFrame → AVE_Session_HEVC_Process`),
so the UCInfo IOSurface is created in the daemon's task, and the app has neither the
`com.apple.videotoolbox.encode-in-process` entitlement nor any API that returns the surface or its ID.

---

## 1. Process map

```
  DirtySlide.app (the app)
    │  VTCompressionSessionCreate / EncodeFrame         [normal public API, poc_calk1/poc.m:288,330]
    ▼
  VideoToolbox (in the app)
    │  VTCompressionSessionRemoteClient_*  ── XPC ──►  com.apple.coremedia.videocodecd.compressionsession
    │                                                    (mach service string, VT file off 0x548f99)
    ▼
  videocodecd  (/usr/libexec/videocodecd)
    │  main:  VTCompressionSessionServerStart            [0x100000ac8]
    │         VTDecompressionSessionServerStart          [0x100000abc]
    │         VTDecompressionSessionServerStartXPC       [0x100000ab8]
    │         ShouldUseSeparateCodecProcessForEncode    [0x100000ac0]
    │         dispatch_main                              [0x100000b08]
    ▼
  VideoToolbox encoder registry → dlopen /System/Library/VideoCodecs/ave.videoencoder
    ▼
  AVE plugin: AVE_USL_Drv_Start → AVE_DAL::SetUpIPC → CreatePool → IOSurfaceCreate ("UCInfo")
              AVE_DAL::UCStart → IOSurfaceGetID → SID handed to AppleAVE2 user client
    ▼
  AppleAVE2 kext (AppleAVE2UserClient::Create, entitlement check)
```

### 1.1 videocodecd is the codec host (PROVEN)

`nm -u /usr/libexec/videocodecd` contains `_VTCompressionSessionServerStart`,
`_VTDecompressionSessionServerStart`, `_VTDecompressionSessionServerStartXPC` and
`_VTVideoCodecService_ShouldUseSeparateCodecProcessForEncode`. Its `main` calls them in that
order and ends in `dispatch_main` (`0x100000ab8..0x100000b08`). The binary is a 58 KB
`EXECUTE` Mach-O that links VideoToolbox/CoreMedia and logs `videocodecd main entered`.

### 1.2 The device receipt: the plugin really runs there (PROVEN)

`amskiy/out/ace2_run3_videocodecd-2026-12-11-203804.ips`:

- `procName`: `videocodecd`, `procPath`: `/usr/libexec/videocodecd`, `pid`: 19175;
- `usedImages` includes `ave.videoencoder` at `/System/Library/VideoCodecs/ave.videoencoder`;
- faulting thread `7`, queue **`com.apple.videotoolbox.compressionQueue`**, stack:

```
ave.videoencoder  AVE_SEI::SetSEIBits(unsigned long long)
ave.videoencoder  AVE_Session_HEVC_Process(...)
ave.videoencoder  AVE_Plugin_HEVC_EncodeFrame(...)
VideoToolbox      vtCompressionSessionCompressionWork
libdispatch       _dispatch_client_callout ... _dispatch_root_queue_drain
```

This is the same VT session API the harness uses (`poc_calk1/poc.m:288/330`,
`VTCompressionSessionCreate` + `VTCompressionSessionEncodeFrame`), and the plugin is executing
in the daemon's compression queue. The app process does not appear in this stack.

### 1.3 The in-process escape hatch (CONFIRMED)

`VideoToolbox` `_VTShouldRunVideoEncodersInProcess` @ `0x18eb5e2c0` caches a boolean at
`0x1e72522ac`; its `dispatch_once` block (`0x18eb5e2f8`) calls
`_currentProcessHasTrueBooleanEntitlement` with the CFString at `0x1e9fcea50`
(`0x18eb5e304 adrp x0, 0x1e9fce000; 0x18eb5e308 add x0, x0, #0xa50`). The only in-process
entitlement strings in the framework are:

```
/System/Library/Frameworks/VideoToolbox.framework  file offsets 0x54cb63 / 0x54cb8c:
  com.apple.videotoolbox.decode-in-process
  com.apple.videotoolbox.encode-in-process
```

A second, debug-only knob sets the same flag: `VTApplyRestrictions` (`0x18eb5e3b4`, bit 4) and
`VTTestMode` (`0x18eb5e438`) write `0x1e72522ac`/`0x1e72522ad` from a `com.apple.coremedia`
preference/test-mode code. Neither is reachable from an app's own preferences.

`DirtySlide/DirtySlide.entitlements` declares only `com.apple.security.application-groups`; no
`com.apple.videotoolbox.*` entitlement exists in the project.

---

## 2. UCInfo creation and `UCStart` are in the same process as the encode (PROVEN)

From `70_ucinfo_surface.md` §1, re-checked against the same binaries:

- `AVE_USL_Drv_Start` @ `0x2bd62e980` → `AVE_DAL::SetUpIPC(num, 0x11d68)` → `AVE_DAL::CreatePool`
  @ `0x2bd64aa80` → `AVE_CreateUSurface` → `AVE_USurface::Create` → `CreateIOSurface` →
  `CreateDict` → `IOSurfaceCreate` (UCInfo, alloc size page-rounded `N*0x11d68`);
- `AVE_DAL::UCStart` @ `0x2bd658460` → `AVE_USurface::GetID` @ `0x2bd656b10` →
  `IOSurfaceGetID`; `UCStart`'s only caller is `AVE_USL_Drv_Start` (`0x2bd62f900`).

Both the creator and the ID reader are on one call chain inside the plugin. The plugin executes
in `videocodecd` (§1.2), therefore the UCInfo surface belongs to the **videocodecd** task and its
ID is known only to the plugin, which passes it into the Start input struct for the kext.

---

## 3. APIs that could return the UCInfo surface or ID to the app (enumerated)

| Channel | Finding | Grade |
|---|---|---|
| VT session properties (readback) | The plugin defines 690 `AVE_Prop_*` getters/setters; none names a UCInfo or surface ID (searched plugin strings for `UCInfo`, `Surface`, `ID`). The surface-ID-adjacent key is `kVTEncodeFrameOptionKey_DPB_ReferenceFrames_Buffers_IOSurfaceID`, an **input** telling the plugin which reference surfaces the app provides. | **CONFIRMED** negative |
| VT attachments | `AVE_ISP_CopyCFMetadata` consumes the app's `MetadataDictionary` attachment; no attachment is written back with a surface. | **CONFIRMED** negative |
| IOSurface port / mach port | The plugin imports `IOSurfaceCreate`, `IOSurfaceGetID`, `IOSurfaceLookup`; it never sends the UCInfo port or ID over XPC. `IOSurfaceLookup` is used for the **stats** surface (`H264VideoEncoderFrameReceiver::ProcessAndEmitLrmeStats`, "statSurfaceRef IOSurfaceLookup failed"). | **CONFIRMED** negative |
| Shared memory | UCInfo is an IOSurface, not a shared-memory object handed to the client; no `shm`/`mach_make_memory_entry` path in the plugin for it. | **CONFIRMED** negative |
| Logs | `AVE_USurface::Print` @ `0x2bd6559d4` emits `Surface %s | Name: %s %p %lldSurf %p ID %d Size %d ...` (string @ `0x2bd7d4c9f`), i.e. the ID is printable under a debug log level. Daemon logs are not readable by a third-party app (os_log privacy + sandbox), and an ID alone is useless cross-process (§4). | **SHAPE** |
| Kext stats / completion | `AVE_Client_CopyUCInfoToEx` copies the internal UCInfo back to the external surface inside the kext; the app never receives that surface pointer. | **CONFIRMED** negative |

---

## 4. Why even a leaked ID does not reach the surface

`AVE_USurface::CreateDict` sets only width, height, pixel format and `kIOSurfaceAllocSize`
(`70_ucinfo_surface.md` §1.3); there is no `kIOSurfaceIsGlobal` ("IsGlobal" does not occur in
plug270). A non-global IOSurface is owned by the task that created it; `IOSurfaceLookup(ID)` from
another task is expected to fail. The only task that can look it up is `videocodecd`.

Same-task brute force (the SHAPE lead in 66 §6) is therefore only meaningful **if** the app is the
creating task, which §1 rules out for the normal path.

---

## 5. Transfer path: app pixel buffers vs UCInfo

No sharing was found. The UCInfo pool is created by `AVE_DAL::CreatePool` from a fresh
`IOSurfaceCreate` whose size is `num*0x11d68`; the app's `CVPixelBuffer` (created by the app or by
VT's pixel-transfer pool) enters the plugin through `CVPixelBufferGetIOSurface` and is used as
input/reference/DPB storage. Nothing copies the UCInfo surface into a `CVPixelBuffer`, and nothing
wraps the app's buffer around the UCInfo surface. The two allocations have different creators,
different sizes and different lifetimes.

Limits: this comes from the exact allocation sites traced in 70 plus the plugin's IOSurface import
set; zword's function index on these stripped images is partial, so it is not a whole-binary proof.

---

## 6. Conclusion and what would have to be true

**In-process: NO for the app as shipped.** The encoder instance that owns UCInfo runs in
`videocodecd`. The app talks to it through the VT XPC compression-session interface; the UCInfo
surface is created in the daemon by `AVE_USL_Drv_Start` and its SID goes only to the AppleAVE2
kext.

For the app to write UCInfo directly, one of these would have to become true:

1. **In-process hosting.** The app's process would need `com.apple.videotoolbox.encode-in-process`
   (or the `com.apple.coremedia` test-mode override), and the AVE plugin's `IOServiceOpen` of the
   AppleAVE2 user client would have to succeed. The kext's `AppleAVE2UserClient::Create` path
   (`0xfffffff00887e224`) logs `"checking entitlements"`, `"entitlement result"`,
   `"entitlement check failed"` and carries `bEntitlementOK` / `IOUserClientEntitlements`; the exact
   entitlement key is not a printable string in the kext. The app is a normal sandboxed app with no
   AVE entitlement.
2. **Cross-process surface access.** UCInfo would have to be created global (it is not) or the
   daemon would have to pass the port/ID over XPC (it does not), and the kernel ownership check
   would have to be bypassed.
3. **A daemon-side writer.** The app would have to influence the daemon's UCInfo bytes through a
   property or metadata field. The only such producer writes `(SInt32, 0)` to `+0x12c0` (66 §2.4),
   so `+0x12c4` stays 0 without a direct surface write.

---

## 7. Limits

- Static lane only; the process attribution for *our* encodes rests on one device crash report
  (videocodecd) plus the framework/daemon code shape, not on a live process listing.
- The `encode-in-process` gate function has no direct `bl` caller in the extracted VideoToolbox
  text; it is reached indirectly (the flag at `0x1e72522ac` is also written by
  `VTApplyRestrictions`/`VTTestMode`). The entitlement string and the app's entitlement file are
  the discriminating facts.
- Plugin enumeration may `dlopen` `ave.videoencoder` in a client process to read its registry
  info; that would load code but does not run `AVE_USL_Drv_Start` and creates no UCInfo. This was
  not measured.
- The kext entitlement key and the app's IOKit sandbox profile are not recoverable from the
  binaries here; the AVE user-client check is graded from its own strings and control flow.
