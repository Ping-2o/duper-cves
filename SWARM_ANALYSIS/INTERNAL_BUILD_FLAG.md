# INTERNAL_BUILD_FLAG - what `CADeviceHasInternalBuild` (and its neighbours) actually enables

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the project
> owner's Mac and Apple's publicly-shipped firmware, for coordinated disclosure. Analysis only:
> no weaponization, no payload against a non-owned system. Every claim below is tied to an
> instruction address in a shipped binary, to a runtime receipt in this Mac's own process, or is
> explicitly labelled **inferred / shape**. Re-verify before trusting.
>
> **Scope.** The question from `WRITE1_ESCALATION.md` §2: the constrained write-1 primitive
> (`*byte = 1`, address low-32 chosen) can flip a writable shared-cache boolean. The "best
> verified" candidate was `CADeviceHasInternalBuild` (`0x1e7024fb8` unslid). This note answers:
> what does each read of that flag gate, which gates are security-relevant, and is any of it a
> capability? It also checks the three neighbouring booleans (`gpu_access_allowed`,
> `gpu_access_override`, `accel_enabled`) the same way.
>
> **Bases.**
> - Static: QuartzCore 27.0 `<UUID>`, `__TEXT` `0x1843e7000`,
>   `<samples>/QuartzCore_27_0` (identical SHA-256 `23d734e1...` to the
>   `qc_ext/QuartzCore` extraction). All addresses in §2-§3 are **unslid** addresses of that image.
> - Runtime: this Mac, **macOS 27.0 (26A5368g)**, arm64e, in our own process. The macOS QuartzCore
>   is a *different build* of the same source: symbol **names** transfer, addresses do not. The
>   runtime probes locate globals by parsing the loaded image's `LC_SYMTAB`, never by assuming an
>   iOS address.

---

## 0. Answer in one paragraph

`CADeviceHasInternalBuild` is `os_variant_has_internal_diagnostics("com.apple.coreanimation")`
cached in a byte (inferred from the one-argument initializer and the imports, §1). It has **36
code reads in 29 functions** in QuartzCore 27.0, and they divide cleanly into (a) logging /
tailspin / perf-HUD diagnostics, (b) hidden CFPreferences overrides, (c) a handful of alternate
behaviour paths, and (d) **one genuine capability**: `CAIOSurfaceWriteToFileWithSuffix` is a
no-op that returns `NULL` on a customer build, and with the byte set to `1` it serialises the
whole IOSurface (metadata plist **plus the pixel payload**) to a file in the per-user temp
directory and returns its path. That was reproduced at runtime on this Mac (64x64 BGRA surface →
17469-byte binary plist, 4096 hits of the injected pixel pattern). The secure-flipbook state
machine (`-[CASecureFlipBookLayer forceTransitionToState:]`) and `CASharedEvent::initialize`
also gain internal-only behaviour, but I could not exercise them in a CLI process. **Grade:
INTERNAL-BUILD-FLAG = yes for a capability (IOSurface-to-file dump, verified); no privilege
boundary is crossed** - the flag widens *what code will do*, not *what the process is allowed
to do*, and no sandbox, entitlement or permission check in this image reads it.

---

## 1. What the flag is

Two data objects in `__DATA_DIRTY,__bss`:

| address (unslid) | name |
|---|---|
| `0x1e7024fb8` | `__ZZ24CADeviceHasInternalBuildE8internal` |
| `0x1e7025150` | `__ZZ24CADeviceHasInternalBuildE4once` |

Every read site is inlined and looks like:

```
adrp x8, 0x1e7024000
ldr  x8, [x8, #0x150]      ; once token
cmn  x8, #1
b.ne <slow path: dispatch_once(&once, &block) then re-read>
ldrb w8, [x8, #0xfb8]      ; internal
cmp/tbz/tbnz ...
```

The initializer is `___CADeviceHasInternalBuild_block_invoke` (`0x1844ef184`):

```
0x1844ef190  adrp x0, 0x18480a000
0x1844ef194  add  x0, x0, #0x23d        ; "com.apple.coreanimation"
0x1844ef198  bl   0x188150ff0          ; one-argument predicate
0x1844ef1a0  strb w0, [x8, #0xfb8]      ; internal = result
```

**Inferred**: the one-argument predicate over a subsystem string that is imported by this image
is `_os_variant_has_internal_diagnostics` (it is in the undefined-symbol list; `_os_feature_enabled_impl`
takes two arguments and the call site sets only `x0`). So on a customer device the byte is `0`;
on a device with internal-diagnostics content enabled it is `1`. This matters for the write-1
primitive in one way: **if the once block has not run yet in the target process, the next read
runs it and overwrites your `1` with the real value.** The write is only durable after the once
has completed. (At runtime on this Mac, after the first call: `once = 0x614396`,
`internal = 0x00`; setting `internal = 1` afterwards persisted, readback `01`.)

---

## 2. Every read site, classified

Method: `zword xrefs` on `0x1e7024fb8` (37 references: 36 `data_read`, 1 `data_write`), then an
instruction window around each read. "Reads" = number of references in that function.

| # | consumer (unslid fn) | reads | what the `internal == 1` branch does | class |
|---|---|---|---|---|
| 1 | `CA::Render::Server::server_thread` `0x1843ff674` | 7 | guarded log calls and error-string selection in the render-server message loop; two control-flow joins (`0x184400834`, `0x184400b98`) | logging / diagnostics |
| 2 | `CA::WindowServer::IOMFBServer::frame_info_callback` `0x18441b698` | 2 | emits a tailspin if the frame-info path is entered | diagnostics |
| 3 | `CA::Render::Shmem::port` `0x1844d9410` | 1 | log only | logging |
| 4 | `CA::Render::Shmem::new_shmem` `0x1844e8be8` | 1 | log only | logging |
| 5 | `query_displays` `0x1844ea824` | 1 | if internal and a cached display object is null, calls three IOKit/CF functions and caches the result | behavior (display query) |
| 6 | `init_debug` `0x1844eef00` | 1 | reads two debug globals and a format string to set up debug logging | diagnostics |
| 7 | `CA::Render::CompressedImage::decode` `0x18451417c` | 1 | log on decode failure | logging |
| 8 | `CA::Render::Encoder::encode_data_async` `0x18451c614` | 1 | takes a different branch while encoding (`0x18451c7c8`) | behavior (debug verify) |
| 9 | `-[CAContext initWithOptions:localContext:]` `0x18451dff8` | 1 | **only if** `CA::Context::_context_count >= 0x201`: `getpid()` + `snprintf` into a 4 KB stack buffer + os_log. It is a "too many contexts" diagnostic, **not** extra CAContext options | diagnostics |
| 10 | `CA::WindowServer::IOMFBDisplay::detach_layer` `0x18454e790` | 1 | jumps over the normal detach body to `0x184550d6c` | behavior (display) |
| 11 | `CA::OGL::new_metal_context` `0x18458ec84` | 1 | sets a Metal/CGL parameter and a name string (`0x1e901ab40`) | diagnostics |
| 12 | `CA::Render::Context::validate_server_uuid` `0x1845b24a0` | 1 | **extra** validation: parses the UUID and compares it to a second value; mismatch branches to a diagnostic/abort (`0x1845b255c`). Internal is *stricter* here | tightening |
| 13 | `CAIOSurfaceWriteToFileWithSuffix` `0x1845d0b74` | 1 | **customer build: returns NULL, writes nothing. Internal: locks the surface, reads its geometry/format, builds a CFDictionary, writes a `.plist` and returns its path** | **capability** |
| 14 | `CA::WindowServer::FlipBook::cancel` `0x1845e7f7c` | 1 | if internal and another global (`0x1e702526a` bit 0) is clear, calls `0x1845e7de8` | behavior |
| 15 | `CA::OGL::update_perf_hud_memory` `0x1845f35e8` | 1 | updates perf-HUD memory counters | diagnostics |
| 16 | `CA::WindowServer::AppleDisplay::update_display_limits` `0x1845fb8f8` | 1 | consults another global (`0x1e701fdd9`) to choose limits | behavior (display) |
| 17 | `local_display_enabled_block` `0x1846116e0` | 1 | reads CFPreferences `CA_ENABLE_LOCAL_DISPLAY` and stores the result at `this+0xc40` | **hidden pref** |
| 18 | `-[CASecureFlipBookLayer forceTransitionToState:]` `0x18467cc14` | 1 | if the machine exists and the state matches, writes `nextState`/`currentState` directly and returns `1` - a short-circuit of the secure state machine | **security UI** |
| 19 | `CA::Render::Context::set_glitch_request` `0x184680590` | 1 | updates a per-context value and calls a helper | behavior |
| 20 | `CA::FBL::verify_flatbuffer_data` `0x1846ed4e0` | 1 | logs when a flatbuffer fails verification | logging |
| 21 | `CADeviceNeedsLumaBoost_block` `0x18473cff0` | 1 | CFPreferences override `iomfb_RuntimeProperty_TLStrength` | **hidden pref** |
| 22 | `CADeviceForceSupportAOD_block` `0x18473d704` | 1 | CFPreferences override `ca_force_support_aod` | **hidden pref** |
| 23 | `CADeviceUseVirtualMainDisplay_block` `0x1847400bc` | 1 | CFPreferences override `ca_virtual_main_display` | **hidden pref** |
| 24 | `CADeviceNeedsDisplayStateControlDependencyWorkaround_block` `0x18474028c` | 1 | CFPreferences override `ca_no_dsc_dependency` | **hidden pref** |
| 25 | `CA::Render::should_abort_on_send_failures` `0x18474cc80` | 1 | `return internal` - internal builds abort where customer builds ignore a send failure | DoS |
| 26 | `CA::Render::Decoder::set_fatal_error` `0x18474cdc8` | 1 | log only | logging |
| 27 | `CASharedEvent::initialize` `0x184768450` | 1 | if internal, calls a two-argument Mach setup (`w0 = 0x808`, `x1 = 0x01000c4055d675c7`) and stores the result at `this+0x78`; customer build stores 0 | **IPC surface** |
| 28 | `vfd_table_block` `0x184788404` | 1 | CFPreferences `CA_VFD_TABLE` | **hidden pref** |
| 29 | `CATailspinEmit` `0x18478bf68` | 1 | builds and emits a tailspin | diagnostics |

The one `data_write` is the initializer itself (§1).

Summary of classes: ~15 diagnostic/logging, 6 hidden-preference overrides, ~6 alternate
behaviour paths, 1 tightening, 1 DoS, 1 IPC setup, 1 surface-dump capability, 1 security-UI
short-circuit.

---

## 3. Ranking by security relevance

Ranked by "widens what an app or backboardd can do", not by how often it runs.

1. **`CAIOSurfaceWriteToFileWithSuffix` (`0x1845d0b74`)** - the only verified capability. A
   customer build silently does nothing; internal dumps the surface to disk. In a daemon that
   holds display/secure surfaces, that is an information-disclosure primitive. **CAPABILITY yes**
   (runtime-verified on the macOS twin).
2. **`CASharedEvent::initialize` (`0x184768450`)** - internal creates an extra Mach object for
   cross-process shared events; customer build has `this+0x78 = 0`. New IPC surface. The exact
   import could not be resolved statically (the call target is outside the extracted image).
   **CAPABILITY unknown** (static yes, not exercised).
3. **`-[CASecureFlipBookLayer forceTransitionToState:]` (`0x18467cc14`)** - internal can force the
   secure-flipbook state machine's current/next state. Secure flipbook is the mechanism behind
   secure (protected) UI. **CAPABILITY unknown** (needs a live layer + WindowServer; not
   exercised in a CLI).
4. **The six hidden-preference overrides** (`CA_ENABLE_LOCAL_DISPLAY`, `CA_VFD_TABLE`,
   `ca_virtual_main_display`, `ca_force_support_aod`, `ca_no_dsc_dependency`,
   `iomfb_RuntimeProperty_TLStrength`) - flipping internal makes these preferences *effective*.
   They select display/device modes (virtual main display, AOD, DSC dependency, local display).
   They are only reachable if you can also write those preferences in the right domain.
   **CAPABILITY unknown** (the prefs are readable/writable per-domain, not tested end-to-end).
5. **`IOMFBDisplay::detach_layer` (`0x18454e790`)** - alternate detach body. **unknown.**
6. **`FlipBook::cancel`, `set_glitch_request`, `AppleDisplay::update_display_limits`,
   `query_displays`, `Encoder::encode_data_async`** - behaviour tweaks, no widening shown.
7. **`validate_server_uuid`** - internal is *stricter*; flipping it can only cause a failure.
8. **`should_abort_on_send_failures`** - internal aborts; flipping it turns ignored send errors
   into a crash. DoS, not a capability.
9. **Everything else** (logging, tailspin, perf HUD, `init_debug`, `new_metal_context`,
   `CAContext` >512-context diagnostic, `FBL::verify_flatbuffer_data`, `Decoder::set_fatal_error`,
   `server_thread`, `frame_info_callback`, `Shmem::port`, `Shmem::new_shmem`) - diagnostics only.
   They change what is logged/collected, not what is permitted.

Practical note: `CATailspinEmit` and `frame_info_callback` become expensive when internal is set.
A `spindump`/tailspin can hang a process for seconds to minutes - that is a DoS side effect of
the flip, not a capability.

---

## 4. Runtime receipts (this Mac, macOS 27.0 26A5368g, our own process)

### 4.1 Locating the globals

Exported symbols are few (`CAIOSurfaceWriteToFileWithSuffix`, `CARenderServerGetServerPort`,
`CADeviceUseCompression`, ...); the `internal` byte and `accel_enabled` are **local** symbols and
`dlsym` cannot see them. They were located by walking the loaded QuartzCore's `LC_SYMTAB`:
find the image base with `dladdr(dlsym("CACurrentMediaTime"))`, map `symoff`/`stroff` through
the load-command segments, and take `runtime = base + (n_value - __TEXT.vmaddr)`.
Calibration: `_CACurrentMediaTime` resolved to the exact `dlsym` address (`MATCH`).

```
__ZZ24CADeviceHasInternalBuildE8internal   sect 45  vmaddr 0x1e653d1c8  rt 0x1f1ff51c8  val 00
__ZZ24CADeviceHasInternalBuildE4once       sect 45  vmaddr 0x1e653d1e0  rt 0x1f1ff51e0  val 00
__ZL13accel_enabled                       sect 41  vmaddr 0x1e469a339  rt 0x1f0152339  val 00
gpu_access_allowed / gpu_access_override   NOSYM in the macOS build (names absent)
```

Section 45 is a writable `__DATA*` section; the direct byte write succeeded and read back `01`,
so the flag is writable in our own process (as `WRITE1_ESCALATION.md` said).

### 4.2 `CADeviceHasInternalBuild = 1` → IOSurface dump

`probe7` (in `<workdir>/`): create a 64x64
BGRA IOSurface, fill it with `0xA5A5DEAD`, run the once initializer, set the byte, call
`CAIOSurfaceWriteToFileWithSuffix(surface, "dsu")`.

```
internal=0 (readback 00)
CAIOSurfaceWriteToFileWithSuffix -> (null)

internal=1 (readback 01)
CAIOSurfaceWriteToFileWithSuffix -> /var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T/iosurface-000-64-64-BGRA-dsu-QLhiWm.plist
file exists size=17469 mode=100644
first 32 bytes: 62 70 6c 69 73 74 30 30 d8 01 02 03 04 05 06 07 08 09 0a 0b 0c 09 0d 0e 3c 5e 49 4f 53 75 72 66
pattern hits in file: 4096 (surface alloc 16384)
```

The first bytes are `bplist00` and the string `IOSurf...`; 4096 hits of the injected pattern is
the entire 64x64x4 pixel payload. So the file contains the surface metadata **and** its pixels.
The path is in the per-user temp dir (`confstr(_CS_DARWIN_USER_TEMP_DIR)`), not the `TMPDIR`
environment variable (setting `TMPDIR` had no effect on the location).

### 4.3 `accel_enabled`

```
accel_defined=0x1f0152338(00) accel_enabled=0x1f0152339(00) -> set 0
acceleratesDrawing=0   render hash=e6d00ba41faa4b83
accel_defined=0x1f0152338(00) accel_enabled=0x1f0152339(00) -> set 1
acceleratesDrawing=0   render hash=e6d00ba41faa4b83
```

Writable, but no observable change: `accel_defined` is `0` in a plain CLI process, and the
static consumers (`-[CALayer _display]` `0x1844d15d8`, `tiled_layer_render` `0x18466a764`)
need a real accelerated display. **CAPABILITY unknown** (static: it only selects accelerated
backing - a performance path, no permission change).

### 4.4 `gpu_access_allowed` / `gpu_access_override`

Not addressable in the macOS build under those names (`NOSYM`). Static facts on the iOS image
were re-verified with zword:

```
init_gpu_access  0x184791b48: gpu_access_override = 0; if (prefExists(CFSTR("CAProcessCanAccessGPU")))
                              { gpu_access_override = 1; gpu_access_allowed = <probe>(); }
CAIOSurfaceIsAcceleratable 0x1847d0a9c:
    0x1847d0b08  ldrb w8, [gpu_access_override]
    0x1847d0b0c  cmp  w8, #1
    0x1847d0b10  b.ne <use is_suspended>
    0x1847d0b18  ldrb w8, [gpu_access_allowed]
    0x1847d0b1c  tbnz w8, #0, <size checks>
    0x1847d0b20  b    <return 0>
```

So `override == 1` *replaces* the "not suspended" gate with "*allowed* bit 0", and
`override == 1 && allowed == 0` **denies**. Flipping `override` alone can only remove access;
granting access needs both bytes at 1. Even then the only effect is that a suspended process may
still get accelerator-eligible surfaces - a small widening, not a capability.
**CAPABILITY unknown** at runtime, **no** as a privilege boundary.

---

## 5. Caveats

- **Once clobber**: the write must land after the once block ran in the target, or the next read
  overwrites it (§1).
- **Slide**: the write-1 primitive needs backboardd's shared-cache slide; this note does not
  change that (`WRITE1_ESCALATION.md` §1.2, §6).
- **Build skew**: the static census is the iOS 27.0 image; the runtime receipts are the macOS
  27.0 build. The mechanism (flag byte, once block, CAIOSurfaceWriteToFileWithSuffix) is the same
  source, but per-site effects could differ in either direction.
- The `internal` byte is a *byte* read with `ldrb`; the write-1 primitive stores exactly `1`, so
  the `== 1` and `tbz/tbnz #0` consumers all take the internal branch. No value other than 1 can
  be written, which is fine because every consumer tests bit 0 or equality with 1.

---

## 6. Grades

| flag | CAPABILITY | evidence |
|---|---|---|
| `CADeviceHasInternalBuild` | **yes** (IOSurface-to-file dump, runtime-verified) - **no** privilege boundary crossed | 36 read sites (§2); `CAIOSurfaceWriteToFileWithSuffix` NULL→file (§4.2); no sandbox/entitlement/permission read in this image |
| `gpu_access_allowed` | **unknown** | static: only widens when `override == 1`; not addressable in the macOS build |
| `gpu_access_override` | **unknown** | static: alone it can only deny; not addressable in the macOS build |
| `accel_enabled` | **unknown** (no security effect shown) | writable at runtime, no observable change; static consumers are render-path selectors |

---

## 7. Evidence ledger

| # | Claim | Evidence | Grade |
|---|---|---|---|
| 1 | `internal` is a byte in `__DATA_DIRTY,__bss`; 36 code reads + 1 write | zword xrefs `0x1e7024fb8` (`by_kind` 36/1), §2 | VERIFIED (static) |
| 2 | The initializer is a one-arg predicate over `"com.apple.coreanimation"` | `0x1844ef190-0x1844ef1a0`; import list contains `_os_variant_has_internal_diagnostics` | VERIFIED for the call shape; **inferred** for the callee name |
| 3 | Writing the byte after init persists | runtime readback `01` (§4.1) | VERIFIED (macOS 27.0) |
| 4 | internal=1 makes `CAIOSurfaceWriteToFileWithSuffix` dump the surface to a plist file | §4.2: NULL vs path, 17469-byte `bplist00`, 4096 pattern hits | VERIFIED (macOS 27.0) |
| 5 | internal=0 is a no-op for that function | §4.2 first run | VERIFIED (macOS 27.0) |
| 6 | `CAContext` internal branch is a >512-context diagnostic, not new options | `0x18451e170-0x18451e1c4` (`_context_count`, `0x201`, `getpid`, `snprintf`, os_log) | VERIFIED (static) |
| 7 | `validate_server_uuid` internal path is stricter | `0x1845b24e8-0x1845b2518` | VERIFIED (static) |
| 8 | `CASharedEvent::initialize` creates an extra Mach object only when internal | `0x1847684e4-0x184768510` | VERIFIED (static); import unresolved |
| 9 | `forceTransitionToState` internal path writes the flipbook state directly | `0x18467cc58-0x18467cc9c` | VERIFIED (static) |
| 10 | `gpu_access_override=1` gates on `gpu_access_allowed`, else on `is_suspended` | `0x1847d0b08-0x1847d0b20` | VERIFIED (static) |
| 11 | `accel_enabled` selects accelerated backing | `0x1844d15d8`, `0x18466a764`, `0x1845288b0` | VERIFIED (static); runtime effect not observed |
| 12 | The macOS build lacks `gpu_access_allowed`/`gpu_access_override` symbols | `LC_SYMTAB` substring scan | VERIFIED (this macOS build) |

---

# Part 2 - Is any internal-only path USABLE FROM OUTSIDE if the flag is flipped in backboardd?

> Premise accepted from the sibling notes: the shared-cache slide is per-boot and the same in
> backboardd and our app (`CACHE_SLIDE.md`), and the write-1 primitive keeps the high 32 bits
> while choosing the low 32 (`WRITE1_ESCALATION.md`). So `internal` (`0x1e7024fb8` unslid) is
> addressable in principle. The question is what it buys once flipped there.
>
> **Correction to §2's wording**: the six "hidden pref" rows are not CFPreferences at all. They
> are **boot-argument** and **environment-variable** overrides (§10 below). The classification
> stands (hidden override), the mechanism was wrong.

---

## 8. `CAIOSurfaceWriteToFileWithSuffix` - where does the file land, and can we read it?

### 8.1 It is called from real display paths, not just debug code

`zword callers` lists 11 callers in QuartzCore 27.0, all in the WindowServer/backboardd
graphics path:

| caller | suffix passed |
|---|---|
| `CA::WindowServer::IOMFBDisplay::finish_update` `0x184471af8` | `"detached-src"` (`0x184830f33`) |
| `CA::WindowServer::Server::render_display_layer_to_target` `0x1845d7028` | `"snapshot-layer"` (`0x18482b43c`) |
| `CA::WindowServer::Server::render_display_to_target` `0x1845f72bc` | - |
| `CA::WindowServer::Server::render_display_context_list_to_target` `0x1845abd34` | - |
| `CA::WindowServer::IOSurface::copy_iosurface` `0x1845c9bfc` | - |
| `CA::WindowServer::IOMFBDisplay::dump_framebuffer` `0x1847b0d58` | - |
| `-[CAWindowServerDisplay hitTestAtPosition:options:]` `0x1845a0374` | - |
| `CA::HDRProcessorInternal::tonemap_surface` `0x1846ccf0c` | - |
| `CA::HDRProcessorInternal::create_surface_with_forward_dm` `0x1845ef74c` | - |
| `CA::Render::Updater::prepare_layer0` `0x184420e4c` | - |
| `CAIOSurfaceWriteToFile` `0x1845f94ac` (tail jump; the exported C API) | - |

But a call is not a dump: e.g. `finish_update` only calls it while a per-display
dump-budget counter (`0x1e7024fdc`, a float, decremented at `0x184472808`) is positive; other
callers pass an optional render target or layer that must exist. So flipping `internal` turns
"these calls quietly do nothing" into "these calls dump when their own condition is met" - it
does not dump every frame by itself.

### 8.2 Where the file goes

The dump path is built from `confstr(_CS_DARWIN_USER_TEMP_DIR)` - the **per-user** temp
directory - not `TMPDIR`, not the cwd, not the app container. Verified on this Mac:

```
/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn     drwxr-xr-x  (parent)
/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T   drwx------  (per-user temp, owner only)
iosurface-000-64-64-BGRA-dsu-QLhiWm.plist          -rw-r--r--  (the dump)
```

So the file itself is `0644`, but the directory above it is `0700` and owned by the uid that
created it. On iOS the same mechanism gives backboardd a `/var/folders/<xx>/<yy>/T` for its own
uid (or its container temp if sandboxed).

**Can an app read it?** Only if it runs as the *same uid* as backboardd **and** the sandbox lets
it traverse that `/var/folders` path. A third-party app runs as `mobile` inside its container;
its own `NSTemporaryDirectory()` is `.../Containers/Data/Application/<UUID>/tmp`, not
`/var/folders`. So for a normal app: **no**. On a jailbroken device every file is readable, but
there the write primitive is moot. Also note the filename is randomized and the directory is not
listable by another uid.

**Verdict for the dump: CAPABILITY no from outside** (a real internal widening, but the output
is not reachable without a jailbreak). It would be a screen-content leak only in the
jailbroken case.

---

## 9. `CASharedEvent::initialize` - what is the extra object?

`CA::CASharedEvent::initialize` (full pseudocode) does, when `internal == 1`:

```
v6 = sub_188150cd0(0x808, 0x1000c4055d675c7)     ; create
    sub_1881382e0(v6, 0x808)                     ; configure
x0[0xf] = v6                                    ; this+0x78
```

and stores 0 in that field on a customer build. Facts:

- The second argument is a **64-bit constant, not a string pointer** - so it is not a bootstrap
  service name and there is no name an app could `bootstrap_look_up`. (If it were a Mach
  service, the name argument would be a pointer into `__TEXT`.)
- The object is kept inside the `CASharedEvent` the daemon already owns; the daemon shares that
  event with its client through the existing WindowServer IPC, not by publishing a new service.
- The exact import at `0x188150cd0` could not be resolved: it is a shared-cache stub outside
  the extracted image, and `ipsw dyld a2s` on the 24A435 cache returns no symbol for it.

**Verdict: CAPABILITY unknown, likely no.** There is no externally nameable handle; an app would
have to already be inside the event's IPC path to touch it.

---

## 10. The six overrides - what they are and whether we can set them

Correction to §2: these are not CFPreferences. The lookup helpers are
`CABootArgGetArray` (`0x18473d458`) and `CABootArgGetInt` (`0x18473d2e0`): they read
**`IODTNVRAM` / `boot-args`** and split on `=`/`0x`. The two remaining ones use a one-argument
string lookup followed by an integer parse (`getenv`-shaped; a CFPreferences lookup would need a
domain argument).

| global | source | effect in backboardd |
|---|---|---|
| `CADeviceUseVirtualMainDisplay` | boot-arg `ca_virtual_main_display` | use a virtual main display instead of the hardware display |
| `CADeviceForceSupportAOD` | boot-arg `ca_force_support_aod` | force always-on-display support |
| `CADeviceNeedsDisplayStateControlDependencyWorkaround` | boot-arg `ca_no_dsc_dependency` | drop the DSC (display state control) dependency |
| `CADeviceNeedsLumaBoost` | boot-arg `iomfb_RuntimeProperty_TLStrength` | overrides the tonemap/luma strength |
| `local_display_enabled` | env `CA_ENABLE_LOCAL_DISPLAY` | enables the local (LCD) display path, stored at `this+0xc40` |
| `vfd_table` | env `CA_VFD_TABLE` | parses a virtual-frame-display table |

Can an app set them for backboardd? **No.**

- Boot-args live in NVRAM; writing them needs root/entitlement (on iOS, `nvram` is not
  available to apps), and they are read at boot.
- Environment variables are fixed when launchd starts the daemon; an app cannot change another
  process's environment.
- Each is cached by its own `dispatch_once` block: even with the ability to set them, a runtime
  flip of `internal` after the block ran does **not** re-evaluate them. They need the value at
  daemon start plus the flag already 1.

Do any of them disable a check that helps our RPU surface? `ca_no_dsc_dependency` and
`ca_virtual_main_display` are the closest (fewer display-state constraints, a synthetic display),
but they act on display setup, not on the HDR/RPU parser where the write primitive lives - and
they are unreachable anyway. **CAPABILITY no.**

---

## 11. `-[CASecureFlipBookLayer forceTransitionToState:]`

The internal branch writes the layer's `currentState`/`nextState` ivars directly and returns
`1`, short-circuiting the secure state machine. It is a method on an object that lives in the
process that owns the secure UI (backboardd/SpringBoard); an app cannot obtain that layer
object, and flipping the flag does not create one. An app can create its own
`CASecureFlipBookLayer` in its own process, but that affects only itself.
**CAPABILITY no** (from outside).

---

## 12. Ranked summary and grades

Ranked by what a `CADeviceHasInternalBuild` flip **in backboardd** would actually buy an
outside attacker:

| rank | path | usable from outside? | CAPABILITY |
|---|---|---|---|
| 1 | IOSurface dump (`CAIOSurfaceWriteToFileWithSuffix`) | file lands in backboardd's per-user temp dir (`0700`) - unreadable by an app | **no** (yes only after jailbreak, where it is moot) |
| 2 | tailspin / `should_abort_on_send_failures` | causes hangs/crashes in backboardd - a DoS, not a capability | **no** |
| 3 | `CASharedEvent::initialize` extra Mach object | no nameable handle; import unresolved | **unknown** |
| 4 | six boot-arg/env overrides | can't be set by an app, and are once-cached | **no** |
| 5 | secure-flipbook state short-circuit | no external handle to the layer | **no** |
| 6 | logging / perf-HUD / debug paths | noise only | **no** |

**Best one**: the IOSurface dump is the only genuine internal-only capability, and it is a
dead end for reading from a normal app. The only externally observable effect of the flip is a
DoS (tailspin/abort).

**Grade: BB-INTERNAL-FLAG = no** - flipping the byte in backboardd does not give an app-usable
capability. The one unproven possibility is `CASharedEvent` (unknown, needs the import resolved
and a way to reach the event from outside).

---

## 13. Evidence ledger (Part 2)

| # | Claim | Evidence | Grade |
|---|---|---|---|
| 13 | 11 display-path callers of the dump function | `zword callers` on `0x1845d0b74` | VERIFIED (static) |
| 14 | Dump path uses the per-user temp dir, file `0644` inside a `0700` dir | runtime path + `stat` on this Mac | VERIFIED (macOS 27.0) |
| 15 | `finish_update` dump is gated by a float budget counter | `0x1844727d0-0x184472808`, xrefs on `0x1e7024fdc` | VERIFIED (static) |
| 16 | The six overrides are boot-args/env, not CFPreferences | `CABootArgGetArray/Int` pseudocode; IODTNVRAM string `0x18482704f` | VERIFIED for the 4 boot-args; inferred for the 2 env vars |
| 17 | Each override is `dispatch_once`-cached | `___CADevice*_block_invoke` + `__ZZ*_once` symbols | VERIFIED (static) |
| 18 | `CASharedEvent` extra object is created with a 64-bit constant, not a service name | `0x1847684e4-0x184768510` | VERIFIED (static); import unresolved |
| 19 | An app cannot read backboardd's temp dir | per-user temp dir is `0700`, app runs in its container | VERIFIED for the permissions; inferred for iOS sandbox policy |
