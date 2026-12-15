# AMFI_132369_REACH.md — CVE-2026-132369 delivery-path map (app → AMFI launch-type gate)

> AI-generated security research (same notice as AGENTS.md). Authorized research on the
> owner's device and Apple's publicly-shipped firmware; coordinated disclosure; crash-oracle
> PoCs only. Every claim cites a checkable artifact (binary path, vmaddr, string, command).
> Confidence labels: **PROVEN** (instruction/byte level), **INFERRED** (structure/shape),
> **OPEN** (not resolved). Re-verify before trusting.

**Question.** How can a sandboxed iOS app actually reach the AMFI launch-type
authorization gate fixed by CVE-2026-132369 ("An app may be able to gain elevated
privileges", logic issue, iOS 27.3)?

**Companion.** `AMFI_132369.md` in this directory proves the fix itself
(`mac_proc_check_launch_constraints` launch-type handler, 27.2 vs 27.3). This file maps the
userspace side on **iOS 27.0 (24A435)**.

---

## 0. Verdict summary

| Item | Verdict |
|---|---|
| Userspace launch-type setters in the whole OS | **PROVEN: exactly three** — `/sbin/launchd`, `/usr/libexec/xpcproxy`, `/usr/libexec/sysdiagnosed` (rootfs scan) and zero in the dyld shared cache (4692 images) |
| App's own `posix_spawn` | **PROVEN negative** (owner's on-device test): sandbox returns EPERM before AMFI for every target/launch type |
| `_LaunchType` plist key as the lever | **PROVEN entitlement-gated**: values 1 and 3 need `com.apple.private.xpc.allowed-launch-types`; value 2 is always rejected. No shipping plist on 27.0 sets it |
| Who holds launch type 1 (`SYSTEM_SERVICE`)? | **PROVEN**: only `cryptexd` (entitlement `[1]`) and `launchd`'s hard-coded spawns. `runningboardd` holds `[3]` only |
| App-reachable XPC/Mach interface that leads to a system-service spawn | **INFERRED, top candidate**: app-embedded XPC service (or appex) spawned through `xpcproxy`; the service's parent stays launchd because `xpcproxy` execs in place, so a `POSIX_SPAWN_SETEXEC` spawn with launch type `SYSTEM_SERVICE` satisfies 27.0's `!parent_changed && parent(child)==init` allow rule |
| Sandbox gate on that path | **OPEN** (needs the on-device oracle from an XPC service; a plain app is denied) |
| Fully proven unprivileged app path | **NONE from static analysis.** No path was proven end-to-end on 27.0 |

---

## 1. Binaries, tools, method

- 27.0 rootfs (already extracted by the owner): `<firmware>/iPhone17,5_27.0_24A435_Restore/` → mounted read-only
  `/Volumes/Rave24A435.V59OS` (base SystemOS) and `/Volumes/Rave24A435.V59SystemCryptex` (System cryptex).
- 27.0 dyld shared cache: `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*` (4692 images, 77 subcaches).
- 27.0 kernelcache: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`.
- Tools: `zword 0.2.2` (`dyld-cache callers/strings/xrefs`, `callers`, `decompile`,
  `instructions-at`, `search-const`), `ipsw 3.1.748` (`kernel extract`, `dyld info`), `codesign`,
  `ripgrep`.

Searches run:

```
# every setter, whole OS
rg -l --binary posix_spawnattr_set_launch_type_np /Volumes/Rave24A435.V59OS     -> 3 files
zword dyld-cache <dsc> callers --image libsystem_kernel.dylib \
    --function 0x237f01ba4 --cross-image --max-images 4096                  -> 0 callers
# every posix_spawn caller
zword dyld-cache <dsc> callers --image libsystem_kernel.dylib \
    --function 0x237f03eb0 --cross-image --max-images 4096                  -> 39 + 7 callers
rg -l --binary posix_spawn /Volumes/Rave24A435.V59OS                            -> 48 files
```

`posix_spawnattr_set_launch_type_np` is at `0x237f01ba4` in `libsystem_kernel.dylib`
(0x237f03eb0 = `posix_spawn`, 0x237f040f4 = `__posix_spawn`).

---

## 2. The gate, restated for reach (27.0)

Carved kext: `ipsw kernel extract <27.0 kc> com.apple.driver.AppleMobileFileIntegrity` →
`__TEXT_EXEC` at `0xfffffff0091f53a0`.

- Gate function (SYSTEM_SERVICE handler): `0xfffffff00920bc78`.
  String `"AMFI: Only launchd can set the system service launch type (parent changed: %d)"`
  at `0xfffffff0076583fb`.
- Spawn-attr validator that calls it: `0xfffffff0092009a0`; the PAC-authenticated virtual
  call is at **`0xfffffff009200a2c`** (`movk x17,#0xf761,lsl#48; autda; ldr x8,[x16,#0x10]!;
  movk x16,#0x95db,lsl#48; blraa x8,x16`) — same data diversity `0xf761` and code diversity
  `0x95db` as the 27.2 receipt in `AMFI_132369.md`.
- 27.0 gate logic (**PROVEN** by decompile):
  ```
  v1 = parent_changed(x2, x3)      // 0xfffffff00920813c
  v2 = check2(x0, x1, x3)          // 0xfffffff0091f7690  -> literally returns 0
  if (v2 & 1) return 1;
  v3 = check3(x3)                  // 0xfffffff0091f6eec
  if (((v1 | ~v3) & 1) == 0) return 1;   // allow iff !parent_changed && check3
  deny -> log "(parent changed: %d)" + violation handler
  ```
  `check2` is a 3-instruction stub (`hint #0x22; mov w0,#0; ret`) in this build, so on 27.0 the
  launchd shortcut does not fire in this function: the allow decision is exactly
  `!parent_changed(x2,x3) && check3(x3)`.
- Argument semantics (**INFERRED**, consistent with the XNU tree at
  `<home>/Documents/xnu`, xnu-12377.1.9, plus the function shapes):
  `0xfffffff0092207f8/818` resolve to kernel helpers that behave like `proc_pid`, and
  `0xfffffff0092207c8` to `proc_isinitproc` (`bsd/kern/kern_proc.c:1942`), applied to
  `[proc + 0x80]`:
  ```
  parent_changed(x2,x3) = pid(x2->field80) != pid(x3->field80)
  check3(x3)            = isinit(x3->field80)          // "is this process a child of launchd?"
  ```
  In the shipping kernel `+0x80` behaves like the parent-proc pointer (the XNU tree I have puts
  `p_pptr` at `+0x10`, so the exact field number is version-specific; the *semantics* are
  supported by the `proc_isinitproc` shape match). The model that matches observed behavior:
  **allow a spawn when the spawner did not change process identity (SETEXEC) and the process's
  parent is launchd/init.**

27.3 replaced the second half with `parent_trusted(x2,x3,x4) = (pred1||pred2||pred3) &&
!pid_diff(x1,x2)` (`0xfffffff00927be60`, see `AMFI_132369.md` §2c), i.e. the "parent is init"
test was replaced by an explicit trust test on the parent plus a pid-equality test.

---

## 3. Who can set a launch type: the complete userspace set

### 3.1 `launchd` (`/sbin/launchd`, 27.0)  — PROVEN

Imports `_posix_spawnattr_set_launch_type_np` (import thunk `0x10005e074`). Four call sites
(`zword callers`):

| call site | launch type | context |
|---|---|---|
| `0x100014608` | `*(u8*)(job+0xc8)` | main job spawn-attr builder `sub_100014384`; the byte comes from the job description |
| `0x1000254b8` | hard-coded **1** | `xpcproxy` spawn (`sub_100024eb0`, target `"xpcproxy"` string `0x100069ea8`) |
| `0x100045270` | hard-coded **1** | "boot task" spawn (`sub_100044f10`, XPC dict keys `Program`, `ProgramArguments`, `CSIdentityOverride`) |
| `0x100045bd8` | hard-coded **1** | `/usr/libexec/devicerecoverytool` (`sub_100045b6c`) |

The plist lever is `_LaunchType` (key string `0x1000647c2`, registered in `sub_100008558`).
Its handler `sub_10000cd98` stores the value and validates it with `sub_1000033e4(job, 7)`:

```
case 7:                                  // 0x1000033e4
  v = job->_LaunchType;                  // job+0x3f0
  if (v == 0) return allow;
  if (v == 2) return deny;                // SYSDIAGNOSE is never allowed from a plist
  ent = entitlements_dict(job);           // sub_100042e28(job+0x18c, job+0x178)
  if (ent == NULL) return deny;
  return array_contains(ent["com.apple.private.xpc.allowed-launch-types"], v);
```

### 3.2 `xpcproxy` (`/usr/libexec/xpcproxy`)  — PROVEN

"Darwin Bootstrapper Trampoline". One call site (`0x100002294` in `sub_100001f20`):

```
posix_spawnattr_set_launch_type_np(&ctx->psattr, *(u8*)(job+0xc8));
```

i.e. the trampoline re-applies the job's launch type to the final service spawn. It then
merges the spawn constraints (`amfi_launch_constraint_set_spawnattr`), sandbox profile,
container, argv/env, and spawns with `posix_spawn`/`posix_spawnp`. The console-login helper in
the same binary sets `0x4040` flags (`POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT`), and
the trampoline design requires in-place exec so launchd keeps accounting for the service pid
(**INFERRED** for the service path itself; the flag constant is **PROVEN** for the console path
at `0x1000062a0`).

### 3.3 `sysdiagnosed` (`/usr/libexec/sysdiagnosed`)  — PROVEN

Call site `0x10003c7f0`: `amfi_launch_constraint_set_spawnattr(...); posix_spawnattr_set_launch_type_np(&attr, 2);`
This is the **SYSDIAGNOSE** launch type, whose AMFI handler is a different function ("only
sysdiagnose can set the sysdiagnose launch type"), unchanged in 27.3 (refactor only). Not this
CVE.

### 3.4 Complete?  — PROVEN for direct calls

- Rootfs: only those three binaries contain the import name.
- Dyld cache: 0 callers across all 4692 images.
- Caveat: a process could write the launch-type byte into a spawnattr buffer directly
  (`attr[0xa8]`, `posix_spawnattr_set_launch_type_np` is a one-store setter). No such code was
  found, but it cannot be excluded by symbol scanning alone.

---

## 4. Entitlement cross-check (27.0)

`codesign -d --entitlements -` on the rootfs binaries that carry the
`com.apple.private.xpc.allowed-launch-types` string:

| process | allowed launch types | note |
|---|---|---|
| `runningboardd` | `[3]` = APPLICATION | manages app/extension launches |
| `cryptexd` | `[1]` = SYSTEM_SERVICE | mounts cryptexes; imports `posix_spawn`; not app-reachable |
| `launchd` | none | trusted launcher, does not need it |
| `xpcproxy` | none | re-applies the job value |
| `sysdiagnosed` | none | sets type 2 programmatically |

No plist on the 27.0 rootfs contains `_LaunchType` (`rg` over the whole mounted volume), so in
shipping 27.0 the only SYSTEM_SERVICE spawns are launchd's own hard-coded ones.

---

## 5. App-reachable spawn surface (no launch type)

48 binaries in the whole OS import `posix_spawn` (list in the session artifact
`rootfs_posix_spawn_importers.txt`; 48 caller records in the dyld cache). The app-reachable or
app-adjacent ones include:

| binary | spawns via | app relation |
|---|---|---|
| `Foundation` `-[NSConcreteTask launchWithDictionary:error:]` | `posix_spawn` | any app can call `NSTask` (sandbox then denies) |
| `libsystem_c` `system`/`popen`/`posix_spawnp` | `posix_spawn` | any app |
| `StoreKitUISceneService.app`, `storekitd` | `posix_spawn` | StoreKit XPC reached by apps |
| `CoreMLOdie` `E5MLCompiler.xpc`, `CoreMLSegmenter.xpc`, `CostModelSegmenter.xpc` | `posix_spawn` | Core ML compilation XPC services |
| `ReportCrashService.xpc`, `ReportCrash` | `posix_spawn` | crash reporting |
| `gputoolsd`, `mediaanalysisd`, `backupd`, `debugserver`, `sysstatuscheck` | `posix_spawn` | daemons / developer services |

**None of them imports the launch-type setter**, so none can reach this AMFI gate with a
SYSTEM_SERVICE launch type. They are the app-reachable spawn surface, not the CVE surface.

---

## 6. Candidate delivery paths

| # | app-side call | service / intermediate | spawned target | what the app controls | status |
|---|---|---|---|---|---|
| P1 | `xpc_connection_create*` to an XPC service declared in the app bundle (or an app extension trigger) | launchd → `xpcproxy` (trampoline, parent stays launchd via in-place exec) | the app's own XPC-service binary (app code), which then calls `posix_spawn` with `POSIX_SPAWN_SETEXEC` and `launch_type = SYSTEM_SERVICE` | the service binary's code and thus the launch type; the parent relation comes from xpcproxy | **most plausible**; sandbox at the second spawn is OPEN |
| P2 | app declares `_LaunchType = 1` in an embedded XPCService/extension plist | launchd/`xpcproxy` | the app's service | plist value | **blocked** by `com.apple.private.xpc.allowed-launch-types` (app cannot hold it) |
| P3 | app sends to a system XPC service that spawns | any of the §5 daemons | helper tools | little; no launch type set | **does not reach the gate** |
| P4 | app triggers sysdiagnose | `sysdiagnosed` | sysdiagnose helpers with type 2 | nothing | **different gate**, unchanged in 27.3 |
| P5 | app talks to `launchd` boot-task endpoint | launchd | arbitrary `Program` with type 1 | program + args | **not app-reachable** (privileged launchd XPC; bootstrapper/root only) |
| P6 | app writes `attr[0xa8]` directly and spawns | itself | any | launch type | same sandbox denial as the plain spawn |

### Why P1 is the top candidate

1. On 27.0 the gate allows exactly `!parent_changed && parent(child)==init` (§2).
2. An app-embedded XPC service is spawned by launchd through `xpcproxy`; because `xpcproxy`
   execs in place, the service's parent remains launchd (`xpcproxy`'s own spawn by launchd is
   the only parent in the chain).
3. A `POSIX_SPAWN_SETEXEC` spawn from that service does not change process identity, so
   `parent_changed == 0`, and the child *is* the service whose parent is launchd, so
   `check3 == 1` → 27.0 allows `SYSTEM_SERVICE`.
4. 27.3 replaces the `parent==init` test with `parent_trusted`, which is exactly the kind of
   change that kills this path for untrusted app code while keeping launchd/XPC services
   working.

### The honest negative

- No unprivileged app path was **proven**. The decisive unresolved gate is the sandbox:
  the owner's device test proves a plain app's `posix_spawn` gets EPERM, and it is not known
  whether an app-embedded XPC service (or a given appex type) has `process-exec` in its
  sandbox profile. If it does not, P1 fails at the sandbox exactly like the plain app.
- The launch-type value for services without `_LaunchType` is 0, so xpcproxy itself only sets
  SYSTEM_SERVICE for launchd's trampoline spawn, not for the service payload; P1 requires the
  service to set the type on its own SETEXEC spawn.

---

## 7. Next oracle (on device, crash-oracle only)

1. Add an XPC service (or use an existing appex) to the CAL-K1 harness app; from inside it call
   `posix_spawnattr_init`, `posix_spawnattr_set_launch_type_np(attr, 1)`,
   `posix_spawnattr_setflags(attr, POSIX_SPAWN_SETEXEC)`, then `posix_spawn` of the harness
   payload binary.
2. Read the kernel log:
   - 27.0 receipt: no `AMFI: Only launchd can set the system service launch type` line (allow).
   - 27.3 receipt: the `(parent trusted? 0)` denial line.
   - sandbox receipt: `EPERM`/`Operation not permitted` with no AMFI line → P1 is dead at the
     sandbox, and the search moves to an appex class with a wider sandbox.

---

## 8. Evidence appendix

- AMFI 27.0 gate `0xfffffff00920bc78`; validator `0xfffffff0092009a0`; virtual call
  `0xfffffff009200a2c` (diversity `0x95db` / data `0xf761`); `parent_changed`
  `0xfffffff00920813c`; `check3` `0xfffffff0091f6eec`; `check2` `0xfffffff0091f7690`
  (`mov w0,#0; ret`); kernel helper shapes `0xfffffff00b0f5918` / `0xfffffff00b0f4418` /
  `0xfffffff00b0f685c` (the last matches `proc_isinitproc`).
- `launchd` call sites `0x100014608`, `0x1000254b8`, `0x100045270`, `0x100045bd8`;
  `_LaunchType` key `0x1000647c2`; validation `0x1000033e4` case 7; entitlement key
  `0x100060824`; `xpcproxy` target string `0x100069ea8`.
- `xpcproxy` launch-type call `0x100002294`; `posix_spawnp` call `0x100000b3c`; console helper
  flags `0x4040` in `sub_1000062a0`.
- `sysdiagnosed` launch-type call `0x10003c7f0` (value 2).
- Entitlement map from `codesign -d --entitlements -` (§4).
- Session artifacts: `rootfs_posix_spawn_importers.txt`, `callers_posix_spawn_*.json`,
  `callers___posix_spawn_*.json`, `callers_launch_type.json` (all in
  `/private/var/folders/bf/.../opencode/amfi_reach/`).

---

## 9. Oracle attempt (app-embedded XPC service -> SETEXEC + SYSTEM_SERVICE)

> Section added after the reach map. Status at write time: **Mac-side validation
> PASSED; the on-device (iPhone 16e, 27.0) run is pending** (the orchestrator owns the
> heavy device build slot). Code: `amskiy/poc.m`, `amskiy/poc_xpc_client.m`,
> `amskiy/poc_xpc_service.m`, generator `amskiy/run.sh`.

### 9.1 Design

| Piece | Value |
|---|---|
| App | `com.example.calk1` (unchanged), `Poc.app` |
| Embedded XPC service | `com.example.calk1.xpc`, `PocXPC.xpc`, product type `com.apple.product-type.xpc-service`, embedded at `Contents/XPCServices` (wrapper, `dstSubfolderSpec = 16`) |
| App-side call | C `xpc_connection_create("com.example.calk1.xpc", NULL)` (NSXPCConnection's service initializers are unavailable on iOS) |
| Service entry | macOS: `xpc_main()` (validated). iOS: anonymous `xpc_connection_create(NULL, NULL)` listener + `dispatch_main()` (`xpc_main` and `xpc_connection_create_mach_service` are unavailable to third-party iOS code) |
| Service-side action | `posix_spawn("/bin/sh", ..., POSIX_SPAWN_SETEXEC)` with `posix_spawnattr_set_launch_type_np(attr, lt)` |
| Rounds | `lt = 0` control (SETEXEC plumbing/sandbox), then `lt = 1` (SYSTEM_SERVICE gate) on a fresh connection |
| Receipt | fd on `Documents/kread_amfi_132369.log` passed over XPC; the marker shell writes through it after SETEXEC |

Apple documentation used: XPC connections (`apple-docs://xpc/xpc-connections`),
`xpc_connection_create(_:_:)` (`apple-docs://xpc/xpc_connection_create(_:_:)`), and the
Xcode "XPC Service Base" template for the product type / `XPCService`->`ServiceType`
Info.plist shape.

### 9.2 Mac-side result (macOS 27.0, 26A5368g, Xcode 27.2)  — PROVEN

Command: `cd amskiy && ./run.sh macx` (builds app + service for macOS with the Apple
Development identity, runs the app binary directly). Receipt excerpt
(`amskiy/out/mac_xpc_receipt.log`, final run pids 81667/81681):

```
[svc] pid=81667 ppid=1 ... requested_lt=0
[svc] parent=/sbin/launchd
SETEXEC-LT0-RAN ... marker_ppid=1
[svc] pid=81681 ppid=1 ... requested_lt=1
[svc] parent=/sbin/launchd
SETEXEC-LT1-RAN ... marker_ppid=1
```

A/B against the kernel log (`/usr/bin/log show --predicate 'process == "kernel"'`):

| spawn | launch type | parent of spawner | result |
|---|---|---|---|
| app direct (`Poc`) | 1 | shell/launchd-parented app | **DENIED**: `AMFI: Only launchd can set the system service launch type (parent changed: 0)` + "disallowed launch type", failure proc = `Poc` |
| XPC service, plain spawn | 1 | **launchd** (`ppid=1`) | **DENIED**: same line, failure proc = `PocXPC` (the child `/bin/sh`'s parent is `PocXPC`, not init) |
| XPC service, `POSIX_SPAWN_SETEXEC` | 0 | launchd | **ALLOWED**: marker ran, `marker_ppid=1` |
| XPC service, `POSIX_SPAWN_SETEXEC` | 1 | launchd | **ALLOWED**: marker ran (`SETEXEC-LT1-RAN`), **no AMFI violation logged** |

Interpretation: this is the 27.0 allow rule exactly as modelled in §2: `check3` looks at the
*child's* parent being init/launchd, so only a spawn that preserves the process identity
(SETEXEC) passes; the launch type value 1 then goes through from a non-launchd caller. The
plain-spawn denial and the SETEXEC allow are the two halves of the bug on the same binary.

Practical note recorded in the code: a `SETEXEC` spawn that carries `dup2`/`close` file
actions fails with `EBADF` (`rc=9`) on macOS 27.0, while `SETEXEC` without file actions
succeeds; the service therefore dup2's the receipt onto 1/2 with plain syscalls first.

### 9.3 On-device run (iPhone 16e, iOS 27.0)  — READY, NOT YET RUN

```
cd amskiy && TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 ./run.sh ios 00008140-00055CCA0A78801C -seconds 40
```

Outcomes, in the order the receipt distinguishes them:

| Receipt | Meaning |
|---|---|
| `SETEXEC-LT1-RAN` + `marker_ppid=1` | (a) AMFI allowed SYSTEM_SERVICE from the app's XPC service on 27.0 - reach CONFIRMED on device |
| `SETEXEC lt=1: rc=... errno=1 (Operation not permitted)` with `SETEXEC-LT0-RAN` present | (c) AMFI denied the launch type (sandbox allowed the control) |
| both rounds fail with EPERM, no marker | (b) the service's sandbox denies `process-exec` - the path is dead at the sandbox |
| no `[svc]` receipt at all | plumbing: the embedded service did not run on iOS (runtime entry point wrong) |

The iOS service entry point is the one unvalidated piece (macOS-only `xpc_main` cannot be
used); if the device run shows no receipt, the next step is to test the private
`xpc_listener_create` / `xpc_session_*` APIs that Apple's own iOS XPC services use
(e.g. `ReportCrashService.xpc` imports them).
