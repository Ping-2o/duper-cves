# FINDINGS.md — CVE-2026-132369 deepened: what `parent_trusted` actually tests, and an identity-receipt PoC

> AI-generated security research (same notice as `<repo>/AGENTS.md`). Authorized research on the
> owner's devices and Apple's publicly-shipped firmware, aimed at coordinated disclosure.
> Crash-oracle PoCs only. Every claim cites a checkable artifact (vmaddr, raw fixup, instruction,
> KDK struct diff, or command output). Re-verify before trusting.

**Advisory (150141):** AppleMobileFileIntegrity, "An app may be able to gain elevated privileges",
"A logic issue was addressed with improved checks", CVE-2026-132369, credit Kun Peeks
(@SwayZGl1tZyyy).

**Continues:** `<repo>/27_2_24B115_vs_27_3_24C65/FINDINGS_04_amfi_and_sandbox.md`
(the four earlier reports, folded into one file).

**Builds**

| side | kernelcache | AMFI |
|---|---|---|
| 27.0 (device build) | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` | 1171.0.12.0.0 |
| 27.2 (fix base) | `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` | 1171.40.9.0.0 |
| 27.3 (fixed) | `<workdir>/ios273/kernelcache.release.v59.decompressed` | 1171.60.2.0.0 |
| Mac twin (27.0) | this Mac's restore kernel collection, `kernelcache.release.mac17g` | 1171.0.3.0.0 |

> **Path note.** The 27.3 path given to this task
> (`<firmware>/24C65__iPhone17,5/kernelcache.release.iPhone17,5`, and the same under `<workdir>`)
> does not exist on this machine. The only 27.3 kernelcache present is
> `<workdir>/ios273/kernelcache.release.v59.decompressed` (Mach-O arm64e, AMFI 1171.60.2.0.0,
> LC_UUID `340C2165-5D17-34D1-A0C3-A4096C676E0B`). All 27.3 receipts below are from that file.
> The 27.3 dyld cache is at `<firmware>/273_dsc/24C65__iPhone17,5/` if userspace is needed.

---

## 0. Verdict summary

| Item | Verdict |
|---|---|
| `P` predicate `pred1/pred2/pred3` | **RESOLVED BY NAME**: `launch_constraint_data_get_is_exec`, `..._get_caller_is_platform_binary`, `..._get_caller_is_xpc_launcher` (kernel exports; code + KDK struct) |
| `P` truth value | `P = (is_exec \|\| caller_is_platform_binary \|\| caller_is_xpc_launcher) && !D` |
| `C3 = check3(...)` | **RESOLVED**: `proc_isinitproc(parent_proc)` (code matches `bsd/kern/kern_proc.c:1942` exactly) |
| `D = pid_diff(...)` | **RESOLVED**: `proc_orig_ppidversion(cur_proc) != proc_pidversion(parent_proc)` (matches `kern_proc.c:1341/1951`) |
| 27.3 gate | `allow = (is_exec \|\| caller_is_platform_binary \|\| caller_is_xpc_launcher) && !D && C3` |
| 27.0 / 27.2 gate | `allow = !D && C3` (the `and` became `orn`; both builds hash-identical) |
| Correction to earlier reports | 27.3 does **not** replace `isInit`; it requires `isInit` **and** the new `P` (`and w8, w0, w22`). |
| What the fix closes | a launchd-parented, non-platform, non-XPC-launcher caller (the app-embedded XPC-service shape) requesting `SYSTEM_SERVICE` via `SETEXEC` |
| Identity-receipt PoC | **EXTENDED AND RUN on this Mac** (27.0): before/after identity of the same pid through the XPC service (`amskiy/poc_xpc_service.m`) |
| On-device iOS run | **NOT RUN** (no device in this session); exact command in §6 |

---

## 1. The gate, restated

SYSTEM_SERVICE handler (launch type 1). `check2` is literally `mov w0,#0; ret` in release, so the
first allow branch is dead.

```
27.0 / 27.2:   allow = !D && C3
27.3:          allow = (p1 || p2 || p3) && !D && C3
```

where, from the 27.3 instructions (`<workdir>/amfi_deep/ex273`):

| symbol | value | receipt |
|---|---|---|
| `D` | `proc_orig_ppidversion(cur->proc) != proc_pidversion(parent->proc)` | §3.3 |
| `C3` | `parent->proc != NULL && proc_isinitproc(parent->proc)` | §3.2 |
| `p1` | `lcd->is_exec` | §2 |
| `p2` | `lcd->caller_is_platform_binary` | §2 |
| `p3` | `lcd->caller_is_xpc_launcher` | §2 |

`lcd` is the kernel's `struct launch_constraint_data *` for this exec.

Truth table (`check2 == 0`, `D` and `C3` as above, `P = (p1|p2|p3) && !D`):

| p1\|p2\|p3 | D | C3 | 27.0/27.2 | 27.3 |
|---|---|---|---|---|
| 0 | 0 | 1 | **ALLOW** | **DENY** |
| 0 | 0 | 0 | deny | deny |
| 0 | 1 | * | deny | deny |
| 1 | 0 | 1 | ALLOW | ALLOW |
| 1 | 0 | 0 | deny | deny |
| 1 | 1 | * | deny | deny |

The only cell the fix removes is **no caller-class fact, not reparented, parent is init**.

---

## 2. `pred1/pred2/pred3` = the three new `launch_constraint_data` getters

### 2.1 Stub chain (27.3, all raw values read back)

The helper `0xfffffff00927be60` calls three 0xc thunks; each thunk is
`hint #0x22; ldr x0,[x0,#8]; b <auth-stub>`; each auth-stub is
`adrp x17,<auth_got>; add x17,x17,#off; ldr x16,[x17]; braa x16,x17`.
The chained-fixup values were decoded with `zword kernel --view pointer`:

| thunk | auth-stub | `__auth_got` slot | raw fixup | kernel target | body |
|---|---|---|---|---|---|
| `0xfffffff00926dbfc` | `0xfffffff009294208` | `0xfffffff0080e6e50` | `0x801100000414b894` | `0xfffffff00b14f894` | `return x0[1] & 1;` |
| `0xfffffff00926dc08` | `0xfffffff0092941e8` | `0xfffffff0080e6e40` | `0x801100000414b8a4` | `0xfffffff00b14f8a4` | `return x0[2] & 1;` |
| `0xfffffff00926dc14` | `0xfffffff0092941f8` | `0xfffffff0080e6e48` | `0x801100000414b8b4` | `0xfffffff00b14f8b4` | `return x0[3] & 1;` |

The fourth getter used by the builder `sub_fffffff00926dbf0` (`return K(x0[1])`) is
`__auth_got 0xfffffff0080e6e58` → `0xfffffff00b14f888` = `return *x0;` = byte 0.

`x0` is `*(ctx[5] + 8)`; `ctx[5]` is the stack object `{signed vtable 0xfffffff0080e19e8, lcd}`
built by the MAC hook (`0xfffffff00927316c`), so the four getters read bytes 0..3 of `lcd`.

### 2.2 Names (two independent derivations)

**(a) Kernel exports.** The kernel's symbolset binary plist in `__LINKEDIT` (parsed directly:
bplist at file offset `0x4a44000`, trailer at `0x4a8cf3f`, 12464 objects) contains exactly four
launch-related exports:

```
_launch_constraint_data_get_caller_is_platform_binary
_launch_constraint_data_get_caller_is_xpc_launcher
_launch_constraint_data_get_is_exec
_launch_constraint_data_get_launch_type
```

**(b) Struct layout.** The import slots `0xe40,0xe48,0xe50,0xe58` are consecutive and the
chained-fixup import table is name-sorted (verified on `proc_isinitproc` `0xf98` <
`proc_orig_ppidversion` `0xfb0` < `proc_pidversion` `0xfc0`). Alphabetical order gives
`0xe40=caller_is_platform_binary`, `0xe48=caller_is_xpc_launcher`, `0xe50=is_exec`,
`0xe58=launch_type` → byte 1 = `is_exec`, byte 2 = `caller_is_platform_binary`,
byte 3 = `caller_is_xpc_launcher`.

**(c) KDK diff confirms the declaration order** (`<repo>/ipsw-diffs-27rc/iOS/27_2_24B115_vs_27_3_24C5037i/KDK.md:74`):

```diff
 struct launch_constraint_data {
 cs_launch_type_t launch_type;
+_Bool is_exec;
+_Bool caller_is_platform_binary;
+_Bool caller_is_xpc_launcher;
 }
```

(a)+(b)+(c) agree exactly, including the byte order. This is PROVEN for the mapping of getter
name to byte; the only inferential step (b) is superseded by (c).

### 2.3 Where `lcd` is filled (kernel MAC dispatch, 27.3)

`sub_fffffff00b48aa64` (com.apple.kernel) loops over the MAC policies and calls the
`proc_check_launch_constraints` hook with 8 arguments. Its `lcd` is at frame `+0x34`:

```
[+0] = spawnattr ? spawnattr->psa_launch_type : 0     // imgp->ip_px_sa at imgp+0x2e0, then +0xa8
[+1] = imgp[0x49] & 1                                  // is_exec
[+2] = (imgp[0x360] >> 2) & 1                          // caller_is_platform_binary
[+3] = (imgp[0x360] >> 3) & 1                          // caller_is_xpc_launcher
...
hook(proc, pid1-ish, pid2-ish, ..., &lcd, &reason_out, ...)
```

So `P` is a property of the **caller's exec context** carried by `image_params`, not of the
spawned child. `is_exec` is a bit of the image flags (`IMGPF_EXEC` is `0x100`, i.e. bit 8 of the
flags word at `imgp+0x48` in the 27.0 source layout; the 27.3 layout puts it at `0x49`).
The two bits at `imgp+0x360` are the kernel's caller-class facts; **the field at `0x360` is not
mapped** (KDK diff has no `image_params` entry).

---

## 3. `check3` and `D`

### 3.1 `check3` (`0xfffffff00926aa9c`, hash `8c7ebb080995` in 27.0/27.2/27.3)

```
ldr x0,[x0,#0x80] ; cbz x0,ret0 ; bl <C> ; cmp w0,#0 ; cset w0,ne ; ret
```

`C` = `__auth_got 0xfffffff0080e6f98` → `0xfffffff00b189f90`:

```c
if (initproc_global == 0) return 0;
if (pacda(initproc_global, ...) == 0) return 0;
return x0 == initproc;
```

This is byte-for-byte the shape of `proc_isinitproc` (`<repo>/xnu/bsd/kern/kern_proc.c:1942`:
`if (initproc == NULL) return 0; return p == initproc;`). The Mac kext independently names the
same import: `ProcessAccessor::isInitProc()` → `_proc_isinitproc([x0+0x80])`.

### 3.2 `D` (`0xfffffff00927bd74`)

```
A = proc->[0x80] ? A(proc) : -1     // stub -> __auth_got 0xfffffff0080e6fb0 -> 0xfffffff00b18904c
B = parent->[0x80] ? B(proc) : -1   // stub -> __auth_got 0xfffffff0080e6fc0 -> 0xfffffff00b187b4c
return A != B
```

- `A` (`0xfffffff00b18904c`) returns `0xffffffff` for a NULL proc and otherwise
  `proc_get_ro(p)->p_orig_ppidversion` → matches `proc_orig_ppidversion`
  (`kern_proc.c:1341`, `return -1` on NULL).
- `B` (`0xfffffff00b187b4c`) reads `proc_get_ro(p)->p_idversion` → matches `proc_pidversion`
  (`kern_proc.c:1951`).

`D` is therefore "the exec'ing process's original-parent pidversion differs from the current
parent's pidversion", i.e. reparenting detection. `+0x80` is `proc_t` in `ProcessAccessor` on
both Mac and iOS (the Mac kext stores it in `ProcessAccessor::C1EP4proc` at `[x19,#0x80]`).

---

## 4. What 27.0 vs 27.3 enables concretely

### 4.1 The old rule, independently re-read on this Mac (27.0)

`LaunchTypeSystemServicePolicy::launchTypeIsAllowed` at `0xfffffe0009a78d3c`:

```
bl parentProcHasChanged(a2,a3)   ; D
...
bl ProcessAccessor::isInitProc(a3) ; C3
orn w8, w21, w0                  ; allow iff !D && C3
tbz w8, #0, allow
```

(plus an `appleInternalAllowed` shortcut). This is the same truth table as the 27.0/27.2 iOS
gate, so the Mac is a valid behavioural twin for the old logic.

### 4.2 Measured capability on the vulnerable build (Mac 27.0, prior receipts)

With `POSIX_SPAWN_SETEXEC` from a launchd child and `launch_type = SYSTEM_SERVICE`:

| target | lt=0 | lt=1 | note |
|---|---|---|---|
| `/bin/sh` | ran | ran | |
| `/usr/libexec/opendirectoryd` | killed | **ran (exit 77)** | requires SYSTEM_SERVICE |
| `/usr/sbin/cfprefsd` | killed | **ran, live pid, uid 501** | requires SYSTEM_SERVICE |
| `/bin/launchctl` | ran | **killed** | its constraints forbid SYSTEM_SERVICE |
| ad-hoc own binary | — | killed | target-side signature constraint |

Resulting state of a daemon launched this way (`cfprefsd`, live): **uid 501**, its own platform
entitlements (`platform-application`, `seatbelt-profiles = (cfprefsd)`, …) and its own sandbox;
no credential change and no inheritance to its children.

### 4.3 What the added `P` changes

On 27.0 the only caller-side requirement was `parent == init && !reparented`. On 27.3 the
caller must additionally be one of: doing an exec (`is_exec`), a platform binary
(`caller_is_platform_binary`), or the XPC launcher (`caller_is_xpc_launcher`). An app-embedded
XPC service doing `SETEXEC` is not a platform binary and is not `xpcproxy`; if `SETEXEC` does
not set `IMGPF_EXEC` (INFERRED from `IMGPF_SPAWN` vs `IMGPF_EXEC` in the 27.0 source), it has
none of the three facts and its request is now denied. Only the SYSTEM_SERVICE handler changed;
the SYSDIAGNOSE and APPLICATION handlers are hash-identical between 27.2 and 27.3.

---

## 5. Identity-receipt PoC (`amskiy/poc_xpc_service.m`, extended)

### 5.1 Design

`SETEXEC` keeps the pid, so the receipt is a **before/after record of one process**:

```
[svc]  before exec (the XPC service, launchd child):
       pid/ppid, uid/euid/gid/egid, groups, self path, parent path,
       proc_pidinfo(bsdinfo), csops(STATUS/TEAMID/ENTITLEMENTS), sandbox_check,
       requested launch type
SETEXEC-LT<n>-RAN ...           after exec (/bin/sh is the same pid):
       post_pid/post_ppid, id(1), ps -o pid,ppid,uid,gid,ruid,flags,comm,
       uname, umask
[post] the service binary re-run as `--observe <pid>`:
       the same csops/entitlements/sandbox/bsdinfo block for the post-exec pid
```

The `--observe` mode is the same binary, so the only csops/entitlements/sandbox decoder that
the app can run is available inside the replaced process's own container. App id stays
`com.example.calk1`; service `com.example.calk1.xpc`.

`amskiy/poc_xpc_driver.m` is a one-line `main()` that calls `ds_xpc_oracle()`, used to run the
Mac harness without touching the unrelated `amskiy/poc.m`.

### 5.2 Mac run (macOS 27.0, this Mac) — PASSED

Command: `cd <repo>/amskiy && ./run.sh macx` with `poc.m` temporarily set to the driver.
Receipt (`<repo>/amskiy/out/mac_xpc_receipt.log`), abbreviated:

```
== XPC SERVICE RECEIPT ==
[svc] pid=55979 uid=501 euid=501 gid=20 egid=20 ppid=1
[svc] groups n=16: 20 12 61 79 80 81 701 33 98 100 204 250 395 398 399 400
[svc] path=.../Poc.app/Contents/XPCServices/PocXPC.xpc/Contents/MacOS/PocXPC
[svc] bsdinfo pid=55979 ppid=1 uid=501 gid=20 ruid=501 rgid=20 svuid=501 svgid=501 status=0x2 comm=PocXPC
[svc] csops status=0x62000205 [CS_VALID|CS_GET_TASK_ALLOW|CS_SIGNED|]
[svc] teamid=""
[svc] entitlements magic=0xfade7171 len=243
[svc]   com.apple.security.get-task-allow = 1
[svc] sandbox_check(NONE)=0 -> not sandboxed
[svc] parent(ppid=1) path=/sbin/launchd
[svc] requested_lt=0 set_launch_type=0x18a7dd034
SETEXEC-LT0-RAN
post_pid=55979 post_ppid=1
uid=501(pauyedin) gid=20(staff) groups=...
  PID  PPID   UID   GID  RUID        F COMM
55979     1   501    20   501     4004 /bin/sh
...
[post] bsdinfo pid=55979 ppid=1 uid=501 gid=20 ruid=501 rgid=20 svuid=501 svgid=501 status=0x2 comm=bash name=bash
[post] csops status=0x26010b01 [CS_VALID|CS_HARD|CS_RESTRICT|CS_PLATFORM_BINARY|CS_SIGNED|]
[post] entitlements magic=0x0 len=0
[post] sandbox_check(NONE)=0 -> not sandboxed
```

(the `lt=1` round is identical except `requested_lt=1` / `SETEXEC-LT1-RAN`). Reading:

- The requester is `uid 501`, ad-hoc-signed (`0x62000205`), **not** a platform binary,
  **not** sandboxed, and its parent is launchd.
- On 27.0 the `lt=1` SETEXEC is **accepted**: the image is replaced and runs.
- After the exec the same pid is a **platform binary** (`0x26010b01`) because the target is
  `/bin/sh` (`bash`), not because of the launch type. The launch type itself changes no
  csops field, uid, gid, groups, entitlement or sandbox state (matches the prior audit).
- `[post] ppid=55979` is the observer's own parent (the shell); the shell's `post_ppid=1` is
  the launchd parent.

This run only spawns `/bin/sh`; no system daemon was executed in this session.

---

## 6. The same path on iOS, and the exact device command

The launch-type setter is part of libSystem on iOS too
(`posix_spawnattr_set_launch_type_np`, `libsystem_kernel.dylib`), and the 27.0 rootfs has
exactly three setters (`launchd`, `xpcproxy`, `sysdiagnosed`; zero in the dyld cache) per the
earlier reach report. The app-embedded XPC service is the only app-reachable shape
(INFERRED; the sandbox gate is OPEN). No device was available in this session, so this is the
command, not a result:

```sh
cd <repo>/amskiy
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 \
  ./run.sh ios <DEVICE_UDID> -seconds 120
```

`run.sh ios` builds `Poc.app` + `PocXPC.xpc` (`com.example.calk1` / `com.example.calk1.xpc`),
installs it with `devicectl`, launches with `--console`, then pulls the receipt. Manual
equivalent:

```sh
# build + install
xcodebuild -project <repo>/amskiy/out/Poc.xcodeproj -target Poc -sdk iphoneos \
  DEVELOPMENT_TEAM=<TEAMID> CONFIGURATION_BUILD_DIR=<repo>/amskiy/out/build build
xcrun devicectl device install app --device <DEVICE_UDID> <repo>/amskiy/out/build/Poc.app

# launch, capture console
xcrun devicectl device process launch --console --terminate-existing \
  --device <DEVICE_UDID> -- com.example.calk1

# pull the receipt
xcrun devicectl device copy from --device <DEVICE_UDID> \
  --domain-type appDataContainer --domain-identifier com.example.calk1 \
  --source Documents/kread_amfi_132369.log --destination <workdir>/kread_amfi_132369.log
```

Oracle: on 27.0 the receipt continues past `[svc] requested_lt=1` into `SETEXEC-LT1-RAN`; on
27.3 the same round stops after `requested_lt=1` (the SETEXEC line is never reached when AMFI
refuses; the app's reply also times out). A sandbox refusal instead shows
`posix_spawn` returning `EPERM` with no AMFI line.

---

## 7. Honest limits

- **No device run.** The iOS XPC path is designed and buildable but not executed here; the
  sandbox gate on the XPC service is still OPEN.
- **One Mac build.** The Mac is 27.0 (pre-fix). The 27.3 denial is proven by disassembly and
  the KDK struct, not by a live fixed-side A/B.
- **`imgp+0x360` unmapped.** The two bits are proven to be `caller_is_platform_binary` /
  `caller_is_xpc_launcher`, but which kernel facts set them is not resolved.
- **`is_exec` source is INFERRED.** It is a bit of the image flags; that `SETEXEC` does not set
  it is inferred from the `IMGPF_SPAWN`/`IMGPF_EXEC` split in the 27.0 source, not measured.
- **CVE mapping** remains by elimination (one semantic AMFI change in the window), not named by
  Apple.
- The 27.3 kernelcache path named in the task did not exist; §0 records what was used instead.

---

## 8. Artifacts

Session-local (`<workdir>/amfi_deep/`): `ex270/`, `ex272/`, `ex273/`, `exmac/` carved AMFI
kexts; `mackc/` decompressed Mac restore kernel; `z273/`, `z273k/` zword stores;
`mac_amfi.asm` (llvm-objdump of the Mac kext with symbols).

Repo: `<repo>/amskiy/poc_xpc_service.m` (extended), `<repo>/amskiy/poc_xpc_client.m`
(unchanged), `<repo>/amskiy/poc_xpc_driver.m` (Mac harness driver),
`<repo>/amskiy/out/mac_xpc_receipt.log` (the run above).
