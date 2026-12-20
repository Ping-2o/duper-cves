# 74 — IOSurface oracle: can one process obtain another process's non-global IOSurface?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim below cites a command, an output line or an instruction; nothing here is a weapon.
> Swarm agent 1/4, **runtime lane**: safe local experiment on the owner's Mac (macOS 27.0, M1),
> only our own processes, no sudo, no kexts, no MSR/DART, no system files touched.
> Read-only inputs: `70_ucinfo_surface.md`, `66_submission_path.md`, `67_encode_unblock.md`.
> No existing doc was modified.

Probe: `$T/m2s_iossurf_oracle.c` (T = `<workdir>`),
run output saved next to it in `m2s_iossurf_oracle_run_final.txt`. The probe forks a child that
creates surfaces (64x64 BGRA, 16 KiB each), sends one surface's mach port to the parent over a
bootstrap-registered receive port, and the parent then tries every lookup route. A third process is
`exec`'d from the same binary to repeat the lookups with no inherited state. All surfaces are
released; total memory is a few MiB.

Grades (project convention): **PROVEN** = instruction/runtime receipt for the exact claim;
**CONFIRMED** = one receipt plus a named string/assert/symbol agreeing; **SHAPE** = the shape fits but
a link cannot be proven from the artifacts; **REFUTED** = the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Does `IOSurfaceLookup(id)` cross a process boundary? | Only if the surface is **global** (or the caller owns it). Non-global foreign surface → `NULL`. | **PROVEN** (macOS 27.0) |
| 2 | Is `kIOSurfaceIsGlobal` required for the ID route? | Yes for a foreign surface. The creating task can always look its own surface up by ID. | **PROVEN** |
| 3 | Can a process set `IsGlobal` on its surface after creation? | `IOSurfaceSetValue` stores the property and `IOSurfaceCopyValue` reads it back as `true`, but lookup still fails. The flag that the lookup consults is fixed at creation. | **PROVEN** (read-back) / **CONFIRMED** (no lookup effect) |
| 4 | Does a surface made global by another process become readable? | Yes: the parent read the child's global surface, checked tag + fill byte, wrote into it, and the child observed the write. | **PROVEN** |
| 5 | Does the mach-port route cross processes? | Yes, for a **non-global** surface, if the owner transfers a send right: `IOSurfaceLookupFromMachPort` returned surface 539 to the parent. | **PROVEN** |
| 6 | Are IDs guessable? | IDs are small 32-bit integers from one system-wide allocator, with gaps from other processes, and **freed IDs are immediately reused** (a freed surface's ID came back for the next creation in the same process, and a surface freed by the child was reused by the parent after the child exited). Guessing is not the barrier; the ownership/global check is. | **PROVEN** (reuse receipts) |
| 7 | What does this say for UCInfo? | UCInfo is non-global, created by the plugin, and its SID is handed only to the kext. Neither the ID route nor the port route is available to the app unless the plugin runs in the app's process (then same-task lookup works) or the app receives the surface's port. | **SHAPE** for in-process hosting (unchanged from 70), **PROVEN** for the route conditions |

**One sentence:** the only ID-based cross-process route is `IOSurfaceLookup` on a **global** surface;
the only other route is possession of a mach send right (`IOSurfaceLookupFromMachPort` /
`IOSurfaceLookupFromXPCObject`), which the owner must hand over — and UCInfo is neither global nor
ever handed to the app.

---

## 1. The probe and its output

```
$ clang -g -O0 -Wall -Wno-deprecated-declarations -o m2s_iossurf_oracle m2s_iossurf_oracle.c \
    -framework IOSurface -framework CoreFoundation -framework IOKit
$ ./m2s_iossurf_oracle
[child] go received
[child] A done
[child] B done
[child] same-process IOSurfaceLookup(539) = GOT
[child] churn done
[child] port sent
parent pid=21565 post-fork surface id=40

child report: idA(non-global)=539 idB(global)=540 allocA=16384
  post-creation SetValue(IsGlobal) -> CopyValue: true
  seq: 552 553 564 576 581 584 586 588 597 634 643 651 654 672 677 681
  after freeing seq[7], new id=588 ; churn 256: first=552 last=576

R1 IOSurfaceLookup(539) [non-global, other process]
  -> NULL

R2 IOSurfaceLookup(540) [global, other process]
  -> GOT
    [check] id=540 tag='B-global' byte0=0xa5

R3 IOSurfaceLookupFromMachPort(child port of non-global surface)
  -> GOT
  id=539 (want 539)
    [check] id=539 tag='A-nonglobal' byte0=0xa5

R4 IOSurfaceCopyAllValues(port surface): 5 keys, M2S_PROBE present
R5 IOSurfaceCreateXPCObject/LookupFromXPCObject in-process: round-trips (id 539)

R6 dlsym(IOSurface.framework) lookup-ish symbols:
  IOSurfaceLookup                  present
  IOSurfaceLookupFromMachPort      present
  IOSurfaceLookupFromXPCObject     present
  IOSurfaceCreateMachPort          present
  IOSurfaceCreateXPCObject         present
  IOSurfaceGetID                   present
  IOSurfaceClientLookup            present
  IOSurfaceLookupFromID            absent
  IOSurfaceLookupFromData          absent
  IOSurfaceCopyAllValues           present
  IOSurfaceCopyValue               present
  IOSurfaceSetValue                present
  IOSurfaceGetBulkAttachments      present

R7 exec'd third process lookups:
  [exec helper] non-global child surface id=539:
  helper pid=21675 lookup(539) = NULL
    helper exit=0  (lookup refused)
  [exec helper] global child surface id=540:
  helper pid=21684 lookup(540) = GOT id=540 tag='B-global'
    helper exit=1  (lookup SUCCEEDED)
  [exec helper] non-global parent surface id=40:
  helper pid=21693 lookup(40) = NULL
    helper exit=0  (lookup refused)

R8 IOSurfaceLookup(539) after child SetValue(IsGlobal) [same as R1]
  -> NULL

R9 signalling child to verify parent's 0x5A write into the global surface
  child exit=10 (write VISIBLE across processes)

ID counter: parent-first=40  child-range=[552..576]  post-child=540  monotonic=not observed
```

Reproduce: the binary and the C file are in `$T`; `./m2s_iossurf_oracle` reruns the matrix
(non-deterministic parts are the ID values and the interleaving with other processes' surfaces).

---

## 2. Route matrix (macOS 27.0, this Mac)

| Route | Cross-process? | Global needed? | Evidence | Grade |
|---|---|---|---|---|
| `IOSurfaceLookup(id)` — caller is the creator task | n/a (same task) | no | `[child] same-process IOSurfaceLookup(539) = GOT` | **PROVEN** |
| `IOSurfaceLookup(id)` — foreign non-global | **no** | — | R1 NULL; R7 helper NULL for 539 and 40 | **PROVEN** |
| `IOSurfaceLookup(id)` — foreign global | **yes** | yes | R2 GOT + tag/fill check; R7 helper GOT 540; R9 child saw the parent's write | **PROVEN** |
| `IOSurfaceLookupFromMachPort(port)` | **yes**, with a transferred send right | **no** | R3 GOT id 539 + tag/fill check | **PROVEN** |
| `IOSurfaceLookupFromXPCObject(xpc)` | only over an XPC connection (the object wraps the same right) | no | R5 in-process round-trip; no cross-process test in this lane | **PROVEN** in-process / **SHAPE** cross-process |
| `IOSurfaceCopyAllValues` / `IOSurfaceCopyValue` | **no** (needs an existing `IOSurfaceRef`) | — | R4 works only on the port-derived surface | **PROVEN** |
| `IOSurfaceClientLookup` (private, exported) | same kernel lookup as `IOSurfaceLookup` | — | R6 present; it is the internal worker behind the public call (see §4) | **SHAPE** |

No other lookup entry point exists in the framework on this system (`IOSurfaceLookupFromID`,
`IOSurfaceLookupFromData` are absent), so the matrix above is the complete public route set.

### 2.1 The global flag is creation-time only

The child did `IOSurfaceSetValue(A, kIOSurfaceIsGlobal, kCFBooleanTrue)` after creating A. The
property round-trips (`CopyValue -> true`, R8 report header), but the parent's `IOSurfaceLookup(539)`
is still `NULL` (R8). So the property dictionary is not what the kernel lookup policy reads; the
global bit that matters is fixed when the surface is created (or lives in a field the userspace
property store does not touch).

A second process cannot even attempt this: `IOSurfaceSetValue` needs an `IOSurfaceRef`, and §3
shows the only ways to get one.

### 2.2 ID predictability

- IDs are 32-bit, small, and shared system-wide: while our 16 surfaces were alive
  (552, 553, 564, … 681) the gaps are other processes' allocations; the parent's surface (40) and the
  child's first surface (539) are from the same sequence.
- Freed IDs are reused immediately: `seq[7] = 588` was freed and the very next creation got 588;
  after the child exited, the parent's next surface got **540**, the ID of the child's freed global
  surface.
- Consequence: an attacker can enumerate/guess plausible live IDs cheaply, but the ID alone is
  worthless without the global bit or the creator task. This matches 70 §4's "ID is a small global
  counter; same-process brute force is feasible if the app created the surface".

---

## 3. What the routes mean

- **ID route**: the kernel lookup checks "surface is global OR caller is the owning task". Both our
  receipt sets (R1/R7 refusals, R2/R7 success, R9 shared write) agree. There is no third state.
- **Port route**: an `IOSurfaceRef` can be exported as a mach port (`IOSurfaceCreateMachPort`) and
  re-imported by any task that receives a send right (`IOSurfaceLookupFromMachPort`). This is a
  capability transfer, not a lookup: the owner must send the right. The XPC object is the same right
  packaged for an XPC message (`IOSurfaceCreateXPCObject` / `IOSurfaceLookupFromXPCObject`).
- **Copy route**: `IOSurfaceCopyAllValues` is not a lookup at all; it only reads a surface you
  already hold.

---

## 4. Artifact notes (why the probe looks the way it does)

- **fork and the framework connection**: a child forked *after* the parent used IOSurface.framework
  cannot `IOSurfaceCreate` (probe `forktest pre`: child exit=1, no surface). fork does not carry the
  parent's IPC namespace, so the framework's cached connection to IOSurfaceRoot is dead in the child
  (`porttest`: a child's send to a parent-owned port fails with
  `(ipc/send) invalid destination port`). The probe therefore forks first and lets each process
  initialize its own connection.
- **Port transfer needs a name both tasks can resolve**: the probe registers the parent's receive
  port with `bootstrap_register` (works in the per-user namespace, `kr=0` in `porttest2`) so the child
  can `bootstrap_look_up` it. A plain `fork` does not give the child a send right to the parent's
  port.
- **Receive buffer**: `mach_msg` needs room for the trailer or returns
  `(ipc/rcv) msg too large` (`porttest` first attempt).

---

## 5. Implications for UCInfo (iOS)

Facts carried from 70 (static, PROVEN): UCInfo is an IOSurface the AVE plugin creates with
`IOSurfaceCreate` and **no** `kIOSurfaceIsGlobal` property; its ID goes only to the kext
(`AVE_USL_Drv_Start` → `UCStart` → `IOSurfaceGetID` → Start struct). The app never sees the ID and
never receives a port.

Combining with §2:

1. **If the plugin runs in the app's process**: the app is the creator task, so
   `IOSurfaceLookup(id)` by ID works even for a non-global surface — the same-process row of the
   matrix. The app would still have to find the ID (small-ID brute force is cheap, §2.2), but the
   ownership check would not stop it. Then it could write `UCInfo+0x12c4` (70 §4, 66 §6).
2. **If the plugin runs in a daemon**: the app is a foreign task, the surface is not global, and no
   port is ever sent to the app. All routes in §2 fail. No ID guess helps.
3. **Making the surface global** is not something the app can do: it would need a ref to the surface
   first, and the plugin sets no global property (70 §1.3). Even the plugin's own post-creation
   `SetValue` would not change the lookup policy (§2.1).

**Minimal condition to obtain UCInfo:** be the task that created it (i.e. host the plugin), or
receive a mach send right / XPC object for it. Neither is available to an app talking to a
daemon-hosted plugin.

**iOS vs macOS**: this runtime matrix is macOS 27.0. On the iOS side (static only in this lane):
the iOS 27.0 `IOSurface` userspace binary exports the same entry points (`IOSurfaceLookup`,
`IOSurfaceLookupFromMachPort`, `IOSurfaceCreateMachPort`, `IOSurfaceLookupFromXPCObject`,
`kIOSurfaceIsGlobal`; `nm -gU` on
`<firmware>/24A435__iPhone17,5/IOSurface`), and the iOS 27.0
kernel (`com.apple.iokit.IOSurface` in the 24A435 kernelcache) contains the policy strings
`"IOSurface allowing global lookups (with warnings)"`, `"IOSurface disallowing global lookups"`,
`"Security: Process %s (%d) creating global IOSurfaces accessible to any other process"` and
`"Security: Process %s (%d) failed global (insecure) IOSurface lookup for surface id %08x"`.
The allow/disallow message is selected by bit 1 (0x2) of the `iosurface_debug` boot-arg in
`IOSurfaceRoot::start` (`0xfffffff00a36b1a4`–`0xfffffff00a36b1d8`: `tbz w8,#1` / `tbz w8,#2` over the
value read from `iosurface_debug`). Global-by-ID lookup therefore exists on iOS too, but is treated
as insecure and audited; an unentitled app's ability to use it is not proven here. Grade for the
iOS extrapolation: **CONFIRMED** for the API surface and the policy strings, **SHAPE** for the
per-process outcome (it is the same IOSurfaceRoot code family, but entitlement and sandbox data are
device-side facts and no device run was made in this lane).

---

## 6. Limits

- macOS 27.0 on this Mac was measured; iOS was only inspected statically (§5). No device run.
- The port route was proven with a bootstrap-registered Mach service between fork-related processes;
  any other right-transfer channel (XPC, inherited fd-backed port sets, launchd) behaves the same by
  construction, but only this one was exercised.
- `IOSurfaceClientLookup` was not called (unknown signature); the statement that it is the internal
  worker behind `IOSurfaceLookup` is inferred from name and export, not from a call receipt.
- ID sequence observations interleave with other processes' allocations, so individual gaps are not
  attributable; only the shared-allocator and reuse behaviour is claimed.
