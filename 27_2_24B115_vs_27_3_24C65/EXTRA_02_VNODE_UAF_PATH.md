# VNODE_UAF_PATH.md - vnode link-lock / VL_SUSPENDED race (27.2 -> 27.3)

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written 100% by autonomous AI agents, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, address, verbatim
> instruction). Re-verify before trusting. The PoC is a crash-oracle, not a weapon.

Advisory lines (iOS 27.3): **CVE-2026-132439** - Kernel, race condition, "app may cause
unexpected system termination or corrupt kernel memory"; **CVE-2026-132409** - Kernel,
use-after-free, "app may gain root privileges".

This document follows one thread of the earlier pass (`KERNEL_UAF_CLUSTER.md` §3.3, "vnode link
lock: `vnode_link_lock_suspended`") down to the instruction, the struct field, the userspace
syscall, and a running oracle. Attribution of the fix to a specific CVE stays SHAPE-level: the
27.3 diff proves the check, not which advisory line it closes.

---

## 0. Builds and binaries

| side | kernelcache | xnu | `com.apple.kernel` binary_id |
|---|---|---|---|
| 27.0 (pre-fix, our device) | `24A435__iPhone17,5/kernelcache.release.iPhone17,5` | 13432.2.10 | `734f83f472d4bdeacdd805677e82f6b55b5eb7c48c46766014db7dc0a103d253` |
| 27.2 RC (pre-fix) | `24B115__iPhone17,5/kernelcache.release.v59.decompressed` | 13432.42.3 | `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49` |
| 27.3 RC (fix) | `24C65__iPhone17,5/kernelcache.release.iPhone17,5` | 13432.62.1 | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

All three are iPhone17,5 (T8140 / A18), arm64e, extracted with
`ipsw kernel extract <kernelcache> com.apple.kernel -o <dir>` and analyzed with zword 0.2.2 in a
private store.

---

## 1. Fix receipt (instruction level)

The function is **`vnode_link_lock`** (`bsd/vfs/vfs_subr.c`). Its identity is fixed by the panic
it contains, `sub_...("%s called without an iocount on the vnode @%s:%d", "vnode_link_lock",
"vfs_subr.c", 0x1d6a)`, and by the `__FUNCTION__` string `vnode_link_lock`.

### Addresses and pair statistics

| side | function |
|---|---|
| 27.0 | `0xfffffff00adbe1bc` |
| 27.2 | `0xfffffff00ae0549c` |
| 27.3 | `0xfffffff00ae49c2c` (extent ends `0xfffffff00ae49d7c`) |

zword pair diff:

| pair | similarity | changes | confidence | diff_id |
|---|---|---|---|---|
| 27.0 -> 27.3 | 618 | instructions, strings, size | 841 | `6047e605c84f1ff8ba0a9c063f5d9bda1e54289675651d0b19c3a7345c676682` |
| 27.2 -> 27.3 | 618 | instructions, strings, size | 841 | `9485220af1d3643f4638ee4b99da8b57c03e7c756fe488bdea8b94895ffac3c1` |

The only string added in 27.3 is `vnode_link_lock_suspended`:

| side | `vnode_link_lock_suspended` | `vnode_link_lock_wait` | `vnode_link_lock` |
|---|---|---|---|
| 27.0 | absent | `0xfffffff00706d571` | `0xfffffff00706d5b7` |
| 27.2 | absent | `0xfffffff00706dd7d` | `0xfffffff00706ddc3` |
| 27.3 | `0xfffffff00706e811` | `0xfffffff00706e82b` | `0xfffffff00706e871` |

### 27.3 (fixed), verbatim at `0xfffffff00ae49c2c`

```
0xfffffff00ae49c50  mrs  x20, s3_0_c13_c0_4          ; per-CPU data
0xfffffff00ae49c54  ldr  w9,  [x20, #0x4f0]           ; CPU lock token
0xfffffff00ae49c68  add  x10, x0, #0x8
0xfffffff00ae49c6c  casa x8, x9, [x10]                ; take vnode lock (vp+8)
0xfffffff00ae49c70  cmp  x8, #0x0
0xfffffff00ae49c74  b.ne 0xfffffff00ae49d44           ; held -> slow path
0xfffffff00ae49c78  mov  w23, #0x2
0xfffffff00ae49c7c  adrp x21, 0xfffffff00706e000
0xfffffff00ae49c80  add  x21, x21, #0x82b             ; "vnode_link_lock_wait"
0xfffffff00ae49c84  adrp x22, 0xfffffff00706e000
0xfffffff00ae49c88  add  x22, x22, #0x811             ; "vnode_link_lock_suspended"
0xfffffff00ae49c8c  b    0xfffffff00ae49cac
0xfffffff00ae49c90  add  x0, x19, #0x64              ; &vp->v_iocount
0xfffffff00ae49c94  mov  w1, #0x814
0xfffffff00ae49c98  mov  x2, x22                    ; wmsg
0xfffffff00ae49c9c  mov  x3, #0x0
0xfffffff00ae49ca0  mov  x4, #0x0
0xfffffff00ae49ca4  mov  x5, x19                    ; vp
0xfffffff00ae49ca8  bl   0xfffffff00b1a1940         ; msleep()
0xfffffff00ae49cac  ldrh w8, [x19, #0x58]            ; vp->v_lflag
0xfffffff00ae49cb0  tbnz w8, #0x0, 0xfffffff00ae49c90 ; VL_SUSPENDED -> sleep
0xfffffff00ae49cb4  ldurb w8, [x19, #0x70]           ; vp->v_ext_flag
0xfffffff00ae49cb8  tbz  w8, #0x0, 0xfffffff00ae49cd4 ; VE_LINKCHANGE clear
0xfffffff00ae49cbc  add  x8, x19, #0x70
0xfffffff00ae49cc0  ldsetb w23, w8, [x8]              ; set VE_LINKCHANGEWAIT
0xfffffff00ae49cc4  add  x0, x19, #0x70
0xfffffff00ae49cc8  mov  w1, #0x814
0xfffffff00ae49ccc  mov  x2, x21                    ; "vnode_link_lock_wait"
0xfffffff00ae49cd0  b    0xfffffff00ae49c9c         ; msleep(&vp->v_ext_flag, ...)
0xfffffff00ae49cd4  ldur w8, [x19, #0x64]            ; vp->v_iocount
0xfffffff00ae49cd8  cbz  w8, 0xfffffff00ae49d7c
0xfffffff00ae49cdc  adds w8, w8, #0x1
0xfffffff00ae49ce0  stur w8, [x19, #0x64]            ; take iocount
0xfffffff00ae49ce4  b.vs 0xfffffff00ae49da4         ; overflow panic
0xfffffff00ae49ce8  add  x8, x19, #0x70
0xfffffff00ae49cec  mov  w9, #0x1
0xfffffff00ae49cf0  ldsetb w9, w8, [x8]              ; set VE_LINKCHANGE
```

The decompiler renders the new loop as:

```c
while (true) {
    if (v_lflag & VL_SUSPENDED)                       /* [x0+0x58] bit 0 */
        msleep(&vp->v_iocount, 0x814, "vnode_link_lock_suspended", 0, 0, vp);
    else if (v_ext_flag & VE_LINKCHANGE) {            /* [x0+0x70] bit 0 */
        v_ext_flag |= VE_LINKCHANGEWAIT;
        msleep(&vp->v_ext_flag, 0x814, "vnode_link_lock_wait", 0, 0, vp);
    } else
        break;
}
if (vp->v_iocount == 0)
    panic("%s called without an iocount on the vnode @%s:%d", "vnode_link_lock", "vfs_subr.c", 0x1d6a);
vp->v_iocount++;
...
```

### 27.2 (vulnerable), verbatim at `0xfffffff00ae0549c`

```
0xfffffff00ae054d8  casa x8, x9, [x10]                ; take vnode lock (vp+8)
0xfffffff00ae054dc  cmp  x8, #0x0
0xfffffff00ae054e0  b.ne 0xfffffff00ae05570           ; held -> slow path
0xfffffff00ae054e4  ldrb w8, [x19, #0x70]             ; vp->v_ext_flag  (NO v_lflag check)
0xfffffff00ae054e8  tbz  w8, #0x0, 0xfffffff00ae05524
0xfffffff00ae054ec  mov  w22, #0x2
0xfffffff00ae054f0  adrp x21, 0xfffffff00706d000
0xfffffff00ae054f4  add  x21, x21, #0xd7d             ; "vnode_link_lock_wait"
0xfffffff00ae054f8  add  x8, x19, #0x70
0xfffffff00ae054fc  ldsetb w22, w8, [x8]              ; set VE_LINKCHANGEWAIT
0xfffffff00ae05500  add  x0, x19, #0x70
0xfffffff00ae05504  mov  w1, #0x814
0xfffffff00ae05508  mov  x2, x21
0xfffffff00ae0550c  mov  x3, #0x0
0xfffffff00ae05510  mov  x4, #0x0
0xfffffff00ae05514  mov  x5, x19
0xfffffff00ae05518  bl   0xfffffff00b157a48         ; msleep()
0xfffffff00ae0551c  ldrb w8, [x19, #0x70]
0xfffffff00ae05520  tbnz w8, #0x0, 0xfffffff00ae054f8
0xfffffff00ae05524  ldr  w8, [x19, #0x64]             ; vp->v_iocount
0xfffffff00ae05528  cbz  w8, 0xfffffff00ae055ac
0xfffffff00ae0552c  adds w8, w8, #0x1
0xfffffff00ae05530  str  w8, [x19, #0x64]             ; TAKE IOCOUNT WHILE SUSPENDED
```

### 27.0 (vulnerable), verbatim at `0xfffffff00adbe1bc`

Same shape as 27.2:

```
0xfffffff00adbe1f8  casa x8, x9, [x10]
0xfffffff00adbe1fc  cmp  x8, #0x0
0xfffffff00adbe200  b.ne 0xfffffff00adbe290
0xfffffff00adbe204  ldrb w8, [x19, #0x70]             ; v_ext_flag only
0xfffffff00adbe208  tbz  w8, #0x0, 0xfffffff00adbe244
0xfffffff00adbe210  adrp x21, 0xfffffff00706d000
0xfffffff00adbe214  add  x21, x21, #0x571             ; "vnode_link_lock_wait"
0xfffffff00adbe21c  ldsetb w22, w8, [x8]
0xfffffff00adbe238  bl   0xfffffff00b10dfcc         ; msleep()
0xfffffff00adbe244  ldr  w8, [x19, #0x64]
0xfffffff00adbe248  cbz  w8, 0xfffffff00adbe2cc
0xfffffff00adbe24c  adds w8, w8, #0x1
0xfffffff00adbe250  str  w8, [x19, #0x64]
```

**Verdict:** 27.0 and 27.2 take the link-lock iocount without ever looking at `v_lflag`.
27.3 first sleeps on `&vp->v_iocount` while `v_lflag & VL_SUSPENDED`, and only then takes it.

---

## 2. Object and field mapping

`x19` is the `vnode_t` argument. The offsets are pinned by three independent uses inside the same
kernel:

| offset | field | evidence |
|---|---|---|
| `+0x08` | word inside `v_lock` (vnode lock) | `casa`/`casl` on `[vp+8]` in `vnode_link_lock`; same word released at `0xfffffff00ae49d20` |
| `+0x54` | `v_flag` (uint32) | `vnode_drop_internal` (`0xfffffff00ae49d7c`) formats it as `v_flag = %x` from `[vp+0x54]` |
| `+0x58` | `v_lflag` (uint16) | same function tests bit 4 (`VL_DEAD = 0x10`) at `[vp+0x58]`; 27.3 link lock tests bit 0 |
| `+0x64` | `v_iocount` (int32) | link-lock panic `... without an iocount ...`; `msleep` channel; `stur w8, [vp+0x64]` |
| `+0x68` | `v_owner` (PAC-signed thread ptr) | 27.3 link lock stores a `pacda`-signed thread pointer there; `vnode_resume()` compares it |
| `+0x70` | `v_ext_flag` (uint8) | `ldsetb` bit 0 = `VE_LINKCHANGE`, bit 1 = `VE_LINKCHANGEWAIT` |
| `+0x71` | `v_type` (uint8) | `vnode_drop_internal` formats `v_type = %d` from `[vp+0x71]` |
| `+0x72` | `v_tag` (uint16) | same panic formats `v_tag = %d` from `[vp+0x72]` |

The field order matches the published XNU `struct vnode` layout (`bsd/sys/vnode_internal.h`):
`v_flag`, `v_lflag`, ..., `v_iocount`, `v_owner`, `v_ext_flag`, `v_type`, `v_tag`.

`VL_SUSPENDED` is bit 0 of `v_lflag` (`#define VL_SUSPENDED 0x0001`). The suspend/resume pair in
`bsd/vfs/vfs_subr.c` is:

```c
vnode_suspend(vp):   vp->v_lflag |= VL_SUSPENDED;  vp->v_owner = current_thread();
vnode_resume(vp):    if ((vp->v_lflag & VL_SUSPENDED) && vp->v_owner == current_thread()) {
                         vp->v_lflag &= ~VL_SUSPENDED; vp->v_owner = NULL;
                         wakeup(&vp->v_iocount);
                     }
```

The `&vp->v_iocount` channel in the new 27.3 branch is exactly the channel `vnode_resume()`
wakes, and `vnode_getiocount()` uses the same channel for its own suspended wait. That closes
the mapping: the new branch is a "do not touch this vnode while it is suspended" wait.

One more 27.3 change in the same function: after taking the iocount it now stores a PAC-signed
`v_owner` (`pacda x17, x16` with `x16 = (vp+0x68) | 0x15d000000000000`, `str x17, [vp+0x68]`),
which the 27.0/27.2 copies do not do. This is consistent with the link lock now recording its
holder after the suspended wait has finished.

---

## 3. Userspace entry

`vnode_link_lock()` is called by the name-cache/link-change paths of ordinary filesystem
syscalls. In the matching XNU source the call sites are:

- `link(2)` / `linkat(2)` - on the source vnode before `vn_authorize_link` (`vfs_syscalls.c`);
- `unlink(2)` / `unlinkat(2)` - in `unlink1()` on the target vnode before `vn_authorize_unlink`;
- `rename(2)` / `renameat(2)` / `renamex_np(2)` - on the "from" vnode before
  `vn_authorize_renamex_with_paths`;
- `vnode_hasmultipath()` (`vfs_subr.c`), reached from name-cache/rename helpers.

The 27.3 `vnode_link_lock` has four callers in the kernel proper:
`0xfffffff00ae50110`, `0xfffffff00ae5a894`, `0xfffffff00ae5b4bc`, `0xfffffff00ae613dc`
(zword `callers`; the reference index is partial, so this is a lower bound).

The userspace path that creates the suspended window is `rmdir(2)`:

1. `rmdir(path)` resolves the directory vnode and calls `vn_rmdir()`.
2. The filesystem returns `ENOTEMPTY`.
3. `sys_rmdir` then calls `rmdir_remove_orphaned_appleDouble(vp, ctx, &restart_flag)`
   (guarded by `CONFIG_APPLEDOUBLE`).
4. That function calls **`vnode_suspend(vp)`**: `v_lflag |= VL_SUSPENDED`, `v_owner = current`.
5. It opens and reads the directory (`VNOP_OPEN` / `VNOP_READDIR`). On the first pass it checks
   every entry: a non-`._` regular file makes it return `ENOTEMPTY`; otherwise it deletes the
   `._` files.
6. It calls **`vnode_resume(vp)`**: clears `VL_SUSPENDED`, `v_owner = NULL`,
   `wakeup(&vp->v_iocount)`.

A directory containing one ordinary file plus thousands of `._NNNNN` files keeps step 5 busy for
a long time on every `rmdir`, and returns `ENOTEMPTY` every time without changing state. That is
the repeatable suspended window the PoC uses.

---

## 4. The UAF

### Proven by the diff

- 27.0 and 27.2 take `v_iocount` in `vnode_link_lock` even while `VL_SUSPENDED` is set.
- 27.3 waits on `&v_iocount` while suspended, then takes it.
- The suspend owner is a userspace-reachable `rmdir` path, and it expects exclusive access
  while suspended ("We can delete the files even though the node is suspended because we are
  the owner of the file", `vfs_subr.c`).

### Mechanism (hypothesis, ranked)

1. **Reclaim under the link lock.** The suspended vnode is the one the suspender is
   terminating/recycling. A racing `unlink`/`rename` that takes an iocount past the suspend
   gate keeps the vnode alive in a state its owner believes is private. When the owner's
   `vnode_resume`/`vnode_put` completes, the iocount bookkeeping and the suspended flag no
   longer agree. A vnode can then be recycled while the link-lock holder still uses it. This is
   the shape that matches "UAF" rather than "deadlock".
2. **Leaked suspend.** Because 27.3 also records `v_owner` in the link lock, a link lock taken
   during `VL_SUSPENDED` can make `vnode_resume()`'s `v_owner == current_thread()` test fail.
   The vnode stays `VL_SUSPENDED` forever, later `vnode_getiocount()` callers sleep on
   `&v_iocount` that nobody will wake, and the eventual teardown of a permanently-suspended
   vnode is another lifetime hole. This is the side the PoC detects as a STALL.
3. **Filesystem-private data (`v_data`).** A suspended directory can have its `v_data`
   (APFS inode/name state) changed or freed by the operation the suspender is performing while
   a link-lock racer runs name-cache/authorization work on the same vnode.

### What can be reallocated into a freed slot

- **vnode zone:** the natural reclaim primitive is another vnode: open/look up many files
  (each lookup allocates a vnode from the vnode zone). The bytes are mostly kernel-chosen, so
  this is better for a crash than for control.
- **`v_data` / filesystem objects:** APFS-private allocations; a crafted directory/file can
  shape them more than a vnode.
- **namecache / kalloc objects:** if the freed object is a name-cache entry or a small
  link-lock-adjacent allocation, `kalloc`-backed user-influenced data (long filenames, xattrs)
  gives more controlled bytes.

None of these is demonstrated on device yet; the honest state is that the fix is proven and
the exploitable primitive is not. The PoC is the first oracle for it.

---

## 5. PoC

File: `amskiy/poc_vnode_uaf.m` (Objective-C, ARC, Foundation + POSIX, no entitlements).

**Device results so far (27.0):**

| version | run | receipts | result |
|---|---|---|---|
| v1 | 120 s | ~804k | 0 anomalies: no panic, no stall, no leaked suspend |
| v2 | 240 s | 673k | app SIGKILLed (signal 9), no panic, no `OVERLAP`/`LEAKED` summary in the log |
| v3 | tuned | - | caps log + memory pressure and publishes summaries every 10 s so a SIGKILL still leaves them |

v2's kill is consistent with jetsam from the spray/racing churn, or with the per-call fsync
volume, before the end-of-run summary was written. v3 fixes the observability side.

**v3 changes:**

- **Memory pressure:** spray is down to 1 thread with only 6 rotating open fds/files, 64-byte
  payloads and a 64-byte xattr; the old file is unlinked and closed *before* the new one is
  created, and the path table is freed at the end.
- **Periodic summary in the log:** every 10 s the main thread writes and fsyncs one
  `OVERLAP pair=...` line per pair (rmdir calls, avg and **max** rmdir duration, per-role overlap,
  active path). A SIGKILL now loses at most 10 s of ranking.
- **Capped log growth:** the append log is sampled every 32 syscalls
  (`VNODE_UAF_LOG_EVERY`), rmdir and summaries are always written, and each thread keeps a
  fixed 1 KiB **LAST BEFORE** slot in `Documents/kread_vnode_last.txt` that is `pwrite`d and
  fsynced on *every* syscall. The last operation of every thread stays durable while the log
  stays small.
- **Shorter run:** 120 s default (`VNODE_UAF_SECONDS` or `argv[1]`), with per-pair
  `rmdir_max_ns` in every summary.
- **Leak detector kept:** after the race, the probe thread does 5x `rmdir` per pair (persistent
  `EBUSY` = `VL_SUSPENDED` stuck with no owner); the main thread logs `PROBE TIMEOUT` if the
  probe blocks >10 s.

| threads | operation | reaches |
|---|---|---|
| 4 | `rmdir(Ai)` / `rmdir(Bi)` | `vnode_suspend` / `vnode_resume` (the suspended window) |
| 24 | `unlink` / `rename` / `RENAME_SWAP` per pair role, following the suspended path | `vnode_link_lock(vp/fvp)` |
| 1 | spray open/create/write/xattr/unlink, 6 fds | vnode and kalloc churn for reclaim |

Pair roles stay isolated: 0 unlink-only, 1 rename-only, 2 `RENAME_SWAP`-only, 3 mixed. Each
victim directory holds 2048 `._NNNNN` files and the ordinary `keep` file created last, so the
AppleDouble first pass reads the whole directory and the suspend window repeats without state
change.

**Expected log size.** v2 did 673k syscalls in 240 s (~2800/s); 120 s is therefore ~330k
syscalls. At one sampled BEFORE+AFTER pair per 32 syscalls that is ~21k lines of ~120 bytes,
about **2.5 MB**, plus rmdir lines and 12 summaries - call it **3-4 MB** instead of the
unbounded 673k-line log. The LAST BEFORE sidecar is fixed at 64 KiB.

**Expected receipts.** The summary survives even if the app is killed:

```
-- SUMMARY periodic elapsed_ns=... --
OVERLAP pair=1 rmdir_calls=812 rmdir_avg_ns=... rmdir_max_ns=... unlink=0 rename=4310 swap=0 active_path=0
...
PROBE pair=1 try=0 rmdir path=.../A1 ret=-1 errno=16(EBUSY)
LEAKED SUSPEND pair=1 path=.../A1: rmdir=EBUSY x5 after all racers stopped -> v_lflag still VL_SUSPENDED with no owner
PROBE TIMEOUT: rmdir probe blocked >10s -> suspended vnode with iocount waiters (leaked suspend)
```

`OVERLAP` shows which pair/operation coincides with the suspend window; `LEAKED SUSPEND` is the
lifetime hole without a fault yet. A panic naming `vnode_drop_internal`, `vnode_link_lock`,
`vnode_getiocount`, a vnode usecount/iocount check, or a data abort at a vnode-zone address is
the strong positive, and the LAST BEFORE slot names the syscall pair.

Build/run (the 180 s budget includes the one-time creation of ~16k files):

```sh
TEAM_ID=3X5K7V8H2L
cp amskiy/poc_vnode_uaf.m amskiy/poc.m
cd amskiy && TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 180
```

The run leaves `Documents/kread_vnode_uaf.log` (copied back to `amskiy/out/kread.log`) and
`Documents/kread_vnode_last.txt`; `run.sh ios` collects any new `panic-*.ips`.

---

## 6. Verification

SDK syntax check (iPhoneOS 27.2 SDK, ARC), re-run for v2:

```sh
xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc -Wall -Wextra \
  -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" amskiy/poc_vnode_uaf.m
```

Result: exit 0, no diagnostics (also clean with `-arch arm64`). A macOS link smoke test
(`xcrun --sdk macosx clang -fobjc-arc -framework Foundation amskiy/poc_vnode_uaf.m -o /tmp/poc`)
also builds; the race itself is iOS-only and was not run here.

Device results so far: v1 on 27.0, 120 s, ~804k receipts, 0 anomalies; v2 on 27.0, 240 s,
673k receipts, SIGKILLed with no panic and no summary; v3 is the tuned build (not run on device
yet) whose periodic `OVERLAP` / `LEAKED SUSPEND` receipts are meant to survive that.

---

## 7. Reproduce the static receipts

```sh
K=<workdir>/vnode_uaf
zword find-string $K/k273/com.apple.kernel "vnode_link_lock" --store $K/store
zword diff $K/k272/com.apple.kernel $K/k273/com.apple.kernel --store $K/store \
      --view pair --function 0xfffffff00ae49c2c --side new
zword instructions-at f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f \
      0xfffffff00ae49c2c --store $K/store --count 48
zword instructions-at 570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49 \
      0xfffffff00ae0549c --store $K/store --count 40
```

## 8. What would promote this to PROVEN

1. Run the v2 PoC on the 27.0 device; a panic whose last receipt is an `unlink`/`rename`/`swap`
   during an `rmdir` suspend, or a `LEAKED SUSPEND` receipt, moves the race to CONFIRMED.
2. Repeat on a 27.3 build (or a 27.3 device) with the same PoC: no panic and no STALL is the
   fix-side control.
3. Capture the panic's faulting PC and register dump: if the fault address lands in the vnode
   zone (or the panic names `vnode_*`), the UAF object is identified; then a spray plan can be
   attached.
