# 59 - Logging (CVE-2026-132508, Stefan Esser/Calif): kernelcache fix-diff

> AI-generated security research (authorized, owner's hardware, coordinated disclosure).
> Subagent 3 of 4. Static-only work (no device). Inputs: 27.0 RC kernelcache 24A435
> (iPhone17,5) vs 27.3 kernelcache 24C65 (iPhone17,5), via zword.
> Cross-window checks used 27.2 (24B115, `kernelcache.release.v59.decompressed`).

## 1. Verdict up front

| Question | Answer | Confidence |
|---|---|---|
| Is the fix inside the kernelcache? | **Not localized.** Every XNU logging entry point I can name is semantically unchanged 27.0 -> 27.3. | MEDIUM-HIGH (named functions, see §4) |
| What kind of read would the CVE be? | If it is the oslog shared ring: a **structured kernel-log-content read** (kernel pointers/strings in log entries), i.e. an info leak, not arbitrary KRW. | LOW-MEDIUM (inference) |
| Can an app reach kernel logging? | Yes for **writing** (`log_data` syscall, `os_log`, `kdebug_trace`); **reading** kernel log buffers is gated (logd / entitlements). | MEDIUM |
| Grade | **UNMAPPED** (kernelcache side). Remaining candidate: userspace `libsystem_trace` / `LoggingSupport` (27.3 dyld cache absent from the data set). | - |

Attribution discipline (NUANCES §7): a same-window change is *consistent with* the fix, not
proof of membership. No Apple credit text was available locally, so nothing below is claimed
as the CVE's code by shape alone.

## 2. Where "Logging" lives in the kernel collection

`ipsw kernel kexts` on both builds: 318 kexts + kernel. Only three images are log-named:

| Image | 27.0 | 27.3 | Version |
|---|---|---|---|
| `com.apple.kernel` (XNU: oslog, os_log, kdebug, msgbuf) | ordinal 0, `0xfffffff00700c000` | ordinal 0, `0xfffffff00700c000` | Darwin 27.0 -> 27.3 |
| `com.apple.driver.AppleEventLogHandler` | ordinal 67 | ordinal 67 | 1 (unchanged) |
| `com.apple.driver.AppleProcessorTrace` | ordinal 125 | ordinal 125 | 1.0.0 (unchanged) |

Firmware-log plumbing lives in `com.apple.driver.RTBuddy` (`RTBuddyOSLogEndpoint`,
`RTBuddyKdebugEndpoint`, 1.0.0 both builds).

## 3. Method

- Both kernelcaches are already imported as Mach-O filesets in the zword store
  (27.0 `81809bdf...`: 300 members; 27.3 `1fa9ea4c...`: 300 members; member lists identical).
- Locate functions by their `__func__`/assert/panic string references
  (`find_string`), then pair each 27.0 function with its 27.3 counterpart and compare
  zword pseudocode after normalizing only relocated addresses and generated names
  (`sub_*`, `g_*`, `s_*_N`), keeping immediates, field offsets, branch structure and
  call counts intact. A line-level LCS reports every hunk.
- Every pair below was decompiled on **both** sides; "identical" = zero hunks after that
  normalization.

## 4. Receipts: logging surfaces checked

| Surface | 27.0 function | 27.3 function | Result |
|---|---|---|---|
| oslog init/register (`com.apple.xnu.oslog`) | `0xfffffff00abb2374` | `0xfffffff00ac36d6c` | 5262 -> 5262 chars, **0 semantic hunks** |
| oslog stream state (spin on lock `0xc882750a0c7add4a`) | `0xfffffff00abb262c` | `0xfffffff00ac37024` | 1477 -> 1477 chars, **0 semantic hunks** |
| oslog wake/commit helper | `0xfffffff00abb28fc` | `0xfffffff00ac372f4` | 782 -> 782 chars, **0 semantic hunks** |
| `os_log_context_encode` (log arg encoding) | `0xfffffff00b2afa54` | `0xfffffff00b345438` | 13336 chars, **0 hunks** |
| **`log_data` syscall** (userspace -> kernel log submission) | `0xfffffff00b14110c` | `0xfffffff00b1d4cc8` | 1463 chars, **0 hunks** |
| `proc_trace_log` syscall | `0xfffffff00b0fcce8` | `0xfffffff00b190528` | 3666 chars, **0 hunks** |
| msgbuf read (`kern.msgbuf` sysctl) | `0xfffffff00b19a8fc` | `0xfffffff00b22eb14` | 4011 chars, **0 hunks** |
| kdebug event copyout | `0xfffffff00b0ac52c` | `0xfffffff00b13fae0` | 599 vs 599 lines, 1 hunk = hash mask `0x2ceb1e3` -> `0xfe9c4176` (relocation-class constant) |
| kdebug aux functions (procfilt/destination/coproc name/callback/threadmap) | 5 pairs | 5 pairs | only relocated globals/hash mask; `must write thread map to VFS` function **byte-identical pseudocode** |
| `AppleEventLogHandler` kext | view `6dc9a943...` (68 fns) | view `70b66c85...` (68 fns) | **identical function-size sequence**, same 8 names |

Read-offs: the kernel logging core - the oslog shared-buffer state machine, the `log_data`
submission syscall and the os_log encoder - is the *same code* on the 27.0 device and in 27.3.
That is a negative receipt, not a claim the CVE does not exist.

## 5. Logging-adjacent deltas that DID change, and why they are not the fix

1. **`AppleProcessorTrace` state machine.** 27.0 has `hibernationSleep`/`hibernationWake`
   (`0xfffffff00941c328`/`0xfffffff00941c46c`, strings `AppleProcessorTrace::setState(%d)`,
   `stopTracingOnClustersGated()`) and 27.3 has `enterSleep`/`enterWake`
   (`0xfffffff009492b54`/`0xfffffff009492cac`, `stopTracingOnClustersGated(ChunkQueueTarget)`).
   This is a genuine "state handling" rework (new pointer-auth'd virtual dispatch, new state
   argument; sleep grew 13824 -> 15182 chars, wake 9066 -> 14266, 35/22 hunks).
   **But the window is wrong:** `24B115` (27.2) already contains `enterSleep`/`enterWake` and
   the new `stopTracingOnClustersGated(ChunkQueueTarget)`, and lacks the old strings
   (`grep -a` counts: 27.0 hibernation*=2/2, enterWake=0; 27.2 hibernation*=0/0,
   enterWake=2; 27.3 same as 27.2 plus oslog metadata). The rework landed in or before 27.2,
   so it is not the 27.3-window fix. (It also has a user client,
   `AppleProcessorTraceUserClient`, whose start/stop/vmethods would need an entitlement
   audit before being called reachable.)
2. **RTBuddy OSLog endpoint** (`com.apple.driver.RTBuddy`): entry handler
   `0xfffffff00a8ae718` -> `0xfffffff00a92f8e8` gained a 6th argument and 49 hunks; the
   "copy oslog slice" path `0xfffffff00a8af0b8` -> `0xfffffff00a930290` grew 6900 -> 7504
   chars and added a pointer-authenticated virtual call. This is firmware-log ring plumbing
   (the `log_entry ... corrupt, dropping buffer` validators). Shape is consistent with
   hardening of a shared ring, but it is 3 releases of RTBuddy churn across all Apple SoCs:
   **SHAPE-WEAK, unattributed**. Reachability is via `/dev/oslog`/logd, not an app.
3. **`oslog_metadata_version` / `site.struct os_log_metadata_entry`** - new strings in 27.3
   only (absent from 27.0 *and* 27.2). They are data (zero code references in the kernel
   view) describing a log-metadata format addition for the reader side, not a state fix.
4. **`[MSRCPU] ... log ring out of bounds (offset=%08X, size=%08X); disabling`** - new in
   27.3, in `com.apple.driver.AppleT8140CLPC` (CPU power controller; no function refs
   indexed). A defensive bounds check on a log ring, but in a non-app-reachable power kext.
   Recorded as a 27.3 hardening receipt, **not** attributed.

## 6. Reachability and impact on the 27.0 device

- **App-reachable logging interfaces (27.0):** `log_data` syscall (os_log submission),
  `os_log*` userspace, `kdebug_trace`/os_signpost writes, `syslog(2)`.
- **Not app-reachable:** RTBuddy OSLog/kdebug endpoints (`/dev/oslog`, root/logd),
  CLPC, `AppleEventLogHandler`; `AppleProcessorTraceUserClient` requires an IOKit match and
  probably an entitlement (unverified statically here).
- **Reading kernel log memory** is the privileged half: kdebug reads and the oslog buffer
  are consumed by logd/privileged tools. An app's realistic role is the *writer/racer*:
  submitting log data or kdebug events to race the reader's state.
- **If** the CVE is in that shared ring, the impact is a structured read of kernel log
  contents (format strings, addresses, task/proc names) - a KASLR/pointer info leak and a
  possible panic, not arbitrary kernel read/write. Treat as an info-leak seed, not KRW.
- On our 27.0 device all of this code is pre-fix by definition (27.0 < 27.3), so if the bug
  is in a shared ring the device is vulnerable; the static evidence simply does not assign
  the CVE to a function.

## 7. Grade and what would close it

**UNMAPPED** on the kernelcache side: the logging core is unchanged, the only 27.3-only
Logging deltas are data (metadata strings) or non-reachable hardening (CLPC), and the one real
state-handling rework (AppleProcessorTrace) predates 27.3.

Next steps that could map it: (a) diff the 27.3 **userspace** dyld cache for
`libsystem_trace`/`LoggingSupport`/`logd` when available (27.2 vs 27.3 restructure of
`_uuidpath_resolve_fd` was already noted by an earlier pass - race-shaped path/header cache);
(b) the 27.3 Apple advisory credits/disclosure from Calif; (c) a device-side probe that races
os_log/kdebug submission against a reader and watches for a panic or a log-content anomaly.
