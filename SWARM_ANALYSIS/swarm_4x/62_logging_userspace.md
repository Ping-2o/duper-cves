# 62 - Logging (CVE-2026-132508, Stefan Esser/Calif): userspace pass

> AI-generated security research (authorized, owner's hardware, coordinated disclosure).
> Subagent 2 of 3. Static only (no device, no kext loading, no sudo).
> Inputs: dyld shared caches on the <firmware-drive> drive for all three builds -
> 27.0 RC `24A435__iPhone17,5`, 27.2 RC `24B115__iPhone17,5`, 27.3 `273_dsc/24C65__iPhone17,5`.
> Companion kernel pass: `59_logging_cve.md` (read, not modified).

Advisory class as handed down: *race condition, improved state handling; unexpected
system termination or **read kernel memory***. No Apple credit text is available
locally, so nothing below is assigned to the CVE by shape alone (NUANCES §7).

## 1. Verdict up front

| Question | Answer | Confidence |
|---|---|---|
| Are the logging userspace libraries obtainable for 27.0/27.2/27.3? | **Yes** - all three dyld caches are on the <firmware-drive> drive. | HIGH |
| Do `libsystem_trace` / `OSLog` change in the 27.2 -> 27.3 window? | **No.** Zero changed functions after normalizing relocated addresses; code is semantically identical, only the version string differs. | HIGH |
| Does `LoggingSupport` change in 27.2 -> 27.3? | **Yes - exactly 3 functions**, all in the uuidpath header/path cache: `_uuidpath_map_header_fd`, `_uuidpath_resolve_fd`, `__resolve_uuid_slow_single`. | HIGH |
| Does that change look like a race/state fix? | **Partly.** It is a cached-fd / cached-flag state fix (fd `0` treated as "unset" -> `-1` -> absolute path; a stale header-pointer dereference removed). It is the only Logging change in the window. | MEDIUM |
| Does it demonstrate "read kernel memory"? | **No.** The OOB path is real but the kernel-memory adjacency is inference, not proof. | LOW |
| Is the actual reader (`logd`) available? | **No.** No executable exists in any dyld cache; `logd` lives in the System cryptex, which is AEA-encrypted and cannot be opened offline. | HIGH (wall) |
| Grade | **UNMAPPED**, strongest named candidate = the 27.3 uuidpath cache fix. | - |

## 2. Inventory and versions

Every logging image belongs to Apple project **libtrace**. Versions per build
(`ipsw dyld info <dsc> --dylibs`):

| Image | 27.0 (24A435) | 27.2 (24B115) | 27.3 (24C65) | 27.2->27.3 |
|---|---|---|---|---|
| `/usr/lib/system/libsystem_trace.dylib` | 1966.2.1.0.0 | 1966.40.15.0.2 | 1966.60.8.0.0 | version only, **code identical** |
| `/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport` | 1966.2.1.0.0 | 1966.40.15.0.2 | 1966.60.8.0.0 | **3 functions** |
| `/System/Library/Frameworks/OSLog.framework/OSLog` | 1966.2.1.0.0 | 1966.40.15.0.2 | 1966.60.8.0.0 | version only, **code identical** |
| `/usr/lib/swift/libswiftOSLog.dylib` | 10.0.0.0.0 | 10.0.0.0.0 | 10.0.0.0.0 | unchanged |
| `/System/Library/PrivateFrameworks/ktrace.framework/ktrace` | 706.0.2.0.0 | 706.40.6.0.0 | 706.40.6.0.0 | unchanged |
| `/usr/lib/libktrace.dylib` | 706.0.2.0.0 | 706.40.6.0.0 | 706.40.6.0.0 | unchanged |
| `/System/Library/PrivateFrameworks/StreamingAppleTrace.framework/StreamingAppleTrace` | 113.0.0.0.0 | 122.0.0.0.1 | 125.60.2.0.0 | Swift runtime churn |
| `/usr/lib/libhwtrace.dylib` | 328.2.1.0.0 | 328.40.36.0.0 | 328.60.4.0.0 | unchanged 27.2->27.3 |
| `/usr/lib/log/liblog_location.dylib` | 3185.0.6.0.3 | 3186.0.22.0.0 | 3188.0.11.0.2 | 1 formatter method |
| `/usr/lib/log/liblog_signpost.dylib` | 203.0.0.0.0 | 205.0.0.0.0 | 206.0.0.0.0 | no function change |

The daemons (`logd`, `oslogd`, `osanalyticsd`) are **not** in any dyld cache - a dyld
cache holds only shared libraries and frameworks (verified: 5495 images in 27.3, zero of
them under `/usr/libexec`, `/sbin` or `/bin`). They live in the root filesystem / System
cryptex; see §9.

`os_activity` is implemented inside `libsystem_trace` (`OS_os_activity`, `_os_activity_*`),
which is provably unchanged in the 27.3 window, so no separate libdispatch pass is needed
for it.

## 3. Method

1. `ipsw dyld extract <dsc> <library> -o <dir>` for each image on each build (27.0, 27.2, 27.3).
2. `otool -tvV` per image; parse into per-function instruction lists.
3. Per-function diff with a `difflib` LCS on normalized instructions. Normalization replaces
   only hex literals of **6+ digits** (relocated addresses / cache bases) with a token; short
   immediates (`#0x2`, bit numbers, field offsets) are **kept and compared**. So "identical"
   means same mnemonics, same register operands, same short constants, same sequence.
4. Every function reported changed was re-read with `zword` (decompile) on all three builds
   and, where needed, at raw instruction level with branch targets resolved to the enclosing
   symbol. (`zword` import root is `<samples>`; the extracted dylibs were
   copied there under `swarm62_logging/` as scratch.)

## 4. The 27.2 -> 27.3 diff (the only Logging-library delta)

### 4.1 `libsystem_trace.dylib` and `OSLog` - no code change

Full-image function LCS on 27.2 vs 27.3 with short immediates preserved:
**0 changed, 0 added, 0 removed functions**. `__cstring` is identical. The md5 difference
between the two files is the embedded `@(#)PROGRAM:trace PROJECT:libtrace-...` version
string only. Conclusion: the oslog write path, `os_log` formatting, `RTLog*` ring buffer,
`os_activity`, `os_state` and `os_trace_relay` code is the **same code** in 27.2 and 27.3.

### 4.2 `LoggingSupport` - uuidpath header/path cache, 3 functions

| Function | 27.2 | 27.3 | Instructions |
|---|---|---|---|
| `_uuidpath_map_header_fd` | `0x1c30be458` | `0x1c42c7458` | 60 -> 68 |
| `_uuidpath_resolve_fd` | `0x1c30c3c98` | `0x1c42cccb8` | 167 -> 167 |
| `__resolve_uuid_slow_single` | `0x1c30cb8dc` | `0x1c42d48fc` | 38 -> 36 |

No other function in `LoggingSupport` changed in the window; the named symbol set is
identical (3738 vs 3742 rows, all differences are the `__block_*`/`.NNNN` local-symbol
suffixes that shift with any recompile), and every re-emitted `__OSLogEventUnpackChunk` /
`_enumerateAndDecompressSubchunk` copy is instruction-for-instruction identical after the
rename (verified: 146/146, 130/130, 24/24 instructions). No new `__cstring` was added to
any of the three libraries in this window - the fix reuses existing error strings.

**What the added instructions do (27.3):**

1. `_uuidpath_map_header_fd`, new branch at `0x1c42c7498`:
   `cmn w20,#0x1` / `b.eq 0x1c42c7518` - i.e. `if (fd == -1)`. The `-1` path calls
   `_uuidpath_map_header(0, uuid, &size)` (absolute-path open) instead of
   `openat(fd, "<xx>/<uuid>", ...)`. In 27.2 a `-1` fd went straight into `openat(-1, ...)`.
2. `__resolve_uuid_slow_single`, 27.3 first instructions:
   `v1 = (ctx->field_180 != 0) ? ctx->field_180 : 0xffffffff` (a `csinv`), i.e. **fd `0` is
   reclassified as "no fd"**. 27.2 passed `field_180` raw, so a context whose cached
   directory fd was `0` performed `openat(0, ...)`.
3. `__resolve_uuid_slow_single`, shared-cache test: 27.2 dereferenced the cached header
   pointer `[field_168]`: `((*(uint16_t*)(v1[0xc] + 2) | 8) & 0xe) == 0xc`, after only a
   NULL check. 27.3 uses a cached 16-bit flag in the context itself:
   `((ctx->field_4a | 8) & 0xe) == 0xc`. The stale-pointer dereference is gone.
4. `_uuidpath_resolve_fd`: the 27.2 hit path captured `size` into a register and only then
   called `_uuidpath_pathcache_add`; 27.3 re-reads the size from the stack slot at the call
   and always runs `_uuidpath_pathcache_add` on the hit path (`cbnz` restructure).

## 5. The 27.0 -> 27.2 deltas (for completeness; not the 27.3 window)

- `libsystem_trace.dylib`: `__os_log_impl_flatten_and_send` (2143 -> 2145 insns) gained one
  `ldrb/tbnz` guard before the `os_log` send call and one call was scheduled earlier; the
  remaining changes are all in the new **metric** family (`_os_metric_create_impl` 78 -> 149,
  `_os_metric_emit_value_impl`, `_os_metric_*_op_impl`, `_os_metric_reset_data`). New
  strings are metric-only, e.g. `BUG IN CLIENT OF LIBTRACE: custom histogram cannot have
  greater than (128 / 2) bins.` No lock/atomic/retry was added to any shared-buffer path.
- `LoggingSupport`: the **libctf** parser was rewritten (dozens of `_ctf_*` functions,
  new validation strings such as `Symbol table uses invalid entry size`, `different
  endian-ness than libctf`, `uses more recent version than libctf`), the metric reader
  changed (`-[OSLogEventProxy metricData]` 287 -> 342), and `__OSLogEventUnpackChunk` /
  `_enumerateAndDecompressSubchunk` were re-emitted under new local suffixes with the
  **same instruction counts** (146 / 130) - i.e. renamed, not changed.
- `OSLog`: no function changed (version string only).
- `liblog_location.dylib` 27.2 -> 27.3: only
  `-[CLLogFormatter JSONObjectWith_CLSensorRecorder_Types__DataType:info:]` (103 -> 116)
  - a formatter feature, no state/race code.

## 6. Race analysis of the uuidpath cache

This is the only place in the logging userspace in which the 27.3 diff touches state that is
shared and cached.

**The cache.** `_uuidpath_headercache_*` and `_uuidpath_pathcache_*` operate on
process-global maps (`headercache_key`, `_uuidpath_pathcache_key`, lazily created under
`dispatch_once`). A header-cache slot is `{mmap_base, size, uuid[16]}` (32-byte stride,
5 slots). `_uuidpath_headercache_lookup` reads the map and the slots with **plain loads -
no lock, no atomic, no retry**; `_uuidpath_headercache_add` overwrites a slot in a 5-entry
ring (index wraps modulo 5 at `0x1c42c7798`) and, when the slot was occupied, **releases the
previous {mapping, size} pair** (`bl 0x1c8161900` at `0x1c42c7760` with `x0 = old mapping`,
`x1 = old size`) before storing the new one. (Any serialization would have to live
inside the imported map helpers; those imports are not resolvable from the extracted image
because dyld-cache extraction drops the bind table - stated as a limit, not assumed.)

**Race 1 - lookup vs add (use-after-release).** Thread A: `lookup(uuid)` returns `{P, n}`.
Thread B: `add(uuid, Q, m)` releases `P`. Thread A then reads `*(uint32_t*)(P+0xc)` and walks
the entry table at `P+0x10` for `count` entries. This is unchanged by 27.3 in the cache
helpers themselves, but 27.3 removes one such dereference from
`__resolve_uuid_slow_single` (item 3 in §4.2) - consistent with "improved state handling",
not a complete fix.

**Race 2 - fd reuse (the part 27.3 actually changes).** The cached directory fd
(`uuidtextdir_fd`, a global; `field_180` in the context) is `0` when unset. `openat(0, ...)`
does not mean "cwd" (`AT_FDCWD` is `-100`); it means **file descriptor 0**. An app that
closes stdin and then opens any directory gets fd 0, and the uuidtext lookup then resolves
`"<xx>/<uuid-hex>"` inside that directory. 27.3 changes exactly this: fd `0` -> `-1` ->
absolute-path open. That is a real attacker-influenced-input fix: the app can make the
logging library mmap and parse a **file it controls** as a uuidtext header.

**What a racing app could read.** The header is validated only against its own declared
size: `size >= 0x10 && magic == 0x66778899 && version == 2 && count*8 + 0x10 <= size`.
The entry walk then accepts 32-bit `{offset, length}` pairs with a no-wrap check
(`offset+length >= offset`) but bounds the *returned* pointer with `delta <= size`, while the
table base is already `base + count*8 + 0x10 <= base + size`. A crafted header can therefore
return `base + size + delta` (up to ~`base + 2*size`) as the "format string" / "signpost
name" pointer, which the caller then reads as a C string. Combined with race 1 (the mapping
being released and the VA range reused), the walk can read whatever is mapped at that VA.
That is a userspace OOB read with attacker-chosen parameters; whether the adjacent mapping
is kernel-backed shared memory depends on the process - in `logd` (which links
LoggingSupport and maps the kernel oslog buffer) it plausibly could be, but that is
**inference, not a receipt**, and `logd` is unattainable (§9).

## 7. Reachability

- **App-reachable writers:** `os_log`, `os_signpost`, `kdebug_trace` (public), and the
  `log_data` syscall underneath them.
- **App-reachable readers:** `OSLog.framework` is public; `OSLogStore` /
  `OSLogCurrentProcessEnumerator` let an app enumerate its own process's logs, which is the
  path that enters `LoggingSupport`'s archive/uuidpath reader. Reading other processes'
  logs is gated by `logd` and entitlements.
- **The racer the app can be:** it can create the fd-0 condition (close stdin, open a
  directory), run concurrent log-store enumerations, and produce log volume. It does not
  need any privilege for the uuidpath path when reading its own logs.
- **Not app-reachable:** `RTBuddy` OSLog/kdebug endpoints (`/dev/oslog`), `logd`'s kernel
  buffer, `AppleProcessorTraceUserClient` (entitlement unverified).

## 8. Grade

| Candidate | Evidence | Grade |
|---|---|---|
| 27.3 `LoggingSupport` uuidpath fd/flag state fix | Only Logging change in the 27.3 window; matches "race ... improved state handling" in shape; removes a cached-pointer dereference; fd `0` -> `-1` kills app-controlled path resolution | **SHAPE-MEDIUM**, CVE assignment unproven |
| 27.2 lictf rewrite / chunk unpacking | Large parser rewrite with new validation; not race-shaped | SHAPE-WEAK |
| 27.2 `__os_log_impl_flatten_and_send` guard | One flag check added; no shared state | NEGATIVE |
| XNU oslog core | Semantically unchanged 27.0->27.3 (`59_logging_cve.md`) | NEGATIVE |
| `RTBuddy` OSLog endpoint | 27.3 hardening of firmware ring plumbing, reached via `/dev/oslog` | SHAPE-WEAK, not app-reachable |
| `logd` / `oslogd` daemons | Not obtainable | **UNCHECKED (wall)** |

**Overall: UNMAPPED.** The one real state-handling change in the 27.3 Logging userspace is
the uuidpath cache fix; it is a defensible race-shaped candidate but the "read kernel
memory" half is not demonstrated with a receipt.

## 9. The wall, precisely

- The daemon that actually reads the kernel oslog buffer - `logd` (and `oslogd`) - is an
  executable, and **no executable exists in any dyld shared cache** (27.3: 5495 images, all
  libraries/frameworks). It lives in the root filesystem.
- The 27.0 root filesystem extraction available locally (`rootfs_24A435_full`) contains only
  the base/App parts (its `usr/libexec` has 12 Safari-related entries and no `logd`); the
  System volume is the 8.1 GB AEA-encrypted cryptex `043-69214-654.dmg.aea` (identified by
  size as the System cryptex among the restore DMGs).
  AEA decryption keys come from Apple's TSS during restore; **there is no network in this
  environment** (`SEARXNG` fetch failed), and the key is not in the BuildManifest. So
  `logd` cannot be extracted for 27.0, let alone 27.3, and the 27.3 root filesystem is not
  extracted at all.
- Without `logd` we cannot see the reader side of the kernel-log shared buffer, which is
  where a "race condition -> read kernel memory" would most literally live.
- No Apple advisory text/credit listing is available offline to assign the CVE to a binary.

**What would close it:** (a) an AEA key or an already-extracted 27.3 root filesystem so
`logd` can be diffed 27.0 vs 27.3; (b) the Apple security-note text naming the component;
(c) a device-side probe racing `os_log`/log-store reads against fd manipulation and
watching for a crash or a log-content anomaly (out of scope for this static pass).
