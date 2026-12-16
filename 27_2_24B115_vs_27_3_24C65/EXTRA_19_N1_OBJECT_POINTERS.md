# 19_n1_ace / N1_OBJECT_POINTERS

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices/Mac; coordinated disclosure. Every claim cites
> a checkable artifact (image, address, instruction, pseudocode line, crash report). Re-verify
> before trusting any of it. PoC runs are crash oracles only: no payload, no kread/kwrite, child
> process, timeout-bounded, no system process touched.

Question this document answers:

> Can the N1 overflow (`validateNetworkCreate`'s unbounded `memmove`s) overwrite a **pointer or
> object reference that `validateNetworkCreate` uses before the canary check** - i.e. is there a
> path to ACE that does not need a canary leak?

Short answer: **No.** The full field audit below finds no userspace load of any struct field as a
pointer/object after the copies, no indirect branch in the function, and every object reference the
function still uses lives **below** the struct, out of reach of an upward overflow. The dynamic
matrix agrees: every crash is past the canary distance (the first tested length beyond it), and
nothing crashes before it.

---

## 1. Artifacts and method

| item | value |
|---|---|
| host | macOS 27.0, build `26A5368g`, arm64 (the owner's Mac) |
| image | AppleNeuralEngine **382.9.0.0.0**, macOS dyld shared cache (`<system-dyld-cache>`) |
| function | `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]` @ **`0x1a26b43f4`**, extent `[0x1a26b43f4, 0x1a26b4a30)` = 0x63c bytes, 651 graph instructions |
| zword view | `zword dyld-cache <system-dyld-cache> select --image AppleNeuralEngine` → binary_id `11299e888ecae879a8feae3cbc436ea40600228ed0e5e4de1ac0766117f0c495` (image index 454) |
| tool | zword 0.2.2 (`decompile`, `callees`, `instructions-at`, `read-native-bytes`, `dyld-cache resolve`) |
| dynamic oracle | `<workdir>/n1_len` (a copy of `amskiy/poc_ane_paths.m` with an `N1_FIELD`/`N1_LEN` single-shot switch; the repo file is unchanged), run as `n1_len -B -raw` in a child, `alarm(20)` |

The function boundary is reported as `runtime_table`/`next_start`; the decompiler output pages one
block past the end (see §2.1), so the disassembly was used to confirm the true end at the
`retab` @ `0x1a26b4920` plus its exception tail.

The 27.3 fix caps (uuid `0x28`, function `0x28`, scratchPadPath `0xff`) are taken from
`18_ane_113923/USERSPACE_BEYOND_ZIN.md` N1 and are used here only to name the field widths; the
offsets are re-derived independently from the 27.0 disassembly.

---

## 2. Frame and struct geometry (27.0 macOS, re-derived)

Entry `sp = D`. Prologue: `stp x28,x27,[sp,#-0x60]!` then `sub sp, sp, #0x870` ⇒ `S = D - 0x8d0`
(the `sp` of the listing after the prologue).

| region | address | in listing | size |
|---|---|---|---|
| ANE input buffer base | `D-0x870` | `[sp,#0x60]` | 8 |
| **0x7f0 struct** | `D-0x868 … D-0x78` | `[sp,#0x68] … [sp,#0x858]` | 0x7f0 |
| pad | `D-0x78 … D-0x70` | `[sp,#0x858] … [sp,#0x860]` | 8 |
| **stack canary** | `D-0x70` | `[sp,#0x860]` (`stur x8,[x29,#-0x60]`) | 8 |
| saved x19…x28 | `D-0x60 … D-0x18` | | 0x48 |
| saved x29/x30 | `D-0x10 / D-0x8` | | 16 |

Receipts: `0x1a26b4414 sub sp,sp,#0x870`; `0x1a26b4440 stur x8,[x29,#-0x60]`;
`0x1a26b4534 add x20,sp,#0x60` + `0x1a26b4538 add x0,x20,#8` (struct base = `S+0x68`);
`0x1a26b4540 bl ___bzero` with `w1=0x7f0`; `0x1a26b4760 add x4,sp,#0x60` + `0x1a26b4778 mov w5,#0x7f8`
(the send); `0x1a26b48e8 ldur x8,[x29,#-0x60]` + `0x1a26b48f8 cmp` + `0x1a26b48fc b.ne` →
`__stack_chk_fail` @ `0x1a8119100`.

The 0x7f8-byte kernel input is `[D-0x870, D-0x78)`: 8 bytes in front of the struct plus the whole
struct. The canary is **outside** the message.

### 2.1 Decompiler boundary trap

The decompilation prints 282 lines, but the function ends at `0x1a26b4a30`. From line 167 on the
evidence addresses are ≥ `0x1a26b4a30`: that code belongs to the **next** function (it has its own
canary at `sp-0x918`, its own `pacibsp` prologue at `0x1a26b4a30`, and its own
`IOConnectCallMethod(…, 0xe, …, 0x28, …)` / `…, 0xf, …` sends). The decompiler followed a
fallthrough edge from the exception tail (`0x1a26b4a2c bl objc_release`). Lines 146-166 are this
function's exception/unwind tail after the `b.ne` to `__stack_chk_fail`; nothing there is reachable
from the overflow path, and the second canary is not part of this function. The prior pass's line
numbers (101/128/144, its numbering) map to:

| prior line | this doc | address |
|---|---|---|
| 101 | send | `0x1a26b477c` |
| 128 | cold.4 call | `0x1a26b44e0` |
| 144 | canary check | `0x1a26b48e8` |

---

## 3. The full 0x7f0 struct layout

`+off` is relative to the struct base `D-0x868`. "before copies" / "after copies" refers to the
three `memmove`s at `0x1a26b45a8` (uuid, dst `+0`), `0x1a26b45d8` (function, dst `+0x28`) and
`0x1a26b4608` (scratchPadPath, dst `+0x50`), all via `libsystem_platform.dylib!__platform_memmove`
(`0x1a81193b0`, resolved on the macOS cache).

| +off | size | type | writer (address) | value | when |
|---|---|---|---|---|---|
| 0x000 | 0x28 | char[0x28] uuid (27.3 cap) | memmove `0x1a26b45a8` | `[uuid UTF8String]`, `strlen` bytes | after |
| 0x000 | 8 | u64 | `stp x8,xzr,[sp]` `0x1a26b4704` | fixed global value (`x8 = **(g_1e01db100)`), **overwrites uuid[0..8)** just before the send | after |
| 0x028 | 0x28 | char[0x28] function (27.3 cap) | memmove `0x1a26b45d8` | `[function UTF8String]` | after |
| 0x050 | 0x100 | char[0x100] scratchPadPath (27.3 cap 0xff) | memmove `0x1a26b4608` | `[scratchPadPath UTF8String]` | after |
| 0x150 | 4 | u32 | `str w0,[sp,#0x1b8]` `0x1a26b473c` | u32 computed at `0x1a26b4738` from the surface object | after |
| 0x154 | 4·n | u32[] `ioSurfaceSizes` | `str w0,[x22,x19,lsl#2]` `0x1a26b4688` | per-entry size | after |
| 0x1d8 | 8 | u64 | `str x8,[sp,#0x240]` `0x1a26b4744` | constant `0xa00000` | after |
| 0x1e0 | 8·n | u64[] `ioSurfaceRefs` | `str x0,[x20,x19,lsl#3]` `0x1a26b466c` | per-entry pointer-sized msgSend result (the source array is released right after) | after |
| 0x2e0 | 0x28·n | record[] `fileNames` | `__platform_strlcpy` @ `0x1a26b46bc` | 0x28-byte C string from a per-entry object | after |
| 0x7e0 | 4 | u32 n (entry count) | `str w0,[sp,#0x848]` `0x1a26b4638` | `[array count]` | after |
| 0x7e4 | 4 | u32 `ioSID` | `_objc_msgSend$createIOSurfaceWithData:length:ioSID:` out-param `x4=&struct+0x7e4` `0x1a26b455c-0x1a26b4568` | IOSurface ID | **before** |
| 0x7e8 | 8 | u64 | `str x0,[sp,#0x850]` `0x1a26b4584` | `strlen(milTextData)` (`0x1a26b4574`), 0 when nil | **before** |
| rest | | zero | `bzero` `0x1a26b4540` | 0 | before |

Outside the struct but inside the message: `D-0x870` (8 bytes) is first the `network` dictionary
pointer (`0x1a26b4544`), then zeroed by the same `stp x8,xzr,[sp]` at `0x1a26b4704` before the send.

The 27.3 caps line up exactly with the observed field boundaries: uuid `+0..0x28`, function
`+0x28..0x50`, scratchPadPath `+0x50..0x150` (cap 0xff + NUL), and the first post-string field is
the u32 at `+0x150` written at `0x1a26b473c`. That independently corroborates the layout.

Two pointer-shaped fields exist in the struct: the array at `+0x1e0` (written after the copies)
and the ioSID/length pair at `+0x7e4/+0x7e8` (written before them). The returned IOSurface object
itself is kept at `D-0x8b8` (`0x1a26b456c`), **below** the struct, and released from there at
`0x1a26b4790` - so the overflow cannot corrupt its lifetime.

---

## 4. Every use after each copy

### 4.1 Copy order and the only post-copy reads

1. uuid copy `0x1a26b45a8` → function copy `0x1a26b45d8` → scratch copy `0x1a26b4608`.
2. `0x1a26b4614-0x1a26b4628`: `copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:`
   (stub resolved via `_objc_msgSend$…`, see §4.3). Arguments are heap objects in `x3/x4/x5`, not
   struct addresses.
3. `0x1a26b4638`: **store** `n` at `+0x7e0` (overwrites anything the overflow left there).
4. `0x1a26b4640-0x1a26b46d4`: the fill loop. It only **writes** `+0x1e0`, `+0x154`, `+0x2e0`
   (and reads its bound `[sp,#0x848]` = `+0x7e0`, which was just re-stored).
5. `0x1a26b4704`: `stp x8,xzr,[sp]` - writes `D-0x870 = 0`, `+0 = global`.
6. `0x1a26b473c/4744`: writes `+0x150`, `+0x1d8`.
7. `0x1a26b477c`: **`IOConnectCallMethod(conn, 0x11, 0, 0, D-0x870, 0x7f8, D-0x878, D-0x87c)`**
   (stub `0x1a8120c90` = `IOKit!_IOConnectCallMethod`). The struct is consumed **as bytes**; it is
   not read field-by-field in userspace.
8. cold paths (§4.2).
9. `0x1a26b48e8`: canary check; `retab` epilogue.

Post-copy loads from the struct region, exhaustively (direct `[sp,#imm]` with `0x68 ≤ imm < 0x858`,
plus register-based accesses after the copies):

| address | instruction | struct field | verdict |
|---|---|---|---|
| `0x1a26b46cc` | `ldr w8,[sp,#0x848]` | `+0x7e0` count | loop bound, **re-initialised at `0x1a26b4638` after the copies** |

That is the only one. There is no `ldr` of `+0x7e8`, `+0x7e4`, `+0x1e0[i]`, `+0x154[i]` or
`+0x2e0[i]` anywhere after the copies, and **no `blr`/`braa`/`blra` in the whole function** (grep of
the decoded listing = 0), so no struct field can be used as a call target.

### 4.2 Logging cold paths

| cold fn | call site | format string (resolved from the image) | struct use |
|---|---|---|---|
| `.cold.1` `0x1a26d7924` | `0x1a26b4808` | `%s: FAILED copying files` with the selector name | none (x0 only) |
| `.cold.2` `0x1a26d7974` | `0x1a26b47d4` | `%@: ANEVirtualClient validateNetworkCreate failed to call IOConnectCallMethod with kernResult : 0x%x` | none - `x1 = D-0x890` is **below** the struct (an out buffer), not the struct |
| `.cold.3` `0x1a26d79bc` | `0x1a26b485c` | `%@: ANEVirtualClient validateNetworkCreate failed to create outValidationDictIOSurfaceRef` | none - same out buffer |
| `.cold.4` `0x1a26d79fc` | `0x1a26b44e0` | `%@: milTextData is nil! negotiated interface version 0x%x expects a valid milTextData object` | `x1 = D-0x870` is passed, but the format only consumes `%@`/`%x`; and this branch runs **before** the copies |

`.cold.4` is the only cold path handed the struct address, and it is reached only when
`milTextData.UTF8String == NULL` **and** `[self …] >= 0x20401`, i.e. on the early-return branch taken
*instead of* `L_1a26b44ec` (`0x1a26b4480-0x1a26b4498`, `b.lo 0x1a26b44ec`), before the `bzero` and the
three copies. So even the "struct pointer in the logger" case never sees overflow bytes. No cold
path formats a struct field.

### 4.3 What the object references are, and where they live

Resolved stubs (macOS cache):

| call site | target |
|---|---|
| `0x1a26b4540` | `libsystem_platform.dylib!___bzero` |
| `0x1a26b45a8/45d8/4608` | `libsystem_platform.dylib!__platform_memmove` |
| `0x1a26b4568` | `libobjcMsgSend4.dylib!_objc_msgSend$createIOSurfaceWithData:length:ioSID:` |
| `0x1a26b4628` | `libobjcMsgSend4.dylib!_objc_msgSend$copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:` |
| `0x1a26b477c` | `IOKit!_IOConnectCallMethod` |

All object references this function keeps across the copies - the selector at `D-0x8c0`, the
created IOSurface at `D-0x8b8`, and the four `UTF8String` results at `D-0x8b0`, `D-0x8a8`,
`D-0x8a0`, `D-0x898` - are stored **below** `D-0x870` (the network dictionary itself sits at
`D-0x870`, the input base, also below the struct). The overflow starts at `D-0x868` and grows
**upward**; it cannot reach a lower address. They are released at
`0x1a26b4784-0x1a26b478c`, `0x1a26b480c-0x1a26b487c`, `0x1a26b48c8-0x1a26b48e4` from those same
slots.

The only control data above the struct is the canary (`D-0x70`), saved x19…x28 (`D-0x60…D-0x18`)
and the PAC-signed x29/x30 (`D-0x10/D-0x8`). The epilogue uses `retab`, so the return address is
authenticated.

---

## 5. Can the overflow leave attacker bytes at a pointer-valued field at use time?

Yes at the send, no at any userspace use:

- `+0x7e4/+0x7e8` (ioSID / milTextData length) are written **before** the copies and never rewritten.
  A uuid length > `0x7e4`, a function length > `0x7bc`, or a scratch length > `0x794` replaces them
  with NUL-free UTF-8 bytes. They are only forwarded to the kernel as bytes (§4.1 step 7); no
  userspace instruction loads them.
- `+0x7e0` (count) is overwritten by the overflow but re-stored at `0x1a26b4638` before its only
  read.
- `+0x1e0/+0x154/+0x2e0` are overwritten by the overflow and then rewritten by the fill loop for
  `i < n`. If `n == 0` the loop body never runs and overflow bytes survive in those arrays into the
  kernel message - still only bytes in userspace.
- `+0` is overwritten by the fixed global at `0x1a26b4704` right before the send.

Value constraint: the write is an `NSString`'s UTF-8 bytes without the terminating NUL. It can
contain no `0x00`, and only valid UTF-8 lead/continuation bytes. A canonical 64-bit user pointer
has zero high bytes (`0x0000000…`), so it cannot be forged with this write; a nonzero high byte
would be a non-canonical/kernel-range address. This further limits any kernel-side misuse of the
corrupted pointer-shaped fields, and it is why even a canary leak would not trivially forge the
saved x29/x30.

---

## 6. Dynamic test (macOS 27.0, child process, `-B -raw`, alarm 20 s)

`<workdir>/n1_len` is the repo PoC plus an `N1_FIELD`/`N1_LEN` single-shot switch; one field is
long at a time, the string is `abc/` repeated (NUL-free UTF-8). Canary distances: uuid `0x7f8`,
function `0x7d0`, scratch `0x7a8`; struct-end distances: `0x7f0`, `0x7c8`, `0x7a0`.

| field | survives (rc=0) | aborts (rc=134) | first aborting length |
|---|---|---|---|
| function | 0x100, 0x400, 0x7c0, 0x7c8, **0x7cf, 0x7d0** | **0x7d8**, 0x7f0, 0x800 | 0x7d8 |
| uuid | 0x100, 0x400, 0x7e0, 0x7e8, 0x7ef, 0x7f0, **0x7f8** | **0x800** | 0x800 |
| scratchPadPath | 0x100, 0x400, 0x798, 0x7a0, 0x7a7, **0x7a8** | **0x7b0**, 0x7f0 | 0x7b0 |
| directoryPath (not copied) | 0x100, 0x400, 0x7f0, 0x1000 | - | - |

Each crash is a fresh child; the six `.ips` reports (`<workdir>` runs, `~/Library/Logs/DiagnosticReports/n1_len-2026-12-16-1648*.ips`)
all show:

```
EXC_CRASH | Abort trap: 6
__pthread_kill ← pthread_kill ← __abort ← __stack_chk_fail
← -[_ANEVirtualClient validateNetworkCreate:…]+1332 ← call_validate ← …
```

`+1332` is the `b.ne`/`__stack_chk_fail` path. The canary boundary is exactly where §2 puts it:
function `0x7d0` survives and `0x7d8` aborts (canary at `+0x7f8..0x800`), uuid `0x7f8` survives and
`0x800` aborts, scratch `0x7a8` survives and `0x7b0` aborts - all three fields agree on
`canary = struct+0x7f8`.

**No length below the canary produced any crash, different exception, or different PC.** In
particular lengths that overwrite the sid/length pair (`fn 0x7c8-0x7d0`, `uuid 0x7e9-0x7f8`,
`scratch 0x799-0x7a8`) and the whole trailing struct survive and return normally. That is the
dynamic counterpart of §4: a corrupted pointer-valued field is never used.

Limitation (same as the prior pass): with the fabricated dictionary the method takes the
`if ((v11 & 1) == 0)` early-error branch, so `IOConnectCallMethod(0x11)` is not reached
(confirmed earlier by an lldb breakpoint that never fired). The test therefore exercises all the
userspace uses up to the send; the send itself is a byte-array pass, proven statically.

---

## 7. A separate overflow vector in the same struct (not N1)

The fill loop's count `n` comes from `[array count]` (`0x1a26b4630-0x1a26b4638`) and the three
destination arrays have different floor sizes before `+0x7e0`: pointer array
`(0x7e0-0x1e0)/8 = 0xc0`, u32 array `(0x7e0-0x154)/4 = 0x1a3`, record array
`(0x7e0-0x2e0)/0x28 = 0x14` (20). At `i = 32` the 0x28-byte record copy lands at
`+0x7e0..+0x808`, past the canary. So a large `n` is an independent stack smash vector (canary
abort, no pointer use). Whether `n` is attacker-influenced is a separate question; it is recorded
here because the same 0x7f0 struct hosts it.

---

## 8. Verdict

| claim | grade |
|---|---|
| A struct field is loaded and used as a pointer/object/selector/block in userspace after the copies | **REFUTED** (exhaustive §4; only the count is read, and it is re-stored) |
| An object reference used by the function is reachable by the upward overflow | **REFUTED** (all live in `D-0x8c0…D-0x898`, below the struct) |
| The logging cold path formats/calls through the struct | **REFUTED** (`.cold.4` is the only one given the struct pointer, it runs before the copies, and its format uses `%@`/`%x` only) |
| The overflow can corrupt the kernel input message without touching the canary | **PROVEN as code** (send at `0x1a26b477c`, message `[D-0x870, D-0x78)`, canary at `D-0x70`) |
| **ACE without a canary leak via N1** | **NO** - no pre-canary pointer/object use exists; the only consumer is a byte-array syscall |
| ACE with a canary leak | not established either: the epilogue is `retab` (PAC), the overflow is NUL-free UTF-8, and the only controllable saved state is restored after the check |
| 27.3 caps matching the audited field layout | **PROVEN** (`0x28/0x28/0xff` align with `+0/+0x28/+0x50` and the u32 at `+0x150`) |

The prior pass's statement "no struct field is dereferenced as a pointer in userspace" survives the
field-by-field challenge, with the refinement that the struct does carry pointer-shaped fields
(the pointer array at `+0x1e0`, the ioSID/length pair at `+0x7e4/+0x7e8`) which are forwarded to
the kernel as bytes - that is a kernel-input question, not a userspace ACE one.

---

## 9. Reproduction

```bash
# static (macOS 27.0 dyld cache)
zword dyld-cache <system-dyld-cache> select --image AppleNeuralEngine   # binary_id 11299e88…
zword decompile <binary_id> 0x1a26b43f4 --text                          # 282 lines, first 155 are this fn's
zword instructions-at <binary_id> 0x1a26b43f4 --count 64 | ...          # page to 0x1a26b4920
zword callees <binary_id> 0x1a26b43f4                                   # the four .cold functions
zword dyld-cache <system-dyld-cache> resolve --address 0x1a80595d0      # createIOSurfaceWithData:length:ioSID:
zword dyld-cache <system-dyld-cache> resolve --address 0x1a80594d0      # copyFilesInDirectoryToIOSurfaces:…
zword dyld-cache <system-dyld-cache> resolve --address 0x1a8120c90      # IOConnectCallMethod

# dynamic (child process only)
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML \
  <workdir>/n1_len.m -o <workdir>/n1_len
N1_FIELD=fn N1_LEN=0x7d0 perl -e 'alarm 20; exec @ARGV' <workdir>/n1_len -B -raw   # survives
N1_FIELD=fn N1_LEN=0x7d8 perl -e 'alarm 20; exec @ARGV' <workdir>/n1_len -B -raw   # __stack_chk_fail
```

`<workdir>` = `/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T/opencode/n1_ace` on this Mac
(`n1_len.m`, `run_matrix.sh`, `mac_dis.txt`, `mac_evidence.json`, `store/`).
