# 19_n1_ace / N1_CANARY

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's Mac; coordinated disclosure. Every claim cites a
> checkable artifact (image, address, instruction, pseudocode line, crash report, lldb frame).
> Re-verify before trusting any of it. PoC runs are crash oracles only: no payload, no kread/kwrite,
> child process, no attach to a system process, no kernel call.

Question this document answers:

> In N1 (`-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:
> milTextData:]`'s unbounded `memmove`s), is the stack canary a **hard barrier** for ACE (a leak
> is required), or is it **bypassable**? Where exactly is it, is it ever leaked, and how far can
> the overflow go without touching it?

Short answer: **hard barrier for control flow.** The canary sits at `D-0x70` (`D` = entry SP),
8 bytes above the end of the 0x7f0 struct, and is read exactly twice in the whole function: one
store at entry, one compare at the epilogue. It is never logged, copied, or returned, and no
saved register or live pointer sits between the struct and it. An overflow can corrupt the
entire kernel-visible `0x7f8` input message (which ends at `D-0x78`) **without touching the
canary**; reaching any saved register or the PAC-signed return address requires overwriting the
canary first, and the only way past the check is knowing all 8 canary bytes.

Companion in this folder: `N1_OBJECT_POINTERS.md` (does any post-copy use consume a corrupted
pointer) and `N1_ALL_SITES.md`. This document does not repeat their field audit; it covers the
canary specifically.

---

## 1. Artifacts

| item | value |
|---|---|
| host | macOS 27.0, build `26A5368g`, arm64 (the owner's Mac) |
| macOS image | AppleNeuralEngine **382.9.0.0.0**, macOS dyld shared cache: `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e` (+ subcaches) |
| macOS function | `0x1a26b43f4`, extent `[0x1a26b43f4, 0x1a26b4a30)` |
| zword view | `zword dyld-cache <macos-cache> select --image AppleNeuralEngine` → binary_id `11299e888ecae879a8feae3cbc436ea40600228ed0e5e4de1ac0766117f0c495` (image index 454) |
| iOS 27.2 image | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` (on the external drive) |
| iOS 27.2 function | `0x1bdaa8418` (AppleNeuralEngine, same image name) |
| tool | zword 0.2.2 (`decompile`, `instructions-at`, `dyld-cache resolve`, `read-native-bytes`) |
| dynamic oracle | `<workdir>/n1_canary`, built from `<repo>/amskiy/poc_ane_paths.m` copied to `<workdir>/poc_canary.m` and given `-field/-len` single-shot switches (the repo file is unchanged). Run `-B -raw` in a child process. |

The macOS 27.0 build is used for instruction-level receipts because it is the same code as iOS
27.0/27.2 (`18_ane_113923/USERSPACE_BEYOND_ZIN.md` §9.3, §11.5) and because the framework can be
disassembled on the owner's machine. The iOS 27.2 build is checked directly for the canary
structure (§2.2).

---

## 2. Frame geometry and canary receipts

### 2.1 macOS 27.0 (instruction level)

Prologue at `0x1a26b43f4`:

```
0x1a26b43f8  stp x28, x27, [sp, #-0x60]!
...
0x1a26b440c  stp x29, x30, [sp, #0x50]     ; x29 at D-0x10, x30 (LR) at D-0x8
0x1a26b4410  add x29, sp, #0x50            ; x29 = D-0x10
0x1a26b4414  sub sp, sp, #0x870            ; frame base S = D-0x8d0
```

Canary:

```
0x1a26b4434  adrp x8, ...                  ; &g_1e023cc88 (the guard)
0x1a26b4438  ldr  x8, [x8, #0xc88]
0x1a26b443c  ldr  x8, [x8]
0x1a26b4440  stur x8, [x29, #-0x60]        ; canary -> D-0x70   (ONE store)
```

Epilogue (`__stack_chk_fail` path):

```
0x1a26b48e8  ldur x8, [x29, #-0x60]        ; canary from D-0x70 (ONE load)
0x1a26b48ec  adrp x9, ...
0x1a26b48f0  ldr  x9, [x9, #0xc88]
0x1a26b48f4  ldr  x9, [x9]
0x1a26b48f8  cmp  x9, x8
0x1a26b48fc  b.ne 0x1a26b4924
0x1a26b4900  ... mov x0, x26; add sp, sp, #0x870; ldp x29, x30, ...
0x1a26b4920  retab                         ; authenticated return
0x1a26b4924  bl   0x1a8119100             ; libsystem_c.dylib!___stack_chk_fail (noreturn)
...
0x1a26b4a2c  bl   0x1a81190d0             ; libunwind.dylib!__Unwind_Resume (exception tail)
0x1a26b4a30  pacibsp                       ; NEXT function starts here
```

The decompiler prints past `0x1a26b4a30` because the exception tail ends in the noreturn
`__Unwind_Resume` and the next function follows it; the second canary at `sp-0x918` belongs to
that next function, not to N1. (Same conclusion as `N1_OBJECT_POINTERS.md` §2.1.)

Resolved stubs on the macOS cache (`zword dyld-cache … resolve --address`):

| stub | target |
|---|---|
| `0x1a8119100` | `libsystem_c.dylib!___stack_chk_fail` |
| `0x1a81190d0` | `libunwind.dylib!__Unwind_Resume` |
| `0x1a81191a0` | `libsystem_platform.dylib!___bzero` |
| `0x1a81193b0` | `libsystem_platform.dylib!__platform_memmove` |
| `0x1a811c710` | `libsystem_platform.dylib!__platform_strlen` |
| `0x1a8120c90` | `IOKit!_IOConnectCallMethod` |
| `0x1a8119600` | `libsystem_trace.dylib!_os_log_type_enabled` |

Frame map (`D` = SP at function entry):

| region | address | size |
|---|---|---|
| out2 (u32) | `D-0x87c` | 4 |
| out1 (u64) | `D-0x878` | 8 |
| ANE input message base | `D-0x870` | 8 (network ptr, then zeroed before the send) |
| **0x7f0 struct** (bzero `0x1a26b4540`) | `D-0x868 … D-0x78` | 0x7f0 |
| pad | `D-0x78 … D-0x70` | 8 |
| **stack canary** | `D-0x70 … D-0x68` | 8 |
| unused gap | `D-0x68 … D-0x60` | 8 |
| saved x28,x27 | `D-0x60 … D-0x50` | 16 |
| saved x26,x25 | `D-0x50 … D-0x40` | 16 |
| saved x24,x23 | `D-0x40 … D-0x30` | 16 |
| saved x22,x21 | `D-0x30 … D-0x20` | 16 |
| saved x20,x19 | `D-0x20 … D-0x10` | 16 |
| saved x29 (FP) | `D-0x10` | 8 |
| saved x30 (LR) | `D-0x8` | 8 |

The send at `0x1a26b477c` (`mov w1,#0x11` `mov x2,#0` `mov w3,#0` `add x4,sp,#0x60`
`mov w5,#0x7f8` `add x6,sp,#0x58` `add x7,sp,#0x54`) passes the input `[D-0x870, D-0x78)`:
the canary is **outside** the kernel-visible message by 8 bytes.

### 2.2 iOS 27.2 (pseudocode, same structure)

`zword decompile <firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e 0x1bdaa8418 --image
AppleNeuralEngine`:

| line | content |
|---|---|
| 6 | `*(uint64_t*)(sp - 0x70) = *(uint64_t*)(g_1e0186220);` (canary store) |
| 25 | `sub_1c0113230(sp - 0x868, 0x7f0)` (`___bzero`) |
| 39, 42, 45 | `__platform_memmove(sp-0x868 / sp-0x840 / sp-0x818, s, __platform_strlen(s))` |
| 111 | `IOConnectCallMethod(v35, 0x11, 0, 0, sp - 0x870, 0x7f8, sp - 0x878, sp - 0x87c)` |
| 157 | `if (*(uint64_t*)(g_1e0186220) == *(uint64_t*)(sp - 0x70)) return v20;` |

`sp - 0x70` appears exactly twice in the 331-line decompilation: the store and the compare. The
same two occurrences are the only ones in the macOS 27.0 decompilation.

---

## 3. Is the canary ever copied, logged, or returned? (leak analysis)

**No.** Receipts:

1. **Only two accesses** in the function (§2.1/§2.2): one `stur` at entry, one `ldur` + `cmp` at
   the epilogue. There is no third reference in either build.
2. **Not in the kernel message.** The send input is `[D-0x870, D-0x78)` (§2.1); the canary is at
   `D-0x70`. The two out buffers (`D-0x878`, `D-0x87c`) are below the struct and cannot be reached
   by an upward overflow.
3. **Not in any log path.** The format strings of N1's cold helpers, resolved from the image:

   | cold fn | message |
   |---|---|
   | `.cold.1` `0x1a26d7924` | `%s: FAILED copying files` with the selector name as `%s` (strings `0x1a26e60f9`, `0x1a26ec19f`) - no struct field |
   | `.cold.2` `0x1a26d7974` | `%@: ANEVirtualClient validateNetworkCreate failed to call IOConnectCallMethod with kernResult : 0x%x` |
   | `.cold.3` `0x1a26d79bc` | `%@: ANEVirtualClient validateNetworkCreate failed to create outValidationDictIOSurfaceRef` |
   | `.cold.4` `0x1a26d79fc` | `%@: milTextData is nil! negotiated interface version 0x%x expects a valid milTextData object` (string at `0x1a26e609c`) |

   `.cold.2`/`.cold.3` receive `D-0x890` (an out buffer **below** the struct), not a struct field;
   `.cold.4` is the only path handed `D-0x870`, it runs **before** the copies, and it formats only
   `%@`/`%x`. Nothing formats the canary or memory above the struct.
4. **Not returned.** The return value is `v14`/`v20` from the method body (nil in our runs); the
   canary is only compared.
5. **Runtime check.** The guard is per-process random (three reads at the function-field copy,
   `[x29-0x60]` in a child under lldb): `0x538394169e94003f`, `0x8e6127595280008b`,
   `0x9a9eff91ddd500cf`. Full 64-bit values, no fixed NUL byte - it is a real secret, not a
   terminator-style canary.

Consequence: N1 alone gives no canary leak. (The 0x7f8 message is sent before the canary check,
so the kernel-visible corruption needs no bypass at all.)

---

## 4. How far can the overflow go without touching the canary?

Each copy starts at a fixed destination; the written length is `strlen(UTF8String)` (no NUL is
copied). Lengths are in bytes of NUL-free UTF-8.

| field | dst | to struct end (`D-0x78`) | to canary (`D-0x70`) |
|---|---|---|---|
| uuid | `D-0x868` | `0x7f0` | `0x7f8` |
| function | `D-0x840` | `0x7c8` | `0x7d0` |
| scratchPadPath | `D-0x818` | `0x7a0` | `0x7a8` |
| directoryPath | (not copied) | - | - |

Max safe lengths per field:

- **Corrupt the whole struct, stay inside it:** uuid `0x7f0`, function `0x7c8`, scratch `0x7a0`.
- **Corrupt the send message through the pad, do not touch the canary:** uuid `0x7f8`,
  function `0x7d0`, scratch `0x7a8`.

With several long fields the maximum reach is `max_i(dst_i + L_i)`, so each field must satisfy its
own limit independently. The 27.3 fix caps at `0x28/0x28/0xff` (`copyBoundedCString` =
`strlcpy`), far below every boundary: the fixed build refuses long before it can reach the struct
end.

---

## 5. What lies between the struct and the canary?

Only 8 bytes of padding (`D-0x78 … D-0x70`). Nothing is stored there and nothing reads it (the
only accesses in the frame are the struct writes, the canary store/compare, and the saved-register
slots).

Above the canary (only reachable after overwriting it): the saved callee-saved registers
x19…x28 at `D-0x60…D-0x10`, saved x29 at `D-0x10`, and the PAC-signed LR at `D-0x8`. They are
written only in the prologue and read only by the epilogue, **after** the canary compare; the
function body uses the live registers, never these stack copies. So a controlled overwrite past
the canary cannot influence anything before the check - it can only smash the state that the
`__stack_chk_fail` abort prevents from being restored. The return is `retab` (PAC-authenticated)
as well.

Two other writers touch the same struct region after the copies (the fill loop of
`N1_OBJECT_POINTERS.md` §4.1: `+0x1e0`, `+0x154`, `+0x2e0`, bounded by a count re-stored at
`+0x7e0`): they overwrite parts of the overflow but are driven by a network-dictionary count, not
by the strings, and are a pre-existing path, not a canary bypass.

---

## 6. Runtime tests on the Mac (child processes)

Built and run entirely locally; each length is a fresh child process of the oracle binary, 20 s
alarm in the source, no debugger attached to any system process.

```bash
W=<workdir>
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML \
    $W/poc_canary.m -o $W/n1_canary
$W/n1_canary -B -raw -field fn -len 0x7d0   # survives (exit 0)
$W/n1_canary -B -raw -field fn -len 0x7d1   # SIGABRT (exit 134)
```

`-field` accepts `fn | uuid | scratch | dir`; `-len` is the byte length of a `"abc/"`-repeated
NUL-free UTF-8 string for that one field, the others short.

### 6.1 Binary-searched abort boundary

`<workdir>/boundary.sh <field>`: binary search for the last surviving length.

| field | last survivor | first abort | predicted canary distance |
|---|---|---|---|
| function | `0x7d0` | `0x7d1` | `0x7d0` |
| uuid | `0x7f8` | `0x7f9` | `0x7f8` |
| scratchPadPath | `0x7a8` | `0x7a9` | `0x7a8` |
| directoryPath | no abort to `0x2000` | - | (not copied) |

Exact match with §4: the measured boundary **is** the canary offset.

### 6.2 Determinism and the 1-byte escape

- function `0x7d0`: survived `50/50`; function `0x7d1`: SIGABRT `50/50`; uuid and scratch behave
  the same (`0x7f8/0x7f9`, `0x7a8/0x7a9`, 3 runs each).
- One `scratch 0x7a9` run survived (`rc=0`) in the first batch and `0/60` in a rerun. This is the
  expected 1/256 event: the byte written over the first canary byte is `'a'` (0x61), and a
  survivor needs the random canary byte to be 0x61. The canary is 8 random bytes, so a full
  overwrite matches with probability ~2^-64; a partial overwrite is only as likely as the
  surviving prefix.
- At the exact boundary (+1 byte) the process aborts *unless* the overwritten byte matches; the
  boundary is therefore probabilistic only by that 1/256, and a single run is not proof - the
  binary search plus repeats is.

### 6.3 Crash classes at larger lengths (function field)

| length | result | where |
|---|---|---|
| `0x7d1` - `0x1000` | SIGABRT (134) | `__stack_chk_fail` |
| `0x1800`, `0x2000` | SIGSEGV (139) | `__findenv_locked` (see below) |
| `0x4000`, `0x10000`, `0x100000` | SIGBUS (138) | `_platform_memmove` writing at the top-of-stack boundary |

Fresh crash reports and lldb receipts:

- SIGABRT: `.ips` frames `__pthread_kill ← pthread_kill ← __abort ← __stack_chk_fail ←
  -[_ANEVirtualClient validateNetworkCreate:…] (symbolLocation 1332) ← call_validate` (same
  report shape on every abort; e.g. pid 96893).
- SIGSEGV at length `0x2000`: lldb stops in `__findenv_locked + 88` (`ldrb w16, [x9], #1`),
  `x9 = 0x2f6362612f636261` (= little-endian `"abc/abc/"`, the overflow bytes), `x15 =
  "NSSwiftURL2"`, backtrace `getenv ← Foundation _foundation_swift_url_v2_enabled ←
  _NSFileManagerBridge.contentsOfDirectory(atPath:) ← copyFilesInDirectoryToIOSurfaces ←
  validateNetworkCreate`. `environ = 0x16fdfe7d0` while `sp = 0x16fdfcd60`: the 0x2000-byte write
  reached the initial environment pointer vector at the top of the main-thread stack and replaced
  an entry with the overflow bytes; getenv then dereferenced it. This is a pre-canary use of
  corrupted **process** state, not of the function's saved state, and it does not help bypass the
  canary.
- SIGBUS at length `0x4000`: `_platform_memmove + 88` (`stnp q0, q1, [x3]`) faults at
  `0x16fe00000` (top-of-stack boundary; `sp = 0x16fdfd180`, `environ = 0x16fdfe7d8`). The write
  itself leaves the stack; no pointer is involved.

So the SIGSEGV/SIGBUS classes are side effects of writing past the stack top, not evidence of a
pre-canary control-flow use. No length produced a control-flow hijack: every run either survived
or died in `__stack_chk_fail`, the memmove, or the corrupted environment vector.

---

## 7. Verdict

| claim | grade |
|---|---|
| canary at `D-0x70`, one store + one compare, never logged/copied/returned | **PROVEN** (instruction level, macOS 27.0; pseudocode, iOS 27.2) |
| no saved register or live pointer between struct end (`D-0x78`) and canary | **PROVEN** (frame layout, §2.1) |
| the whole `0x7f8` kernel input message (struct + pad) is corruptible without touching the canary | **PROVEN** (arithmetic §4 + measured boundaries §6.1) |
| reaching saved x19…x28 / x29 / LR requires overwriting the canary | **PROVEN** (they lie above it and are restored only after the check) |
| the canary is bypassable with N1 alone | **REFUTED** - no leak exists in this function; needs ~2^-64 guess or an independent leak/second primitive |
| huge lengths corrupt the environment vector / stack top before the check | **PROVEN** (lldb, §6.3) - a crash, not a bypass |

**ACE verdict:** the canary is a hard barrier for userspace control flow in N1. The realistic
impact of N1 stays the corruption of the ANE input message (which is sent before the check) or a
crash; converting it into ACE needs a canary leak from elsewhere in the process (the framework in
a privileged daemon context of `18_ane_113923/USERSPACE_BEYOND_ZIN.md` §11.6) or a second write
primitive. The overflow bytes are NUL-free UTF-8, which additionally makes forging the canary or
a pointer in the overflowed data impractical even with a partial leak.

---

## 8. Reproduction

```bash
W=<workdir>; R=<repo>
cp $R/amskiy/poc_ane_paths.m $W/poc_canary.m      # add -field/-len single-shot switches
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML \
    $W/poc_canary.m -o $W/n1_canary
for F in fn uuid scratch dir; do $W/boundary.sh $F; done

# static:
zword dyld-cache <macos-cache> select --image AppleNeuralEngine --store $W/.zword
zword decompile <binary-id> 0x1a26b43f4 --text --store $W/.zword
zword instructions-at <binary-id> 0x1a26b4434 --count 8 --store $W/.zword   # canary store
zword instructions-at <binary-id> 0x1a26b48e8 --count 8 --store $W/.zword   # canary compare
zword decompile <firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e 0x1bdaa8418 \
    --image AppleNeuralEngine --text --store $W/.zword
```

The dynamic boundary needs no debugger; the signal classes were confirmed with `lldb -b` on the
oracle binary only (`<workdir>/lldb_canary*.txt`).
