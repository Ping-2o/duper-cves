# 19_n1_ace / N1_FILL_LOOP

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's Mac; coordinated disclosure. Every claim cites a
> checkable artifact (image, address, instruction, pseudocode line, lldb transcript). Re-verify
> before trusting any of it. PoC runs are crash oracles only: no payload, no kread/kwrite, child
> process, timeout-bounded, no system process touched.

Question this document answers:

> `N1_OBJECT_POINTERS.md` §7 notes a second, independent stack-smash vector in the same 0x7f0
> struct: the fill loop's count is unbounded. What count drives it, where does each iteration
> write, what bounds the destination, how far can it go, and is it still there in 27.3?

Short answer: **The loop is unbounded by itself - its bound is a struct field that the loop
itself writes - but the count is the entry count of the arrays filled by
`copyFilesInDirectoryToIOSurfaces:...`, and that helper refuses to process more than 32 entries.**
So `n <= 32` in every build checked (macOS 27.0 dynamic + static, iOS 27.2 and 27.3 static). At
`n = 32` the furthest write ends **exactly at the count field (`+0x7e0`)**, `0x18` bytes short of
the canary on 27.0/27.2 (`+0x7f8`) and `0x10` short on 27.3 (`+0x7f0`). Crossing the canary needs
`n >= 33`, which the helper makes unreachable. 27.3 does **not** fix the loop (it is
instruction-for-instruction the same shape, including the self-referential bound); the same 0x20
cap is what keeps it inside the struct. The count is app-influenced only through the contents of
the directory passed as `directoryPath`, and only up to 32.

---

## 1. Artifacts and method

| item | value |
|---|---|
| host | macOS 27.0, build `26A5368g`, arm64 (the owner's Mac) |
| macOS image | AppleNeuralEngine **382.9.0.0.0**, macOS dyld shared cache (`<system-dyld-cache>`) |
| macOS N1 | `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]` @ `0x1a26b43f4` |
| macOS helper | `-[_ANEVirtualClient copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:]` @ `0x1a26b81dc` |
| iOS 27.2 image | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` (AppleNeuralEngine `f3c647c5…`) |
| iOS 27.2 N1 / helper | `0x1bdaa8418` / `0x1bdaabea0` |
| iOS 27.3 image | `<firmware>/24C65__iPhone17,5/dyld_shared_cache_arm64e` (AppleNeuralEngine `3fd5d43c…`) |
| iOS 27.3 N1 / helper | `0x1be66d350` / `0x1be671074` |
| zword view (macOS) | binary_id `11299e888ecae879a8feae3cbc436ea40600228ed0e5e4de1ac0766117f0c495` |
| tool | zword 0.2.2 (`decompile`, `instructions-at`, `dyld-cache resolve`) |
| dynamic oracle | `<workdir>/n1_fill`, a workdir copy of `<repo>/amskiy/poc_ane_paths.m` lineage (`n1_len.m`) with `N1_DIR` added so the directory under test is selectable; the repo PoC is unchanged. Run `-B -raw`, `alarm(20)` |

The macOS 27.0 build is used for the instruction-level and dynamic receipts because it is the
same code as the iOS builds and because the framework can be run on the owner's machine. The
iOS 27.2/27.3 builds are checked statically for the loop and the helper cap.

`<workdir>` = `/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T/opencode/n1_ace` on this Mac.

---

## 2. The fill loop, instruction level

### 2.1 macOS 27.0 (host oracle) - `<workdir>/mac_dis.txt` lines 144-185

Resolved stubs inside the loop (`zword dyld-cache … resolve`, `<workdir>/resolve_loop.py`):

| site | target |
|---|---|
| `0x1a26b4634` | `_objc_msgSend$count` |
| `0x1a26b465c` / `0x1a26b4694` | `_objc_msgSend$objectAtIndexedSubscript:` |
| `0x1a26b4660` / `0x1a26b4698` | `objc_claimAutoreleasedReturnValue` |
| `0x1a26b4668` | `_objc_msgSend$unsignedLongLongValue` |
| `0x1a26b4680` | `CFArrayGetValueAtIndex` |
| `0x1a26b4684` | `IOSurfaceGetID` |
| `0x1a26b46bc` | `__platform_strlcpy` |

The loop (struct base `D-0x868`, `x20 = D-0x870`):

```
0x1a26b4628  bl  copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:
0x1a26b462c  tbz w0, #0, <error path>          ; helper returns 0 -> loop skipped
0x1a26b4630  mov x0, x24                       ; x24 = ioSurfaceSizes array
0x1a26b4634  bl  [x24 count]
0x1a26b4638  str w0, [sp, #0x848]              ; n -> struct +0x7e0
0x1a26b4644  add x8, sp, #0x60 ; x20 = x8+0x1e8   ; +0x1e0
0x1a26b464c  x22 = x8+0x15c                       ; +0x154
0x1a26b4650  x26 = x8+0x2e8                       ; +0x2e0
loop:
0x1a26b465c  bl  [x24 objectAtIndexedSubscript:i]
0x1a26b4668  bl  unsignedLongLongValue
0x1a26b466c  str x0, [x20, x19, lsl #3]        ; +0x1e0 + 8i
0x1a26b4680  bl  CFArrayGetValueAtIndex(x27, i)
0x1a26b4684  bl  IOSurfaceGetID
0x1a26b4688  str w0, [x22, x19, lsl #2]        ; +0x154 + 4i
0x1a26b46b0  add x8, x19, x19, lsl #2
0x1a26b46b4  add x0, x26, x8, lsl #3           ; +0x2e0 + 0x28i
0x1a26b46bc  bl  __platform_strlcpy(dst, name, 0x28)
0x1a26b46c8  add x19, x19, #1
0x1a26b46cc  ldr w8, [sp, #0x848]              ; RELOAD n from struct +0x7e0
0x1a26b46d0  cmp x19, x8
0x1a26b46d4  b.lo loop
```

The three arrays are created by N1 itself and only filled by the helper:
`x27 = ioSurfaceRefs` (CFArray), `x24 = ioSurfaceSizes` (NSMutableArray),
`x25 = fileNames` (NSMutableArray). `n` is `[ioSurfaceSizes count]`.

### 2.2 iOS 27.2 - `<workdir>/ios272_n1.txt` lines 55-80

Same shape, same bound:

```c
uint32_t v25 = ...[v8 count]...;
*(uint32_t*)(sp - 0x88) = v25;            // sp-0x88 = struct +0x7e0
...
*(uint64_t*)(sp - 0x688 + v26 * 8) = v28;                    // +0x1e0
*(uint32_t*)(sp - 0x714 + v26 * 4) = ...;                    // +0x154
... sub_1c0113720(sp - 0x588 + ((v26 + (v26 << 2)) << 3), ..., 0x28);  // +0x2e0
v26 = v26 + 1;
if (v26 >= *(uint32_t*)(sp - 0x88)) { ... break; }
```

### 2.3 iOS 27.3 - `<workdir>/ios273_n1_dis2.txt` lines 41-79

The loop survives the 27.3 fix verbatim in shape (struct base `sp+0x98`, count at `sp+0x878`
= struct `+0x7e0`):

```
0x1be66d7d4  bl  [x24 count]
0x1be66d7d8  str w0, [sp, #0x878]              ; n -> +0x7e0
0x1be66d7e8  x26 = sp+0x90+0x1e8               ; +0x1e0
0x1be66d7ec  x28 = sp+0x90+0x15c               ; +0x154
0x1be66d7f0  x27 = sp+0x90+0x2e8               ; +0x2e0
loop:
0x1be66d80c  str x0, [x26, x21, lsl #3]        ; +0x1e0 + 8i
0x1be66d824  str w0, [x28, x21, lsl #2]        ; +0x154 + 4i
0x1be66d828  add x8, x21, x21, lsl #2
0x1be66d82c  add x19, x27, x8, lsl #3          ; +0x2e0 + 0x28i
0x1be66d85c  bl  strlcpy(dst, [name UTF8String], 0x28)
0x1be66d864  add x21, x21, #1
0x1be66d868  ldr w8, [sp, #0x878]              ; RELOAD n from +0x7e0
0x1be66d86c  cmp x21, x8
0x1be66d870  b.lo loop
```

27.3 bounds the three string `memmove`s (`copyBoundedCString(sp-0x868,0x28,…)`,
`(sp-0x840,0x28,…)`, `(sp-0x818,0xff,…)`, `<workdir>/ios273_n1.txt` lines 79-80) - that is the N1
fix - but it does not touch this loop.

---

## 3. Count source

`n = [ioSurfaceSizes count]`, and `ioSurfaceSizes` is appended once per file the helper
successfully turns into an IOSurface while enumerating `directoryPath`:

- `directoryPath` is method argument `x5` (macOS: UTF8String stored at `[sp,#0x20]`, passed as
  `x2` to the helper at `0x1a26b4618`).
- The helper appends to `ioSurfaceRefs` (`CFArrayAppendValue`), `ioSurfaceSizes` and `fileNames`
  in its success branch (`<workdir>/helper.txt`: `v11 = v24 + 1;` after
  `sub_1a811ce40(*(uint64_t*)(sp - 0x1e0), v8)` and the two `objc_msgSend` appends).

So the count is **app-controlled through the directory the app passes and its file count**, not
through the network dictionary, `milTextData`, or IOSurface properties. The helper then caps it:

```c
uint32_t v24 = v11;                 // v11 = successful entries so far
if (v24 < 0x20) { ... process file, v11 = v24 + 1 on success ... }
else { log; *(uint32_t*)(sp - 0x1a4) = 0; v10 = 2; }   // failure
```

With more than 32 entries the helper returns failure and N1 takes the
`if ((v11 & 1) == 0)` error branch, so the loop is never entered. The same `if (v31 < 0x20)` cap is
present in 27.2 (`<workdir>/helper272.txt` line 101) and 27.3 (`<workdir>/helper273.txt` line 101).

---

## 4. Destination bounds and maximum write offset

### 4.1 Arithmetic

Struct base = `+0`, size `0x7f0`. Iteration `i` writes:

| region | range written | end at `i = n-1` |
|---|---|---|
| u64 array | `[0x1e0+8i, 0x1e8+8i)` | `0x1e0 + 8n` |
| u32 array | `[0x154+4i, 0x158+4i)` | `0x154 + 4n` |
| 0x28 record | `[0x2e0+0x28i, 0x308+0x28i)` | `0x2e0 + 0x28n` |

The record `strlcpy` is the leading edge. Canary: `+0x7f8` on 27.0/27.2 (`D-0x70`), `+0x7f0` on
27.3 (`D-0x78`, the pad is gone in the 27.3 frame).

First `n` that reaches the canary: `0x2e0+0x28n > 0x7f8` ⇒ `n = 33` (27.0/27.2);
`0x2e0+0x28n > 0x7f0` ⇒ `n = 33` (27.3).

### 4.2 Actual maximum (`n = 32`) vs hypothetical (`n >= 33`)

| | `n = 32` (reachable) | `n = 33` (not reachable) |
|---|---|---|
| record end | `+0x7e0` - exactly the count field, exclusive | `+0x808`: covers count `+0x7e0`, canary `+0x7f8`/`+0x7f0`, pad, up to saved x28 at `+0x808` |
| u64 end | `+0x2e0` - exactly the record array start | `+0x2e8` |
| u32 end | `+0x1d4` | `+0x1d8` |
| canary distance | `0x18` (27.0/27.2) / `0x10` (27.3) | overwritten at record offset `0x18` / `0x10` |

At `n = 32` the loop stays entirely inside the struct plus the count field; it does not touch the
canary, the pad, or any saved register. The earlier note's "large n is an independent stack smash
vector" is therefore qualified: the vector exists in the loop's shape but `n` cannot exceed 32.

### 4.3 The self-referential bound (what would happen at `n >= 33`)

The bound is re-read from `+0x7e0` every iteration, and the `i = 32` record write starts at
`+0x7e0`. So at `i = 32` the loop overwrites its own count with the first four bytes of
`fileNames[32]`'s UTF-8 string:

- name `>= 0x18` bytes (27.0) / `>= 0x10` (27.3): the canary is overwritten too → `__stack_chk_fail`.
- shorter name: the canary survives, the count becomes e.g. `'a' = 0x61`, and the loop keeps
  writing past the canary into saved x19…x28, saved x29 and the PAC-signed LR. The epilogue is
  `retab`, so a smashed LR fails authentication - a crash, not control. Saved callee-saved
  registers of the caller would be the only usable corruption.

This is analysis of a state that cannot be reached in these builds (see §3), recorded because it
is why the loop must stay capped.

---

## 5. 27.3 status (both-side receipt)

| | 27.0 macOS (host) | 27.2 iOS | 27.3 iOS |
|---|---|---|---|
| fill loop present | yes (`0x1a26b4640-0x1a26b46d4`) | yes (`ios272_n1.txt` 62-77) | yes (`0x1be66d7f4-0x1be66d870`) |
| bound source | `ldr w8,[sp,#0x848]` = `+0x7e0` | `*(u32*)(sp-0x88)` = `+0x7e0` | `ldr w8,[sp,#0x878]` = `+0x7e0` |
| helper cap | `0x20` (`helper.txt` 96-97, dynamic §6) | `0x20` (`helper272.txt` 101) | `0x20` (`helper273.txt` 101) |
| string copies bounded | no | no | **yes** (`copyBoundedCString` 0x28/0x28/0xff) |

So 27.3 fixes the string-copy overflow (N1) but **not** the fill loop; the loop is still
"unbounded" code, kept inside the struct by the helper's 32-entry cap. If that cap were ever
raised or bypassed, the self-referential bound of §4.3 would make the loop worse than a fixed
bound.

---

## 6. Dynamic test on the Mac (child process, `-B -raw`, alarm 20 s)

`<workdir>/n1_fill` is `n1_len.m` with `shortDir = getenv("N1_DIR") ? ... : tmp`. Each run is a
fresh child; lldb is attached to that child only. The probe breaks at N1+0x244 (`str w0,[sp,#0x848]`,
the count store) after the first method entry, deletes the entry breakpoint, and continues.

| files in `N1_DIR` | count store hit | `w0` / `[x24 count]` | loop |
|---|---|---|---|
| 1 | yes | `1` / `1` | runs 1x |
| 32 | yes | `0x20` / `32` | runs 32x |
| 33 | **no** (process exits 0) | - | helper fails, loop skipped |

Control for the last write, `N1_DIR` with 32 files, breakpoint at N1+0x2c8 (`strlcpy` call) with
`$x19 == 31`:

```
x0 = 0x16fdfd8f0   x19 = 0x1f   sp = 0x16fdfd0d0   ; sp + 0x820 = 0x16fdfd8f0
```

`sp+0x820` = struct `+0x7b8`: the final record write starts there and ends at `+0x7e0`, the count
field - exactly the §4.1 arithmetic, `0x18` bytes before the canary at `sp+0x860`. Both the 32-file
and 33-file runs complete with `rc=0` (`=== poc_ane_paths done (no crash) ===`); no abort, no
signal.

Receipts: `<workdir>/count_{1,32,33}.lldb.txt`, `<workdir>/last_write_31.lldb.txt`,
`<workdir>/n1_fill.m`.

---

## 7. Verdict

| claim | grade |
|---|---|
| The loop's destination is bounded by nothing except its own count | **PROVEN** (record array `0x28n` from `+0x2e0`, bound `+0x7e0` reloaded each iteration) |
| The count is `[ioSurfaceSizes count]`, filled from `directoryPath` entries | **PROVEN** (selector resolution §2.1, helper appends §3) |
| The count is app-influenced through network dict / milTextData / IOSurface properties | **REFUTED** - only `directoryPath` contents |
| The helper caps the count at 32 | **PROVEN** (0x20 branch in 27.0/27.2/27.3; dynamic: 32 → `0x20`, 33 → loop skipped) |
| Maximum write at the real maximum count (`n=32`) crosses the canary | **REFUTED** - ends exactly at `+0x7e0`; canary `+0x7f8`/`+0x7f0` untouched (§4.2, §6) |
| A count `>= 33` would overwrite the canary at `i = 32` | **PROVEN as arithmetic** (§4.2) - **not reachable** in these builds |
| 27.3 bounds this loop | **REFUTED** - loop unchanged; the 0x20 helper cap is the only bound (§5) |

**Verdict: not a proven live OOB write / canary smash.** The count is app-controllable only up to
32 files, and at 32 the loop writes exactly up to the count field, `0x18`/`0x10` bytes short of
the canary. The loop itself is still unbounded in 27.3 (not fixed), but the same helper cap keeps
it inside the struct in 27.0, 27.2 and 27.3. The canary-smash vector of `N1_OBJECT_POINTERS.md`
§7 requires `n >= 33`, which `copyFilesInDirectoryToIOSurfaces` refuses.

---

## 8. Reproduction

```bash
W=<workdir>; R=<repo>; FW=<firmware>

# static (macOS 27.0)
zword dyld-cache <system-dyld-cache> select --image AppleNeuralEngine --store $W/store
zword instructions-at 11299e88… 0x1a26b4640 --count 64 --store $W/store      # the loop
zword decompile 11299e88… 0x1a26b81dc --text --store $W/store               # helper, cap 0x20
python3 $W/resolve_loop.py                                                  # selector names

# static (27.3 iOS)
zword dyld-cache $FW/24C65__iPhone17,5/dyld_shared_cache_arm64e select --image AppleNeuralEngine --store $W/store273
zword instructions-at 3fd5d43c… 0x1be66d7a4 --count 64 --store $W/store273  # the loop
zword decompile 3fd5d43c… 0x1be671074 --text --store $W/store273            # helper, cap 0x20

# dynamic (child process only)
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML $W/n1_fill.m -o $W/n1_fill
mkdir -p /tmp/n1fill32; for i in $(seq 0 31); do head -c 100 /dev/urandom > /tmp/n1fill32/f$i; done
N1_DIR=/tmp/n1fill32 N1_FIELD=dir N1_LEN=0x100 perl -e 'alarm 20; exec @ARGV' $W/n1_fill -B -raw
# under lldb: break at N1 entry, then `br s -a "$pc + 0x244"`, delete bp1, continue
```

`<repo>/amskiy/poc_ane_paths.m` is the upstream PoC and is unchanged; `n1_fill.m` is a workdir copy
with the `N1_DIR` switch.
