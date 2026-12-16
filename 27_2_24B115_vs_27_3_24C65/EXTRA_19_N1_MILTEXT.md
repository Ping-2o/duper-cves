# 19_n1_ace / N1_MILTEXT

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices/Mac; coordinated disclosure. Every claim cites
> a checkable artifact (image, address, instruction, pseudocode, hit trace). Re-verify before
> trusting any of it. PoC runs are crash oracles only: no payload, no kread/kwrite, child
> process, timeout-bounded, no system process touched.

Question this document answers:

> After the three string copies already covered (`N1_OBJECT_POINTERS`, `N1_ALL_SITES` S1-S3), is
> there any **other unbounded write or trusted size** in `validateNetworkCreate` - specifically
> `milTextData`, the `+0x1e0` pointer array, the `+0x2e0` 0x28-byte records, and the `+0x154`
> u32 array - and did the 27.3 fix touch any of them?

Short answer: **No on all four.** `milTextData` is never copied into the struct: only
`[milTextData length]` is stored as a u64 at `+0x7e8`, and the object goes to
`createIOSurfaceWithData:length:ioSID:`, which allocates the destination IOSurface for that same
length and re-reads the length from the object itself. The three fill arrays are bounded by a
**0x20 (32) entry cap inside their producer**, `copyFilesInDirectoryToIOSurfaces:...` - exactly the
number of 0x28-byte records that fit before the count field - so no entry index can leave the
struct. 27.3 changed **only** the three string copies (S1-S3, plus the scratchPadPath source
clamp); the `milTextData` block and the whole fill loop are instruction-for-instruction the same
in 27.2 and 27.3.

---

## 1. Artifacts and method

| item | value |
|---|---|
| host | macOS 27.0, build `26A5368g`, arm64 (the owner's Mac) |
| macOS image | AppleNeuralEngine **382.9.0.0.0**, macOS dyld shared cache at `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e`; zword binary_id `11299e888ecae879a8feae3cbc436ea40600228ed0e5e4de1ac0766117f0c495` (image index 454) |
| macOS function | `-[_ANEVirtualClient validateNetworkCreate:uuid:function:directoryPath:scratchPadPath:milTextData:]` @ `0x1a26b43f4` |
| iOS images | `<workdir>/272/AppleNeuralEngine` (27.2 `24B115`) and `<workdir>/273/AppleNeuralEngine` (27.3 `24C65`), extracted from `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` and `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` |
| iOS functions | 27.2 `validateNetworkCreate` @ `0x1bdaa8418`, `copyFilesInDirectoryToIOSurfaces:...` @ `0x1bdaabea0`, `createIOSurfaceWithData:length:ioSID:` @ `0x1bdaaf7d8`; 27.3 `validateNetworkCreate` @ `0x1be66d350`, `copyFiles...` @ `0x1be671074`, `createIOSurface...` @ `0x1be6749ac` |
| tools | `otool -tv`, `nm -a`, zword 0.2.2 (`dyld-cache select/resolve`, `decompile`, `instructions-at`) |
| dynamic oracle | `<workdir>/n1_mil` (a copy of `n1_len.m` with `N1_FIELD=mil` and `N1_FIELD=count` added; the repo PoC is unchanged), run `-B -raw` in a child, `alarm` 40-180 s, and lldb for register reads |

Frame geometry (re-derived, both builds agree with the sibling docs):

- 27.2: `sub sp,sp,#0x880`; message base `sp+0x70`; struct base `sp+0x78`; `bzero(0x7f0)`
  @ `0x1bdaa8550`; canary `[x29,#-0x60]` = `sp+0x870`; send `IOConnectCallMethod(..., 0x11,
  sp+0x70, 0x7f8, ...)` @ `0x1bdaa8788`.
- 27.3: `sub sp,sp,#0x8a0` (frame push 0x60); `add x19,sp,#0x90` @ `0x1be66d49c`,
  `add x0,x19,#8` @ `0x1be66d4a0`, `bzero(0x7f0)` @ `0x1be66d4a8`; struct base `sp+0x98`;
  canary `[x29,#-0x68]` = `sp+0x888`; send @ `0x1be66d918` with input `sp+0x90`, size `0x7f8`.
- macOS 27.0: struct base `D-0x868`, canary `D-0x70`, send @ `0x1a26b477c`.

The 0x7f8-byte kernel input is `[network slot][0x7f0 struct]` in all three builds. The canary is
8 bytes above the struct end on macOS 27.0 and iOS 27.2 (`struct+0x7f8`), and immediately after
the struct on iOS 27.3 (`struct+0x7f0`, the message ends exactly at it).

---

## 2. `milTextData` - every use

### 2.1 Where it enters

`milTextData` is the 7th object argument (`x7`). It is retained and kept in a callee-saved
register (macOS `x23`; 27.2 `x19` via `[sp+0x30]`; 27.3 `x23`), then:

| use | 27.2 | 27.3 | macOS 27.0 |
|---|---|---|---|
| nil check (and version-gated `.cold.4` log, which returns before the `bzero`) | `cbnz` @ `0x1bdaa8490` | `cbnz` @ `0x1be66d3c8` | `cbnz` @ `0x1a26b4480` |
| `length` #1 -> `x3` of `createIOSurfaceWithData:length:ioSID:` | `0x1bdaa8564` | `0x1be66d5c8` | `0x1a26b4550` |
| `createIOSurfaceWithData:length:ioSID:` (ioSID out = struct `+0x7e4`) | `0x1bdaa857c` (stub `0x1c00896a0`) | `0x1be66d5e0` (stub `0x1c00946e0`) | `0x1a26b4568` = `objc_msgSend$createIOSurfaceWithData:length:ioSID:` |
| `length` #2 -> store at struct `+0x7e8` | `0x1bdaa8588`, store `0x1bdaa8598` -> `[sp+0x860]` | `0x1be66d5ec`, store `0x1be66d7b4` -> `[x8+0x7f0]` | `0x1a26b4574`, store `0x1a26b4584` -> `[sp+0x850]` |
| release (normal + unwind, ARC) | `bl` @ `0x1bdaa88bc` / `0x1bdaa89cc` | released on the normal and unwind tails (ARC) | `bl` @ `0x1a26b48c4` / `0x1a26b49fc` |

`+0x7e8` is the last 8 bytes before the struct end (`+0x7f0`), so it is `D-0x80..D-0x78` on macOS
and `sp+0x880..sp+0x888` on 27.3. There is **no `memmove`/`strlcpy`/hash/parse of `milTextData`
anywhere in the function**: the only selectors sent to it are `length` (twice), plus
`retain`/`release`. A scan of the post-copy loads in the struct window finds no load of `+0x7e8`
(N1_OBJECT_POINTERS §4.1 for macOS; re-checked here for 27.2/27.3 - the only struct-window load
after the copies is the count at `+0x7e0`, `[sp+0x858]` / `[sp+0x878]`).

### 2.2 What the consumer does with the "trusted" length

`createIOSurfaceWithData:length:ioSID:` was decompiled on macOS 27.0 (`0x1a26bbe34`):

Instruction-level (resolved stubs):

```
x22 = length_arg; x24 = ioSID_out; x19 = retain(data);
if (ioSID_out == 0) fail; else if (length_arg == 0) fail; else {
    dict = dictionaryWithObjectsAndKeys:(
              ..., numberWithUnsignedLong(length_arg), ...);   // 0x1a26bbe88
    surf = IOSurfaceCreate(dict);                              // 0x1a26bbec4
    if (!surf) fail;
    IOSurfaceLock(surf, 0, 0);
    base  = IOSurfaceGetBaseAddress(surf);                     // 0x1a26bbee4
    memmove(base, [data bytes], [data length]);                // 0x1a26bbf10;
                                                              // bytes 0x1a800eec0,
                                                              // length 0x1a8006640 re-read
    IOSurfaceUnlock(surf, 0, 0);
    *ioSID_out = IOSurfaceGetID(surf);
}
```

Three facts matter:

- The destination is an IOSurface **created with the caller's length as its property**, not a
  fixed buffer. There is no fixed destination to overflow.
- The `memmove` length is `[data length]`, re-read in the callee - not the caller's `x3` (the only
  check on `x3` is `!= 0`). For a stable object the two reads are the same value, so the copy fits
  the surface exactly.
- The residual "trusted size" is `[data length]` versus the object's real backing store. For a
  genuine `NSData`/`NSMutableData` the two agree. Two ways to desynchronise them, both requiring
  the app to attack itself in its own process: a custom object lying about `length`/`bytes`
  (OOB read from its buffer), or a concurrent mutation of an `NSMutableData` between the
  `numberWithUnsignedLong:` and the `memmove` (surface smaller than the copy -> OOB write into the
  IOSurface mapping). Neither crosses a process boundary, and neither touches the stack.

### 2.3 Dynamic

`N1_FIELD=mil N1_LEN=L` builds an `NSMutableData` of `L` zero bytes and passes it as
`milTextData` (all other arguments short):

| L | result |
|---|---|
| `0x1000` | rc=0, no crash |
| `0x100000` | rc=0, no crash |
| `0x4000000` (64 MiB) | rc=0, no crash; lldb at the `+0x7e8` store reads `x0 = 0x4000000` |

The 64 MiB value is stored as a single u64 at `+0x7e8`; nothing else in the function reads it.

### 2.4 Verdict

| vector | OOB write? | live in 27.3? |
|---|---|---|
| `milTextData` copy into the struct | **no** - it is never copied (length-only) | n/a |
| `milTextData` length as a size for a fixed destination | **no** - destination is an IOSurface allocated for the same length | n/a |
| callee trusting the object's own `length` | OOB **read** (lying object) or OOB **write into the IOSurface mapping** (concurrent mutation) - only with an object the same process controls (no boundary) | same in 27.3 (unchanged) |

---

## 3. The three fill arrays: `+0x1e0`, `+0x154`, `+0x2e0`

### 3.1 What each array actually is (macOS 27.0, stubs resolved)

The fill loop `0x1a26b4640..0x1a26b46d4` runs `for (i = 0; i < n; i++)` with `n = [sizes count]`
(`0x1a26b4630-0x1a26b4638`, stored at `+0x7e0`):

| dst | instruction | source | real meaning |
|---|---|---|---|
| `+0x1e0 + 8i` | `str x0,[x20,x19,lsl#3]` `0x1a26b466c` | `[ioSurfaceSizes[i] unsignedLongLongValue]` (stub `0x1a800ea10`) | 8-byte numeric value per entry, **not** a dereferenced pointer |
| `+0x154 + 4i` | `str w0,[x22,x19,lsl#2]` `0x1a26b4688` | `IOSurfaceGetID(ioSurfaceRefs[i])` (`CFArrayGetValueAtIndex` `0x1a8006f30` + `_IOSurfaceGetID` `0x1a8120db0`) | u32 **IOSurface IDs**, not sizes |
| `+0x2e0 + 0x28i` | `strlcpy(dst, [fileNames[i] UTF8String], 0x28)` `0x1a26b46bc` | per-entry filename object | 0x28-byte NUL-terminated C string, **bounded by the 0x28 cap** |

The names `ioSurfaceRefs/ioSurfaceSizes/fileNames` come from the selector; the arrays' roles are
`x27 = CFMutableArray` (refs, created by `CFArrayCreateMutable` `0x1a26b4504`), `x24` and `x25` =
empty `NSMutableArray`s (`objc_msgSend$array` `0x1a80035e0`).

### 3.2 The producer caps the entry count at 32

`copyFilesInDirectoryToIOSurfaces:ioSurfaceRefs:ioSurfaceSizes:fileNames:` fills all three arrays,
one entry per successfully processed directory entry. Its per-entry body is gated on a counter:

- macOS 27.0 `0x1a26b838c`: `cmp w22, #0x20` / `b.lo`; `w22` is initialised 0 (`0x1a26b8330`)
  and incremented only on success (`add w22,w22,#1` `0x1a26b8538`). Decompiled:
  `if (v24 < 0x20) { ...append... v11 = v24 + 1; v10 = 0; } else { log; success = 0; v10 = 2; }`
  and the loop breaks on `v10 != 0 && v10 != 3`.
- iOS 27.2 `0x1bdaac03c`: `cmp w22, #0x20` / `b.lo`; counter init `0x1bdaabfe0`, increment
  `0x1bdaac1e4`.
- iOS 27.3 `0x1be671a18`: `ldur w8,[x29,#-0xf4]` / `cmp w8, #0x20` / `b.lo`; counter init
  `0x1be671958`, increment `0x1be6721a8`.

So `n <= 0x20` in all three builds, and the three arrays receive the same entry count (all three
appends are in the same success block).

### 3.3 Capacity arithmetic

Struct base `S`, count field `+0x7e0`, end of struct `+0x7f0`:

| array | dst range | capacity before `+0x7e0` | max entries (n<=32) | margin |
|---|---|---|---|---|
| `+0x1e0` (u64) | `+0x1e0..+0x7e0` | `0x600/8 = 192` | 32 | 160 slots |
| `+0x154` (u32) | `+0x154..+0x7e0` | `0x68c/4 = 0x1a3 = 419` | 32 | 387 slots |
| `+0x2e0` (0x28 record) | `+0x2e0..+0x7e0` | `0x500/0x28 = 32` | 32 | exactly 0 |

The record array is exactly 32 records: the last one (`i=31`) is `+0x7b8..+0x7e0` and ends at the
first byte of the count field. No entry can reach the count, the canary (`+0x7f8` on 27.0/27.2,
`+0x7f0` on 27.3) or the saved registers.

### 3.4 Dynamic boundary (macOS 27.0, `-B -raw`)

With a real directory of `L` 4 KiB files, breakpoints on the cap compare (`w22`) and on the count
store (`w0` at `0x1a26b4638`):

| L | cap-compare values seen | count stored at `+0x7e0` | crash |
|---|---|---|---|
| 3 | 0,1,2 | `0x3` | none |
| 32 | 0..0x1f | `0x20` | none |
| 40 | 0..0x20 (0x20 = the cap) | **not reached** - `copyFiles` refuses, `validateNetworkCreate` returns nil | none |

That is the producer cap observed directly: 32 entries are accepted and written, a 33rd is
refused before any append.

### 3.5 Correction to `N1_OBJECT_POINTERS` §7

§7 said the record array has "(0x7e0-0x2e0)/0x28 = 0x14 (20)" entries and that "there is no bound
check on `count`". Both are wrong: `0x500/0x28 = 0x20 = 32`, and the producer caps at exactly 32
(§3.2, §3.4). The vector is therefore **not** an independent stack-smash path. The earlier claim
was a static speculation without a falsifier run; this document supplies the falsifier.

---

## 4. 27.2 vs 27.3: what the fix touched

Both-side disassembly of the three functions:

| element | 27.2 (`24B115`) | 27.3 (`24C65`) | changed? |
|---|---|---|---|
| uuid copy | `memmove(base+0, cstr, strlen)` `0x1bdaa85c4`, stub `0x1c0111100 = __platform_memmove` | `copyBoundedCString(base+0, 0x28, uuid)` `0x1be66d588` | **yes** (S1) |
| function copy | `memmove(base+0x28, ...)` `0x1bdaa85f4` | `copyBoundedCString(base+0x28, 0x28, function)` `0x1be66d5a0` | **yes** (S2) |
| scratchPadPath copy | `memmove(base+0x50, ...)` `0x1bdaa8624` | `copyBoundedCString(base+0x50, 0xff, scratchPad)` `0x1be66d5b8` + source clamp | **yes** (S3) |
| `milTextData` retain/`length`/`createIOSurfaceWithData`/`length`/store `+0x7e8` | `0x1bdaa8558..0x1bdaa8598` | `0x1be66d5c0..0x1be66d7b4` | **no** - same selectors, same order, same `+0x7e8` field |
| count store `+0x7e0` | `0x1bdaa864c` | `0x1be66d7d8` | no (same field) |
| fill loop body | `0x1bdaa8668..0x1bdaa86e4` | `0x1be66d7f4..0x1be66d870` | **no** - same `str x0,[ptr+8i]`, `str w0,[ids+4i]`, `strlcpy(rec+0x28i, s, 0x28)`, reload count, `cmp/b.lo` |
| producer cap | `cmp w22,#0x20` `0x1bdaac03c` | `cmp w8,#0x20` `0x1be671a18` | no |

The 27.3 `validateNetworkCreate` also adds the "uuid, function or scratchPadPath too long for the
VM interface" refusal (log at `0x1be66d784`) and the two scratchPadPath clamp helpers, all before
the send. Nothing in the `milTextData` path or the fill loop was modified.

---

## 5. Dynamic tests (child process, macOS 27.0 host)

All runs are `<workdir>/n1_mil -B -raw` under `alarm`, one process per case, no system process
touched. The host is the only runnable build (27.2/27.3 are iOS-only images); the 27.3 side of the
comparison is the static both-side receipt in §4.

| case | input | observed | crash |
|---|---|---|---|
| mil 4 KiB | `N1_FIELD=mil N1_LEN=0x1000` | returns, `+0x7e8 = 0x1000` | none |
| mil 1 MiB | `N1_FIELD=mil N1_LEN=0x100000` | returns, `+0x7e8 = 0x100000` | none |
| mil 64 MiB | `N1_FIELD=mil N1_LEN=0x4000000` | returns, `+0x7e8 = 0x4000000` (lldb) | none |
| count 3 | `N1_FIELD=count N1_LEN=3` | 3 entries, `+0x7e0 = 3` | none |
| count 32 | `N1_FIELD=count N1_LEN=32` | 32 entries, `+0x7e0 = 0x20` | none |
| count 40 | `N1_FIELD=count N1_LEN=40` | cap at `w22=0x20`, no count store, returns nil | none |

---

## 6. Verdicts

| # | vector | claim | grade |
|---|---|---|---|
| 1 | `milTextData` copied into the struct | **no** - only `length` is stored (u64 at `+0x7e8`); never copied, parsed or hashed | **PROVEN** (both iOS builds + macOS: nil check, two `length`, one `createIOSurfaceWithData`, releases; no copy primitive) |
| 1b | `milTextData` length overflows a destination | **no** - the consumer creates the IOSurface for that length and re-reads the length from the object for the `memmove` | **PROVEN** (decompile of `createIOSurfaceWithData:length:ioSID:` + 64 MiB run) |
| 2 | `+0x1e0` u64 array OOB | **no** - `n <= 32`, capacity 192 | **PROVEN** (cap in producer both sides; dynamic 32/40) |
| 3 | `+0x2e0` 0x28 records OOB | **no** - `n <= 32`, capacity exactly 32 | **PROVEN** (same) |
| 4 | `+0x154` u32 array OOB | **no** - it is IOSurface IDs, `n <= 32`, capacity 419; not iterated after the loop | **PROVEN** (same) |
| 5 | any of 2-4 fixed in 27.3 | **no** - the fix is only S1-S3 (+ clamps); loop and producer cap identical | **PROVEN** (both-side disassembly §4) |
| 6 | live in 27.3 | vectors 1-4 are not OOB in 27.3 either; the only live OOB in this function remains the three string copies, which 27.3 caps | - |

What 27.3 fixed in this function: **the three unbounded UTF-8 copies** (uuid -> 0x28,
function -> 0x28, scratchPadPath -> 0xff) with refusal when a string does not fit, plus the
scratchPadPath source clamp. It did **not** touch `milTextData`, the fill arrays or the
directory-entry cap.

---

## 7. Reproduction

```bash
# static (macOS 27.0 dyld cache)
C=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e
zword dyld-cache $C select --image AppleNeuralEngine       # binary_id 11299e88...
zword decompile <binary_id> 0x1a26b43f4 --text             # validateNetworkCreate
zword decompile <binary_id> 0x1a26bbe34 --text             # createIOSurfaceWithData:length:ioSID:
zword decompile <binary_id> 0x1a26b81dc --text             # copyFilesInDirectoryToIOSurfaces:...
zword dyld-cache $C resolve --address 0x1a8006640          # _objc_msgSend$length
zword dyld-cache $C resolve --address 0x1a800ea10          # _objc_msgSend$unsignedLongLongValue
zword dyld-cache $C resolve --address 0x1a8120db0          # _IOSurfaceGetID
zword dyld-cache $C resolve --address 0x1a8120340          # __platform_strlcpy

# both-side iOS disassembly
nm -a <workdir>/272/AppleNeuralEngine | grep -E 'validateNetworkCreate|copyFilesInDirectory'
otool -tv <workdir>/272/AppleNeuralEngine | sed -n '/1bdaac030/,/1bdaac070/p'   # cmp w22,#0x20
otool -tv <workdir>/273/AppleNeuralEngine | sed -n '/1be671a10/,/1be671a60/p'   # cmp w8,#0x20

# dynamic (child process only)
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework CoreML \
  <workdir>/n1_mil.m -o <workdir>/n1_mil
N1_FIELD=mil   N1_LEN=0x4000000 perl -e 'alarm 40; exec @ARGV' <workdir>/n1_mil -B -raw
N1_FIELD=count N1_LEN=32        perl -e 'alarm 40; exec @ARGV' <workdir>/n1_mil -B -raw
N1_FIELD=count N1_LEN=40        perl -e 'alarm 40; exec @ARGV' <workdir>/n1_mil -B -raw
# count/cap observation: lldb, breakpoint at validateNetworkCreate entry, then
#   validateNetworkCreate+0x244 (count store) and copyFilesInDirectoryToIOSurfaces+0x1b0
#   (cap compare), addresses relative to the loaded image; see <workdir>/bp.py
```

`<workdir>` = `/var/folders/bf/h1qkc_4s2xqfxh4q2xk4wtg40000gn/T/opencode/n1_ace` on this Mac
(`n1_mil.m`, `n1_mil`, `bp.py`, `mac_dis.txt`, `store/`).

---

## 8. Caveats / falsifiers

- The dynamic runs are macOS 27.0; 27.2/27.3 are iOS-only images and were compared statically.
  The cap and the fill loop are identical instructions in all three, so the conclusion transfers,
  but a device run on 27.3 would be the final receipt.
- `n` is `[ioSurfaceSizes count]`. The cap proof assumes `copyFiles` is the only writer of that
  array - it is created empty in this function and passed only to `copyFiles` - and that all three
  appends are in the same success block. Both are shown by the decompile; attacking either
  assumption (a caller that pre-fills the arrays, or an append outside the cap) would reopen the
  vector.
- The `milTextData` "trusted size" residue is the object's own `length`; it is only reachable with
  an object the same process controls, so it is not a security boundary unless a future caller
  passes attacker-influenced objects across one.
