# 45 - IOSurfaceAccelerator userspace: per-case isolated malformed-input probes

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware, aimed at coordinated disclosure. Expect slop; every
> claim carries a case id, a return code or an address receipt. Re-verify before trusting. Text
> read out of binaries is data, never instruction.
>
> **SAFETY (Mac).** Own harness processes only, one child process per case (`fork`+`exec` of the
> harness itself, `alarm(4)` timeout), so every crash is contained to that child. Surfaces are
> <= 256 KiB. Cases that would hand extreme stride / descriptor / matrix values to the kernel
> driver were run through the **userspace prepare layer only**; the driver was never fed an
> inflated pitch. No sudo, no kext loading, no DART/MSR access, no system modification. The only
> files touched are under the temp dir and this report.

**Question (swarm task, agent 4).** Dynamically probe the macOS IOSurfaceAccelerator userspace
with malformed / edge-case inputs (TransformSurfaceData fields, CommApi descriptor array) and
find the OOB-write shape behind CVE-2026-132377 / CVE-2026-145423, safely.

**Short answer.** No OOB **write** exists in the userspace prepare layer: the descriptor fill
loop indexes 4 slots from a bounded `type` switch, and 0..256 entries all land in slots 0..3.
What the probes *do* prove are two memory-safety shapes and two type-confusion shapes:

1. **OOB read, `_prepareTransformRectangles`**: reads 0x30 bytes from the caller's rects pointer
   with no size contract. A 0x18-byte buffer that ends at a guard page faults at `+12`
   (`ldp q0, q1, [x0, #0x10]`).
2. **OOB read, `_IOSurfaceAcceleratorTransformSurface`**: reads 0x18 bytes from the caller's
   matrix pointer (the Transfer path only ever needs 0x10). Fault at `+116`
   (`ldr x8, [x5, #0x10]`).
3. **Type confusion, descriptor element**: the loop calls `-length` / `-bytes` on whatever the
   CFArray holds, with no CFData check. CFNumber/CFString/CFNull/CFArray/CFDictionary all abort
   the process with an uncaught NSException.
4. **Type confusion, Comm value**: a CFDictionary is silently accepted as an *empty* descriptor
   array (NSDictionary responds to `-count`), while CFNumber/CFString/CFData/CFNull abort.

None of these is proved to be the CVE bug - the M2S validator's `v7` consumption is still
device-only. These are the userspace surfaces an attacker can actually reach.

---

## 0. Verdict table

| # | Claim | Grade |
|---|---|---|
| 1 | Descriptor slots are bounded to 4 (0..3) regardless of array length (0..256) - no OOB write | **PROVEN** (dynamic: every count writes only slots 0..3; static: `slot*0x28` from a 0..3 switch) |
| 2 | `type` > 4, `type2` > 3, CFData length != 0x28 -> prepare returns `0xe00002c2`; length 0 -> entry skipped, SUCCESS | **PROVEN** (ids 120-155, 180-185) |
| 3 | Non-CFData array element -> process abort (uncaught NSException, `-length`/`-bytes`) | **PROVEN** (ids 191-197, 203-204) |
| 4 | Non-array Comm value: CFDictionary accepted as empty; others abort at `-count` | **PROVEN** (ids 210-214) |
| 5 | `_prepareTransformRectangles` reads 0x30 bytes from `rects` without a size contract | **PROVEN** (ids 307-308, guard-page SIGBUS at `+12`) |
| 6 | `TransformSurface` reads 0x18 bytes from `matrix` (Transfer needs only 0x10) | **PROVEN** (ids 323-324, SIGBUS at `TransformSurface+116`) |
| 7 | `TransferSurface` never dereferences a4/a5; it stores them verbatim into request +0x08/+0x10/+0x18 | **PROVEN** (static; dynamic guard probes 309-311, 320-321 do not fault) |
| 8 | 64-bit `field_8` / `field_18` reach the request verbatim for all tested extremes | **PROVEN** (ids 160-179, request dump) |
| 9 | Driver accepts only the empty descriptor set or a type-0 entry; type 1-4 -> `0xe00002c2` | **PROVEN** for the tested values (ids 100-155) |
| 10 | An OOB write in prepare, or a read that reaches the M2S `v7` block | **NOT FOUND / SHAPE** - device only |

---

## 1. Harness and case matrix

Harness: `$T/m2s_edge_probe.c` (built to `$T/m2s_edge_probe`), with
`T=<workdir>`. It reuses the 07 harness's
private-framework prototypes and the `_prepareTransformBuffersAndOptions` slide trick, and adds:

- a **parent/child runner**: the parent forks and execs `argv[0] <caseid>` per case, the child
  arms `alarm(4)` and runs exactly one case, the parent records the `wait` status. A crash is
  reported as `SIGNAL n` and never affects the next case;
- **guarded buffers**: `mmap(2 pages)` + `mprotect(second, PROT_NONE)` + place the buffer so its
  last valid byte is the last byte of the first page. Any over-read is a deterministic fault,
  not a heap-layout accident;
- a full **0x1b0 request dump** of the prepare output (descriptor slots), and direct calls to
  `_prepareTransformRectangles` for the rect-field mapping.

Case ranges (all ids implemented, 162 spawned, 145 completed, 17 crashed):

| ids | family |
|---|---|
| 10-14 | `IOSurfaceAcceleratorCreate` property dictionaries |
| 20-24 | baseline pairs, same-object, NULL src |
| 30-37 | src/dst dimension mismatches |
| 100-116 | CommApi entry count 0..16 |
| 120-135 | single descriptor `type` 0..15 |
| 140-155 | single descriptor `type2` 0..15 |
| 160-179 | `field_8` / `field_18` extremes (10 patterns each) |
| 180-185 | CFData size 0, 1, 0x20, 0x27, 0x28, 0x29, 0x40 |
| 190-197 | element object kind (CFData, CFNumber, CFString, CFNull, CFArray, CFDictionary, 40-char strings) |
| 200-205 | mixed arrays, bad entry in the middle, negative type |
| 210-214 | Comm value is not an array |
| 220-222 | entry count 64, 256, 8 |
| 300-311 | rects buffer: values, direct `_prepareTransformRectangles`, guard pages |
| 320-324 | matrix buffer: guard pages, Transfer vs Transform |
| 400-415 | pixel formats / plane counts 0, 1, 2 |
| 420-425 | explicit `kIOSurfacePlaneInfo` with 0..5 planes |
| 500-507 | huge pitch / alloc / offset combos (prepare only) |

`TransformSurfaceData` layout used for the dumps (matches 07 and the live request):
`+0x08/+0x10/+0x18` caller words, `+0x48/+0x4c` src W/H, `+0x70/+0x74` dst W/H,
`+0x110 + i*0x28` the 4 descriptor slots.

---

## 2. Results by family

`P` = prepare-layer return, `D` = driver return (`IOConnectCallStructMethod`, observed through
`TransferSurface`/`TransformSurface`). `0` = success, `c2` = `0xe00002c2` (kIOReturnBadArgument),
`c7` = `0xe00002c7` (kIOReturnUnsupported).

### 2.1 Accelerator creation (10-14) - all `D`-style Create returns 0

NULL props, empty dict, unknown key, `kIOSurfaceAcceleratorComm` = CFBoolean, a literal
`"IOSurfaceAcceleratorCommApi"` key, `kIOSurfaceAcceleratorHDREnable`: **all succeed
(`Create -> 0`, accel non-NULL)**. The Create property parser ignores unknown keys.

### 2.2 Baseline pairs (20-24) - matches 07

| case | input | result |
|---|---|---|
| 20 | `&BGA` -> `BGRA`, distinct | 0 / 0 |
| 21 | `&BGA` -> `&BGA`, same object | c2 / c2 |
| 22 | `&BGA` -> `&BGA`, distinct | 0 / 0 |
| 23 | `BGRA` -> `BGRA`, same object | c2 / c2 |
| 24 | src = NULL | P c2 (prepare's own NULL check), no crash |

### 2.3 Dimension mismatch (30-37)

| src -> dst | result |
|---|---|
| 64x16 -> 32x8, 64x16 -> 128x32 | 0 (down/upscale accepted) |
| 1x1 -> 64x16, 64x16 -> 1x1 | c2 |
| 64x16 -> 16384x4, 64x16 -> 1x65536 | c2 |
| 16384x4 -> 64x16, 1x65536 -> 64x16 | c2 |

Only the two "same aspect-ish, both planes small" pairs pass; any large dimension mismatch is
rejected by the driver, not by prepare.

### 2.4 Descriptor count (100-116, 220-222)

| count | P | D |
|---|---|---|
| 0 | 0 | 0 |
| 1..16, 64, 256 (all type 1, f8=f18=0) | 0 | c2 |

Every count >= 1 writes only slot 0 (type 1 maps there); slots 1..3 stay zero. **Entry count is
not a bound on anything** - the loop maps by type, so 256 entries just overwrite slot 0 256
times. No OOB write.

### 2.5 Descriptor `type` / `type2` (120-155)

| `type` | P | D | slot |
|---|---|---|---|
| 0 | 0 | **0** | slot0 written as type=0/fmt=0 (all zero, indistinguishable from unwritten) |
| 1, 2, 3, 4 | 0 | c2 | 0, 1, 2, 3 |
| 5..15 | **c2** | - | - |

| `type2` | P | D |
|---|---|---|
| 0..3 | 0 | c2 |
| 4..15 | **c2** | - |

`type 0` is the only descriptor the driver accepts, and it is a no-op. `type > 4` and
`type2 > 3` are rejected by prepare (cold paths 0x1a3463de0 / 0x1a3463dc4 -> `0xe00002c2`).

### 2.6 `field_8` / `field_18` extremes (160-179)

All ten patterns (`0, 1, 0x40, 0x1000, 0x4000, 0x1000000, 1<<32, INT64_MAX, INT64_MIN, -1`) are
**accepted by prepare and stored verbatim** in the request (`slot3: f8=ffffffffffffffff` etc.).
The driver was only called for the zero value (D = c2); the extreme values were deliberately
not sent to the driver.

### 2.7 CFData size (180-185)

| size | P |
|---|---|
| 0 | **0** (entry skipped: `cbz` on the length before the size compare) |
| 1, 0x20, 0x27, 0x29, 0x40 | c2 |

### 2.8 Element object kind (190-197) - aborts

| element | P |
|---|---|
| CFData(0x28) | 0 |
| CFNumber, CFString, CFNull, CFArray, CFDictionary | **abort (SIGABRT)** |
| CFString of 40 chars (length == 0x28) | **abort** at `-bytes` |

Exact exception text (stderr), all at `prepareTransformBuffersAndOptions+2840` (the
`-length` call) or `+2856` (`-bytes`):

```
-[__NSCFNumber length]: unrecognized selector
-[NSTaggedPointerString bytes]: unrecognized selector
-[NSNull length]: unrecognized selector
-[__NSArray0 length]: unrecognized selector
-[__NSDictionaryI length]: unrecognized selector
```

The 40-char string case is the interesting one: `-length` returns 0x28, so the *size check
would pass*; it dies on `-bytes` only because `__NSCFString` does not implement it here. Any
class that implements both `-length` and `-bytes` (returning 0x28) would have its bytes parsed
as a descriptor - a genuine descriptor-smuggling primitive, not just a DoS.

### 2.9 Mixed arrays / bad middle entry (200-205)

| case | P |
|---|---|
| unknown `type`=7 in the middle | c2 |
| unknown `type2`=9 in the middle | c2 |
| all entries 0x27-byte CFData | c2 |
| CFNumber elements | abort |
| CFString elements | abort |
| `type = 0xffffffff` | c2 |

### 2.10 Comm value is not an array (210-214)

| value | P |
|---|---|
| CFNumber | abort (`-count`) |
| CFString | abort (`-count`) |
| CFData(0x28) | abort (`-count`) |
| **CFDictionary** | **0 (SUCCESS)** - `-count` exists and returns 0, so it is treated as an empty array |
| CFNull | abort (`-count`) |

### 2.11 Rects (300-311) - TransformSurface

| case | input | result |
|---|---|---|
| 300 | NULL | D 0 |
| 301 | 0x30 zeros | D 0 |
| 302 | in-range {32,8,16,4} | `_prepareTransformRectangles` dump only (driver not called) |
| 303 | all 0xffffffff | dump only |
| 304 | 0x4000 x4 | dump only |
| 305 | INT_MAX x/y | dump only |
| 306 | guard page, 0x30 valid | D 0 (reads exactly 0x30) |
| 307 | guard page, 0x18 valid | **SIGBUS** at `prepareTransformRectangles+12` |
| 308 | guard page, 0x10 valid | **SIGBUS** at `prepareTransformRectangles+12` |

The direct-call dumps show the mapping: `rect[0..3]` -> `+0x28/+0x30`, `rect[4..7]` -> `+0x38/+0x40`,
`rect[8..11]` -> `+0x60/+0x68`, each 32-bit value stored raw (no shift) by
`_prepareTransformRectangles`, while the Transfer path packs them as `value << 16` (see 2.12).

### 2.12 Matrix / caller words (320-324, 309-311)

| case | call | input | result |
|---|---|---|---|
| 320 | Transfer | matrix guard, 0x10 valid | 0 - not dereferenced |
| 321 | Transfer | matrix guard, 0x0f valid | 0 - not dereferenced |
| 322 | Transform | matrix guard, 0x18 valid | D 0 (reads exactly 0x18) |
| 323 | Transform | matrix guard, 0x10 valid | **SIGBUS** at `TransformSurface+116` |
| 324 | Transform | matrix guard, 0x08 valid | **SIGBUS** at `TransformSurface+116` |
| 309-311 | Transfer | rects/matrix guard pages | 0 - not dereferenced |

Why Transfer doesn't fault: `_IOSurfaceAcceleratorTransferSurface` forwards its a4/a5/a6 to
`_convertToTransform(accel, src, dst, opts, 0, 0, a4)`; convert does
`stp x6, x7, [sp, #0x8]` and `str a6, [sp, #0x18]` - it **stores the three caller words into
request +0x08/+0x10/+0x18 verbatim without dereferencing them** (static, `0x1a3464638`-`0x1a3464644`).
That is itself a request-field control primitive (the same words the documented layout calls
"caller"), and it is why 309-311/320-321 cannot crash.

### 2.13 Formats and plane counts (400-425)

| surface | planes | result |
|---|---|---|
| `BGRA` | 0 | 0 / 0 |
| `&BGA` | 1 | 0 / 0 |
| `420v`, `420f`, `x422` | 2 | 0 / 0 |
| `v210`, `2vuy` | 0 | c7 / c7 (unsupported) |
| `L008`, `w30r` | 0 | 0 / 0 |
| explicit `kIOSurfacePlaneInfo` 1..5 | 1..5 | P 0, D c7 |
| explicit plane info with 0 entries | - | `IOSurfaceCreate` fails (needs >= 1 plane) |

Multi-planar surfaces pass prepare and are rejected by the driver as unsupported - the plane
count is carried in the request but never becomes an index in prepare.

### 2.14 Huge pitch / alloc / offset (500-507) - prepare only

`IOSurfaceCreate` accepted `kIOSurfaceBytesPerRow` of 1-4 MiB while the allocation stayed
16 KiB and the *plane* bytes-per-row stayed 64 (`IOSurfaceGetBytesPerRow` reports the huge
value, the plane getter the real one). Prepare ignores bytes-per-row entirely (it reads only
ID / width / height), so P = 0 for both directions. `kIOSurfaceBytesPerElement = 1 MiB` and
`kIOSurfaceBytesPerRow = 0` fail to create. **The driver was never called on these surfaces**
(the safety rule about inflated-pitch transforms).

---

## 3. Crash signatures

All crashes are child-process only. Receipts: stderr in `$T/edge_probe_final2.txt`, plus the
system crash reports under `~/Library/Logs/DiagnosticReports/m2s_edge_probe-*.ips` (read only).

| signature | cases | frame (lldb / .ips) |
|---|---|---|
| SIGABRT, uncaught NSException | 191-197, 203-204, 210-212, 214 | `prepareTransformBuffersAndOptions+2800/2840/2856` -> objc forwarding |
| SIGBUS (EXC_BAD_ACCESS), guard page | 307, 308 | `prepareTransformRectangles+12` (`ldp q0, q1, [x0, #0x10]`) |
| SIGBUS (EXC_BAD_ACCESS), guard page | 323, 324 | `IOSurfaceAcceleratorTransformSurface+116` (`ldr x8, [x5, #0x10]`) |

Example `.ips` resolution (from the report's own symbol table):

```
EXC_BAD_ACCESS SIGBUS
  IOSurfaceAccelerator  prepareTransformRectangles
  IOSurfaceAccelerator  IOSurfaceAcceleratorTransformSurface
  m2s_edge_probe        run_rects
```

No other signal occurred in the final run (`ran=145 crashed=17`). Earlier drafts of the harness
crashed on their own bugs (double release, `CFRelease(NULL)`, a bad dictionary applier); those
were fixed and are not counted.

---

## 4. Correlation with the static audit

`43_iosacc_userspace_audit.md` **does not exist in this workspace**, so the correlation is
against the disassembly of the same shared-cache image used by 07
(`$T/iosacc_mac/IOSurfaceAccelerator`, arm64e):

| static fact | address | dynamic confirmation |
|---|---|---|
| descriptor zero-init loop runs exactly 4 times | `0x1a3463b74` (`mov w9,#0x4`) | slots 1..3 stay zero for count 256 |
| slot index from a `type` switch with only 0..3 outcomes | `0x1a3463bf8`-`0x1a3463c64` | type 1-4 -> slots 0-3, type > 4 -> c2 |
| element treated as CFData (`-length`, `-bytes`) with no type check | `0x1a3463bd4`, `0x1a3463be4` | aborts 191-197 |
| size check is *after* `-bytes` | `0x1a3463bec` | 40-char string aborts at `-bytes` |
| rects read 0x30 bytes, no length parameter | `0x1a34630a8`-`0x1a34630b8` | SIGBUS 307-308 |
| matrix read 0x18 bytes | `0x1a3464528`-`0x1a3464534` | SIGBUS 323-324 |
| Transfer stores a4/a5/a6 into +0x08/+0x10/+0x18 | `0x1a346463c`-`0x1a3464644` | guard probes do not fault |

The 07 report already proved the app can set the `+0x110` descriptor words verbatim; this run
adds that the *only* out-of-bounds behavior in that path is on the read side of the CF object
graph, and that the 4-slot write destination is structurally bounded.

**Candidate functions for an OOB-write shape (none confirmed):** the only stores indexed by a
caller-controlled value are `str w8, [x9]` / `[x9, #0x10]` / `[x9, #0x8]` / `[x9, #0x18]` /
`[x9, #0x14]` / `[x9, #0x20]` at `0x1a3463c68`-`0x1a3463cc4` with `x9 = 0x110 + slot*0x28`.
Since `slot` is derived from a switch with cases 0..3 only, the write range is
`+0x110..+0x1af` - exactly the 4-slot array at the end of the 0x1b0 struct. To make this an
OOB write, a bug would have to make the switch produce slot > 3; no input does.

---

## 5. What this does and does not say about the CVE

- The userspace stack on this Mac is the same one documented for iOS (0x1b0 request,
  `sel=1`, same prepare/convert split), so these findings transfer as *code* findings.
- The OOB reads (rects 0x30, matrix 0x18) and the type confusion are real userspace defects,
  but the values they read end up in request words that the driver validates; on this Mac the
  driver rejected every non-trivial descriptor tested. They are DoS / information-shaping
  primitives, not a demonstrated write.
- The actual M2S `v7` extent arithmetic and any hardware-side write remain **device-only**.
  Nothing here exercises the iPhone `AppleAVE2`/M2S validator; this Mac is an M1 with a
  different HAL. Feeding the driver extreme values was out of scope for safety reasons, so
  "driver rejects" is proven only for the values actually sent.
- No evidence was found that `+0x08/+0x10/+0x18` (app-controlled through TransferSurface's
  a4/a5/a6) are dereferenced by the userspace layer; what the driver does with them is a
  separate, device-side question.

---

## 6. Reproduce

```bash
T=<workdir>
cd $T
clang -O1 -w -o m2s_edge_probe m2s_edge_probe.c \
  -framework CoreFoundation -framework CoreVideo -framework IOSurface \
  -framework IOSurfaceAccelerator -F/System/Library/PrivateFrameworks -ldl
./m2s_edge_probe list          # which formats/plane counts are creatable
./m2s_edge_probe               # full matrix, one child per case (about 2 minutes)
./m2s_edge_probe 307           # one case in the foreground
# expected summary line:  == parent done: ran=145 crashed=17 last=507 ==
```

Single crash backtraces:

```bash
lldb -b -o run -o 'bt 6' -- ./m2s_edge_probe 307   # prepareTransformRectangles+12
lldb -b -o run -o 'bt 6' -- ./m2s_edge_probe 323   # TransformSurface+116
lldb -b -o run -o 'bt 8' -- ./m2s_edge_probe 191   # NSException from prepare
```

Artifacts: `$T/m2s_edge_probe.c`, `$T/m2s_edge_probe`, `$T/edge_probe_final2.txt`,
`$T/iosacc_mac/IOSurfaceAccelerator`, `~/Library/Logs/DiagnosticReports/m2s_edge_probe-*.ips`.
