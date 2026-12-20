# 68 — CBP0 overflow emulated: UpdateStats / AccumulateCBP0Cnt / ProcessRCParams on 913.43

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, or an emulator receipt; nothing here is a weapon.

Inputs (read-only): `64_ave_145426_breakthrough.md`, `61_ave_145426.md`.
Binary: `ave2_270` = AppleAVE2 913.43 (24A435), `<samples>/dirtyslide/ave2_270`
(Mach-O kext bundle, arm64e, image base `0xfffffff00729c990`).
Emulator: unicorn 2.1.4 (ARM64), capstone 5.0.7, in a throw-away venv under
`/private/var/…/T/opencode/venv_unicorn`. Scripts: `/private/var/…/T/opencode/cbp0/`
(`macho.py`, `harness.py`, `experiment.py`, `dump.py`).

Grades (project convention): **PROVEN** = instruction-level receipt, here *executed* machine code;
**CONFIRMED** = static decompilation receipt for a semantic claim; **SHAPE** = plausible but not proven.

---

## 0. Verdict up front

| Question | Answer | Grade |
|---|---|---|
| What does the CBP0 loop write? | `P` 8-byte words, `P = (count*size) mod 2^32`, each word = `part1by1`-expansion of 4 source bytes (plain store for index 0, `+=` for index > 0) | **PROVEN** (emulated + table verified) |
| Where? | `[lowQP+0x28 + 8i]` for `i in [0,P)` | **PROVEN** |
| First byte past the 0x2428 object | write `#0x480` ends exactly at `entry+0x2428`; write `#0x481` is the first OOB, at `entry+0x2428` = **next low-QP entry +0x0** | **PROVEN** |
| Source read range | 4 bytes per unit; last read starts at `src+4(P-1)`; leaves the 0x488 blob at `P = 0x123` | **PROVEN** |
| Victim object | the *next embedded low-QP entry* (3 × 0x2428 at `SVERC+0xeb40`), then the list sentinel at `SVERC+0x157b8` | **CONFIRMED** (layout from `AVE_SVERC::Init`/`Clear`) |
| What a successful trigger corrupts | entry `next/prev/back-ptr` (list linkage), `key`, `maxProduct` (the later `memcpy` length), then the next entry's accumulator | **CONFIRMED** |
| ProcessRCParams second copy | `memcpy(out+8, entry+0x28, (int64)(int32)entry[0x20] << 3)`; 8 bytes past the 0x2408 output buffer at `P=0x481`, 0x1c00 at `P=0x800` | **PROVEN** (emulated) |
| Sign extension | `ldrsw` makes `P >= 0x80000000` a ~2^64-byte copy request | **PROVEN** (instruction + emulated length) |

**Most important finding:** at `P = 0x481` the very first out-of-bounds 8-byte store lands on
`lowQP[next]+0x0` — the intrusive-list `next` pointer of the neighbouring low-QP entry, i.e. the
overflow corrupts *linkage the kernel later dereferences*, not just dead padding; and
`ProcessRCParams` reads `maxProduct` back with a **signed** load, so the same field that sizes the
second `memcpy` can turn a 4 GiB copy request into a ~2^64-byte one.

---

## 1. What was actually emulated (and one static correction)

| Function | Range in 913.43 | Role |
|---|---|---|
| `AVE_SVERC::UpdateStats` | `0xfffffff00885488c`–`0xfffffff008854de4` | fills one SVERC stats entry: `entry+0x18=1`, `entry+0x20=blobPtr`, `entry+0x28=SVEID`, `entry+0x50 = memcpy(blob, 0x488)`; `blob+0x480/+0x484` become `entry+0x4d0/+0x4d4` |
| `AVE_SVERC::UpdateStaticAreaLowQPMode` | `0xfffffff008855f08` (contains the call at `0xfffffff0088560fc`) | **the real caller of the loop**: acquires the low-QP entry, `memset(+0x28,0x2400)`, per valid stats entry calls `AccumulateCBP0Cnt(this, entry+0x50, entry[0x4d0], entry[0x4d4], i, lowQP+0x28)`, then `lowQP+0x20 = max(products)` (0x480 if zero) |
| `AVE_SVERC::AccumulateCBP0Cnt` | `0xfffffff008857a8c`–`0xfffffff008857e4c` | the `P`-iteration 8-byte RMW/plain-store loop |
| `AVE_SVERC::ProcessRCParams` | `0xfffffff008857624`–`0xfffffff008857a8c` | `out[0]=x4; out[4]=entry[0x20]; memcpy(out+8, entry+0x28, entry[0x20]<<3)` (or `0x480` + `memset` when the key is not found) |

**Static correction to 64 §1.3.** 64 attributes `0xfffffff0088560e4 ldr w2,[x20,#0x4d0]` and
`0xfffffff0088560fc bl AccumulateCBP0Cnt` to `UpdateStats`. `UpdateStats` ends at
`0xfffffff008854de4` (zword `function_at`); both instructions are inside
`UpdateStaticAreaLowQPMode` (`0xfffffff008855f08`). 61 §2.1 already describes it correctly.
Nothing in 64/61 was modified.

The caller chain for the victim is (from `AVE_SVERC::Init` at `0xfffffff008853290`):

```
this+0xeb40 + i*0x2428   three embedded low-QP entries (i = 0,1,2)
this+0x157b8            intrusive list sentinel; Init inserts each entry (0xfffffff0086d01b0)
```

`AVE_SVERC::Clear` (`0xfffffff008853ee0`) zeroes `entry+0x18` and `memset(entry+0x28, 0x2400)` for all
three, so each entry is exactly `0x28 + 0x2400 = 0x2428` bytes and they are contiguous.

Low-QP entry field map (from `Init`/`Clear`/`UpdateStaticAreaLowQPMode`/`ProcessRCParams`
decompilation, `0xfffffff0086cfeb0` traversal = `*node`):

| Offset | Meaning | Written by |
|---|---|---|
| `+0x00` | list `next` (traversal reads this) | list ops |
| `+0x08` | list `prev` | list ops |
| `+0x10` | list back-pointer | list ops |
| `+0x18` | key (u64) | `UpdateArea` (`str x20,[x25,#0x18]`) |
| `+0x20` | max product, **i32** | `UpdateArea` (`str w26,[x25,#0x20]`) |
| `+0x28` | accumulator, 0x2400 B | `AccumulateCBP0Cnt` |

Sentinel `SVERC+0x157b8`: `next/prev/self` at `+0/+8/+0x10`, refcount at `+0x18`
(`0xfffffff0086d01b0` increments it on insert).

---

## 2. The harness (what is real, what is mocked)

Full source: `/private/var/…/T/opencode/cbp0/harness.py` + `experiment.py`. Core:

```python
import struct
from unicorn import *
from unicorn.arm64_const import *

m = MachO('<samples>/dirtyslide/ave2_270')   # Mach-O parser: segments VA->file offset
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for s in m.segments:                       # map the whole kext image at its own VAs
    base = s['vmaddr'] & ~0xfff
    uc.mem_map(base, (s['vmsize'] + 0xfff) & ~0xfff,
               UC_PROT_READ | (UC_PROT_WRITE if s['initprot'] & 2 else 0) |
               (UC_PROT_EXEC if s['initprot'] & 4 else 0))
    if s['filesize']:
        uc.mem_write(s['vmaddr'], m.data[s['fileoff']:s['fileoff']+s['filesize']])

# patches (disclosed):
#  - log gate 0xfffffff0087ed13c -> "mov w0,#0 ; ret"   (logging disabled, so the
#    log-only calls 0xfffffff0087ed184 / 0xfffffff00886350c / 0xfffffff0087ed1bc are never reached)
#  - retab at 0xfffffff008854de0 / 0x88563d8 / 0x8856a40 / 0x88575ac / 0x8857a88 / 0x8857e48 -> "ret"
#    (unicorn does not model arm64e return authentication; pacibsp/bti decode as hints)

# stubs implemented in Python, dispatched from UC_HOOK_CODE:
#   0xfffffff008892978  memcpy  -> real byte copy, records (dst, src, n)
#   0xfffffff008892908  bzero   -> zero n bytes (caller passes size in x1)
#   0xfffffff0086d00f4  get-entry -> returns the mocked stats entry / low-QP entry
#   0xfffffff0086cffd4 / 0xfffffff0086d0128  lock / commit -> no-op
#   0xfffffff0086d0340 / 0xfffffff0086d0360 / 0xfffffff0086cfeb0  list begin/end/next -> mocked walk
# every stub returns with  PC = LR.

uc.emu_start(entry, MAGIC, timeout=0)      # MAGIC = 0x7ffffff00; stops on return
```

Mapped mocked regions: stack (`0x200000000`), heap (`0x300000000`, 4 MiB), source blob
(`0x400000000`), ProcessRCParams output (`0x500000000`). The low-QP array is placed at
`THIS+0xeb40` exactly as `Init` indexes it, with three entries and the sentinel at `+0x157b8`.

**Mocked / not modelled (honest limits):**

- the SVERC object's *outer* allocation (`kalloc_type` size and neighbours) is not resolved; only the
  internal layout `0xeb40…0x157b8` is modelled from `Init`;
- `0xfffffff0086d00f4` (entry allocator) is stubbed: it returns entry 0 for the low-QP list head; the
  real allocator could return entry 1 or 2 (the adjacency conclusion is invariant: next entry, else
  sentinel);
- list ops and locking are stubs; `memcpy`/`memset` are Python implementations of the real length
  arguments (the length arithmetic itself is executed by real machine code);
- arm64e PAC/`retab` patched as described; logging disabled;
- no device, no kernel, no kext loading (per safety rules).

---

## 3. Results

### 3.1 AccumulateCBP0Cnt (real loop, `x2=P`, `x3=1`, `x5=lowQP+0x28`)

`idx=0` = plain store path, `idx=1` = read-modify-write path with accumulator pre-filled
`0x0101010101010101`. Both paths produced identical counts/addresses and every written value matched
`composed(src_word)` (idx 0) or `composed(src_word)+old_word` (idx 1) — 0 mismatches over all 16 runs.

| P | writes | bytes | last read starts | source OOB | first OOB write | OOB writes |
|---|---|---|---|---|---|---|
| 0x100 | 256 | 0x800 | src+0x3fc | no | – | 0 |
| 0x122 | 290 | 0x910 | src+0x484 | no (last word of 0x488 blob) | – | 0 |
| 0x123 | 291 | 0x918 | src+0x488 | **yes, 4 B** | – | 0 |
| 0x200 | 512 | 0x1000 | src+0x7fc | yes | – | 0 |
| 0x480 | 1152 | 0x2400 | src+0x11fc | yes | – | 0 (accumulator exactly full) |
| 0x481 | 1153 | 0x2408 | src+0x1200 | yes | `entry+0x2428` | **1** |
| 0x800 | 2048 | 0x4000 | src+0x1ffc | yes | `entry+0x2428` | 896 |
| 0x1000 | 4096 | 0x8000 | src+0x3ffc | yes | `entry+0x2428` | 2944 |

The value function was also checked against the binary's own table at `0xfffffff0072e7320`:
`T[i] == part1by1(i)` for all 256 entries, `max(T)=0x5555`, `T[0xff]=0x5555` → a written word has at
most 32 of 64 bits controlled, always in even bit positions of each 16-bit lane.

### 3.2 Full pipeline UpdateStats → UpdateStaticAreaLowQPMode → Accumulate

One stats entry, blob `+0x480 = P`, `+0x484 = 1`; low-QP entry = `this+0xeb40`.

| P | entry[0x4d0]/[0x4d4] | lowQP max | writes | first OOB | OOB writes | first corrupted fields in next entry |
|---|---|---|---|---|---|---|
| 0x100 | 0x100 / 1 | 0x100 | 258 | – | 0 | – |
| 0x122 | 0x122 / 1 | 0x122 | 292 | – | 0 | – |
| 0x123 | 0x123 / 1 | 0x123 | 293 | – | 0 | – |
| 0x200 | 0x200 / 1 | 0x200 | 514 | – | 0 | – |
| 0x480 | 0x480 / 1 | 0x480 | 1154 | – | 0 | – |
| 0x481 | 0x481 / 1 | 0x481 | 1155 | `next+0x0` | 1 | `next` pointer (8 B) |
| 0x800 | 0x800 / 1 | 0x800 | 2050 | `next+0x0` | 896 | `next`, `prev`, back-ptr, `key`, `max`, acc[0…0x1bd7] |
| 0x1000 | 0x1000 / 1 | 0x1000 | 4098 | `next+0x0` | 2944 | entry 1 entirely, entry 2 entirely, the sentinel at `+0x157b8` and 0x13b0 B past it |

(`writes` includes the `+0x18` key store and the `+0x20` max store; the blob copy inside UpdateStats
is byte-identical to the input blob in every run.)

### 3.3 ProcessRCParams (real length arithmetic, stubbed list + memcpy)

Node found by key, `entry[0x20] = P`, output buffer at `DEST`. The 8 + 0x2400 capacity is the
buffer size implied by the not-found path (`out[4]=0x480; bzero(out+8,0x2400)`); the real caller's
allocation was not reversed here.

| P | memcpy length | bytes past the 0x2408 output buffer |
|---|---|---|
| 0x100 | 0x800 | 0 |
| 0x122 | 0x910 | 0 |
| 0x123 | 0x918 | 0 |
| 0x200 | 0x1000 | 0 |
| 0x480 | 0x2400 | 0 |
| 0x481 | 0x2408 | **8** |
| 0x800 | 0x4000 | 0x1c00 (7168) |
| 0x1000 | 0x8000 | 0x5c00 (23552) |
| 0x80000000 | **0xfffffffc00000000** | sign-extended (`ldrsw x8,[x24,#0x20]; lsl x2,x8,#3`) |

Note `P = 0` (or a product that wraps to 0) is the *safe* case here only by accident: `UpdateArea`
substitutes `0x480` when the max is zero, so the copy is exactly 0x2400.

---

## 4. What exactly is written, where, and the adjacent victim

For `P >= 1` and stats index `i`:

```c
src = entry + 0x50;            // 0x488-byte blob copied from UCInfo+0xe40
dst = lowQP + 0x28;            // lowQP is one of 3 embedded entries
for (k = 0; k < P; k++) {
    u32 w = *(u32 *)(src + 4*k);          // OOB read for k >= 0x123
    u64 c = T[w&0xff] | T[(w>>8)&0xff]<<16 | T[(w>>16)&0xff]<<32 | T[(w>>24)&0xff]<<48;
    if (i == 0) *(u64 *)(dst + 8*k)  = c;                 // first qualifying entry
    else        *(u64 *)(dst + 8*k) += c;                 // later entries (RMW)
}
```

- **k = 0x47f** is the last in-object write (`lowQP+0x2420`).
- **k = 0x480** is the first write past the object, at `lowQP+0x2428` = next entry `+0x0`
  (list `next`). With index 0 it is a wholesale overwrite; with index > 0 it is an add.
- The overflow is forward-only and linear; it walks the whole next entry (0x2428 bytes) and then the
  third, and at `SVERC+0x157b8` it starts on the list sentinel (`+0x0 next`, `+0x8 prev`,
  `+0x10 self`, `+0x18 refcount`).
- `ProcessRCParams` later walks that same list. A corrupted `next` is dereferenced as
  `[node+0x18]` (key compare), `[node+0x20]` (copy length) and `[node+0x28]` (copy source), so the
  first overflow already yields a *kernel read of a chosen-ish address* (only even bits of each
  16-bit lane controllable, max `0x5555` per lane) plus a length-controlled `memcpy` out of it.
  Whether the list insert/unlink (`0xfffffff0086d0128`) then writes through the corrupted `prev/next`
  is plausible but not proven here (**SHAPE**).

---

## 5. Fidelity grading

| Claim | Basis | Grade |
|---|---|---|
| iteration count = `(count*size) mod 2^32`, 8-byte stride, plain vs RMW by index | executed 913.43 code | **PROVEN** |
| written value = byte-wise `part1by1` composed into 16-bit lanes | executed code + full 256-entry table check | **PROVEN** |
| source read extent / OOB at `P=0x123` | executed code, read hook | **PROVEN** |
| first OOB write at `P=0x481` → next entry `+0x0` | executed code, write hook | **PROVEN** |
| ProcessRCParams length `(int32)entry[0x20] << 3`, sign-extended | executed code, memcpy stub receipt | **PROVEN** |
| 3 embedded 0x2428 entries at `+0xeb40`, sentinel at `+0x157b8`, field meanings | zword decompilation of `Init`/`Clear`/`UpdateArea`/`ProcessRCParams` | **CONFIRMED** |
| corruption of list linkage → arbitrary read / later write | inference from list semantics, not executed | **SHAPE** |
| outer SVERC allocation size / heap neighbours | not resolved in this lane | **open** |

No device was touched; all runs were inside the unicorn process.

---

## 6. Reproduce

```bash
V=<workdir>/venv_unicorn/bin/python
cd <workdir>/cbp0
$V experiment.py            # writes results.json (parts A, B, C)
$V dump.py AccumulateCBP0Cnt # disassembly of a function
```

Requires the 913.43 kext at `<samples>/dirtyslide/ave2_270` and
`pip install unicorn capstone` in the venv.
