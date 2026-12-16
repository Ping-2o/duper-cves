# R2_ANE_OOB_READ.md — OOB-read hunt in AppleH16ANEInterface, iOS 27.2 → 27.3

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the owner's device and Apple's
> publicly-shipped firmware, for coordinated disclosure. Static only; no device oracle was run.
> Every claim cites a checkable artifact (binary ID, VA, verbatim instruction or pseudocode);
> re-verify before trusting. Nothing here is a weapon.
>
> Subagent report (fixdiff 27.2 → 27.3). Question: **loads whose address is computed from a
> count/index/length that comes from the user-client request or the program image, with the
> index not bounded before the load** — and whether 27.3 added the missing bound.

## 0. Verdict

| # | Candidate | 27.3 check new? | Read proven? | Data to userspace? | Grade |
|---|---|---|---|---|---|
| C1 | `processStatsBuffer` descriptor walk + element array (stats buffer) | **YES**, header-aware bounds | **YES** (both sides, read-modify-write) | not proven | **PROVEN** defect; reach **SHAPE** |
| C2 | uANE program-info: SNE symbol-name index before a global-table load | **YES** (new message; guard not isolated) | 27.3 side only | no (logged) | **SHAPE** |
| C3 | `setBar`: BAR index before `[x0+0x30+idx*4]` store | 27.3 side proven; 27.2 counterpart not paired | write, not read | n/a | **SHAPE** |
| N1 | `ANECValidateMutableProcedureInfo` blob-offset validation | **NO** — identical checks in 27.2 | n/a | n/a | **NEGATIVE** |
| N2 | `programTaskManager` enqueue size bound | 27.3 string only | size bound on HW register fields, not a load index | n/a | **NEGATIVE (for reads)** |

**One-line answer:** the only OOB **read** with a both-side instruction receipt is
`processStatsBuffer` (C1): 27.2 reads the descriptor count and walks `base+0x20+8*i` with no
length check, and bounds the element array as `sub + count*stride <= end` while the array
actually starts `0x98` bytes later; 27.3 adds the missing length checks. Reachability of the
stats path is entitlement-gated and unproven (see §3.4), and no receipt shows the OOB data
being copied back to an app-visible buffer.

---

## 1. Binaries, tool, method

| side | artifact | binary_id |
|---|---|---|
| 27.2 | `<repo>/<firmware>/<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `<repo>/<firmware>/<workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| 27.0 (cross-check) | `<repo>/<firmware>/<workdir>/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` |

Tool: zword MCP (own store), one binary analysed at a time. Methods used: `find_string` (the
string index is complete on both builds), `decompile`, `instructions_at`, `callers`, `xrefs`.

The hunt is **string-diff led**: a missing bound that Apple fixes almost always gets a new
refusal message, so I first enumerated every 27.3 bound/failure string, then checked which of
them has **no** 27.2 counterpart (case-sensitively), then walked each new string back to its
guard instructions and asked whether the guarded access is a load with an attacker-influenced
index.

Method nuance worth recording (cost me a wrong intermediate list): `find_string` is
case-sensitive by default, and its results are under `strings` (not `matches`). A first pass
with capitalised queries and the wrong result key produced four false "new" strings. All
presence claims below are from the corrected, exact-case query.

---

## 2. String census (both builds)

Queried in 27.3 and then for presence in 27.2 (exact case, substring). Of ~40 bound-related
strings, only these have **no** 27.2 counterpart:

| String | 27.2 | 27.3 | Function (27.3) |
|---|---|---|---|
| `uANE: SNE variable symbol name is outside the macho` | 0 | 1 | `0xfffffff008db5f48` (`uANEProgramInfoParse`) |
| `uANE: BAR %u is beyond the %u the uANE has` | 0 | 1 | `0xfffffff008ce66fc` (`setBar`) |
| `enqueue size too large (nd %llu, tasks %llu units)` | 0 | 1 | `0xfffffff008cf68f0` (`programTaskManager`) |
| `%s: plane id %u out of range` | 0 | 1 | `0xfffffff008cd4ed0` (known, PLANE_ID family) |
| `liveInParam offset ... outside its buffer` | 0 | 3 | `0xfffffff008d7e964` (known, LIVEINPARAM family) |
| `Tile regions outside plane` | 0 | 1 | `0xfffffff008d614b0` (known, TILE family) |

Present in **both** builds (therefore not fixes, whatever their severity): `Out of range
procedure count`, `Out of range procedure segment index`, `Out of range TD address`,
`Out of range erroneous tdSize`, `Out of range procedure index`, `Procedure %u input/output
symbol index %u out of range, totInputBuffers`, `total i/o buffers calculation overflowed`,
`Overflow in program loader, while updating seg_prop_buf->size` / `td_prop_buf->size`,
`Kernel split section [%u] out of bounds`, `mutable weight index too large`,
`Terminal endpoint message offset/size out of bounds`, `Invalid offset[...] and size[...] for
endpoint`, `access outside of runtime section data`, `pointer overflow in MutableProcedureInfo`,
`Out of range segment id`, `Buffer count: %u exceeds max allowed`, `Number of procedures (%u)
is either 0 or exceeds max`.

---

## 3. C1 — `processStatsBuffer` (the one proven OOB read)

Functions: 27.2 `0xfffffff008cb5c6c`, 27.3 `0xfffffff008dc1910`. Companion write-lens report:
`../21_ane_stats/STATS_BUFFER_WRITE.md` (this section independently re-reads the read side
from the binaries).

`x23`/`x28` = params object; `[+0x00]` = stats-buffer base, `[+0x08]` = end, `[+0x1c]` =
descriptor count. The buffer is self-describing; the counts are fields **inside** it.

### 3.1 Descriptor walk (pure read)

```
27.2                                      27.3
0xfffffff008cb5d10  str x0,[x23,#0x10]     0xfffffff008dc19a4  ldr  w8,[x28,#0x1c]
0xfffffff008cb5d14  ldr w8,[x23,#0x1c]     0xfffffff008dc19ac  subs x9,x22,x28      ; end-base
0xfffffff008cb5d18  cbz w8,$+0x3b0         0xfffffff008dc19b0  b.lo reject
0xfffffff008cb5d30  add x8,x23,#0x20       0xfffffff008dc19b4  subs x9,x9,#0x20
0xfffffff008cb5d58  add x9,x8,x11,lsl #3   0xfffffff008dc19b8  b.lo reject
0xfffffff008cb5d6c  ldp w8,w9,[x9]         0xfffffff008dc19bc  cmp  x8,x9,lsr #3
                                          0xfffffff008dc19c0  b.ls ok
```

27.2 reads the count at `+0x1c` and the descriptor at `base+0x20+8*i` with **no check that the
count fits the buffer** (only `count != 0`). 27.3 requires `end-base >= 0x20` and
`count <= (end-base-0x20)>>3`. The descriptor fields (`w8` = offset, `w9` = size) are then
used to form the sub-buffer pointer, which *is* checked against `end` afterwards
(`0xfffffff008cb5d78 cmp x9,x26 / b.hi`) — so the OOB is the descriptor `ldp` itself, not the
sub-buffer.

### 3.2 Element array (read-modify-write)

```
27.2
0xfffffff008cb5efc  add x9,x23,x8
0xfffffff008cb5f00  ldr w19,[x9,#0x4]       ; count = sub->count
0xfffffff008cb5f04  add x8,x9,x19,lsl #4    ; sub + count*16
0xfffffff008cb5f08  cmp x8,x26              ; vs end
0xfffffff008cb5f0c  b.hi reject
0xfffffff008cb5f10  cbz w19,... 
0xfffffff008cb5f1c  add x22,x9,#0x98        ; element array actually starts here

27.3
0xfffffff008dc1c60  ldr  w23,[x8,#0x4]      ; count
0xfffffff008dc1c64  subs x9,x10,x8          ; end-sub
0xfffffff008dc1c68  b.lo reject
0xfffffff008dc1c6c  subs x9,x9,#0x98
0xfffffff008dc1c70  b.lo reject
0xfffffff008dc1c74  cmp  x23,x9,lsr #4
0xfffffff008dc1c78  b.hi reject
```

The 27.2 bound omits the `0x98` header, so `count = floor((end-sub)/16)` passes while the last
element ends at `end + 0x98 - (S mod 16)` (up to 152 bytes past the buffer). Per element the
code loads the type/fields and stores the normalised values back at the same OOB address
(27.2 `0xfffffff008cb5f5c str w24,[x23]`, `0xfffffff008cb5f80 str x24,[x23,#8]`). Reads and
writes are therefore both OOB.

### 3.3 Attacker control and leak question

- Control of the buffer **bytes** is plausible: `addStatsBuffer` packs memory-descriptor
  fields (`x2->field_0`, `x2->field_828`, `x3->field_0`, `x3->field_8`) into the mapping, and
  the counts are plain fields of that buffer.
- **Data to userspace: not proven.** The OOB-loaded values are used as loop counts/offsets and
  the normalised result is stored back to the *same* OOB address. I found no receipt of a copy
  into the in-bounds (app-visible) part of the buffer. If the mapping is app-mapped and the
  overflow stays inside it, an app could read the residual bytes afterwards; that is a
  hypothesis, not a receipt.

### 3.4 Reachability

Per the earlier ANE trace (`27_2_24B115_vs_27_3_24C65/FINDINGS_01_apple_neural_engine.md`,
ANE_TRIGGER_PATH §6b.5): the `ANEClientInterface` dispatch path that reaches the stats buffer
requires `com.apple.ane.iokit-user-access` (a platform/debug entitlement), and one parse path
is fed by `handleDeviceMessage` (firmware) rather than the app. **Not app-reachable by a
normal app on the evidence so far**; grade SHAPE.

---

## 4. C2 / C3 — new uANE checks (27.3 side proven, 27.2 pairing unresolved)

### 4.1 C2: SNE symbol-name bound

- New message `uANE: SNE variable symbol name is outside the macho` at
  `0xfffffff0074a3444`, logged from `0xfffffff008db7580` inside `uANEProgramInfoParse`
  (`0xfffffff008db5f48`, extent `0xfffffff008db79a0`).
- The logging block at `0xfffffff008db7550` is entered from exactly one branch,
  `0xfffffff008db73b0 b.hi` (searched `* ->0xfffffff008db7550`). The guarded sequence is:

```
0xfffffff008db73a0  adrp x8, $+0x2b8f000
0xfffffff008db73a4  add  x8, x8, #0xf20        ; g_fffffff00b946f20
0xfffffff008db73a8  ldr  w8, [x8]              ; index
0xfffffff008db73ac  cmp  w8, #0x3
0xfffffff008db73b0  b.hi reject                ; -> logs the SNE message
0xfffffff008db73b4  adrp x9, $-0xd9c000
0xfffffff008db73b8  add  x9, x9, #0xf8         ; table 0xfffffff00801b0f8
0xfffffff008db73bc  lsl  x8, x8, #0x3
0xfffffff008db73c0  cmp  x8, w8, sxtw
0xfffffff008db73c4  add  x10, x9, w8, sxtw
0xfffffff008db73c8  add  x16, x9, x8
0xfffffff008db73cc  movk x16, #0x2bad, lsl #48
0xfffffff008db73d0  csel x10, x10, x16, eq       ; index x10, then ldr x8,[x10]
```

- **What is proven:** 27.3 bounds a small global index (`<= 3`) before a PAC-authenticated
  table load, and rejects with the SNE message.
- **What is NOT proven:** that the index comes from the app/program image, and that 27.2 lacks
  the same bound. The whole uANE program/task-manager area was refactored between builds
  (`uANEProgramInfoParse`, `buildBarTable`, `setBar`, `uANE0/1`, `programTaskManager` all have
  **0** occurrences in the 27.2 string table), so a 27.2 counterpart could not be paired by
  name or message. Absence of the message is not proof of absence of the check.

### 4.2 C3: BAR index bound (byproduct, a write)

`setBar` `0xfffffff008ce66fc`:

```
0xfffffff008ce6714  cmp  w2, #0x0
0xfffffff008ce6718  cinc w8, w1, ne          ; idx + (is32 ? 0 : 1)
0xfffffff008ce671c  cmp  w8, #0x80
0xfffffff008ce6720  b.lo accept
...
0xfffffff008ce67a8  add  x9, x0, #0x30
0xfffffff008ce67ac  str  w3, [x9, w1, uxtw #2]        ; BAR[idx]
0xfffffff008ce67bc  str  w8, [x9, w10, uxtw #2]       ; BAR[idx+1]
```

Pre-fix (if unpaired 27.2 lacks it) this would be a 4/8-byte write at `x0+0x30+idx*4` with a
32-bit index. It is a **write**, not a read, so it is listed only as a byproduct; it is not the
deliverable's target. Same pairing limitation as C2.

---

## 5. Negatives (checked surface)

| Surface | Checked | Result |
|---|---|---|
| `ANECValidateMutableProcedureInfo` | full decompile 27.2 `0xfffffff008ce0c74` vs 27.3 `0xfffffff008cae7bc` | **Identical check set** on both sides: `v12+0x18` wrap and `> x1` bound before the inner load, `field_0 >= v6`, `field_8+field_10` wrap and `> x1`. The "pointer overflow in MutableProcedureInfo" strings exist in both builds. **Not a fix.** |
| `programTaskManager` enqueue `0xfffffff008cf68f0` | decompile 27.3 around `0xfffffff008cf6c1c` | New check `if (x2 > 0x3f0 || x4 >= 0x3ffffd) reject` on nd/tasks sizes before masked HW-register writes (`0x1018`, `0x101c`). Bounds a size field, not a load index → not an OOB-read candidate. 27.2 counterpart not paired (same refactor). |
| Bound strings present in both builds | §2 list | Pre-existing checks, not 27.3 fixes. |
| `search_instructions` on both ANE binaries | `ldr w, mem:disp=0x1c`, `cmp w, imm=0x3`, linear and auto | Returned 0 hits even for sequences that verifiably exist (e.g. `0xfffffff008dc19a4 ldr w8,[x28,#0x1c]`). The store has no sweep for these binaries and the function index is partial, so pattern search is unreliable here. I therefore used `decompile`/`instructions_at`/`find_string`, which do work. **This is a tool limitation, not a negative result about the binaries.** |

Functions fully or partially scanned this session: `0xfffffff008cb5c6c`/`0xfffffff008dc1910`
(stats), `0xfffffff008ce0c74`/`0xfffffff008cae7bc` (mutable proc info), `0xfffffff008ce66fc`
(setBar), `0xfffffff008cf68f0` (enqueue), `0xfffffff008db5f48` (program info, partial), plus
the string census over both builds.

---

## 6. Ranking and what would settle it

1. **C1 stats buffer** — strongest: both-side instruction receipt, real OOB read of a
   self-described buffer whose counts are data-controlled. Blocked on reach (entitlement) and
   on the leak question.
2. **C2 SNE symbol-name** — real new 27.3 guard on a table load, but index origin and 27.2
   absence are open.
3. **C3 BAR** — a write bound; out of scope for reads.

Next steps that would move each: for C1, re-trace `addStatsBuffer` → selector → entitlement
gate and the allocator of the stats mapping; for C2, obtain a 27.2 function index that covers
the renamed uANE parser (or a Binary Ninja view) and pair `0xfffffff008db5f48`, then read the
27.2 code at the paired site; for C3, the same pairing.

## 7. Reproduce

```sh
zword decompile 68cb3651...e072f 0xfffffff008cb5c6c --store $STORE --text
zword decompile 12fe62e1...30cfed 0xfffffff008dc1910 --store $STORE --text
zword instructions-at 68cb3651...e072f 0xfffffff008cb5d00 --store $STORE --count 32
zword instructions-at 12fe62e1...30cfed 0xfffffff008dc19a0 --store $STORE --count 24
zword instructions-at 12fe62e1...30cfed 0xfffffff008ce66fc --store $STORE --count 28
zword find-string 12fe62e1...30cfed 'SNE variable symbol name' --store $STORE
zword find-string 68cb3651...e072f 'macho' --store $STORE
```
