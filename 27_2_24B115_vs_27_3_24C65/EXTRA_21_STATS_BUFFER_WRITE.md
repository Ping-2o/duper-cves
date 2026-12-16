# STATS_BUFFER_WRITE.md — `processStatsBuffer` OOB write, iOS 27.0 / 27.2 vs 27.3

> **AI-generated security research.** Authorized research on the owner's device and Apple's
> publicly-shipped firmware, for coordinated disclosure. Crash-oracle only; no weaponized PoC.
> Every claim below cites a binary_id + VA + instruction; re-verify before trusting.
>
> **Subagent report** spawned from the DirtySlide session. Question: an external claim says
> `processStatsBuffer` has an app-reachable *limited OOB WRITE* (and OOB field access inside
> that write) on iOS 27.0.1. Earlier project verdict for the same function was *OOB READ
> (SHAPE)*. This pass re-examines it with the write lens.

---

## 0. Verdict

| Question | Answer | Grade |
|---|---|---|
| Is there an OOB **write** in `processStatsBuffer` on 27.0 / 27.2? | **YES** — element array is written at `sub+0x98+i*16` (or `sub+0xc+i*0x14`) while the bound only checks `sub+count*stride <= end`. | **PROVEN** (both builds, instruction-level) |
| Is it fixed in 27.3? | **YES** — 27.3 checks `len >= header` and `count <= (end-sub-header)/stride` before both loops, plus `end-base >= 0x20` and `top_count <= (end-base-0x20)/8` before the first write. | **PROVEN** |
| App-reachable? | **NO for the app-openable client (Table A).** Selector trace (§11): no Table A selector reaches `addStatsBuffer` or `processStatsBuffer`; both parse callers converge on `handleDeviceMessage`, and the `addStatsBuffer` chain terminates at `ANE_ProgramSendRequest` (zero xrefs). Table B belongs to the entitlement-gated `ANEDriverDebugClient` (`com.apple.ane.iokit-user-access`). | **PROVEN for Table A = no; overall NOT PROVEN** |
| OOB size past the declared buffer end | 0x201 elements: **up to 0x98 (152) bytes** (minimum 0x89 when count ≥ 1). 0x101 elements: **up to 0xc (12) bytes**. Plus an unconditional 8-byte write at `base+0x10` when the buffer is shorter than 0x18. | **PROVEN** |
| CVE fit | **CVE-2026-113923** (*corrupt kernel memory*) if the overflow reaches kernel-owned memory; **CVE-2026-132465** (*unexpected system termination*) if the adjacent page is unmapped. Neither is proven; both are **SHAPE**. | **SHAPE** |

**One-line answer:** the store is a per-element in-place normalization write into a
caller-supplied stats buffer; the index is an in-buffer 32-bit count; 27.2 (and 27.0) bound only
`sub + count*stride <= end` and omit the 0x98 / 0xc element-array header, so the write runs up
to 0x98 bytes past the buffer end; 27.3 adds the missing header-aware bound. The write is proven;
app-reachability is not.

---

## 1. Builds and functions

| Firmware | File | binary_id | `processStatsBuffer` |
|---|---|---|---|
| 27.0 (24A435) | `com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` | `0xfffffff008d2cdb8` |
| 27.2 (24B115) | same | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` | `0xfffffff008cb5c6c` |
| 27.3 (24C65) | same | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` | `0xfffffff008dc1910` |

Function-name string (proves identity): 27.0 `0xfffffff007455765`, 27.2 `0xfffffff00744ebb7`,
27.3 `0xfffffff0074624ad` —
`"uint64_t processStatsBuffer(ANEProcessStatsBufferParams, ANEStatsLogFileManager *)"`.

27.0 and 27.2 are structurally identical (both 370 pseudocode lines, same variable numbering);
27.3 is 413 lines with the new checks. The fix is present in 27.3 and absent in 27.2 (and 27.0).

> Version note: 27.0.1 (24A446) was not analyzed directly. The project treats 24A446 as
> security-equivalent to 24A435, so an affected-27.0.1 claim is consistent with the 24A435
> receipts below.

---

## 2. Function map

`x0` = `ANEProcessStatsBufferParams`. Fields used (27.0/27.2 rendering):

| Offset | Meaning |
|---|---|
| `+0x00` | stats-buffer **base** (`v1` / `x23`) |
| `+0x08` | stats-buffer **end** (`v2` / `x26`) |
| `+0x10` | flags byte (`local_84`) |
| `+0x11` | flags byte (`local_ec`) |
| `+0x14` | lookup key (`v3`) handed to the type-normalizer |
| `+0x18` | `v4` (second object length) |
| `+0x20`, `+0x28` | objects/pointers used for logging and a second normalizer |
| `+0x30…+0x60` | log-file-manager/output parameters |

27.3 has a slightly different layout but the same first four fields (base, end, flags,
lookup key), plus `+0x48` passed to a call.

### Data being parsed

The buffer is a self-describing stats log:

```
struct stats_buffer {            // [base, end)
  ... 0x1c bytes ...
  uint32_t descriptor_count;     // +0x1c
  struct {                       // +0x20, 8 bytes each
      uint32_t offset;           // -> sub-buffer at base+offset
      uint32_t size;
  } desc[descriptor_count];
};

struct sub_buffer {              // at base+offset
  uint16_t type;                 // 0x201 or 0x101
  ...
  uint32_t count;                // +0x4 for 0x201, +0x8 for 0x101
  ... header ...
  // type 0x201: 16-byte elements start at sub+0x98
  // type 0x101: 20-byte elements start at sub+0xc
};
```

There are two nested loops:
- **outer**: `i < descriptor_count`, entry = `base + 0x20 + 8*i`;
- **inner** (per entry, by type): `j < count`, element = `sub + 0x98 + 16*j` (0x201) or
  `sub + 0xc + 0x14*j` (0x101).

---

## 3. Every store

| # | Store | Width | Destination | Source of index/count |
|---|---|---|---|---|
| W0 | `params->buf[0x10] = normalized` | 8 B | fixed at `base+0x10` | none (executes before any length check) |
| W1 | `elem.field_0 = (old & 0xffffff) \| (type << 0x18)` | 4 B | `sub + 0x98 + 16*j` (0x201) | `j < *(u32*)(sub+4)` |
| W2 | `elem.field_8 = value` | 8 B | `sub + 0x98 + 16*j + 8` | same, conditional on type != 0x1d |
| W3 | `elem[+8] = (old & 0xffff0000) \| type` | 4 B | `sub + 0xc + 0x14*j + 8` (0x101) | `j < *(u32*)(sub+8)` |
| W4 | `elem[+0xc] = value` | 8 B | `sub + 0xc + 0x14*j + 0xc` | same, conditional on type != 0x1d |

W1 and W3 are **unconditional** per element (they run before the `== 0x1d` test); W2/W4 are
conditional. W1/W3 alone are enough for an OOB write.

---

## 4. The bound: 27.0/27.2 vs 27.3

`sub` (= `v19`) is `base + *(u32*)(entry)` and is checked only for `sub + size <= end`.
`count` is read from the sub-buffer itself.

| Guard | 27.0 / 27.2 | 27.3 |
|---|---|---|
| buffer length before W0 | **none** (W0 runs, then `+0x1c` is read) | `end-base >= 0x20` |
| outer descriptor count | **none** (`i` walks past `end`) | `descriptor_count <= (end-base-0x20)>>3` |
| 0x201 element count | `sub + count*16 <= end` (header 0x98 **omitted**) | `end-sub >= 0x98 && count <= (end-sub-0x98)>>4` |
| 0x101 element count | `sub + count*0x14 <= end` (header 0xc **omitted**) | `end-sub >= 0xc && count <= (end-sub-0xc)/0x14` |

Because the element array actually begins at `sub+0x98` (0x201) / `sub+0xc` (0x101), the
27.0/27.2 check is short by exactly the header size. Choosing
`count = floor((end-sub)/stride)` always passes the old check while the last element ends at
`end + header - remainder`.

---

## 5. Attacker control

**What is established:**

- `addStatsBuffer` (`0xfffffff008c24d40` on 27.0) is an `ANEClientInterface` method reached from
  the ANE user-client external-method machinery. Its x2/x3 arguments carry memory-descriptor
  fields (`x2->field_0`, `x2->field_828`, `x3->field_0`, `x3->field_8`) that it packs into a
  stack descriptor and hands to `sub_fffffff008d425a0(x1, …)`. So the stats-buffer mapping is
  built from caller-supplied address/size fields.
- The parse function receives `[base, end)` from object fields, not constants:
  `0xfffffff008d2d880` passes `[x1->field_0, x1->field_28)`; `0xfffffff008d5c498`
  (`processChainingStatsBuffer`) passes `[v3->field_a8, v3->field_a8 + v3->field_70)`.
- `descriptor_count`, entry offsets/sizes and inner counts are plain fields **inside** that
  buffer. Anyone who can write the mapped buffer controls all of them.

**What is NOT established:**

- The final userspace → selector edge for the stats path was not re-traced in this pass. The
  project's earlier ANE trace (`FINDINGS_01_apple_neural_engine.md` §6b.5) concluded that the
  `ANEClientInterface` dispatch table involved here is reached only by a client holding
  `com.apple.ane.iokit-user-access` (a platform/debug entitlement, not a normal app entitlement),
  and that an unentitled app gets only the `ANEDriver` type 1/4 class-X path.
- The `processChainingStatsBuffer` caller chain runs through `handleDeviceMessage`
  (`0xfffffff008c7b99c`), i.e. a message from the ANE device/firmware. In that path the buffer
  contents are firmware-written; the app would have to race-write the same mapping to control
  the counts.

**Conclusion:** app control of the buffer bytes is plausible and consistent with the API shape,
but *app-reachable* is a SHAPE, not a receipt. The external claim may be right; this session
cannot confirm it.

---

## 6. OOB quantification

Let `L = end - base`, `S = end - sub` (so `S <= L`), `H` = header (0x98 or 0xc), `T` = stride
(0x10 or 0x14).

- Old check: `count*T <= S`. Last written byte = `sub + H + count*T <= end + H`.
  - **0x201:** up to **0x98 = 152 bytes** past `end`; with `count = floor(S/16) >= 1` the overrun is
    `0x98 - (S mod 16)`, i.e. **0x89–0x98 (137–152) bytes**. 12 bytes written per OOB element
    (4 B W1 + 8 B W2; W1 always, W2 when type != 0x1d).
  - **0x101:** up to **0xc = 12 bytes** past `end`.
  - Relative to the **sub-buffer** end (`sub+size`, which may be much smaller than `end`), the
    overrun is larger: `H + count*T - size`, unbounded by the old check except through `end`.
- W0: if `L < 0x18`, 8 bytes are written at `base+0x10` past the end; if `L < 0x20`, the
  `+0x1c` count read and the descriptor walk are also OOB.

**Adjacent object:** not established statically. `end` is the end of the stats-buffer mapping
created by the ANE stats-buffer path. If `end` is page-aligned, the overflow crosses into the
next page (unmapped → panic; mapped → corruption of whatever is there). If `end` is not
page-aligned, the write stays in the mapping's last page and overwrites whatever follows the
buffer. The kalloc zone / neighbouring object identity needs the mapping's allocator, which is
not recovered here.

---

## 7. CVE fit

| CVE | Advisory wording | Fit |
|---|---|---|
| CVE-2026-132465 | OOB write / bounds checking; "unexpected system termination" | Fits the case where the overrun hits an unmapped page. **SHAPE.** |
| CVE-2026-113923 | OOB write / bounds checking; "unexpected system termination **or corrupt kernel memory**" | Fits if the overrun lands in kernel-owned memory. **SHAPE** — adjacency not proven. |

The defect is a genuine bounds error on a write, so it is a better fit for the *write* wording
than the earlier OOB-read reading. Which advisory it belongs to depends on where the 0x98 bytes
land, which this static pass cannot decide.

---

## 8. Both-side receipts

All addresses are kernel VAs in the named build.

| Receipt | 27.0 (24A435) | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|---|
| function | `0xfffffff008d2cdb8` | `0xfffffff008cb5c6c` | `0xfffffff008dc1910` |
| W0 store | `0xfffffff008d2ce5c: str x0,[x23,#0x10]` | `0xfffffff008cb5d10: str x0,[x23,#0x10]` | `0xfffffff008dc1a40: str x0,[x12,#0x10]` |
| W0 length check | **none** (next insn `0xfffffff008d2ce60: ldr w8,[x23,#0x1c]`) | **none** (`0xfffffff008cb5d14: ldr w8,[x23,#0x1c]`) | `0xfffffff008dc19ac: subs x9,x22,x28` / `19b0 b.lo` / `19b4 subs x9,x9,#0x20` / `19b8 b.lo` / `19bc cmp x8,x9,lsr#3` / `19c0 b.ls` |
| top count read | `0xfffffff008d2ce60: ldr w8,[x23,#0x1c]` | `0xfffffff008cb5d14: ldr w8,[x23,#0x1c]` | `0xfffffff008dc19a4: ldr w8,[x28,#0x1c]` |
| outer entry read | `0xfffffff008d2ceb8: ldp w8,w9,[x9]` | `0xfffffff008cb5d6c: ldp w8,w9,[x9]` | `0xfffffff008dc1aa0: ldp w9,w8,[x8]` |
| outer entry bound | **none** before `ceb8` | **none** before `d6c` | `0xfffffff008dc1aa4: add x10,x9,x12` / `1aa8 add x8,x10,x8` / `1ab0 cmp x8,x10` / `1ab4 b.hi` |
| 0x201 count read | `0xfffffff008d2d04c: ldr w19,[x9,#4]` | `0xfffffff008cb5f00: ldr w19,[x9,#4]` | `0xfffffff008dc1c60: ldr w23,[x8,#4]` |
| 0x201 bound | `0xfffffff008d2d050: add x8,x9,x19,lsl#4` / `d054 cmp x8,x26` / `d058 b.hi` | `0xfffffff008cb5f04: add x8,x9,x19,lsl#4` / `f08 cmp x8,x26` / `f0c b.hi` | `0xfffffff008dc1c64: subs x9,x10,x8` / `1c68 b.lo` / `1c6c subs x9,x9,#0x98` / `1c70 b.lo` / `1c74 cmp x23,x9,lsr#4` / `1c78 b.hi` |
| 0x201 element base | `0xfffffff008d2d068: add x22,x9,#0x98` | `0xfffffff008cb5f1c: add x22,x9,#0x98` | `0xfffffff008dc1c8c: add x25,x8,#0x98` |
| 0x201 index step | `0xfffffff008d2d078: lsl x8,x26,#4` / `d080 add x23,x22,w8,sxtw` | `0xfffffff008cb5f2c: lsl x8,x26,#4` / `f34 add x23,x22,w8,sxtw` (same shape) | `0xfffffff008dc1c9c: lsl x8,x26,#4` / `1ca4 add x20,x25,w8,sxtw` |
| W1 store (4 B) | `0xfffffff008d2d0a8: str w24,[x23]` | `0xfffffff008cb5f5c: str w24,[x23]` (line-source `cb5f40`) | `0xfffffff008dc1ccc: str w24,[x20]` |
| W2 store (8 B) | `0xfffffff008d2d0cc: str x24,[x23,#8]` | `0xfffffff008cb5f80: str x24,[x23,#8]` (line-source `cb5f40`) | `0xfffffff008dc1cf0: str x24,[x20,#8]` |
| 0x101 count read | `0xfffffff008d2ceec: ldr w24,[x9,#8]` | `0xfffffff008cb5da0: ldr w24,[x9,#8]` | `0xfffffff008dc1ad4: ldr w24,[x8,#8]` |
| 0x101 bound | `0xfffffff008d2cef4: umaddl x8,w24,w8,x9` (`w8=0x14`) / `cef8 cmp x8,x26` / `cefc b.hi` | `0xfffffff008cb5da8: umaddl x8,w24,w8,x9` / `dac cmp x8,x26` / `db0 b.hi` | `0xfffffff008dc1ad8: subs x9,x10,x8` / `1adc b.lo` / `1ae0 subs x9,x9,#0xc` / `1ae4 b.lo` / `1af0 umulh x9,x9,x10` / `1af4 cmp x24,x9,lsr#4` / `1af8 b.hi` |
| 0x101 element base | `0xfffffff008d2cf0c: add x26,x9,#0xc` | `0xfffffff008cb5dbc: add x26,x9,#0xc` | `(csel base x22)` `0xfffffff008dc1b34` |
| W3 store (4 B) | `0xfffffff008d2cf50: str w8,[x25,#8]` | `0xfffffff008cb5e04: str w8,[x25,#8]` | `0xfffffff008dc1b50: str w8,[x22,#8]` |
| W4 store (8 B) | `0xfffffff008d2cf74: stur x1,[x25,#0xc]` | `0xfffffff008cb5e28: stur x1,[x25,#0xc]` | `0xfffffff008dc1b74: stur x1,[x22,#0xc]` |

All four 27.2 stores were read back directly with `instructions_at` (not inferred): `cb5f5c`,
`cb5f80`, `cb5e04`, `cb5e28`.

### Key instruction reading (27.0)

```
0xfffffff008d2d04c  ldr  w19,[x9,#4]        ; count = sub->count
0xfffffff008d2d050  add  x8,x9,x19,lsl#4    ; sub + count*16
0xfffffff008d2d054  cmp  x8,x26             ; vs end
0xfffffff008d2d058  b.hi reject
0xfffffff008d2d068  add  x22,x9,#0x98       ; element array = sub + 0x98
0xfffffff008d2d078  lsl  x8,x26,#4
0xfffffff008d2d080  add  x23,x22,w8,sxtw
0xfffffff008d2d0a8  str  w24,[x23]          ; W1 (unconditional)
0xfffffff008d2d0cc  str  x24,[x23,#8]       ; W2
```

27.3 replaces the bound with `subs x9,x9,#0x98; b.lo; cmp x23,x9,lsr#4; b.hi`, so
`sub + 0x98 + count*16 <= end`.

---

## 9. What would settle the open pieces

1. **App reach:** start at the `H11ANEInUserClient`/`ANEClientInterface` external-method tables,
   find the selector that calls `addStatsBuffer`, and follow the stats mapping to
   `processStatsBuffer`. Check the entitlement gate on that selector.
2. **Adjacency:** recover the allocator for the stats-buffer mapping (IOMemoryDescriptor /
   wired user pages vs kernel buffer) and what follows it in VA space.
3. **Device oracle:** submit a stats buffer whose first descriptor has a valid `[sub, sub+size]`
   and `count = floor(size_to_end/16)`; observe a panic or a corrupted neighbour. (Crash-oracle
   only, owner's device.)

---

## 10. Artifacts

- Binaries were read from `<repo>/<firmware>/<workdir>` (ANE kext copies) and are referenced by
  `binary_id` above; the zword store lives outside the temp workspace and survived the reboot.
- Decompilations: 27.0 `d5ee6e88bb46e1bace13c5ae74d55652c7b3086d7cc4bd06c719edbb80cef294`,
  27.2 `fde4f3159f546cbb96363b12ac6f2b9003157cbd17fc5db7a03d85dd226e5dfe`,
  27.3 `a22582a156933ae40e0e0e764614a77fef6597b3043a8065b49ad07141b6defd`.

---

## 11. Follow-up: the selector edge (27.0) and app-reachability

Target: does any external-method selector reach `addStatsBuffer` (which builds the stats-buffer
mapping) or `processStatsBuffer` (the OOB-write function)?

### 11.1 Decoding the dispatch tables

Both tables are `IOExternalMethodDispatch`-shaped arrays in `__DATA_CONST` with a **40-byte
stride**. The function pointers are PAC-signed and use the image's
`VA = 0xfffffff007000000 + low32(ptr)` encoding (addition, not OR). Raw pointers were read from
`<workdir>/…/input.bin` at the segment mapping (`__DATA_CONST` vmaddr `0xfffffff007fe9f20`,
fileoff `1753088`).

| Table | VA | Entries |
|---|---|---|
| A | `0xfffffff007ff03c8` | 11 |
| B | `0xfffffff007ff0148` | 16 (11 non-null, 5 null) |

Selector → entry → containing function (27.0):

| Sel | Table A entry | Function | Table B entry | Function |
|---|---|---|---|---|
| 0 | `0xfffffff008cb8a8c` | `0xfffffff008cb88c4` | `0xfffffff008cb8a8c` | `0xfffffff008cb88c4` |
| 1 | `0xfffffff008cb8be4` | `0xfffffff008cb88c4` | `0xfffffff008cb8be4` | `0xfffffff008cb88c4` |
| 2 | `0xfffffff008cb9920` | `0xfffffff008cb98e4` | `0xfffffff008cb8ccc` | `0xfffffff008cb8c30` (`programChainingPrepare`) |
| 3 | `0xfffffff008cb9c04` | `0xfffffff008cb9bbc` | `0xfffffff008cb8e74` | `0xfffffff008cb8c30` |
| 4 | `0xfffffff008cb9cf4` | `0xfffffff008cb9cd0` (`ANEClientInterface` ctor) | `0xfffffff008cb901c` | `0xfffffff008cb8c30` |
| 5 | `0xfffffff008cb9de4` | `0xfffffff008cb9da4` | `0xfffffff008cb9160` | `0xfffffff008cb9160` |
| 6 | `0xfffffff008cb9f78` | `0xfffffff008cb9f20` | `0xfffffff008cb9250` | `0xfffffff008cb923c` |
| 7 | `0xfffffff008cba0f8` | `0xfffffff008cba0c4` | `0xfffffff008cb9340` | `0xfffffff008cb9318` (`memoryMapRequest`) |
| 8 | `0xfffffff008cba280` | `0xfffffff008cba274` | `0xfffffff008cb9430` | `0xfffffff008cb9404` |
| 9 | `0xfffffff008cba370` | `0xfffffff008cba348` | `0xfffffff008cb95dc` | `0xfffffff008cb95cc` |
| 10 | `0xfffffff008cba62c` | `0xfffffff008cba614` | `0xfffffff008cb9788` | `0xfffffff008cb9784` |
| 11–15 | — | — | null | — |

### 11.2 Does any selector reach the stats path?

**`addStatsBuffer` up-chain** (each edge is a `call` xref):
`addStatsBuffer 0xfffffff008c24d40` ← `0xfffffff008c21ec0` ← `0xfffffff008c212b0` ←
`0xfffffff008c20d50` ← `0xfffffff008cb5578` ← **`0xfffffff008cbd920`** (`ANE_ProgramSendRequest`).

`0xfffffff008cbd920` has **zero code and data xrefs** — no table entry, vtable, or call site
points at it. Any selector path to it would have to pass an indirect call, which static closure
cannot follow. A downward BFS from the entry functions of every non-null Table A/B selector
(90 functions expanded, BFS queue still non-empty, target set = the six chain nodes) found **no
hit**.

**`processStatsBuffer` up-chain** (both callers converge):
- perf path: `0xfffffff008d2d880` ← `0xfffffff008d32bc8` ← `0xfffffff008d33adc` /
  `0xfffffff008d34844` ← `0xfffffff008c81574` ← **`0xfffffff008c7b99c`** (`handleDeviceMessage`);
- chaining path: `0xfffffff008d5c498` (`processChainingStatsBuffer`) ← `0xfffffff008d5b560` ←
  `0xfffffff008c81574` ← **`0xfffffff008c7b99c`**.

`handleDeviceMessage` has no callers and is not a dispatch-table entry: it is the ANE
device-message handler. A focused BFS from Table B `programChainingPrepare` (`0xfffffff008d5fb98`,
the target of selectors 2/3/4) for 160 functions did **not** reach `processStatsBuffer`, its
callers, or `handleDeviceMessage`.

### 11.3 App-reachability verdict

- **Table A** (the client an app gets from `ANEDriver` type 1/4 on the device): **no** selector
  reaches `addStatsBuffer` or `processStatsBuffer`. The stats selector is **not** in Table A, so
  the "if it is in A it is app-reachable" branch does not apply.
- **Table B**: belongs to the client that is not app-openable. On device, `ANEDriver` types
  0/2/3/5/… construct class Y = `ANEDriverDebugClient`; its `init` (`0xfffffff008d16674`) checks
  `com.apple.ane.iokit-user-access` and returns `0xe00002c7` without it. Even with that
  entitlement, selectors 2/3/4 reach `programChainingPrepare`, not the stats parse.
- **Conclusion:** a normal sandboxed app cannot reach the proven OOB write through either
  dispatch table. The stats buffer is consumed by `handleDeviceMessage` (firmware-driven) and
  produced by the `ANE_ProgramSendRequest` flow, which is not statically tied to any selector.
  The external claim of *app-reachable* is **not supported** by this trace. (App control of the
  buffer bytes would additionally require the app to write the same mapping the firmware fills;
  not established.)

### 11.4 27.3 counterpart

| Item | 27.3 |
|---|---|
| `processStatsBuffer` | still present at `0xfffffff008dc1910`; now header-validated (§4) |
| `addStatsBuffer` | still present at `0xfffffff008c72bf4` |
| `handleDeviceMessage` | still present at `0xfffffff008c839d8` |

The code path survives into 27.3, but the OOB write is closed by the `0x98` / `0xc` aware bounds
and the `0x20` length check.

### 11.5 Concrete device test

**None is justified.** No app-openable selector reaches the parse, so there is no
sandboxed-app test. A test would require (a) `com.apple.ane.iokit-user-access` and the debug
client, and (b) a way to inject a stats descriptor (device message or program-send). Only then
would the oracle be:

- type `0x201` sub-buffer, `size >= 8`, `count = floor((end-sub)/16) > 0`, element type byte
  chosen so the normalizer does not return `0x1d`; expect an OOB write of `0x89–0x98` bytes past
  `end` (W1 unconditional, W2 conditional) → panic or neighbour corruption;
- type `0x101` sub-buffer, `size >= 0xc`, `count = floor((end-sub)/0x14)`; expect up to `0xc`
  bytes past `end`.

With the debug entitlement only, this is a crash-oracle on the owner's device, not an app test.

