# K3_FIXED_COPY_SWEEP.md — kernel-write-shaped copy sweep of AppleH16ANEInterface

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on the
> owner's device and Apple's publicly shipped firmware, coordinated disclosure, crash-oracle PoCs
> only. Every claim cites a checkable artifact; re-verify before trusting. Static analysis only.

Target: `com.apple.driver.AppleH16ANEInterface`, **27.2 (24B115)** as the primary build, cross-checked
against **27.3 (24C65)** and **27.0 (24A435)**.

Paths (placeholders): `<work>/ane/<build>/com.apple.driver.AppleH16ANEInterface` (the three kexts),
`<fw>/iPhone17,5/kernelcache.release.v59.decompressed` (the 24B115 kernelcache used only to resolve
the kext's imported stubs; it is the owner's own firmware dump).

Binary IDs: 27.2 `68cb3651…e072f`, 27.3 `12fe62e1…30cfed`, 27.0 `b951012f…d17d27b`.

---

## 0. Summary

- The 27.2 kext has **298 import stubs** (`__auth_stubs`) backed by 298 `__auth_got` slots, resolving
  to **297 distinct kernel functions**. Every stub was decoded and every target was disassembled
  (48 instructions each) inside the 24B115 kernelcache.
- Five copy-family primitives were identified by their kernel implementations
  (§2): **memmove/memcpy** (two stubs), **memset**, **strlcpy**, **strncpy**. Together they account
  for **219 direct-branch call sites** (235 distinct call lines) in **118 functions**.
- Length classification of the 235 call lines: **103 constant**, **129 register/field-derived**,
  **3 unresolved** (decompiler emitted `/* unknown arguments */`).
- **No kernel OOB write was proven.** Every site that was traced to its destination (§4) either
  allocates and copies the same size, or has a pre-check on the same quantity that sizes the
  destination, or writes a fixed amount into a larger fixed frame/object.
- **No 27.3 fix was found at a copy site.** Of the 48 copy-site functions that 27.3 changed, the
  ones examined added checks that are unrelated to the copy length, or restructured the same
  arithmetic; one apparent "new check" (§4.1) was already present in 27.2.
- Six families remain **OPEN** because the destination allocation could not be attributed;
  they are ranked in §5. The highest-value open item is `0xfffffff008ccb284`
  (external-method memory-map family, length `*(uint32_t*)(x1 + 0x102) << 4` written to `v3 + 0xa0`).

---

## 1. Method and tooling

1. `zword` v0.2.2 (MCP + CLI), store `<work>/ane/.zword`.
2. Mach-O section walk of the 27.2 kext (`__TEXT_EXEC.__text`, `__auth_stubs`,
   `__DATA_CONST.__auth_got`) with a small Python reader
   (`<work>/kwrite/decode_stubs.py`, `stub_calls.py`, `sites.py`).
3. Kernelcache resolution: `zword kernel <kc> --view pointer --address <auth_got slot>` proves the
   chained-fixup target of a slot (`provenance: chained_fixup`, `target_image: com.apple.kernel`);
   `zword instructions-at <kernel fileset view> <addr> --count 48` disassembles each target.
4. Whole-image pseudocode: `zword sweep-prepare` + `sweep-run --all --workers 4` +
   `sweep-export` for both builds (27.2: 5,391 published / 192 partial / 4,688 unexplored bytes;
   27.3: 5,634 functions in the existing sweep). Pairs from
   `zword diff 27.2 27.3` (diff `eb31c073…`: matched 3813, changed 1096, identical 2717,
   added 1358, removed 1119).

---

## 2. Identifying the copy primitives (receipts)

Each `__auth_stubs` entry is 16 bytes: `adrp x17, page; add x17, x17, #imm; ldr x16, [x17];
braa x16, x17`. Decoding the `add` immediate for stub *k* yields `__auth_got + 8k` exactly
(verified for the first four: `0xfffffff008da1064 → 0xfffffff0080178d0`, …). The slot value is an
arm64e chained fixup: `target = 0xfffffff007004000 + (raw & 0xffffffff)` (kernel base from
`zword kernel … --view summary`). Spot receipt: slot `0xfffffff0080178d0`, raw
`0x8011000004317778` → target `0xfffffff00b31b778`, confirmed by `--view pointer`
(`target: 18446744005177882488` = `0xfffffff00b31b778`, `target_image: com.apple.kernel`).

Names were recovered from the **code at the target**, not from symbols (the kext and kernel are
stripped):

| primitive | kernel target | receipt | kext stub(s) | call sites |
|---|---|---|---|---|
| memmove/memcpy | `0xfffffff00b484070` | prologue does the overlap test `sub x3,x0,x1; cmp x3,x2; b.lo` then 0x20/0x40-byte `ldp/stp` forward and backward copies; the kernel's own `strlcpy` calls it at `0xfffffff008d64894` / `0xfffffff008d648b0` to perform its copy | `0xfffffff008da1de4`, `0xfffffff008da1df4` | 66 + 68 |
| memset | `0xfffffff00b484220` | `mov x2,x1; eor x1,x1,x1; … stp x1,x1` chunks plus `sys #0x3, c7, c4, #1` (DC ZVA) | `0xfffffff008da1ba4` | 30 |
| strlcpy | `0xfffffff00ad64854` | calls strlen `0xfffffff00aba99b0`, compares, copies, NUL-terminates | `0xfffffff008da1f54` | 49 |
| strncpy | `0xfffffff00ad6467c` | byte loop with `subs x9, x9, #1` and NUL fill | `0xfffffff008da1f44` | 6 |
| (context) memcmp | `0xfffffff00ad641b0`, `0xfffffff00aba9a30` | byte loop / 16-byte vector compare | – | – |
| (context) strlen | `0xfffffff00aba99b0` | 16-byte vector zero-byte scan | – | – |

The two memcpy stubs point at the same kernel routine; the kext's compiler emits both entries.
The `(dst, src, len)` argument mapping is AAPCS64 `x0, x1, x2`; the decompiler labels many calls
`/* arguments inferred */`, so the spot checks in §4 were confirmed against the instruction
stream where it mattered.

**Not covered by this primitive set:** `copyin`/`copyout` (no `ldtr/sttr` or user-address test
appears in the first 48 instructions of any of the 297 targets, but that is not a proof they are
absent) and the `printf`/`snprintf` family (a format-string write surface that this sweep did not
analyze). Both are recorded as limits, §7.

---

## 3. Inventory

| kind | call lines | bl sites |
|---|---|---|
| memcpy/memmove | 141 | 134 |
| memset | 30 | 30 |
| strlcpy | 58 | 49 |
| strncpy | 6 | 6 |
| **total** | **235** | **219** |

(call lines > sites because one site can dominate several inlined call blocks after tail merging;
118 distinct functions contain the sites.)

Constant-length call lines, largest first (the rows most relevant to "FIXED length into a smaller
destination"):

| kind | function | length | destination |
|---|---|---|---|
| memset | `0xfffffff008caab68` | `0x1ac918` | `v4` |
| memset | `0xfffffff008c81cb4` | `0x40000` | `*(uint64_t*)(*(uint64_t*)v555 + 0x38)` |
| memcpy | `0xfffffff008c65e20` | `0x37f8` | `v15` |
| memset | `0xfffffff008c66594` | `0x37f8` | `*(uint64_t*)(v9 + 8)` |
| memset | `0xfffffff008c81cb4` | `0x2fd0` | `v13 + 0xa38` |
| memcpy | `0xfffffff008c5bf04` | `0xe78` | `v23` |
| memset | `0xfffffff008c5fe38` | `0xe78` | `v7`, `v8` |
| memset | `0xfffffff008ca9928` | `0xd88` | `v4` |
| memcpy | `0xfffffff008cc3574` | `0xb40` | `v76` |
| memset | `0xfffffff008d300c8`, `0xfffffff008d388d8`, `0xfffffff008d4cb84` | `0x800` | various |
| strlcpy | `0xfffffff008d33b50`, `0xfffffff008d4b2a0` | `0x800` | `x0 + 0x6fa`, `x0 + 0xefa` |
| memcpy | `0xfffffff008d10704` | `0x470` | `v116 + 0x28` |
| memset | `0xfffffff008d9a634` | `0x40c` | `sp - 0x464` (frame-relative; actual `sp + 0x4c`) |
| memcpy | `0xfffffff008d34f2c`, `0xfffffff008d4bc84` | `0x400` | `x0 + 0x2ba` |
| memcpy | `0xfffffff008d97e98` | `0x258` | `*(uint64_t*)(*(uint64_t*)(…) + 0xa8)` (×4) |
| memcpy | `0xfffffff008c6106c`, `0xfffffff008c61288` | `0x188` | `x1`, `*(x0->field_20 + 8) + 0x28` |
| memcpy | `0xfffffff008c6681c` | `0x1bc` | `v4[3]`, `x1` |

Full 235-row table: Appendix A.

---

## 4. Checked candidates (both-side receipts)

Each row: the 27.2 copy, the destination's origin, and the both-build verdict.

### 4.1 `0xfffffff008c5c8a8` → 27.3 `0xfffffff008d07a3c` (sim 975) — NEGATIVE
`memset(v46, 0xc08)`. The destination `v46` comes from `sub_fffffff008da15b4(x2, 0xc08, 3, x4)`
(a memory-descriptor map of 0xc08 bytes), and the preceding guard is
`if ((uint32_t)x3 != 0xc08) { …log…; return 0xe00002c2; }` **in 27.2 as well as 27.3**.
The 0xc08 write is exactly the mapped size. A pair-diff triage that only reads 4 lines of context
can mistake the 27.3 rendering for a new check; it is not new.

### 4.2 `0xfffffff008c9b014` → 27.3 `0xfffffff008d51614` (sim 561) — NEGATIVE
```
uint64_t v10 = sub_fffffff008da1104(x2 << 5);   // allocate x2<<5
*(uint64_t*)(v3 + 0x28) = v10;
if (v10 == 0) { … }
sub_fffffff008da1df4(v10, x1, x2 << 5);          // copy x2<<5
```
Allocate-then-copy the same size; 27.3 keeps the same shape (`sub_fffffff008dd619c(x2 << 5)` then
`sub_fffffff008dd6edc(v7, x1, x2 << 5)`). Low similarity is a rewrite, not a bounds change at the copy.

### 4.3 `0xfffffff008c71634` (`ANE_LoadFirmware_gated`) → 27.3 `0xfffffff008d19224` (sim 930) — NEGATIVE
```
if ((uint32_t)x2 - 1 >= *(uint32_t*)(x0[0x2f] + 0x144)) { … return 0xe00002db; }   // x2 <= field
v12 = sub_fffffff008da15b4(x1, (uint32_t)x2, 2, x4);  v11 = map(v12, 0x1000);
memset(*(uint64_t*)(x0[0x130] + 0x38), *(uint32_t*)(x0[0x2f] + 0x144));   // same field
memcpy(*(uint64_t*)(x0[0x130] + 0x38), v34, (uint32_t)x2);               // x2 <= field
```
The destination is zeroed with the same quantity that bounds `x2`, so the copy cannot exceed the
buffer as long as `x0[0x130]+0x38` is the `field`-sized allocation the memset implies. No OOB shown.

### 4.4 `0xfffffff008c6abdc` → 27.3 `0xfffffff008d0f498` (sim 831) — NEGATIVE
```
uint32_t v228 = *(uint32_t*)v5;
*(uint32_t*)(v222 + 0x783) = v228 << 8;                    // 32-bit field
v55 = sub_fffffff008da1104((uint64_t)v228 << 8);           // 64-bit allocation
*(uint64_t*)(x0 + 0x1082) = v55;
memcpy(*(uint64_t*)(x0 + 0x1082), v237, *(uint32_t*)(v222 + 0x783));  // truncated length
```
The copy length is the 32-bit truncation of the allocation size, so it is ≤ the allocation.
Ring walking later uses `field_0` stride 0x100 on the same buffer, consistent with a 0x100-slot ring.
No OOB shown.

### 4.5 `0xfffffff008d4cddc` → 27.3 `0xfffffff008d8af08` (sim 537) — NEGATIVE
0x400-byte ring append: `v18 = field_8 - field_0` (used bytes ≤ 0x400) is copied into a temporary
buffer whose size is `max(v5>>1, 0x100) << 2 ≥ 0x400`. 27.3 has the same arithmetic with the
`v5 >= 0x3fd` branch inverted into an if/else; no clamp was added.

### 4.6 `0xfffffff008d9a634` (stack) — NEGATIVE
`memset` at `0xfffffff008d9a69c`: instruction-level receipt `add x0, sp, #0x4c; mov w1, #0x40c;
bl memset`. The function's frame is `0x50 + 0x460 = 0x4b0`, so the write spans `[sp+0x4c, sp+0x458)`,
inside the frame. (The pseudocode rendered the same write as `sp - 0x464`; the decompiler's `sp`
there is not the post-prologue stack pointer, so stack rows must be checked on instructions.)

### 4.7 `0xfffffff008d3cdd0` → 27.3 `0xfffffff008d79228` (sim 979) — NEGATIVE
`memcpy(x1[0x13], v1[0x13], v49 * 0xb40)` where `v49 = min(x1[0x94], v1[0x94])`, preceded in both
builds by `if (v7 <= 0x100 && v3 >= (v6 + v4) * 0x294 + v7 * 0xb40)`. The description-table copies
(`v47 << 2`, `v47 << 9`, `v47 * 0x68`) carry the same pre-existing bound. 27.3 is line-for-line the
same logic.

### 4.8 `0xfffffff008c65e20` → 27.3 `0xfffffff008d26844` (sim 992) — NEGATIVE
`memcpy(v15, x2, 0x37f8)` writes into a ring slot `v15 = array[idx]` with `idx < v11->field_0`
(the index is reduced modulo the ring count immediately above), and `memcpy(v6, x1, 0x720)` writes
into a buffer produced by `sub_fffffff008c625bc(…, 0x720)` which stores the size and zeroes the same
0x720 bytes before the copy. Self-consistent sizes.

---

## 5. Ranking (exploitability of the OPEN items)

Nothing is proven, so this ranks *what is worth chasing*, on three questions: does the attacker
control the length, does the attacker control the content, and is the destination reachable from
the user client?

| # | 27.2 fn | copy | why it ranks here |
|---|---|---|---|
| 1 | `0xfffffff008ccb284` | `memcpy(v3 + 0xa0, x1, *(uint32_t*)(x1 + 0x102) << 4)` | length is a count from the external-method input struct `x1`; destination is a fixed offset in a stack/object buffer (`v3 + 0xa0`); this is the `validateMemoryMapParams` family (F5 in FINDINGS.md), i.e. directly on the `IOExternalMethod` path. 27.3 counterpart `0xfffffff008c73424` grew the struct by 0x100, so the field moved; no bound on the count was added at the copy. |
| 2 | `0xfffffff008c6ef0c` → 27.3 `0xfffffff008d13dd4` | `memcpy(*v3, v2, v1->field_10)` with `v2 = v1->field_40`, `v3 = v1->field_30` | a three-field descriptor (dst ptr, src ptr, len) copied in one call; length and both pointers come from the same object, so a mismatch between `field_10` and the `*v3` allocation is a straight heap OOB. Not yet attributed. |
| 3 | `0xfffffff008c66d14` / `0xfffffff008c66efc` / `0xfffffff008c67254` → 27.3 `0xfffffff008d275fc` (sim 991) | `memcpy(dst, x1, *x2)` | length is a dereferenced pointer (`*x2`), destination another pointer (`*v5` / `*(uint64_t*)v2`); a classic "user gives {ptr, len}" pair if `x2` is part of the external-method struct. Four call lines. |
| 4 | `0xfffffff008cf5980` / `0xfffffff008cf5b18` | `memcpy(v4, v1->field_18, *(uint64_t*)(v1->field_0 + 0x28))` | length from an object's own header, destination a separate buffer; plausible descriptor copy. |
| 5 | `0xfffffff008ca3b44` | `memcpy(v28->field_0, v10, v30)` | destination is an object field, length a local; no visible bound. |
| 6 | `0xfffffff008d950d0` → 27.3 `0xfffffff008dc9a34` (sim 990) | `memcpy(v132 + 0x620, v133 + 0xe, v123)` | both source and destination are offsets into buffers; the 0x620 destination offset needs the allocation. |

Items 1–3 are the ones I would analyze next: they are the only ones where the length plausibly
crosses an external-method boundary. None of them is currently a finding.

---

## 6. Cross-check against 27.3

- 48 of the 118 copy-site functions are in the changed set (1096 pairs total). The rest are
  matched-identical or unmatched; each was checked against the changed list by address.
- For the 48 changed pairs, both pseudocode texts were line-diffed and every added comparison
  within 25 lines of a copy call was collected. The added lines are dominated by
  (a) log-level table lookups (`v = … - 0xff7fe…`), which are rendering churn, and
  (b) PAC rebasing of pointers (`… | 0xc8a2000000000000`), also churn.
- The only added comparison adjacent to a copy that looked like a size gate was
  `0xfffffff008d07a3c`'s `if ((uint32_t)x3 != 0xc08)` (§4.1) — already present in 27.2.
- The 27.3 copy stubs were identified by call shape in the matched pairs
  (`sub_fffffff008dd6edc` = memcpy, `sub_fffffff008dd6c7c` = memset,
  `sub_fffffff008dd703c` = strlcpy); this mapping is inferred, not proven from a kernel, because
  the 24C65 kernelcache was not available in this session.

**Verdict: no 27.3 change was found at a copy site. The copy surface does not move the CVE mapping.**

---

## 7. Negatives (checked surface)

- 298 stubs decoded, 297 kernel targets disassembled (48 instructions each) in the 24B115
  kernelcache; **0** of them showed `ldtr/sttr` user-access instructions in that window.
- 219 copy sites / 235 call lines across 118 functions catalogued; **103** constant-length,
  **129** variable-length, **3** unresolved.
- **0** proven OOB writes; **8** families checked to the destination (§4), all bounded or
  self-consistent.
- **0** 27.3 fixes at a copy site across the 48 changed copy-site pairs.
- 6 families remain unattributed (§5); they are OPEN, not clean.

---

## 8. Limits

- The function index is `partial` (192 partial graphs in 27.2, 4,688 unexplored bytes): "not found"
  is not "cannot exist".
- The copy-primitive set covers the libkern memory/string routines only. `copyin`/`copyout` and the
  `printf` family were not identified/analyzed and could hide the same shape.
- Stub names come from reading kernel code, not symbols. Where the decompiler says
  `arguments inferred`, the argument mapping is a hypothesis confirmed only where §4 says so.
- 27.3 stub identity is inferred from call shape; the 24C65 kernelcache was not available to
  disassemble 27.3's targets.
- Destination allocations that live in another function (e.g. `*v3` in §5 item 2) were not traced;
  the ranking reflects that gap.

---

## Appendix A — full copy-call inventory (27.2)

| kind | function | length arg | destination |
|---|---|---|---|
| memcpy/memmove A | `0xfffffff008c45ef4` | `v6` | `v9` |
| memcpy/memmove A | `0xfffffff008c47338` | `v11` | `v17` |
| memcpy/memmove A | `0xfffffff008c6106c` | `0x188` | `x1` |
| memcpy/memmove A | `0xfffffff008c61288` | `0x188` | `*(uint64_t*)(x0->field_20 + 8) + 0x28` |
| memcpy/memmove A | `0xfffffff008c6681c` | `0x1bc` | `v4[3]` |
| memcpy/memmove A | `0xfffffff008c6681c` | `0x1bc` | `x1` |
| memcpy/memmove A | `0xfffffff008cb48b0` | `0x150` | `x0 + 0x77e` |
| memcpy/memmove A | `0xfffffff008cbdabc` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008cc3574` | `0xb40` | `v76` |
| memcpy/memmove A | `0xfffffff008cd1468` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008cd195c` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008cdd1dc` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008cdfecc` | `v41` | `v40` |
| memcpy/memmove A | `0xfffffff008cdfecc` | `v43` | `v46` |
| memcpy/memmove A | `0xfffffff008ce0780` | `v9` | `v10` |
| memcpy/memmove A | `0xfffffff008ce0ac8` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008cea038` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008cf00c0` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d05cf0` | `v3` | `v6` |
| memcpy/memmove A | `0xfffffff008d10704` | `0x470` | `v116 + 0x28` |
| memcpy/memmove A | `0xfffffff008d20e9c` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d2a40c` | `v57` | `v56` |
| memcpy/memmove A | `0xfffffff008d2a40c` | `v59` | `v62` |
| memcpy/memmove A | `0xfffffff008d300c8` | `v36` | `v39` |
| memcpy/memmove A | `0xfffffff008d300c8` | `v62` | `v65` |
| memcpy/memmove A | `0xfffffff008d32194` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d32c48` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008d388d8` | `v30` | `v33` |
| memcpy/memmove A | `0xfffffff008d38b6c` | `v21` | `v24` |
| memcpy/memmove A | `0xfffffff008d38d38` | `v21` | `v24` |
| memcpy/memmove A | `0xfffffff008d38f04` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d4bc84` | `v28` | `v31` |
| memcpy/memmove A | `0xfffffff008d4bc84` | `v51` | `v54` |
| memcpy/memmove A | `0xfffffff008d4cb84` | `v28` | `v31` |
| memcpy/memmove A | `0xfffffff008d4cddc` | `v18` | `v21` |
| memcpy/memmove A | `0xfffffff008d54aac` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d5f078` | `v15` | `v18` |
| memcpy/memmove A | `0xfffffff008d60ce8` | `v13` | `v14` |
| memcpy/memmove A | `0xfffffff008d620b0` | `v24` | `v27` |
| memcpy/memmove A | `0xfffffff008d620b0` | `v48` | `v51` |
| memcpy/memmove A | `0xfffffff008d620b0` | `v73` | `v76` |
| memcpy/memmove A | `0xfffffff008d62ed8` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d63158` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d63430` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d636c8` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d63a44` | `v7` | `v10` |
| memcpy/memmove A | `0xfffffff008d66c1c` | `v24` | `v6` |
| memcpy/memmove A | `0xfffffff008d675e0` | `v27` | `v9` |
| memcpy/memmove A | `0xfffffff008d687c8` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008d6895c` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d70414` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d70574` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d70770` | `v11` | `v16` |
| memcpy/memmove A | `0xfffffff008d708c0` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d70a08` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008d70b9c` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d71e6c` | `v11` | `v16` |
| memcpy/memmove A | `0xfffffff008d72fcc` | `v66` | `v64` |
| memcpy/memmove A | `0xfffffff008d72fcc` | `v69` | `v72` |
| memcpy/memmove A | `0xfffffff008d765d0` | `v44` | `v43` |
| memcpy/memmove A | `0xfffffff008d765d0` | `v47` | `v50` |
| memcpy/memmove A | `0xfffffff008d77e5c` | `v13` | `v16` |
| memcpy/memmove A | `0xfffffff008d8d6a4` | `v14` | `v17` |
| memcpy/memmove A | `0xfffffff008d94efc` | `v19` | `v22` |
| memcpy/memmove A | `0xfffffff008d97e98` | `0x258` | `*(uint64_t*)(*(uint64_t*)(v6 == v7 ? x0->field_3188 + v7 : ((...` |
| memcpy/memmove A | `0xfffffff008d97e98` | `0x258` | `*(uint64_t*)(*(uint64_t*)(v6 == v7 ? x0->field_3188 + v7 : ((...` |
| memcpy/memmove A | `0xfffffff008d97e98` | `0x258` | `*(uint64_t*)(*(uint64_t*)(v6 == v7 ? x0->field_3188 + v7 : ((...` |
| memcpy/memmove A | `0xfffffff008d97e98` | `0x258` | `*(uint64_t*)(*(uint64_t*)(v6 == v7 ? x0->field_3188 + v7 : ((...` |
| memcpy/memmove A | `0xfffffff008d9ddc8` | `0x190` | `sp - 0x450` |
| memcpy/memmove B | `0xfffffff008c5bf04` | `0xe78` | `v23` |
| memcpy/memmove B | `0xfffffff008c63e98` | `v24` | `v26` |
| memcpy/memmove B | `0xfffffff008c65e20` | `0x37f8` | `v15` |
| memcpy/memmove B | `0xfffffff008c65e20` | `0x720` | `v6` |
| memcpy/memmove B | `0xfffffff008c66d14` | `*x2` | `*(uint64_t*)v5` |
| memcpy/memmove B | `0xfffffff008c66d14` | `UNRESOLVED` | `*v17` |
| memcpy/memmove B | `0xfffffff008c66d14` | `UNRESOLVED` | `?` |
| memcpy/memmove B | `0xfffffff008c66efc` | `*x2` | `*v5` |
| memcpy/memmove B | `0xfffffff008c66efc` | `*x2` | `x1` |
| memcpy/memmove B | `0xfffffff008c67254` | `*x2` | `*(uint64_t*)v2` |
| memcpy/memmove B | `0xfffffff008c6abdc` | `*(uint32_t*)(v222 + 0x783)` | `*(uint64_t*)(x0 + 0x1082 /* 0x4208 bytes */)` |
| memcpy/memmove B | `0xfffffff008c6ef0c` | `v1->field_10` | `*v3` |
| memcpy/memmove B | `0xfffffff008c71024` | `v29` | `v28` |
| memcpy/memmove B | `0xfffffff008c71024` | `(uint32_t)v8` | `((uint64_t (*)())v35)(v33)` |
| memcpy/memmove B | `0xfffffff008c71634` | `(uint32_t)x2` | `*(uint64_t*)(x0[0x130] + 0x38)` |
| memcpy/memmove B | `0xfffffff008c74fe0` | `v6` | `v13` |
| memcpy/memmove B | `0xfffffff008c9b014` | `x2 << 5` | `v10` |
| memcpy/memmove B | `0xfffffff008ca3b44` | `v30` | `v28->field_0` |
| memcpy/memmove B | `0xfffffff008cc444c` | `v2` | `v1` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 2` | `x1[3]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 4` | `x1[4]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 4` | `x1[5]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 2` | `x1[6]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 2` | `x1[7]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 << 9` | `x1[8]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v51 * 0x68` | `x1[0xa]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 2` | `x1[0xc]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 4` | `x1[0xd]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 4` | `x1[0xe]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 2` | `x1[0xf]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 2` | `x1[0x10]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 << 9` | `x1[0x11]` |
| memcpy/memmove B | `0xfffffff008cc444c` | `(uint64_t)v53 * 0x68` | `x1[0xb]` |
| memcpy/memmove B | `0xfffffff008ccb284` | `(uint64_t)*(uint32_t*)(x1 + 0x102 /* 0x81...` | `v3 + 0xa0` |
| memcpy/memmove B | `0xfffffff008ccb284` | `(uint64_t)*(uint32_t*)(x1 + 0x102 /* 0x81...` | `v3 + 0xa0` |
| memcpy/memmove B | `0xfffffff008ce9c9c` | `v1` | `v4` |
| memcpy/memmove B | `0xfffffff008cedd74` | `x0 << 1` | `v3` |
| memcpy/memmove B | `0xfffffff008cf5980` | `*(uint64_t*)(v1->field_0 + 0x28)` | `v4` |
| memcpy/memmove B | `0xfffffff008cf5b18` | `*(uint64_t*)(v1->field_0 + 0x28)` | `v5` |
| memcpy/memmove B | `0xfffffff008d0b3d0` | `v27` | `v28` |
| memcpy/memmove B | `0xfffffff008d0b3d0` | `v46` | `v47` |
| memcpy/memmove B | `0xfffffff008d0b3d0` | `v65` | `v64` |
| memcpy/memmove B | `0xfffffff008d0c46c` | `v7` | `v6` |
| memcpy/memmove B | `0xfffffff008d23d3c` | `x2` | `v1` |
| memcpy/memmove B | `0xfffffff008d34f2c` | `0x400` | `(uint64_t)x0 + 0x2ba` |
| memcpy/memmove B | `0xfffffff008d34f2c` | `0x400` | `(uint64_t)x0 + 0x2ba` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 2` | `x1[3]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 4` | `x1[4]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 4` | `x1[5]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 2` | `x1[6]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 2` | `x1[7]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 << 9` | `x1[8]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v45 * 0x68` | `x1[0xa]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 2` | `x1[0xc]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 4` | `x1[0xd]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 4` | `x1[0xe]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 2` | `x1[0xf]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 2` | `x1[0x10]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 << 9` | `x1[0x11]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v47 * 0x68` | `x1[0xb]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `(uint64_t)v49 * 0xb40` | `x1[0x13]` |
| memcpy/memmove B | `0xfffffff008d3cdd0` | `v3` | `v2` |
| memcpy/memmove B | `0xfffffff008d3d8e0` | `x1[0x2c]` | `v30` |
| memcpy/memmove B | `0xfffffff008d47f78` | `v43[0xe]` | `*(uint64_t*)(v66 + 0xa8)` |
| memcpy/memmove B | `0xfffffff008d49af0` | `v17` | `v13` |
| memcpy/memmove B | `0xfffffff008d4bc84` | `0x400` | `v37 + 0x2ba` |
| memcpy/memmove B | `0xfffffff008d4ee68` | `(v33 < 0xff ? v33 : v34) << 2` | `v27 + 0x204` |
| memcpy/memmove B | `0xfffffff008d4ee68` | `(v36 < 0xff ? v36 : v34) << 2` | `v27 + 0x604` |
| memcpy/memmove B | `0xfffffff008d60ce8` | `v17` | `v18` |
| memcpy/memmove B | `0xfffffff008d675e0` | `v68` | `v63` |
| memcpy/memmove B | `0xfffffff008d950d0` | `v123` | `v132 + 0x620` |
| memcpy/memmove B | `0xfffffff008d96514` | `0x268` | `v55` |
| memset | `0xfffffff008c5c8a8` | `0xc08` | `v46` |
| memset | `0xfffffff008c5fe38` | `0xe78` | `v7` |
| memset | `0xfffffff008c5fe38` | `0xe78` | `v8` |
| memset | `0xfffffff008c62540` | `(uint32_t)x3` | `v2` |
| memset | `0xfffffff008c653d4` | `v2` | `*(uint64_t*)(x0[6] + 0x38)` |
| memset | `0xfffffff008c66594` | `0x37f8` | `*(uint64_t*)(v9 + 8)` |
| memset | `0xfffffff008c71634` | `*(uint32_t*)(x0[0x2f] + 0x144)` | `*(uint64_t*)(x0[0x130] + 0x38)` |
| memset | `0xfffffff008c71634` | `(uint32_t)x2` | `v50` |
| memset | `0xfffffff008c7fcc0` | `v16` | `*(uint64_t*)(local_68.field_0 + 0x38)` |
| memset | `0xfffffff008c81cb4` | `0x2fd0` | `v13 + 0xa38` |
| memset | `0xfffffff008c81cb4` | `*(uint32_t*)(*(uint64_t*)v398 + 0x144)` | `*(uint64_t*)(*(uint64_t*)v458 + 0x38)` |
| memset | `0xfffffff008c81cb4` | `0x40000` | `*(uint64_t*)(*(uint64_t*)v555 + 0x38)` |
| memset | `0xfffffff008c9c230` | `0x400` | `sp - 0x480` |
| memset | `0xfffffff008ca9928` | `0xd88` | `v4` |
| memset | `0xfffffff008caab68` | `0x1ac918` | `v4` |
| memset | `0xfffffff008cc3574` | `(uint64_t)x1[0x42] * 0xb40` | `x2->field_98` |
| memset | `0xfffffff008cf5550` | `UNRESOLVED` | `v5` |
| memset | `0xfffffff008d2e480` | `0x400` | `v35` |
| memset | `0xfffffff008d300c8` | `0x800` | `v8` |
| memset | `0xfffffff008d300c8` | `0x800` | `v26` |
| memset | `0xfffffff008d388d8` | `0x800` | `v2` |
| memset | `0xfffffff008d388d8` | `0x800` | `v21` |
| memset | `0xfffffff008d4cb84` | `0x800` | `v1` |
| memset | `0xfffffff008d4cb84` | `0x800` | `v17` |
| memset | `0xfffffff008d814a4` | `0x7f8` | `v28` |
| memset | `0xfffffff008d96514` | `0x268` | `sp - 0x2d0` |
| memset | `0xfffffff008d97e98` | `0x258` | `sp - 0x2c0` |
| memset | `0xfffffff008d99654` | `0x400` | `sp - 0x458` |
| memset | `0xfffffff008d9a634` | `0x40c` | `sp - 0x464` |
| memset | `0xfffffff008d9ef58` | `0x200` | `sp - 0x220` |
| strlcpy | `0xfffffff008c6896c` | `0x20` | `v5 + 0xc` |
| strlcpy | `0xfffffff008c92618` | `0x80` | `x0 + 0xa` |
| strlcpy | `0xfffffff008c92abc` | `0x80` | `x0 + 0x58` |
| strlcpy | `0xfffffff008c92abc` | `0x80` | `x0 + 0x58` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0 + 0x1b4` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0 + 0x1b4` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008c95420` | `0x20` | `x0` |
| strlcpy | `0xfffffff008ce52f8` | `0x10` | `v30 + 2` |
| strlcpy | `0xfffffff008ce52f8` | `0x10` | `v30` |
| strlcpy | `0xfffffff008d0dcc0` | `v7` | `sp - 0x170` |
| strlcpy | `0xfffffff008d0dcc0` | `0xf0` | `sp - 0x170` |
| strlcpy | `0xfffffff008d2e480` | `0x400` | `v52` |
| strlcpy | `0xfffffff008d33b50` | `0x800` | `(uint64_t)x0 + 0x6fa` |
| strlcpy | `0xfffffff008d33b50` | `0x800` | `(uint64_t)x0 + 0x6fa` |
| strlcpy | `0xfffffff008d33b50` | `0x800` | `(uint64_t)x0 + 0xefa` |
| strlcpy | `0xfffffff008d33b50` | `0x800` | `(uint64_t)x0 + 0xefa` |
| strlcpy | `0xfffffff008d33b50` | `0x100` | `v71` |
| strlcpy | `0xfffffff008d33b50` | `0x400` | `(uint64_t)x0 + 0x1afa` |
| strlcpy | `0xfffffff008d33b50` | `0x400` | `(uint64_t)x0 + 0x16fa` |
| strlcpy | `0xfffffff008d381ac` | `0x200` | `(v24 == v25 ? x1->field_40 + v25 : ((x1->field_40 + v24) & 0x...` |
| strlcpy | `0xfffffff008d381ac` | `0x200` | `(v27 == v28 ? x2 + v28 : ((x2 + v27) & 0xffffffffffff) \| 0x2...` |
| strlcpy | `0xfffffff008d381ac` | `0x200` | `(v53 == v54 ? x1->field_88 + v54 : ((x1->field_88 + v53) & 0x...` |
| strlcpy | `0xfffffff008d381ac` | `0x200` | `(v56 == v57 ? x2 + 0xffff0 + v57 : ((x2 + 0xffff0 + v56) & 0x...` |
| strlcpy | `0xfffffff008d398dc` | `0x200` | `(v6 == v9 ? x1[0x13] + v9 : ((x1[0x13] + v6) & 0xffffffffffff...` |
| strlcpy | `0xfffffff008d398dc` | `0x200` | `(v6 == v10 ? v5 + v10 : ((v5 + v6) & 0xffffffffffff) \| 0x2ba...` |
| strlcpy | `0xfffffff008d3dd0c` | `0x200` | `(v94 == v95 ? *(uint64_t*)(sp - 0xd8) + v95 : ((*(uint64_t*)(...` |
| strlcpy | `0xfffffff008d3dd0c` | `0x200` | `v104` |
| strlcpy | `0xfffffff008d3dd0c` | `0x200` | `v110` |
| strlcpy | `0xfffffff008d4b2a0` | `0x800` | `x0 + 0x6fa` |
| strlcpy | `0xfffffff008d4b2a0` | `0x800` | `x0 + 0x6fa` |
| strlcpy | `0xfffffff008d4b2a0` | `0x800` | `x0 + 0xefa` |
| strlcpy | `0xfffffff008d4b2a0` | `0x800` | `x0 + 0xefa` |
| strlcpy | `0xfffffff008d4b2a0` | `0x100` | `v30` |
| strlcpy | `0xfffffff008d4b2a0` | `0x400` | `x0 + 0x1afa` |
| strlcpy | `0xfffffff008d4b2a0` | `0x400` | `x0 + 0x16fa` |
| strlcpy | `0xfffffff008d4ee68` | `0x200` | `v27` |
| strlcpy | `0xfffffff008d536fc` | `0x200` | `v18` |
| strncpy | `0xfffffff008ce11f8` | `0x22` | `v1` |
| strncpy | `0xfffffff008ce11f8` | `"` | `v1` |
| strncpy | `0xfffffff008ce11f8` | `0x22` | `v1` |
| strncpy | `0xfffffff008d0e1e8` | `0x100` | `x1` |
| strncpy | `0xfffffff008d9923c` | `0x100` | `sp - 0x180` |
| strncpy | `0xfffffff008d9923c` | `0x100` | `sp - 0x180` |

235 rows

---

## Destination attribution

Follow-up pass on the nine functions of the follow-up request (the OPEN families of §5 plus their
siblings). Method: read the whole function in the
27.2 pseudocode export, follow the destination variable back to its allocation (`kalloc` size,
object field or stack frame), follow the length back to its origin, then compare the 27.3 pair.
"External-method" means the value arrives in `IOExternalMethodArguments` `structIn`.

### Result table

| site (27.2) | destination | destination size | length source | app-supplied length? | 27.3 | grade |
|---|---|---|---|---|---|---|
| `0xfffffff008ccb284` | `v3 + 0xa0` (map-request object) | **0x10c8** (`sub_fffffff008da1b24(0x10c8)` in `sub_fffffff008cbddd0`); 0x1028 available after +0xa0 | `*(uint32_t*)(x1+0x102) << 4` = structIn byte 0x810, **capped at 0x80** by the caller | yes, but capped | `0xfffffff008c73424` sim 875: field moved to 0xc10, same `< 0x81` gate, element size 0x10→0x18 | **REFUTED** |
| `0xfffffff008c6ef0c` | `*v3` = `*(uint64_t*)(v1->field_30)` | not attributed | `v1->field_10` (u32), src `v1->field_40` | not established | `0xfffffff008d13dd4` sim 868: no length check added near the copy | **SHAPE** |
| `0xfffffff008c66d14` | `*(uint64_t*)v5`, v5 from `sub_fffffff008c65dac(x0, *x2)` | descriptor created for `*x2` bytes (`sub_fffffff008c625bc` stores the size and memsets it) | `*x2` (same value) | length is the descriptor size | `0xfffffff008d275fc` sim 991: no length check added | **REFUTED** at the copy; base buffer SHAPE |
| `0xfffffff008c66efc` | same | same | `*x2` | same | not in the changed set | **REFUTED** at the copy; base buffer SHAPE |
| `0xfffffff008c67254` | same | same | `*x2` | same | not in the changed set | **REFUTED** at the copy; base buffer SHAPE |
| `0xfffffff008cf5980` | `v4 = sub_fffffff008da1124(zone, v3)` | `v3` = `*(uint64_t*)(v1->field_0 + 0x28)` | `v3` | no (internal program header) | not in the changed set | **REFUTED** |
| `0xfffffff008cf5b18` | `v5 = sub_fffffff008da1124(zone, v4)` | `v4` = same header field | `v4` | no | not in the changed set | **REFUTED** |
| `0xfffffff008ca3b44` | `v28->field_0 = sub_fffffff008da1104(v30)` | `v30` | `v30` (local) | no | not in the changed set | **REFUTED** |
| `0xfffffff008d950d0` | `v127 = sub_fffffff008da1124(zone, v123 + 0xc40)` | `v123 + 0xc40`; copy at +0xc40 | `v123` | no (internal descriptor) | `0xfffffff008dc9a34` sim 990: no change near the copy | **REFUTED** |

### Detail for the two that need it

**`0xfffffff008ccb284` — `createMapRequestFromParams` (REFUTED).**
Callers: `0xfffffff008ccaf54` (`ANE_MemoryMapRequest`, Table B sel 7) and `0xfffffff008ccd6fc`
(`ANE_MemoryUnMapRequest`, sel 8). Both call `sub_fffffff008ccb144` (`validateMemoryMapParams`)
first:
```
uint32_t v4 = x1[0x204];      // x1 is uint32_t* -> byte 0x810
if (v4 < 0x81) return 0;      // accept only v4 <= 0x80
… log …
return 0xe00002c2;           // refuse
```
`createMapRequestFromParams` then does
`memcpy(v3 + 0xa0, x1, (uint64_t)*(uint32_t*)(x1 + 0x102) << 4)` with `x1` as `uint64_t*`, i.e. the
**same byte 0x810**. Max copy = 0x80 << 4 = 0x800; `0xa0 + 0x800 = 0x8a0`, well inside the 0x10c8-byte
object (it even stays below the `+0x1090` fields written just after). No OOB in 27.2.
27.3 keeps the gate on the moved field (`x1[0x304]`, byte 0xc10, still `< 0x81`) and grows each copied
element to 0x18 (`(v4 + (v4 << 1)) << 3`): max 0x80 × 0x18 = 0xc00, `0xa0 + 0xc00 = 0xca0`.

**`0xfffffff008c6ef0c` — `handleOutstandingCommand` (SHAPE, the only remaining open one).**
```
if (x2 != 0) {
    uint64_t v2 = v1->field_40;          // source
    if (v2 != 0) {
        uint64_t *v3 = v1->field_30;     // destination object
        if (v3 != 0)
            memcpy(*v3, v2, v1->field_10);   // dst = *v3, len = field_10
    }
}
```
`v1 = *x1`, the command object. The three fields are a (dst, src, len) descriptor, but the object
that fills them was not located, so neither the size of `*v3` nor the origin of `field_10` is
attributed. The 27.3 pair (`0xfffffff008d13dd4`, sim 868) adds no check on the length near the copy
(the added lines are log-level churn). Closing it needs a typed trace of the writers of
`field_30/field_40/field_10` on this object.

### Ranking after attribution

| # | item | why |
|---|---|---|
| 1 | `0xfffffff008c6ef0c` (SHAPE) | the only descriptor whose destination and length are both unattributed; if `field_10` can exceed the `*v3` allocation it is a direct heap OOB write with full content control |
| 2 | base buffer of `0xfffffff008c66d14` / `66efc` / `67254` | the copy matches the descriptor's requested size, but the base `x2[7]` buffer plus the computed offset is not attributed |
| 3 | everything else | REFUTED: allocation size equals copy length, or an external validator caps the count |

