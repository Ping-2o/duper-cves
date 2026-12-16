# ANE firmware semantic diff 27.2 → 27.3 (CVE-2026-113923 hunt)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware; static
> analysis only. Every claim cites a checkable artifact (address + instruction bytes).
> Re-verify before trusting. Nothing here was tested against a system the owner does not own.

**Question.** The ANE kext came up clean, so the ANE firmware is the suspect for
CVE-2026-113923 (ANE OOB write → kernel memory corruption). The firmware changed in 27.3.
Do a full semantic diff of the ANE firmware **27.2 vs 27.3** and decide whether any change is a
new bounds check that fits 113923, or whether the changes only fit CVE-2026-132465 (termination).

**The task folder is named `fixdiff_27_2_vs_27_3`, but the earlier `01_apple_neural_engine`
docs compared 27.0 `24A435` vs 27.3 `24C65`.** This document is the requested 27.2 `24B115` vs
27.3 `24C65` comparison and supersedes nothing in those files; it complements them.

---

## 0. Assets, hashes, identities

| build | IPSW member | IM4P size | SHA-256 (IM4P) | carved Mach-O | LC_UUID |
|---|---|---|---|---|---|
| 27.2 `24B115` | `Firmware/ane/h17_ane_fw_theia_d9x.im4p` | 1,540,121 B | `1df797bd8a03599482456c456ff1bb7dc6d1bf712c31b15266e3db05b7065adc` | 1,540,096 B | `5C163768-E26F-3EBA-9516-9629067E32D2` |
| 27.3 `24C65` | `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p` | 1,556,505 B | `57e0651d8dbef0003fd08098c98e73954a1ddeadf48ce264bf7a78dfcb3fc213` | 1,556,480 B | `0782780C-5923-359A-B032-60440C007A10` |

Both are plaintext ARM64e `MH_PRELOAD` Mach-O inside an IM4P wrapper (no encryption/compression),
carved with `ipsw fw ane`. Unlike 27.0 vs 27.3 (equal IM4P sizes), **27.2 → 27.3 grows by 16,384 B**
of IM4P and 16,384 B of Mach-O, so this pair has real added content.

Section sizes (VA / size):

| section | 27.2 | 27.3 | delta |
|---|---|---|---|
| `__TEXT.__text` | 0x0 / 0x9bfa8 | 0x0 / 0x9e7a4 | **+0x27fc (10,236 B)** |
| `__TEXT.__cstring` | 0xa0258 / 0x14c25 | 0xa4258 / 0x15175 | +0x550 |
| `__TEXT.__const` | 0x9c000 / 0x4258 | 0xa0000 / 0x4258 | 0 |
| `__DATA` | 0xbc000 / 0xb8000 | 0xc0000 / 0xb8000 | 0 (shifted +0x4000) |
| `__DATA._rtk_page_tables` | 0xe4000 / 0x80000 | 0xe8000 / 0x80000 | 0 (shifted) |

The `__DATA` base moved from `0xbc000` to `0xc0000` (+0x4000). Every `g_…` global in the
pseudocode diff shifts by ≈0x4018/0x4020; that is a relocation, **not** a semantic change.

---

## 1. Method (and how it differs from the earlier heuristic pass)

Tooling: zword 0.2.2 (`zword diff`, plus `sweep-prepare`/`sweep-run --all`/`xref-build
--include-data` for reference resolution). Store: `<workdir>/zw`.
`zword diff <old> <new>` matches functions across the two builds by code/exact-code and
structure, then reports `matched/changed/added/removed/ambiguous` and, per matched pair, a
pseudocode diff with blocks, calls, strings and constants.

Because the earlier effort noted that heuristic alignment is unreliable, this pass:

1. Uses zword's own function matcher, which records a **basis** (`exact_code` or `structure`),
   a **confidence** and **evidence** per pair (§2).
2. Pages each pair's pseudocode diff to completion (limit 256, `offset = next_offset` until
   null) so nothing is truncated. 73/73 pairs fully paged (`lines == pseudocode_total`).
3. Normalizes identifiers (`vN`, `local_N`, `g_N`, `fn_N`, literals) and subtracts the removed
   multiset from the added multiset. What survives is a *semantic* addition, not a rename.
4. Re-runs a dedicated **constant-guard** pass: added guard lines whose removed twin differs
   only in a numeric constant (this is where a tightened bound like `> 0x100 → > 0x40` would
   hide). Every hit was inspected; all but one were global-address renames (§3).
5. Records `added`, `removed` and `unmatched` explicitly (§2), never dropping them.

**Known limitation (explicit).** The zword function index is `partial` on both builds: 399
unexplored ranges (~404 KB in 27.2, ~414 KB in 27.3) and 12 functions with invalid code per
build. Functions the index missed are in *neither* the matched nor the unmatched list. The
matched/unmatched accounting below is complete only with respect to the 828 / 829 discovered
functions; it is not a proof that every executable byte was covered.

---

## 2. Function accounting

| | count |
|---|---|
| functions, 27.2 | 828 |
| functions, 27.3 | 829 |
| **matched** | **822** (749 identical + 73 changed) |
| match basis | `exact_code` 683, `structure` 139 |
| **added** (27.3 only) | **2** |
| **removed** (27.2 only) | **1** |
| **unmatched** (ambiguous, none paired) | **5 old / 5 new** |

Check: 822 + 5 + 1 = 828 old; 822 + 5 + 2 = 829 new.

**Added (27.3 only):**

| addr | size | content (decompiled) | class |
|---|---|---|---|
| `0x32990` | 268 B | timebase/rate helper: divides by 10 (`__multiply_high_64(x, 0xcccccccccccccccd) >> 3`), compares `v3 - g_1c4a30 > ((v4 + (v4<<1)) << 4)`, sets `g_1c4a74 = 0xa` | feature: timer/rate |
| `0x4cf9c` | 136 B | vtable/teardown helper: copies a u32, authenticates `*x0` (`autda`/`autia`) and tail-calls slot | feature: dispatch |

Neither is a bounds check. `0x32990` has an internal range comparison, but on time/tick values
(`g_1c4a20/30/40/50`), not on a buffer or index.

**Removed (27.2 only):**

| addr | size | content |
|---|---|---|
| `0x9b494` | 12 B | `void sub_9b494() { }` — a 3-instruction `ret` stub |

**Unmatched ambiguous groups** (zword: "several equally good candidates; none is paired"):

- old `{0x9160, 0x916c, 0x9178}` ↔ new `{0x9160, 0x916c, 0x9178}` (three tiny thunks).
- old `{0x89c08, 0x89c14}` ↔ new `{0x8c400, 0x8c40c}`.

**Match verification.** `exact_code` matches (683) are byte-identical code and need no
verification. The 139 `structure` matches carry confidence; the weakest are #01 `0x9ad70→0x9d578`
(824), #03 `0x31d1c→0x321d0` (830), #02 `0x60abc→0x615ec` (862), #65 `0x9b4a0→0x9dc9c` (863),
#08 `0x45958→0x45f90` (872). The security-relevant ones (#05, #15, #08) were re-checked at
instruction level in §3–§5. The remaining structure matches were reviewed through the fully
paged pseudocode diff but not each individually at instruction level; their low similarity also
reflects that a big `next_start` extent can span several logical functions.

---

## 3. The 73 changed functions, classified

`sem+` = semantic added pseudocode lines after rename-normalization. `zword changes` is the
tool's own change set. Classes are heuristic labels from the normalized diff; the notable rows
are discussed in §3.1.

| # | 27.2 addr | 27.3 addr | sim | 27.2 sz | 27.3 sz | sem+ | zword changes | class |
|---|---|---|---|---|---|---|---|---|
| 0 | `0x9124` | `0x9124` | 500 | 12 | 12 | 0 | strings | version string |
| 1 | `0x9ad70` | `0x9d578` | 750 | 16 | 16 | 0 | instructions, constants | no semantic pseudocode change (rename/reloc) |
| 2 | `0x60abc` | `0x615ec` | 756 | 1644 | 1640 | 59 | instructions, constants, size | PAC / pointer auth |
| 3 | `0x31d1c` | `0x321d0` | 800 | 1692 | 1956 | 0 | instructions, call_targets, strings, size | no semantic pseudocode change (rename/reloc) |
| 4 | `0xe470` | `0xe470` | 812 | 1852 | 2620 | 0 | instructions, constants, size | no semantic pseudocode change (rename/reloc) |
| 5 | `0x6d4b0` | `0x6e4f8` | 825 | 46680 | 53124 | 0 | instructions, call_targets, strings, constants, size | FEATURE: shared events / input-info pool |
| 6 | `0x45a90` | `0x460fc` | 838 | 792 | 804 | 14 | instructions, constants, size | type inference / layout |
| 7 | `0x5cdd8` | `0x5d8d8` | 890 | 15588 | 15636 | 0 | instructions, constants, size | no semantic pseudocode change (rename/reloc) |
| 8 | `0x45958` | `0x45f90` | 893 | 312 | 364 | 19 | instructions, constants, size | PAC / pointer auth |
| 9 | `0x61b30` | `0x6265c` | 895 | 1968 | 1984 | 2 | instructions, constants, size | type inference / layout |
| 10 | `0x622e0` | `0x62e1c` | 895 | 45520 | 46812 | 3 | instructions, call_targets, strings, constants, size | FEATURE: shared events / input-info pool |
| 11 | `0xee60` | `0xf160` | 897 | 17460 | 17764 | 6 | instructions, call_targets, strings, constants, size | instructions/constants churn |
| 12 | `0x925e8` | `0x94dec` | 900 | 40 | 40 | 1 | call_targets | call-target churn |
| 13 | `0x78b08` | `0x7b47c` | 901 | 1256 | 1260 | 6 | instructions, constants, size | instructions/constants churn |
| 14 | `0x8ad28` | `0x8d530` | 904 | 156 | 144 | 2 | instructions, call_targets, size | sync barrier (dsb/isb) |
| 15 | `0x45da8` | `0x46420` | 920 | 26684 | 27516 | 13 | instructions, call_targets, strings, constants, size | FEATURE: shared events / input-info pool |
| 16 | `0x925b4` | `0x94db8` | 923 | 52 | 52 | 4 | call_targets | call-target churn |
| 17 | `0x7cbc8` | `0x7f540` | 924 | 1420 | 1416 | 1 | instructions, strings, constants, size | source-path string churn |
| 18 | `0x7d154` | `0x7fac8` | 924 | 1124 | 1124 | 5 | instructions, constants | instructions/constants churn |
| 19 | `0x4c5e4` | `0x4d024` | 928 | 3580 | 3724 | 3 | instructions, call_targets, strings, constants, size | FEATURE: shared events / input-info pool |
| 20 | `0x323d4` | `0x32a9c` | 945 | 3168 | 2976 | 6 | instructions, call_targets, size | instructions/constants churn |
| 21 | `0xebac` | `0xeeac` | 947 | 692 | 692 | 1 | instructions, constants | instructions/constants churn |
| 22 | `0x91ed8` | `0x946dc` | 952 | 84 | 84 | 1 | call_targets | type inference / layout |
| 23 | `0x61128` | `0x61c54` | 954 | 1188 | 1188 | 6 | instructions, call_targets, constants | instructions/constants churn |
| 24 | `0x91d7c` | `0x94580` | 956 | 92 | 92 | 1 | call_targets | sync barrier (dsb/isb) |
| 25 | `0x92aa4` | `0x952a8` | 958 | 100 | 100 | 0 | instructions, constants | no semantic pseudocode change (rename/reloc) |
| 26 | `0x8a4` | `0x8a4` | 962 | 15452 | 15452 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 27 | `0x926e0` | `0x94ee4` | 966 | 120 | 120 | 4 | call_targets | call-target churn |
| 28 | `0x92d80` | `0x95584` | 968 | 256 | 256 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 29 | `0x4d4b4` | `0x4df84` | 972 | 172 | 172 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 30 | `0x518fc` | `0x523cc` | 973 | 30728 | 30776 | 0 | instructions, constants, size | no semantic pseudocode change (rename/reloc) |
| 31 | `0x7b924` | `0x7e29c` | 974 | 176 | 176 | 2 | strings | source-path string churn |
| 32 | `0x7d5b8` | `0x7ff2c` | 974 | 30460 | 30524 | 6 | instructions, constants, size | instructions/constants churn |
| 33 | `0x99f8c` | `0x9c790` | 975 | 252 | 256 | 2 | instructions, call_targets, size | sync barrier (dsb/isb) |
| 34 | `0x90ec0` | `0x936c4` | 976 | 340 | 340 | 8 | call_targets | call-target churn |
| 35 | `0x3cedc` | `0x3d4e4` | 979 | 35452 | 35500 | 2 | instructions, call_targets, constants, size | type inference / layout |
| 36 | `0x59a44` | `0x5a544` | 979 | 420 | 420 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 37 | `0x615cc` | `0x620f8` | 979 | 1380 | 1380 | 146 | instructions, constants | type inference / layout |
| 38 | `0x87e30` | `0x8a630` | 980 | 200 | 200 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 39 | `0x29a04` | `0x29e34` | 981 | 33484 | 33616 | 0 | instructions, call_targets, strings, constants, size | FEATURE: shared events / input-info pool |
| 40 | `0x79d10` | `0x7c688` | 981 | 236 | 236 | 4 | strings | source-path string churn |
| 41 | `0x89d0c` | `0x8c504` | 982 | 768 | 776 | 0 | instructions, call_targets, size | no semantic pseudocode change (rename/reloc) |
| 42 | `0x7c9dc` | `0x7f354` | 983 | 272 | 272 | 5 | strings | source-path string churn |
| 43 | `0x99b28` | `0x9c32c` | 984 | 276 | 276 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 44 | `0x3b984` | `0x3bf8c` | 985 | 292 | 292 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 45 | `0x8a4e8` | `0x8cce8` | 985 | 424 | 428 | 4 | instructions, call_targets, size | sync barrier (dsb/isb) |
| 46 | `0x7b7d0` | `0x7e148` | 987 | 332 | 332 | 1 | strings | source-path string churn |
| 47 | `0x78ff0` | `0x7b968` | 988 | 376 | 376 | 2 | strings | source-path string churn |
| 48 | `0x8a930` | `0x8d134` | 988 | 524 | 528 | 3 | instructions, call_targets, size | sync barrier (dsb/isb) |
| 49 | `0x13294` | `0x136c4` | 989 | 1140 | 1140 | 2 | instructions, constants | sync barrier (dsb/isb) |
| 50 | `0x3bf58` | `0x3c560` | 989 | 444 | 444 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 51 | `0x87ef8` | `0x8a6f8` | 990 | 864 | 864 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 52 | `0x8b740` | `0x8df3c` | 990 | 880 | 880 | 0 | call_targets, strings | RTKit version string |
| 53 | `0x91014` | `0x93818` | 990 | 444 | 444 | 2 | call_targets | call-target churn |
| 54 | `0x3ab30` | `0x3b138` | 991 | 524 | 524 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 55 | `0x79dfc` | `0x7c774` | 993 | 1316 | 1316 | 3 | strings | source-path string churn |
| 56 | `0x8888c` | `0x8b08c` | 993 | 3164 | 3156 | 0 | instructions, call_targets, size | no semantic pseudocode change (rename/reloc) |
| 57 | `0x8c168` | `0x8e964` | 993 | 992 | 996 | 0 | instructions, call_targets, size | no semantic pseudocode change (rename/reloc) |
| 58 | `0x91aa4` | `0x942a8` | 993 | 672 | 672 | 3 | call_targets | call-target churn |
| 59 | `0x92b08` | `0x9530c` | 993 | 620 | 620 | 6 | instructions, constants | instructions/constants churn |
| 60 | `0x35c80` | `0x36288` | 994 | 5528 | 5528 | 12 | instructions, call_targets, constants | PAC / pointer auth |
| 61 | `0x84d80` | `0x87734` | 994 | 2384 | 2384 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 62 | `0x898cc` | `0x8c0c4` | 994 | 828 | 828 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 63 | `0x79168` | `0x7bae0` | 995 | 2984 | 2984 | 4 | strings | source-path string churn |
| 64 | `0x7c008` | `0x7e980` | 995 | 2516 | 2516 | 4 | strings | source-path string churn |
| 65 | `0x9b4a0` | `0x9dc9c` | 995 | 1844 | 1844 | 0 | instructions | no semantic pseudocode change (rename/reloc) |
| 66 | `0x3c4d4` | `0x3cadc` | 996 | 1308 | 1308 | 2 | instructions | type inference / layout |
| 67 | `0x7bae0` | `0x7e458` | 996 | 1320 | 1320 | 2 | strings | source-path string churn |
| 68 | `0x91604` | `0x93e08` | 996 | 1072 | 1072 | 2 | instructions | type inference / layout |
| 69 | `0x6b84` | `0x6b84` | 997 | 6516 | 6516 | 0 | instructions, strings | build timestamp |
| 70 | `0x59104` | `0x59c04` | 997 | 2368 | 2368 | 2 | instructions | type inference / layout |
| 71 | `0x86510` | `0x88ec4` | 997 | 2808 | 2372 | 2 | instructions, size | type inference / layout |
| 72 | `0x8eed8` | `0x916d8` | 997 | 2324 | 2328 | 2 | instructions, call_targets, size | type inference / layout |

**Tally:** no-semantic-change (rename/reloc) 22 · instructions/constants churn 8 · type
inference/layout 10 · source-path string churn 10 · call-target churn 6 · sync barrier (dsb/isb)
6 · shared-events/input-info feature 5 · PAC/pointer auth 3 · version string 1 · build timestamp 1
· RTKit version string 1.

### 3.1 Notable rows

- **#69 `0x6b84` (identical addr):** only the embedded build date/time changed
  (`Oct  7 2026 22:38:06` → `Nov 14 2026 17:12:41`).
- **#52 `0x8df3c`:** RTKit version string `…pac-3514.40.18` → `…pac-3514.60.8`.
- **#0 `0x9124`:** literal `"27.2"` → `"27.3"`.
- **#2 `0x615ec`, #8 `0x45f90`, #60 `0x36288`:** PAC sign/authenticate sequences
  (`autda`/`autia`/`pacibsp`, `__aarch64_pointer_auth_*`) restructured; no memory bound.
- **#14/#24/#33/#45/#48/#49:** added `dsb sy` / `isb` barriers (DMA/coherency ordering).
- **#5/#10/#15/#19/#39:** the shared-events / input-info-pool feature code (strings in §4).

---

## 4. New bounds checks actually found in 27.3

These are the only *new* checks. They are all in the shared-events / input-info-pool feature
code, and all are **asserts** (log + terminate), not clamping sanitizers. Evidence is from
`find-string` sites and instruction tracing; the assert blocks end in a self-branch
(`b $-0x4`), i.e. a hang.

### 4.1 `nbrOfWaitEvents` bounded to 16 (host-command field)

`cmd+0x698` (low byte = wait-event count) is now read and bounded in the exe-loop. 27.3:

```
0x483bc  68625a39  ldrb w8, [x19, #0x698]          ; nbrOfWaitEvents
0x483c8  ...       adr  x3, 0xad7d9                ; "nbrOfWaitEvents %d out of range (max %d)"
0x483cc  09028052  mov  w9, #0x10                  ; max = 16
0x483dc  ...       mov  w2, #0x369                 ; source line
0x483e0  e82700a9  stp  x8, x9, [sp]                ; args (count, 16)
0x483e4  ...       bl   0x1da84                    ; log/assert helper
0x483e8  68625a39  ldrb w8, [x19, #0x698]
0x483ec  1f450071  cmp  w8, #0x11                  ; count vs 17
0x483f0  a2130054  b.hs 0x48664                    ; count >= 17 -> assert block
```

The 27.2 twin region (same logical function, offset-aligned `0x47d44±`) has neither the
`[cmd+0x698]` read nor the `cmp #0x11`:

```
0x47d4c  a8f24fb9  ldr  w8, [x21, #0xff0]
0x47d50  88190034  cbz  w8, 0x48080
0x47d54  a8a24039  ldrb w8, [x21, #0x28]            ; priority
0x47d58  28130037  tbnz w8, #0x0, 0x47fbc
```

Supporting: the byte form `ldrb w8,[x19,#0x698]` occurs **0× in 27.2** and **4× in 27.3**.

**Is this an OOB fix? No evidence.** The wait-event loop that consumes `nbrOfWaitEvents` is
already bounded in *both* builds. 27.2 `0x47824` (`ldr w8,[x19,#0x698]; add x21,x21,#1;
cmp x21,w8,uxtb; b.hs done; cmp x21,#0x20; b.ne loop`) and 27.3 `0x47ec8` are identical: the
array at `cmd+0x98` is 32 entries × 0x18 (ends exactly at the signal array `cmd+0x398`), and the
loop stops at min(count, 32). The new check tightens the accepted count to 16 (a hardware/policy
limit) and hangs on violation; it does not close an index past the array.

### 4.2 `eventIdx < sharedEventsTableSize`

New guard (27.3) before an indexed lookup:

```
0x71570  ldr x9, [x20, #0x208]        ; table size
0x71574  cmp x28, x9                  ; eventIdx
0x71578  b.hs 0x7160c                ; -> assert "eventIdx < sharedEventsTableSize"
0x7157c  ldr w8, [x26, #0xc]
0x71588  ldr x9, [x9, x28, lsl #3]    ; indexed access = READ
```

27.2 **already had the same shape** for the sibling string `eventIdx < pThis->sharedEventsTableSize`
(27.2 guard `0x768ac cmp x28,[x20,#0x208]; b.hs`, access `0x768b0`). 27.3 merely replicates the
pattern across the expanded shared-events code (a second instance at `0x7919c`). The indexed
access guarded here is a **load**, not a store; nearby stores (`str x27,[x21,#0x10]`,
`str w8,[x26,#0xc]`, `strb wzr,[x26]`) are to non-indexed fields. This bound therefore protects
an OOB **read**, not an OOB write.

### 4.3 Other new asserts (feature code)

Also added in 27.3 (string evidence; guard tracing incomplete inside the big `next_start`
extent `0x6e4f8`): `idx < (8)`, `idx < numOfSubCacheHandler`, `nbrOfWaitEvents > 0 &&
nbrOfWaitEvents <= (16)`, `pOverflowInputInfo != __null`, `pGroupInfo->isActive`. Removed
asserts include `idx != CIndexPool::invalidIndex`, `cacheRequest[...].bGroupCacheRequest == true`
and `cacheRequest[...].cacheHandler == pCacheReq->pGroupInfo->groupCacheHandler`. New strings
describe liveness/limits, e.g. `Parked inference call (prog %d proc %d) dropped: process no
longer running.`, `No free slot to park inference call wait`, `inputInfo pool exhausted …`,
`sharedEventsPendingCnt >= 0`.

---

## 5. Memory-safety core: buffer address/size, page tables/MMU, DMA descriptors

### 5.1 DMA address/size translator — UNCHANGED (byte-identical)

The `CAneEngineExeLoop` translator's size-check block is the same 16 bytes in both builds
(`search-bytes` `6b1240f96b01148b7f010aebe9070054`, exactly one hit each):

```
27.2  0x47b24  6b 12 40 f9   ldr  x11, [x19, #0x20]   ; pBuf->size
      0x47b28  6b 01 14 8b   add  x11, x11, x20       ; bufAddr + size (wrapping)
      0x47b2c  7f 01 0a eb   cmp  x11, x10
      0x47b30  e9 07 00 54   b.ls accept
27.3  0x481c8  (same four words)                     ; documented in ANE_FIRMWARE.md §3.2
```

The surrounding assert text is present in both (`pInferenceCallPropertyBufOrig <= bufAddr …`
at 27.2 `0xaa945`, 27.3 `0xaeae0`). No mask/clamp was added. The pre-existing wrapping-add
weakness (ANE_FIRMWARE.md §6.2) is unchanged and, per ANE_FIRMWARE_COMMANDS.md §3, `cmd+0x58`
is the constant `0x3898`, not app data.

### 5.2 MMU page-table setup / `!fit` checks — UNCHANGED (instruction-identical)

The `MMU private !fit` check region is instruction-for-instruction identical, shifted by
`0x27f8` (string-ref sources 27.2 `0x891cc`, 27.3 `0x8b9c4`):

```
27.2 0x8918c: mov w0,#2; bl 0x9578c; mov w9,#0x40; sub w9,w9,w12; adr x0,<"MMU VA sz ...">;
              stp x9,x2,[sp,#8]; b …; …; bl 0x9ae88; adr x0,<"MMU private !fit ...">;
              stp x10,x8,[sp,#0x10]; stp x9,x11,[sp]; bl 0x95800; udf #0xc …
27.3 0x8b984: (same sequence, all targets +0x27f8)
```

`__DATA._rtk_page_tables` is `0x80000` bytes in both. No new page-table/MMU bound.

### 5.3 DMA descriptor lengths

No new validation of a DMA descriptor length was found. The command descriptor at `cmd+0x38`
(`{valid, addr @+0x50, size @+0x58}`) is consumed read-only; the checked size block is §5.1 and
is unchanged. The segment-loop capacity concern (ANE_FIRMWARE_COMMANDS.md §5.3, 65 slots) is
host-side and unchanged by this firmware diff.

---

## 6. CVE fit: 113923 vs 132465

**Decision: the ANE firmware changes 27.2 → 27.3 do NOT fit CVE-2026-113923 (OOB write →
kernel memory corruption via DMA). At most they are consistent with CVE-2026-132465
(termination)/general robustness, and even that is unproven.**

Why not 113923:

1. The DMA address/size translator is byte-identical (§5.1) and the MMU `!fit` logic is
   instruction-identical (§5.2). An OOB write via DMA would most plausibly be fixed there.
2. No new DMA descriptor-length validation exists (§5.3).
3. The one new host-command-derived bound (`nbrOfWaitEvents ≤ 16`, §4.1) is an assert that
   terminates, and the consuming loop was already bounded at 32 entries; it does not close an
   OOB write.
4. The new `eventIdx` bound (§4.2) guards a **read**, and 27.2 already had the same guard shape.

Why 132465 (termination) is at best plausible, not proven:

- The added asserts end in a hang (`b $-0x4`) and the new strings are about liveness/limits
  (`Parked inference call … dropped`, `No free slot to park …`, `inputInfo pool exhausted …`,
  `WRN: ffwTimerStop() called without start`). That is termination/robustness behaviour.
- But no 27.3 change was shown to fix a specific hang either; this is a weak inference from
  the nature of the changes, not a demonstrated causal fix.

**What would change this verdict.** Evidence that a 27.3 bound protects a *store* through a
host-influenced index, or a size/count clamp in the DMA/MMU path, or a reduced table capacity.
None of those were found. If 113923 is fixed in 27.3, the fix is not in the ANE firmware
functions this index decoded; the remaining unexplored ranges (§1) are the only place it could
hide, and they are recorded rather than silently dropped.

---

## 7. Reproduce

Placeholders: `<repo>` = this repository, `<firmware>` = the extracted-IPSW tree,
`<workdir>` = a scratch directory.

```sh
# 1. extract + carve (both builds)
unzip -j "<firmware>/iPhone17,5_27.2_24B115_Restore.ipsw" 'Firmware/ane/*' -d <workdir>/ipsw272
unzip -j "<firmware>/iPhone17,5_27.3_24C65_Restore.ipsw"  'Firmware/ane/*' -d <workdir>/ipsw273
ipsw fw ane -o <workdir>/out272 <workdir>/ipsw272/h17_ane_fw_theia_d9x.im4p
ipsw fw ane -o <workdir>/out273 <workdir>/ipsw273/h17_ane_fw_theia_d9x_release.im4p

# 2. store must be private (chmod 700) or zword refuses it on macOS
mkdir -m 700 -p <workdir>/zw

# 3. function-level diff
zword diff --store <workdir>/zw <workdir>/out272/h17_ane_fw_theia_d9x.macho \
                        <workdir>/out273/h17_ane_fw_theia_d9x_release.macho \
           --view summary --detail full
#   views: changed | identical | added | removed | unmatched
#   per pair: --view pair --function 0x<oldaddr> --side old --limit 256  (page with --offset)

# 4. sweep + reference index (for string xrefs / find-string)
ID272=<binary_id from step 3 output>; ID273=<binary_id>
for ID in $ID272 $ID273; do
  SID=$(zword sweep-prepare --store <workdir>/zw $ID | jq -r .sweep_id)
  zword sweep-run  --store <workdir>/zw $ID $SID --all
  zword xref-build --store <workdir>/zw $ID $SID --include-data
done

# 5. the receipts in this report
zword search-bytes --store <workdir>/zw $ID272 6b1240f96b01148b7f010aebe9070054   # 0x47b24
zword search-bytes --store <workdir>/zw $ID273 6b1240f96b01148b7f010aebe9070054   # 0x481c8
zword instructions-at --store <workdir>/zw $ID273 0x483b0 --count 20             # nbrOfWaitEvents cmp #0x11
zword instructions-at --store <workdir>/zw $ID272 0x47d30 --count 32             # 27.2 twin: no 0x698 read
zword instructions-at --store <workdir>/zw $ID273 0x71570 --count 8              # eventIdx bound (read)
zword find-string --store <workdir>/zw $ID273 "cmd->nbrOfWaitEvents <= (16)" --exact --detail full
```

---

## 8. Grades

| Item | Grade |
|---|---|
| Both firmware images are plaintext ARM64e Mach-O, carved and hashed | PROVEN (UUIDs, sizes, sections) |
| Function accounting 822 matched / 2 added / 1 removed / 5+5 unmatched | PROVEN within the discovered index; index is PARTIAL |
| DMA translator size-check block identical 27.2 vs 27.3 | PROVEN (same 16 bytes, one hit each) |
| MMU `!fit` check region instruction-identical | PROVEN (shifted 0x27f8) |
| `nbrOfWaitEvents ≤ 16` is new in 27.3 | PROVEN (`cmp w8,#0x11` at 0x483ec; absent in 27.2 twin) |
| Wait-event loop already bounded at 32 in both builds | PROVEN (0x4782c/0x47834 vs 0x47ed0/0x47ed8) |
| `eventIdx` bound guards a read, pre-existing shape | PROVEN for the shown instance |
| No new DMA/MMU/descriptor bound | CONFIRMED for the decoded functions; NOT proven for unexplored ranges |
| Fits 113923 | **REFUTED by the firmware diff** (no OOB-write bound found) |
| Fits 132465 | PLAUSIBLE, unproven |
