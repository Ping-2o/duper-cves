# FIRMWARE_EMULATION.md — CVE-2026-113923 in the ANE firmware? Emulating the 73 changed functions (27.2.1 → 27.3)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware, static
> analysis + isolated emulation only. Every claim cites a checkable artifact (build, SHA-256,
> VA, instruction bytes, emulator stop address). Re-verify before trusting.
>
> Paths are `<repo>/<firmware>/<workdir>` placeholders. This file is the only repo change.

**Question:** the ANE firmware is the only ANE surface that moved in the 27.2.1 → 27.3 window
(73 changed / 2 added / 1 removed functions). Does any changed function add a bound that
prevents an out-of-bounds memory access, and is that CVE-2026-113923 (OOB write, corrupt
kernel memory) or CVE-2026-132465 (termination)?

## 0. Result first

- **No changed firmware function adds a guard for an OOB write.** Across all 73 pairs, the
  only *new* bound on a value that indexes memory is a protocol cap, `nbrOfWaitEvents <= 16`,
  in the function pair `0x45da8 → 0x46420`. It sits in front of a 32-entry array that the old
  code already bounds-checked at 32 (and traps with `brk #0x5512` above it). It is a stricter
  *termination* guard, not a memory-corruption fix.
- Every other changed compare is one of: a global-address shift caused by `__TEXT` growing
  `0x4000` (`__DATA` pushed to `0xc0000`), a struct-layout growth (`0x22 → 0x23` magic,
  field offsets `+0x8/+0x100/...`), a `csel` rewritten as a branch with an **identical
  predicate** (emulation E4), or a feature path (new command IDs `0xe0/0xe1`, new init /
  release blocks).
- **CVE-2026-113923 is not resolved by the firmware diff.** The firmware side stays
  NEGATIVE / no-candidate; the 113923 sink remains the kext-side `liveInParam` checked
  multiply (`<repo>/analysis/fixdiff_27_2_vs_27_3/18_ane_113923/WINDOW_27_2_1.md` §3),
  SHAPE-RANKED at best.
- The best-shaped firmware change for **CVE-2026-132465** (termination) is the
  `nbrOfWaitEvents <= 16` cap: the old build reached `brk #0x5512` for counts > 32; the new
  build rejects > 16 with a logged assert.

## 1. Inputs, identity and method

| build | IPSW | member | IM4P SHA-256 | carved Mach-O SHA-256 |
|---|---|---|---|---|
| 27.2.1 `24B156` (firmware identical to 27.2 `24B115`) | `<firmware>/iPhone17,5_27.2_24B115_Restore.ipsw` | `Firmware/ane/h17_ane_fw_theia_d9x.im4p` | `1df797bd…5adc` | `43691020576fdfd660166e8c4dc3626084227813a52c72ccd5449a9c1cb66e32` |
| 27.3 `24C65` | `<firmware>/iPhone17,5_27.3_24C65_Restore.ipsw` | `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p` | `57e0651d…c213` | `96c6bd3a0b1ee04b8d2f28c3e40c89ab04462bf4f02043640ff78e14e996068d` |

The 24B115 firmware IM4P hash equals the 24B156 one recorded in `WINDOW_27_2_1.md`, so the old
side of this analysis is the same file as the 27.2.1 side (the firmware did not change between
27.2 RC and 27.2.1).

Extraction: `unzip -j <ipsw> 'Firmware/ane/*'` then `ipsw fw ane -o <dir> <im4p>`; the payload is
a plaintext ARM64e `MH_PRELOAD` Mach-O (see `ANE_FIRMWARE.md` §2). Diff: `zword diff` (zword
0.2.2), which reproduces **`diff_id 7304497fbe5ab252b58360579c2257e1e1a161fad196b2415ef037a49e4949b0`**
exactly (the ID quoted in `WINDOW_27_2_1.md` §5).

Diff counts: matched 822, identical 749, **changed 73**, **added 2**, **removed 1**,
unmatched old/new 5/5 (two ambiguous groups), basis exact_code 683 / structure 139.
Instruction-level triage was done with `llvm-objdump -d --arch-name=aarch64` over each carved
Mach-O, normalising registers and branch targets, then aligning each matched pair with
`difflib.SequenceMatcher`. Emulation was `zword emulate_function` (MCP), which runs zword's
lifted IR, never the host CPU.

Section layout (receipt for the global shift, `ipsw fw ane -i`):

| | 27.2.1 (old) | 27.3 (new) | delta |
|---|---|---|---|
| `__TEXT.__text` | `0x0, 0x9bfa8` | `0x0, 0x9e7a4` | +0x27fc |
| `__TEXT.__cstring` | `0xa0258, 0x14c25` | `0xa4258, 0x15175` | +0x550 |
| `__TEXT` segment | `0x0..0xbc000` | `0x0..0xc0000` | +0x4000 |
| `__DATA` start | `0xbc000` | `0xc0000` | +0x4000 |

That is why almost every pseudocode "condition change" is a `g_1c0a90 → g_1c4aa8`-style rename
(delta `0x4018`): the globals moved, the code did not.

## 2. The 73 pairs: what actually changed

Of the 73 changed pairs, **60 have an identical multiset of compare immediates and an identical
count of every conditional-branch mnemonic** after register normalisation. Those are
recompilation / layout only. The 13 pairs with any compare or branch delta are (full table in
Appendix A):

| pair (old → new) | sim | insns | verdict |
|---|---|---|---|
| `0x31d1c → 0x321d0` | 800 | 423→489 | `csel` rewritten as `b.hs`; predicate identical (E4) |
| `0xe470 → 0xe470` | 812 | 463→655 | zero-init loops for a grown struct |
| `0x6d4b0 → 0x6e4f8` | 825 | 11670→13281 | feature expansion; every new indexed store is guarded (§3.3) |
| `0x45958 → 0x45f90` | 893 | 78→91 | one extra pointer release in teardown |
| `0x622e0 → 0x62e1c` | 895 | 11380→11703 | feature + a redundant index `tst` (E3) |
| `0xee60 → 0xf160` | 897 | 4365→4441 | state-flag branch + index-computation refactor |
| `0x45da8 → 0x46420` | 920 | 6671→6879 | **new `nbrOfWaitEvents <= 16` cap** (E1/E2) |
| `0x4c5e4 → 0x4d024` | 928 | 895→931 | early-error path + allocation |
| `0x323d4 → 0x32a9c` | 945 | 792→744 | mis-paired; the real counterpart is added `0x32990` |
| `0x7d5b8 → 0x7ff2c` | 974 | 7615→7631 | magic `0x22 → 0x23` |
| `0x29a04 → 0x29e34` | 981 | 8371→8404 | new command path (`w1 == 0xe0/0xe1`) |
| `0x518fc → 0x523cc` | 973 | 7682→7694 | magic `0x22 → 0x23` |
| `0x3cedc → 0x3d4e4` | 979 | 8863→8875 | magic `0x22 → 0x23` |

### 2.1 The `0x22 → 0x23` compares are layout, not bounds

In `0x3cedc` the old code at `0x3d4d4` is `cmp w8, #0x22; b.eq …` on a field `[x25+0x14]` and the
new code at `0x3dadc` is `cmp w8, #0x23; b.eq …` on the same field; `0x518fc` and `0x7d5b8`
show the same shift. `0x23` is a state/magic tag compared for equality, not an array bound
(there is no indexed access after it). It moves with the struct growth that also shifted
`[x25+0x14]`-style offsets in the same functions.

### 2.2 Added / removed / unmatched (explicit)

| class | address | what it is |
|---|---|---|
| added | `0x32990` | moved copy of old `0x323d4` (counter/rate helper): same `v3 - g > ((v4 + (v4<<1)) << 4)` capacity compare, same saturate-to-`0xa`. Old `0x323d4` no longer pairs with it because the diff paired `0x323d4` with the unrelated 3-call helper `0x32a9c`. |
| added | `0x4cf9c` | PAC dispatch stub (19 insns): `4cfa8 ldr w8,[x0,#0x270]; 4cfb0 ldr x9,[x0,#0x268]; 4cfb4 str w8,[x9]`, then authenticates `[x0]` and tail-calls the vtable slot at `+0x258` (`4cfd8 blraa`). |
| removed | `0x9b494` | empty stub (`void sub_9b494() {}`); nothing to lose. |
| unmatched (ambiguous) | old `{0x9160,0x916c,0x9178}` ↔ new `{0x9160,0x916c,0x9178}` | three 1-instruction data-address getters (e.g. `return &g_a00e2` → `&g_a40e2`, the `+0x4000` shift). |
| unmatched (ambiguous) | old `{0x89c08,0x89c14}` ↔ new `{0x8c400,0x8c40c}` | two tiny accessors, same shape. |

No unmatched function is a large body, so nothing substantial is hidden outside the 73 pairs.

## 3. The new compares, one by one

### 3.1 `nbrOfWaitEvents <= 16` — the only new bound (`0x45da8 → 0x46420`)

**New side** (`0x46420`), at `0x4839c`:

```
4839c  ldrb  w8, [x19, #0x698]        ; nbrOfWaitEvents (low byte of the packed count)
483a0  cmp   w8, #0x11
483a4  b.lo  0x483f4                  ; <= 16: continue
483a8  ...   ldr x0,[x9,#0xaa8]       ; log object
483c0  adr   x0, 0xa8699              ; "MSG: "
483c8  adr   x3, 0xad7d9              ; "nbrOfWaitEvents %d out of range (max %d)"
483cc  mov   w9, #0x10                ; max = 16
483e4  bl    0x1da84                  ; log
483e8  ldrb  w8, [x19, #0x698]
483ec  cmp   w8, #0x11
483f0  b.hs  0x48664                 ; assert: "cmd->nbrOfWaitEvents <= (16)"
```

**Old side** (`0x45da8`) had no such check. Its wait-event loop at `0x47824` was bounded by the
count and by a hard 32:

```
477f4  add  x22, x19, #0x98           ; wait-event array base (32 * 0x18 bytes)
477f8  add  x8, x21, x21, lsl #1
47800  add  x8, x22, x8, lsl #3       ; &wait[x21]
47804  ldp  x9, x10, [x8, #0x8]       ; read entry
47820  bl   0x1d41c                  ; log
47824  ldr  w8, [x19, #0x698]
47828  add  x21, x21, #0x1
4782c  cmp  x21, w8, uxtb
47830  b.hs 0x47840                  ; done when x21 >= count
47834  cmp  x21, #0x20
47838  b.ne 0x477f8                  ; loop while < 32
4783c  b    0x4789c
4789c  brk  #0x5512                  ; trap if count > 32
```

The old signal-event path already had the symmetric 16 cap (`pCmd->nbrOfSignalEvents <= (16)`,
string at old `0xa42e0` / new `0xa837f`); the wait path did not. The new check makes the two
paths symmetric.

### 3.2 Redundant alignment `tst` (`0x6d4b0 → 0x6e4f8`, E3)

New at `0x77050`: `tst x23, #0x1ffffffffffffff0; b.ne 0x78878`, immediately after the
pre-existing `cmp x23, #0xf; b.hi 0x788d8` (`0x77048`). The old side at `0x74f20` already had
`cmp x23, #0xf; b.hi`. Emulation shows both reject `0x10` and `0xffffffffffffffff`, so the
`tst` adds no bound (E3).

### 3.3 New indexed stores in `0x6e4f8` are guarded

`0x6e4f8` gained 3 register-indexed stores. Each is bounded:

- `0x74b10` / `0x74b2c`: immediately preceded by `0x74b00 cmp x10, #0xe; 0x74b04 b.hi 0x74da8`.
- `0x775ac`: inside a clear loop that checks `0x775bc cmp x22, #0x10; b.ne` and
  `0x77568 and x9,x22,#0x1fff…; 0x7756c cmp x9,#0x10; 0x77570 b.eq 0x78874` before indexing.
- `0x78f74`: preceded by `b.hs 0x7931c` from the index check just above.

No unguarded indexed write was added.

### 3.4 `0x8a930 → 0x8d134`: a TLB sync call became inline

Old `0x8ab14 bl 0x9b4a0`; new `0x8d318 dsb sy; 0x8d31c isb`. `0x9b4a0` was itself
`dsb sy; isb` and its new counterpart `0x9dc9c` is empty. Semantics preserved; no bound.

### 3.5 Teardown gained a pointer release (`0x45958 → 0x45f90`)

New at `0x460b8`: `mov w8,#0x85c0; add x19,x19,x8; ldr x0,[x19]; cbz x0, +0x24;
authenticate and call; str xzr,[x19]`. The old code did not release this slot. A cleanup fix
(leak / stale pointer), not a bounds check.

## 4. Emulation receipts

All runs: `zword emulate_function` (MCP), `unknown_calls: stop`, registers not listed start at
zero. `stop.at` is the next instruction to execute when the instruction budget ended, so it
identifies the path taken.

Emulated on **both** sides: `0x45da8/0x46420` (E1/E2), `0x6d4b0/0x6e4f8` index guard (E3),
`0x31d1c/0x321d0` predicate (E4). The other ten delta pairs were triaged statically (init
loops, feature paths, magic tags, moved function); their receipts are in §2–§3.

### E1 — new wait-events gate, `0x46420`, entry `0x4839c`, `x19=0`, byte `[0x698]=count`, 12 insns

| count | path | stop.at |
|---|---|---|
| 0, 1, 15, 16 | pass → translator `0x48038` | `0x4804c` |
| 17, 31, 32, 33, 255 | error log path | `0x483d4` |

Boundary is exactly 16: `cmp w8,#0x11; b.lo` (16 → 0x11 is not below → reject).

### E2 — old loop, `0x45da8`, entry `0x47824`, `x19=0`, `[0x698]=count`, `x21` = index

| count | x21 | path | stop.at |
|---|---|---|---|
| 31 | 31 | `b.hs` to loop exit | `0x478a0` |
| 32 | 31 | `b.hs` to loop exit | `0x478a0` |
| 33 | 31 | `cmp 32,#0x20` equal → `brk` path | `0x4783c` |
| 255 | 31 | `brk` path | `0x4783c` |
| 17 | 16 | `b.hs` to loop exit | `0x478a0` |
| 16 | 16 | `b.hs` to loop exit | `0x478a0` |

Old cap is 32 (the array capacity); new cap is 16.

### E3 — index guard, old `0x74f20` vs new `0x77050`

| x23 | old `0x74f20` | new `0x77050` |
|---|---|---|
| 0x0, 0xf | falls through to the array load | falls through |
| 0x10 | `brk #0x5512` at `0x761b8` | `brk #0x55b7` at `0x78878` |
| 0xffffffffffffffff | `brk #0x5512` | `brk #0x55b7` |

Identical accept/reject set; the new `tst` only adds a second trap site.

### E4 — rate-limit predicate, old `0x322b0` vs new `0x32798`

Old: `cmp x9, w11, uxtw; csel w9, w28, w12, lo` (with `x28=0xaa`, `x12=0xbb`).
New: `cmp x9, w10, uxtw; b.hs 0x327b8`.

| x9 | bound | old `x9` after csel | new path |
|---|---|---|---|
| 0 | 0 | `0xbb` | `0x327b8` (hs) |
| 0 | 1 | `0xaa` | `0x327a0` (lo) |
| 1 | 1 | `0xbb` | `0x327b8` |
| 2 | 1 | `0xbb` | `0x327b8` |
| 0xffffffff | 0x100000000 | `0xbb` | `0x327b8` |

Same predicate (`x9 < zero-extended 32-bit bound`), same selected value (`0xa` when below,
the quotient when not). The old `csel` and the new branch are equivalent; the branch-count
delta is not a new check.

## 5. What the new checks prevent (characterisation)

| check | prevents | memory access? | fit |
|---|---|---|---|
| `nbrOfWaitEvents <= 16` | iterating the wait-event loop with 17..32 entries; reaching `brk #0x5512` above 32 | yes, a **read** of `cmd+0x98+idx*0x18`; not OOB (array is 32) | 132465 (termination) shape |
| `tst x23,#0x1fff…f0` | index with bits ≥ 4 in a 16-entry table | read index; old `cmp #0xf` already rejected those | neither |
| `tst x21,#0xfffffff8` | handle with bits ≥ 3 before `&7` indexing | index is masked anyway | neither |
| extra release `[x19+0x85c0]` | leaked / stale pointer | write of 0 to a field after release | neither as worded |
| magic `0x22→0x23` | nothing (equality on a tag) | no | neither |
| new cmd `0xe0/0xe1` path | nothing (feature) | programs MMIO registers | neither |

No check in the window adds a bound on a **store** index or a size used for a **copy**.

## 6. Ranking and CVE fit

1. **`nbrOfWaitEvents <= 16`** (`0x4839c` new vs `0x47824`/`0x4789c` old) — the only new bound
   on a memory-indexing value. Guards a read, and the old array bound was already safe.
   Best fit: **CVE-2026-132465** (termination), SHAPE.
2. **Extra pointer release** (`0x460b8`) — memory-lifetime cleanup, not a bound. Could matter
   for a use-after-free CVE, but no use-after-free was shown. Unranked for either.
3. **Redundant index `tst`s** (`0x77050`, `0x6430c`) — no security value (E3).
4. **Everything else** (60 pairs with no compare/branch delta, struct growth, feature paths) —
   recompilation / layout.

**CVE-2026-113923 (OOB write, corrupt kernel memory): no firmware candidate.** No changed
function adds a bound that prevents an actual OOB write. The firmware diff neither adds nor
removes evidence for the kext-side `liveInParam` checked multiply, which remains the best
113923 candidate at SHAPE.

**CVE-2026-132465 (OOB write, termination): best firmware candidate is the wait-events cap**,
but it is a protocol limit, not an OOB-write guard.

## 7. Limits

- Both function indexes are `partial` (829 / 828 functions; discovery did not decode every
  executable byte). A function missed by discovery is in neither list. The 60 "recompile"
  pairs were classified by normalised compare/branch multisets, not by reading every line.
- The two huge functions (`0x6e4f8`, 13,281 insns; `0x62e1c`, 11,703 insns) were triaged by
  pattern (indexed stores, compare immediates, branch counts) and spot checks, not fully
  sink-traced.
- Pseudocode is inferred by the decompiler; emulation is zword's lifted IR, not silicon. The
  emulator's PAC operations are the identity and unmodelled calls stop the run.
- The firmware is the only ANE *firmware* surface; the ANE **kext** also changed between
  27.2.1 and 27.3 (`10.102.4 → 10.205.3`) and its diff is the one analysed in
  `<repo>/analysis/fixdiff_27_2_vs_27_3/01_apple_neural_engine/`.

## 8. Reproduce

```sh
unzip -j <ipsw> 'Firmware/ane/*' -d <workdir>/ane
ipsw fw ane -o <workdir>/carved <workdir>/ane/h17_ane_fw_theia_d9x[_release].im4p
zword diff <workdir>/carved/<old>.macho <workdir>/carved/<new>.macho --store <workdir>/zw \
  --view changed --limit 256
zword diff <old> <new> --store <workdir>/zw --view pair --function 0x45da8 --side old
zword decompile <workdir>/carved/<new>.macho 0x4839c --text --store <workdir>/zw
# emulation (MCP): emulate_function path=<new>.macho address=0x4839c
#   registers {x19:0x0} patches ["0x698=11"] max_instructions=12 unknown_calls=stop
```

## Appendix A — all 73 changed pairs

Format: `old → new | similarity | insns old→new | pseudocode lines +/− | compare/branch delta | verdict`.
Deltas are normalised instruction multisets; `cmp +0/-0; br +0/-0` means no change at all.

```
0x9124 -> 0x9124 | 500 | 3->3 | 1/1 | cmp +0/-0; br +0/-0 | recompile/layout (string addr)
0x9ad70 -> 0x9d578 | 750 | 4->4 | 0/0 | cmp +0/-0; br +0/-0 | recompile/layout (data addr)
0x60abc -> 0x615ec | 756 | 411->410 | 181/175 | cmp +0/-0; br +0/-0 | recompile/layout (globals renamed; cleanup fields)
0x31d1c -> 0x321d0 | 800 | 423->489 | 0/0 | cmp +1/-0; br +5/-0 | predicate equal (csel -> b.hs; E4)
0xe470 -> 0xe470 | 812 | 463->655 | 4/4 | cmp +8/-0; br +8/-0 | layout/init loops for grown struct
0x6d4b0 -> 0x6e4f8 | 825 | 11670->13281 | 0/0 | cmp +142/-1; br +203/-0 | feature expansion; indexed stores guarded
0x45a90 -> 0x460fc | 838 | 198->201 | 30/30 | cmp +0/-0; br +0/-0 | recompile/layout
0x5cdd8 -> 0x5d8d8 | 890 | 3897->3909 | 3/3 | cmp +0/-0; br +0/-0 | recompile/layout
0x45958 -> 0x45f90 | 893 | 78->91 | 31/23 | cmp +0/-0; br +1/-0 | added pointer release in teardown
0x61b30 -> 0x6265c | 895 | 492->496 | 9/9 | cmp +0/-0; br +0/-0 | recompile/layout
0x622e0 -> 0x62e1c | 895 | 11380->11703 | 3/3 | cmp +7/-1; br +31/-1 | feature + redundant index tst (E3)
0xee60 -> 0xf160 | 897 | 4365->4441 | 11/11 | cmp +5/-1; br +20/-2 | state-flag branch + index refactor
0x925e8 -> 0x94dec | 900 | 10->10 | 1/1 | cmp +0/-0; br +0/-0 | recompile/layout
0x78b08 -> 0x7b47c | 901 | 314->315 | 11/11 | cmp +0/-0; br +0/-0 | recompile/layout
0x8ad28 -> 0x8d530 | 904 | 39->36 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x45da8 -> 0x46420 | 920 | 6671->6879 | 27/27 | cmp +2/-0; br +39/-2 | protocol cap nbrOfWaitEvents<=16 (E1/E2)
0x925b4 -> 0x94db8 | 923 | 13->13 | 22/22 | cmp +0/-0; br +0/-0 | recompile/layout
0x7cbc8 -> 0x7f540 | 924 | 355->354 | 1/1 | cmp +0/-0; br +0/-0 | recompile/layout
0x7d154 -> 0x7fac8 | 924 | 281->281 | 34/34 | cmp +0/-0; br +0/-0 | recompile/layout (struct offsets grew)
0x4c5e4 -> 0x4d024 | 928 | 895->931 | 3/6 | cmp +0/-0; br +1/-0 | early-error path + allocation
0x323d4 -> 0x32a9c | 945 | 792->744 | 7/46 | cmp +0/-2; br +0/-6 | mis-paired; counterpart is added 0x32990
0xebac -> 0xeeac | 947 | 173->173 | 10/10 | cmp +0/-0; br +0/-0 | recompile/layout
0x91ed8 -> 0x946dc | 952 | 21->21 | 1/1 | cmp +0/-0; br +0/-0 | recompile/layout
0x61128 -> 0x61c54 | 954 | 297->297 | 11/11 | cmp +0/-0; br +0/-0 | recompile/layout
0x91d7c -> 0x94580 | 956 | 23->23 | 1/1 | cmp +0/-0; br +0/-0 | recompile/layout
0x92aa4 -> 0x952a8 | 958 | 25->25 | 6/6 | cmp +0/-0; br +0/-0 | recompile/layout
0x8a4 -> 0x8a4 | 962 | 338->338 | 0/0 | cmp +0/-0; br +0/-0 | recompile/layout
0x926e0 -> 0x94ee4 | 966 | 30->30 | 26/26 | cmp +0/-0; br +0/-0 | recompile/layout
0x92d80 -> 0x95584 | 968 | 64->64 | 22/22 | cmp +0/-0; br +0/-0 | recompile/layout
0x4d4b4 -> 0x4df84 | 972 | 43->43 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x518fc -> 0x523cc | 973 | 7682->7694 | 0/0 | cmp +1/-1; br +0/-0 | magic 0x22->0x23 (layout)
0x7b924 -> 0x7e29c | 974 | 44->44 | 4/4 | cmp +0/-0; br +0/-0 | recompile/layout
0x7d5b8 -> 0x7ff2c | 974 | 7615->7631 | 11/11 | cmp +17/-15; br +2/-0 | magic 0x22->0x23 (layout)
0x99f8c -> 0x9c790 | 975 | 63->64 | 8/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x90ec0 -> 0x936c4 | 976 | 85->85 | 8/8 | cmp +0/-0; br +0/-0 | recompile/layout
0x3cedc -> 0x3d4e4 | 979 | 8863->8875 | 13/13 | cmp +6/-6; br +0/-0 | magic 0x22->0x23 (layout)
0x59a44 -> 0x5a544 | 979 | 105->105 | 21/21 | cmp +0/-0; br +0/-0 | recompile/layout
0x615cc -> 0x620f8 | 979 | 345->345 | 146/146 | cmp +0/-0; br +0/-0 | recompile/layout
0x87e30 -> 0x8a630 | 980 | 50->50 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x29a04 -> 0x29e34 | 981 | 8371->8404 | 0/0 | cmp +2/-0; br +4/-1 | new command path 0xe0/0xe1
0x79d10 -> 0x7c688 | 981 | 59->59 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x89d0c -> 0x8c504 | 982 | 192->194 | 3/3 | cmp +0/-0; br +0/-0 | recompile/layout
0x7c9dc -> 0x7f354 | 983 | 68->68 | 11/11 | cmp +0/-0; br +0/-0 | recompile/layout
0x99b28 -> 0x9c32c | 984 | 69->69 | 4/4 | cmp +0/-0; br +0/-0 | recompile/layout
0x3b984 -> 0x3bf8c | 985 | 73->73 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x8a4e8 -> 0x8cce8 | 985 | 106->107 | 6/4 | cmp +0/-0; br +0/-0 | recompile/layout
0x7b7d0 -> 0x7e148 | 987 | 83->83 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x78ff0 -> 0x7b968 | 988 | 94->94 | 9/9 | cmp +0/-0; br +0/-0 | recompile/layout
0x8a930 -> 0x8d134 | 988 | 131->132 | 48/48 | cmp +0/-0; br +0/-0 | TLB sync inlined (call -> dsb/isb)
0x13294 -> 0x136c4 | 989 | 285->285 | 11/11 | cmp +0/-0; br +0/-0 | recompile/layout
0x3bf58 -> 0x3c560 | 989 | 111->111 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x87ef8 -> 0x8a6f8 | 990 | 216->216 | 10/10 | cmp +0/-0; br +0/-0 | recompile/layout
0x8b740 -> 0x8df3c | 990 | 220->220 | 0/0 | cmp +0/-0; br +0/-0 | recompile/layout (call targets only)
0x91014 -> 0x93818 | 990 | 111->111 | 4/4 | cmp +0/-0; br +0/-0 | recompile/layout
0x3ab30 -> 0x3b138 | 991 | 131->131 | 7/7 | cmp +0/-0; br +0/-0 | recompile/layout
0x79dfc -> 0x7c774 | 993 | 329->329 | 6/6 | cmp +0/-0; br +0/-0 | recompile/layout
0x8888c -> 0x8b08c | 993 | 791->789 | 19/19 | cmp +0/-0; br +0/-0 | recompile/layout
0x8c168 -> 0x8e964 | 993 | 248->249 | 0/0 | cmp +0/-0; br +0/-0 | recompile/layout
0x91aa4 -> 0x942a8 | 993 | 168->168 | 21/21 | cmp +0/-0; br +0/-0 | recompile/layout
0x92b08 -> 0x9530c | 993 | 155->155 | 27/27 | cmp +0/-0; br +0/-0 | recompile/layout
0x35c80 -> 0x36288 | 994 | 1382->1382 | 22/22 | cmp +0/-0; br +0/-0 | recompile/layout
0x84d80 -> 0x87734 | 994 | 596->596 | 9/9 | cmp +0/-0; br +0/-0 | recompile/layout
0x898cc -> 0x8c0c4 | 994 | 207->207 | 9/9 | cmp +0/-0; br +0/-0 | recompile/layout
0x79168 -> 0x7bae0 | 995 | 746->746 | 72/72 | cmp +0/-0; br +0/-0 | recompile/layout
0x7c008 -> 0x7e980 | 995 | 629->629 | 75/75 | cmp +0/-0; br +0/-0 | recompile/layout
0x9b4a0 -> 0x9dc9c | 995 | 461->461 | 0/2 | cmp +0/-0; br +0/-0 | helper emptied (dsb/isb inlined at callers)
0x3c4d4 -> 0x3cadc | 996 | 327->327 | 21/21 | cmp +0/-0; br +0/-0 | recompile/layout
0x7bae0 -> 0x7e458 | 996 | 330->330 | 8/8 | cmp +0/-0; br +0/-0 | recompile/layout
0x91604 -> 0x93e08 | 996 | 268->268 | 19/19 | cmp +0/-0; br +0/-0 | recompile/layout
0x6b84 -> 0x6b84 | 997 | 1629->1629 | 3/3 | cmp +0/-0; br +0/-0 | recompile/layout
0x59104 -> 0x59c04 | 997 | 592->592 | 15/15 | cmp +0/-0; br +0/-0 | recompile/layout
0x86510 -> 0x88ec4 | 997 | 338->338 | 2/2 | cmp +0/-0; br +0/-0 | recompile/layout
0x8eed8 -> 0x916d8 | 997 | 581->582 | 2/2 | cmp +0/-0; br +0/-0 | recompile/layout
```
