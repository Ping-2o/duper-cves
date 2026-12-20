# DATA_FLOW_GAPS — data-only attack surface: RPU lengths / counts / indices trusted without revalidation

> **AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Authorized research on the
> project owner's hardware and Apple's publicly-shipped firmware, aimed at coordinated
> disclosure. All dynamic work is in our own foreground process on the Mac twin; no daemon,
> shared service or device is driven. Every claim carries an address or a command receipt;
> re-verify before trusting.

**Question.** Where do `backboardd` / `CoreMedia` trust a length, count or index that comes
from the Dolby-Vision RPU (or from the stack/register state the RPU corruption leaves behind)
and use it for a copy, loop bound, allocation size or array index **without** re-checking it
against the destination capacity? These are the cases PAC does not help with: the pointer
being indexed may be perfectly authenticated, while the number that scales it is data.

**Binaries (all shipped, arm64e):**

| Tag | Build | Path |
|---|---|---|
| CM-270 | iOS 27.0 RC (24A435), CoreMedia | `…/24A435__iPhone17,5/dyld_shared_cache_arm64e*` (image CoreMedia) |
| CM-272 | iOS 27.2 RC (24B115), CoreMedia (the fix) | `…/24B115__iPhone17,5/dyld_shared_cache_arm64e*` |
| CM-273 | iOS 27.3 (24C65), CoreMedia | extracted `CoreMedia` (27.3 tree; `cm273/273/CoreMedia`) |
| QC-270 / QC-272 | QuartzCore 27.0 / 27.2 | `…/qc_ext/QuartzCore`, `…/qc272/QuartzCore` |
| MAC-270 | macOS 27.0 twin (live harness) | host `/System/Library/Frameworks/CoreMedia.framework` |

**Grades.** PROVEN = live receipt in our own process, or instruction-level both-side receipt;
CONFIRMED = static instruction-level with exact addresses and arithmetic; SHAPE = pattern
plausible, impact not established; UNMAPPED = value or consumer not located.

---

## 1. Method

1. Extract the RPU parser chain from the 27.0 / 27.2 / 27.3 CoreMedia disassembly
   (`hevcbridgeParseDolbyRPUDataRBSP` → `hevcbridgeParseVDRRPUDataPayload` →
   `hevcbridgeParseVdrDmDataPayload` → `…ExMetadataBlocks`).
2. For every bitstream pull, follow the value to its first *memory-scaled* use
   (`mul`/`madd`/`lsl` feeding a load/store, a loop bound, or an allocation) and record the
   guard that sits between the pull and the use.
3. Diff 27.0→27.2 (what the CVE-2026-112688 fix added) and 27.2→27.3 (what remained).
4. Prefer uses where the base pointer is trusted/authenticated and only the index/len is
   attacker data.
5. Where a path is reachable from the Mac twin, run it in our own process and keep the
   marker receipt.

Decompilation used `zword decompile` (v0.2.3) with a private `chmod 700` store; the 27.3
comparison uses the project's per-function disassembly (`cm273/dis27*_cm.txt`) and the
`d2/d3_cm.json` function diffs.

---

## 2. Value → use census (RPU parser chain)

| # | Value (source) | Guard before use | Use | Destination capacity check | 27.0 | 27.2 | 27.3 |
|---|---|---|---|---|---|---|---|
| V1 | ext-block `len` V1 (ue) | `≤ 0x100`, `bits_remaining ≥ V1` | reader advance to V1 boundary | yes (RPU buffer) | soft | hard error | same |
| V2 | array-A count `+0x334` | 27.0: `cmp #3; b.hi` skips **increment only** | `A+idx*0x1c` record write | 27.2: `idx < 4` | **gap** | fixed | same |
| V3 | array-B count `+0x1d8` | 27.0: none before write | `B+idx*0xe` record write | 27.2: `idx < 8` | **gap** | fixed | same |
| V4 | array-C count `+0x268` | 27.0: `cmp #4; b.hi` skips increment | `C+idx*0x24` record write | 27.2: `idx < 5` | **gap** | fixed | same |
| V5 | L8 record fields `0x243/0x244/0x245` | none — they are ordinary fields | overwrite array-A count (`+0x7334`) at C index 5 | none | **pivot** | C guard removes index 5 | same |
| V6 | `num_ext_blocks` class-1 (ue) | `< 0xff` | loop count of `ExMetadataBlocks` | n/a (array caps are per-array) | ok | ok | same |
| V7 | `num_ext_blocks` class-2 (ue) | `< 0xff`, and `v44 + v37 ≤ 0xff` | loop count | **yes** (sum check) | ok | ok | same |
| V8 | per-layer pivot count `v4[layer]` (ue 0x1e0) | `< 0x10` | loop bound `pivot ≤ v4[layer]`, index `layer*0xa8c + pivot*0xb4` | **no** — stride is 15 slots, bound allows 16 | gap | **gap (new bound)** | **gap** |
| V9 | per-layer component count `v96` (ue 0x217) | `< 2` | loop `v96+2` | no explicit, small | ok | ok | same |
| V10 | `v4[layer]` used as index into `v4` itself | index fixed 0..2 (`cmp x8,#3`) | fill `v4[idx] = count` | yes (3 entries) | ok | ok | same |
| V11 | CMGetDM return level (`struct+0x73ad`) | 27.0: none (A overflow can write it); 27.2: A index `< 4` | QuartzCore `cmp w0,#3; b.gt` gate | n/a — not an index | **data control** | closed | same |
| V12 | saved `x22/x21` after CMGetDM | none | caller's callee-saved use | none | **gap** | closed for A | same |

The only *new* bound in the 27.2 fix on this list is V8's loop bound (and the V2/V3/V4 hard
guards). V8 is the one that was added **without** reconciling the bound with the destination
geometry.

---

## 3. Ranked gaps

### G1 — BEST SURVIVING GAP (27.2 and 27.3): pivot-count loop bound is one past the per-layer stride

**Where:** `hevcbridgeParseVDRRPUDataPayload`.
- 27.2 entry `0x18f06fb9c`, 27.3 entry `0x18f2f34f4`, 27.0 entry `0x18efe7528`.

**Source (RPU bitstream → count array):** in `hevcbridgeParseDolbyRPUDataRBSP`, a `ue(v)`
field (trace id `0x1e0`) is pulled, checked, and stored into the 3-entry array at `x29-0x70`:
```
27.2: 0x18f067ba0  ldr  w8, [sp, #0x78]      ; ue(0x1e0)
      0x18f067ba4  cmp  w8, #0x10
      0x18f067ba8  b.hs 0x18f067f34          ; reject only >= 16  -> 15 is ACCEPTED
      0x18f067bc8  str  w8, [x10, x9, lsl #2] ; v4[layer] = w8, layer 0..2
27.3: 0x18f2f36a0  cmp w8,#0x10 ; 0x18f2f36a4 b.hs   (identical)
```

**Consumer (count → loop bound → index):**
```
27.2: 0x18f06fca0  cmp  w9, #0xf            ; v4[layer] <= 15 allowed
      0x18f06fca4  b.hi 0x18f0706b4
      0x18f06ffb0  ldr  w9, [x22, x19, lsl #2]   ; v4[layer]
      0x18f06ffb4  add  w9, w9, #1               ; loop runs pivot = 0 .. v4[layer]
      0x18f06ffb8  stur x10, [x29, #-0x90]       ; pivot++
      0x18f06ffbc  cmp  x10, x9
      0x18f06ffc0  b.lo 0x18f06fd00
...
      0x18f070028  ldr  x19, [sp, #0xb0]         ; trusted destination pointer
      0x18f070038  mul  x8, x9, #0xb4            ; pivot * 0xb4
      0x18f070040  mul  x9, x10, #0xa8c          ; layer * 0xa8c
      0x18f070044  add  x10, x19, x9
      0x18f070048  strb w23, [x10, x8]           ; [dest + layer*0xa8c + pivot*0xb4]
27.3: same at 0x18f2f35f8 / 0x18f2f3988..0x18f2f39a0
27.0: 0x18efe7638 (cmp #0xf), 0x18efe7998/79a4 (0xb4 / 0xa8c), 0x18efe79b4 (strb)
```

**The arithmetic gap:** the per-layer stride is `0xa8c`, the pivot stride is `0xb4`, and
`0xa8c / 0xb4 = 15`. A layer therefore holds **15** pivot slots (indices 0..14). The count
check admits `v4[layer] == 15`, and the (27.2-added) loop bound runs **16** iterations
(0..15). Pivot 15 writes at `layer*0xa8c + 0xa8c` = the **first byte of the next layer**;
for layer 2 it writes `0xa8c` bytes past the 3-layer region (into the next field of the
0x73b4 metadata struct). The same mismatch exists in the second array:
`0x30c / 0x34 = 15` (`0x18f0700ec`/`0x18f070104`, layer stride `0x18f0700e8` region).

**Why PAC is irrelevant:** the destination is a plain caller pointer (`x19 = [sp+0xb0]`);
the bitstream reader callbacks are PAC-signed (`blraaz x8` at `0x18f070010`,
`0x18f07008c`, …) but the layer/pivot numbers never pass through an authentication. The
signed pointer is used, the unsigned count scales it.

**27.2 vs 27.3:** 27.3 does not change this function (`d2_cm.json`/`d3_cm.json`: no length
change for `_hevcbridgeParseVDRRPUDataPayload`; the 27.2→27.3 diff is only outlined-function
renumbering and a PAC discriminator immediate `0x8a4`→`0x8a0`). **The off-by-one survives both.**

**Grade: CONFIRMED** (static: source check, loop bound, stride and store are all
instruction-level). Impact **UNMAPPED**: the overrun stays inside the 0x73b4 struct and lands
on struct+`0x2140` (layer 2), whose consumer was not located; it is a cross-layer / cross-field
corruption, not an out-of-allocation write.

---

### G2 — PROVEN data-only pivot (27.0; fixed in 27.2): L8 field aliases the L10 array index

**Where:** `hevcbridgeParseVdrDmDataPayloadExMetadatatBlocks` (27.0 `0x18eed3198`,
27.2 `0x18ef5b238`).

- Array C's 6th record is written at index 5 (`0x18eed3ca8 add x9,x9,x9,lsl#3`,
  `0x18eed3cc0 stur q0,[x21,#6]`) even though the increment was skipped. Its fields
  `0x243/0x244/0x245` land on `struct+0x7334` = **array-A count** (`DV_RPU_GRAMMAR.md` §4–5).
- The next block id 10 reads that count *before* its own clamp
  (`0x18eed3620 ldr w8,[x23,#0x334]`, `0x18eed3648 umull x8,w8,#0x1c`) and writes a record at
  `A_base + count*0x1c`.
- 27.2 hard-guards: C at `0x18ef5bd18` (`cmp w9,#5; b.hs` → cold.2), A at `0x18ef5b6c0`
  (`cmp w8,#4; b.hs` → cold.1). The alias is gone in 27.2/27.3.

**Live receipt on the Mac twin (own process, macOS 27.0 CoreMedia, today):** the harness
`dv_harness98` plants a sentinel in the caller frame at `C+0x98` and branches through it after
`CMGetDMVersionLevelFromRPU`:
```
== count10 control
SAFE TARGET reached (sentinel intact, no overwrite)
returned rc=52 (no crash)
== count11
sig=10 fault=0x33334444aaaabbbb pc=0x33334444aaaabbbb lr=0x100030a14
  x9=0x33334444aaaabbbb x10=0x16fdcde48 x21=0x16fdce420 x22=0x16fdce4d0 x29=0x16fdce2b0
```
With L8 `0x243..0x245 = 11`, the L10 record window is `C+0x94..C+0xa3` and overwrites
`C+0x98` with the four marker u16 (`0x25f..0x262` = `0xBBBB,0xAAAA,0x4444,0x3333` →
`0x33334444aaaabbbb`). With count 10 the window is `C+0x78..0x87` and the sentinel survives.
The same harness reproduces the project's earlier `0x4141414141414141` receipt at index 42.

**Grade: PROVEN** on the 27.0 twin (dynamic marker receipt), fixed 27.2 by the C guard.

---

### G3 — The backboardd consumer: corrupted QuartzCore stack slots, PAC-blind

**Where:** `CA::HDRProcessorInternal::tonemap_surface_internal` (QC-270 `0x1845ed340`).
The RPU is an IOSurface attachment (`kHDRProcessingDolbyVisionRPUDataKey`), read with
`IOSurfaceCopyAllValues` + `CFDictionaryGetValue`, then passed to the **authenticated**
`blraaz x20` → `CMGetDMVersionLevelFromRPU` (`0x1845ed888`).

After the call the function reads two stack slots that were written *before* it and never
rewritten (`QUARTZCORE_CONSUMER.md` §10):
```
0x1845ee440  ldr  x28, [sp, #0x98]   ; <-- plain data load, no authentication
0x1845ee444  ldr  x8,  [x28, #0x58]
0x1845ee450  ldaddal w9, w8, [x8, #0x18]   ; 32-bit increment at controlled address
0x1845ee460  ldr  x8,  [x28, #0x58]
0x1845ee464  stp  x16, x8, [sp, #0xb0]      ; x16 = paciza(release_hdr_iosa_param)
0x1845ee4cc  blraaz x8                      ; authenticated callback
```
`[sp+0x98]` is also read as `this` earlier (`0x1845ed988`, `0x1845ed9c4`, `0x1845eda18`, …);
`[sp+0x38]` (`CA::Render::Update*`) gives three more constrained writes at `+0x240`,
`+0x244`, `+0x5d8` (`0x1845ee4a0`–`0x1845ee4b4`, `0x1845ee5a0`–`0x1845ee5a8`).

G2's math shows `C+0x98` is exactly reachable at pivot index 11 (window `0x94..0xa3`), so the
slot is a fully-controlled 64-bit value, not just a hypothetical. The subsequent
`CFRelease`/`IOSAManager::unref` destroy path (`0x1845c8cd0`–`0x1845c8d24`) can free a fake
object. The `blraaz` callback itself is re-signed after the overflow, so PAC protects that
call but not the pointer it is handed (`x8 = [x28+0x58]`).

**Grade: CONFIRMED** for the write/index chain (G2 receipt + QC instruction-level consumer);
**SHAPE** for controlled free / CFRelease dispatch (needs `[D+0x18] == 0` and a mapped fake
object; no slide leak exists in this consumer).

---

### G4 — CMGetDM's own return value is partly RPU-controlled on 27.0

`CMGetDMVersionLevelFromRPU` returns `level = (byte at struct+0x73ad) + 2` when
`struct+0x71cf != 0` (`0x18efbf9b0`/`0x18efbf9b8`). Array-A's index-4 record writes
`0x73ac..0x73c3`, which **includes 0x73ad**, so the overflow sets the returned level. In
27.2 the A guard caps the index at 3 (last record ends `0x73a7`), so this closes too.
QuartzCore only uses the value as a `cmp w0,#3; b.gt` gate (`0x1845ed88c`), so the impact in
this consumer is a branch decision, not an index.

**Grade: CONFIRMED** (value flow), impact **UNMAPPED** (any other caller could index on it).

---

### G5 — What the 27.2 fix *did* cover (negative result, useful for the boundary)

In 27.2 every indexed write into the metadata struct is now hard-guarded:
A `0x18f06…`/`0x18ef5b6c0` (`< 4`), B `0x18ef5bcb0` (`< 8`), C `0x18ef5bd18` (`< 5`).
All other writes in `ExMetadataBlocks` are fixed offsets (`0x7320..0x7330`,
`0x71d2..0x71d6`, `0x7252..0x7254`, `0x724c..0x7250`, `0x7256..0x725c`, `0x725e..0x7264`,
`0x73a8..0x73b3`); none overlaps a count field (counts are at `0x71d8`, `0x7268`, `0x7334`).
`hevcbridgeParseVdrDmDataPayload` additionally checks `v44 + v37 ≤ 0xff`
(`dm272.c` line 316) before the second block loop. **Grade: CONFIRMED** (struct-internal
capacity is sound in 27.2/27.3).

---

### G6 — 27.2 → 27.3: the hardening went to VideoToolbox, not the RPU parser

`d3_vt.json` (27.2 vs 27.3) changes three Dolby-Vision functions that were **identical in
27.0 and 27.2**:
- `_dovi_attachMetadataToPixelBuffer` 74 → 76 instructions,
- `_DolbyVisionDecoder_StartSession` 606 → 609,
- `___vtDecompressionSessionSetupDolbyVision10p4_block_invoke` 12 → 18.

Instruction inspection of the block_invoke shows a new feature-flag gate
(`ldrb w8,[x19,#0x732]; cmp w8,#1`) around the logging call, and the attach function adds a
`cmp w8,#7` branch on a metadata field. These are gating/logging changes, **not** a new
length/count bound. The CoreMedia RPU parser functions are unchanged 27.2→27.3. So 27.3 does
not close G1.

**Grade: observation / UNMAPPED** (the semantic effect of the VT changes was not pursued).

---

## 4. Live receipts (own process only)

Harness: `/private/var/folders/…/T/opencode/dv_rpu/` (`dv_harness.c`, `dv_frame98.S`,
built `dv_harness98`). It `dlopen`s the system CoreMedia, calls the exported
`CMGetDMVersionLevelFromRPU`, and consumes a sentinel in the caller frame.

```
$ ./dv_harness98 pivot10.bin        # L8 count = 10
SAFE TARGET reached (sentinel intact, no overwrite)
returned rc=52 (no crash)

$ ./dv_harness98 pivot11.bin        # L8 count = 11
sig=10 fault=0x33334444aaaabbbb pc=0x33334444aaaabbbb lr=0x100030a14
  x9=0x33334444aaaabbbb x10=0x16fdcde48 x21=0x16fdce420 x22=0x16fdce4d0 x29=0x16fdce2b0
CAUGHT: sig=10 fault=0x33334444aaaabbbb
```

The faulting address is exactly the four marker fields written into `C+0x98`; the pointer
was a valid stack address and the *index* came from the RPU. PAC never enters the picture.

RPU generation: `python3 gen_dv_rpu.py --shape b --count 10|11 --first 0xAAAABBBBCCCCDDDD
--second 0x1111222233334444 -o pivot10|11.bin`.

---

## 5. What this does not prove

- G1's overflow stays inside the metadata struct; no out-of-allocation write or consumer of
  `struct+0x2140` was found. It is a data-integrity gap with unmapped impact, not ACE.
- G3's controlled free is not demonstrated; the slide, the `[D+0x18]==0` condition and a
  fake CF object are all unmet.
- No shipped consumer of `CMGetDMVersionLevelFromRPU` exists in the iOS 27.0 shared cache
  (`IOS_CONSUMER_CENSUS.md`, 349 linking images scanned); QuartzCore reaches it through a
  `dlsym`-resolved GOT slot (`getCMGetDMVersionLevelFromRPUSymbolLoc`), which is why the
  caller census alone is not the whole story.
- No 27.2/27.3 live run: the Mac has 27.0 CoreMedia; the fixed side is static only.

---

## 6. Reproduce

```bash
S=$TMPDIR/opencode/zw_cm        # chmod 700
# 27.2 parser
zword decompile 272/CoreMedia hevcbridgeParseVDRRPUDataPayload --store $S
zword decompile 272/CoreMedia 0x18ef5b238 --store $S          # ExMetadataBlocks
# 27.2 vs 27.3 function diffs (project tree)
python3 fndiff2.py dis272_cm.txt dis273_cm.txt               # cm273/
# Mac twin
cd $TMPDIR/opencode/dv_rpu
python3 gen_dv_rpu.py --shape b --count 11 --first 0xAAAABBBBCCCCDDDD \
        --second 0x1111222233334444 -o pivot11.bin
./dv_harness98 pivot11.bin
```

Key addresses (27.2): source check `0x18f067ba4`, count fill `0x18f067bc8`, entry bound
`0x18f06fca0`, loop bound `0x18f06ffb0`–`0x18f06ffc0`, index write `0x18f070038`–`0x18f070048`.
27.3: `0x18f2f36a0`, `0x18f2f35f8`, `0x18f2f3988`–`0x18f2f39a0`.
