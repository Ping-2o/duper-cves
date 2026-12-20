# G1_IMPACT — the pivot-count / pivot-stride off-by-one in `hevcbridgeParseVDRRPUDataPayload`

> **AI-GENERATED SECURITY RESEARCH.** Authorized research on the project owner's Mac and
> Apple's publicly-shipped firmware, for coordinated disclosure. The dynamic test below runs
> only in our own foreground process (a `dlopen` of the already-loaded system CoreMedia); no
> daemon, media service or device ever receives the crafted stream. Every claim carries an
> address or a command receipt; re-verify before trusting.

**Question.** `DATA_FLOW_GAPS.md` G1: the per-layer pivot count `v4[layer]` comes from RPU
`ue(0x1e0)`, is checked only `< 0x10`, and is then used as a `+1` loop bound indexing
`dest + layer*0xa8c + pivot*0xb4`. Since `0xa8c/0xb4 = 15`, a layer holds 15 slots but the
bound admits pivot 15. The same mismatch exists in the `0x30c/0x34` array
(`0x30c/0x34 = 15`). This file answers: **what is overwritten, is it consumed, is it
reachable, and how bad is it?**

**Short answer.** The overflow is real and reproducible in-process, but the overwritten
bytes are scalar bitstream values in metadata slots that **nothing reads**: the only
consumer of the 0x73b4 metadata struct in CoreMedia reads `struct+0x71cf` and
`struct+0x73ad`, which are 0x508f and 0x526d bytes above the first overwritten byte
(`struct+0x2140`). No pointer is ever stored. Grade: **CONFIRMED overflow, INERT impact** (in-struct data corruption only,
not ACE).

---

## 1. Binaries and receipts

| Tag | Build | File used |
|---|---|---|
| CM-270 | iOS 27.0 RC (24A435) | `cve_groups/05_coremedia_112688/extracted/24A435/CoreMedia` |
| CM-272 | iOS 27.2 RC (24B115) | `cve_groups/05_coremedia_112688/extracted/24B115/CoreMedia` |
| CM-273 | iOS 27.3 (24C65) | `$TMPDIR/opencode/cm273/273/CoreMedia` (extracted from the 27.3 dyld cache) |
| MAC-270 | macOS 27.0 twin | `cve_groups/05_coremedia_112688/extracted/macos27_3350/CoreMedia` |

Decompiled with `zword decompile … --store $TMPDIR/opencode/zw_g1` (private, mode 700).

**Count source (RP 2086 → 3-entry array).** In `hevcbridgeParseDolbyRPUDataRBSP` the
per-layer loop pulls a `ue(v)` and rejects only `>= 0x10`:

| build | reject check | store into `v4[layer]` | function |
|---|---|---|---|
| 27.0 | `if (v36 >= 0x10)` (pseudo L473) | `*(u32*)(sp-0x80+layer*4) = v36` (L481) | `0x18efded24` |
| 27.2 | `0x18f067ba4  cmp w8,#0x10 ; b.hs` | `0x18f067bc8` | `0x18f067390` |
| 27.3 | `0x18f2f36a0  cmp w8,#0x10 ; b.hs` | same shape | `0x18f2eace8` |

The loop is entered only when `rpu_format & 0x700 != 0` (the `v35 = *(u32*)(sp-0x8c) & 0x700`
gate in the 27.0 pseudo). It runs three times (layers 0..2).

**Consumer (count → loop bound → index).**

| build | entry | per-layer bound | loop | store(s) |
|---|---|---|---|---|
| 27.0 | `0x18efe7528` | `if (v4[v11] > 0xf)` at `L_18efe7634` | `pivot < v4[layer]+1` | `0x18efe79b4` |
| 27.2 | `0x18f06fb9c` | `0x18f06fca0  cmp w9,#0xf ; b.hi` | `0x18f06ffb0-0x18f06ffc0` | `0x18f070038-0x18f070048` |
| 27.3 | `0x18f2f34f4` | `0x18f2f35f8` | `0x18f2f3988-0x18f2f39a0` | same shape |

27.2 and 27.3 decompile to the same 676-line function: `if (v4[v11] > 0xf)`, `v11 * 0xa8c`,
`local_a0 * 0xb4`. **The off-by-one survives both.**

---

## 2. Destination map

The destination is `v5 + 0x19c`, where `v5` is the 0x73b4-byte metadata struct that
`CMGetDMVersionLevelFromRPU` allocates on its stack and passes down through
`FigHEVCBridge_GetRPUMetadata` → `hevcbridgeParseDolbyRPUDataRBSP` (27.0:
`CMGetDMVersionLevelFromRPU` at `0x18efbf940` passes `&local_73e4`; only `+0x71cf` and
`+0x73ad` are read afterwards). Two overlapping views are written into that region:

**0xb4 view** (per layer `0xa8c`, per pivot `0xb4`; 15 slots/layer):

```
+0x00  u8   2-bit mapping id (stored as a byte; the >=3 case is logged and clamped only by the log path)
+0x04  u32  signed value (hevcbridgeSEPullLong, trace 0x21c)
+0x08  u32  unsigned value (hevcbridgeUPullLong, trace 0x21d)
+0x0c  u32[8] per sub-record r=1..q+1, record stride 0x1c   (trace 0x21e)
+0x60  u32[8] per sub-record, same stride                    (trace 0x21f)
```

**0x34 view** (per layer `0x30c`, per pivot `0x34`; 15 slots/layer): `+0x00 u8`,
`+0x01 u8`, `+0x04 u32`, `+0x08 u32`, `+0x0c u32[]`, `+0x20 u32[]`.

All of these are **scalars pulled from the bitstream**. No store in either slot writes an
address, a length used as an allocation size, or a pointer; the arithmetic that forms the
store address is `base + layer*stride + pivot*slot`, with `base` a plain caller pointer.

**What pivot 15 actually hits (arithmetic):**

- 0xb4 view, layer L pivot 15 = `(L+1)*0xa8c` = **exactly layer L+1's pivot 0 slot**
  (byte-for-byte). For L=2 it is `struct + 0x2140`, the first byte after the 3-layer
  0xa8c region (`3*0xa8c = 0x1fa4`; `0x19c+0x1fa4 = 0x2140`).
- 0x34 view, layer 2 pivot 15 = `struct + 0xac0` = the first byte after the 3-layer
  0x30c region (`3*0x30c = 0x924`; `0x19c+0x924 = 0xac0`). Because the views overlap, this
  aliases the **0xb4 view's layer 0 pivot 13** slot (`(0xac0-0x19c)/0xb4 = 13`).

---

## 3. Is it consumed? No.

1. **Within CoreMedia, the struct is a stack local.** Its only reader after parsing is
   `CMGetDMVersionLevelFromRPU`, which reads `local_73e4.field_71cf` (+0x71cf) and
   `local_73e4.field_73ad` (+0x73ad) and returns an integer level (`2..4`). Both are far
   above the write region (which ends by +0x222b); nothing in the range written by G1 can
   alias them.
2. **No fixed-offset access to the overwritten range.** A scan of the full 27.0 CoreMedia
   disassembly finds no instruction referencing `#0x2140` and no reference to `#0x1fa4`.
3. **No variable-stride consumer.** The `0xa8c` stride appears only inside the parser
   (plus unrelated `mov w4,#0xa8c` error line numbers and one PAC'd global pointer). No
   other function walks the region with that stride.
4. **QuartzCore never sees the struct.** The HDR processor gets only the integer DM version
   level through the exported API; the metadata struct never escapes the CoreMedia frame.
5. **Cross-layer writes are overwritten.** For layers 0 and 1, pivot 15 writes exactly the
   next layer's pivot-0 slot, which the next layer parses and rewrites afterwards. The only
   persistent writes are layer 2 pivot 15 (`+0x2140`, 0xb4 view) and `+0xac0` (0x34 view),
   both of which are dead metadata.

The overwritten fields are therefore **counts/coefficients/flags of a metadata union, not a
consumed size, index, length or pointer**. If they were consumed, the effect would be at
worst a wrong PQ/mapping coefficient value.

---

## 4. Reachability with `ue = 15`

`ue(15)` is `15+1 = 0b10000`, i.e. four leading zeros then `10000` = **`000010000`** (9 bits).
The only check is `cmp w8,#0x10 ; b.hs` (reject `>= 16`), so **15 is accepted** and stored
into `v4[layer]`. The 0xb4 loop then runs `v4[layer]+1 = 16` iterations, pivot 0..15, and the
`> 0xf` per-layer re-check (which also admits 15) does not stop it.

Two preconditions, both attacker-controllable in an RPU but not demonstrated end-to-end
here: `rpu_format & 0x700 != 0` (to enter the per-layer loop), and the rest of the RPU
prefix must parse without error. The count source and consumer are static-confirmed on
27.0/27.2/27.3; the full RP 2086 envelope was not driven to this point in-process.

---

## 5. Dynamic marker test (own process, macOS 27.0 twin)

Harness: `$TMPDIR/opencode/g1_harness.c` (`clang -O0 -g -o g1_harness g1_harness.c`). It
`dlopen`s the system CoreMedia, resolves `CMGetDMVersionLevelFromRPU` for the slide, computes
`hevcbridgeParseVDRRPUDataPayload` at `slide + 0x18d85b46c` (first word `d503237f` verified),
builds a flat bit reader, calls the parser directly with `counts = {0,0,15}`, and dumps
which bytes of a `0xAA`-prefilled 0x8000-byte destination changed.

Input: mapping prologue `ue(0),ue(0),ue(1)`, then all-ones, with the last pivot's kind field
patched from `ue(0)` to `ue(1)` at bit 1318 (located as layer-2 pivot 0 at bit 778 plus
15 × 36 bits, cross-checked by a count-14 control).

```
$ ./g1_harness g1_marker.bin 0 0 15
[g1] rc=0 counts={0,0,15} reader: err=0 bitoff=3 consumed=2251
[g1] changed 0x2140..0x2140 (1): 03
[g1] changed 0x2144..0x214b (8): 00 00 00 00 ff ff ff ff
[g1] changed 0x2168..0x222b (196 bytes) [long]
[g1] out+0x2140 = 03 aa aa aa 00 00 00 00

$ ./g1_harness g1_marker.bin 0 0 14        # control: pivot 15 never runs
[g1] rc=0 counts={0,0,14} reader: err=0 bitoff=1 consumed=1353
[g1] out+0x2140 = aa aa aa aa aa aa aa aa
```

The writes come from these twin instructions (static, `payload.dis`):

```
0x18d85b908  strb w19, [x10, x8]   ; b4 +0x00,  x8 = pivot*0xb4 (idx via OUTLINED_FUNCTION_141)
0x18d85b968  str  w24, [x9, x8]    ; b4 +0x04,  x8 = pivot*0xb4 + layer*0xa8c + 4
0x18d85b9c4  str  w8,  [x10, x9]   ; b4 +0x08,  x9 = pivot*0xb4 + layer*0xa8c + 8
0x18d85b9d0… record arrays at +0x0c and +0x60
```

With `counts[2] = 15` the parser returns 0 and writes 0x2140..0x222b; with `counts[2] = 14`
the same input leaves 0x2140 untouched. No watched consumer field changed in either run.

**Caveat.** The `lldb` hardware-watchpoint capture was not usable on this host (the watched
address was reported unreadable at the stop and lldb auto-resumed), so the instruction-level
receipt above is the static twin disassembly paired with the dynamic byte receipt; the
address/offset arithmetic is verified from both.

---

## 6. 27.4

The local `ipsw-diffs-27rc` checkout contains diffs only up to 27.3 (`git log`: "iOS 27.3
beta 3"); **there is no 27.4 binary or diff in this repo**, so a 27.3→27.4 check of this
function could not be done. The prior note `18_coremedia_ace/CM_27_4_DELTA.md` (which used a
27.4 string/symbol diff that is not in this checkout) found no provable new bounds guard in
the RPU parser family and classified 27.4 as a refactor plus os_log expansion. That is
consistent with G1 surviving, but it is **not** a verification of G1 in 27.4.

---

## 7. Grade

| Claim | Grade |
|---|---|
| pivot 15 writes past the 15-slot layer stride (both views) | **CONFIRMED** (static arithmetic + in-process marker) |
| overwritten fields are scalar metadata, never pointers | **CONFIRMED** (store dataflow) |
| overwritten fields are consumed later | **NO** — no reader of the range; only `+0x71cf`/`+0x73ad` are read by the API |
| `ue = 15` reaches the count array | **CONFIRMED** static (`>= 0x10` reject only); full RPU not driven |
| memory-safety impact beyond in-struct corruption | **NONE FOUND** (not ACE; no OOB of the allocation, no consumed size/index, no pointer) |

**Impact: memory corruption confined to the 0x73b4 metadata struct, on dead fields →
benign/inert.** It is a correctness bug (data-integrity) worth reporting, not an
exploitation primitive on this path.
