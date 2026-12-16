# ANE firmware gap audit: 27.2 (24B115) vs 27.3 (24C65), with 27.0 (24A435) as reference

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware, static
> analysis only. Every claim cites a checkable artifact (address + instruction bytes). Re-verify
> before trusting.

**Question:** the earlier ANE pass (`../01_apple_neural_engine/ANE_FIRMWARE.md`) compared 27.0 vs 27.3.
This audit (1) enumerates the ANE firmware files the 27.2→27.3 diff actually changed, (2) extracts 27.2
as well and checks whether it differs from 27.0/27.3 in a way that matters, and (3) looks for NEW or
CHANGED validation in 27.3 around command parsing, buffer address/size checks, event arrays and
page-table setup, beyond the `CAneEngineExeLoop` translator check already documented.

**Headline:** the 27.2→27.3 diff for the ANE firmware is published as a **rename only** (`h17_ane_fw_theia_d9x.im4p`
removed → `h17_ane_fw_theia_d9x_release.im4p` added) with no content diff, so all content comparison here
is our own extraction. 27.2 is a **distinct build** (1,540,121 B vs 1,556,505 B) but matches 27.0 in the
DVA translator, the exe-loop event path and the event-array loop bound, and matches 27.3 in the MMU
`!fit` string addressing (`ADR`); no security-relevant difference from either was found.
The one substantive 27.3-only change found is a **new event-count validation**: `nbrOfWaitEvents
(cmd+0x699) <= 16`, checked before the translator and again as an assert, plus a shared-events null/state
check. The array the count indexes is still 32 entries with a 32-iteration loop bound in all three
builds, so the `<=16` gate is **tighter than the memory bound** → verdict **validation / hardware-limit
hardening, not a demonstrated memory-safety fix**.

---

## 1. ANE firmware files changed in the 27.2→27.3 diff

Source: the published diff tree
`https://github.com/Ping-2o/ipsw-diffs` →
`iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/README.md`.

The README lists under **Firmware**:

- 🆕 NEW (1): `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p`
- ❌ Removed (1): `Firmware/ane/h17_ane_fw_theia_d9x.im4p`

and repeats the same pair under **Files → IPSW**. There is **no `.md` content-diff page** for either file
(the `FIRMWARE/Firmware/` tree of that diff contains only M3, SmartIO, agx, ave, isp_bni, pmp, ansf, rans,
sptm and txm entries), and `MACHOS/` has no firmware entries. So the diff repo gives names only.

Sizes and hashes come from the IPSWs directly (SHA-256 of the IM4P member):

| build | IPSW member | IM4P size | SHA-256 | Mach-O (carved) | LC_UUID |
|---|---|---|---|---|---|
| 27.0 `24A435` | `Firmware/ane/h17_ane_fw_theia_d9x.im4p` | 1,556,505 | `864dacb8804274645c79c2c85706a1aab4e2bcc91622c72e560c2c86d82adb13` | 1,556,480 | `4E687B06-5B15-3831-A71F-A97B88560590` |
| 27.2 `24B115` | `Firmware/ane/h17_ane_fw_theia_d9x.im4p` | 1,540,121 | `1df797bd8a03599482456c456ff1bb7dc6d1bf712c31b15266e3db05b7065adc` | 1,540,096 | `5C163768-E26F-3EBA-9516-9629067E32D2` |
| 27.3 `24C65` | `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p` | 1,556,505 | `57e0651d8dbef0003fd08098c98e73954a1ddeadf48ce264bf7a78dfcb3fc213` | 1,556,480 | `0782780C-5923-359A-B032-60440C007A10` |

27.0 and 27.3 are the same IM4P size but different content; 27.2 is exactly `0x4000` bytes smaller (one
`__TEXT` segment page: `__TEXT` segment size `0xbc000` in 27.2 vs `0xc0000` in 27.0/27.3).

Section sizes (`ipsw fw ane -i`, all file-backed plaintext ARM64e `MH_PRELOAD`):

| section | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| `__TEXT.__text` | `0x9be3c` | `0x9bfa8` | `0x9e7a4` |
| `__TEXT.__const` | `0x4254` | `0x4258` | `0x4258` |
| `__TEXT.__cstring` | `0x14bf4` | `0x14c25` | `0x15175` |

Text ordering: 27.0 (`0x9be3c`) < 27.2 (`0x9bfa8`, +0x16c) < 27.3 (`0x9e7a4`, +0x27fc over 27.2). The
large growth is in 27.3, not 27.2.

---

## 2. Extracting and comparing 27.2

The 27.2 extracted tree on the ADATA drive (`24B115__iPhone17,5/`) has **no `Firmware/ane/`**, but the
separate extraction `iPhone17,5_27.2_24B115_Restore/Firmware/ane/h17_ane_fw_theia_d9x.im4p` does exist
(and the 27.2 IPSW carries the same member). 27.2 was carved with `ipsw fw ane -o` exactly like the others.

zword whole-image sweeps (same tool/store model as the earlier pass):

| build | binary_id | discovered candidates | complete / partial |
|---|---|---|---|
| 27.0 | `74b056bd…` | 823 | 735 / 88 |
| 27.2 | `43691020…` | 828 | 746 / 82 |
| 27.3 | `96c6bd3a…` | 829 | 747 / 82 |

The sweep is **partial** in all three builds (unreached executable bytes remain), so "not in the sweep"
is not proof of absence; the instruction-level comparisons below read raw `__text` bytes and do not
depend on the sweep.

**27.2 vs 27.0/27.3 in the paths examined: no security-relevant difference.** The translator check block,
the exe-loop event path and the event-loop bound have identical instruction words in 27.2 and 27.0
(§3.1–3.3). The MMU `!fit` path in 27.2 uses `ADR` for the string address like 27.3, whereas 27.0 uses
`ADRP+ADD`; the logging/trap logic is otherwise the same (§3.4). 27.2 sits between 27.0 and 27.3 in size
but carries neither the 27.3 event-count checks nor any new address/size validation.

---

## 3. Instruction-level comparison of the security-relevant areas

`__text` is VA 0 = file offset 0x4000 in all three builds, so VA→file is `+0x4000`.

### 3.1 DVA translator (buffer address/size check) — UNCHANGED in all three

The check block documented before (`pInferenceCallPropertyBufOrig <= bufAddr && bufAddr < orig+size &&
bufAddr+pBuf->size <= orig+size`) is byte-identical:

```
27.0  0x47bdc  6b1240f9  ldr  x11,[x19,#0x20]   ; pBuf->size (cmd+0x58)
      0x47be0  6b01148b  add  x11,x11,x20        ; bufAddr + size  (wrapping)
      0x47be4  7f010aeb  cmp  x11,x10
      0x47be8  e9070054  b.ls accept
27.2  0x47b24  6b1240f9
      0x47b28  6b01148b
      0x47b2c  7f010aeb
      0x47b30  e9070054
27.3  0x481c8  6b1240f9
      0x481cc  6b01148b
      0x481d0  7f010aeb
      0x481d4  e9070054
```

No new mask/clamp was added in 27.2 or 27.3. The residual wrapping 64-bit add is present in all three
(and `cmd+0x58` is the kernel constant `0x3898`, per `ANE_FIRMWARE_COMMANDS.md`).

Translator function starts (decoded from the `bl` targets in §3.2): 27.0 `0x47a4c`, 27.2 `0x47994`,
27.3 `0x48038`.

### 3.2 Exe-loop event path (command parsing) — CHANGED in 27.3 only

Function starts: 27.0 `0x47d00`, 27.2 `0x47c48`, 27.3 `0x482f0` (all `pacibsp; sub sp,sp,#0x70`).
The priority check is followed immediately by the translator call in 27.0/27.2, but by a new count check
in 27.3:

```
27.0  0x47d54  682a40b9  ldr  w8,[x19,#0x28]   ; priority
      0x47d58  08090051  sub  w8,w8,#2
      0x47d5c  1f190071  cmp  w8,#6
      0x47d60  83020054  b.cc <assert path>
      ...                                   ; no event-count check
      0x47db0  a00240f9  ldr  x0,[x19,#0x40]
      0x47db8  61e20091  add  x1,x19,#0x38
      0x47dbc  24ffff97  bl   <translator 0x47a4c>

27.2  0x47ce8  682a40b9  ldr  w8,[x19,#0x28]
      0x47cec  08090051  sub  w8,w8,#2
      0x47cf0  1f190071  cmp  w8,#6
      0x47cf4  a2140054  b.hs <assert path>
      0x47cf8  a00240f9  ldr  x0,[x19,#0x40]
      0x47d00  61e20091  add  x1,x19,#0x38
      0x47d04  24ffff97  bl   <translator 0x47994>

27.3  0x4838c  682a40b9  ldr  w8,[x19,#0x28]
      0x48390  08090051  sub  w8,w8,#2
      0x48394  1f190071  cmp  w8,#6
      0x48398  42120054  b.hs <priority handler>
      0x4839c  68625a39  ldrb w8,[x19,#0x699]   ; <-- NEW
      0x483a0  1f450071  cmp  w8,#0x11          ; <-- NEW (17)
      0x483a4  83020054  b.cc 0x483f4           ; <-- NEW: ok if count <= 16
      ...                                     ; fail: log + assert (see §4.1)
      0x483f4  a00240f9  ldr  x0,[x19,#0x40]
      0x483fc  61e20091  add  x1,x19,#0x38
      0x48400  0effff97  bl   <translator 0x48038>
```

### 3.3 Event-array loop bound — UNCHANGED (still 32)

The two event loops in the logger iterate while `x21 != 0x20` (`cmp x21,#0x20` = `bf8200f1`), i.e. 32
entries, matching the 32-slot wait/signal arrays at `cmd+0x98` / `cmd+0x398`:

| build | `bf8200f1` sites |
|---|---|
| 27.0 | `0x478ec`, `0x4794c` |
| 27.2 | `0x47834`, `0x47894` |
| 27.3 | `0x47ed8`, `0x47f38` |

So the 27.3 `<=16` gate (§4.1) is stricter than the array the count actually indexes.

### 3.4 MMU / page-table `!fit` path — UNCHANGED in logic

`!fit` string: 27.0 `0xb080a`, 27.2 `0xb4c62`, 27.3 `0xb91b2` (`MMU private !fit: b:%lx<%lx s:%lx>%lx`).
Its code reference:

```
27.0  0x891c0  200100f0  adrp x0,...
      0x891c4  00182191  add  x0,x0,#0x860
      0x891c8  d6460094  bl   <log>
      0x891cc  200100f0  adrp x0,...
      0x891d0  00282091  add  x0,x0,#0xa00
      0x891d4  ea2301a9  stp  ...
      0x891dc  64310094  bl   <trap/log>
27.2  0x891c0  e0d61550  adr  x0,...
      0x891c4  1f2003d5  nop
      0x891c8  30470094  bl
      0x891cc  a0d41550  adr  x0,...
      0x891d0  1f2003d5  nop
      0x891d4  ea2301a9  stp
      0x891dc  89310094  bl
27.3  0x8b9b8  a0c11650  adr  x0,...
      0x8b9bc  1f2003d5  nop
      0x8b9c0  34470094  bl
      0x8b9c4  60bf1650  adr  x0,...
      0x8b9c8  1f2003d5  nop
      0x8b9cc  ea2301a9  stp
      0x8b9d4  8c310094  bl
```

The only difference is the string-address materialization: 27.0 uses `ADRP+ADD`, 27.2 and 27.3 use `ADR`
(the 27.3 `__cstring` moved within ±1 MB). The `stp`/`bl` sequence and the `!fit` trap are the same shape
in all three. No new MMU validation string appeared (count of `MMU private*` messages = 2 in every build).

---

## 4. New / changed validation in 27.3 (addresses, instructions, verdicts)

### 4.1 `nbrOfWaitEvents <= 16` gate before the translator

27.3 only. String `nbrOfWaitEvents %d out of range (max %d)` @ `0xad7d9`; assert string
`cmd->nbrOfWaitEvents <= (16)` @ `0xad802`. Absent from 27.0 and 27.2 (string search = 0 in both).

```
0x4839c  68625a39  ldrb w8,[x19,#0x699]      ; count byte
0x483a0  1f450071  cmp  w8,#0x11
0x483a4  83020054  b.cc 0x483f4              ; continue if count <= 16
0x483a8  ...       adrp/ldr of log fn
0x483bc  68625a39  ldrb w8,[x19,#0x699]      ; reload for the message
0x483c8  83a03230  adr  x3,0xad7d9           ; "nbrOfWaitEvents %d out of range (max %d)"
0x483cc  09028052  mov  w9,#0x10             ; max = 16
0x483e0  e82700a9  stp  x8,x9,[sp,...]        ; args = count, 16
0x483e4  a855ff97  bl   <printf/log>
0x483e8  68625a39  ldrb w8,[x19,#0x699]
0x483ec  1f450071  cmp  w8,#0x11
0x483f0  a2130054  b.hs 0x48664              ; -> assert "cmd->nbrOfWaitEvents <= (16)"
0x48664  ...       adr  x?,0xad802
```

**Verdict: validation / hardware-limit hardening, not a demonstrated memory-safety fix.** The count at
`cmd+0x699` already indexes 32-slot arrays with a 32-iteration bound (§3.3); the new gate rejects 17..32,
which the loops handled. It tightens a protocol limit (ANE supports ≤16 wait events), it does not close an
overflow I can show. It *is* a real 27.3-only input-validation change and was not in the earlier report.

### 4.2 `nbrOfWaitEvents > 0 && <= 16` assert

27.3 only. String @ `0xb6899`, referenced by `adr x8,0xb6899` at `0x71318` (`08ac2230`) inside a
log/assert helper (format args loaded at `0x7131c`–`0x71324`, `bl` at `0x71340`). Same 16 limit as §4.1,
asserted positively (count must be in 1..16). **Verdict: validation (consistent with §4.1), not a
separate memory-safety fix.**

### 4.3 Shared-events null/state check

27.3 only. String `Shared events not initialized; send CSNE_CMD_INIT_SHARED_EVENTS_INFO first.\n` @
`0xae6bb`; absent in 27.0/27.2. Code around `0x4cf30`:

```
0x4cf30  880240f9  ldr  x8,[x20,#0x40]
0x4cf34  090d138b  add  x9,x28,x19,lsl#3
0x4cf38  291d40f9  ldr  x9,[x9,#0x38]
0x4cf3c  29f8ffb5  cbnz x9,0x4cf40
0x4cf40  0a000014  b    0x4cf68
0x4cf68  48b93070  adr  x8,...
0x4cf6c  e0272d10  adr  x0,...
0x4cf70  41ec2f70  adr  x1,...
0x4cf74  43622c50  adr  x2,...
```

It tests a shared-events pointer and logs the message when it is null. **Verdict: hardening/feature
(state diagnostic).** It is a 27.3-only guard that could also avoid a null dereference, but I did not
show that the pre-27.3 path dereferenced the null pointer, so I grade it hardening, not a proven fix.

### 4.4 Other 27.3-only strings (feature, no security relevance)

Present in 27.3 only, no bounds/validation semantics found:

- `inputInfo pool exhausted for CR 0x%llx: trigger inputs %d, readyCount %d/%d, ...`
- `Parked inference call (prog %d proc %d) dropped: process no longer running.`

**Verdict: feature / diagnostics.**

---

## 5. What did NOT change

- DVA translator buffer address/size check: identical words in 27.0, 27.2, 27.3 (§3.1).
- Event-array loop bound: 32 in all three (§3.3).
- MMU `!fit` trap/logging: same logic, only `ADRP+ADD`→`ADR` string addressing (§3.4).
- `cmd+0x58` (`pBuf->size`): no new clamp in any build; the value is the kernel constant `0x3898`.

---

## 6. Coverage

**Done rigorously (raw-byte, instruction-level):**
- Firmware file enumeration for the 27.2→27.3 diff (rename only; sizes/hashes from the three IPSWs).
- 27.2 extracted and carved alongside 27.0/27.3; section sizes and zword candidate counts recorded.
- DVA translator check block (§3.1) in all three builds.
- Exe-loop priority→translator path (§3.2) in all three builds.
- Event-loop bound instruction (§3.3) in all three builds.
- MMU `!fit` reference and trap sequence (§3.4) in all three builds.
- The three new 27.3 validation sites (§4.1–4.3), each confirmed absent from 27.0 and 27.2 by string search.

**Heuristic / limited:**
- A full function-level semantic diff of all ~829 functions was attempted (normalized instruction
  hashing and k-mer anchor chaining). With a partial sweep, a stripped binary and no symbols, the
  alignment match rate was only ~63–82% and could not be trusted to certify "unchanged" for arbitrary
  functions, so it is **not** used as evidence here. Unrelated feature functions may therefore have
  changed in 27.3 without being itemised.
- `__DATA` (state tables, vtables) was not diffed.
- The host side (`aned` / `AppleH16ANEInterface` kext) is out of scope for this firmware audit.

**To upgrade §4.1 to a security verdict:** the host side must be traced for the producer of
`cmd+0x699` and any 16-entry structure it might index (the kext was analysed separately in
`ANE_FIRMWARE_COMMANDS.md`, where `cmd+0x58` was shown to be a kernel constant).

---

## 7. Reproduce

```sh
# firmware (IM4P) members
unzip -oj <ipsw> 'Firmware/ane/*' -d <workdir>/raw/<ver>
ipsw fw ane -i <workdir>/raw/<ver>/h17_ane_fw_theia_d9x[_release].im4p
ipsw fw ane -o <workdir>/out<ver> <workdir>/raw/<ver>/h17_ane_fw_theia_d9x[_release].im4p

# zword (see ANE_FIRMWARE.md §7 for the full store setup)
zword import        --store <workdir>/zw<ver> <workdir>/out<ver>/h17_ane_fw_theia_d9x[_release].macho
zword sweep-prepare --store <workdir>/zw<ver> <binary_id>
zword sweep-run     --store <workdir>/zw<ver> <binary_id> <sweep_id> --all
zword xref-build    --store <workdir>/zw<ver> <binary_id> <sweep_id> --include-data

# the new 27.3 gate and its absence in 27.0/27.2
zword strings --store <workdir>/zw273 <id273> --query "nbrOfWaitEvents %d out of range"
zword instructions-at --store <workdir>/zw273 <id273> 0x4839c --count 16
zword instructions-at --store <workdir>/zw272 <id272> 0x47ce8 --count 16
zword instructions-at --store <workdir>/zw270 <id270> 0x47d54 --count 16

# unchanged translator block
zword search-bytes --store <workdir>/zw272 <id272> "6b1240f9 6b01148b 7f010aeb e9070054"
```
