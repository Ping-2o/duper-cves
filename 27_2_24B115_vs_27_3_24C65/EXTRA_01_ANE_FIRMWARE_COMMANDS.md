# ANE firmware command descriptor → host kext structures (`cmd+0x58` = `pBuf->size`)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's devices and Apple's publicly-shipped firmware, static
> analysis only. Every claim cites a checkable artifact (address + instruction bytes).
> Re-verify before trusting.

**Question:** the ANE firmware's `CAneEngineExeLoop` translator reads a buffer descriptor embedded
in the host-submitted command. Map every field it reads around `cmd+0x38..+0x60`, determine the
firmware's expected command layout, find the matching host kext structure, and attribute
`cmd+0x58` (the `pBuf->size` of `ANE_FIRMWARE.md` §6.2): where does it come from, can a sandboxed
app influence it, did 27.3 change it?

**Headline:** the command is `sCSneCmdInferenceCall` (0x720 bytes). At `cmd+0x38` it embeds a buffer
descriptor that the firmware reads as `{valid: bit0 of byte @+0x38, addr: u64 @+0x50, size: u64
@+0x58}`. The host fills `+0x38 |= 1`, `+0x50 = DVA of the inference-request property block`,
`+0x58 = 0x3898` in `ANEFirmwareManager::sendInferenceCmd`. `0x3898` is the fixed block size of
`FixedBlockSizeMemoryPool<sCSneCmdInferenceCallProperty>`: **`cmd+0x58` is a kernel compile-time
constant, not app data**, and it is byte-identical in 27.0, 27.2 and 27.3.

---

## 1. Firmware-side command layout (read from the firmware's own code)

Image: `Firmware/ane/h17_ane_fw_theia_d9x[_release].im4p` → plaintext ARM64e `MH_PRELOAD` Mach-O
(see `ANE_FIRMWARE.md` §2). 27.0 `24A435` and 27.3 `24C65`. Stores were built with zword 0.2.2
(`sweep-*` + `xref-build` already present in `<workdir>/zw270` / `zw273`).

The command pointer is `x1`/`x19` in `sub_475a8` (27.0) / `sub_47b94` (27.3), the
`CAneEngineExeLoop.cpp` inference-call logger, which calls the translator
`sub_47a4c` / `sub_48038` with `x1 = cmd + 0x38`:

```
27.0  0x475e8  61e20091  add x1, x19, #0x38
      0x475ec  18010094  bl  0x47a4c
27.3  0x47bd4  61e20091  add x1, x19, #0x38
      0x47bd8  ...       bl  0x48038
```

### 1.1 Field table

All offsets are from the command base (`cmd`). Widths are from the actual load/store instructions.
The "firmware reader" column lists the 27.0 address; the 27.3 twin is in §4/§6.

| cmd off | width | firmware reader (27.0) | instruction | meaning |
|---|---|---|---|---|
| +0x04 | u16 | `0x475fc` | `ldrh w23, [x19, #0x4]` | command id; logged as `CMD = %#04x`. Host writes `0x404` |
| +0x1c | u32 | `0x47608`, `0x47d48` | `ldp w9, w10, [x19, #0x1c]` | `programId` (log `programId=%d`; passed to `sub_48228`/`sub_36000`) |
| +0x20 | u32 | `0x47608`, `0x47d48` | same `ldp` | `processId` (log `processId=%d`) |
| +0x24 | u32 | `0x47698` | `ldr w9, [x19, #0x24]` | procedure id / nid (log `ProcedureId=%d`) |
| +0x28 | u32 | `0x47604`, `0x47d54` | `ldr w8, [x19, #0x28]` | `priority`; asserted `>=2 && <=7` (or `==0xff`) |
| +0x30 | u64 | `0x47690` | `ldr x8, [x19, #0x30]` | uuid (log `uuid=0x%llx`) |
| **+0x38** | u32, bit0 read as byte | `0x47a6c` | `ldrb w8, [x1]` + `0x47a78 tbnz w8, #0x0` | **`pBuf->valid`** (asserted `pBuf->valid`) |
| +0x3c | ? | none | — | not read in this path |
| +0x40 | u32 | none in translator | — | host initializes to 0 (§2) |
| +0x44 | ? | none | — | not read |
| +0x48 | u32 | none in translator | — | host initializes to 1 (§2) |
| +0x4c | ? | none | — | not read |
| **+0x50** | u64 | `0x47aec` | `ldr x20, [x19, #0x18]` (x19 = cmd+0x38) | **`pBuf->addr`** — DVA/IOVA of the property block |
| **+0x58** | u64 | `0x47bdc` | `ldr x11, [x19, #0x20]` | **`pBuf->size`** — checked against the mapped window |
| +0x60 | ? | none in translator | — | not read |
| +0x98 | array 32 × 0x18 | `0x478ac` | `add x19, x1, #0x98` | wait-event array `{u32 type/mask, u64 id, u64 value}` stride 0x18 |
| +0x398 | array 32 × 0x18 | `0x4790c` | `add x22, x1, #0x398` | signal-event array, same entry shape |
| +0x698 | u32 | `0x47894` | `ldr w8, [x19, #0x698]` | packed counts: byte0 = nbrWaitEvt, byte1 = nbrSigEvt (log) |
| +0x699 | u8 | `0x4793c` | `ldrb w8, [x19, #0x699]` | signal-event count used by the loop |

The two event arrays are bounded by construction: `(0x398-0x98)/0x18 = 32` and
`(0x698-0x398)/0x18 = 32`, matching the `if (index == 0x1f) __trap()` guards.

### 1.2 The embedded descriptor at `cmd+0x38`

The translator's own struct view (zword, 27.0 `sub_47a4c`; identical in 27.3 `sub_48038`):

```c
struct s_47a4c_1 {          // x1 = cmd + 0x38
    uint8_t  field_0;       // +0x00 -> cmd+0x38 : valid, bit 0
    uint8_t  pad_1[0x17];   // +0x01..+0x17     : unread by the translator
    uint64_t field_18;      // +0x18 -> cmd+0x50 : addr
    uint64_t field_20;      // +0x20 -> cmd+0x58 : size
};
```

27.0 check block (`0x47bc4` onward, `ANE_FIRMWARE.md` §3.2, reconfirmed):

```
0x47bdc  6b1240f9  ldr  x11, [x19, #0x20]     ; pBuf->size   (cmd+0x58)
0x47be0  6b01148b  add  x11, x11, x20          ; bufAddr + size  (wrapping)
0x47be4  7f010aeb  cmp  x11, x10
0x47be8  e9070054  b.ls accept
```

27.3 is the same words shifted by `0x5ec`:

```
0x481c8  6b1240f9  ldr  x11, [x19, #0x20]
0x481cc  6b01148b  add  x11, x11, x20
0x481d0  7f010aeb  cmp  x11, x10
0x481d4  e9070054  b.ls accept
```

Nothing in the firmware writes `cmd+0x58` (or `cmd+0x50`) in the exe-loop handlers; the
descriptor is consumed read-only.

---

## 2. Host side: `sCSneCmdInferenceCall` and the function that fills it

The H16 kext is stripped, so the struct name comes from its symbol-rich sibling
`com.apple.driver.AppleH11ANEInterface` 10.14.2 (full C++ symbols). The H16 code below carries the
same field pattern at the same offsets, which is what ties the two together.

### 2.1 Named structs (H11 symbols)

- `sCSneCmdInferenceCall` — 0x720 bytes; the firmware command payload.
- `sCSneCmdInferenceCallProperty` — 0x3898-byte pool block; the data at `cmd+0x50`.
- `sCSneSegmentProperty` — segment entries (0xa0 stride, see §2.4).

Mangled producers:

```
ANEFirmwareManager::sendInferenceCmd(sCSneCmdInferenceCall*,
                                     sCSneCmdInferenceCallProperty*,
                                     sCSneSegmentProperty*)     @ H11 0xfffffe000943dbb8
ANEProgramRTResource::buildFirmwareRTInferenceCallRequest(ANEInferenceRequest&, uint)
                                                                @ H11 0xfffffe0009499c54
ANEInferenceRequest::registerRTCommand(uint, sCSneCmdInferenceCall&,
                                        sCSneCmdInferenceCallProperty*,
                                        sCSneSegmentProperty*, uint)
                                                                @ H11 0xfffffe000941baf8
ANEFirmwareManager::initializeInferenceRequestMemoryPool(bool, bool)
                                                                @ H11 0xfffffe000943d150
```

### 2.2 `buildFirmwareRTInferenceCallRequest` fills the app-derived part of the command

It `IOMallocType`s the 0x720 command (`v5`) and writes (H11 decompile, source lines cited):

```
v5[7]      = program id field      ; cmd+0x1c
v5[8]      = process id field      ; cmd+0x20
v5[9]      = x1[0x3d]              ; cmd+0x24
v5[0xa]    = *(u8*)(request+0x90)  ; cmd+0x28  priority
*(u64*)(v5+0xc) = *(u64*)(request+0x30) ; cmd+0x30 uuid
```

It does **not** write `+0x38`, `+0x40`, `+0x48`, `+0x50` or `+0x58` (grep of the full decompile).
`registerRTCommand` only stores the property/segment pointers into arrays of
`ANEInferenceRequest` and copies the priority into `cmd+0x28`.

### 2.3 `ANEFirmwareManager::sendInferenceCmd` fills the descriptor (the +0x58 source)

H11, `0xfffffe000943dbb8`:

```
0x943def4  mov x0, x22
0x943def8  mov x1, x23
0x943defc  mov w2, #0x37f8
0x943df00  bl  memmove                ; copy sCSneCmdInferenceCallProperty into the pool slot
...
0x943e004  cbz x24, +0x84
0x943e008  mov x0, x24
0x943e00c  mov x1, x20
0x943e010  mov w2, #0x720
0x943e014  bl  memmove                ; copy sCSneCmdInferenceCall into the firmware buffer
0x943e018  mov w8, #0x404
0x943e01c  strh w8, [x24, #0x4]        ; cmd+0x04 = command id
0x943e020  ldr w8, [x24, #0x38]
0x943e024  orr w8, w8, #0x1
0x943e028  str w8, [x24, #0x38]        ; cmd+0x38 bit0 = valid
0x943e02c  str wzr, [x24, #0x40]       ; cmd+0x40 = 0
0x943e030  mov w10, #0x3898
0x943e034  mov w8, #0x1
0x943e038  str w8, [x24, #0x48]        ; cmd+0x48 = 1
0x943e03c  ldr x9, [x19, #0x10]        ; DVA base
0x943e040  ldr x8, [x19, #0x38]
0x943e044  ldr x8, [x8, #0x8]          ; mapped base
0x943e048  sub x8, x22, x8             ; slot VA - mapped base
0x943e04c  add x9, x8, x9              ; + DVA base  = slot DVA
0x943e050  stp x9, x10, [x24, #0x50]   ; cmd+0x50 = DVA, cmd+0x58 = 0x3898
```

So the firmware descriptor at `cmd+0x38` is the host's `{valid, …, addr, size}` view of the
inference-request property block, and `+0x58` is written in the same store as `+0x50`.

### 2.4 `0x3898` is the property pool block size

`ANEFirmwareManager::initializeInferenceRequestMemoryPool` (`0xfffffe000943d150`):

```
v2 = round_up(*(u64*)(*x0+0x3a78), x1 * 0x3898)        ; pool size = count * block
local_48 = 0x3898; local_60 = x1; local_58 = v2;       ; logged block size
... AllocateSharedMemorySurface(*x0, v2, ...)          ; the ANE-mapped pool
v9 = IOMallocTypeImpl(kalloc_type_view ... FixedBlockSizeMemoryPool<sCSneCmdInferenceCallProperty>)
v9->field_0 = x1;
v9->field_4 = 0x3898;                                  ; <-- block size, compile-time constant
v9->field_8 = pool base VA;
v9->field_10 = RingBuffer<...>;
```

The block size is a literal in the pool constructor: `0x3898` is not derived from device tree,
the app, or the request. The `0x3898`-byte block is `0xff8 + 65 * 0xa0` exactly (header
`+0xff8`, 65 segment slots of the 0xa0 stride used by both the host copy loop and the firmware
segment loop), so the size is a designed capacity, not an arbitrary bound.

### 2.5 H16 mapping (stripped) and 27.0/27.2/27.3 comparison

The H16 function with the same field pattern (0x37f8 property copy, 0x720 command copy,
`mov #0x404`, `+0x38 |= 1`, `+0x40 = 0`, `+0x48 = 1`, `stp {addr, 0x3898} → +0x50`) is:

| build | function start | `mov w10, #0x3898` | `stp x9, x10, [x24, #0x50]` |
|---|---|---|---|
| 27.0 `24A435` | `0xfffffff008ce8ae4` | `0xfffffff008ce8f58` | `0xfffffff008ce8f78` (`092b05a9`) |
| 27.2 `24B115` | `0xfffffff008c65e20` | `0xfffffff008c66294` | `0xfffffff008c662b4` (`092b05a9`) |
| 27.3 `24C65`  | `0xfffffff008d26844` | `0xfffffff008d26cb8` | `0xfffffff008d26cd8` (`092b05a9`) |

27.0 around the store:

```
0xfffffff008ce8f38  02e48052  mov  w2, #0x720
0xfffffff008ce8f3c  51f50194  bl   memmove
0xfffffff008ce8f58  0a138752  mov  w10, #0x3898
0xfffffff008ce8f68  080540f9  ldr  x8, [x8, #0x8]
0xfffffff008ce8f6c  c80208cb  sub  x8, x22, x8
0xfffffff008ce8f70  690a40f9  ldr  x9, [x19, #0x10]
0xfffffff008ce8f74  0901098b  add  x9, x8, x9
0xfffffff008ce8f78  092b05a9  stp  x9, x10, [x24, #0x50]
```

27.3 at `0xfffffff008d26cd8` is the same `092b05a9`, with `0xfffffff008d26cb8 0a138752 mov
w10, #0x3898`. The H16 kext exports no symbol for this function (the adjacent `.a2s` carries only
stub/got names), so its name is inherited from the H11 twin, not from H16.

---

## 3. `cmd+0x58` verdict

**Where it comes from:** `ANEFirmwareManager::sendInferenceCmd` writes `cmd+0x58 = 0x3898` in the
same `stp` as `cmd+0x50`. `0x3898` is the block size of the
`FixedBlockSizeMemoryPool<sCSneCmdInferenceCallProperty>` created by
`initializeInferenceRequestMemoryPool`. Both are kernel code and kernel data.

**Can a sandboxed app influence it?** No, in this path. `0x3898` is an immediate in the pool
constructor and in `sendInferenceCmd`; the 0x720 command is copied first and `+0x50/+0x58` are
overwritten after the copy, so even app-derived bytes at those offsets in the command struct are
discarded. The address at `+0x50` is likewise computed by the kernel from the pool slot VA and the
DART mapping bases. What the app does influence is the *content* of the property block
(`sCSneCmdInferenceCallProperty`, the 0x37f8 bytes), which the firmware parses after translation.

**Consequence for the wrap in `ANE_FIRMWARE.md` §6.2:** the wrapping add `bufAddr + pBuf->size`
cannot be driven with a near-2^64 size through this field, because the size is the constant
0x3898. The wrap remains a real shape in the firmware, but it is **not app-reachable via
`cmd+0x58`**.

**Did 27.3 change it?** No. Firmware: same `ldr x11, [x19, #0x20]` / `add` / `cmp` words
(`0x481c8..0x481d4`). Kext: same `stp x9, x10, [x24, #0x50]` encoding (`092b05a9`) and same
`mov w10, #0x3898` in all three builds.

---

## 4. Firmware 27.0 vs 27.3 in the command path

| firmware site | 27.0 | 27.3 | changed? |
|---|---|---|---|
| `add x1, x19, #0x38` | `0x475e8` | `0x47bd4` | no (same word) |
| `ldrb w8,[x1]` + `tbnz w8,#0` | `0x47a6c` / `0x47a78` | `0x48058` / `0x48064` | no |
| `ldr x20,[x19,#0x18]` (addr) | `0x47aec` | `0x480d8` | no (`740e40f9`) |
| `ldr x11,[x19,#0x20]` (size) | `0x47bdc` | `0x481c8` | no (`6b1240f9`) |
| `add x11,x11,x20` | `0x47be0` | `0x481cc` | no (`6b01148b`) |
| event arrays / counts | `0x478ac`/`0x4790c`/`0x47894`/`0x4793c` | `0x47e98`/`0x47ef8`/…/`0x47f28` | same offsets |

No new validation of `+0x38/+0x50/+0x58` was added in 27.3.

---

## 5. Open items and missing evidence

1. **Type name of the `+0x38` descriptor.** It is embedded in `sCSneCmdInferenceCall`, but no
   symbol names its type. It is not `sCSneBufferDescriptor` (that one's first field is a pointer to
   a buffer, per `ZinComputeInitSneProgramTdPropertyBuf`, H11 `0xfffffe000950d4dc`). Missing:
   type/debug metadata (H16 is stripped; H11 has symbols but no DWARF structs).
2. **Meaning of `+0x40` (=0) and `+0x48` (=1).** They are host-initialized 32-bit fields; no
   firmware reader was found in the translator or its two call chains. They may be consumed by
   the DMA engine later. Missing: a firmware reader of `[pBuf+0x8]`/`[pBuf+0x10]`, or a HW
   programming step outside these handlers.
3. **Bound on the segment count.** `sendInferenceCmd` copies `nbrSeg = prop[0xff0]` segment
   entries of 0xa0 bytes into `+0xff8..` of the 0x3898 block with no visible check against the
   65-slot capacity. If `nbrSeg > 65`, the copy would run into the next pool block (same shared
   memory surface), and the firmware segment loop would read the same overrun. This is an
   **unproven observation** (SHAPE): missing is the producer of `prop[0xff0]` and any upstream
   clamp, plus the mapping of the pool blocks. Not claimed as a bug here.

---

## 6. Receipts

Both sides, same fact (`pBuf->size` at `cmd+0x58`), firmware read vs kext write.

**Firmware (27.0 `74b056bd…`, store `<workdir>/zw270`):**

```
0x47a6c  28004039  ldrb w8, [x1]            ; valid
0x47a78  a8030037  tbnz w8, #0x0, +0x74
0x47aec  740e40f9  ldr  x20, [x19, #0x18]   ; addr  = cmd+0x50
0x47bdc  6b1240f9  ldr  x11, [x19, #0x20]   ; size  = cmd+0x58
0x47be0  6b01148b  add  x11, x11, x20
0x47be4  7f010aeb  cmp  x11, x10
0x47be8  e9070054  b.ls 0x47ce4
```

**Firmware (27.3 `96c6bd3a…`, store `<workdir>/zw273`):**

```
0x48058  28004039  ldrb w8, [x1]
0x48064  a8030037  tbnz w8, #0x0, +0x74
0x480d8  740e40f9  ldr  x20, [x19, #0x18]
0x481c8  6b1240f9  ldr  x11, [x19, #0x20]
0x481cc  6b01148b  add  x11, x11, x20
0x481d0  7f010aeb  cmp  x11, x10
0x481d4  e9070054  b.ls 0x482d0
```

**Kext (H11 `4c1d528a…`, `ANEFirmwareManager::sendInferenceCmd` @ `0xfffffe000943dbb8`):**

```
0x943defc  02ff8652  mov  w2, #0x37f8
0x943df00  36030494  bl   memmove
0x943e010  02e48052  mov  w2, #0x720
0x943e014  f1020494  bl   memmove
0x943e024  08010032  orr  w8, w8, #0x1
0x943e028  083b00b9  str  w8, [x24, #0x38]
0x943e02c  1f4300b9  str  wzr, [x24, #0x40]
0x943e030  0a138752  mov  w10, #0x3898
0x943e038  084b00b9  str  w8, [x24, #0x48]
0x943e048  c80208cb  sub  x8, x22, x8
0x943e04c  0901098b  add  x9, x8, x9
0x943e050  092b05a9  stp  x9, x10, [x24, #0x50]   ; +0x50 = DVA, +0x58 = 0x3898
```

**Kext (H16 27.3 `24C65`, `<workdir>` store):**

```
0xfffffff008d26cb0  083b00b9  str  w8, [x24, #0x38]
0xfffffff008d26cb4  1f4300b9  str  wzr, [x24, #0x40]
0xfffffff008d26cb8  0a138752  mov  w10, #0x3898
0xfffffff008d26cc0  084b00b9  str  w8, [x24, #0x48]
0xfffffff008d26cd8  092b05a9  stp  x9, x10, [x24, #0x50]
```

---

## 7. Grades

| Item | Grade |
|---|---|
| Firmware command layout `+0x38` valid / `+0x50` addr / `+0x58` size | PROVEN (instruction-level, 27.0 and 27.3) |
| Enclosing host struct = `sCSneCmdInferenceCall` (0x720) | PROVEN on H11 symbols; CONFIRMED on H16 by field-pattern match |
| `cmd+0x58` written as `0x3898` by `sendInferenceCmd` | PROVEN (H11 + H16 27.0/27.2/27.3) |
| `0x3898` = property pool block size | PROVEN (`initializeInferenceRequestMemoryPool`, `field_4 = 0x3898`) |
| App cannot influence `cmd+0x58` | CONFIRMED (constant, overwritten after the 0x720 copy) |
| 27.3 unchanged | PROVEN (identical instruction words both sides) |
| Type name of the `+0x38` descriptor | UNRESOLVED |
| Meaning of `+0x40` / `+0x48` | UNRESOLVED (host values known, no firmware reader found) |
| Segment count vs 65-slot capacity | SHAPE — unproven observation, see §5.3 |

---

## 8. Reproduce

```sh
# firmware already carved (see ANE_FIRMWARE.md §7); reuse the sweep stores
zword catalog        --store <workdir>/zw270
zword decompile-at   --store <workdir>/zw270 <fw270-id> 47a4c --limit 128
zword instructions-at --store <workdir>/zw270 <fw270-id> 0x47bdc --count 8
zword decompile-at   --store <workdir>/zw273 <fw273-id> 48038 --limit 128
zword instructions-at --store <workdir>/zw273 <fw273-id> 0x481c8 --count 8

# host kext
zword decompile      --store <h11-store> <H11> 0xfffffe000943dbb8
zword instructions-at --store <h11-store> <h11-id> 0xfffffe000943e030 --count 12
zword decompile      --store <h16-store> <H16-24C65> 0xfffffff008d26844
zword search-const   --store <h16-store> <H16-24C65> 0x3898 --where code
```
