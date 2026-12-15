# ANE firmware (`Firmware/ane/h17_ane_fw_theia_d9x*.im4p`) — 27.0 vs 27.3

**Scope:** static analysis only. Owner's firmware, coordinated-disclosure research.
**Question:** how does the ANE firmware compute DMA addresses (IOVA + tile offset), and did
27.3 add masking/bounds logic there?
**Assets:** `iPhone17,5_27.0_24A435_Restore.ipsw` and `iPhone17,5_27.3_24C65_Restore.ipsw`
(the task folder is named `fixdiff_27_2_vs_27_3`; the second image provided is 27.3,
`24C65`, so the comparison below is 27.0 `24A435` vs 27.3 `24C65`. The 27.2 `24B115`
tree on the same drive has no `Firmware/ane/`.)

**Headline:** the ANE firmware is **plaintext ARM64e Mach-O** in an IM4P wrapper (no
encryption, no compression), so analysis was possible. The DVA→VA (IOVA + offset)
translation is `mappedBase + (bufAddr - origBase)`, gated by three unsigned comparisons.
**That logic is instruction-for-instruction the same in 27.0 and 27.3** (the check block
and the address arithmetic are identical 32-bit instruction words, shifted by `0x5ec`).
No new mask/clamp was added in 27.3. The one residual weakness is a wrapping 64-bit add
in the size check, present in both builds.

---

## 1. Where the firmware lives and how it was extracted

`unzip -l <ipsw> | grep -i ane` shows a single file per IPSW:

| build | IPSW member | size |
|---|---|---|
| 27.0 `24A435` | `Firmware/ane/h17_ane_fw_theia_d9x.im4p` | 1,556,505 B |
| 27.3 `24C65` | `Firmware/ane/h17_ane_fw_theia_d9x_release.im4p` | 1,556,505 B |

Extracted with `unzip -j` to a scratch dir, then the embedded Mach-O was carved with
`ipsw fw ane -o <dir> <im4p>` (writes `h17_ane_fw_theia_d9x[_release].macho`, 1,556,480 B).

SHA-256 of the IM4P files:

```
27.0  864dacb8804274645c79c2c85706a1aab4e2bcc91622c72e560c2c86d82adb13
27.3  57e0651d8dbef0003fd08098c98e73954a1ddeadf48ce264bf7a78dfcb3fc213
```

`cmp -l` reports **702,711 differing bytes** despite the identical file size.

---

## 2. Format and protection

IM4P header: DER `SEQUENCE` → `IA5String "IM4P"`, `"ane"`, `"1"`, then an
`OCTET STRING` whose payload starts with `cf fa ed fe` (`MH_MAGIC_64`). The payload is a
**64-bit ARM64e Mach-O, `MH_PRELOAD`, PIE, vmaddr 0, fully plaintext**. There is no
`DNUB`/encrypted-payload marker and no LZSS/pbz wrapper: `ipsw fw ane -i` parses it
directly and all sections are file-backed plaintext. Nothing needed to decrypt it.

`ipsw fw ane -i` (27.0):

```
Magic = 64-bit MachO   Type = PRELOAD   CPU = AARCH64, ARM64e caps: USR00
Commands = 7 (Size: 2872)   Flags = NoUndefs, PIE
000 LC_SEGMENT_64 __TEXT  off=0x4000-0xc4000  addr=0x0-0xc0000      r-x
001 LC_SEGMENT_64 __DATA  off=0xc4000-0x17c000 addr=0xc0000-0x36c000 rw-
002 LC_SEGMENT_64 __DATA_CONST ...
005 LC_UUID 4E687B06-5B15-3831-A71F-A97B88560590
```

27.3 has `LC_UUID 0782780C-5923-359A-B032-60440C007A10`. Segment/section layout:

| section (virtual address, size) | 27.0 | 27.3 |
|---|---|---|
| `__TEXT.__text` | 0x0, 0x9be3c (file 0x4000) | **0x0, 0x9e7a4** (file 0x4000) |
| `__TEXT.__cstring` | 0x9be3c, 0x14bf4 | 0xa4258, 0x15175 |
| `__TEXT.__const` | 0xb4000, 0x4254 | 0xa0000, 0x4258 |
| `__TEXT.ce_env` | 0xb8280, 0x4000 | 0xb9400, 0x4000 |
| `__DATA` | 0xc0000, 0xb8000 | 0xc0000, 0xb8000 |

(`__TEXT` sections are file offset = VA + 0x4000; `__DATA` is VA + 0x4000 as well.)

Text grew by `0x9e7a4 - 0x9be3c = 0x2968` (10,600 B); the rest of the growth is strings.
The binary is stripped (`LC_SYMTAB`, no symbols), so functions were located by string
xrefs and prologue scans.

Method note: 27.0 code addresses `__cstring` with `ADRP+ADD`; 27.3 frequently uses a
single `ADR` (the string section is within ±1 MB). A naive ADRP-only xref scan therefore
misses 27.3 references; the ADR operand was decoded explicitly to find them.

---

## 3. The DMA / DVA address computation

### 3.1 The translating function

`CAneEngineExeLoop.cpp` has a buffer-address translator with this decompiled body
(identical in both builds):

```c
// sub_47a4c (27.0) / sub_48038 (27.3), 173 instructions each
uint64_t translate(s_Mapping *x0, s_Buf *x1) {
    uint64_t bufAddr = x1->field_18;      // requested address (tile/IOVA address)
    uint64_t orig    = x0->field_aba0;    // pInferenceCallPropertyBufOrig (DVA base)
    uint64_t mapped  = x0->field_aba8;    // pInferenceCallPropertyBufMapped (CPU VA base)
    uint64_t size    = x0->field_ab98;    // mapped region size
    ...
    if (orig <= bufAddr) {
        uint64_t end = size + orig;
        if (bufAddr < end && x1->field_20 + bufAddr <= end)
            return mapped + (bufAddr - orig);   // <-- IOVA + offset
    }
    ...
}
```

The assert string emitted on failure (27.0 @ `0xa65e0`, 27.3 @ `0xaeae0`, 215 chars,
identical text) is the contract:

```
(pInferenceCallPropertyBufOrig <= bufAddr && bufAddr < (pInferenceCallPropertyBufOrig + sizeOfInferenceCallPropertyBuf) && (bufAddr + pBuf->size) <= (pInferenceCallPropertyBufOrig + sizeOfInferenceCallPropertyBuf) )
```

So: `bufAddr` is the device address, `orig` is the DVA base, `mapped` is the host VA
base, and the returned DMA address is `mapped + (bufAddr - orig)`. The "tile offset"
is `bufAddr - orig`.

### 3.2 The actual instructions (both sides)

27.0 (`sub_47a4c`, check block at `0x47bc4`, accept at `0x47ce4`):

```
0x47bc4  cmp  x8, x20            ; orig vs bufAddr
0x47bc8  b.hi 0x47bec            ; reject if orig > bufAddr
0x47bd0  add  x10, x10, x8       ; end = size + orig
0x47bd4  cmp  x20, x10
0x47bd8  b.hs 0x47bec            ; reject if bufAddr >= end
0x47bdc  ldr  x11, [x19, #0x20]  ; pBuf->size
0x47be0  add  x11, x11, x20      ; bufAddr + size      <-- wrapping 64-bit add
0x47be4  cmp  x11, x10
0x47be8  b.ls 0x47ce4            ; accept if bufAddr+size <= end
...
0x47ce0  ldr  x9, [x21, #0xba8]  ; mapped base (+0xa000 object bias)
0x47ce4  sub  x8, x20, x8        ; bufAddr - orig
0x47ce8  add  x0, x9, x8         ; return mapped + offset
```

27.3 (`sub_48038`, same instructions, shifted by `+0x5ec`):

```
0x481b0  cmp  x8, x20
0x481b4  b.hi ...
0x481bc  add  x10, x10, x8
0x481c0  cmp  x20, x10
0x481c4  b.hs ...
0x481cc  add  x11, x11, x20
0x481d0  cmp  x11, x10
0x481d4  b.ls ...
...
0x482cc  ldr  x9, [x21, #0xba8]
0x482d0  sub  x8, x20, x8
0x482d4  add  x0, x9, x8
```

All comparisons are unsigned (`b.hi`, `b.hs`, `b.ls`). There is no mask or clamp on the
offset: it is a subtract-and-add inside the checked window.

### 3.3 The logging function (same in both builds)

`sub_475a8` (27.0) / `sub_47b94` (27.3), 264 instructions each, logs the translation
inputs with the format at 27.0 `0xa518d` / 27.3 `0xad512`:

```
inferenceCallProperty addresses: offset=%lld size=%lld mappedBase=%p mappedSize=%llu dvaBase=%p dvaAddr=0x%llx
```

The values are `offset = mappedAddr - mappedBase`, `size = pBuf->size`,
`mappedBase = [obj+0xba8]`, `mappedSize = [obj+0xb98]`, `dvaBase = [obj+0xba0]`,
`dvaAddr = pBuf->addr`. Diffing the full decompilations shows only address/label
renaming between the two builds.

---

## 4. The MMU mapping path (page tables)

The `ffwMMU` / `CMMUDynamic` code is `sub_889c4` (27.0, 503 instructions) /
`sub_8b1c4` (27.3). It configures TCR/TTBR and computes page-table geometry with
masks, e.g. (27.0):

```c
v40 = __shift_left64(0xffffffffffffffff, (uint64_t)(0 - v42) & 0x3f) >> 0xe;  // VA-size mask
...
*(uint64_t*)(v39 + 0x18) = __shift_left64(1, (uint64_t)(0 - v46 - 0xe) & 0x3f);
```

and it traps when a mapping does not fit:

```c
if (v46 == 0 || v45 > v34) {
    v47 = "MMU VA sz %u 0=%zu 1=%zu";
    ...
    sub_9576c("MMU private !fit: b:%lx<%lx s:%lx>%lx");
    __trap();
}
```

Diffing the two decompilations shows only instruction scheduling (`dsb sy`/`isb`
placement) and register allocation differences. The same `!fit` checks and the same
shift/mask expressions exist in 27.3.

---

## 5. What changed between 27.0 and 27.3

- `__text` grew 10,600 bytes; `__cstring` grew 0x581 bytes; UUID changed.
- Functions matched between builds by instruction-window hashing: most map 1:1 with a
  match ratio ≥ 0.95; the differences are concentrated in feature code, not in the
  address paths above.
- New strings in 27.3 describe shared-events and input-info-pool features, e.g.:
  `Shared events not initialized; send CSNE_CMD_INIT_SHARED_EVENTS_INFO first.`,
  `inputInfo pool exhausted for CR 0x%llx: trigger inputs %d, readyCount %d/%d, ...`,
  `Parked inference call (prog %d proc %d) dropped: process no longer running.`,
  `nbrOfWaitEvents %d out of range (max %d)`.
- **No new masking or bounds logic was found in the DVA translator or the MMU mapper.**
  The translator's three comparisons and the `mapped + (bufAddr - orig)` arithmetic are
  instruction-for-instruction the same in both builds.

String-level evidence that the ANE MMU messages themselves did not change: the
`MMU private`, `MMU VA sz`, `MMU private !fit` strings exist in both builds (27.0
`0xb07ca`/`0xb07f1`/`0xb080a`; 27.3 `0xb9172`/`0xb9199`/`0xb91b2`).

---

## 6. Wrap and downstream consumer

The firmware image is plaintext (see §2), so every site below is directly readable and
editable in the Mach-O; nothing here is inferred from an encrypted blob. What remains
outside this analysis is the host side (aned / the ANE kext), which is a different binary.

### 6.1 Origin of `pBuf->size`

`pBuf` is the `cmd` argument of the exe-loop handlers, not a firmware-internal buffer:

- `sub_6fd18` (`CAneEngineExeLoopHx.cpp`): `0x6fd40 mov x19, x1`; then
  `0x6fd90 mov x0, x20; 0x6fd94 mov x1, x19; 0x6fd98 bl sub_475a8`.
- `sub_47d00` (`CAneEngineExeLoop.cpp`): `0x47d30 mov x19, x1`; then
  `0x481b0 mov x0, x20; 0x481b4 mov x1, x19; 0x481b8 bl sub_475a8`.
- `sub_475a8`: `0x475e8 add x1, x19, #0x38`; `0x475ec bl sub_47a4c` (the translator).
- `sub_47a4c`: `0x47bdc ldr x11, [x19, #0x20]` with `x19 = cmd+0x38`, i.e. **`cmd+0x58`,
  a 64-bit load**. 27.3: `0x481c8 ldr x11, [x19, #0x20]` in `sub_48038`.

So `pBuf->size` is a 64-bit field at **`cmd+0x58`** of the host-submitted ANE command
structure. The firmware reads it in the translator; no store to `[cmd+0x58]` was found
in the exe-loop handlers that pass `cmd` on (`sub_6fd18`, `sub_47d00`).

The separate mapping record used for `orig`/`mapped`/region size is populated in
`CAneProgramManager.cpp`:

```
sub_43ccc (27.0) / sub_44228 (27.3), 112 instructions
0x43d7c  x0->field_aba0 = x1        ; DVA base  (pInferenceCallPropertyBufOrig)
0x43d84  x0->field_ab98 = x2        ; region size
         v4 = fnptr(g_1c4648, x1, x2, 0, "CAneProgramManager.cpp", 0x7aa)
0x43db4  x0->field_aba8 = v4        ; mapped VA  (pInferenceCallPropertyBufMapped)
```

The mapping call is PAC-indirect (`autda`/`autia` on `g_1c4648+0x28`), so the target is
resolved at runtime, and its arguments (`x1`, `x2`) come from program-manager state
(callers `0x2b758` and `0x2fa28` inside `sub_2b074`, passing `x1/x2` from the object at
`[x20+0x110]`). The corresponding 27.3 stores are `0x442d8/0x442e0/0x44310`.

Bottom line: the 64-bit buffer size at `cmd+0x58` enters the firmware from the host
command; the firmware does not clamp it. Whether the app can set it is decided in
aned/the kext, which was not analyzed here.

### 6.2 Can the wrap be hit

The check is (all 64-bit, unsigned):

```
orig <= bufAddr  &&  bufAddr < (size + orig)  &&  (bufAddr + pBufSize) <= (size + orig)
```

Both `size + orig` and `bufAddr + pBufSize` are wrapping adds. Pick
`orig = 0`, `bufAddr = 0xFFFFFFFFFFFFD000`, `pBufSize = 0xFFFFFFFFFFFFE000`:

```
end = size + orig           = 0xFFFFFFFFFFFFE000
bufAddr < end               = true
bufAddr + pBufSize          = 0xFFFFFFFFFFFFB000   (wrapped)
0xFFFFFFFFFFFFB000 <= end   = true                 -> passes
return = mapped + (bufAddr - orig) = mapped - 0x3000   (wraps below the mapping)
```

So a passing check can return an address below `mapped`, i.e. outside the mapped
region. The requirement is `pBufSize >= 2^64 - bufAddr`: the size must be within
`bufAddr` of 2^64.

Largest realistic size: if the host supplies a 32-bit size (≤ 4 GiB) and `bufAddr` is a
normal DVA (≤ 48 bits), `bufAddr + size < 2^49` and the wrap cannot happen. The wrap
needs a crafted 64-bit size of order `2^64`. The field is 64-bit, so nothing in the
firmware prevents that value; only the host-side producer can.

### 6.3 Downstream consumer

The translated value is returned in `x0` from `sub_47a4c` to `sub_475a8` and used there
as a **structure pointer**:

```
0x476a8  ldp  w11, w8, [x20, #0x24]     ; reads through the translated address
0x476ac  ldr  w10, [x20, #0x20]
0x476d4  ldr  w8, [x20, #0xac]
0x47708  add  x28, x20, #0xb0           ; then iterates entries at x20+0xb0
```

No store through `x20` was observed in `sub_475a8`; the consumer is a read/parse of the
mapped property structure (fields at +0x20, +0x24, +0xac and the entry array at +0xb0).
The actual DMA descriptor write that later consumes these values was **not located** in
this pass; the address is also logged (`0xa518d` / `0xad512`) as `dvaAddr`/`mappedBase`.

### 6.4 Verdict: **SHAPE**

- **Firmware side (graded):** an unchecked 64-bit wrapping add in the size test
  (`0x47be0` / `0x481c8`-`0x481cc`) feeds a pointer that is immediately dereferenced.
  That shape is real and identical in 27.0 and 27.3.
- **Not PROVEN:** I did not show that the host can supply `pBufSize ≈ 2^64`, nor that the
  wrapped pointer is used for a write or as a DMA source address. The size producer is
  outside this firmware image.
- **Not REFUTED:** nothing in the firmware clamps `cmd+0x58`, and the 64-bit arithmetic
  does wrap.
- To upgrade to PROVEN/CONFIRMED, the next step is the host side: trace `cmd+0x58` in
  aned / `AppleH16ANEInterface` from the app's buffer descriptor, and check for a
  clamp before submission.

---

## 7. Reproduce

```sh
# extract
unzip -j <ipsw> 'Firmware/ane/*' -d ane_270
ipsw fw ane -i ane_270/h17_ane_fw_theia_d9x.im4p
ipsw fw ane -o out270 ane_270/h17_ane_fw_theia_d9x.im4p

# zword
zword import --store ./zw270 out270/h17_ane_fw_theia_d9x.macho
zword sweep-prepare --store ./zw270 <binary_id>
zword sweep-run --store ./zw270 <binary_id> <sweep_id> --all
zword xref-build --store ./zw270 <binary_id> <sweep_id> --include-data
zword strings-xrefs --store ./zw270 <binary_id> --query "pInferenceCallPropertyBufMapped"
zword decompile-at --store ./zw270 <binary_id> 47a4c     # translator, 27.0
zword decompile-at --store ./zw273 <binary_id> 48038     # translator, 27.3
zword instructions-at --store ./zw270 <binary_id> 47bd0  # the check block
```

All artifacts were produced in a scratch directory; this file is the only repo change.
