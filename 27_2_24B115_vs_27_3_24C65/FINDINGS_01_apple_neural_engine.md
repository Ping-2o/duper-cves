# FINDINGS - apple neural engine

Group source: `01_apple_neural_engine`. One file per category; each section below is one agent report.


---

## ANE_FIRMWARE.md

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


---

## ANE_MAC_FEASIBILITY.md

# ANE_MAC_FEASIBILITY.md — ANE (H11) feasibility check on this Mac

> AI-generated security research (same notice as AGENTS.md). Read-only / static checks plus an
> open-only IOKit probe (no selector ever called) on the owner's own machine. Re-verify before
> trusting.

**Verdict:** the Mac has a real ANE (`com.apple.driver.AppleH11ANEInterface` 10.14.2), but an
**unprivileged (uid 501) process cannot open a user client**, so the Mac is **not a usable runtime
oracle** for the ANE tile/plane bug. It is still usable for **static** comparison. Its kext has
neither tile-region error string — the same pre-fix string inventory as the H16 27.0/27.2 binaries
(but H11 is a different ANE generation, so this is suggestive, not proof).

---

## 1. ANE kext identity

`kmutil showloaded | grep -i ane`:

```
 52  0  0xfffffe000747b5c0  0x4a664  0x4a664  com.apple.driver.AppleH11ANEInterface (10.14.2)
                                             95AC5C09-1663-3C62-961B-E214AF89FD1A <51 41 37 ...>
```

The bundle on disk is only a stub (`Contents/Info.plist`, `version.plist`, `_CodeSignature`); the
executable lives in the boot kernel collection. Extracted from the KC decoded earlier
(`/private/var/folders/bf/.../T/opencode/amfi_132369/kc_dec/kernelcache.decompressed`):

```
ipsw kernel extract kc_dec/kernelcache.decompressed com.apple.driver.AppleH11ANEInterface -o ane_mac
```

| Item | Value |
|---|---|
| Bundle id | `com.apple.driver.AppleH11ANEInterface` |
| CFBundleVersion / ShortVersion / `LC_SOURCE_VERSION` | **10.14.2** |
| `LC_UUID` | `95AC5C09-1663-3C62-961B-E214AF89FD1A` (matches the loaded kext) |
| Loaded at | `0xfffffe000747b5c0` |
| IOKit service | `H11ANE`, class `H11ANEIn`, matched on `ane,t8020` (`AppleARMIODevice`) |
| ANE device properties | `ANEDevicePropertyANEVersion=64`, `MinorVersion=17`, `NumANECores=16`, `ArchitectureTypeStr="h13g"` |
| Also | `H1xANELoadBalancer` (`ANEDriverRoot`), `H11ANEInUserClient`, `H11ANEInDirectPathClient` |

This Mac is an M1 (`T8103`, `MacBookAir10,1`), so the ANE is **H11/h13g**, not the H16 the iOS bug
was found on.

## 2. Tile/plane strings (fixed vs vulnerable)

`strings -a <binary> | grep -E 'Tile regions (outside plane|exceed surface)'`:

| Binary | outside plane | exceed surface | reading |
|---|---|---|---|
| **Mac H11 `10.14.2`** | **0** | **0** | not-fixed shape |
| H16 24A435 (27.0) | 0 | 0 | vulnerable |
| H16 24B115 (27.2) | 0 | 0 | vulnerable |
| H16 24C65 (27.3) | 1 | 1 | fixed |

The error strings were **added by the fix**, so their absence is the vulnerable-side signature.
The Mac kext matches the vulnerable side. Related shared strings also match the pre-fix H16
inventory exactly: `planeIdx` 2, `surfaceID` 30, `planeSize` 1, `surfaceSize` 3,
`metaOffset`/`dataOffset` 0 (H16 24C65 has 4/45/2/4/1/2 because the new messages add them).

Caveat (honest limit): H11 is a different generation from H16. Absence of the strings means the
kext is *not fixed*, not that it contains the *same* buggy function. Confirming the latter needs
a symbol-level function comparison (H11 has symbols; H16 does not).

## 3. Safe open probe

`ane_probe.c` (single clang invocation):

```
xcrun -sdk macosx clang -framework IOKit -framework CoreFoundation ane_probe.c -o ane_probe
./ane_probe
```

It does `IOServiceMatching("H11ANEIn")` → `IOServiceGetMatchingService` →
`IOServiceOpen(type)` for type 0..3 → `IOServiceClose` if it ever succeeded. **No external method
or selector is called.** Output:

```
matched service: class=H11ANEIn (io_service_t=0x1d0b)
IOServiceOpen(type=0) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=1) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=2) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=3) -> 0xe00002c7 ((iokit/common) unsupported function)
```

**No type opens** (`0xe00002c7` = `kIOReturnUnsupported`). Static confirmation of why:
`ANEHWDevice::newUserClient` and `H11ANEInUserClient::init` are entitlement-gated (the kext
references `com.apple.private.ane.allow-set-client-hints`, `…allow-share-coalition-hints`,
`…mappingMutableWeightsBuffer.allow`, `ANEClientInfo::create(task,…)`), the debug
`externalMethod` is additionally gated on a global debug byte (`0xfffffe000c961c31` bit 2), and
`ioreg` shows one `H11ANEInUserClient` instance already owned by a privileged process.

## 4. Dispatch table / selector notes

The kext does not open, so a live selector comparison is not possible. Best-effort static view:

- `H11ANEInUserClient::externalMethod` (`0xfffffe00094560ac`, 72 insns) dispatches a 4-entry
  debug table (index from a global, clamped to 3) and is disabled unless the debug byte above is
  set. `H11ANEInDirectPathClient::externalMethod` (`0xfffffe00094562a8`) has the same shape.
- H11 exposes ~167 named `ANE_*` handler symbols (`ANE_DeviceOpen`, `ANE_ProgramSendRequest`,
  `ANE_MemoryMapRequest`, `ANE_DoProgramCreate`, `ANE_GetProgramOutput`, …).
- H16 24C65 is fully stripped (`nm`: no symbols), but references the same handler names as
  strings (`ANE_DeviceOpen` 1, `ANE_ProgramSendRequest` 3, `ANE_MemoryMapRequest` 3,
  `ANE_DoProgramCreate` 4), so the handler family is shared. An exact selector count for H16
  cannot be read without opening the client.

## 5. Conclusion and safest next experiment

- **Oracle usable?** **No** for runtime. An unprivileged process cannot open the ANE user client
  (all types 0..3 → `kIOReturnUnsupported`); the interface is entitlement-gated and debug-gated.
  Trying to force it (entitlements, root, boot-args) would be invasive on the owner's working Mac
  and is **not recommended**.
- **Static oracle usable?** **Yes.** The extracted H11 kext has full symbols, so the tile/plane
  validation function can be located and compared against the H16 24A435/24C65 function by
  normalized disassembly, entirely read-only.
- **Safest next experiment:** a read-only static comparison of the H11 surface/plane validation
  code against H16 24A435 (vulnerable) and 24C65 (fixed) to see whether H11 contains the same
  unchecked tile-region arithmetic. No ANE selector should be called on this machine.

## 6. Artifacts (session-local, not in the repo)

Under `<workdir>/ane_mac/`:
`com.apple.driver.AppleH11ANEInterface` (extracted kext), `h11.asm` (llvm-objdump),
`ane_probe.c` / `ane_probe` (open-only probe).


---

## ANE_TRIGGER_PATH.md

# ANE_TRIGGER_PATH.md — walking UP from the ANE tile/plane checker to the external-method selector (iOS 27.0)

> **AI-generated security research** (same notice as AGENTS.md). Authorized research on the
> owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle PoCs
> only. Every claim cites a checkable artifact (function VA, call site, string, pseudocode).
> Re-verify before trusting. Produced by a subagent in one session.
>
> Target build: iOS 27.0 (24A435), `com.apple.driver.AppleH16ANEInterface`
> (`<workdir>/ane/24A435/…`,
> binary_id `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b`).
> 27.2 (24B115) and 27.3 (24C65) used for both-side receipts. Tool: zword v0.2.2, own `--store`.
>
> Grade key: **PROVEN** = both-side instruction/pseudocode decisive · **CONFIRMED** = one side
> proven + advisory/shape match · **SHAPE** = structural match only · **UNMAPPED** = no edge found.

---

## 0. Verdict summary

| Question | Answer | Grade |
|---|---|---|
| Where does the checker sit? | `0xfffffff008c2cf00`, called from 4 named ANEClientInterface methods: `addStatsBuffer`, `createInputBuffers`, `createOutputBuffers`, `createClientResource` | **PROVEN** |
| How is it reached from userspace? | External-method dispatch table **B** at `0xfffffff007ff0148` (count `0x10`): **selector 7** (`memoryMapRequest`) and **selectors 2/3/4** (`programChainingPrepare`) call into it by direct calls | **PROVEN** (downward closure) |
| Which selector creates the object? | **Selector 4 of dispatch table A** (`0xfffffff007ff03c8`) enters the `ANEClientInterface` constructor at `0xfffffff008cb9cd0` | **PROVEN** |
| User-structure fields | `reference+0x810` = memory-map descriptor count (must be `< 0x81`); plane data reaches the checker through `ANEClientInterface+0x1f40` (stride `0x10`) and `+0x1f60` (stride `0x200`), indexed by plane | **SHAPE** (partial) |
| How the dispatch functor itself is invoked | No static pointer to the functor `operator()` exists in `__DATA_CONST`/`__DATA` (full-segment byte scan) | **UNMAPPED** |

**Bottom line:** the concrete entry is **selector 7 of table B** (`memoryMapRequest`) for the
buffer path, and **selectors 2/3/4 of table B** (`programChainingPrepare`) for the
client/shared-resource path. Both require the **ANEClientInterface created by selector 4 of
table A** to exist first (`x0->field_d8 == 2` is checked by the dispatch wrapper before either
table is used).

---

## 1. The checker and its direct callers on 27.0

`zword callers <bin> 0xfffffff008c2cf00` → 4 callers. Each caller is a block inside a function
that logs a request name (found by `zword find-string` of the `__func__`-style string):

| Caller (function start) | Call sites | Name string found at that function | Role |
|---|---|---|---|
| `0xfffffff008c24d40` | `0xfffffff008c24e38` | `addStatsBuffer` | stats buffer |
| `0xfffffff008c2712c` | `0xfffffff008c274d4`, `0xfffffff008c27884` | `createInputBuffers` | input buffers |
| `0xfffffff008c27be8` | `0xfffffff008c27f48`, `0xfffffff008c28274` | `createOutputBuffers` | output buffers |
| `0xfffffff008d59440` | `0xfffffff008d595f4` | `createClientResource` | client resource |

(These are the same four roles the 27.3 build has: `addStatsBuffer 0x8c72bf4`,
`createInputBuffers 0x8c7456c`, `createOutputBuffers 0x8c750a0`, `createClientResource 0x8dc94c8`,
`createSharedResource 0x8c76e00`; 27.3 checker `0x8d614b0`.)

---

## 2. Upward closure by direct calls (27.0)

BFS over `zword callers` from `0xfffffff008c2cf00`, depth 8 (all edges below are direct `call`
or `tail_jump` with recorded call sites):

```
memoryMapRequest     0xfffffff008cb9318
  └─ 0xfffffff008c26148
       └─ 0xfffffff008c23bd0
            ├─ createInputBuffers   0xfffffff008c2712c ──► checker
            ├─ createOutputBuffers  0xfffffff008c27be8 ──► checker
            └─ ...

programChainingPrepare 0xfffffff008cb8c30
  └─ 0xfffffff008d5fb98
       └─ 0xfffffff008d5fc28
            └─ 0xfffffff008d58118
                 └─ createClientResource 0xfffffff008d59440 ──► checker

addStatsBuffer        0xfffffff008c24d40
  └─ 0xfffffff008c21ec0
       └─ 0xfffffff008c212b0
            └─ 0xfffffff008c20d50
                 └─ 0xfffffff008cb5578
                      └─ 0xfffffff008cbd920   (logs "ANE_ProgramSendRequest")

ANE_MemoryMapRequest  0xfffffff008cbdde4
  └─ 0xfffffff008cb9318 (memoryMapRequest)

ANE_ProgramChainingPrepare 0xfffffff008cbd788
  └─(tail) 0xfffffff008cb8c30 (programChainingPrepare)
```

Top-of-closure nodes (`0xfffffff008cbd788`, `0xfffffff008cbd920`, `0xfffffff008cbdde4`) log
`ANE_ProgramChainingPrepare`, `ANE_ProgramSendRequest`, `ANE_MemoryMapRequest` respectively
(`local_68.field_0` / `local_0` string stores in their pseudocode). No direct caller exists for
them inside the kext.

---

## 3. Object model / virtual dispatch

There is no RTTI and no symbol table, but the constructors carry the class names:

```
0xfffffff008cbc8dc (metaclass init):
  sub_...d65930(&g_…b43d8, "ANEClientInterface",              super, 0x1a0);  vtable = 0xfffffff007fee650
  sub_...d65930(&g_…b4400, "H11ANEInUserClient",              &…b43d8, 0x1a0); vtable = 0xfffffff007feecd8
  sub_...d65930(&g_…b4428, "H11ANEInDirectPathClient",        &…b43d8, 0x1a0); vtable = 0xfffffff007fef360
  sub_...d65930(&g_…b4450, "H1xANELoadBalancerClient",        &…b4400, 0x1a0); vtable = 0xfffffff007fef9e8
  sub_...d65930(&g_…b4478, "H1xANELoadBalancerDirectPathClient", &…b4428, 0x1a0); vtable = 0xfffffff007ff0070
```

- `ANEClientInterface` is a base class (size `0x1a0`) with two user-client subclasses
  (`H11ANEInUserClient`, `H11ANEInDirectPathClient`), each with a load-balancer subclass.
- Vtables are contiguous in `__DATA_CONST` (`0xfffffff007fee650` = ANEClientInterface,
  `0xfffffff007feecd8` = H11ANEInUserClient, `0xfffffff007fef360` = H11ANEInDirectPathClient, …).
- **The dispatch-table entries are not function starts.** `0xfffffff007ff0148` entry 2/3/4
  (`0xfffffff008cb8ccc`, `…8e74`, `…901c`) all fall inside `0xfffffff008cb8c30 …
  0xfffffff008cb9160` (`programChainingPrepare`), and entry 7 (`0xfffffff008cb9340`) falls
  inside `0xfffffff008cb9318 … 0xfffffff008cb9404` (`memoryMapRequest`). The compiler merged
  many methods into shared multi-entry functions; a vtable slot can point at a block in the
  middle of another method's extent. This is why "no call edge" from a selector handler into the
  cluster appears when you only look at function starts.

---

## 4. The external-method tables and selector → checker mapping

Both tables are `IOExternalMethodDispatch`-shaped arrays (40-byte stride observed:
`{function(8), packed checkScalarIn/checkStructIn(8), packed checkScalarOut/checkStructOut(8), 16 bytes}`),
referenced from two `operator()` functors:

| Table | VA | Count arg | Referencing functor | Entries |
|---|---|---|---|---|
| A | `0xfffffff007ff03c8` | `0xb` | `0xfffffff008cbbb98` | 11 |
| B | `0xfffffff007ff0148` | `0x10` | `0xfffffff008cbb994` | 11 non-null (5 null) |

Both functors check `x0->field_d8 == 2` before calling
`sub_fffffff008d65bd0(x0, selector, args, &table, count, x0->field_198, 0)`, which tail-calls the
global function pointer `g_fffffff008009920` (the real `IOUserClient::externalMethod`).

Selector → entry (index = selector):

- Table A: `0` `0x8a8c`, `1` `0x8be4`, `2` `0x9920`, `3` `0x9c04`, `4` `0x9cf4`, `5` `0x9de4`,
  `6` `0x9f78`, `7` `0xa0f8`, `8` `0xa280`, `9` `0xa370`, `10` `0xa62c`
- Table B: `0` `0x8a8c`, `1` `0x8be4`, `2` `0x8ccc`, `3` `0x8e74`, `4` `0x901c`,
  `5` `0x9160`, `6` `0x9250`, `7` `0x9340`, `8` `0x9430`, `9` `0x95dc`, `10` `0x9788`

**Selector 4 of table A is the ANEClientInterface factory:** `0xfffffff008cb9cf4` is inside
`0xfffffff008cb9cd0 … 0xfffffff008cb9d1c`, and `0xfffffff008cb9cd0` is the constructor that
passes `"ANEClientInterface"` and size `0x1a0` to the OSMetaClass allocator (§3).

**Selectors of table B that reach the checker** (downward BFS, depth 4, intersecting the
upward closure of §2):

| Selector | Entry | First cluster node hit | Path |
|---|---|---|---|
| 2 | `0xfffffff008cb8ccc` | `0xfffffff008d5fb98` | programChainingPrepare → createSharedResource/createClientResource → checker |
| 3 | `0xfffffff008cb8e74` | `0xfffffff008d5fb98` | same |
| 4 | `0xfffffff008cb901c` | `0xfffffff008d5fb98` | same |
| 7 | `0xfffffff008cb9340` | `0xfffffff008c26148` | memoryMapRequest → createInputBuffers/createOutputBuffers → checker |

Table A has **no** selector whose direct-call closure reaches the checker; it is the control
table (open/close/create interface), not the data path.

---

## 5. What the user-supplied structure contributes

- **Memory-map descriptor count.** Selector 7 tail-calls
  `sub_fffffff008c26338(device=[self+0x20], reference, args)`; the first thing it does is
  `validateMemoryMapParams(reference)`:

  ```c
  uint32_t v4 = x1[0x204];      // = reference + 0x810
  if (v4 < 0x81) return 0;      // 129 descriptors max
  ... log ... return 0xe00002c2;
  ```

  So `reference+0x810` is a user-influenced count, already bounded in 27.0.

- **Plane / tile data.** In `createInputBuffers` the checker is called as
  `checker([this+0x10], &params, &resourceInfo)` (sites inside `0xfffffff008c2712c`). The
  `params` block is filled from `this` fields `0x248`, `0x1f40 + plane*0x10`,
  `0x1f60 + plane*0x200`, a resource descriptor `v7` and `v7[0x10..]`; the `resourceInfo` block
  is `{ planeIndex, *((uint64*)(v7+0x38)), … }`. The plane index is the loop variable and the
  two arrays at `+0x1f40/+0x1f60` are the per-plane descriptors consumed by the checker.

  The exact selector/field that writes `ANEClientInterface+0x1f40/+0x1f60` was **not** located
  in this session (`memoryMapRequest` itself does not write them), so the field-level mapping
  from the user structure to the plane offsets is **SHAPE**, not proven.

---

## 6. Prerequisites

1. The ANEClientInterface object must exist: **table A selector 4** runs its constructor
   (`0xfffffff008cb9cd0`).
2. The dispatch wrapper requires `x0->field_d8 == 2` (client state/enabled); otherwise
   `0xe00002e2`.
3. For the memory-map path, the reference object's descriptor count at `+0x810` must be
   `< 0x81` (`validateMemoryMapParams`).
4. For the chaining path, `programChainingPrepare` looks up a resource with magic `0xa630`
   (`sub_fffffff008d65c60(args, 0xa630, 0x20003, x0[6])`), i.e. a program must already be
   loaded and a resource registered.
5. For a real surface plane, a mapped surface (IOSurface-backed) must be attached to the client.

---

## 6b. Client obtainability (27.0) — can an app get the Table B client?

Device facts this section builds on (iPhone 16e, 27.0, signed app, no ANE special
entitlements): `ANEDriver` type 1 → success (client selector set matched Table A); `ANEDriver`
types 0, 2, 3 → `0xe00002c7` (`kIOReturnUnsupported`); `H11ANEIn` types 0–3 → `0xe00002c7`.

### 6b.1 ANE services and their `newUserClient`

`zword kernel <27.0 kc> --view names --kext com.apple.driver.AppleH16ANEInterface --query newUserClient`
returns exactly four:

| Service class | `newUserClient` | Behaviour |
|---|---|---|
| `ANEDriver` | `0xfffffff008c1612c` (vtable slot 141) | real type switch (§6b.2) |
| `ANEHWDevice` | `0xfffffff008d0a970` | returns `0xe00002c9` (unsupported) |
| `ANEPrivilegedVMAccess` | `0xfffffff008d41c64` | returns `0xe00002c1` |
| `ANEClientHints` | `0xfffffff008d4610c` | hints client, not the ANE compute client |

There is **no `H11ANEIn::newUserClient`** override in the names index, which matches the device
result (types 0–3 → `kIOReturnUnsupported`, the `IOService` default).

### 6b.2 `ANEDriver::newUserClient` type map (PROVEN, `0xfffffff008c1612c`)

Pseudocode (`x3` = type, `x4` = &handler):

```c
if (type == 1) { /* falls through to the class-X block */ }
else if (type == 6) return 0xe00002c9;            // unsupported
else if (type != 4) {                             // 0, 2, 3, 5, 7, ...
    v9 = alloc(g_fffffff007fef3d8);               // class Y
    if (auth(v9, task) fails) return 0xe00002c9;
    ... v9->vtable[0x360](v9, self); v9->vtable[0x2b0](v9, self); ...
    *x4 = v9; return 0;                          // SUCCESS
}
// type == 1 or 4
v9 = alloc(g_fffffff007fefa60);                   // class X
if (auth(v9, task) fails) return 0xe00002c9;
... *x4 = v9; return 0;
```

So: **type 1 and 4 → class X**, **type 6 → unsupported**, **every other type → class Y**.
`newUserClient` returning 0 for Y is not the end of the open: the created client's `init`
(§6b.4) is what rejects an unentitled caller on device (`0xc7`).

### 6b.3 Which class owns which dispatch table

- **Device receipts (authoritative, iPhone 16e / 27.0, signed app, no ANE special
  entitlements):** `ANEDriver` type 1 → success; types 0, 2, 3 → `0xe00002c7`
  (`kIOReturnUnsupported`); `H11ANEIn` types 0–3 → `0xe00002c7`.
- Therefore **class X (`g_fffffff007fefa60`, type 1/4) = the Table A client** (the only client
  the app actually obtained), and **class Y (`g_fffffff007fef3d8`, types 0/2/3/5/…) is not
  obtainable unentitled** — the earlier "type 0 → Table B by elimination" guess is **retracted**.
- Y's identity is now anchored by a string: its init routine `0xfffffff008d16674` logs
  `virtual bool ANEDriverDebugClient::init(task_t, OSDictionary *)`. So Y = **`ANEDriverDebugClient`**
  (a debug client), not a normal app client.

Grade: type map **PROVEN** (§6b.2); X = Table A **CONFIRMED** (device); Y = entitlement-gated
**CONFIRMED** (device + §6b.4); Y = Table B **SHAPE** (ownership still unresolved, §8).

Naming: only Y has a recovered name (`ANEDriverDebugClient`, from its init log string). X's
class name was not recovered; it is the client an app gets from `ANEDriver` type 1 and it uses
Table A. The earlier DirectPath/`H11ANEInUserClient` naming guess is dropped.

### 6b.4 Entitlement gate

Strings in the kext: `com.apple.ane.iokit-user-access`, `IOUserClientEntitlements`,
`com.apple.private.ane.*`, `com.apple.ane.allow-dataChaining-access`.

| String | Referencing function(s) |
|---|---|
| `com.apple.ane.iokit-user-access` | `0xfffffff008cb43b4`, `0xfffffff008d16674` |
| `IOUserClientEntitlements` | `0xfffffff008cbc484`, `0xfffffff008d16874` |

`0xfffffff008d16874` is a client `start` routine: it installs
`IOUserClientDefaultLocking`, `…SetProperties`, `…SingleThreadExternalMethod` and the
`IOUserClientEntitlements` property from `g_fffffff00800a110`. No explicit
`com.apple.private.ane.*` comparison exists inside `ANEDriver::newUserClient`; the per-class
gate is in the client's `init`:

`0xfffffff008d16674` (`ANEDriverDebugClient::init`, per its own log string) does

```c
uint64_t v3 = sub_fffffff008d65990(task, "com.apple.ane.iokit-user-access"); // 0xfffffff00744ff94
if (v3) { obj[0x178] = (v3 == *g_fffffff00800a118); ... release ... }
if (obj[0x178] == 0) { log(...); return 0; }        // not entitled -> init fails
...
```

i.e. the exact check is `task_has_entitlement(owningTask, "com.apple.ane.iokit-user-access")`
stored at client+0x178. The adjacent stub `0xfffffff008d16664` returns `0xe00002c7`
(`mov w0,#0x2c7; movk w0,#0xe000`) and is the closest static source of the device's
`kIOReturnUnsupported` for the Y types. Type 1 (class X) succeeded without this entitlement on
device, so class X is not `ANEDriverDebugClient`; the type-0/2/3 class Y is.

### 6b.5 Answer (corrected)

- **An unentitled app cannot reach Table B.** The only ANE client it can open is `ANEDriver`
  type 1/4 (class X, Table A, device-confirmed success). Types 0/2/3/5/… instantiate the
  `ANEDriverDebugClient` class Y, which fails `0xc7` without
  `com.apple.ane.iokit-user-access` (checked in `0xfffffff008d16674`).
- **`H11ANEIn` is a dead end**: no `newUserClient` override; types 0–3 → `0xc7`.
- **Is Table B only for hints/privileged clients?** The evidence says Table B belongs to a
  privileged client, not an app client: Y is the debug client and is the only non-type-1
  ANEDriver client. Whether Table B is Y's or `ANEClientHints`' cannot be proven statically
  (functor ownership unresolved), but either owner is entitlement-gated, so the conclusion
  "not app-reachable" holds for both. Grade: **CONFIRMED** (not reachable), owner **SHAPE**.
- To obtain it, a process would need `com.apple.ane.iokit-user-access` (platform/debug
  entitlement) and then `ANEDriver` type 0; that is outside a normal app's entitlements.
- Correction note: the earlier §6b.3/§6b.5 claim "type 0 yields Table B" was wrong; the device
  receipts §6b.3 supersede it.

---

## 7. Both-side receipts (key edges)

| Edge | 27.0 (24A435) | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|---|
| checker | `0xfffffff008c2cf00` | `0xfffffff008d26fd8` | `0xfffffff008d614b0` |
| checker ← createInputBuffers | `0xfffffff008c2712c` (sites `…c274d4`, `…c27884`) | `0xfffffff008ccc19c` (sites `…ccc544`, `…ccc8f8`) | `0xfffffff008c7456c` (sites `…c7493c`, `…c74d40`) |
| checker ← createOutputBuffers | `0xfffffff008c27be8` | `0xfffffff008cccc5c` | `0xfffffff008c750a0` |
| checker ← createClientResource | `0xfffffff008d59440` | `0xfffffff008d94b64` | `0xfffffff008dc94c8` |
| checker ← addStatsBuffer | `0xfffffff008c24d40` | `0xfffffff008ccaa54` | `0xfffffff008c72bf4` |
| createInputBuffers `__func__` site | `0xfffffff008c2719c` | `0xfffffff008ccc20c` | — |

27.2 checker callers were obtained with `zword callers … 0xfffffff008d26fd8`; 27.3 with
`zword callers … 0xfffffff008d614b0`. The 27.0 role names came from `zword find-string` on the
`__func__` strings (`addStatsBuffer`, `createInputBuffers`, `createOutputBuffers`,
`createClientResource`).

---

## 8. Negatives / open edges (checked surface)

- **No data pointer** to `ANE_ProgramChainingPrepare (0x…d788)`, `ANE_ProgramSendRequest
  (0x…d920)`, `ANE_MemoryMapRequest (0x…dde4)`, or the two dispatch functors
  (`0x…bb994`, `0x…bbb98`) exists in `__DATA_CONST` (`0xfffffff007fe9f20 + 0x24000`) or
  `__DATA` (`0xfffffff00b8aedb0 + 0x8000`) under the `target = 0xfffffff007000000 + low32`
  encoding (full-segment scan; a known vtable entry was used to validate the scanner).
  Consequence: how the functor/`operator()` objects are invoked is **UNMAPPED**; it is likely
  through an authenticated `blraa` from a stub not indexed as a caller.
- `zword classes` on 27.0: 0 RTTI classes (image built without RTTI) — class identity comes
  only from the constructor strings in §3.
- Table A selectors 0–10: none reaches the checker by direct-call closure (depth 4).
- The `104`-entry region after table A (`0xfffffff007ff0620` onward) is the tail of the
  `H1xANELoadBalancerDirectPathClient` vtable (`0xfffffff007ff0070`), whose entries are a mix of
  intra-function blocks and kernel stubs; it is not a separate dispatch table.
- No on-device oracle was run; all statements are static.

---

## 9. Artifacts (session-local, not in the repo)

`<workdir>/ane_trace/`:
`zstore/` (zword store), `up.py` (upward BFS), `down.py` (downward BFS),
`dec.py` (pseudocode printer), `vt.py` (vtable dumper), `scan_data.py` (segment pointer scan),
`up2.txt`, `cif.txt` (`createInputBuffers`), `mmr.txt` (`memoryMapRequest`).


---

## CVE_RESOLUTION.md

# CVE_RESOLUTION.md — 01_apple_neural_engine: instruction-level resolution of the two ANE CVEs

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact; re-verify before trusting.
>
> Companion: `FINDINGS.md` (same folder) proves the fix families are NEW (check strings absent
> in 27.0/27.2, present in 27.3). This document asks what each check blocks and which CVE it fits.
>
> Binaries (decompressed Mach-O kexts): `…/ane/24B115/…` (27.2, `68cb3651…e072f`),
> `…/ane/24C65/…` (27.3, `12fe62e1…30cfed`), `…/ane/24A435/…` (27.0). Tool: zword v0.2.2.
> Advisory: iOS 27.3, https://support.apple.com/en-us/150141
> - CVE-2026-132465: OOB write, bounds checking, "unexpected system termination".
> - CVE-2026-113923: OOB write, bounds checking, "unexpected system termination or **corrupt
>   kernel memory**".
>
> Grades: PROVEN = both-side instruction/pseudocode decisive for the defect and the CVE impact ·
> CONFIRMED = fix site proven, impact matches the CVE wording · SHAPE = fix proven, CVE by shape
> only · UNMAPPED = no defensible assignment.

## 1. F1 — tile / plane / surface checks (`0xfffffff008d614b0` ↔ 27.2 `0xfffffff008d26fd8`)

### 1a. What is written and where (27.2, vulnerable)

The function is the ClientResource create/map path of the ANE surface resource (27.3 log
strings: `Shared chaining ClientResource[surfaceID=%u]: planeOffset=… clientAlignedOffset=…
memDescLen=…`, `Tile regions outside plane …`, `Tile regions exceed surface …`). The tile
offsets come from the surface's plane metadata and are turned into per-tile data/meta offsets
that are later handed to the DART mapping path (`dartMap[aneId=%u surfaceID=%u usageType=%u]:
dartAddress=0x%llx offset=0x%llx finalAddr=0x%llx mapper=%p` is in the same kext).

27.2 pseudocode (pair diff, `-` side; function `0xfffffff008d26fd8`): the tile arithmetic is
computed and consumed without any comparison against `planeSize`/`surfaceSize`:

```
-  uint64_t v129 = (int32_t)(v127 << 3);
-  v128 = *(uint64_t*)(… v129 - 0xff7ffc4b0 …);
-  local_200 = local_160;
-  local_210 = v32[0x25];
```

(i.e. the 27.2 block reads plane fields and forwards them to the mapping call; no `cmp` against
the plane/surface size exists in the paired region).

### 1b. The 27.3 check (exact conditions)

Pair diff `+` side, function `0xfffffff008d614b0`:

```
uint32_t v128 = fn_3711(v1, plane);   uint32_t v129 = fn(v1, plane);   uint32_t v130 = fn(v1, plane);
uint64_t v131 = local_178;                       // planeSize
if (v129 < v128 || v130 < v128)                  -> "Tile regions outside plane"
uint64_t v135 = v129 - v128;
if (v135 >= (uint32_t)v131)                      -> "Tile regions outside plane"
uint64_t v136 = v130 - v128;
if (v136 >= (uint32_t)v131)                      -> "Tile regions outside plane"
uint64_t v146 = *(uint64_t*)(v38 + 0x88);        // surfaceSize
if (v123 + v107 > v146 || v138 + v124 > v146)    -> "Tile regions exceed surface"
```

So the blocked conditions are: `dataOffset < planeOffset`, `metaOffset < planeOffset`,
`dataOffset - planeOffset >= planeSize`, `metaOffset - planeOffset >= planeSize`, and
`dataOffset + dataSize > surfaceSize || metaOffset + metaSize > surfaceSize`.
Every one is a comparison of an offset/size derived from the request against the real
allocation bounds.

### 1c. Impact fit

A miss lets tile regions lie outside the surface's plane and outside the surface allocation;
those offsets feed the mapping of the surface buffer. That is a kernel-side memory access with
attacker-influenced offset/size, which fits **CVE-2026-113923** ("corrupt kernel memory")
better than 132465. It also produces a refusal path (`return error` after logging), which is
the termination-only shape of 132465.
Reachability: 5 callers in the kext; surfaces are app-owned IOSurfaces; ANE is reachable via
CoreML and the ANE user client (`ANEDriver`, type 1 verified openable).
Grade: **SHAPE (CVE-113923)**. Falsifier: if `dataOffset/metaOffset` are clamped to the surface
before the mapping call on 27.2 (no such `cmp` in the paired region today), or if the DART
mapper rejects the out-of-range IOVA independently, the corrupt-kernel-memory claim dies and the
family demotes to 132465 (termination).

## 2. F3 — liveInParam bounds (`0xfffffff008d7cb5c`, `0xfffffff008d7d698`)

### 2a. What is written and where (27.2)

`buildFirmwareProcedureCallCacheRequest` / `…CallRequest` accumulate a live-in parameter offset
into a driver-owned array:

```
27.2 (pair diff `-` side):
-  uint64_t v78 = (v59 << 3) + (uint64_t)(uint32_t)v53 * 0xb40 + 0xa78;
-  uint64_t *v80 = (uint64_t *)(v78 == v79 ? v52 + v79 : …);
-  uint64_t v81 = *v80 * v67;
-  if ((v81 & 7) != 0) { … error … }
-  uint64_t *v85 = (uint64_t *)(local_e8 + v59 * 8);
-  uint64_t v86 = *v85 + v81;
-  *v85 = v86;
```

So the 27.2 code (a) reads a descriptor at `procBase + procIndex*0xb40 + 0xa78`, (b) multiplies
its value by a stride with NO overflow check, (c) checks only 8-byte alignment, (d) stores the
accumulated offset into `local_e8[idx]`. The destination array is driver heap (allocated by
the kext); the stored offset is later used to address program buffers.

### 2b. The 27.3 check

The multiply is replaced by a call to the new helper `computeLiveInParamDynamicOffset`
(`sub_fffffff008d7e820`), whose pseudocode is:

```
if ((x0 >> 63) & 1) return 0xe00002c2;          // negative value
*x2 = x0 * x1;
if (__multiply_high_64(x0, x1) == 0) return 0;  // no 64-bit overflow
return 0xe00002c2;                              // overflow
```

and the caller rejects on a non-zero result with
`ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x`. 27.3 additionally has the string
`liveInParam offset 0x%llx is outside its buffer (size 0x%llx)` (site not yet pinned).

### 2c. Impact fit

A wrapping multiply turns a small index into a huge offset that is stored and later used as a
buffer offset, i.e. a kernel-memory OOB write/read with attacker-influenced value. Fits
**CVE-2026-113923** best. Reachability: procedure descriptors parsed from the app-supplied
program (CoreML/ANE user client).
Grade: **SHAPE (CVE-113923)**. Falsifier: if the stored offset is only ever compared (never
used as an address), the impact is a refusal, and the family moves to 132465.

## 3. F2 — plane id range (`0xfffffff008cd4ed0` ↔ 27.2 `0xfffffff008d0713c`)

- 27.3-only string `%s: plane id %u out of range` (0 in 27.0/27.2), in
  `ZinRtDeserializeUtil::HandleOperationCommand`.
- Both-side receipt: the pair diff shows only string-address churn; the block referencing the
  new string was not decoded, and `zword xrefs` found no static reference (reference index
  partial). The exact compare/register is NOT receipted.
- Impact: a range refusal in a deserializer → termination shape.
- Grade: **UNMAPPED (132465 by shape only)**. Falsifier: pinning the compare (full reference
  index) and showing it guards an index into a kernel array.

## 4. F4 / F6 — checked-arithmetic and uANE buffer-bound strings

27.3-only strings (`Addition overflow`, `Add immediate overflow`, `Subtraction underflow`,
`Multiplication overflow`; `uANE: IO buffer %s wants 0x%zx bytes but the bound resource is only
0x%llx`; `uANE: SNE variable IO buffer %lld is only %llu bytes`; `uANE: procedureId %u out of
range`). No function VA has been pinned to them yet, so no both-side claim is made.
Grade: **UNMAPPED**. Falsifier: pinning each string to a function and showing the guarded index
feeds a kernel write.

## 5. Summary

| family | 27.2 site | 27.3 site | blocked condition | impact | CVE | grade |
|---|---|---|---|---|---|---|
| tile/plane/surface | `0xfffffff008d26fd8` | `0xfffffff008d614b0` | offset < planeOffset; offset-planeOffset ≥ planeSize; offset+size > surfaceSize | kernel access outside surface with attacker offsets | 113923 | SHAPE |
| liveInParam | `0xfffffff008d40108` / `0xfffffff008d40bf8` | `0xfffffff008d7cb5c` / `0xfffffff008d7d698` + `sub_fffffff008d7e820` | negative value; 64-bit multiply overflow | wrapped offset stored and used as buffer offset | 113923 | SHAPE |
| plane id | `0xfffffff008d0713c` | `0xfffffff008cd4ed0` | plane id ≥ limit (exact compare not pinned) | bounds refusal | 132465 (shape) | UNMAPPED |
| checked arithmetic | — | strings only | overflow/underflow | unknown | — | UNMAPPED |
| uANE buffer bounds | — | strings only | bound-resource size / index range | unknown | — | UNMAPPED |

Honest bottom line: F1 and F3 are the only families whose both-side pseudocode shows an
unchecked operation becoming a bounded one, and both shape-match **CVE-2026-113923**; no family
yet has the instruction-level destination proof needed for PROVEN, and **CVE-2026-132465 has no
mapped family**.


---

## DART_ADJACENCY.md

# DART_ADJACENCY.md — can the ANE tile/liveInParam offset spill cross into an adjacent DART allocation?

> AI-generated security research (same notice as AGENTS.md). **Static analysis only** on this
> Mac and the iOS kernelcaches; no ANE selector was called. Every claim cites a decompiled
> function, a string or a both-side diff; re-verify before trusting.

**Verdict:** cross-buffer KRW is **SHAPE** (plausible with strong static support), not PROVEN and
not REFUTED. The pieces that can be settled statically are: the ANE shared IOVA aperture is real
(**CONFIRMED**), the allocator is a groomable first-fit free list (**CONFIRMED**), and the 27.3
fix adds a surface-size bound that 27.0 lacks (**CONFIRMED**). What remains unproven is the last
two links: that the firmware actually issues the DMA at `IOVA + tileOffset`, and that a chosen
spill lands on a chosen neighbour at runtime.

---

## 1. Method and artifacts

Working dir `/private/var/folders/bf/.../T/opencode/dart_adj/`, my own zword store (`./.zword`).

- 27.0 kernelcache: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`
- 27.3 kernelcache: `/private/var/folders/bf/.../T/opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`
- Both are raw arm64e Mach-O (no decode needed).
- `ipsw kernel extract <kc> com.apple.driver.AppleH16ANEInterface -o h16_{270,273}`.
- zword: `find-string`, `decompile`, `diff`, `kernel --view names`.

The H16 kext is stripped, so functions are named by address. The 27.3 fix function was found by
`find-string "Tile regions exceed surface"`, then paired to 27.0 with `zword diff`.

## 2. The shared ANE DART IOVA region

`find-string` in H16 27.0:

| string | function (27.0) |
|---|---|
| `dartMapMemoryDescriptor` | `0xfffffff008cdda88` |
| `dartMapMemoryDescriptorSharedMallocRegion` | `0xfffffff008cde558` |
| `dartUnMapMemoryDescriptorSharedMallocRegion` | `0xfffffff008cde91c` |
| `fDartSharedMallocBaseAddress: 0x%llx, fDartSharedMallocRegionSize: %llu` | logged from the shared-region setup |

The mapping path `sub_fffffff008cde558` (27.0) / `sub_fffffff008d05c30` (27.3) does, in essence:

```
v4  = <size/count from the IOMemoryDescriptor>          // caller-supplied descriptor
v5  = sharedAlloc(x0->field_3a18, v4)                    // offset in the shared region, or 0xffffffff
...
v10 = x0->field_3a08 + (uint64_t)(int32_t)(uint32_t)v5   // IOVA = region base + offset
...
loop { <program DMA segments at v11> ; v11 += ... }
```

`field_3a08` is the region base, `field_3a18` its size, and `v5` is a **32-bit** offset
(`0xffffffff` = failure). One region, one allocator, shared by every ANE client that maps
through it. The kernelcache confirms the surrounding DART stack exists on this platform
(`IODARTMapper`, `IODARTVMSpace`, `IODARTVMAllocatorGeneric`, `IODARTVMAAllocator`,
`IODARTClient`, `IODARTMapperNub` vtables in `com.apple.driver.IODARTFamily`).

## 3. Allocator behaviour (first-fit, 64-byte granular)

The shared allocator is `sub_fffffff008cbf1bc` (27.0). It is **identical** in 27.3
(`zword diff … --view pair --function 0xfffffff008cbf1bc`: class `identical`, similarity 1000,
27.3 address `0xfffffff008c8c320`). Decompiled:

```
if (x1 == 0) return 0xffffffff;
v1 = x0->field_0;                       // head of the free list
if (v1) {
    v2 = (x1 + 0x3f) & 0xffffffc0;      // round the request UP to 0x40 (64 bytes)
    do {
        if (node->used_flag == 0) {
            if (node->size == v2) { node->used_flag = 0; return node->offset; }
            if (node->size > v2) {
                new = alloc_node();
                new->used_flag = 0;
                new->size = v2;
                new->offset = node->offset;     // carve from the FRONT of the first fitting node
                node->offset += v2;
                node->size   -= v2;
                ... insert new before node ...
                return new->offset;
            }
        }
        v1 = node->next;
    } while (v1);
}
return 0xffffffff;
```

Facts: **first-fit** (not best-fit), **64-byte** alignment/granularity, doubly-linked free list,
carve-from-front, 32-bit offsets (so the shared region is < 4 GiB). Freed nodes are coalesced by
`sub_fffffff008cbf2a4`.

## 4. Can an app influence size/order so its surface sits next to another allocation?

The sizes handed to the allocator come from the IOMemoryDescriptor of the surfaces/program
buffers the client maps. ANE surfaces are app-chosen (model I/O, weights, program buffers), so
the app controls both the size of each request and the alloc/free order. With a first-fit
carve-from-front free list that is the textbook setup for heap grooming: allocate a filler,
free it, then allocate the victim surface into the hole so it abuts a chosen neighbour. Adjacency
is therefore **achievable by construction** of the allocator; the exact runtime layout is
**SHAPE** (it needs a device run, and the userspace ANE API entry was not traced here).

## 5. The missing bound and the spill magnitude

Both-side diff of the surface/params validation function:

| | 27.0 | 27.3 |
|---|---|---|
| address | `0xfffffff008c2cf00` | `0xfffffff008d614b0` |
| pair | similarity 770, changes: instructions, call_targets, strings, constants, size |
| instructions | 1273 | 1494 (+221) |
| strings added | — | 17 (incl. the two tile-region errors) |

27.3 pseudocode at the added check (`site 0xfffffff008d62bf8`):

```
v124 = v106 + (uint32_t)v135;
v107 = v106 + (uint32_t)v136;
uint64_t v146 = *(uint64_t*)(v38 + 0x22 /* surfaceSize */);
if (v123 + v107 > v146 || v138 + v124 > v146) {
    log("[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u "
        "dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx");
    return ...;
}
```

27.0 has the same `surfaceSize` field (`v43 = v32 + 0x22`) and even clamps it at two sites
(`if (v64 > v63) *v43 = v63`), but **never compares the tile region end against it** (grep of the
full 760-line decompilation: `v43` is read at lines 275 and 675 and only ever clamped, never used
as a bound). The check is simply absent pre-fix.

Spill magnitude: the operands are 32-bit-derived (`v135`, `v136`, `v106`, `v123`, `v138` all come
from `uint32_t` metadata), so the tile region end is a 64-bit sum of 32-bit values. Pre-fix there
is no upper bound except the 32-bit field range, i.e. up to ~4 GiB past the surface base. The
attacker does not need a huge spill: a tile offset of `surfaceSize + delta` lands `delta` bytes
into whatever follows the surface, and `delta` is chosen freely within 32 bits. The 27.3 check
caps exactly that.

## 6. What a spilled DMA would hit

- **Another ANE client's buffer** — the shared malloc region is one aperture for all clients, and
  first-fit reuse of freed holes mixes allocations from different processes. This is the
  cross-process target.
- **Kernel/firmware ANE memory** — ANE firmware and kernel-owned buffers are mapped in the same
  ANE DART aperture (the kext maps firmware regions alongside client buffers), so a spill can also
  reach kernel-side memory.
- **The DART aperture is ANE-only** (one DART for the ANE device, fronted by the load balancer),
  not shared with unrelated devices; but it is shared among all ANE-using processes.

A caveat on reachability: if the IOVA base is a large 64-bit value and the aperture is small, a
huge 32-bit spill may simply leave the aperture and raise a DART fault (no write) instead of
wrapping onto a neighbour. A modest, precisely chosen spill just past the surface is the reliable
shape. The aperture size (`field_3a18` / the DART `segment-ranges`) is not recoverable statically
here (no device tree, no runtime) → **SHAPE**.

## 7. Grading

| Claim | Grade | Evidence |
|---|---|---|
| ANE IOVA region is shared by all clients | **CONFIRMED** | `dartMapMemoryDescriptorSharedMallocRegion`, one `field_3a08/field_3a18` region, kernel DART classes |
| Allocator is groomable first-fit, 64-byte, 32-bit offsets | **CONFIRMED** | decompiled `sub_fffffff008cbf1bc`, identical in 27.3 |
| Pre-fix tile region has no surface-size bound (27.3 adds one) | **CONFIRMED** | both-side diff, `0xfffffff008c2cf00` vs `0xfffffff008d614b0`, added check at `0xfffffff008d62bf8` |
| Spill of `surfaceSize + delta` is attacker-chosen within 32 bits | **SHAPE** | operand widths from pseudocode; app control of the metadata not traced to the userspace API |
| Firmware DMAs at `IOVA + tileOffset` | **SHAPE** | from the DMA-trace context given with the task; not independently verified in firmware here |
| Cross-buffer KRW (read/write another client's buffer) | **SHAPE** | all of the above; needs a device run to prove the neighbour and the write |
| DART aperture total size / wrap behaviour | **SHAPE** | `field_3a18` set at runtime from `segment-ranges`; not available statically |

**Bottom line:** the static evidence makes cross-buffer KRW *plausible and well-motivated* —
shared IOVA window, first-fit 64-byte allocator that an app can groom, an unbounded 32-bit tile
offset pre-fix, and a 27.3 fix that bounds it against `surfaceSize`. It is **not** provable from
these binaries alone; the missing links are the firmware's address computation and the runtime
neighbour layout. It is **not** refuted: nothing static prevents it.

## 8. What would settle it

- On a device: allocate two ANE buffers from different processes, groom them adjacent, request a
  tile region with `dataOffset + dataSize = surfaceSize + delta`, and check whether the second
  buffer changes (or a DART fault is logged). This needs ANE access and is a device experiment,
  not a Mac experiment.
- Statically: the ANE firmware image (from the IPSW / dsc) could confirm that the tile offset is
  added to the IOVA before the DMA descriptor is programmed. That is the single most valuable
  next artifact.

## 9. Artifacts (session-local, not in the repo)

Under `/private/var/folders/bf/.../T/opencode/dart_adj/`: `h16_270/`, `h16_273/` (extracted ANE
kexts), `diff_270_273.json`, `pair_tile.json`, `pair_sharedmap.json`, `decomp_270_tile.txt`,
`decomp_273_tile.txt`, `dart_shared_map.txt`, `dart_shared_init.txt`, `shared_alloc.txt`,
`iovm_names.json`, and the zword store `.zword/`.


---

## FINDINGS.md

# FINDINGS.md — 01_apple_neural_engine: AppleH16ANEInterface, iOS 27.2 (24B115) → 27.3 (24C65)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact (function VA, string, pseudocode line).
> Re-verify before trusting.
>
> Binaries (decompressed Mach-O kexts carved from the kernelcache):
> `<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface`
> (27.2, binary_id `68cb3651…e072f`) and
> `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` (27.3, binary_id `12fe62e1…30cfed`).
> 27.0 (24A435) is the third build used for "was the check ever there" cross-checks.
> Tool: zword v0.2.2 (`--store` per agent). Advisory: iOS 27.3, https://support.apple.com/en-us/150141

## 0. What this session did (method)

1. Read the 27.2→27.3 CStrings delta for the kext (ipsw-diffs md, `iPhone17_5/27_2_24B115_vs_27_3_24C65`):
   version `10.102.4.0.0` → `10.205.3.0.0`, `__TEXT_EXEC.__text` 0x15bb54 → 0x17939c,
   Functions 5100 → 5337, CStrings 5458 → 6115.
2. Triaged the 7 matched functions that reference newly-added check strings, with
   `zword diff <old> <new> --view pair --function <27.3 VA> --side new` and
   `zword decompile <binary> <VA> --text`.
3. Cross-checked every candidate string against the 27.0 and 27.2 builds (`strings -a | grep`):
   a check that exists in 27.0 or 27.2 is **not** a 27.3 fix.
4. Recorded what did NOT pan out (new features, refactors, logging) separately in §4.

The 27.3 kext is a large hardening wave, not a single patch: dozens of new bounds/overflow
strings landed at once. Two advisory CVEs cover it.

## 1. The advisory lines

| CVE | Wording (27.3 advisory) | Impact |
|---|---|---|
| CVE-2026-132465 | out-of-bounds write, bounds checking | app may cause unexpected system termination |
| CVE-2026-113923 | out-of-bounds write, bounds checking | app may cause unexpected system termination or **corrupt kernel memory** |

Both are app-reachable and both are "bounds checking" fixes, so the mapping below is by
**shape and impact**, not by Apple's internal attribution.

## 2. Fix families (both-side receipts)

### F1 — tile / plane / surface validation (the strongest candidate)

- 27.3 site: `0xfffffff008d614b0` (pair class `changed`, confidence 900, similarity 770, 5976 B
  vs 5092 B). 27.2 counterpart: `0xfffffff008d26fd8`. 27.0 counterpart (prior receipt):
  `0xfffffff008c2cf00`.
- New strings (27.3 only; **absent in 27.0 and 27.2**, verified by `strings -a | grep -c` = 0/0):
  - `Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`
  - `Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`
  - `Shared chaining resource cannot be multi-planar. PlaneCount: %u`
- 27.3 pseudocode added around the tile math (pair diff, `+` lines only):
  ```
  uint32_t v128 = fn_3711(v1, plane);  uint32_t v129 = fn(v1, plane);  uint32_t v130 = fn(v1, plane);
  uint64_t v131 = local_178;                                  // planeSize
  if (v129 < v128 || v130 < v128)      -> "Tile regions outside plane"
  uint64_t v135 = v129 - v128;
  if (v135 >= (uint32_t)v131)          -> "Tile regions outside plane"
  uint64_t v136 = v130 - v128;
  if (v136 >= (uint32_t)v131)          -> "Tile regions outside plane"
  ...
  uint64_t v146 = *(uint64_t*)(v38 + 0x88);                   // surfaceSize
  if (v123 + v107 > v146 || v138 + v124 > v146) -> "Tile regions exceed surface"
  ```
- 27.2 side: the paired hunks show the same tile-region arithmetic with **no comparison
  against planeSize or surfaceSize** (the only `-`/`+` pairs are struct renames, log-call
  address churn and field offsets; every bounds comparison above is `+`-only). The 27.2 build
  also has no such strings.
- Reachability: the function is called from 5 sites in the kext; surfaces/planes come from
  IOSurface-style objects owned by the app. ANE is reachable from a sandboxed app through
  CoreML (public) and the ANE user client (`ANEDriver`, type 1).
- Best CVE match: **CVE-2026-113923** ("corrupt kernel memory") — mapping tile regions
  outside the surface is a kernel-memory access with attacker-influenced offsets/sizes.
  Confidence: SHAPE-RANKED (fix PROVEN new; CVE attribution not proven).

### F2 — plane id range check

- 27.3 site: `0xfffffff008cd4ed0` (`ZinRtDeserializeUtil::HandleOperationCommand`), 27.2
  counterpart `0xfffffff008d0713c`.
- New string in 27.3 only: `%s: plane id %u out of range` (absent in 27.0/27.2).
- Both-side receipt: the pair diff is dominated by string-address churn; the block that
  references the new string was **not decoded** by the decompiler in either build, and
  `zword xrefs` found no statically encoded reference (reference index partial). So the check
  is real (the string is new and belongs to this function's string cluster at
  `0xfffffff00747793a`, between the `HandleOperationCommand` __func__ strings) but its exact
  compare is not yet receipted.
- Reachability: program deserialization from the app's ANE program blob.
- Best CVE match: **UNMAPPED** (index/range check in the deserializer; could be either CVE).

### F3 — liveInParam bounds (overflow + buffer bounds)

- 27.3 sites: `0xfffffff008d7cb5c` and `0xfffffff008d7d698` (`buildFirmwareProcedureCallCacheRequest`
  / `…CallRequest`), 27.2 counterparts `0xfffffff008d40108` / `0xfffffff008d40bf8`.
- New helper in 27.3: `sub_fffffff008d7e820` (`computeLiveInParamDynamicOffset`):
  ```
  if ((x0 >> 63) & 1) return 0xe00002c2;          // negative
  *x2 = x0 * x1;
  if (__multiply_high_64(x0, x1) == 0) return 0;  // no overflow
  return 0xe00002c2;                              // overflow
  ```
  Caller logs `invalid liveInParam offset: 0x%x`.
- 27.2 side did the multiply unchecked and only checked alignment:
  ```
  uint64_t v81 = *v80 * v67;
  if ((v81 & 7) != 0) { … error … }
  ```
- Additional 27.3-only string (no site receipted): `liveInParam offset 0x%llx is outside its
  buffer (size 0x%llx)`.
- Reachability: procedure descriptors parsed from the app-supplied program.
- Best CVE match: **CVE-2026-113923** (integer overflow → OOB into program buffers, kernel
  memory). Confidence: SHAPE-RANKED.

### F4 — checked arithmetic helpers (string-only, no site)

27.3-only strings: `Addition overflow: 0x%llx + 0x%llx`, `Add immediate overflow: 0x%llx + %lld`,
`Subtraction underflow: 0x%llx - 0x%llx`, `Multiplication overflow: 0x%llx * 0x%llx`.
No function VA has been pinned to them in this session. Reachability unknown. Best CVE match:
UNMAPPED (generic hardening).

### F5 — memory-map parameter snapshot (`validateMemoryMapParams`)

- 27.3 `0xfffffff008c732e4` (27.2 `0xfffffff008ccb144`, similarity 987) and
  `0xfffffff008c73424` (27.2 `0xfffffff008ccb284`, similarity 875).
- Both-side receipt (pseudocode): the count check is **the same check moved**:
  ```
  27.2: uint32_t v4 = x1[0x204];  if (v4 < 0x81) return 0;   // structIn 0x828
  27.3: uint32_t v4 = x1[0x304];  if (v4 < 0x81) return 0;   // structIn grew by 0x100
  ```
  and the request fields shift `+0x100` (`x1 + 0x800` → `x1 + 0x900`, `x1[0x102]` →
  `x1[0x182]`, destination `+0x1090` → `+0x1888`).
- Verdict: **layout refactor, not a new gate** (honest negative for a new check). It is
  evidence the external-method struct grew in 27.3, which is consistent with the F1/F3
  fields being appended.

### F6 — uANE program-info / IO-buffer bounds wave (string-only, no site)

27.3-only strings (selection): `uANE: IO buffer %s wants 0x%zx bytes but the bound resource is
only 0x%llx`, `uANE: SNE variable IO buffer %lld is only %llu bytes`,
`uANE: SNE variable names IO buffer %lld, out of range`, `uANE: procedureId %u out of range`,
`uANE: SNE function %u needs %u variables, has %u`, `uANE: BAR %u is beyond the %u the uANE has`.
No VA pinned this session. Reachability: program load path. Best CVE match: UNMAPPED.

## 3. Per-CVE verdict table

Grades: PROVEN = both-side decisive · SHAPE-RANKED = fix site proven, CVE by shape ·
STRING-ONLY = new string, no site · UNMAPPED = nothing better.

| CVE | best candidate | grade | evidence | falsifier |
|---|---|---|---|---|
| CVE-2026-113923 (corrupt kernel memory) | F3 liveInParam bounds, then F1 tile/plane/surface | SHAPE-RANKED | §2 F3 unchecked mul in 27.2 vs checked helper in 27.3; F1 has the strongest buffer-bound compares | if Apple's credits name a researcher whose disclosure describes a different subsystem, re-map |
| CVE-2026-132465 (system termination) | F1 tile/plane/surface (rejection path) or F2 plane-id | SHAPE-RANKED / UNMAPPED | §2 F1 checks return an error (termination-free path); F2 string only | needs F2's compare receipt |
| (unmapped fixes) | F4 arithmetic helpers, F6 uANE buffer wave | STRING-ONLY | CStrings delta | site pinning via reference index |

## 4. What did NOT pan out (honest negatives)

- **Resident-procedure hint handling** (`0xfffffff008cdb0b0`): the `resident procedure` strings
  are absent in 27.0/27.2 and the whole code is new in 27.3 → a new feature, not a fix.
- **Exclave memory wiring** (`0xfffffff008d591f8`): renamed `ANE_ExclaveMemoryWiring` →
  `exclaveWireMemory`; the only new bounds are an internal hash-table index trap.
- **Starvation logging** (`0xfffffff008ce8df0`): `starvation threshold` exists in 27.0/27.2;
  the change is rate-limited logging + a counter.
- **External-method dispatch tables** (`0xfffffff007ff03c8`, 11 entries; `0xfffffff007ff0148`,
  16 entries): fully decoded (40-byte entries: fn, `scalarIn|structIn<<32`,
  `scalarOut|structOut<<32`, 2 reserved). None of the handlers statically reaches the
  ClientResource cluster; selector 0 is the verified 136/136 client open. The struct-layout
  refactor in F5 is the only external-method ABI change receipted.
- **Program-handle brute force** on `ANEDriver` type 1: `sel5` with count=0 over
  h=1..0x100000 (two passes under a CoreML predictor load) produced **0 HIT**, one
  `BADARG` at h=1. The CoreML program appears not to be visible to (or already unloaded from)
  our user client.
- **`sel4`** returns `kIOReturnBadArgument` on device: our 0xc2 buffer does not match the
  opened client's table entry (table B's sel4 is 0x38/0x38) — selector/table attribution still open.

## 5. Reachability summary

- App-reachable: CoreML ANE inference (no extra entitlement beyond the normal ANE access),
  and the ANE user client paths once the connection is open.
- The F1/F3 data (surfaces, plane metadata, live-in parameter descriptors) is app-influenced;
  exact user/kernel split of each field is HYPOTHESIS-grade in this report.

## 6. What would falsify / advance each claim (next actions)

1. Pin F2's compare (`plane id`) with a full reference index (`sweep-prepare` → `sweep-run
   --all` → `xref-build --include-data`) and cite the branch.
2. Pin F4/F6 strings to functions the same way; they are the largest unassigned pool.
3. A/B device oracle: on 27.0 the F1 request should panic in AppleH16ANEInterface; on 27.3 it
   should log `Tile regions outside plane`/`exceed surface`. Requires the real selector.
4. Recover the real selector for ClientResource create (see §4 dispatch-table negative).

## Completeness sweep (27.2 -> 27.3)

Reference indexes built over the 27.2 and 27.3 kexts (`sweep-run --all` then
`xref-build --include-data`): 27.2 `dc34cd72…` (5,391 graphs, 106,021 references, 37,229 data
refs), 27.3 `e08b46d3…` (5,634 graphs, 115,994 references, 40,628 data refs); both `partial`
(discovery leaves ~4.7 KB unexplored), so the surface is bounded, not absolute.

Method: every CString that exists in 27.3 but not in 27.2 (`strings -a` set difference, via the
27.3 string index) and matches a validation keyword (bound, size, range, overflow, underflow,
invalid, exceed, too large/small/many, out of range, mismatch, assert, cannot, must be, limit, not
fit, outside, unexpected) was xref'd to its function, and each function was pair-classified
against 27.2.

Counts:
- 747 added validation-like strings, 379 referencing functions
- 338 MATCHED functions (existed in 27.2; new checks inside), 40 ADDED (new in 27.3), 1 UNREF
- strict bounds/range/overflow wording in MATCHED functions not yet analyzed: **111 strings in
  67 functions** (list below)

The 40 ADDED functions are the new 27.3 features already identified elsewhere (shared chaining,
resident procedures, exclave wiring, starvation logging) - feature code, not fixes.

### MATCHED strict-check functions still OPEN (not analyzed to instruction level)

```
0xfffffff008c61684  %s: %s: Mutable weight mapping of 0x%llx exceeds the 0x%llx reservation, mapping dynamically\n
0xfffffff008c6b104  [ERROR] %s: %s: Number of procedures (%u) is either 0 or exceeds max (%u) supported\n
0xfffffff008c6b4d0  [ERROR] %s: %s: Number of procedures (%u) is either 0 or exceeds max (%u) supported\n
0xfffffff008c6db10  [ERROR] %s: %s: total i/o buffers calculation overflowed\n
0xfffffff008c708e0  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008c737e4  [ERROR] %s: %s: Procedure %u input symbol index %u out of range, totInputBuffers: %u\n
0xfffffff008c73eb0  [ERROR] %s: %s: Procedure %u output symbol index %u out of range, totOutputBuffers: %u\n
0xfffffff008c75d7c  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008c807f4  [ERROR] %s: %s: hwInterface->getNumANEs() returned %u which exceeds NUM_OF_ANES (%u), clamping to %u
0xfffffff008c89538  [ERROR] %s: %s: Priority %u out of range (max: %u), clamping to %u\n
0xfffffff008c8f8dc  [ERROR] %s: %s: BACK_CHANNEL_RPC: mapped memory exceeds surface boundary\n
0xfffffff008c9b4a8  %s: %s: InputTriggerOverflow for cacheHandle: %llu\n
0xfffffff008cab894  [ERROR] %s: %s: Input/output protections mismatch inputProtections = 0x%llx outputProtections = 0x%l
0xfffffff008cad070  [ANE][ERROR] %s : %s : %u : %s: !!!! Dependency Mask mismatch !!! expectedMask = 0x%llX ; currentMas
0xfffffff008cb7da8  String list overflow\n
0xfffffff008cdd570  [INFO] %s: %s: Shared event is not supported as low-latency one (index (%d) exceeds table limit).\n
0xfffffff008cdd83c  [INFO] %s: %s: request fallback - wait event sharedID (%d) exceeds table limit\n
0xfffffff008ce0ee8  [ERROR] %s: %s: TIMEOUT: Request exceeded timeout (%u ms, elapsed %llu ms)\n
0xfffffff008cef338  %s: %s: Throttling: period boundary with %u active requests, busy time in old period = %lld\n
0xfffffff008cf1c38  [ERROR] %s: %s: removePowerAssertion level mismatch: client %s requested level %u but count is 0 (po
0xfffffff008d01100  [ERROR] %s: %s: ANECommandChannel: Command pipe handle mismatch. Expected %u, got %u\n
0xfffffff008d023d4  %s: %s: ERROR: Queued message count (%u) exceeds submission limit (%u)\n
0xfffffff008d07a3c  [ERROR] %s: %s: Too many dependencies specified in RPC command\n
0xfffffff008d08610  [ERROR] %s: %s: Offset 0x%llx exceeds surface size\n
0xfffffff008d0f498  %s: %s: Error: Too many IPC channels\n
0xfffffff008d13b38  [ERROR] %s: %s: Timeout extension overflow detected for opcode=0x%04X, capping at UINT32_MAX\n
0xfffffff008d2000c  [ERROR] %s: %s: ERROR:  - Out of bound access of input free events\n
0xfffffff008d24b64  [ERROR] %s: %s: Size Mismatch:%llx , ANEProgramChainingPrepareArgs: %lx\n
0xfffffff008d30328  [ERROR] %s: %s: Terminal endpoint message offset/size out of bounds: offset=0x%llx size=0x%llx mapLe
0xfffffff008d31260  [ERROR] %s: %s: rtbuddyEndpointSendMessage: message too large size=%llu bufferSize=%zu endpointId=%u
0xfffffff008d326d0  [ERROR] %s: %s: Invalid endpoint index: %d\n
0xfffffff008d33020  [ERROR] %s: %s: Invalid endpoint index: %ld\n
0xfffffff008d41698  %s: %s: ERROR: Test IOPM delay too large: %u us (max 10s)\n
0xfffffff008d55a6c  %s: %s: Exceeded max retries. Proceeding with transition\n
0xfffffff008d64658  [ERROR] %s: %s: ANEGroupResource: usageType mismatch, resource usageType (0x%x) GroupResource usageT
0xfffffff008d6c1bc  [ERROR] %s: %s: Process %s split count exceeds kANEMaxBars for programHandle: 0x%llx procId: %u\n
0xfffffff008d71584  [ERROR] %s: %s: number of procedure(%d) in the program exceeds max number(%d) supported\n
0xfffffff008d730a0  [ERROR] %s: %s: Number of program kernel splits: %lu is greater than maximum allowed: %u\n
0xfffffff008d73b18  [ERROR] %s: %s: mutable kernel procedure_id (%d) out of range, totProcedures: %u\n
0xfffffff008d7442c  [ERROR] %s: %s: Number of input buffers exceeds max supported actual=%d, max=%d\n
0xfffffff008d74990  [ERROR] %s: %s: Number of output buffers exceeds max supported actual=%d, max=%d\n
0xfffffff008d76bb4  [ERROR] %s: %s: Procedure: %u Number of kernel splits: %zu is greater than maximum allowed: %u\n
0xfffffff008d7848c  [ERROR] %s: %s: Invalid live in param values for ProcId: %d sneop_idx: %u IOIndex=%d liveInParamInde
0xfffffff008d834b0  [ERROR] %s: %s: header and load command size mismatch after second read first: %zu second: %zu\n
0xfffffff008d84fd8  [ERROR] %s: %s: numWeightsBuffer %u exceeds max %u\n
0xfffffff008d86838  [ERROR] %s: %s: Procedure %u IO counts out of range - numInputs: %u numOutputs: %u max: %u\n
0xfffffff008d89e08  [ERROR] %s: %s: Number of procedure(%d) in the program exceeds max number(%d) supported\n
0xfffffff008d8dae8  [ERROR] %s: %s: Number of procedures(%u) in the program exceeds max number(%u) supported\n
0xfffffff008d8e330  [ERROR] %s: %s: Invalid ioIndex %u\n
0xfffffff008d941f8  [ERROR] %s: %s: Split text sections count exceeds kANEMaxBars for procid:%u\n
0xfffffff008d95774  [ERROR] %s: %s: Invalid ioIndex %u\n
0xfffffff008d99d58  [ERROR] %s: %s: Invalid input symbol index: %u. Total inputs for model: %u\n
0xfffffff008da0568  [ERROR] %s: %s: LiveIn Param Index is invalid:%u\n
0xfffffff008db402c  [ERROR] %s: %s: ANEUnionResource: invalid index (%u) for ANE %u\n
0xfffffff008db42a8  [ERROR] %s: %s: ANEUnionResource: invalid index (%u) for ANE %u\n
0xfffffff008db4658  %s: %s: Single ANE request from bonded network uses the entire buffer boundaryExceededANE: 0x%x boun
0xfffffff008db4c14  [ERROR] %s: %s: Exceed max intermediate buffer wait time for ANE %u: %llu sec\n
0xfffffff008dbef94  %s: %s: Throttling: rejecting request (projected busy time would exceed limit), current=%lld expecte
0xfffffff008dc1910  ANE%d: %s::ERROR: %u stats descriptors do not fit in statsBufferMap\n
0xfffffff008dc81a0  [ERROR] %s: %s: procedureId (%u) exceed max allowed chaining procedures (%d)\n
0xfffffff008dcae78  [ERROR] %s: %s: number of buffers（%u) exceeds %u\n
0xfffffff008dcb604  %s: %s: chaining event 0x%llx InputTriggerOverflow with output set 0x%x\n
0xfffffff008dcdfc0  [ERROR] %s: %s: failed vnode verification ANEVnodeType: %d isFileExtMismatched: %d\n
0xfffffff008dd044c  [ERROR] %s: %s: setID（%u）or procID (%u) exceeds max\n
0xfffffff008dd09f8  [ERROR] %s: %s: number of buffers（%u) or procID (%u) exceeds max\n
0xfffffff008dd0f8c  [ERROR] %s: %s: procID(%u) exceeds max\n
0xfffffff008dd31a4  [ERROR] %s: %s: Request of invalid type was inserted into Scheduler pendingRequests list at index: %
```

Spot analysis done now: `0xfffffff008d08610` (old `0xfffffff008c5d47c`, similarity high) carries the
new `[ERROR] %s: %s: Offset 0x%llx exceeds surface size` message. The pair diff shows layout
churn (x0[0x74d]->x0[0x757], struct field +0x30 -> +0x38) and log-address replacements; in the
hunks examined no NEW compare was added around the message - it replaces an existing log at a
matched site. It stays OPEN for a full pass.

### Conclusion

The ANE fix surface is **NOT fully covered**: 67 MATCHED functions with strict new bounds
messages remain unanalyzed, and 40 ADDED functions are feature code. Final ANE verdict for the
two advisory lines, on current receipts:
- **CVE-2026-132465: SUPPORTED** by the tile/plane/surface family (`0xfffffff008d614b0`, checks
  PROVEN new, refusal paths; no OOB write proven).
- **CVE-2026-113923: UNSUPPORTED / UNMAPPED** - no analyzed family shows a kernel-memory OOB
  write (the tile family's sink bounds its primary length in both builds).

## Candidate batch 1 (top 10 of the 67 strict MATCHED functions)

Method: pair diff per function (`zword diff <27.2> <27.3> --view pair --function <27.3 VA>
--side new --detail full`), first page (64 pseudocode lines), counting newly added `if`-lines.
This is a triage pass: a "no new if-line in page 1" verdict is provisional for functions whose
diff exceeds one page.

| # | 27.3 fn | 27.2 fn | sim | +/− lines | new if-lines seen | verdict (provisional) |
|---|---|---|---|---|---|---|
| 1 | `0xfffffff008d08610` | `0xfffffff008c5d47c` | 966 | 36/36 | none | log/layout churn (x0[0x74d]→[0x757], field +0x30→+0x38); no new gate seen |
| 2 | `0xfffffff008c8f8dc` | `0xfffffff008d10704` | 888 | 558/492 | none | large rewrite; no new gate seen in page 1 |
| 3 | `0xfffffff008d30328` | `0xfffffff008c6d894` | 972 | 16/16 | none | churn |
| 4 | `0xfffffff008d6db10` | `0xfffffff008d3198c` | 934 | 16/18 | entitlement/flag checks, `if (x2 != 0) v4 = v4 + 1` | not a size bound; no OOB |
| 5 | `0xfffffff008d71584` | `0xfffffff008d34f2c` | 772 | 587/640 | none | rewrite |
| 6 | `0xfffffff008d730a0` | `0xfffffff008d368fc` | 937 | 95/110 | none | churn |
| 7 | `0xfffffff008d76bb4` | `0xfffffff008d3a4ec` | 996 | 27/27 | none | churn |
| 8 | `0xfffffff008d7442c` | `0xfffffff008d37c48` | 997 | 36/36 | none | churn |
| 9 | `0xfffffff008d86838` | `0xfffffff008d49af0` | 913 | 47/47 | none | churn |
| 10 | `0xfffffff008da0568` | `0xfffffff008d60480` | 989 | 38/38 | log-gating flag | logging only |

Batch result: **0 OOB write, 0 OOB read, 0 new map/termination gate**. The new messages in these
functions are attached to existing checks (message/address churn) or to logging flags. None
yields a kernel-memory OOB write, so **CVE-2026-113923 does not move** (stays UNMAPPED); the ANE
verdict is unchanged: 132465 supported by the tile family, 113923 unsupported.

Remaining unanalyzed for batch 2: the other **57** strict MATCHED functions (list in the
Completeness sweep section above). The two functions with real new compares among them
(`0xfffffff008d6db10`, `0xfffffff008da0568`) were checked and are not bounds gates.

## Candidate batch 2 (next 20 strict MATCHED functions)

Method: pair diff with `--detail full`, paging every changed block (`--offset`/`--limit 256`
until `next_offset` is null), counting new `+` lines that contain a conditional compare, clamp,
`min`/`max`, or overflow guard. 20 functions, 20 fully paged.

| 27.3 fn | 27.2 fn | sim | + lines | new compare-ish lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008c61684` | `0xfffffff008cbb12c` | 1000 | 14 | 0 | churn |
| `0xfffffff008c6b104` | `0xfffffff008cc31a8` | 988 | 51 | 0 | churn |
| `0xfffffff008c6b4d0` | `0xfffffff008cc3574` | 858 | 351 | 52 | OPEN - large rewrite |
| `0xfffffff008c6db10` | `0xfffffff008cc59f4` | 1000 | 18 | 0 | churn |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | 818 | 454 | 62 | OPEN - large rewrite |
| `0xfffffff008c737e4` | `0xfffffff008ccb41c` | 989 | 31 | 3 | log-gating only |
| `0xfffffff008c73eb0` | `0xfffffff008ccbae4` | 989 | 31 | 3 | log-gating only |
| `0xfffffff008c75d7c` | `0xfffffff008ccd8c8` | 704 | 416 | 90 | OPEN - large rewrite |
| `0xfffffff008c807f4` | `0xfffffff008cd6e14` | 745 | 420 | 58 | OPEN - large rewrite |
| `0xfffffff008c89538` | `0xfffffff008cdecb0` | 674 | 560 | 70 | OPEN - large rewrite |
| `0xfffffff008c9b4a8` | `0xfffffff008d1f760` | 956 | 109 | 9 | OPEN - medium |
| `0xfffffff008cab894` | `0xfffffff008d7ced4` | 986 | 17 | 1 | log-gating only |
| `0xfffffff008cad070` | `0xfffffff008d7e5dc` | 986 | 6 | 0 | churn |
| `0xfffffff008cb7da8` | `0xfffffff008cea1b0` | 1000 | 25 | 1 | churn (list walk) |
| `0xfffffff008cdd570` | `0xfffffff008d827a0` | 930 | 28 | 4 | log-gating/layout |
| `0xfffffff008cdd83c` | `0xfffffff008d82a6c` | 931 | 36 | 5 | layout (pointer auth) |
| `0xfffffff008ce0ee8` | `0xfffffff008d8666c` | 952 | 134 | 27 | OPEN - medium |
| `0xfffffff008cef338` | `0xfffffff008c49300` | 902 | 54 | 6 | layout |
| `0xfffffff008cf1c38` | `0xfffffff008c4bc28` | 900 | 52 | 8 | layout |
| `0xfffffff008d01100` | `0xfffffff008c55f64` | 1000 | 18 | 1 | log-gating only |

Batch result: **0 OOB write, 0 OOB read, 0 new bounds gate identified**. None of the examined
functions adds a compare of a size/offset against an allocation bound; the new compares are
logging-level flags, pointer-authentication layout, or part of wholesale rewrites that need
deeper passes (6 functions marked OPEN).

### Running table

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed (batch 1 + batch 2) | 30 |
| OOB found | **0** |
| remaining for batch 3 | **37** |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 3

### 3a. Closing the batch-2 OPEN functions (full pagination)

| 27.3 fn | 27.2 fn | sim | + lines | if lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008c6b4d0` | `0xfffffff008cc3574` | 858 | 351 | 52 | no bounds gate; workload/RTGraph dispatch rewrite (log-gating + null checks) |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | 818 | 454 | 62 | no OOB proven; one count-vs-size compare `v20->field_189c < *(uint32_t*)(v17 + 0x1d8)` not attributed to a sink |
| `0xfffffff008c75d7c` | `0xfffffff008ccd8c8` | 704 | 416 | 90 | no OOB proven; count compares (`field_189c < 0x100`, `v24 < v7[0x7ff]`) inside a wholesale rewrite |
| `0xfffffff008c807f4` | `0xfffffff008cd6e14` | 745 | 420 | 58 | no bounds gate; power/sleep bookkeeping rewrite |
| `0xfffffff008c89538` | `0xfffffff008cdecb0` | 674 | 560 | 69 | no OOB proven; priority/clamp code (`x4[1] < 9`) |
| `0xfffffff008c9b4a8` | `0xfffffff008d1f760` | 956 | 109 | 9 | no bounds gate; cache-request bookkeeping |
| `0xfffffff008ce0ee8` | `0xfffffff008d8666c` | 952 | 134 | 27 | no bounds gate; request-state null checks |

Answer to the batch-2 question: none of the new compare lines is a bounds check on a
size/offset/count against an allocation bound with an identified sink. Three contains
bounds-shaped compares (`0xfffffff008c708e0`, `0xfffffff008c75d7c`, `0xfffffff008c89538`) but
none was attributable to a memory access in this pass - recorded as unattributed, not as a gate.

### 3b. Next 10 strict MATCHED functions

| 27.3 fn | 27.2 fn | sim | + lines | if lines | verdict |
|---|---|---|---|---|---|
| `0xfffffff008d023d4` | `0xfffffff008c57238` | 1000 | 34 | 0 | churn |
| `0xfffffff008d07a3c` | `0xfffffff008c5c8a8` | 975 | 47 | 0 | churn |
| `0xfffffff008d0f498` | `0xfffffff008c6abdc` | 831 | 0 | 0 | rewrite, no paired lines |
| `0xfffffff008d13b38` | `0xfffffff008c6f540` | 980 | 14 | 1 | log-gating |
| `0xfffffff008d2000c` | `0xfffffff008cac0ac` | 1000 | 23 | 1 | log-gating |
| `0xfffffff008d24b64` | `0xfffffff008cb0c20` | 1000 | 35 | 2 | log-gating |
| `0xfffffff008d31260` | `0xfffffff008c74fe0` | 947 | 24 | 5 | null/identity checks |
| `0xfffffff008d326d0` | `0xfffffff008c7fcc0` | 980 | 26 | 0 | churn |
| `0xfffffff008d33020` | `0xfffffff008c80610` | 969 | 48 | 2 | pointer-auth layout + log-gating |
| `0xfffffff008d41698` | `0xfffffff008c8eda8` | 950 | 39 | 1 | log-gating |

### Running table

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed (batches 1-3) | 47 |
| OOB found | **0** |
| remaining for batch 4 | **20** |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 4

### 4a. Attribution of the 3 bounds-shaped compares from batch 3

| fn | compare | bounded value | where used after | 27.2 correct/missing | OOB in 27.2? |
|---|---|---|---|---|---|
| `0xfffffff008c708e0` | `v20->field_189c < *(uint32_t*)(v17 + 0x1d8)` | a count at object +0x189c | not re-found in a fresh decompile (normalized names differ); recorded as UNATTRIBUTED | unknown | not shown |
| `0xfffffff008c75d7c` | `v24 < v7[0x7ff]`, then `v7[0x7ff] == 1` | `v7` element 0x7ff is a state/count word, not an index base | compared twice for state, no indexed access | same shape | **no** - state compare, not a memory bound |
| `0xfffffff008c89538` | `x4[1] < 9` | shared-event count `x4[1]` | on failure logs and returns; no array access with the value | same limit in 27.2 | **no** - refusal limit, not an OOB |

No OOB access was found behind any of the three.

### 4b. Remaining functions (full paging, counts only)

Correction to the batch-3 running table: the 7 OPEN functions were already part of batch 2's 20,
so the unique analyzed count was over-counted by 7. Correct figure: **39 of 67 analyzed**, 28
remaining. All 28 were paged in full; the ones with a genuinely bounds-shaped new compare:

| fn | 27.2 fn | sim | new compare | shape |
|---|---|---|---|---|
| `0xfffffff008d95774` | `0xfffffff008d56f84` | 645 | `if (v4 >= (uint64_t)((int64_t)(v1->field_1e0 - v6) >> 3)) __trap();` | container index bound (Apple trap) |
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | 548 | `if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12 - 0x20) >> 3))` | packed-struct size bound |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | 944 | `if (x3 > *(uint64_t*)(… x0 + 0x328 + v11 …))` | table-size bound |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | 949 | same pattern | table-size bound |

These four are the next batch's priority; none is yet attributed to a sink, so none is counted as
an OOB.

### Final tally (this session)

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed | **39** |
| OOB found | **0** |
| remaining for batch 5 | **28** (4 with bounds-shaped candidates) |

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 5

### 5a. The four bounds-shaped functions

| fn (27.3) | 27.2 fn | bound | new in 27.3? | 27.2 behavior | OOB in 27.2? |
|---|---|---|---|---|---|
| `0xfffffff008d95774` | `0xfffffff008d56f84` | `if (v4 >= (v1->field_1e0 - v6) >> 3) __trap();` | **NO** - the same trap is in 27.2 (`if (v3 >= (int64_t)(x7[0x39] - v5) >> 3) __trap();`, 27.2 line 162) | identical container bound | **no** - pre-existing check, layout re-render only |
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | `if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12 - 0x20) >> 3))` | **YES** - absent from the 27.2 decompile | 27.2 has no `v12 < 0x20` / `(v12-0x20)>>3` guard in the paired region | **SHAPE**: packed-struct size bound added; the access it guards (destination object, read or write) is NOT pinned, so not counted |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | `if (x3 > *(uint64_t*)(… x0 + 0x328 + idx …))` | not verified in this session | - | OPEN |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | same pattern | not verified in this session | - | OPEN |

Only `0xfffffff008dc1910` shows a genuinely new bound (a packed-struct size check `size >= 0x20`
and `index <= (size - 0x20) >> 3`). It is a **SHAPE-grade** candidate: the bound is new, but the
guarded access and its destination were not pinned, so it is not counted as an OOB.

### Final tally (this session)

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| analyzed at least once (full paging) | 67 |
| of those, attributed at instruction level | 41 |
| OOB found | **0** |
| OPEN for deeper passes | 26 (incl. `0xfffffff008db402c`, `0xfffffff008db42a8`, `0xfffffff008dc1910`) |

All 67 have been paged and triaged; 41 are closed (churn/refactor/log-gating or a pre-existing
bound), 26 remain OPEN for instruction-level sink attribution. No function produced a kernel OOB
write.

ANE verdict unchanged: **CVE-2026-132465 supported** by the tile/plane/surface family;
**CVE-2026-113923 UNMAPPED** (no OOB write receipt in any analyzed family).

## Candidate batch 6 (closing the batch-5 OPEN set)

Basis: every one of the 26 was already fully paged; this pass classifies each by the content of
its new compare lines. A closure here means "no bounds check against an allocation bound was
found in the paged diff", not that every instruction was sink-traced.

### Closed - no gate (new compares are log-gating flags, PAC/layout or null checks)

`0xfffffff008c6b4d0`, `0xfffffff008c807f4`, `0xfffffff008c9b4a8`, `0xfffffff008ce0ee8`,
`0xfffffff008c75d7c` (state compare), `0xfffffff008c89538` (refusal limit),
`0xfffffff008d55a6c`, `0xfffffff008d73b18`, `0xfffffff008d74990`, `0xfffffff008d7848c`,
`0xfffffff008d84fd8`, `0xfffffff008d8dae8`, `0xfffffff008db4658`, `0xfffffff008dbef94`,
`0xfffffff008dc81a0`, `0xfffffff008dcae78`, `0xfffffff008dcb604`, `0xfffffff008dcdfc0`,
`0xfffffff008dd044c`, `0xfffffff008dd09f8`, `0xfffffff008dd0f8c`, `0xfffffff008d89e08`
(rewrite) - 22 functions.

### Closed - pre-existing bound

`0xfffffff008d95774`: the `__trap` container bound is present in 27.2 as well (batch 5).

### Still open - bounds-shaped, access not attributed

| fn | why open | what is missing |
|---|---|---|
| `0xfffffff008dc1910` | new packed bound `v12 >= 0x20 && v11 <= (v12-0x20)>>3` | the guarded load/store and its destination |
| `0xfffffff008db402c` | `x3 > *(x0 + 0x328 + idx)` table-size compare | operand origin (user vs table) and the access |
| `0xfffffff008db42a8` | same pattern | same |
| `0xfffffff008c708e0` | `field_189c < *(v17+0x1d8)` not re-found in a fresh decompile | stable rendering / sink |

### Final tally

| | count |
|---|---|
| strict MATCHED functions total | 67 |
| paged and triaged | 67 |
| closed (churn / refactor / log-gating / pre-existing bound) | 63 |
| still open | 4 |
| OOB write found | **0** |
| OOB read found | **0** |

ANE verdict, final on current receipts: **CVE-2026-132465 supported** by the
tile/plane/surface family (refusal paths, no OOB write proven); **CVE-2026-113923 UNMAPPED**
(no kernel-memory OOB write receipt in the entire analyzed surface). The four open functions
are the only places that could still change this; all four would need a sink attribution to
do so.

## Candidate batch 7 (final)

| fn (27.3) | 27.2 fn | verdict | reason / receipt |
|---|---|---|---|
| `0xfffffff008dc1910` | `0xfffffff008cb5c6c` | **OOB READ (SHAPE), UNMAPPED to the advisory** | 27.3 `processStatsBuffer(...)`: `v11 = *(uint32_t*)(v1+0x1c); v12 = v2 - v1; if (v2 < v1 \|\| v12 < 0x20 \|\| v11 > ((v12-0x20)>>3)) return;` is NEW. 27.2 walks the trailing array with `local_d0 = v1 + 0x20; do { v18 = local_d0 + (v17 << 3); … }` and no such bound - a count at +0x1c can walk past the buffer end. It is a READ of the stats array, not a write |
| `0xfffffff008db402c` | `0xfffffff008d73e5c` | pre-existing bound | the `x0 + 0x328 + idx` table-size compare exists in BOTH builds (`0x328` appears once in each decompile); 27.3 only re-renders it |
| `0xfffffff008db42a8` | `0xfffffff008d740d8` | pre-existing bound | same |
| `0xfffffff008c708e0` | `0xfffffff008cc8778` | no gate established | `0x189c` exists in both builds; the compare seen in the pair diff could not be re-found in a fresh decompile (rendering instability), and no OOB access was shown |

### Definitive tally

| | count |
|---|---|
| strict MATCHED functions | 67 |
| triaged and closed | **67** |
| OOB write | **0** |
| OOB read | **1** (`0xfffffff008dc1910`, SHAPE - bound new, 27.2 loop unbounded) |
| CVE-mapped | 1 family (tile/plane/surface → 132465 shape) |

### Definitive ANE CVE statement

On every receipt in this session, **CVE-2026-132465** is supported by the tile/plane/surface
family (`0xfffffff008d614b0`; new plane/surface bounds, refusal paths, no OOB write proven) and
**CVE-2026-113923 remains UNMAPPED** - the ANE diff contains no proven kernel-memory OOB
*write*. The one genuine new memory-safety gate found besides the tile family,
`0xfffffff008dc1910`, guards an OOB *read* and therefore matches neither advisory line as
written; it is either an unlisted fix or part of the 132465 family.

## pBuf size origin (KRW link)

Question: can the host supply the 64-bit size the firmware reads at `cmd+0x58` (firmware
`CAneEngineExeLoop.cpp`, no clamp)?

What was checked:
- `zword search-insns <build> "str reg, mem:disp=0x58"` over the ANE kext for all three
  builds: 149 sites in 27.0 (24A435), 149 in 27.2 (24B115), 169 in 27.3 (24C65).
- The first page of hits in each build is dominated by stack spills (`str xN, [sp, #0x58]`) and
  unrelated objects (`[x0, #0x58]` in arbitrary class methods).

Verdict for this link: **NOT TRACED / INCONCLUSIVE**. Without type information (the kext is
stripped, no RTTI) a `[obj, #0x58]` store cannot be attributed to the RTKit command ring, and
this session did not identify the ring object's vtable or allocator. No 27.3 clamp on the size
before queueing was found, but that is a negative over an unsearched surface, not a receipt.

What would settle it: locate the command builder (the code that logs
`enqueueInference ... nd DVA 0x%llx ... tasks DVA 0x%llx` and the `network descriptor at DVA`
messages), recover the descriptor struct it fills, and check the store into its `+0x58`. Until
then the KRW link is unproven on the host side: the firmware's missing clamp is real, but
host controllability of `pBuf->size` is neither shown nor excluded.

## pBuf size origin (KRW link), attempt 2

Anchors tried on the 27.3 kext (reference index `e08b46d3…` already built in this session):
`find-string` for `enqueueInference`, `network descriptor at DVA`, `nd DVA`.

Result: **no references returned** for any of the three anchors (the lookup reports no matches
despite the strings existing in the CStrings diff - a tool/index limitation in this session, not
evidence that the code does not reference them).

Consequence: the shared-memory command descriptor layout was **not recovered**, so the
`+0x58` field (the firmware's `pBuf->size`, read at `ldr x11,[x19,#0x20]` with `x19 = cmd`)
still has no attributed writer, source, or app-controllability answer. No 27.3 clamp on it was
found.

KRW link verdict, unchanged: **UNPROVEN**. The firmware-side missing clamp is real; the
host-side supply of a hostile size is neither shown nor excluded. Next step that would move it:
a reference index whose string table covers these log strings (or an explicit `strings-xrefs`
run with a pinned index), then the descriptor builder's stores.

## pBuf size origin (KRW link), attempt 4 - pinned string index

27.0 kext, `strings-build` pinned index `2a45d378715a1c8d486974a6668849b94d2a7eb2933e358bd05e35188e3e2634`
(profile native-strings-v2, complete), reference index `b35f4cfc39a3dbdd427f53e63a542cfdd9f4f83d49b1834e7fce2eba817f2d4c`
(state ready).

`strings-xrefs --index-id <pinned>` for `enqueueInference`, `network descriptor at DVA`,
`nd DVA`, `tasks DVA`: **0 references each**. The anchors are not statically encoded
references in the indexed code (indirect log helpers, or code the sweep left partial), so the
command descriptor layout still cannot be recovered from them.

KRW link verdict: **UNPROVEN**, unchanged. `cmd+0x58` has no attributed writer or source; no
27.3 clamp on it was found. The honest tool limit is recorded: zword's reference index does not
reach these log strings, and no Ghidra instance is available.

## pBuf size origin (KRW link), attempt 5 - larger sweep

27.0 kext re-prepared with `--max-instructions 268435456`, `sweep-run --all`, then
`strings-build` and `xref-build --include-data` rebuilt in the same store.

Result: published 5,248 functions, **partial graphs 2,477** (unchanged), references 103,157
(unchanged). The partial graphs are not limited by the instruction budget, so a larger sweep did
not decode more.

The four anchors (`enqueueInference`, `network descriptor at DVA`, `nd DVA`, `tasks DVA`) still
resolve to **0 references**. `cmd+0x58` therefore remains unattributed; no writer, source,
app-controllability answer or 27.3 clamp could be established.

KRW link verdict: **UNPROVEN**, unchanged.

## pBuf size origin (KRW link), attempt 6 - BN (one-off)

Binary Ninja (view_1, 27.0 ANE kext) was used once via the MCP.

- `bn_string_list query=enqueue` found the command-ring strings, e.g. `enqueueFirmwareCommand`
  at `0xfffffff00745150c`, `programOutputSetEnqueue` at `0xfffffff00745012f`,
  `enqueueExclaveMemoryWiring` at `0xfffffff007454d7c`.
- `bn_data_xrefs_to 0xfffffff00745150c`: **0 references** (no source in the BN database).
- The four original anchors (`enqueueInference`, `network descriptor at DVA`, `nd DVA`,
  `tasks DVA`) returned no string rows through the tool's markdown output.

Result: the command descriptor layout was still not recovered; `cmd+0x58` has no attributed
writer or origin; no 27.3 clamp was identified. KRW link verdict: **UNPROVEN**, unchanged.
Next: BN string xrefs for the adjacent ring strings that DO resolve, or a Ghidra instance.


---

## H11_H16_STATIC.md

# H11 (symbols) → H16 (stripped) static interpretation

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> Authorized research on the owner's hardware, static analysis only. No ANE selector was called.
> Every claim cites a checkable artifact (symbol + vmaddr + instruction/pseudocode line).

## Question

Interpret the stripped H16 ANE kext function at

| build | address | size |
|---|---|---|
| iOS 27.0 (24A435) | `0xfffffff008c2cf00` | 0x13E4 |
| iOS 27.2 (24B115) | `0xfffffff008d26fd8` | 0x13E4 |
| iOS 27.3 (24C65)  | `0xfffffff008d614b0` | 0x1758 |

using the symbol-rich H11 ANE kext loaded on this Mac.

## Sources (all read-only)

- **H11**: `com.apple.driver.AppleH11ANEInterface` 10.14.2 (M1 / h13g), loaded at
  `0xfffffe000747b5c0` (`kmutil showloaded`). The on-disk `.kext` is a stub; the code was
  taken from the boot kernel collection at
  `/System/Volumes/Preboot/<UUID>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache`
  (`ipsw kernel dec` → `ipsw kernel extract ... com.apple.driver.AppleH11ANEInterface`).
  **10 804 symtab entries** — full C++ names.
- **H16**: `com.apple.driver.AppleH16ANEInterface` from 24A435 / 24B115 / 24C65 (stripped,
  runtime function table only).
- Tools: `zword` 0.2.2 (function index, sweep, decompile, strings, find-function),
  `ipsw macho disass`.

## 1. Which H11 function is it? `ANEClientResource::create`

The H16 function carries no symbol, but its log strings identify it exactly. The strings it
references (resolved from the H16 `__cstring`):

- `"create"` (its `__func__`), `"ANE: params.surface == nullptr"`,
  `"ANE: params.programResource == nullptr"`,
  `"Unknown usageType: %u passed to create ClientResource"`,
  `"Creating ClientResource for usageType: %u. PlaneCount: %u"`,
  `"Usage Type: %u cannot be multi-planar. PlaneCount: %u"`,
  `"deviceLockSurface for ClientResource failed. result=0x%x"`,
  `"memory descriptor for ClientResource is nullptr"`

The same message family is emitted by the H11 function **`ANEClientResource::create`**
(`0xfffffe0009473470`, decompiled with symbols), whose own log-format symbols are
`__ZZN17ANEClientResource6createEP14ANEHWInterfaceRK25ANEResourceCreationParamsRK31ANEClientResourceCreationParamsE11_os_log_fmt*`.
In H16 this is a single large function that also inlines the tile/surface bookkeeping.

Argument types (H16 27.0 decompile):
`sub_fffffff008c2cf00(uint32_t *x0, struct *x1, uint32_t *x2)` where
`x1->field_88 = params.surface` (an IOSurface), `x1->field_78/80 = params.programResource`
(shared_ptr), `x1->field_40 = usageType`.

## 2. What it validates

### 2a. The checks present in all three H16 builds (pre-existing)

From the 27.0/27.2 pseudocode (identical bodies, 0x13E4 bytes each):

- `params.surface != nullptr`, `params.programResource != nullptr`
- `usageType = x1->field_40`; `if (usageType > 0xa)` → "Unknown usageType"
- `1 << usageType & 0x4f8` (multi-planar-capable types) else "cannot be multi-planar"
  when `IOSurface::getPlaneCount(surface) >= 2`
- `deviceLockSurface(...)` result checked
- `memory descriptor for ClientResource is nullptr` check

### 2b. The checks ADDED in 27.3 only

The 27.3 build is +0x374 bytes and references two new refusal strings (absent from 27.0 and
27.2; resolved from `__cstring` of 24C65):

- `[ERROR] %s: %s: Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`
  @ string `0xfffffff007495c91`, referenced at `0xfffffff008d627e8`.
- `[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`
  @ string `0xfffffff007495dd4`, referenced at `0xfffffff008d62bf8`.

It also adds two informational logs
(`ClientResource IO[surfaceID=%u plane=%u usageType=%u]: planeOffset=0x%x clientAlignedOffset=0x%llx allocOffset=0x%llx memDescLen=0x%llx`,
`CompressedIO: Header offset:%u, Data offset:%u, bufferIndex: %u, planeSize: %u`,
`CompressedIO: symbolIdx: %u, planeIndex: %u, metaBufferIndex: %u, metaBufferSize: %u`)
and removes the old `memory descriptor for ClientResource is nullptr` message.

The 27.3 pseudocode logic (decompiler names kept, `h16_273.txt` lines ~462-590):

```
v128 = GETTER_A(v1, plane)        ; v1 = params.surface, plane = plane index
v129 = GETTER_B(v1, plane)
v130 = GETTER_C(v1, plane)
v131 = IOSurface::getPlaneSize(v1, plane)          ; named from H11
if (v129 < v128 || v130 < v128)                    -> "Tile regions outside plane"
v135 = v129 - v128
if (v135 >= (uint32_t)v131)                        -> "Tile regions outside plane"
v136 = v130 - v128
if (v136 >= (uint32_t)v131)                        -> "Tile regions outside plane"
v137 = v135 < v136
v138 = (v137 ? v136 : v131) - v135
v123 = (v137 ? v131 : v135) - v136
...
v124 = v106 + v135
v107 = v106 + v136
v146 = *(uint64_t*)(<surface bookkeeping> + 0x88)  ; logged as surfaceSize=
if (v123 + v107 > v146 || v138 + v124 > v146)      -> "Tile regions exceed surface"
```

So the validated quantities are: **plane base offset** (`GETTER_A`), **plane size**
(`getPlaneSize`), **two tile-region offsets** (`GETTER_B`, `GETTER_C`), the derived **region
sizes** (`v138`, `v123`) and the **surface allocation size** (`v146`).

The two tile-region getters are the same pair H11 names. H11's `ANEClientResource::create`
calls `IOSurface::getTileHeaderRegionOffsetOfPlane(v1, plane)` and
`IOSurface::getTileDataRegionOffsetOfPlane(v1, plane)` (see §3); the third getter in the H16
list is a plane-offset getter. The exact A/B/C assignment to header/data/plane is **not pinned**
(the stub calls are `__stub_fffffff00a826678`, `__stub_fffffff00a8265a0`,
`__stub_fffffff00a826558`; H11 imports the same getters but the stub ordering differs between
the two inlined copies in H16).

### 2c. The downstream sink

In H11 the same stack structure is handed to a **named** callee:

```
_ZN11ANEResource6createIL15ANEResourceType0EEENSt3__110shared_ptrIS_EEP14ANEHWInterfaceRK25ANEResourceCreationParamsPK21ANEThreadNameRegistry(v109, sp - 0x100, 0)
```

i.e. `ANEResource::create<ANEResourceType0>(ANEHWInterface*, ANEResourceCreationParams const&, ANEThreadNameRegistry const*)`.
The H16 twin is `sub_fffffff008d972e4(v117, sp - 0x108, 0)` (27.3 @ `0xfffffff008d622ec` /
`0xfffffff008d623ec`), whose result is attached to the ClientResource at `+0x248`
(`sub_fffffff008d62c08(v38 + 0x248, &local_118)`).

So the sink is the **ANE hardware resource** (the descriptor that carries the plane/tile offsets
and the surface shared_ptr into the HW program), not a CPU-side memcpy and not the memory
descriptor itself. The `surfaceSize` bound (`v146`) is surface bookkeeping, not the DART map
length.

## 3. Does H11 have the check? No — H11 shows the missing bound

H11 `ANEClientResource::create` @ `0xfffffe0009473470` (pre-fix, 10.14.2):

```
local_178 = IOSurface::getPlaneSize(v1, v72)
v93       = IOSurface::getPlaneOffset(v1, v72)
...
v116 = IOSurface::getTileHeaderRegionOffsetOfPlane(v1, v108)
v117 = IOSurface::getTileDataRegionOffsetOfPlane(v1, v108)
...
local_18c = v116 + v98;                       ; header offset + planeOffset + clientAlignedOffset
v99       = (uint32_t)v117 + v98;             ; data offset + base
bool v121 = (uint32_t)v116 < (uint32_t)v117;
uint32_t v122 = local_178;                    ; planeSize
local_188 = (v121 ? (uint32_t)v117 : v122) - (uint32_t)v116;
v115      = (v121 ? v122 : (uint32_t)v116) - (uint32_t)v117;
```

There is **no comparison against planeSize or the surface size** anywhere on this path: the
offsets are combined and the deltas are stored straight into `ANEResourceCreationParams`
(`*(uint64_t*)(sp - 0x100) = (uint32_t)v115; *(uint64_t*)(sp - 0xf8) = (uint32_t)v99;`)
before `ANEResource::create<...>`. The H16 27.0/27.2 builds have the same unchecked shape; the
27.3 build adds the two refusal gates of §2b. H11 literally shows the pre-fix code: offsets
trusted, only a debug log.

## 4. OOB verdict

- **"Tile regions outside plane"** (`0xfffffff008d627e8`): the tile offsets are ordered and
  bounded by `planeSize` relative to the plane base. A violation still lies inside the surface
  (another plane), so this is an integrity / descriptor-refusal check, not by itself an OOB of
  the surface.
- **"Tile regions exceed surface"** (`0xfffffff008d62bf8`): the end of each tile region
  (`offset + size`) is compared with the surface allocation size. Pre-fix, a region could end
  past the surface allocation and still be programmed into the ANE hardware resource. That is
  the OOB-capable quantity.

Verdict: **OOB write potential** (hardware-side) for the "exceed surface" case: the ANE
hardware writes through the resource. Whether it is silent corruption or a fault depends on the
DART mapping of the surface: if the surface's pages are mapped exactly, the access would fault
(an effective map refusal / panic); if adjacent pages are mapped in the same ANE DART domain,
it is a real OOB write. The fix is a refusal in both cases. I could not prove which, because the
DART mapping code is outside this function.

## 5. CVE fit

The shape (unchecked tile region offsets from an IOSurface in a kernel kext, fixed by adding a
plane- and surface-size bound) belongs to the ANE kernel OOB family of the 27.2 cycle
(`AppleH16ANEInterface`: CVE-2026-112696 / CVE-84494, "unchecked program symbolIndex → kernel
tables"). This fix landed in 27.3; the 27.3 advisory excerpt available here covers only the
media/graphics lines, so **no 27.3 CVE number is assigned** - the ANE section of the 27.3
advisory would have to be consulted. Grade: **CONFIRMED** for the function and check
semantics, **SHAPE** for the exact getter-to-name assignment and the OOB-vs-fault split.

## 6. DMA address analysis (the KRW question)

### 6a. The DART mapping path — H11, named

`ANEHWDevice::dartMapMemoryDescriptor(IOMemoryDescriptor*, IODMACommand**, uint64_t* outIOVA, IOMapper*, bool, ANEResourceUsageType, uint64_t, RTBuddyVisibleMemory**)`
@ H11 `0xfffffe0009434194`:

- It gets or creates an `IODMACommand` (`IODMACommand::withSpecification(...)`, cached on the device).
- It invokes the IODMACommand vtable entry at `+0x178` with `(cmd, sp-0xa8, sp-0xa0 | sp-0x78, sp-0xac)`
  — the `prepareForDMA`-style call that allocates IOVA and fills the segment list.
- `*x3 = v56` returns that **DMA/IOVA address** to the caller.
- The same kext has `ANEHWDevice::dartMapMemoryDescriptorSharedMallocRegion(...)` and
  `ANEHWDevice::dartUnmapMemoryDescriptor(...)`: the ANE IOVA space is a **shared aperture** with a
  dedicated shared-malloc region, i.e. it hosts many allocations, not one surface.

`ANEHWDevice::setupDartRemap` @ `0xfffffe00094340b4` only instantiates a
`DeviceMemoryManager` (`DeviceMemoryManager(x0->field_39f8, 0)`) for the remap bookkeeping.

### 6b. Do the tile offsets become DMA addresses?

Inside `ANEClientResource::create` the tile quantities are **surface-relative**:
`v106 = v102 + v101` (H16 27.3 lines 392-393), which corresponds to H11's
`v98 = getClientAlignedOffset(v1) + getPlaneOffset(v1, plane)`; the region
offsets are added to it (`v124 = v106 + v135`, `v107 = v106 + v136`, lines 565-566), and the
results are stored into `ANEResourceCreationParams` (`sp-0x108` / `sp-0x100`).

`ANEResource::create<ANEResourceType0>` @ H11 `0xfffffe00094a2380` then checks
`x1->field_0 > *(uint64_t*)(x0[5] + 0x20)` (a device limit) and constructs `ANEResource`
(`_Znwm(0x228)` + `ANEResource::ANEResource(...)`). The IOVA produced by
`dartMapMemoryDescriptor` is stored elsewhere in the resource; the kext does **not** add the IOVA
to the tile offsets in this path.

I found **no MMIO register writes** for these values in the kext. The ANE is driven over RTKit
shared memory (`RTBuddyVisibleMemory`, `ANESharedMemorySurfaceParams`,
`makeMemoryVisible`), and the register-facing classes are `ANERegisterControl` /
`ANEHWDevice::getHwRegisterOffset`. So the tile values are **firmware-visible descriptor fields**,
not kernel-computed DMA addresses; `IOVA + tileOffset` is computed by/for the ANE firmware.

### 6c. What bounds the resulting DMA address

- The per-surface mapping size is the IOSurface's `IOMemoryDescriptor` length (the object passed to
  `dartMapMemoryDescriptor`).
- The IOVA space itself is the ANE DART's shared aperture (6a). `iovmAllocate` inside the mapper
  validates only the requested mapping against the aperture's free space; it does not know about
  any offset the firmware will add later.
- Therefore, after 27.3, the only bound on the firmware-side offset arithmetic is the kext's own
  check against `surfaceSize`. Pre-fix there is none (H11 §3).

### 6d. KRW verdict

Two outcomes are possible for an out-of-surface tile region:

1. **DART fault → termination/DoS.** Guaranteed when the computed address falls outside the
   aperture, or inside a hole with no mapping.
2. **KRW into another buffer.** Possible if the ANE DART aperture holds other allocations
   adjacent to this surface's IOVA range (the `SharedMallocRegion` API shows the aperture is
   shared). The offset arithmetic is firmware-side and unchecked, so an offset beyond this
   surface could land on a neighbouring IOVA.

What is proven: the shared aperture exists, the offsets are unbounded pre-fix, and the kernel DART
mapper does not validate firmware-computed offsets. What is **not** proven: that the firmware
adds the tile offset to the IOVA and DMAs it, and that IOVA allocations are adjacent (the mapper
is a free-list allocator). Verdict: **KRW is plausible (SHAPE), DoS/fault is the guaranteed
outcome.** A stronger verdict needs the ANE firmware's descriptor format (not in these binaries).

## Grades

| Item | Grade |
|---|---|
| H16 function identity = `ANEClientResource::create` (via log strings + H11 symbols) | PROVEN |
| 27.3 adds tile-region vs plane/surface bounds (two new refusal strings, logic read) | CONFIRMED |
| H11 pre-fix code has the same unchecked computation (missing bound shown) | PROVEN |
| Sink = `ANEResource::create` (HW resource, not memcpy / DART map struct) | CONFIRMED |
| IOVA comes from `ANEHWDevice::dartMapMemoryDescriptor` → `IODMACommand::prepareForDMA`; ANE DART aperture is shared | CONFIRMED |
| Tile offsets are firmware-consumed descriptor fields (no MMIO write in the kext) | CONFIRMED (negative search) |
| Getter A/B/C ↔ plane/header/data names | SHAPE |
| OOB write vs map refusal | SHAPE (OOB-capable quantity identified; DART outcome not proven) |
| KRW (write into adjacent IOVA) | SHAPE — shared aperture proven, firmware-side IOVA+offset and IOVA adjacency not proven |


---

## LIVEINPARAM_FAMILY.md

# LIVEINPARAM_FAMILY.md — the liveInParam offset family in AppleH16ANEInterface, iOS 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim instruction or pseudocode). Re-verify before trusting. Nothing here is a weapon.
>
> Companion to `FINDINGS.md` (family F3) and `CVE_RESOLUTION.md` (§2) in this folder. This
> document adds the instruction-level both-side receipts, the origin/sink trace and the OOB
> arithmetic that those two left open.

Advisory: [iOS 27.3 security content, 150141](https://support.apple.com/en-us/150141).
Window: **27.2 RC (24B115) → 27.3 RC (24C65)**, iPhone17,5.

## 0. Binaries

| side | artifact | binary_id |
|---|---|---|
| 27.2 | `…/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| 27.0 (cross-check) | `…/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` |

Tool: zword 0.2.2, own store (`<home>/.zword-ane-plane`).

## 1. Summary

| item | 27.2 | 27.3 |
|---|---|---|
| build fn (A) | `0xfffffff008d40108` | `0xfffffff008d7cb5c` |
| build fn (B) | `0xfffffff008d40bf8` | `0xfffffff008d7d698` |
| multiply | `mul x12, x12, x10` at `0xfffffff008d408b4` | `bl computeLiveInParamDynamicOffset` at `0xfffffff008d7d26c` / `0xfffffff008d7de40` |
| overflow check | **none** | `umulh` + `cbz` in `0xfffffff008d7e820` |
| alignment check | `tst x12, #0x7; b.ne` | kept on the returned product (`0xfffffff008d7d278`) |
| sink validation | **none** | `validateLiveInParamOffsets` `0xfffffff008d7e964` (offset < buffer size), new |
| cross-build presence (strings) | 0 (24B115), 0 (24A435) | 4 (24C65) |

## 2. Both-side receipts

### 2.1 27.2 build function `0xfffffff008d40108` (unchecked multiply)

Linear disassembly of the region around the multiply (verbatim):

```
0xfffffff008d40874  cmp  x10, x11
0xfffffff008d40878  ccmp x10, x12, #0x0, ge
0xfffffff008d4087c  b.ge 0xfffffff008d409a4
0xfffffff008d40880  sdiv x14, x10, x13
0xfffffff008d40884  msub x14, x14, x13, x10
0xfffffff008d40888  cbnz x14, 0xfffffff008d409a4
0xfffffff008d4088c  lsl  x11, x24, #0x3
0xfffffff008d40890  mov  w12, #0xb40
0xfffffff008d40894  umaddl x11, w8, w12, x11
0xfffffff008d40898  add  x12, x11, #0xa78
0xfffffff008d4089c  cmp  x12, w12, sxtw
0xfffffff008d408a0  add  x11, x9, w12, sxtw
0xfffffff008d408a4  add  x16, x9, x12
0xfffffff008d408a8  movk x16, #0x2bad, lsl #48
0xfffffff008d408ac  csel x11, x11, x16, eq
0xfffffff008d408b0  ldr  x12, [x11]              ; value = procedure-descriptor field
0xfffffff008d408b4  mul  x12, x12, x10          ; ★ value * stride, low 64 bits only
0xfffffff008d408b8  tst  x12, #0x7              ; ★ the ONLY check: 8-byte alignment
0xfffffff008d408bc  b.ne 0xfffffff008d40a2c
0xfffffff008d408c0  ldr  x14, [sp, #0x48]        ; accumulator array base
0xfffffff008d408c4  ldr  x13, [x14, x24, lsl #3]
0xfffffff008d408c8  add  x12, x13, x12
0xfffffff008d408cc  str  x12, [x14, x24, lsl #3]  ; ★ stored unchecked
```

Decompiled form (verbatim, `dec_272_fffffff008d40108.txt`):

```c
uint64_t v78 = (v59 << 3) + (uint32_t)v53 * 0xb40 + 0xa78;
uint64_t *v80 = (uint64_t *)(v78 == v79 ? v52 + v79 : ((v52 + v78) & 0xffffffffffff) | 0x2bad000000000000);
uint64_t v81 = *v80 * v67;                       // 64x64 -> low 64
if ((v81 & 7) != 0) { ... error ... }
uint64_t *v85 = (uint64_t *)(local_e8 + v59 * 8);
uint64_t v86 = *v85 + v81;
*v85 = v86;
```

### 2.2 27.3 build function `0xfffffff008d7cb5c` (checked)

```
0xfffffff008d7d244  umaddl x9, w9, w10, x20
0xfffffff008d7d248  add  x9, x9, #0xa78
0xfffffff008d7d24c  cmp  x9, w9, sxtw
0xfffffff008d7d250  add  x10, x8, w9, sxtw
0xfffffff008d7d254  add  x16, x8, x9
0xfffffff008d7d258  movk x16, #0x2bad, lsl #48
0xfffffff008d7d25c  csel x10, x10, x16, eq
0xfffffff008d7d260  ldr  x1, [x10]              ; second factor
0xfffffff008d7d264  add  x2, sp, #0x70           ; &product
0xfffffff008d7d268  mov  x0, x27                ; first factor
0xfffffff008d7d26c  bl   0xfffffff008d7e820    ; ★ computeLiveInParamDynamicOffset
0xfffffff008d7d270  cbnz w0, 0xfffffff008d7d418 ; ★ reject negative / overflow
0xfffffff008d7d274  ldr  x9, [sp, #0x70]         ; product
0xfffffff008d7d278  tst  x9, #0x7
0xfffffff008d7d27c  b.ne 0xfffffff008d7d4a0
0xfffffff008d7d280  ldp  x10, x11, [sp, #0x40]
0xfffffff008d7d284  ldr  x8, [x11, x28, lsl #3]
0xfffffff008d7d288  add  x8, x8, x9
0xfffffff008d7d28c  str  x8, [x11, x28, lsl #3]  ; accumulator
0xfffffff008d7d290  str  x9, [x10, x28, lsl #3]  ; per-param offset (request+0x3a0)
```

The second build function `0xfffffff008d7d698` has the identical sequence at
`0xfffffff008d7de18..0xfffffff008d7de64` (`bl` at `0xfffffff008d7de40`).

### 2.3 The new helper `computeLiveInParamDynamicOffset` = `0xfffffff008d7e820`

Raw instructions (verbatim):

```
0xfffffff008d7e838  8002f8b7  tbnz x0, #0x3f, 0xfffffff008d7e888   ; ★ negative -> error
0xfffffff008d7e83c  087cc19b  umulh x8, x0, x1                       ; ★ high 64 bits
0xfffffff008d7e840  097c019b  mul   x9, x0, x1                       ; low 64 bits
0xfffffff008d7e844  490000f9  str   x9, [x2]                         ; *out = product
0xfffffff008d7e848  e80300b4  cbz   x8, 0xfffffff008d7e8c4           ; ★ no overflow -> 0
```

Pseudocode (verbatim):

```c
if ((x0 >> 63) & 1) return 0xe00002c2;          // negative value
*x2 = x0 * x1;
if (__multiply_high_64(x0, x1) == 0) return 0;  // no 64-bit overflow
return 0xe00002c2;                              // overflow
```

The error paths log through the ANE logger with `computeLiveInParamDynamicOffset` as the
function name (`0xfffffff007460565`) and the callers log
`ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x`.

### 2.4 The new sink-side validator `validateLiveInParamOffsets` = `0xfffffff008d7e964`

Called from both build functions at `0xfffffff008d7d664` and `0xfffffff008d7e230`
(`sub_fffffff008d7e964(x1, procIdx, planeCount)`):

```c
if (x2 == 0) return 0;
for (v1 = 0; v1 < x2; v1++) {
    uint64_t v3 = *(uint64_t*)(x0 + 0x3a0 + v1 * 8);   // per-param offset
    uint64_t v4 = *(uint64_t*)(x0 + 0x3e0 + v1 * 8);   // per-param buffer size
    if (v3 >= v4) {
        // "[ERROR] %s: %s: ProcId: %u op_idx: %u liveInParam offset 0x%llx is outside its buffer (size 0x%llx)"
        return 0xe00002c2;
    }
}
return 0;
```

The size array `x0+0x3e0` is populated by `0xfffffff008d7ea40`:
`*(uint64_t*)(v26 + 0x3e0 + v27) = x2->field_10;` and `= v1[0x3ee];`. This validator and its
string are **absent in 27.0 and 27.2** (string count 0/0, 4 in 27.3).

## 3. Origin

Both multiply factors come from the app-supplied ANE program, read while the kext walks the
serialized procedure graph:

- **Factor 1 (`value`)** is a 64-bit field of the procedure-descriptor table:
  `procBase + procIndex*0xb40 + 0xa78`, where `procBase = *(x0 + 0x1ff0)` is a kernel object
  holding the deserialized program (`umaddl x11, w8, w12, x11` with `w12 = 0xb40`).
- **Factor 2 (`stride`)** is read from the program buffer at `v47->field_60 + v47->field_a8`
  (`v47 = v46->field_10`, a descriptor object). Depending on the flag at
  `procBase + procIndex*0xb40 + 0xaf8` (value `!= 1`), it is loaded as a **32-bit**
  sign-extended value or a **64-bit** value:
  ```c
  v67 = (*(uint32_t*)(... + 0xaf8) != 1) ? (int32_t)*(uint32_t*)(v57 + v58)
                                        : *(uint64_t*)(v57 + v58);
  ```
- The program-image command stream itself is walked by the deserializer
  (`ZinRtCommandIterator`), and the whole image is submitted by the app through the ANE user
  client / CoreML (see `FINDINGS.md` §5 and `PLANE_ID_FAMILY.md` §2 for the same source).

**Attacker control:** both factors are data from the app-supplied program, so up to 64 bits
each (stride is 64 bits when the flag selects the 64-bit load, 32 sign-extended bits otherwise).
The exact kernel/user split of each field is HYPOTHESIS-grade; the app influence is not.

## 4. Sink

The product is accumulated into a request array and, in 27.3, also stored per-parameter:

```
27.2  0xfffffff008d408cc  str x12, [x14, x24, lsl #3]      ; accumulator at request+0x28
27.3  0xfffffff008d7d28c  str x8,  [x11, x28, lsl #3]      ; accumulator at request+0x360
27.3  0xfffffff008d7d290  str x9,  [x10, x28, lsl #3]      ; per-param offset at request+0x3a0
```

Downstream, `0xfffffff008d7bed0` (called from the build function right after the validator
returns 0) reads the accumulator and forwards it to the BAR-info builder:

```
dec_273_d7bed0.txt:256
uint64_t v80 = *(uint64_t*)(x3 + 0x6c /* 0x360 bytes */ + v64 * 8);   // request+0x360[idx]
sub_fffffff008ce6564(x2, v72, 3, v74, 0, v76, v80);                   // "buildCustomBarInfo"
```

`sub_fffffff008ce6564` appends a 0x18-byte command descriptor to a ring queue:

```c
uint64_t *v1 = *(uint64_t **)x0;
uint64_t  v2 = v1[3];
struct *v3 = (struct *)((uint64_t)(v1 + 7) + (((v2 >> 2) & 0xff) * 3) << 3);  // ring slot
v3->field_0 = x1; v3->field_4 = x2; v3->field_8 = x3;
v3->field_c = (x4 & 0xff) | (x5 << 8);
v3->field_10 = x6;                 // ★ the liveInParam offset lands here
v1[3] = ...;                      // ring index advance
```

So the proven destination of the offset is **`field_10` of a firmware BAR-info command
descriptor** in the ANE command ring. The 27.3 validator checks the per-param offset against
the per-param buffer size (`request+0x3a0` vs `request+0x3e0`) before that descriptor is built.

What is **not** proven: the exact kernel-side dereference of the descriptor (whether the ring
is consumed by firmware only, or whether the kernel later programs a DART/register from
`field_10`). No reader of `request+0x3a0` other than the validator was found in 27.3, which
suggests the descriptor is handed to ANE firmware and/or read through an alias.

## 4a. field_10 consumer

### 4a.1 Descriptor destination (PROVEN, instruction level)

`buildCustomBarInfo` = `0xfffffff008ce6564` (19 pseudocode lines, decoded whole). Verbatim:

```
0xfffffff008ce6568  080040f9  ldr  x8, [x0]                 ; ring base (request+0xc8 -> object)
0xfffffff008ce656c  090d40f9  ldr  x9, [x8, #0x18]         ; producer/index word
0xfffffff008ce6570  2afd42d3  lsr  x10, x9, #0x2
0xfffffff008ce6574  2b2542d3  ubfx x11, x9, #0x2, #0x8     ; entry index, 8 bits
0xfffffff008ce6578  0ce10091  add  x12, x8, #0x38          ; entry array base
0xfffffff008ce657c  6bf97fd3  lsl  x11, x11, #0x1
0xfffffff008ce6580  6a012a8b  add  x10, x11, w10, uxtb
0xfffffff008ce6584  8b0d0a8b  add  x11, x12, x10, lsl #3  ; slot = ring+0x38 + index*0x18
0xfffffff008ce6588  61090029  stp  w1, w2, [x11]
0xfffffff008ce658c  630900b9  str  w3, [x11, #0x8]
0xfffffff008ce6590  a45c1833  bfi  w4, w5, #0x8, #0x18
0xfffffff008ce6594  64190079  strh w4, [x11, #0xc]
0xfffffff008ce6598  660900f9  str  x6, [x11, #0x10]      ; ★ liveInParam offset -> slot+0x10
0xfffffff008ce659c  2a110011  add  w10, w9, #0x4
0xfffffff008ce5a0  4afd42d3  lsr  x10, x10, #0x2
0xfffffff008ce5a4  491d7eb3  bfi  x9, x10, #0x2, #0x8
0xfffffff008ce5a8  090d00f9  str  x9, [x8, #0x18]         ; index advance
```

The ring is a **per-request kernel object**, not an MMIO register and not the app buffer:

- created at `0xfffffff008ce7300` by `sub_fffffff008ce72d4(request + 0xc0, id)`:
  `v1 = id * 0x48 + 0xf40; obj = sub_fffffff008dd61cc(v1)` (indirect IOKit allocator call
  through an authenticated pointer), then `*(x0+8) = obj`, `x0[4] = v1`, `x0[0x8e] = 2`.
  The request keeps the object pointer at **`request+0xc8`**.
- header programmed from the request in the build function:
  `ring+0x8..0x14 = ids`, `ring+0x18 = index/bitfields`, **`ring+0x20 = request+0x40`**,
  `ring+0x28..0x30 = ids` (`sub_fffffff008ce6194/61c8/61e8/64bc/6510`).
- entry stride 0x18, entries start at `ring+0x38`; the producer index is `ring+0x18` bits 2..9.
- every ring accessor (`0xce6564` append, `0xce65b0` reset, `0xce65d0` count getter,
  `0xce64bc`/`0xce6510` index subfields) is called **only** from `0xfffffff008d7bed0`.

### 4a.2 Consumer (CONFIRMED by structure, not by a DMA receipt)

There is **no kernel reader of the 0x18-byte entries** in the kext: the entry array is only
written (`0xce6588..0xce6598`) and its index is only read/managed by the accessors above, all
inside the build function. The queue is therefore consumed by the **ANE firmware**, which is
what the enclosing function name says: `buildFirmwareProcedureCallCacheRequest`. The descriptor
fields (`w1,w2,w3,w4|w5,x6`) are firmware command parameters, and `field_10` is one of them.

The firmware-side mapping of this ring (shared memory vs DART window) was **not pinned**: the
allocator is an indirect authenticated IOKit call, and no `dartMap`/`IODMACommand` site was
tied to `request+0xc8`. So "firmware reads it through shared memory" is an inference from the
absence of any kernel reader plus the function naming, not a receipted DMA mapping.

### 4a.3 What bounds the firmware's use of the offset

- **27.3:** `validateLiveInParamOffsets` (`0xfffffff008d7e964`) is the only host-side bound:
  `offset[i] < size[i]` for `i < count` over `request+0x3a0` vs `request+0x3e0`, called at
  `0xfffffff008d7d664` / `0xfffffff008d7e230` **before** `0xd7bed0` builds the BAR descriptors.
- **27.2:** no bound at any layer that was located: the offset is `low64(value * stride)` gated
  only by `(x & 7) == 0`, accumulated into the request and written to the descriptor.
- The DART window that the firmware's BAR access goes through was not located in the kext
  static path, so whether an out-of-buffer offset stays inside a larger mapped window (kernel
  memory corruption) or faults (termination) is **not decidable from this trace**.

### 4a.4 Verdict

| claim | grade |
|---|---|
| `field_10` receives the liveInParam offset in a kernel ring descriptor (exact `str` above) | **PROVEN** |
| the ring is consumed by ANE firmware, not by in-kernel code | **CONFIRMED (by structure)** |
| 27.3 validates `offset < buffer size`; 27.2 does not | **PROVEN** |
| a wrapped offset reaches an OOB kernel memory access | **SHAPE** (not proven; needs the DART window) |

## 5. OOB arithmetic

The multiply is 64×64 → low 64 bits. The only 27.2 gate is alignment.

- **Wrap that passes the gate:** `value = 0xffffffffffffffff`, `stride = 8` →
  `product = 0xfffffffffffffff8`; `umulh = 7 != 0` (so 27.3 rejects), `product & 7 == 0`
  (so 27.2 accepts) and the accumulator becomes `old + 0xfffffffffffffff8`, i.e. it wraps
  *negative* by 8.
- **Wrap to zero:** `value = 0x2000000000000000`, `stride = 8` → `product = 0` (accepted,
  silently wrong offset).
- **Maximum accepted (no wrap) value:** any product `< 2^64` that is 8-aligned, e.g.
  `0xfffffffffffffff8` itself.
- The alignment check cannot prevent either case: alignment constrains only the low 3 bits,
  while the wrap is decided by the high 64 bits (`umulh`), which 27.2 never computes.

Can the wrapped value reach an OOB read/write in kernel memory? **The wrap is proven; the OOB
access is not.** The offset reaches a firmware BAR descriptor field, and the kernel-side use of
that descriptor was not pinned. Two readings remain open:

1. If the BAR descriptor is consumed by ANE firmware (or the DART validates the resulting
   IOVA), the impact is a firmware/protocol failure → termination, matching **CVE-2026-132465**.
2. If the descriptor's offset is later added to a kernel buffer base (the 27.3 size check
   against a kernel-owned buffer size strongly suggests the offset is meaningful relative to
   that buffer), the wrapped value gives an out-of-bounds kernel access → **CVE-2026-113923**.

## 6. CVE assignment

**Primary: CVE-2026-113923 (OOB write → corrupt kernel memory). Grade: SHAPE.**
Rationale: the unchecked 64-bit multiply → wrapped offset is PROVEN both sides, the offset is
PROVEN to land in a firmware BAR-info descriptor (`§4a.1`), and 27.3 adds not only the overflow
check but a per-parameter `offset < buffer size` validation (`§4a.3`), which only makes sense if
the offset addresses a kernel-owned buffer. The CVE attribution is by shape, because the DART
window that would turn an out-of-buffer firmware access into kernel memory corruption was not
located.

**Secondary: CVE-2026-132465 (termination).** Fits if the ANE DART maps exactly the buffer (an
out-of-buffer access faults) or the descriptor is firmware-only math.

**Falsifier:** locate the DART mapping of the ring's buffers and read the window size. If the
mapped window is exactly the per-parameter buffer (or the firmware masks the offset), the family
demotes to CVE-2026-132465 (termination); if the window is larger and the firmware computes
`base + field_10` without masking, it promotes to CONFIRMED for CVE-2026-113923.

## 7. Honest negatives / checked surface

- The 27.2 build functions have **no** comparison of the accumulated offset against any size;
  grep of the decompiled function for `0x3a0` / `0x3e0` / `>=` on `v85` finds only the
  alignment branch.
- The 27.3 validator's size array is written by `0xfffffff008d7ea40`; it is real per-parameter
  buffer size data, not an uninitialised field (the two stores are receipted in §2.4).
- The 27.2 counterpart of the 27.3 BAR builder `0xfffffff008d7bed0` could not be paired
  (`zword diff --view pair` returns no pair), so the 27.2 consumer of the accumulator is not
  individually receipted; the 27.2 accumulator store itself is (§2.1).
- `invalid liveInParam offset: 0x%x` uses a 32-bit format on a 64-bit value (the log truncates);
  the checked value is 64-bit.
- Whether `request+0x28` (27.2 accumulator) and `request+0x3a0` (27.3 per-param array) are the
  same logical field across the layout change is inferred from the identical accumulation
  idiom and the shared stack slot `sp+0x48`, not proven.
- 27.0 also lacks the helper and validator (string count 0), so this is a 27.3 addition, not a
  regression restored.

## 8. Reproduce

```sh
zword decompile <kext> 0xfffffff008d7e820 --store $STORE --text
zword instructions-at 12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed \
      0xfffffff008d7d244 --store $STORE --count 24
zword instructions-at 68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f \
      0xfffffff008d4088c --store $STORE --count 24
zword decompile <kext> 0xfffffff008d7e964 --store $STORE --text
zword search-insns <kext> "bl ->0xfffffff008d7e820" --store $STORE
```


---

## PLANE_ID_FAMILY.md

# PLANE_ID_FAMILY.md — the `plane id` range check in AppleH16ANEInterface, iOS 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim instruction or pseudocode). Re-verify before trusting. Nothing here is a weapon.
>
> Companion to `FINDINGS.md` in this folder (family F2, previously UNMAPPED because the compare
> had no receipt). This document supplies that receipt and traces the value.

Advisory: [iOS 27.3 security content, 150141](https://support.apple.com/en-us/150141).
Window: **27.2 RC (24B115) → 27.3 RC (24C65)**, iPhone17,5.

## 0. Binaries

| side | artifact | binary_id |
|---|---|---|
| 27.2 | `…/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `…/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |
| 27.0 (cross-check) | `…/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b` |

Tool: zword 0.2.2, own store (`<home>/.zword-ane-plane`).

## 1. The check and the both-side receipt

**Function:** `ZinRtDeserializeUtil::HandleOperationCommand(const ZinComputeProgramRT *const,
RtProcedureGraphNode *, RtOperationDescription *, ZinRtDeserializeUtil::ZinRtCommandIterator &)`
(name from the `__func__` string at `0xfffffff007457b0c`).

| side | function start | extent (next start) |
|---|---|---|
| 27.3 | `0xfffffff008cd4ed0` | `0xfffffff008cd623c` |
| 27.2 | `0xfffffff008d0713c` | (pair of the same function) |

**What the check is (27.3):** in the `command == 0x581` handler, the 64-bit command word `x23`
is tested with `lsr x8, x23, #0x22; cbnz x8` before the payload is stored. Bits 34–63 must be
zero, i.e. the payload is admitted only as a **2-bit value (0–3)**. On failure the function logs
`"%s: plane id %u out of range"` and returns 2.

### 1a. 27.3 instructions (verbatim, `zword instructions-at`)

```
0xfffffff008cd52d0  ff061671  cmp  w23, #0x581
0xfffffff008cd52d4  600a0054  b.eq 0xfffffff008cd5420
...
0xfffffff008cd5420  e8fe62d3  lsr  x8, x23, #0x22
0xfffffff008cd5424  c86d00b5  cbnz x8, 0xfffffff008cd61dc      ; -> log + return 2
0xfffffff008cd5428  734e0034  cbz  w19, 0xfffffff008cd5df4     ; the v32[4] path
0xfffffff008cd542c  568700b9  str  w22, [x26, #0x84]          ; x2[0x21] = payload
0xfffffff008cd5430  dc020014  b    0xfffffff008cd5fa0
```

The reject block (reached only from `cbnz`; instruction text verbatim, bytes omitted where
not captured):

```
0xfffffff008cd61dc  adrp x8, 0xfffffff007457000
0xfffffff008cd61e0  add  x8, x8, #0xb0c          ; __func__ string
0xfffffff008cd61e4  stp  x8, x22, [sp]
0xfffffff008cd61e8  adrp x0, 0xfffffff00744d000
0xfffffff008cd61ec  add  x0, x0, #0x7c0
0xfffffff008cd61f0  adrp x1, 0xfffffff00802d000
0xfffffff008cd61f4  ldr  x1, [x1, #0x9b8]
0xfffffff008cd61f8  adrp x3, 0xfffffff007477000
0xfffffff008cd61fc  add  x3, x3, #0x97a          ; "%s: plane id %u out of range"
0xfffffff008cd6200  mov  w2, #0x10
0xfffffff008cd6204  bl   0xfffffff008dd6c2c     ; log call
0xfffffff008cd6208  b    0xfffffff008cd604c     ; return 2
```

The decisive facts are the `lsr x8, x23, #0x22` / `cbnz x8` pair and the string argument
`0xfffffff00747797a` loaded at `0xfffffff008cd61fc`.

### 1b. 27.2 instructions (the store, unchecked)

```
0xfffffff008d0753c  ff061671  cmp  w23, #0x581
0xfffffff008d07540  600a0054  b.eq 0xfffffff008d0768c
...
0xfffffff008d0768c  533a0034  cbz  w19, 0xfffffff008d07dd4     ; the v32[4] path
0xfffffff008d07690  568700b9  str  w22, [x26, #0x84]          ; x2[0x21] = payload
0xfffffff008d07694  dc020014  b    0xfffffff008d08204
```

There is **no** `lsr #0x22` and no compare anywhere in the 0x581 handler of 27.2.

### 1c. The second store target, both sides

The `v32[4]` path is `*(uint32_t *)(x2 + 0x48)` indexed by 4 (byte offset 0x10):

```
27.3                                        27.2
0xfffffff008cd5df4  cbz  x28, ...            0xfffffff008d07dd4  cbz  x28, ...
0xfffffff008cd5df8  mov  x0, x26             0xfffffff008d07dd8  mov  x0, x26
0xfffffff008cd5dfc  bl   0xfffffff008cca500 0xfffffff008d07ddc  bl   0xfffffff008cfc8b8
0xfffffff008cd5e00  cmp  w0, #0x1           0xfffffff008d07de0  cmp  w0, #0x1
0xfffffff008cd5e04  b.eq 0xfffffff008cd5e18 0xfffffff008d07de4  b.eq 0xfffffff008d07df8
0xfffffff008cd5e08  mov  x0, x26             0xfffffff008d07de8  mov  x0, x26
0xfffffff008cd5e0c  bl   0xfffffff008cca500 0xfffffff008d07dec  bl   0xfffffff008cfc8b8
0xfffffff008cd5e10  cmp  w0, #0x9           0xfffffff008d07df0  cmp  w0, #0x9
0xfffffff008cd5e14  b.ne 0xfffffff008cd6020 0xfffffff008d07df4  b.ne 0xfffffff008d08284
0xfffffff008cd5e18  ldr  x8, [x26, #0x48]   0xfffffff008d07df8  ldr  x8, [x26, #0x48]
...
0xfffffff008cd5e84  161100b9  str w22, [x8, #0x10]   0xfffffff008d080e8  161100b9  str w22, [x8, #0x10]
```

In 27.3 the single `lsr/cbnz` at `0xfffffff008cd5420` dominates **both** stores: the
`cbz w19` branch to `0xfffffff008cd5df4` is taken only after the check passes.

### 1d. Presence cross-check

`strings -a | grep -c 'plane id %u out of range'`:

| 24A435 (27.0) | 24B115 (27.2) | 24C65 (27.3) |
|---|---|---|
| 0 | 0 | 1 |

So the check is new in 27.3, not a 27.0-era check that 27.2 happened to drop.

## 2. Where `cmd` comes from and how many bits are attacker-controlled

`x23` (decompiler `v19`) is the 64-bit command word returned by
`ZinRtCommandIterator::NextValue()` (`sub_fffffff008cd276c`). Its decompilation (27.3):

```c
uint32_t v2 = <decode>(*(uint32_t*)(x0->field_0), ...);   // low 32-bit word
uint32_t v4 = x0->field_10 + 1;
uint64_t v6 = *(uint32_t*)(x0->field_0 + (v4 << 2));      // next 32-bit word
x0->field_10 = v4;
return v3 | (v6 << 0x20);                                 // (payload << 32) | opcode
```

- `x0->field_0` = base of the serialized command stream, `x0->field_8` = its length,
  `x0->field_10` = cursor. The caller `0xfffffff008cd1998` walks that stream:
  `for (v2 = 3; v1 > v2; v2 += <advance>) HandleOperationCommand(x0, x1, x3, &iter)`.
- The stream is the **app-supplied ANE program image** (`ZinComputeProgramRT`), i.e. the
  serialized program the app submits through the ANE user client / CoreML. It is parsed in
  kernel context by this kext.
- Word layout: **low 32 bits = opcode** (`0x581` here), **high 32 bits = payload**.
  The payload is `v6 << 32`, i.e. the *next* 32-bit word of the stream, fully attacker-chosen.
- Pre-fix: **32 payload bits** reach the store. Post-fix: the `>> 0x22` test leaves only
  **bits 32–33 (2 bits, 0–3)**. Bits 34–63 are rejected.

## 3. Consumer trace

The plane id is written to two fields:

- `RtOperationDescription + 0x84` (`x2[0x21]`)
- `*(RtOperationDescription + 0x48) + 0x10` (index 4 of a sub-object)

To find readers, every `ldr reg, mem:disp=0x84` in the 27.3 kext was enumerated with
`zword search-insns` (32 hits: 30 heap, 2 stack, across 27 functions). Each hit's base register
and following use were disassembled. Results:

1. **Same-struct reader (strongest identity match): `0xfffffff008c68b50`.** It is the only
   function in the kext that reads the full co-access set of offsets the deserializer writes to
   the operation description `{+0x38, +0x48, +0x80, +0x84, +0x98}` (all five intersections
   non-empty; every other function reads at most one of them together with +0x84). At the
   plane-id site:
   ```
   0xfffffff008c69040  ldr x8, [x21, #0x18]     ; operation description
   0xfffffff008c69044  ldr w9, [x8, #0x84]      ; plane id
   0xfffffff008c69048  str w9, [x22, #0x4c]     ; copy into a request/descriptor object
   ```
   This is a **forward**, not an index: the value is copied into another descriptor at
   `+0x4c`. No array, no shift, no pointer arithmetic on it in this function.

2. **`[x0 + 0x1b8] + 0x84` readers (20+ sites).** These are not plane-id consumers: the value
   there is range-dispatched as a type enum (compared against `0x9f/0x5f`, `0xc0..0xd2`,
   `0x30..0x3e`, `0x100/0x110`, `0xa0`) and every jump-table use I read is preceded by an
   explicit unsigned range guard, e.g.:
   ```
   0xfffffff008cfab5c  sub  w9, w9, #0x30
   0xfffffff008cfab60  ror  w16, w9, #0x4
   0xfffffff008cfab64  cmp  w16, #0xe
   0xfffffff008cfab68  b.hi 0xfffffff008cfb41c          ; bounded before the table
   0xfffffff008cfab7c  ldrsw x16, [x17, x16, lsl #2]
   ```
   The same guarded shape repeats at `0xcfb868`, `0xcfd9f0`, `0xcfef2c`, `0xcfa18c`,
   `0xcfd134`. Their base object is `[x0+0x1b8]`, which does **not** carry the deserializer's
   field set (`+0x88`, `+0x8c`, `+0x90`, `+0x209` are read there but are never written by
   `HandleOperationCommand`), so it is a different structure.

3. **Second store target `*(x2+0x48)+0x10`.** Intersecting the function sets that touch
   `mem:disp=0x48` (16 functions) and `mem:disp=0x10` (21 functions) leaves two functions
   (`0xfffffff008c62ab8`, `0xfffffff008c63d08`); in both the two accesses use unrelated base
   registers (`[x23,#0x48]` vs `[x22,#0x10]`, and `[sp,#0x48]` vs `[x23,#0x10]`). No proven
   indexer of this field was found.

**Result of the trace: no consumer in AppleH16ANEInterface was proven to use the plane id as an
array index, offset or size without a bound.** The value is forwarded into descriptor objects.
This is an honest negative, not a claim that no such consumer exists: the kext has 1,096
changed + 1,358 added functions between the builds, the reference index is partial
(`function_index_partial`), and the field may be re-read through a pointer alias the census
cannot follow.

## 4. OOB access

**Not established.** What is established on the pre-fix side:

- A 32-bit attacker value enters a field that the 27.3 code treats as a 2-bit quantity.
- The two-field store is followed (in the same-struct reader) by a copy to `+0x4c`, and the
  type-dispatch readers of a neighbouring structure all bound their table indices.
- A 2-bit width is strong circumstantial evidence for a 4-entry downstream table, but no such
  table indexed by this value was located.

If a later consumer is found that does `plane_table[plane_id]` (or `base + plane_id * stride`)
on the pre-fix value, the OOB is: index range `0 .. 0xffffffff` (2-bit after the fix), element
size and read/write destination taken from that consumer. Nothing in this document claims that.

## 5. CVE assignment

| CVE | fit | grade |
|---|---|---|
| **CVE-2026-132465** (OOB write, termination) | The check is a rejection (`return 2`). The pre-fix 32-bit value reaches type-dispatch code; the conservative impact is a crash/termination. | **SHAPE** (fix: PROVEN; CVE fit: SHAPE) |
| **CVE-2026-113923** (OOB write, corrupt kernel memory) | Only if a consumer indexes/offsets with the value. Not proven (§3, §4). | **UNMAPPED** for now |

Falsifier: pin a consumer that uses `[x+0x84]` or `[*(x+0x48)+0x10]` as an index/offset without a
bound on 27.2. If one exists, CVE-2026-113923 becomes the fit and the family rises to
CONFIRMED (fix proven, CVE by shape); if the value is only forwarded to firmware, CVE-2026-132465
stays the ceiling and the check is range-validation hardening.

## 6. Craft recipe (oracle, hypothesis)

Submit an ANE program whose serialized command stream contains opcode `0x581` with a payload
word ≥ 4 (e.g. `0x00000004`) where 27.3 expects a plane id:

- 27.3: program load is rejected with `%s: plane id %u out of range` and status 2.
- 27.2: the payload is accepted and stored into `RtOperationDescription+0x84` and
  `[+0x48]+0x10`; the observable difference (crash, wrong buffer/plane selection, or a silent
  success) depends on the unproven consumer.

No PoC was built. The program blob is app-supplied, so the oracle needs no privilege beyond the
normal ANE user client.

## 7. Honest negatives / checked surface

- `plane id %u out of range` is absent in 27.0 and 27.2 (`strings -a`, count 0/0/1).
- No other new plane-index bound string exists in 27.3; the new multi-plane strings
  (`Shared chaining resource cannot be multi-planar. PlaneCount: %u`, tile-region checks) belong
  to the F1 family, not this one.
- The `> 3` bounds found in `0xfffffff008c77aa4` / `0xfffffff008dcd1b4` are on the global
  `g_fffffff00b946f20` (an ANE-instance index), not the plane id.
- The `__DATA_CONST.__assert` table was not decoded; this family is a runtime `if`, not an
  assert, so the receipt does not depend on it.
- The 27.2 function is the pair of the 27.3 one; its pseudocode diff is dominated by string
  address churn, which is why the earlier FINDINGS left F2 UNMAPPED. The instruction-level
  receipt in §1 does not depend on the decompiler.

## 8. Reproduce

```sh
zword analyze <kext> --address 0xfffffff008cd4ed0 --store $STORE     # 27.3
zword instructions-at 12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed \
      0xfffffff008cd52d0 --store $STORE --count 16
zword instructions-at 68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f \
      0xfffffff008d0753c --store $STORE --count 16
zword find-string <kext> 'plane id %u out of range' --store $STORE
zword search-insns <kext> 'ldr reg, mem:disp=0x84' --store $STORE
```


---

## TILE_FAMILY_PROOF.md

# TILE_FAMILY_PROOF.md — instruction-level proof of the ANE tile/plane/surface family

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact; re-verify before trusting.
>
> Companion: `FINDINGS.md` (families are new), `CVE_RESOLUTION.md` (family→CVE grades).
> Binaries: `…/ane/24B115/…` (27.2, `68cb3651…e072f`), `…/ane/24C65/…` (27.3,
> `12fe62e1…30cfed`), `…/ane/24A435/…` (27.0). Tool: zword v0.2.2.
>
> Verdict up front: the missing checks are **PROVEN**; an **OOB kernel write is NOT proven**.
> The primary checked quantity is bounded again downstream in BOTH builds at the sink
> (`field_0 > x0[?]+0x20`, see §4), so the defensible CVE fit is CVE-2026-132465 (termination)
> and CVE-2026-113923 remains SHAPE only for the second quantity. See §6.

## 1. Sites

| build | function | size | receipt |
|---|---|---|---|
| 27.3 | `0xfffffff008d614b0` | 5976 B | pair diff (similarity 770 vs 27.2) |
| 27.2 | `0xfffffff008d26fd8` | 5092 B | pair diff old side |
| 27.0 | `0xfffffff008c2cf00` | — | prior receipt; the four strings are absent (below) |

String presence (`strings -a | grep -c`): `Tile regions outside plane`, `Tile regions exceed
surface`, `Shared chaining resource cannot be multi-planar` = **0 in 24A435, 0 in 24B115,
1 each in 24C65**. So the 27.0 and 27.2 builds have the same absence.

## 2. Every added compare/branch in 27.3 (instruction level)

From the 27.3 graph (`zword decompile 12fe62e1… 0xfffffff008d614b0 --detail full` → graph
artifact `e19a3b52…7bdde73`, read back by artifact id).

### 2a. Plane-relative checks (refusal block at `0xfffffff008d62640` → string `0xfffffff007495c91`)

`0xfffffff007495c91` resolves (read-native-bytes) to
`[ERROR] %s: %s: Tile regions outside plane: surfaceID=%u planeIdx=%u planeOffset=0x%llx planeSize=0x%x headerOffset=0x%llx dataOffset=0x%llx`.

```
0xfffffff008d61fcc  bl $+0x74bb0        ; v128 = getter(surface, plane)   (planeOffset candidate)
0xfffffff008d61fe0  bl $+0x74bec        ; v129 = getter(...)             (dataOffset)
0xfffffff008d61ff4  bl $+0x74bc8        ; v130 = getter(...)             (metaOffset)
0xfffffff008d61ffc  cmp w24, w23
0xfffffff008d62000  ldr x12, [sp, #0x98] ; planeSize
0xfffffff008d62004  b.lo $+0x638       ; if (w24 < w23) -> 0xfffffff008d62640
0xfffffff008d62008  cmp w0, w23
0xfffffff008d6200c  b.lo $+0x630       ; if (w0  < w23) -> 0xfffffff008d62640
0xfffffff008d62010  sub x23, x25, x27  ; v135 = dataOffset - planeOffset
0xfffffff008d62014  cmp x23, w12
0xfffffff008d62018  b.hs $+0x624       ; if (v135 >= planeSize) -> 0xfffffff008d62640
0xfffffff008d6201c  mov w9, w12
0xfffffff008d62020  sub x24, x8, x27   ; v136 = metaOffset - planeOffset
0xfffffff008d62024  cmp x24, x9
0xfffffff008d62028  b.hs $+0x614       ; if (v136 >= planeSize) -> 0xfffffff008d62640
```

### 2b. Surface check (refusal block at `0xfffffff008d62878` → string `0xfffffff007495dd4`)

`0xfffffff007495dd4` resolves to
`[ERROR] %s: %s: Tile regions exceed surface: surfaceID=%u planeIdx=%u dataOffset=0x%x dataSize=0x%x metaOffset=0x%x metaSize=0x%x surfaceSize=0x%llx`.

```
0xfffffff008d62164  add w23, w21, w23   ; v107 = base106 + v135
0xfffffff008d62168  add w21, w21, w24   ; v124 = base106 + v136
0xfffffff008d6216c  add x9, x28, w21
0xfffffff008d62170  ldr x8, [x20, #0x88] ; surfaceSize
0xfffffff008d62174  cmp x9, x8
0xfffffff008d62178  b.hi $+0x6fc       ; if (v28 + v124 > surfaceSize) -> 0xfffffff008d62878
0xfffffff008d6217c  add x9, x27, w23
0xfffffff008d62180  cmp x9, x8
0xfffffff008d62184  b.hi $+0x6f0       ; if (v27 + v107 > surfaceSize) -> 0xfffffff008d62878
```

Both sums are 32-bit adds (`w`), zero-extended into the 64-bit compare (`add x9, x28, w21`) —
so the sums themselves can wrap before the compare (a residual weakness, noted in §7).

## 3. Origin of each checked quantity

| quantity | origin |
|---|---|
| planeOffset / dataOffset / metaOffset | three getter calls on the surface/plane object at `0xfffffff008d61fcc/fe0/ff4` (thunks `$+0x74bb0/74bec/74bc8`); plane metadata is IOSurface plane info |
| planeSize (`x12`, `local_178`) | same object, loaded to the stack at `[sp, #0x98]`; 27.3 log calls it planeSize |
| surfaceSize (`x8`, `v146`) | `[x20, #0x88]` (resource object field, loaded at `0xfffffff008d614dc` into x22 and re-read at `0xfffffff008d62170`) |
| tile data/meta sizes | request/resource descriptor fields, added into the sums at `0xfffffff008d62164/68` |

## 4. Downstream sink

The checked values are packed into a parameter block and handed to the ClientResource
create/map sink:

```
27.3 (0xfffffff008d614b0):
  *(uint64_t*)(sp - 0x108) = (uint32_t)v123;     // plane-relative length 1
  *(uint64_t*)(sp - 0x100) = (uint32_t)v107;     // plane-relative length 2
  …
  sub_fffffff008d972e4(v117, sp - 0x108, 0)      // sink
27.2 (0xfffffff008d26fd8):
  *(uint64_t*)(sp - 0x108) = (uint32_t)v115;
  …
  sub_fffffff008d58ab0(v109, sp - 0x108, 0)      // sink counterpart
```

Sink validation exists in BOTH builds (decompiled, same structure):

```
27.3 sub_fffffff008d972e4 ("create"):       27.2 sub_fffffff008d58ab0:
  if ((int32_t)x1->field_40 >= 0x1021) refuse;  if ((int32_t)x1->field_40 >= 0x1021) refuse;
  if (x1->field_0 > *(uint64_t*)(x0[0xa] + 0x20)) refuse;
                                               if (x1->field_0 > *(uint64_t*)(x0[5] + 0x20)) refuse;
```

So `field_0` (= the first plane-relative length) is bounded against a resource size in the
vulnerable build too. The second value (`sp-0x100`) is not read by this sink frame
(`pad_8[0x38]`), but `x1` is forwarded to `sub_fffffff008d96e04(v15, x0, x1)`; its deeper use is
NOT pinned in this session.

No DART IOVA store, HW register write, memcpy destination, kalloc size or array index has been
instruction-proven to consume the unchecked tile offsets in this session. The destination object
is the ClientResource create parameter block → memory descriptor / map setup.

## 5. What 27.2 did instead (both-side)

- 27.2 pseudocode of the paired region (pair diff `-` side, `0xfffffff008d26fd8`): the tile
  arithmetic and the plane/resource field reads are present, but there is no `cmp` against
  planeSize or surfaceSize anywhere in the paired region; the values are copied into locals and
  forwarded to the sink (`v112 = local_150; … local_208 = v112;`).
- 27.2 strings: all four 27.3 checks are absent (grep count 0).
- 27.0 (`0xfffffff008c2cf00`): same string absence (0), i.e. the checks never existed before 27.3.

## 6. Verdict

- **Missing checks: PROVEN** (27.3 instructions and refusal strings above; absent in 27.2/27.0).
- **OOB write: NOT PROVEN.** No unchecked kernel write consuming the tile offsets is pinned.
  The one value that reaches a validated sink is re-bounded in 27.2 as well.
- **Destination object:** ClientResource create parameter block → memory descriptor / DART map
  (`sub_fffffff008d972e4` 27.3 / `sub_fffffff008d58ab0` 27.2).
- **CVE fit:** CVE-2026-132465 (termination) is the defensible floor (bounds refusal paths).
  CVE-2026-113923 ("corrupt kernel memory") stays **SHAPE only** for the second quantity
  (`sp-0x100`) until its deeper consumer is pinned.
- **Attacker influence:** planeOffset/planeSize/plane info are settable through the public
  IOSurface API (`kIOSurfacePlaneInfo` with `kIOSurfacePlaneOffset`/`Size`/`BytesPerRow`/
  `Width`/`Height`); the tile offsets are ANE request fields (HYPOTHESIS-grade).

## 7. Residual observations (not fixes, not claims)

- The surface compare uses 32-bit sums zero-extended into a 64-bit compare
  (`add w23, w21, w23`), so a wrap of `base + offset` could still pass the 27.3 check.
- The plane checks compare `w` (32-bit) getters against `w` plane fields; a plane offset above
  4 GiB is truncated by the getter's return type if it is 32-bit.
- Both are candidate unfixed siblings for a future report, not CVE assignments.

## 8. Falsifiers

- If `sub_fffffff008d96e04` uses `x1+8` (the second length) as a pointer/size without a bound,
  the 113923 grade rises; if it bounds it, 113923 drops to UNMAPPED for this family.
- If a device oracle shows a panic/data-abort inside this function's mapping path with the
  trigger values of `amskiy/poc_a1_tile_surface.m`, the OOB-write verdict flips to PROVEN.

## 9. Sink analysis

### 9a. What the sink does (both builds, decompiled)

Sink is the static `create` factory: 27.2 `sub_fffffff008d58ab0` ↔ 27.3 `sub_fffffff008d972e4`
(same structure, same line numbers in the decompiled text):

```
if ((int32_t)x1->field_40 >= 0x1021) refuse;            // count (log line 0x79)
if (x0 == 0) refuse;                                    // (log line 0x7a)
if (x1->field_0 > *(uint64_t*)(x0[5]  + 0x20)) refuse;  // 27.2 (log line 0x7c)
if (x1->field_0 > *(uint64_t*)(x0[0xa]+ 0x20)) refuse;  // 27.3, same check, x0 layout moved
uint64_t *v11 = sub_fffffff008da1b24(0x228);           // FIXED 0x228-byte allocation (kalloc)
*v11 = __aarch64_pointer_auth_da_sign__(0xfffffff008004810, …);   // vtable
sub_fffffff008d585d0(v11 + 3, x0, x1);                  // 27.3: sub_fffffff008d96e04(v15, x0, x1)
```

No `memcpy`, no allocation sized by `x1->field_0`/`x1->field_8`, no HW-register write of the
lengths inside the sink frame. The allocation is a constant 0x228 bytes.

### 9b. Where the lengths go (constructor, 27.2 `sub_fffffff008d585d0`)

```
v1->field_70 = x2->field_0;     // first length
v1->field_60 = x2->field_8;     // second length   ← the quantity the 27.3 caller checks less
v1->field_40 = x2->field_40;    // count
x0->field_88 = x2->field_88;    // surfaceSize (the value 27.3 compares against)
```

They are stored in the ClientResource object, not dereferenced. The consumers of the object's
`+0x60`/`+0x70` fields (the map phase) were NOT pinned in this session.

### 9c. The pre-existing 27.2 bound

`x1->field_0 > *(x0[5]+0x20)` bounds the FIRST length against a size reached through the
resource manager at `x0[5]` (27.3: `x0[0xa]`). It does **not** bound `x1->field_8` (second
length), nor the plane-relative relationship (`offset < planeOffset`,
`offset - planeOffset` vs `planeSize`) that the 27.3 caller adds.

### 9d. Does the second quantity reach a write or read past an allocation?

**No receipt supports it.** The arithmetic at the 27.3 check is
`v107 = (uint32_t)base106 + v135`, `v124 = (uint32_t)base106 + v136`, compared as
`x28 + w21 > surfaceSize` and `x27 + w23 > surfaceSize`. The values are then packed into the
params block (`sp-0x108`, `sp-0x100`) and stored in the resource object. No instruction that
uses them as a pointer, index, copy destination or DMA address was pinned. The honest verdict
is therefore **map / termination, not kernel-memory corruption**: the family fits
CVE-2026-132465 (bounds refusal / unexpected termination) and does **not** fit
CVE-2026-113923 ("corrupt kernel memory") on the current receipts.

### 9e. DART

The same kext logs `dartMap[aneId=%u surfaceID=%u usageType=%u]: dartAddress=0x%llx
offset=0x%llx finalAddr=0x%llx mapper=%p`, and the surfaceSize stored at the resource's `+0x88`
is exactly the value the 27.3 check compares against. If the lengths reach the DART map as
IOVA offsets, an out-of-range IOVA has no DART translation and faults (termination), which is
the mechanism reason for the 132465 fit. This is not fully proven because the consumer is
unpinned; it is the recorded reason the OOB is not reachable, not a proof that the values reach
DART.

### 9f. Verdict per quantity

| quantity | 27.2 receipt | 27.3 receipt | verdict | CVE fit |
|---|---|---|---|---|
| planeOffset vs dataOffset/metaOffset | `0xfffffff008d26fd8` pseudocode, no compare | `0xfffffff008d62004/0c b.lo` | **PROVEN** new check; refusal only | 132465 |
| dataOffset/metaOffset − planeOffset vs planeSize | same | `0xfffffff008d62018/28 b.hs` | **PROVEN** new check; refusal only | 132465 |
| first length (`field_0`) | bounded at sink `0xfffffff008d58ab0` (`x0[5]+0x20`) | bounded at caller `0xfffffff008d62178 b.hi` + sink | **PROVEN** bounded both builds | 132465 |
| second length (`field_8`) | no bound at sink | caller `0xfffffff008d62184 b.hi` vs surfaceSize | **SHAPE**: consumer unpinned, no write receipt | 113923 NOT SUPPORTED |

### 9g. field_8 consumer

**Method.** The ClientResource is the object initialised by `sub_fffffff008d58308(x0)` (27.2), which
signs its vtable at `*x0 = auth_da_sign(0xfffffff008004778, …)`. That vtable was decoded from the
27.2 binary (auth rebase: target = `0xfffffff007000000 + (raw & 0xffffffff)`): 30 code slots,
`0xfffffff008d54974` … `0xfffffff008d88554`. All 30 methods were decompiled
(`zword decompile <27.2> <VA> --text`).

**Result.** No method reads the object's `+0x60` / `+0x70` / `+0x88` fields (no `#0x60]`,
`#0x70]`, `#0x88]` access in any of the 30), and none uses the constructor's struct shape
(`s_fffffff008d585d0_1`: `field_3c/40/48/58/60/68/70/88/160`). The only stores of the two lengths
remain the constructor's (27.2 `0xfffffff008d585d0`: `v1->field_70 = x2->field_0;`
`v1->field_60 = x2->field_8;`; 27.3 `sub_fffffff008d96e04` counterpart). No later consumer was
located in the virtual-method set.

**Apple's fix placement.** The 27.3 checks sit in the caller that validates the request before
the object is built (`0xfffffff008d62178` / `0xfffffff008d62184 b.hi`), not at a consumer site.
So the fix validates where the values enter, not where they are used.

**Checked surface / limits.** Checked: the two create factories (`0xfffffff008d58ab0` /
`0xfffffff008d972e4`), their constructors (`0xfffffff008d585d0` / `sub_fffffff008d96e04`), and all
30 ClientResource vtable methods in 27.2. Not checked: non-virtual helpers reached from those
methods, and the 27.0 vtable (the same analysis would need a second sweep). A full reference
index (`sweep-run --all` + `xref-build --include-data`) over the kext is the next step that could
overturn this.

**Verdict.** `field_8` has no located consumer that uses it as a pointer, size, index or DMA
address. The final OOB answer is **no** on the current receipts: the tile family is a
map/termination bug (CVE-2026-132465), not kernel-memory corruption (CVE-2026-113923). The
113923 grade stays NOT SUPPORTED (only reversible by finding a consumer that uses `field_8`).

### 9h. Full reference index

**Indexes built** (zword v0.2.2, `sweep-prepare` → `sweep-run --all --workers 4` →
`xref-build --include-data`):

| build | binary_id | sweep_id | reference index_id | graphs | instructions | references | data refs |
|---|---|---|---|---|---|---|---|
| 27.2 | `68cb3651…e072f` | `b8e1682c…f13c` | `dc34cd72acfc125e929428b3ee7e18be7a632522ccdbbfabaa1e78d5a6f9cd6d` | 5391 | 439189 | 106021 | 37229 |
| 27.0 | `b951012f…d27b` | `b8e1682c…f13c` | `b35f4cfc39a3dbdd427f53e63a542cfdd9f4f83d49b1834e7fce2eba817f2d4c` | 5248 | 427628 | 103157 | 36077 |

Both indexes are `partial` (discovery leaves ~4688 unexplored bytes; 2477–2572 partial graphs), which
is the discoverable surface limit, recorded for auditability.

**Consumers of `+0x60` / `+0x70` / `+0x88` found: 0.**
- 27.2 ClientResource vtable (`0xfffffff008004778`, 30 code slots): none reads raw offsets
  0x60/0x70/0x88 (all 30 decompiled).
- 27.0 ClientResource vtable (`0xfffffff007fec000`, same 30-slot layout; the vtable address is
  signed in `0xfffffff008c5c8bc`, 27.2 twin `0xfffffff008d58308`): none reads them (all 30
  decompiled).
- 27.2 callers of the create factory `0xfffffff008d58ab0` (5, from the reference index:
  `0xfffffff008d26fd8`, `0xfffffff008d2cdc4`, `0xfffffff008d58db0`, `0xfffffff008d59768`,
  `0xfffffff008d59c84`): no read of the constructed object's fields; `0xfffffff008d26fd8`
  reads `field_88` of its *parameter* struct (the surfaceSize input), and
  `0xfffffff008d58db0` *writes* `v5->field_60` on another object.

**Why the negative is bounded, not absolute.** `zword search-insns "ldr reg, mem:disp=0x60"`
finds `total_at_least 300` sites in the kext (first page: 32 hits, e.g. `0xfffffff008c55d90
ldr x0, [sp, #0x60]`). Without RTTI or type information no offset-only site can be attributed to
this object, so the auditable claim is restricted to the reachable sets above (the object's own
vtable in 27.0/27.2 plus every 27.2 entry point that obtains it from the factory).

**Both-side receipts for the key instructions.**
```
27.2 0xfffffff008d58308: *x0 = auth_da_sign(0xfffffff008004778, …)   // ClientResource vtable
27.0 0xfffffff008c5c8bc: *x0 = auth_da_sign(0xfffffff007fec000, …)   // 27.0 twin, same slots
27.2 0xfffffff008d585d0: v1->field_70 = x2->field_0;  v1->field_60 = x2->field_8;
                        x0->field_88 = x2->field_88;
27.3 0xfffffff008d62170: ldr x8, [x20, #0x88]   // surfaceSize
27.3 0xfffffff008d62178: b.hi → "Tile regions exceed surface"
```

**Final verdict.** OOB write: **no** (no consumer uses `field_8` as a pointer, size, index, DMA
address or copy length in the checked surface). CVE fit: **CVE-2026-132465** (map/termination);
CVE-2026-113923 is **NOT SUPPORTED**. The family is **closed** for the checked surface; reopening
requires a typed attribution of one of the ~300 offset-only load sites to this object (or a
device crash inside the mapping path).
