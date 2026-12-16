# R3 — Memory-disclosure advisory lines, iOS 27.2 → 27.3 (iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** This report was produced by an autonomous AI
> agent (no human authoring; expect slop). It exists solely for authorized security research
> and coordinated disclosure, on hardware the project owner owns. Every claim cites a
> checkable artifact (binary ID, function VA, verbatim instruction bytes or pseudocode).
> Re-verify before trusting anything here. Nothing in this file is a weapon; no PoC is
> included.

Scope: the memory-disclosure lines of advisory
[150141](https://support.apple.com/en-us/150141) for iOS 27.3, localized against the
27.2 RC (24B115) and 27.3 (24C65) iPhone17,5 builds.

## 0. Paths, builds and binaries

Placeholders used in this file:

- `<repo>` — this DirtySlide checkout.
- `<firmware>` — the extracted firmware asset root (external drive).
- `<workdir>` — the scratch directory used for extraction (`opencode/...`).

| Side | Build | Kernelcache artifact | `com.apple.kernel` |
|---|---|---|---|
| 27.2 RC (vulnerable) | 24B115 | `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `13432.42.3.0.0` |
| 27.3 (fixed) | 24C65 | `<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` | `13432.62.1.0.0` |

Both kernelcaches are Mach-O filesets (`mach_o_fileset`, 300 embedded kext images each). The
27.2 artifact is the `v59` variant; every address in the published KEXTS diff used below
resolves inside it (checked with zword `function_at`), so it is the correct comparison base.
The 27.3 kernelcache was extracted from the 27.3 IPSW with `ipsw extract --kernel` in this
session. They were imported into zword as:

| Side | binary_id |
|---|---|
| 27.2 | `cbb317488003d3df02fb7c4a4c0e97a7411170629d2197b4c4a762708d4029e6` |
| 27.3 | `1fa9ea4ccb4fe4f058e2222f154c189fd753fd6adeb2dc889e18581d24786224` |

Dyld shared cache dylibs were extracted with `ipsw dyld extract` from
`<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*` and
`<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e*` and imported into zword:

| Dylib | 27.2 binary_id | 27.3 binary_id |
|---|---|---|
| `libwebrtc.dylib` | `c5952ea7de43427d0c6f875a866b50e7a4b74b3034a4d267a812502faaa5c3ab` | `36787f465a2931912eaf8348a073be1fe1d64ec19aa6276236c1af54e25ad62a` |
| `libcompression.dylib` | `bd2f9b38b59ba04b6fe093d2ddf31620f6e00d88e75a0410adea736b67c316d0` | `ad097eac40dff8103b4a32ab6ca0862c98ce08e919f4e12fd1f24f972e7382c2` |

CStrings/load-command diffs are Apple's published `ipsw-diffs` output for
`iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/` (`KEXTS/`, `DYLIBS/`, `MACHOS/`).

Grades (same scale as the project's other fix-diff reports):

- **PROVEN** — both-side instruction-level receipt of the missing check and the fix.
- **CONFIRMED** — fixed-side guard + changed function, and old-side absence; CVE attribution
  by component/impact shape.
- **SHAPE** — a fix family is identified, the exact CVE/function assignment is not proven.
- **UNMAPPED** — no candidate; the checked surface is listed.

## 1. Scoreboard

| CVE | Component (advisory) | Advisory impact | Candidate fix site | Class | Grade |
|---|---|---|---|---|---|
| CVE-2026-132470 | Compression | app may disclose **kernel** memory (memory init) | in-kernel LZFSE decoder in `AppleFSCompressionTypeZlib`; `libcompression` `_DecodeLiteralBlockSwitch` + 5 siblings | real disclosure fix (length/width bound) | **CONFIRMED** (kext) / **PROVEN** (userspace fix) |
| CVE-2026-112411 | Compression | (second line) | none beyond the block-switch family | UNMAPPED | **UNMAPPED** |
| CVE-2026-113927 | IOHIDFamily | app may leak sensitive kernel state (redaction) | HID property allow-list rework + `IOHIDLibUserClient::vmethod_44` privilege gate | hardening (no redaction primitive found) | **SHAPE** |
| CVE-2026-132539 | CoreIO | malicious USB device → read kernel memory (OOB read) | `AppleUSBLightningAdapterBOS::_getCapabilityData` descriptor-length gates | real disclosure fix (bounds) | **CONFIRMED** (fix PROVEN; CVE by component) |
| CVE-2026-132557 | SMB | integer overflow → termination or read kernel memory | none in kernelcache / dyld cache | UNMAPPED | **UNMAPPED** |
| CVE-2026-132416 | Kernel | app may determine kernel memory layout | new `phystokv_reason` physical→kernel-virtual enforcement | hardening | **SHAPE** |
| CVE-2026-132418 | CoreMedia | OOB read → process memory disclosure | none attributable | UNMAPPED | **UNMAPPED** |
| CVE-2026-132530 | ImageIO | memory init → disclose process memory | none attributable (closest: PNG fcTL snapshot family) | UNMAPPED | **UNMAPPED** |
| CVE-2026-132513 | WebRTC | process memory disclosure | `H264SpsPpsTracker::CopyAndFixBitstream` SPS/PPS id bounds | real disclosure fix (bounds) | **PROVEN** (fix) / **CONFIRMED** (CVE by component) |

---

## 2. Compression — CVE-2026-132470 (kernel memory disclosure)

Two carriers changed in this window: the userspace `libcompression.dylib`
(`212.40.2.0.0 → 212.60.3.0.1`) and the kernel kext
`com.apple.AppleFSCompression.AppleFSCompressionTypeZlib` (version unchanged,
`182.40.4.0.0`; `__TEXT_EXEC.__text 0x8d88 → 0x8e58`). The kernel's own copy of the
compression library (`com.apple.kec.Compression`) has no entry in the published KEXTS diff.

### 2a. The kernel kext (the "kernel memory" side)

`ipsw-diffs` function list for the kext:

```
~ sub_fffffff008bccb44 -> sub_fffffff008be3cc4 : 5452 -> 5656
~ sub_fffffff008bce6b8 -> sub_fffffff008be5904 : 296 -> 300
```

The 5452-byte function is the in-kernel LZFSE/decmpfs decoder: it switches on the LZFSE
block magics (`0x31787661` "avx1", `0x32787662` "bvx2", `0x2d787662` "bvx-", `0x6e787662`
"bvxn", `0x24787662` "bvx$" as little-endian immediates). The second pair is a +4-byte size
delta only; no logic change was identified there in this pass.

The only structural addition is a width fix on the length that decides whether a
decompressed chunk is accepted. File bytes at the cited addresses:

27.2 @ `0xfffffff008bce040`:

```
0xfffffff008bce040  cmp  w8, #0x0             ; 1f010071
0xfffffff008bce044  ccmp w11, w10, #0x4, eq   ; 64014a7a
0xfffffff008bce048  mov  w8, #0xfffffffd     ; 48008012
0xfffffff008bce04c  cinc w0, w8, ne          ; 0005881a
```

27.3 @ `0xfffffff008be52bc`:

```
0xfffffff008be52bc  sub  x12, x14, x13       ; cc010dcb   produced length, 64-bit
0xfffffff008be52c0  cmp  x12, w1             ; 9f4121eb   <-- NEW: 64-bit vs zero-extended w1
0xfffffff008be52c4  ccmp x11, x10, #0x0, hs  ; 60214afa
0xfffffff008be52c8  ccmp x9, x8, #0x0, eq    ; 200148fa
0xfffffff008be52cc  mov  w8, #0xfffffffd     ; 48008012
0xfffffff008be52d0  csinv w0, w8, wzr, eq    ; 00019f5a
```

`cmp x12, w1` is the 64-bit compare whose second operand is the 32-bit `w1`, zero-extended.
27.2 has no such compare: it truncates the produced length to 32 bits before the test.
`w1` is the destination capacity by ABI (inferred, not proven); the instruction-level fact
(64-bit produced length vs zero-extended 32-bit bound, new in 27.3) is exact.

**How the leak reaches userspace (inferred):** the decmpfs read path decompresses a chunk of
a file the app opened; if an under-produced chunk is accepted, the kernel page-buffer tail is
left unwritten and `read()`/`mmap()` hands stale kernel heap to the app. The fix rejects the
short produce instead of accepting it.

### 2b. `libcompression.dylib` (the userspace twin fix)

Version `212.40.2.0.0 → 212.60.3.0.1`; `CStrings: + "BLOCK_SWITCH"`; `_lzfseDecode`
`5040 → 5364`; six block-switch entry points each `+12` bytes.

27.2 @ `0x2c8f6a1d4` (`_DecodeLiteralBlockSwitch`):

```
0x2c8f6a1d4  ldr w8, [x0, #0x11c]
0x2c8f6a1d8  cmp w8, #0x2
0x2c8f6a1dc  b.lo $+0x1fc        ; state < 2 jumps to the tail: w0 left undefined
```

27.3 @ `0x2cf6c6354`:

```
0x2cf6c6354  ldr w8, [x0, #0x11c]
0x2cf6c6358  cmp w8, #0x2
0x2cf6c635c  b.hs $+0xc         ; only state >= 2 continues
0x2cf6c6360  mov w0, #0xffffffef ; -17 explicit error
0x2cf6c6364  ret
```

Same +12 guard in `_DecodeDistanceBlockSwitch`, `_DecodeCommandBlockSwitch`,
`_SafeDecodeCommandBlockSwitch`, `_SafeDecodeLiteralBlockSwitch`,
`_SafeDecodeDistanceBlockSwitch`. The old path returned an undefined `w0` with the LZFSE
state uninitialized; the new path returns a defined error.

### 2c. CVE-2026-112411

UNMAPPED. Checked surface: the whole Compression surface above. Every `libcompression`
change belongs to the block-switch family, and the kext changed only in the one LZFSE
function. No second fix family exists in this window, so the line cannot be assigned
without guesswork.

---

## 3. IOHIDFamily — CVE-2026-113927 (app may leak sensitive kernel state)

Carrier: `com.apple.iokit.IOHIDFamily`, `2360.40.13.0.1 → 2360.60.6.0.0`.
CStrings delta (`943 → 944`):

```
+ "MaxEventSize"
+ "isApprovedCarPlayDevice"
- "isApprovedCarPlayDeviceHIDRMDeviceState"
```

12 function pairs changed (full list in the KEXTS diff). Two of them are security-shaped;
the rest is global-address churn from the kext's data-section move.

### 3a. Property table gains `MaxEventSize` / `QueueSize`

Pair `0xfffffff00a142938` (27.2) → `0xfffffff00a1805b8` (27.3), 412 → 448 bytes. It is
consistent with an `IOHIDInterface` start-time property-copy loop (caller:
`IOHIDInterface::start` @ `0xfffffff00a17fc60`, call site `0xfffffff00a180438`). The loop
walks a static `(key, value)` array and performs a vtable `+0xc8` call with `(object, key,
value)` for each entry, i.e. a property set/get per key.

| Key | 27.2 | 27.3 |
|---|---|---|
| `PhysicalDeviceUniqueID` | yes | yes |
| `Built-In` | yes | yes |
| `HIDSupportsPointerAcceleration` | yes | yes |
| `HIDSupportsScrollAcceleration` | yes | yes |
| `SupportsIOFastPath` | yes | yes |
| `IsSpatialBluetoothHID` | yes | yes |
| `UniformTypeIdentifiers` | yes | yes |
| `SupportsHIDInputTopology` | yes | yes |
| `MaxEventSize` | **no** | **yes** (`0xfffffff0079bf833`) |
| `QueueSize` | **no** | **yes** (`0xfffffff0079bdb6e`) |

(Keys resolved with `resolve_data` on the 27.3 image; 27.2 keys resolved at their
corresponding addresses.)

### 3b. `IOHIDLibUserClient::vmethod_44` gains a privilege gate

Pair `0xfffffff00a171d64` (27.2, 1016 B) → `0xfffffff00a1afa14` (27.3, 1104 B). This is the
userspace-facing client method that copies properties from a userspace dictionary into the
HID object.

27.2: after the property loop the function goes straight to the final dispatch:

```
v11 = vtable+0x160(v2, x1);
```

27.3 adds a gate before it (verbatim pseudocode):

```
if (__extract8_1_at0(x0->field_190) == 0) {
    sub_fffffff00a15c200(sub_fffffff00a14f320(0));
    ...
    return 0xe00002e2;              // kIOReturnNotPermitted
}
uint64_t v57 = sub_fffffff00a150e90(x0->field_d8);
...
v9 = vtable+0x160(v57, x1);
```

`+0x190` is a new byte in the 27.3 object layout (`field_190` does not exist in the 27.2
struct). It is initialized to 0 in `IOHIDLibUserClient::vmethod_171` @
`0xfffffff00a1566c8` (`x0[0x190] = 0;`). Which path sets it to 1 was not localized
(the store is not a `strb` to `x0+0x190` reachable in the function index; the gate's grantor
remains open).

### 3c. Property matcher becomes list-based with NULL checks

Pair `0xfffffff00a136b14` (27.2) → `0xfffffff00a174750` (27.3): the 27.3 signature adds
`(x1 = array, x2 = count)` and a new `x2 == 0` branch, and compares each property name with
a string matcher. Sibling pairs add NULL checks (`x3 == 0`, `x4 == 0`) and 64-bit index
arithmetic (`0xfffffff00a1290e4 → 0xfffffff00a166d34`, `0xfffffff00a144d28 → …`,
`0xfffffff00a175a10 → 0xfffffff00a1b372c`, `0xfffffff00a173b74 → 0xfffffff00a1b187c`).

**Assessment:** the fix family is a HID property allow-list/privilege rework. No
store-masking / zero-fill "redaction" primitive was isolated, so the CVE attribution is
SHAPE, not CONFIRMED. The mechanism that would match the advisory wording is: an app could
drive `IOHIDLibUserClient` to read/set HID properties (including queue-sizing properties
such as `MaxEventSize`) whose size is later used as a copy-out length; the 27.3 gate and
allow-list restrict that. This mechanism is **inferred**, not proven here.

---

## 4. CoreIO (USB) — CVE-2026-132539 (malicious USB device → read kernel memory)

"CoreIO" is an advisory component name, not a binary name; no `CoreIO` kext/dylib exists in
either build. The USB-stack fix with the matching OOB-read shape is in
`com.apple.driver.AppleUSBLightningAdapter` (`95.0.0.0.0 → 95.60.2.0.0`), function
`AppleUSBLightningAdapterBOS::_getCapabilityData(StandardUSB::BOSDescriptor const*)`
(508 → 504 bytes; the kext is stripped, the name comes from the `ipsw-diffs` function list).

27.2 @ `0xfffffff009b45dac`:

```
0xfffffff009b45dac  ldrb w9, [x19]      ; bLength
0xfffffff009b45db0  cmp  w9, #0x52
0xfffffff009b45db4  b.lo $+0x30         ; only < 0x52 is rejected; 0x37..0x51 falls through
0xfffffff009b45db8  mov  w8, #0x51
```

27.3 @ `0xfffffff009b82040`:

```
0xfffffff009b82040  ldrb w0, [x19]      ; bLength
0xfffffff009b82044  cmp  w0, #0x36
0xfffffff009b82048  b.ls $+0xcc         ; base length 0x37 now required
0xfffffff009b8204c  ldr  w8, [x19, #0x14]!
0xfffffff009b82050  tst  w8, #0x8
0xfffffff009b82054  mov  w9, #0x51      ; expected length, bit-3 dependent
0xfffffff009b82058  mov  w10, #0x37     ; expected base length
```

New refusal strings (CStrings diff):

```
+ "Invalid platform descriptor length! (bLength: %u, expectedDescriptorBaseLength: %u)"
+ "Invalid platform descriptor length for MikeyBus info! (bLength: %u, expectedDescriptorLength: %u)"
+ "capabilityData->supportedFields: 0x%04X"
```

The old code read capability fields after only a `>= 0x52` test; the new code enforces the
0x37 base and the 0x51 extended length before consuming them. CVE attribution is CONFIRMED
by component/impact (USB device descriptor, OOB read), not by Apple's internal mapping.

---

## 5. Kernel — CVE-2026-132416 (app may determine kernel memory layout)

Checked surface: the kernel CStrings diff (`20949 → 21095`) for layout-shaped words
(`layout`, `kaslr`, `slide`, `physmap`, `leak`, `%p`, `kva`, `phystokv`). The only
layout-adjacent new family is `phystokv_reason`:

```
+ "phystokv_reason_enforce"
+ "phystokv_reason: illegal phys->kv translation of pa=0x%llx (reasons=0x%b) @%s:%d"
+ "phystokv_reason: invalid reasons 0x%x (pa=0x%llx) @%s:%d"
```

zword receipts on `com.apple.kernel`:

| | 27.2 | 27.3 |
|---|---|---|
| `find_string "phystokv_reason"` | 0 hits | 3 hits, referenced from `0xfffffff00addaccc` and `0xfffffff00addce58` |
| `function_at 0xfffffff00addce58` | inside function `0xfffffff00addca6c` (+1004) | function **entry** (`pacibsp`) |

27.3 @ `0xfffffff00addce78`:

```
0xfffffff00addce78  adrp x8, ...
0xfffffff00addce7c  ldr  w22, [x8, #0xcb4]   ; reason mask / tunable
0xfffffff00addce80  sub  w8, w22, #0x5
0xfffffff00addce84  cmn  w8, #0x2
0xfffffff00addce88  b.hs $+0x164
```

The sequence is a reason-mask range test on the new enforcement path; the exact predicate
and the allowed mask values are not fully resolved here.

This is a hardening of the physical→kernel-virtual translation (rejects translations whose
reason mask is not an allowed value), which limits what a caller can learn about the physical
map. Class: hardening. Grade: SHAPE — it is the only layout-adjacent kernel change, but the
advisory's "app may determine kernel memory layout" is not tied to this function by any
receipt.

---

## 6. WebRTC — CVE-2026-132513 (process memory disclosure)

Carrier: `libwebrtc.dylib`, `625.2.8.10.6 → 626.1.17.10.7`, in
`H264SpsPpsTracker::CopyAndFixBitstream`:

- 27.2 @ `0x2be694964`
- 27.3 @ `0x2c505fa74`

New strings in 27.3 only:

```
+ "PPS or SPS id out of bounds: pps_id="
+ "Parsed SPS/PPS ID out of bounds."
+ "SPS id out of bounds: "
+ "Rewritten SPS NAL unit too large for STAP-A packet: "
```

`find_string "PPS or SPS id out of bounds"`: 0 occurrences in 27.2, 1 in 27.3.

27.3 pseudocode around the fix (`h264_sps_pps_tracker.cc:0x212`):

```
uint32_t *v26 = v1 + 2 /* 8 bytes */;   // pps_id
uint32_t v27 = *v26;
if (v27 > 0xff) {  log("PPS or SPS id out of bounds: pps_id=..., sps_id=..."); return 1; }
uint32_t v30 = v1[1];                   // sps_id
if (v30 >= 0x20) { log(same); return 1; }
```

27.2 has neither test before indexing the SPS/PPS maps. The ids come from the H.264
bitstream; with no bound, a crafted id indexes the tracker's `std::map` nodes past their
range and the read values are copied into the rewritten bitstream returned to the app →
process memory disclosure. Fix PROVEN; CVE CONFIRMED by component (WebRTC is the only
WebRTC line in the advisory) and impact shape.

---

## 7. Unmapped lines

### 7.1 SMB — CVE-2026-132557

Checked surface:

- Both kernel filesets (300 images each): **no** `smb*` kext in 27.2 or 27.3.
- Dyld cache (`ipsw dyld info --dylibs`): `SMBClientEngine 155.0.0.0.0` (both),
  `SMBClientProvider 249.0.0.0.0` (both), `SMBSearch 249.0.0.0.0` (both) — no version change.
- The `ipsw-diffs` window tree has no SMB-named file in `KEXTS/`, `DYLIBS/` or `MACHOS/`.

`smbd`/`smbclientd` are root-filesystem daemons outside the dyld cache and were not diffed
in this pass. Grade: **UNMAPPED** over the surface above.

### 7.2 CoreMedia — CVE-2026-132418

Checked surface: `CoreMedia` `3385.14.1.2.0 → 3395.8.1.1.1`, functions `14980 → 14993`,
CStrings `6060 → 6075`. The full CStrings delta is feature work:
`BidirectionalAudio` endpoint manager, loudness (`kFigEndPointPlaybackSessionKey_LoudnessInfo`,
`SupportsReceiverSideCALMLoudness`), `SMPTE_ST_2094_50Data` (renamed from
`SMPTE2094-50Data`), `tfac2ClientSetRate`. No new bounds/refusal string. The checked surface
here is the full CStrings/symbol delta plus the published load-command diff; a function-pair
pass over all 538 changed functions was not repeated in this session. Grade: **UNMAPPED**.

### 7.3 ImageIO — CVE-2026-132530

Checked surface: `ImageIO` `2851.1.8.0.0 → 2851.2.5.0.0`, functions `23242 → 23269`,
CStrings `18318 → 18358`. New strings are bounds/hardening-shaped, not init-shaped:

- `"*** ERROR: tag data [%zu + %u] extends past the end of the data [%zu]"` (bounds)
- `"*** bad ATX 'ASTC' data: %llu bytes at %llu, expected %llu bytes"` (size)
- `"*** Can't access image data [%llu/%llu] (%dx%d)\n"` (widened from `%ld` to 64-bit)
- the ASR parser allow-list (`IIOAsrAllowsParser`, `asr_check_parser`, per-parser
  `com.apple.imageio.*` identifiers, audit-token check)
- the PNG `GlobalPNGInfo::fcTL*` snapshot/resize family (new vector of `fcTL_CHUNK`)
- `_APP13` `(byte*, size_t)` constructor and `_JPEGFile::preserveAIMarkerBox`
- `OFDContainer::adoptNestedContainer`

No init-shaped string appears, and the changed-function call sets were not exhaustively
scanned for added `memset`/`bzero`/`calloc` in this pass. The closest state-management
candidate is the PNG fcTL snapshot/re-validate family (stale frame-control data while a
frame is resized), but that assignment is not proven. Grade: **UNMAPPED** with these
candidates.

---

## 8. What this does and does not prove

- Proves (instruction-level): the `libcompression` block-switch guard and the kext LZFSE
  64-bit-vs-32-bit compare; the WebRTC SPS/PPS id bounds; the Lightning-adapter descriptor
  length gates.
- Proves (function-level): the IOHIDFamily property allow-list/gate rework and the new
  `phystokv_reason` enforcement.
- Does not prove: a one-to-one CVE assignment for any line (Apple does not publish which
  function belongs to which CVE line). Every assignment above carries its grade and its
  falsifier: the next step is to trip the missing check on 27.2 and observe the 27.3 refusal.
- Does not cover: SMB daemons outside the dyld cache, exhaustive function-pair diffs of
  CoreMedia/ImageIO, or the WebKit-scoped lines excluded by campaign policy.
