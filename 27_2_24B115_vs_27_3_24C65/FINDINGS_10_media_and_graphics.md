# FINDINGS - media and graphics

Group source: `10_media_and_graphics`. One file per category; each section below is one agent report.


---

## MEDIA_GRAPHICS.md

# MEDIA AND GRAPHICS — iOS 27.2 → 27.3 CVE localization (iPhone17,5, 24B115 → 24C65)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> For authorized security research and coordinated disclosure only, on hardware the owner owns.
> Every claim cites a checkable artifact: function name, vmaddr in BOTH builds, instruction-level
> both-side excerpts. Nothing here is a weapon; no PoC is committed.

Advisory: [Apple security content of iOS 27.3 / 27.2 → 27.3 line set](https://support.apple.com/en-us/150141).
The diff principle: **every check Apple ADDED between two builds marks a bug that was LIVE in the
older one.** This file is the fix-site map for the media/graphics CVE lines, produced by sweeping
both builds for changed functions and reading the new guard.

## Inputs

- Both iPhone17,5 builds: 27.2 RC (24B115) and 27.3 (24C65).
- Userspace: dyld shared caches (`24B115__iPhone17,5/`, `273_dsc/24C65__iPhone17,5/`) →
  `ipsw dyld extract <dsc> <path> -o out/`.
- Kernel: `kernelcache.release.v59.decompressed` (27.2) and
  `kernelcache.release.iPhone17,5` (27.3) → `ipsw kernel extract <kc> <kext> -o kexts/`.
- ipsw-diffs CString deltas for this exact pair (`Ping-2o/ipsw-diffs`,
  `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5`) used as the *index* of which images
  changed; all receipts below were re-derived locally from the binaries.
- Tooling: `zword` 0.2.2 (function index / sweep / find-string), `ipsw` (extract + disass).

Method per CVE: locate the image in both builds → full function-size census (sweep both, pair by
symbol) → the changed functions → instruction diff of each → the new check and its refusal.

## The board

| Component | CVE lines | Candidate fix site | Grade |
|---|---|---|---|
| Compression (usr/lib/libcompression + AppleFSCompressionTypeZlib kext) | CVE-2026-132470, CVE-2026-112411 | LZFSE block-switch state guard (6 sites) + caller contract; kext LZFSE 64-bit produced-length vs 32-bit dst bound | **PROVEN** (userspace) / **CONFIRMED** (kext) |
| ColorSync | CVE-2026-132459 | `_AppleCMMInitializeLinkProfile` 64-bit size load + 0x20000000 cap; `CMMProcessBitmap` color-space type gates; tag-array multiply overflow checks | **PROVEN** |
| CoreGraphics | CVE-2026-114001 | `_CGImageCreateCopyByApplyingSoftMask` `umulh` w*h overflow gate → new "Invalid image/mask size" | **CONFIRMED** |
| CoreGraphics | CVE-2026-145398 | `_CGPDFShadingType6Init` shading-function range-dimension validation (CG-SEC-185803178) | **CONFIRMED** (shape) |
| Compute Graph | CVE-2026-132483 | new `ComputeGraph.RawBufferOffsetError` type + "Cannot access byte offset %llu in a buffer of %llu" | **SHAPE** |
| CoreMedia | CVE-2026-132418, CVE-2026-132531 | no security-shaped function change localized (feature churn) | **UNMAPPED** |
| CoreMedia Playback (MediaToolbox) | CVE-2026-132531 | no security-shaped function change localized | **UNMAPPED** |
| CoreAudio | CVE-2026-132438 | new vector-index bounds checks in `HALS_IOEngine2::_WriteToStream_Mixable` / `_Store` | **SHAPE** (strong) |
| CoreAudio | CVE-2026-113920, CVE-2026-132423 | not localized | **UNMAPPED** |

---

## 1. Compression — CVE-2026-132470 (kernel memory disclosure) / CVE-2026-112411

Two images carry the fix family: userspace `libcompression.dylib` and the kernel kext
`com.apple.AppleFSCompression.AppleFSCompressionTypeZlib`. The kernel's own copy of the
compression library (`com.apple.kec.Compression`) is **unchanged** (151 differing bytes in
`__TEXT_EXEC`, all branch/immediate relocations — instruction mnemonics identical), so the
kernel-side carrier is the AppleFSCompression kext.

Version receipt (`ipsw-diffs`): `libcompression.dylib 212.40.2 → 212.60.3.0.1`;
`AppleFSCompressionTypeZlib` stays `182.40.4.0.0` with `__TEXT_EXEC.__text 0x8d88 → 0x8e58`.

### 1a. libcompression.dylib — the LZFSE block-switch state guard

Six block-switch entry points each grew exactly +12 bytes (3 instructions) and all carry the
same guard. `_DecodeLiteralBlockSwitch`:

27.2 @ `0x2c8f6a1d4` (520 bytes):
```
0x2c8f6a1d4: ldr  w8, [x0, #0x11c]        ; block-switch state
0x2c8f6a1d8: cmp  w8, #0x2
0x2c8f6a1dc: b.lo loc_2c8f6a3d8           ; state < 2 -> jump to the function's final `ret`
   ... normal initialisation ...
0x2c8f6a3d8: ret                          ; w0 = whatever was left there (UNDEFINED)
```
27.3 @ `0x2cf6c6354` (532 bytes):
```
0x2cf6c6354: ldr  w8, [x0, #0x11c]
0x2cf6c6358: cmp  w8, #0x2
0x2cf6c635c: b.hs loc_2cf6c6368           ; state >= 2 -> normal initialisation
0x2cf6c6360: mov  w0, #0xffffffef         ; -17 : explicit error
0x2cf6c6364: ret
```
The vulnerable path skipped the block initialisation and returned an **uninitialised** `w0`
(and left the LZFSE state fields uninitialised). Same +12 delta and same guard in:

| function | 27.2 vmaddr | 27.3 vmaddr |
|---|---|---|
| `_DecodeLiteralBlockSwitch` | 0x2c8f6a1d4 | 0x2cf6c6354 |
| `_DecodeDistanceBlockSwitch` | 0x2c8f6a3dc | 0x2cf6c6568 |
| `_DecodeCommandBlockSwitch` | 0x2c8f6a5b0 | 0x2cf6c6748 |
| `_SafeDecodeCommandBlockSwitch` | 0x2c8f8b6d8 | 0x2cf6e7870 |
| `_SafeDecodeLiteralBlockSwitch` | 0x2c8f8b9f8 | 0x2cf6e7b9c |
| `_SafeDecodeDistanceBlockSwitch` | 0x2c8f8bd68 | 0x2cf6e7f18 |

**The caller contract also changed** (`_SafeProcessCommands` calls its block-switch helper):
27.2 @ `0x2c8f63e68`:
```
bl   _SafeDecodeCommandBlockSwitch
cbnz w0, loc_2c8f63e58        ; ANY non-zero (including the undefined value) -> keep going
b    loc_2c8f647fc
```
27.3 @ `0x2cf6bfff8`:
```
bl   _SafeDecodeCommandBlockSwitch
cmp  w0, #0x1
b.eq loc_2cf6bffe8           ; only a defined success (1) loops
b    loc_2cf6c0978
```
`_lzfseDecode` grew +324 bytes (`0x2c8f5ba1c` → `0x2cf6b7a1c`) consistently with propagating the
new status, and the new `"BLOCK_SWITCH"` CString appears only in 27.3.

**Why this is the "memory initialization" line:** the guard's whole point is that the state was
*not initialized* (`state < 2`) when the switch ran; the old code returned an undefined value and
the caller acted on it, so the decoder continued with uninitialized table/pointer state and could
emit uninitialized bytes into the output buffer. In the kernel that buffer is kernel heap handed
back to the reading app.

### 1b. AppleFSCompressionTypeZlib kext (kernel side) — CONFIRMED

One function changed: 27.2 @ `0xfffffff008bccb44` (5452 bytes) → 27.3 @ `0xfffffff008be3cc4`
(5656 bytes); the second changed function (+4) is alignment padding only. It is the in-kernel
LZFSE decoder (compares the `"avx1"/"avx2"/"bvx2"/"bvxn"` frame/block magics).

The only structural addition in the whole function is one comparison of a 64-bit produced length
against a **zero-extended 32-bit** bound:

27.2 @ `0xfffffff008bce040`:
```
0xfffffff008bce040: cmp  w8, #0
0xfffffff008bce044: ccmp w11, w10, #0x4, eq
0xfffffff008bce048: mov  w8, #0xfffffffd
0xfffffff008bce04c: cinc w0, w8, ne
```
27.3 @ `0xfffffff008be52bc`:
```
0xfffffff008be52bc: sub  x12, x14, x13       ; produced length, 64-bit
0xfffffff008be52c0: cmp  x12, w1, uxtw      ; vs 32-bit bound, zero-extended  <- NEW
0xfffffff008be52c4: ccmp x11, x10, #0, cs
0xfffffff008be52c8: ccmp x9, x8, #0, eq
0xfffffff008be52cc: mov  w8, #0xfffffffd
0xfffffff008be52d0: csinv w0, w8, wzr, eq
```
`uxtw` appears exactly once in the whole 27.3 function and **zero times** in 27.2. The 27.3 code
also no longer truncates the length to 32 bits before testing it. This is a width/bounds fix on
the length that decides whether the decompression is accepted — the decmpfs read path is where an
accepted-but-underfilled buffer would hand stale kernel heap to the app.

**Caveat (honest):** the field semantics (`w1` = destination capacity) are inferred from the ABI
and the surrounding ccmp chain, not proven. The instruction-level fact (64-bit vs zero-extended
32-bit compare, new in 27.3) is exact.

### 1c. CVE-2026-112411 (Tucker Willenborg) — UNMAPPED

No second Compression fix family was found: `libcompression` has no other security-shaped change
beyond the block-switch set (the `_rav_encode_buffer` +24, `_lz4raw_decode_buffer` +4,
`_lzma_decode_scratch_size` −36 deltas are code-motion/size changes with no new guard), and the
kext differs only in the one function above. `com.apple.kec.Compression` is unchanged.

---

## 2. ColorSync — CVE-2026-132459 (OOB write, bounds checking) : PROVEN

Three functions changed (`ColorSync 3929.1.5 → 3929.2.3`):

| function | 27.2 | 27.3 | delta |
|---|---|---|---|
| `_AppleCMMInitializeLinkProfile` | 0x19ed1d5c8 | 0x19f0cc5e0 | +28 |
| `CMMProcessBitmap(CMMConversionParams*)` | 0x19ed1c120 | 0x19f0cb120 | +24 |
| `sub_19ed3d8e0` (alloc helper) | 0x19ed3d8e0 | 0x19f0ec914 | +36 |

### 2a. `_AppleCMMInitializeLinkProfile` — 32-bit size truncation removed + a 512 MB cap

27.2 @ `0x19ed1dedc` (the size is written by a virtual call `blraa` into `[sp,#0x30]`):
```
0x19ed1dedc: ldr  w8, [sp, #0x30]     ; 32-bit load of a 64-bit size
0x19ed1dee0: cmp  w21, w8
0x19ed1dee4: csel w21, w21, w8, hi    ; running max, truncated
```
27.3 @ `0x19f0ccf38`:
```
0x19f0ccf38: ldr  x8, [sp, #0x30]     ; 64-bit load
0x19f0ccf3c: cmp  x8, x22             ; x22 = 0x20000000
0x19f0ccf40: b.hi loc_19f0cd11c       ; > 512 MB -> error path
0x19f0ccf44: cmp  w21, w8
0x19f0ccf48: csel w21, w21, w8, hi
```
The tag-data size is attacker-controlled (ICC profile tag table). Truncated to 32 bits, a size
with a non-zero high half could round up small and be allocated small, then filled with the full
tag data → OOB write. 27.3 refuses anything above 0x20000000 and keeps the full 64-bit value.

### 2b. `CMMProcessBitmap` — color-space type gates

27.2 @ `0x19ed1c394`:
```
0x19ed1c394: cmp x23, #0xf
0x19ed1c398: b.hi loc_19ed1c86c
0x19ed1c39c: mov w24, #0x6220 ; ' b'
0x19ed1c3a0: movk w24, #0x4c61       ; "Lab " comparison begins immediately
```
27.3 @ `0x19f0cb394`:
```
0x19f0cb394: cmp x23, #0xf
0x19f0cb398: b.hi loc_19f0cb884
0x19f0cb39c: ldr w9, [x19, #0x18c]   ; NEW
0x19f0cb3a0: cmp w9, #0x7            ; NEW
0x19f0cb3a4: b.ne loc_19f0cb884      ; NEW : reject
```
and a second identical gate on `[x, #0xd0]` at `0x19f0cb64c` (`ldr/cmp #7/b.ne`). The bitmap's
declared color-space model must now be 7 before the converting code runs.

### 2c. tag-array size computation — checked multiply

27.2 @ `0x19ed3d954`:
```
mov  w8, #0x38
mov  x9, #0x20
madd x8, x8, x9, x10        ; count*0x38 + 0x20, no overflow check
```
27.3 @ `0x19f0ec974`:
```
mov   w8, #0x38
umulh x9, x8, x9           ; high half of the multiply
cmp   xzr, x9
cset  w10, ne             ; overflow?
...
adds  x8, x8, #0x20
cset  w11, cs             ; carry?
tbnz  w11, #0, ...
```
Checked 64-bit multiply/add with overflow rejection before the allocation.

---

## 3. CoreGraphics — CVE-2026-114001 (integer overflow, input validation) : CONFIRMED

`CoreGraphics 2050.1.6 → 2050.2.3`. New-in-27.3 CStrings include
`"Invalid image size"`, `"Invalid mask size"` and
`"CG-SEC-185803178: invalid function for type 6/7 shading (range dimension does not match color space)."`
(all absent in 27.2).

### 3a. `_CGImageCreateCopyByApplyingSoftMask` (0x183d27110 → 0x183d61b98)

27.2 goes straight to work after the prologue. 27.3 @ `0x183d61c14` inserts:
```
0x183d61c14: ldr   x8, [x8, #0x48]   ; image dimension
0x183d61c18: ldr   x9, [x9, #0x30]   ; other dimension
0x183d61c1c: umulh x10, x8, x9       ; high half of w*h
0x183d61c20: cbz   x10, ...          ; no overflow -> continue
                 adrp/add ... "Invalid image size"
                 adrp/add ... "Invalid mask size"
0x183d61c50: bl    _CGLog
0x183d61c54: mov   x0, #0               ; -> NULL
```
A `w*h` that overflows 64 bits is rejected before any size is computed from it. This is the
"integer overflow" line: undersized allocation then OOB access when the mask is applied.

### 3b. `_CGPDFShadingType6Init` (0x183f7df14 → 0x183fb8744)

27.3 adds, where 27.2 fell through:
```
0x183fb8994: mov  x8, #0
0x183fb8998: cmp  x8, #0x4
0x183fb899c: b.hi ...                ; range dimension cap
0x183fb89a0: cmp  x8, x9
0x183fb89a4: b.ne ...                ; range dim must equal colour-space components
0x183fb89a8: cbz  x8, ...
```
with the refusal being the new `CG-SEC-185803178` string. Input validation on a PDF shading function.

**Assignment caveat:** Apple lists both CoreGraphics lines with generic descriptions. The
overflow gate (3a) matches "integer overflow" → 114001; the shading validation (3b) matches
"input validation" (also 114001's text) but could equally be 145398. `_CGImageCreateCopyByApplyingSoftMask`
is also the natural home of an OOB **read** disclosure (145398). The two assignments are
therefore interchangeable between the two lines; both fixes are real and receipted.

---

## 4. Compute Graph — CVE-2026-132483 (OOB write, input validation) : SHAPE

`ComputeGraph 30.40.1 → 30.60.1`. 2688-of-N indexed functions compared; 40 changed, almost all
Swift `ArrayBuffer`/`ContiguousArrayBuffer` generic instantiations (+16 … +36) = compiler churn.
The security-relevant evidence:

- A **new error type** exists only in 27.3: `ComputeGraph.RawBufferOffsetError`, whose
  `description` getter @ `0x250d5343c` forms the strings `"Cannot access byte offset "` and
  `" in a buffer of "` (both absent from the 27.2 binary). That is a bounds-check error with
  offset and buffer size in the message.
- `ParameterValuesCoder.encode(to:configuration:)` @ `0x24bc67e48` shrank 3544 → 1220 bytes
  (logic moved to a shared helper), and one new function
  `groupOutputPort(stage:index:)` (492 bytes) appeared.

The throw sites of `RawBufferOffsetError` were not localized: searching for the error metadata
constant @ `0x26d99ed60` returned no code hit within the time budget (`search-const` partial), so
the exact checked accessor is not pinned. Grade SHAPE: the error type and its bounds message prove
a new bounds check landed in 27.3, but the function receiving it is not receipted here.

---

## 5. CoreMedia / CoreMedia Playback (MediaToolbox) — CVE-2026-132418, CVE-2026-132531 : UNMAPPED

`CoreMedia 3385.14.1.2 → 3395.8.1.1.1`, `MediaToolbox` same train. Full census of CoreMedia
(14973 → 14986 functions): only 9 functions changed size and every one is feature work:

| function | 27.2 | 27.3 | delta |
|---|---|---|---|
| `_FigEndpointManagerRemoteXPC_CreateEndpoint` | 0x18effdd7c | — | +144 |
| `_FigEndpointManagerRemoteXPC_DestroyEndpoint` | 0x18effde64 | — | +128 |
| `_FigEndpointManagerGetSupportedFeatures` | 0x18f09fe60 | — | +32 |
| `_parseCameraSystemLensIntrinsicMatrixAtom` | 0x18f029244 | — | +8 |
| `_FigThreadCopyProperty.cold.1` | 0x18f0334b0 | — | +92 |
| (4 others) | | | −4 … −8 |

The new functions are all `BidirectionalAudio` / `CelestialIsResourceConstrainedAudioAccessory` /
XPC-endpoint API. The only media parser touched, `_parseCameraSystemLensIntrinsicMatrixAtom`
(+8 = two `stur q` register spills, no new comparison), has no added bound. The CoreMedia
CStrings additions (`"SMPTE_ST_2094_50Data"`, `"loudnessInfo"`, `"prefersAudioVideoVariants"`,
`"B238"`, …) are format/feature keys; MediaToolbox's are `FigBufferedAirPlay*` / `RemakerServer`
log lines.

**Checked surface:** CoreMedia (all 14973 functions size-paired), MediaToolbox (symbol/CString
delta only — no per-function census run), CoreMediaIO (not swept). No security-shaped change was
found to hang either CVE on; both remain UNMAPPED rather than guessed.

---

## 6. CoreAudio — CVE-2026-132438 (OOB read) : SHAPE (strong); CVE-2026-113920, CVE-2026-132423 : UNMAPPED

`CoreAudio 482.208 → 482.303`. Full census (19134 → 19135 functions): 25 changed, dominated by
AHAL_DSP / ADS / HAL feature churn. The one security-shaped family is a **new vector-index bounds
check** in the IO write path:

`HALS_IOEngine2::_WriteToStream_Mixable(...)` (0x22be3fd5c → 0x22f51c1d4, +64), 27.3 @ `0x22f51c3e8`:
```
ldp  x8, x9, [x?, #0x70]     ; vector begin/end
sub  x9, x9, x8
asr  x9, x9, #4             ; / 16
mul  x9, x9, x10
cmp  x9, x11
b.ls ...                    ; index < count -> ok
add  x9, x9, x9, lsl #4
ldrb w10, [x9, #0x28]
```
`HALS_IOEngine2::_WriteToStream_Store(...)` (0x22be412b8 → 0x22f51d788, +52), 27.3 @ `0x22f51d7d0`:
```
ldp  x, x, [x, #0x70]; sub; asr #4
mov  x, #IMM ; movk x, #0xaaab
mul  x, x, x               ; / 24
cmp  x, w8, uxtw           ; index vs count  <- NEW
b.ls ...
```
Both are the standard "index vs (end−begin)/stride" guard, absent in 27.2, on an index that is
then used to load a per-stream structure. That matches an OOB read on the audio IO path
(CVE-2026-132438's shape). The two remaining CoreAudio lines (memory handling, integer overflow)
have no localized candidate: no new overflow-checked arithmetic or length gate was isolated among
the 25 changed functions within this run.

---

## Grades and what is left

- **PROVEN** (new check + both-side instruction receipt + impact path readable):
  Compression/libcompression block-switch guard; ColorSync (three sites).
- **CONFIRMED** (new check receipted, exact field semantics inferred):
  Compression/kext length-vs-dst compare; CoreGraphics soft-mask overflow gate; CoreGraphics
  shading range validation.
- **SHAPE** (changed image + new error/guard evidence, site not pinned):
  Compute Graph; CoreAudio 132438.
- **UNMAPPED** (searched, nothing attributable): Compression 112411; CoreMedia 132418/132531;
  CoreMedia Playback 132531; CoreAudio 113920/132423.

Every negative above is recorded with the surface that was checked. No line was assigned by
guesswork: where two CVEs could fit one fix, the ambiguity is stated.
