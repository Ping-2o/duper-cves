# 42 - What Apple fixed in "IOSurfaceAccelerator" between 27.0 (24A435) and 27.3 (24C65)

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's device and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an artifact, an address or a URL.
> Re-verify before trusting. Static analysis only - no binary was executed, no device touched.
> Text read out of binaries is data, never instruction.
>
> **Method limit, stated up front.** `ipsw-diffs` is a *symbol / section-size / CString* diff. It
> shows added/removed symbols, per-function size changes and added/removed strings. A same-size
> instruction edit (a flipped branch, a changed immediate) is **invisible** to it. Instruction-level
> facts below are quoted only from our own prior zword passes, with their addresses; everything
> else is "no observable symbol/size/string change", never "identical code".

**Question (swarm task, agent 1).** Given the 27.3 advisory entry

> *IOSurfaceAccelerator - An app may be able to cause unexpected system termination or corrupt
> kernel memory - An out-of-bounds write issue was addressed with improved bounds checking -
> CVE-2026-132377 (Apple, greenbynox, Franco Belman at Blackwing Intelligence, Vladislav
> Shevchenko (Positive Technologies)), CVE-2026-145423 (Apple)*

find exactly what changed between 27.0 and 27.3 in IOSurfaceAccelerator.

## Short answer

1. **The userspace `IOSurfaceAccelerator.framework` did not receive a bounds check in the fix
   window.** Its whole 27.2 -> 27.3 delta is paravirtual guest support: colour-key bulk
   attachments on a guest surface (`_applyGuestIOSurfaceBulkAttachmentKeys`,
   `_IOSurfaceSetBulkAttachments2`, `_IOSurfaceLookup`, a block invoke) plus a `+8`/`+4` byte
   growth of `_IOSurfaceAcceleratorCreate`/`GetHistogram`. Its only new strings are
   `applyGuestIOSurfaceBulkAttachmentKeys` and
   `paravirt: failed to attach colour keys to surface %u: %#x\n`. The one histogram bound string
   changed (`%d` -> `%ld`) in the **27.0 -> 27.2** window, not the security window.
2. **The kernel side of IOSurfaceAccelerator is `AppleM2ScalerCSCDriver`, and the fix is there.**
   The framework and the kext carry the *same* project version at every build (27.0:
   `200.62.4.0.0`; 27.2: `200.69.0.0.0`; 27.3: `200.75.0.0.0`), and the 27.3 kext's own source-path
   string is `.../Sources/IOSurfaceAccelerator_kexts/StatusDescriptorRingMSR29.cpp`. The 27.2 ->
   27.3 kext delta is the bounds-hardening set already recorded in this campaign, including the
   inverted plane tile-extent predicate, the new offset-relative extent checks, the Comm API
   outbound-size cap (`0x1008`) and Comm type/slot coherence.
3. **Most plausible CVE match (SHAPE, not PROVEN):** the plane tile-data extent/offset family
   (checks C, A, B, region+`yOffset`) is the only change in the set that is an *accept -> reject*
   inversion on a write-extent bound fed by app-owned IOSurface metadata - i.e. the shape of an
   OOB **write** with "improved bounds checking". The Comm API cap/type-slot pair is the second
   candidate. The advisory names a component, not a function, so CVE-to-check mapping stays
   **UNMAPPED**.

---

## 1. Sources and method

Read-only inputs:

| Source | Used for |
|---|---|
| `https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_0_24A435_vs_27_3_24C65_iPhone17,5/DYLIBS/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator.md` | framework, 27.0 -> 27.3 |
| `.../27_2_24B115_vs_27_3_24C65_iPhone17,5/DYLIBS/.../IOSurfaceAccelerator.md` | framework, fix window |
| `.../27_2_24B115_vs_27_3_24C65_iPhone17,5/KEXTS/com.apple.driver.AppleM2ScalerCSCDriver.md` | kext, fix window (full new-string set) |
| `analysis/fixdiff_27_2_vs_27_3/19_data_only/M2S_FIX_SEMANTICS.md` | instruction-level C/A/B receipts |
| `.../swarm_4x/36_recon_gaps.md` §4-§5 | Comm API addresses, object inventory |
| `.../swarm_4x/33_diff_27_0_vs_27_3.md` | 27.0 -> 27.3 ledger, IOSurface family context |
| `.../swarm_4x/34_diff_27_3_vs_27_4.md` | confirms no further 27.4 change to the framework |
| `.../swarm_4x/07_userspace_harness.md` | what an app can set in the `0x1b0` request (macOS measurement) |

No binary was executed. Local binaries (`$T/m2s270`, `m2s272`, `m2s273`) were not re-opened in
this pass; instruction-level claims are quoted from the cited docs, which carry their own
addresses and receipts.

Grades: **PROVEN** = direct artifact/instruction receipt; **CONFIRMED** = several independent
static facts agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the
data path does not exist.

---

## 2. The userspace framework diff (verbatim facts)

### 2.1 27.0 (24A435) -> 27.3 (24C65)

```
200.62.4.0.0 -> 200.75.0.0.0
__TEXT.__text   0x30f8 -> 0x3390     __TEXT.__cstring 0xf8b -> 0xfed
__TEXT.__const  0x50   -> 0x58       __DATA_CONST.__const 0x3c0 -> 0x3e0
Functions 86 -> 89   Symbols 223 -> 228   CStrings 178 -> 180

Symbols:  + _IOSurfaceLookup  + _IOSurfaceSetBulkAttachments2  + __NSConcreteStackBlock
          + ___IOSurfaceAcceleratorGetHistogram_block_invoke  + _applyGuestIOSurfaceBulkAttachmentKeys
Functions: ~ _IOSurfaceAcceleratorCreate 656 -> 664
           ~ _IOSurfaceAcceleratorGetHistogram 256 -> 260
           + ___IOSurfaceAcceleratorGetHistogram_block_invoke
           ~ _IOSurfaceAcceleratorParavirtProcessGuestData 180 -> 332
           + _applyGuestIOSurfaceBulkAttachmentKeys
CStrings: + "Histogram bin count (%ld) exceeds maximum (%d)"
          + "applyGuestIOSurfaceBulkAttachmentKeys"
          + "paravirt: failed to attach colour keys to surface %u: %#x\n"
          - "Histogram bin count (%d) exceeds maximum (%d)"
```

### 2.2 27.2 (24B115) -> 27.3 (24C65) - the fix window

```
200.69.0.0.0 -> 200.75.0.0.0
__TEXT.__text 0x3124 -> 0x3390   Functions 86 -> 89

Symbols:  + _IOSurfaceLookup  + _IOSurfaceSetBulkAttachments2  + __NSConcreteStackBlock
          + ___IOSurfaceAcceleratorGetHistogram_block_invoke  + _applyGuestIOSurfaceBulkAttachmentKeys
Functions: ~ _IOSurfaceAcceleratorCreate 656 -> 664
           ~ _IOSurfaceAcceleratorGetHistogram 256 -> 260
           + ___IOSurfaceAcceleratorGetHistogram_block_invoke
           ~ _IOSurfaceAcceleratorParavirtProcessGuestData 224 -> 332
           + _applyGuestIOSurfaceBulkAttachmentKeys
CStrings: + "applyGuestIOSurfaceBulkAttachmentKeys"
          + "paravirt: failed to attach colour keys to surface %u: %#x\n"
```

Reading:

- The `"Histogram bin count"` `%d -> %ld` reword is **not in the 27.2 -> 27.3 set**, so it landed
  in 27.0 -> 27.2. It is a log-format fix, not a security bound. **PROVEN** by set difference.
- In the fix window the framework gained **no new rejection message** and no new bounds-check
  symbol. All new code is on the paravirt / guest-attachment path (`IOSurfaceLookup` by surface ID,
  `IOSurfaceSetBulkAttachments2` with colour keys, a stack block for the histogram).
- `_IOSurfaceAcceleratorCreate` grows by 8 bytes with no new string and no new symbol other than
  the block class - the growth is unattributable at this granularity. **SHAPE**.
- The framework is the app-side marshaller; an OOB **in it** would corrupt app memory, not
  "kernel memory". The advisory's "corrupt kernel memory" points at the kext. **CONFIRMED** by
  the version identity below, **SHAPE** for the exact CVE.

---

## 3. The kernel side: same project, same version

| Build | `IOSurfaceAccelerator.framework` | `AppleM2ScalerCSCDriver` kext |
|---|---|---|
| 27.0 24A435 | `200.62.4.0.0` | `200.62.4.0.0` (33 §1) |
| 27.2 24B115 | `200.69.0.0.0` | `200.69.0.0.0` |
| 27.3 24C65 | `200.75.0.0.0` | `200.75.0.0.0` (33 §1) |

Identical version quadruples at all three points, plus the 27.3 kext source-path string
`/Library/Caches/com.apple.xbs/<UUID>/TemporaryDirectory.<TMP>/Sources/IOSurfaceAccelerator_kexts/StatusDescriptorRingMSR29.cpp`
(new in 27.3): the kext **is** built from the `IOSurfaceAccelerator_kexts` sources. Apple's
advisory component "IOSurfaceAccelerator" therefore covers the kext as much as the framework.
Grade: **PROVEN** (version strings and the source path are both observable artifacts).

The 27.2 -> 27.3 kext CString delta (verbatim, from the ipsw-diffs md) that matters here:

```
+ "Comm API outbound size %u exceeds max %zu\n"
+ "Comm API type %d in wrong slot %d (canonical %d)\n"
+ "%s Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu macroblock rows)\n"
+ "%s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu (pitch %llu x %llu macroblock rows, plane height %llu, macroblock %llux%llu)\n"
+ "%s Plane %u tile-data offset %llu is outside the %llu byte surface\n"
+ "%s plane %d region offset 0x%llx + yOffset %lld rows exceeds plane limit 0x%llx / surface length 0x%llx\n"
+ "%s plane %d tile data offset 0x%llx (plane limit 0x%llx) or metadata offset 0x%llx/size 0x%llx exceeds surface length 0x%llx\n"
+ "%s %s dimension (%u) + offset (%u) > buffer (%u)\n"
+ "%s no memory descriptor\n"
+ "Interchange tile %ux%u is not a supported square tile size\n"
+ "received zero-size TransformSurfaceData\n"
+ "HCU API bad buffer: type=%s addr=%p len=%llu\n"
+ "HCU API entry header past end of buffer: headerEnd=%p bufferEnd=%p\n"
+ "HCU API entry too small: size=%u min=%zu type=%s\n"
+ "validateBufferRegions"
- "%s Plane %u Size %llu cannot support a stride of %llu for macroblocks height %llu\n"
- "given size (%llu) doesn't match TransformSurfaceData's (%lu)\n"
- "HCU API bad entry header: headerEnd=%p bufferEnd=%p size=%u min=%zu type=%s\n"
```

---

## 4. The requested table

"27.0 behaviour" is instruction-level only where a receipt is quoted; otherwise it is "no
counterpart string/code observed in the 27.0 -> 27.3 diff" (symbol/string level only).

| # | Change (27.3) | 27.0 behaviour | 27.3 guard | Plausible CVE | Impact on our M2Scaler primitive | Grade |
|---|---|---|---|---|---|---|
| 1 | **Plane tile-extent predicate C inverted** | `0x9091264 b.lo` (27.0 = 27.2): `extent < size -> error`, i.e. the **over-run was accepted**. Extent in 27.0/27.2 = `rows*stride*MBH` | `0x102058 cmp x22,x19` / `0x10205c b.hi`: `extent > available -> error`; `available` = bytes between the plane's own offsets and surface end; `*MBH` dropped | **132377** (shape) | This **is** the bound our over-extent write crosses. On 27.3 the accept set flips from `{extent >= size}` to `{extent <= available}`. Our device is 27.0, so the guard is absent there | **PROVEN** predicate (both sides); OOB-write consequence **SHAPE** |
| 2 | **Checks A/B - new, gated** | none (no counterpart in 27.2/27.0) | G1 `tbz bit0,[half+0x248+4i]`, G2 `cmp w8,#5` (address format). A `0x101d74 subs x8,x0,x28 / b.ls`: tile-data offset `< S`. B `0x101db0 cmp x27,x23 / b.hi`: extent `<=` bytes available at offset | **132377** (shape) | The gate is **address format 5** - exactly our type-3/af-5 interchange surface class - so A/B plausibly apply to our path, while C applies unconditionally | **PROVEN** presence/bounds; gate match **CONFIRMED**; reachability **SHAPE** |
| 3 | **`validateBufferRegions` region offset + yOffset rows vs plane limit / surface length** | no counterpart string (27.3-only address `0xfffffff00913f8f4`) | `region offset + yOffset rows <= plane limit` and `<= surface length` | 132377 (shape) | Adds `yOffset` as a second offset lever past the guard - relevant to offset-based landing | **CONFIRMED** bound; app-steerability **SHAPE** |
| 4 | **`%s %s dimension (%u) + offset (%u) > buffer (%u)`** | no counterpart | sum of two u32 fields vs a u32 buffer size | either (shape) | A classic overflow-style check - but if the sum itself is computed in 32-bit it can wrap. Not instruction-verified here | **SHAPE** |
| 5 | **Comm API outbound size cap** | `mapAPIParams 0x914eb58`: `0x914ed58 ldr w8,[x25,#0x14]` (outbound flag) / `0x914ed60 ldr w0,[x25,#0x20]` (size) / `bl alloc` / `str x0,[x24,x28,lsl#4]` / `str x1,[x8,#8]` / `ldr x0,[x25,#0x18]` / `bl sub_192d38` - **no upper bound** | `mapAPIParams 0x91c088c`, check `0x91c0c5c`: `size >= 0x1009 -> error 0xe00002c2`, log `max 0x1008` (`local_18 = 0x1008`) | **145423** or 132377 (shape) | Bounds `TransformSurfaceData+0x110+i*0x28` `+0x20` (app-copied into `request+0xdf0`, ingest `0xe9998`). The allocation and the map use the same size, so this function alone does not overflow - the OOB needs a later consumer that assumes `<= 0x1008` (**SHAPE**) | **PROVEN** absent/added check; consequence **SHAPE** |
| 6 | **Comm API type/slot coherence** | `0x914eb58`: only `field_0 < 7`; any type 1..6 in any of the 4 slots | `if (type > 4 || slot != type-1) reject`, log `0x92027f0` | either (shape) | A type/outbound mix-up could route data through the wrong handler/buffer. No concrete corruption path established | **PROVEN** absent/added; consequence **SHAPE** |
| 7 | **`received zero-size TransformSurfaceData`** replaces `given size (%llu) doesn't match TransformSurfaceData's (%lu)` | exact-size match against the caller-declared size | reject size == 0 (max not visible in the string) | either (shape) | The old exact match was *stricter* in one direction; whether the replacement widens the accepted range is not established | **SHAPE** |
| 8 | **Interchange square-tile rejection** | no counterpart | tile must be square and a supported size | either (shape) | Narrows L0 input (our interchange surfaces are created by the app) | **SHAPE** |
| 9 | **HCU entry bounds** (3 strings) | one combined message | entry header within buffer; entry size >= min | either (shape) | Firmware-comm path, off our chain | **SHAPE** |
| 10 | **`%s no memory descriptor`** | no counterpart | reject a missing MD | either (shape) | Semantics not decoded | **SHAPE** |
| 11 | **Framework: paravirt colour-key attach** (`ParavirtProcessGuestData` 224 -> 332, `applyGuestIOSurfaceBulkAttachmentKeys`, `IOSurfaceLookup`, `IOSurfaceSetBulkAttachments2`, block invoke) | 27.0/27.2: shorter paravirt handler, no bulk-attachment helper | n/a - attaches keys to a guest surface; logs on failure | neither (low) - it is not a bounds check and it is userspace | No effect on the native transform path | **PROVEN** diff facts; CVE link **SHAPE** (low) |
| 12 | **Framework: `_IOSurfaceAcceleratorCreate` +8 B, `GetHistogram` +4 B** | smaller | unattributed | unknown | none observable | **SHAPE** (unattributable) |

---

## 5. What each new check bounds, and what an app could do pre-fix

| Check | Input field the app controls | Bound / max | Pre-fix app capability | Grade |
|---|---|---|---|---|
| C (inverted) | plane stride, plane height, plane tile-data size (IOSurface plane metadata; `CA_INTERCHANGE_SURFACES` §2/§9: type 3 + af 5 app-settable, no entitlement gate) | `MB rows * stride <= bytes available` (surface-derived, no constant) | present an `extent > size` plane that the validator accepted; the tiled output is then written past the tile-data allocation | bound **PROVEN**; write primitive **SHAPE** (per `M2S_FIX_SEMANTICS` §5-§6) |
| A | per-plane tile-data offset `half+0x270+4i` | `< surface length S` | offset outside the surface, so the write base itself was out of range | **PROVEN** |
| B | same extent + plane end | `extent <= available` at the offset | extent overrun after the offset | **PROVEN** |
| region + yOffset | region offset, `yOffset` rows, plane limit | `offset + yOffset rows <= plane limit` and `<= S` | land past the guard using the second offset lever | **CONFIRMED** bound; steering **SHAPE** |
| dimension + offset | two u32 fields | `dim + off <= buffer` (u32) | if the sum wraps in 32-bit, the check is bypassable | **SHAPE** |
| Comm outbound | `entry+0x20` at `TransformSurfaceData+0x110+i*0x28` | `<= 0x1008` | declare an arbitrarily large outbound buffer (alloc + map of that size); any later consumer that assumes the API max can then overrun or mis-size | **PROVEN** missing check; consequence **SHAPE** |
| Comm type/slot | `entry+0x0` type vs slot index | `type <= 4`, `slot == type-1` | put a type in a non-canonical slot (handler/buffer mismatch) | **PROVEN** missing check; consequence **SHAPE** |
| zero-size TSD | `IOConnectCallStructMethod` input size | `!= 0` | send a zero-size struct; whether the old exact-match was safer is unknown | **SHAPE** |
| Interchange tile | tile width/height | square + supported | submit non-square/unsupported tiles | **SHAPE** |
| HCU entry | HCU header size/type/len | entry fits buffer, size >= min | malformed HCU entry | **SHAPE** |

`0x1008` is the API's canonical maximum Comm payload: in the macOS `0x1b0` request the type-2
descriptor's second format is mapped to the literal `0x1008` by the userspace prepare layer
(`07_userspace_harness.md` §4). So the cap is "the largest legal Comm buffer", not an arbitrary
number.

### 5.1 Is the CVE fix in the framework, the kext, or both?

**Kext** (with the framework's changes being paravirt-only). Reasons, each checkable:

1. The advisory says "corrupt **kernel** memory"; the framework runs in the app process.
2. The only framework changes in the fix window are guest colour-key attachments - no bound, no
   rejection string, no size cap.
3. The kext is the same project and version (`200.75.0.0.0`), built from `IOSurfaceAccelerator_kexts`,
   and carries all the new bounds messages, including a write-extent bound that was logically
   inverted.
4. Prior campaign work already proved the kext's 27.0 predicate accepts the over-extent case at
   instruction level (`0x9091264 b.lo`).

The framework changes may be a *separate* (non-CVE) engineering change in the same release; two
CVE IDs in one advisory row could also be two kext-side bugs. Not decidable from strings alone.

---

## 6. Limits

- ipsw-diffs is symbol/size/string level. Same-size edits are invisible; a function that shrank
  while gaining a check can cancel out. "No change" here means no *observable* change.
- The 27.0 vs 27.3 diff is the union of 27.0 -> 27.2 and 27.2 -> 27.3; the split used here comes
  from comparing the two ipsw-diffs documents, not from a fresh binary comparison.
- CVE-to-check mapping is not derivable from the advisory text (it names a component and credits
  people, not functions). All CVE mappings in §4 are **SHAPE**.
- The 27.0 / 27.2 / 27.3 kext instruction receipts are quoted from `M2S_FIX_SEMANTICS.md`
  (`0x90cc7a0/0x90cc7a4`, `0x9091264`, `0x102058/0x10205c`, `0x101d74/0x101d78`,
  `0x101db0/0x101db4`) and `36_recon_gaps.md` (`0x914ed58..`, `0x91c0c5c`); they were not re-read
  in this pass.
- The `dimension + offset` check's arithmetic width (32 vs 64-bit) is not verified - if 32-bit it
  is an overflow bypass, not a bound.
- No 27.3 IOSurface kext or framework binary is in this workspace; everything is from the
  ipsw-diffs documents.

## 7. Reproduce

```bash
# framework 27.0 -> 27.3 and 27.2 -> 27.3 (raw md, no auth)
curl -s "https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_0_24A435_vs_27_3_24C65_iPhone17,5/DYLIBS/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator.md"
curl -s "https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/DYLIBS/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator.md"
# kext, fix window
curl -s "https://raw.githubusercontent.com/Ping-2o/ipsw-diffs/main/iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/KEXTS/com.apple.driver.AppleM2ScalerCSCDriver.md"
# instruction receipts (from the cited docs, re-runnable on the local carves)
#   27.2: 0x90cc7a0 cmp x9,x25 / 0x90cc7a4 b.lo   27.3: 0x102058 cmp x22,x19 / 0x10205c b.hi
#   27.0: 0x9091264 b.lo                          27.3: 0x101d74 subs x8,x0,x28 / 0x101d78 b.ls
#   27.3: 0x101db0 cmp x27,x23 / 0x101db4 b.hi    27.0: 0x914ed60 ldr w0,[x25,#0x20]
```

## 8. Scorecard

| Claim | Grade |
|---|---|
| Framework 27.2 -> 27.3 delta is paravirt colour-key attachment only | **PROVEN** (ipsw-diffs md) |
| Framework gained no bounds check / rejection string in the fix window | **PROVEN** at string/symbol level |
| Framework and kext are one project (`200.75.0.0.0`, `IOSurfaceAccelerator_kexts` source path) | **PROVEN** |
| The kext's plane extent predicate was inverted (27.2 `b.lo` -> 27.3 `b.hi`) | **PROVEN** (prior instruction receipts) |
| Comm outbound size was unbounded in 27.0 and is capped at `0x1008` in 27.3 | **PROVEN** |
| The OOB-write CVE is the plane extent/offset family | **SHAPE** (most plausible) |
| The OOB-write CVE is the Comm API cap/type-slot pair | **SHAPE** (second candidate) |
| The framework paravirt change is the CVE | **SHAPE** (low) |
| Exact CVE-ID to check mapping | **UNMAPPED** |
