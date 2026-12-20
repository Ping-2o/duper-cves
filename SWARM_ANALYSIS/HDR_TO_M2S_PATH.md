# HDR_TO_M2S_PATH - does backboardd's HDR processor reach M2Scaler `validateCompressedTileBuffers`, and can RPU/surface metadata steer the plane type?

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim below carries an
> address or a command receipt; re-verify before trusting. Static analysis only - nothing was
> run on a device.

**Question (from the parent session).** Does `backboardd`'s HDR processor path
(`CA::HDRProcessorInternal::tonemap_surface_internal`) reach
`AppleM2ScalerCSCDriver`'s `validateCompressedTileBuffers` (the function whose extent check
was inverted before 27.3)? And can the Dolby-Vision RPU or our IOSurface metadata change the
plane compression type / address format that the validator sees?

**Binaries (all shipped, iOS 27.0 RC 24A435 unless noted):**

| Tag | Path |
|---|---|
| QC-270 | `.../T/opencode/qc_ext/QuartzCore` (Mach-O arm64e, base `0x1843e7000`) |
| IOSAcc-270 | `IOSurfaceAccelerator.framework/IOSurfaceAccelerator`, dyld-cache image 2974, base `0x286c30000` |
| M2S-270 | `com.apple.driver.AppleM2ScalerCSCDriver` 265.0.0, from `kernelcache.release.iPhone17,5` (fileset ordinal 101, `__TEXT_EXEC` `0xfffffff0090521f0`) |
| IOSurfKext-270 | `com.apple.iokit.IOSurface`, same kernelcache |
| Cache | `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*` |

Tools: `zword` 0.2.3 (own store at `~/.cache/zword_hdr`), `ipsw` 3.1.748 for kext carving.

Grades: **PROVEN** = instruction-level receipt for the exact edge; **CONFIRMED** = several
independent static facts agree; **SHAPE** = the mechanism is plausible but the trigger is not
established; **REFUTED** = the data path does not exist in the code.

---

## 0. Verdict

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | HDR processor calls the M2Scaler/IOSurfaceAccelerator path | **YES** - `tonemap_surface_internal` -> `IOSurfaceAcceleratorTransformSurface` -> `transformSurface` -> `IOConnectCallStructMethod(conn, 1, req, 0x1b0)` | **PROVEN** |
| 2 | Selector 1 reaches `validateCompressedTileBuffers` | **YES** - dispatch table entry 1 -> `0xfffffff0090a75f8` -> `0xfffffff0090a7184` -> `0xfffffff0090e9990` -> `0xfffffff0090ea094` -> `0xfffffff0090ec2d0` -> vtable slot 18 (`0xfffffff009090ec8`) | **PROVEN** |
| 3 | The validator runs only for certain planes | **YES** - per plane, only when the plane's *compression type* (IOSurface plane-info `+0x20`) is **3 = Interchange**; address format (`+0x1f4`) must be 0 or 5 | **PROVEN** (inherited + spot-checked) |
| 4 | What surfaces does HDR hand over | src = the `CA::Render::Surface`'s IOSurface (the surface carrying the RPU attachment); dst = a CA-created output surface | **CONFIRMED** |
| 5 | Are those surfaces Interchange-compressed in the normal path | **Plausible, not proven.** CA can create Interchange surfaces (`create_universal_plane_dict` produces type 3/4 + address format 5). At the HDR output-surface call the compression bit is set for typical fourcc source formats (`v51 > 2 -> v1 = 2`, bit 1), then `CADeviceUseCompression()` + `CADeviceSupportsUniversalCompression()` (runtime capability bytes) decide whether type 3 is used. A type-3 surface with extent < tile-data size would be *rejected* by the inverted check, so a working HDR path implies extent >= size on the validated planes. | **OPEN / SHAPE** |
| 6 | Can the RPU change the plane compression type / address format | **NO** - plane info is parsed once at surface creation from the plane dictionaries; the RPU is a post-creation attachment read via `IOSurfaceCopyAllValues`, and never re-enters the plane parser | **REFUTED** |
| 7 | Can our IOSurface attachments change them | **NO** for post-creation `IOSurfaceSetValue` attachments (value dict, not plane info). An app that *creates* the surface can in principle set `IOSurfacePlaneCompressionType=3` + `IOSurfaceAddressFormat=5`; the kernel parser has no entitlement gate on those keys. | **CONFIRMED** (parser) / **SHAPE** (reaches HDR) |
| 8 | If yes, end-to-end shipped path -> OOB | Path app surface -> CA image queue -> backboardd HDR -> accelerator -> validator exists; the OOB additionally needs tiled write extent > plane tile-data size (the inverted check admits exactly that direction) | **SHAPE** |

Short version: **the path exists and is proven; the RPU cannot steer it; the only steering
knob is creation-time plane metadata of a surface the app owns, and whether such a surface
reaches HDR tonemap is not proven.**

---

## 1. HDR -> `IOSurfaceAcceleratorTransformSurface` (QC-270)

In `CA::HDRProcessorInternal::tonemap_surface_internal` (`0x1845ed340`):

```
0x1845ed484  mov  x0, x22                 ; x22 = source IOSurface
0x1845ed488  bl   0x188150700            ; IOSurfaceCopyAllValues
0x1845ed49c  bl   0x188140e70            ; CFDictionaryGetValue(kHDRProcessingDolbyVisionRPUDataKey)
...
0x1845ed888  blraaz x20                  ; CMGetDMVersionLevelFromRPU  (CM, RPU CFData)
...
0x1845ee434  bl   0x188002910            ; objc_msgSend dictionaryWithObjects:forKeys:count: (12 pairs)
0x1845ee480  mov  x1, x22                 ; src surface
0x1845ee484  mov  x2, x24                 ; dst surface
0x1845ee488  mov  x4, #0
0x1845ee490  mov  x7, #0
0x1845ee49c  bl   0x1881506c0            ; IOSurfaceAcceleratorTransformSurface
```

Resolved stubs (dyld cache): `0x188150700 = IOSurface!_IOSurfaceCopyAllValues`,
`0x188140e70 = CoreFoundation!_CFDictionaryGetValue`,
`0x188002910 = objc_msgSend$dictionaryWithObjects:forKeys:count:`,
`0x1881506c0 = IOSurfaceAccelerator!_IOSurfaceAcceleratorTransformSurface`.

So the RPU attachment is read from **x22**, and x22 is also the first surface argument of the
accelerator call. The destination is x24.

Caveat (the separate CVE-2026-112688 primitive): the CoreMedia RPU parser overflow can overwrite
the *saved* x22 on the stack before the accelerator call, so at `0x1845ee480` x22 can be an
attacker-chosen 64-bit value (see `OBJECT_GRAPH_REUSE.md` §3). That is a pointer-value primitive,
not a plane-metadata one: `IOSurfaceGetID` is called on it in userspace first, and without an
address leak a forged pointer only crashes. It does not change the plane compression type of the
surface the kernel looks up by ID.

The options dictionary has 12 key/value pairs. The keys are IOSurfaceAccelerator CFStrings
decoded from `IOSurfaceAccelerator.__DATA_CONST`/`__cfstring`: `HDREnable`, `SharedEventSrcRef/
Wait/Signal`, `SharedEventDstRef/Wait/Signal`, `DestinationSurfaceDisplayBound`,
`IOSurfaceAcceleratorCommApi`, plus scaler options (`HtpcLargeHeaders`, `VraScaling`,
`NoPowerEarlyBail`, ...). None of these carry a plane compression type - they are transform
options, not surface geometry.

## 2. Framework -> user client selector 1 (IOSAcc-270)

`_IOSurfaceAcceleratorTransformSurface` (`0x286c31708`) calls
`_prepareTransformBuffersAndOptions` (`0x286c308e4`) and then `_transformSurface` (`0x286c3184c`).

`_transformSurface` builds the request from the 0x1b0-byte `TransformSurfaceData` and branches on
the accelerator object's `+0x2c`:

```
0x286c31868  mov  x2, x1              ; x2 = request (0x1b0 struct)
0x286c31870  ldr  w8, [x0, #0x2c]
0x286c31874  cmp  w8, #1
0x286c31878  b.ne 0x286c319b0         ; +0x2c != 1  -> full-request branch
...
0x286c319b0  ldr  w0, [x19, #0x24]    ; connection
0x286c319b4  mov  w1, #1              ; selector 1
0x286c319b8  mov  w3, #0x1b0          ; structureInputSize
0x286c319bc  mov  x4, #0
0x286c319c0  mov  x5, #0
0x286c319e4  b    0x2880dcf70        ; IOConnectCallStructMethod
```

`+0x2c` is set to 1 only by `_IOSurfaceAcceleratorCreate` (`0x286c31bb8`) when the create
options contain a specific key (`sub_2880d7e90(x1, g_2cfbae968)`), which also changes the service
name. The normal accelerator (and the HDR path) takes the `b.ne` branch and sends the **full
0x1b0 request** to selector 1. The other branch (0x58 struct at `0x286c31a80`) is a
different-service variant and is not the HDR path.

Sanity check of the method table: `_IOSurfaceAcceleratorCreate` itself calls
`IOConnectCallStructMethod(conn, 0xa, &prop, 0x18, 0, 0)`, which matches table entry 10
(structIn 0x18) below.

## 3. Kernel selector 1 -> `validateCompressedTileBuffers` (M2S-270)

`IOSurfaceAcceleratorClient::getTargetAndMethodForIndex` (`0xfffffff0090a6adc`) indexes a
0x30-byte-stride table at `0xfffffff00808aba8` for selectors 0..0xb. Decoding the chained
fixups with `zword kernel --view pointer` gives:

| sel | function | scalarIn | structIn |
|---|---|---|---|
| 0 | `0xfffffff0090a7d7c` | 3 | 0xffffffff |
| **1** | **`0xfffffff0090a75f8`** | **3** | **0x1b0** |
| 4 | `0xfffffff0090a7b18` | 3 | 0x20 |
| 6 | `0xfffffff0090a7d28` | 3 | 0xfa8 |
| 7 | `0xfffffff0090a7b7c` | 3 | 8 |
| 10 | `0xfffffff0090a80cc` | 3 | 0x18 |
| 11 | `0xfffffff0090a8170` | 2 | - |

Selector-1 handler `0xfffffff0090a75f8`:

```
0xfffffff0090a7610  ldr  w8, [x0, #0x15c]
0xfffffff0090a761c  cmp  x2, #0x1b0
0xfffffff0090a7620  b.ne 0xfffffff0090a7674    ; wrong size -> 0xe00002c2
...
tail: 0xfffffff0090a706c  or  0xfffffff0090a7184   ; both call 0xfffffff0090e9990
```

Call chain (all direct calls, verified with `zword callees`):

```
0xfffffff0090a75f8  (sel 1 handler, size==0x1b0 branch)
  -> 0xfffffff0090a7184   (if request[1] != 0)
     or 0xfffffff0090a706c (if request[1] == 0)     -- BOTH call the next edge
       -> 0xfffffff0090e9990   (tail-jumps to 0xfffffff0090e9998)
            -> 0xfffffff0090ea094
                 -> 0xfffffff0090ec2d0
                      -> 0xfffffff0090ec468  ldr x8,[x16,#0x90]!   ; vtable slot 18
                         0xfffffff0090ec474  movk x16,#0x449f,lsl #48
                         0xfffffff0090ec478  blraa x8, x16
```

(The prior note `M2S_VALIDATOR_CONDITIONS` cited `0xfffffff0090a74f8` as the sel-1 handler;
the dispatch-table pointer decodes to `0xfffffff0090a75f8`. The two are near-identical
siblings - both check `x2 == 0x1b0` and call `0xfffffff0090a7184`/`0xfffffff0090a706c` - so the
chain below is the same either way.)

Vtable `0xfffffff008088168` (`IosaTiledCompressedMemMSR8`), slot 18 = `0xfffffff009090ec8`,
which `analysis/priv24A435_m2scaler_names.json` names `validateCompressedTileBuffers`.

Inside it (`0xfffffff009090ec8`, 27.0):

```
if ((uint32_t)IOSurfaceGetPlaneCompressionType(surface, i) == 3) { ... }
...
if (v42 * v32 * local_70 < v31)   // '<' = INVERTED (27.0/27.2 shape)
    -> log "Plane %u Size %llu cannot support a stride of %llu for macroblocks height %llu"
    -> return 0xe00002d1
```

The 27.2->27.3 fix changed exactly that predicate from `b.lo` to `b.hi`
(`analysis/.../FINDINGS_06_iosurface_accelerator.md` §4.2): 27.0/27.2 reject the safe
under-run and accept the over-run. The same `<` is present in our 27.0 carve
(`0xfffffff009090ec8`, decompiled line `if (v42 * v32 * local_70 < v31)`), so the device build
has the inverted check.

## 4. What the validator actually gates on, and where those values come from

From `FINDINGS_03` (`M2S_VALIDATOR_CONDITIONS`) plus the IOSurface-kext re-read here:

- **Compression type** (the selector): per-plane byte at `plane_info + 0x20`, read by
  `IOSurface::getPlaneCompressionType` (thunk to IOSurface kext `0xfffffff00a3627c8`), bounds-
  checked against `surface+0x98`, array at `surface+0x308`, stride `0x3c`.
  It is filled by the surface-create parser `0xfffffff00a354234` from the plane dictionary key
  **`IOSurfacePlaneCompressionType`** (`0xfffffff007a10568`). The parser's dispatch accepts
  0..4 (None/HTPC/AGX/Interchange/InterchangeLossy); 3 = Interchange. There is **no
  entitlement check** on this key in the parser; the only bounds are the value dispatch and an
  os_log `"plane[%d] illegal compression type: %lld"`.
- **Address format**: plane dictionary key **`IOSurfaceAddressFormat`**
  (`0xfffffff007a1071f`), stored at plane-info `+0x36`. The scaler keeps a separate per-plane
  copy at `half+0x1f4`; the pre-check `0xfffffff0090a52e4` accepts only 0 or 5, where
  `5 = kIOSurfaceAddressFormatInterchangeTiled`.
- The validator reads the IOSurface from `half+0x90`, i.e. the surface resolved from the
  request's surface ID (`req+0x00` = source, `req+0x04` = destination) - not from any
  attachment.

## 5. HDR surface provenance

`create_surface_with_forward_dm` (QC-270 `0x1845ef74c`) calls
`tonemap_surface_internal(x0, v53, [sp-0x1a8], ...)`:

- `[sp-0x1a8] = *(x1 + 0x88)` where `x1` is the incoming `CA::Render::Surface*`
  (`0x1845ef74c`, entry). That is the render-tree content IOSurface - the one that carries the
  RPU attachment (x22 in §1).
- `v53 = CA::Render::create_iosurface_with_pixel_format(...)` (`0x184539488`, call sites
  `0x1845efdb8` and `0x1845efeb8`): a CA-created output surface.

`create_iosurface_with_pixel_format` chooses a compressed fourcc only when
`CADeviceUseCompression()` and texture-flag bit 1 is set; it then calls
`CAIOSurfaceCreate` (`0x18453960c`), which for a compressed fourcc calls
`CA::SurfaceUtil::create_universal_plane_dict` (`0x18453e2f0`). That helper builds the plane
dictionary from numbers that include address format **5** and compression type **3 or 4**
(`x0 == 0 ? 3 : 4` at its entry; `sp-0x1b8 = 5`) - i.e. exactly the Interchange case the
validator selects on. The key-to-value pairing was not decoded entry by entry, so this mapping
is by value/enum match (**CONFIRMED** by the enum values, not PROVEN by key string).

At the HDR output-surface call site the texture flags are
`v52 = v1 | ((g_fffffc020 >> 9) & 4)`, with
`v1 = (v51 > 2) ? 2 : table[v51]` (`table` at `0x184807820` = `0x40, 0x80, 0x100`) and `v51`
derived from the **source** pixel format's high byte: `0x2d -> 0`, `0x7c -> 2`, `0x2f -> 1`,
anything else -> `0xffffffff`. For a typical fourcc (letters, not `-|/`) `v51 = 0xffffffff`,
so `v1 = 2` and **bit 1 is set**, which is exactly the compression request that
`create_iosurface_with_pixel_format` turns into a type-3 Interchange surface when
`CADeviceUseCompression()` and `CADeviceSupportsUniversalCompression()` are true. Those two are
runtime capability bytes (`0x1e7020558`, `0x1e70205f8`) gated by `force_disable_all_compression`,
so they cannot be settled statically here.

Consequence worth keeping: a *normal* Interchange surface has tiled write extent <= plane
tile-data size, and the inverted 27.0/27.2 check **rejects** that (`extent < size` -> error
`0xe00002d1`). A working HDR path therefore implies either no type-3 plane, or extent >= size
(e.g. exact-fit allocation) on the validated planes. The OOB case is exactly extent > size. The
source surface's compression depends on whoever produced the content surface (app, decoder,
window server), which is not decidable from this function either.

## 6. Can the RPU or an attachment change the plane type / address format?

**No - REFUTED.** The RPU is an IOSurface attachment (`kHDRProcessingDolbyVisionRPUDataKey`),
read in tonemap with `IOSurfaceCopyAllValues` + `CFDictionaryGetValue` and handed to
`CMGetDMVersionLevelFromRPU` as a CFData. Attachments (`IOSurfaceSetValue`) live in the
surface's value dictionary. Plane compression type and address format are plane-dictionary
properties consumed by the create-time parser (`0xfffffff00a354234`, which runs at surface
creation and writes `surface+0x308` plane array). Nothing in the attachment path re-parses
plane info, and the validator reads the plane array, not the value dictionary. The RPU can
therefore *select a code path* or corrupt stack slots in backboardd (the known
CVE-2026-112688 overflow), but it cannot change the plane type that gates this validator.

The only app-controlled influence is at **surface creation**: an app that owns the surface can
pass `IOSurfacePlaneInfo` entries with `IOSurfacePlaneCompressionType = 3` and
`IOSurfaceAddressFormat = 5`. The kernel parser accepts those values without an entitlement
gate (confirmed by reading `0xfffffff00a354234`). Whether the app's surface is the one HDR
tonemaps is a separate, unproven link.

## 7. End-to-end shape (if the trigger holds)

```
app creates IOSurface with IOSurfacePlaneInfo {CompressionType=3, AddressFormat=5,
                                              width/height/stride/footprint ...}
app attaches Dolby Vision RPU (kHDRProcessingDolbyVisionRPUDataKey) and presents the surface
  -> CoreAnimation image queue -> backboardd
  -> CA::HDRProcessorInternal::create_surface_with_forward_dm
       src = Render::Surface IOSurface (the app surface), dst = CA output surface
  -> tonemap_surface_internal 0x1845ed340
  -> IOSurfaceAcceleratorTransformSurface -> transformSurface
  -> IOConnectCallStructMethod(conn, 1, req, 0x1b0)          [kernel]
  -> sel-1 handler 0xfffffff0090a75f8 -> ... -> 0xfffffff0090ec2d0
  -> IosaTiledCompressedMemMSR8::vmethod_18 (0xfffffff009090ec8)
  -> plane compression type == 3 -> extent check INVERTED
  -> extent > tile-data size is accepted -> MSR programmed with the larger tiled write extent
  -> OOB write into/behind the plane allocation
```

The OOB needs the last inequality to point the wrong way, i.e. a plane whose computed tiled
write extent exceeds its tile-data size. That is a crafted-geometry condition (e.g. plane
dimensions/stride vs `IOSurfacePlaneCompressionFootprint` / plane size), not something a
well-formed surface produces - hence SHAPE, not CONFIRMED, for the whole chain.

## 8. Open items

1. **Prove an app-created Interchange surface can be used as HDR content.** Needs a dynamic or
   deeper CA test: does the image-queue surface for a layer's contents keep the app's plane
   metadata, or does CA re-wrap/copy it? (The `Render::Surface + 0x88` is the app IOSurface;
   CA's `fourcc_compressed_of_type` path shows compression is understood, but not that this
   surface is type 3.)
2. **Prove extent > tile-data size is creatable.** The IOSurface parser has offset/size
   arithmetic checks around the plane dictionaries; whether a consistent-looking but
   over-extent plane survives `IOSurfaceCreate` was not settled.
3. **Runtime receipt** in backboardd of the validator being entered with type 3 (breakpoint on
   `0xfffffff009090ec8` while a compressed HDR surface is displayed) - the clean way to turn
   Q2+Q5 into PROVEN.

## 9. Reproduce

```bash
S=~/.cache/zword_hdr
CACHE="<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"
KC="<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5"
QC=<workdir>/qc_ext/QuartzCore

# HDR call site / options dictionary
zword instructions-at --store $S <qc_id> 0x1845ee434 --count 48
# framework -> selector 1
zword instructions-at --store $S <iosacc_id> 0x286c319b0 --count 16
# kernel dispatch table entry 1
zword kernel --store $S "$KC" --view pointer --address 0xfffffff00808abb0
# validator gate
zword decompile --store $S <m2s_id> 0xfffffff009090ec8 --text
# plane parser
zword decompile --store $S <iosurfkext_id> 0xfffffff00a354234 --text
```
