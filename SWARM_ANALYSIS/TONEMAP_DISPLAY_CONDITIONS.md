# TONEMAP_DISPLAY_CONDITIONS - when does the display pipeline call `CA::HDRProcessorInternal::tonemap_surface`?

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim carries an
> address or a zword receipt; re-verify before trusting. Static analysis only - nothing here
> was run on a device.

**Question.** Under exactly which conditions does the display/WindowServer pipeline reach
`CA::HDRProcessorInternal::tonemap_surface` (`0x1846ccf0c`) - the `HDRProcessorInternal`
virtual that calls `tonemap_surface_internal` (`0x1845ed340`), which reads the Dolby-Vision
RPU attachment and calls `CMGetDMVersionLevelFromRPU`?

**Inputs.**
- QuartzCore 27.0, arm64e dyld-cache image, `__TEXT` base `0x1843e7000`, extracted at
  `/private/var/folders/.../T/opencode/qc_ext/QuartzCore`, imported into zword as
  `QuartzCore_27_0` (`binary_id 23d734e1...7a3e`).
- 27.0 dyld cache `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*`
  (not re-read here; the extracted image is the same slice).
- zword v0.2.2 (MCP `tools.zword`), own store.

**Grades.** PROVEN = instruction-level receipt in this image. CONFIRMED = several static
facts agree, or a prior doc's receipt re-checked here. SHAPE = plausible, the deciding step
was not observed. REFUTED = contradicted by this image.

---

## 0. Verdict

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Who calls `IOMFBDisplay::tonemap_surface` (`0x1847af320`)? | No caller in QuartzCore. It is vtable slot `+0x2b0` (from the vtable symbol; `+0x2a0` from the object vptr) of `AppleDisplay`/`AppleExternalDisplay`/`AppleWirelessDisplay`/`AppleInternalDisplay`/`IOMFBDisplay`. The caller is outside QuartzCore (backboardd's display pipeline). | PROVEN (slot, and zero in-image indirect calls) / SHAPE (the exact backboardd call site) |
| 2 | Can an app call this arm directly? | No. `Display::tonemap_surface` (`0x184618548`) is the base implementation and just returns 0; the IOMFB override needs an `IOMFBDisplay` object, which exists only in the WindowServer process. | PROVEN |
| 3 | What does the display arm itself require? | src Surface != 0, dst Surface != 0, `CADeviceHasHardwareAcceleratedHDR` capability == 1, and an `HDRProcessorInternal` object (`this[0x6870]`, lazily created). Then it calls `HDRProcessorInternal::tonemap_surface` unconditionally. | PROVEN |
| 4 | Does `HDRProcessorInternal::tonemap_surface` gate the call? | It always calls `tonemap_surface_internal` on both branches (Update present or not). The accelerator type changes, not the call. | PROVEN |
| 5 | What must hold for `CMGetDMVersionLevelFromRPU` (the RPU parse) to run? | RPU CFData attached to IOSurface #2 under `DolbyVisionRPUData`, a recognized content type, device HDR capability flag, `DisplayAttributes[0x49] == 1` (headroom > 0), a global flag clear, and the CoreMedia symbol resolvable. | PROVEN (instructions) / CONFIRMED (meaning of gate A) |
| 6 | Must the RPU surface be the one scanned out? | The RPU is read from IOSurface #2 that the caller passes, not from "any HDR layer". Normal compositing does not copy IOSurface attachments, so the RPU-bearing surface must itself be the one the display pipeline hands over (direct scanout / overlay / flipbook), or the attachment must be propagated explicitly. | CONFIRMED (code fact) / SHAPE (which real scenario) |
| 7 | Does *any* composited HDR layer go through this? | No. The display-pipe tonemap runs once per display update on display surfaces, not per layer; a composited HDR layer only contributes headroom/colour-space state to the display surface. | CONFIRMED |

---

## 1. Call graph and the process boundary

`HDRProcessorInternal` is an Itanium-ABI C++ object; `tonemap_surface` is its vtable slot
`+0x10` from the object vptr (`__ZTVN2CA20HDRProcessorInternalE` `0x1e90047a0`, vptr
`0x1e90047b0`, entry `0x1e90047c0 = 0x1846ccf0c`).

`zword callers 0x1846ccf0c` returns nothing: the caller is a virtual dispatch. Scanning the
whole image for the PAC discriminator of that slot (`movk x16, #0x1873, lsl #48`) finds
exactly one site - `0x1847af478` inside `CA::WindowServer::IOMFBDisplay::tonemap_surface`
(`0x1847af320`). That is the only in-image entry to the display-pipe tonemap.

The upper edge of `IOMFBDisplay::tonemap_surface` is also virtual. It sits at vtable-symbol
offset `+0x2b0` (slot 86) in every Apple display vtable:

| vtable symbol | address | slot of `0x1847af320` |
|---|---|---|
| `__ZTVN2CA12WindowServer12AppleDisplayE` | `0x1e8ffa728` | `+0x2b0` |
| `__ZTVN2CA12WindowServer20AppleExternalDisplayE` | `0x1e8ffb1f0` | `+0x2b0` |
| `__ZTVN2CA12WindowServer20AppleWirelessDisplayE` | `0x1e8ffbcd8` | `+0x2b0` |
| `__ZTVN2CA12WindowServer20AppleInternalDisplayE` | `0x1e8ffc780` | `+0x2b0` |
| `__ZTVN2CA12WindowServer12IOMFBDisplayE` | `0x1e900de98` | `+0x2b0` |

A virtual call would be `ldr xN,[xM,#0x2a0]` (offset from the vptr) followed by `blra*`.
Scanning `qc.dis` for `#0x2b0]` and `#0x2a0]` loads followed within 8 instructions by
`blra/blr/braa` returns **zero** hits. The caller is therefore not in QuartzCore - it is the
WindowServer/backboardd side that owns the `IOMFBDisplay` object (consistent with
`INPROC_HDR.md` §4).

Base-class receipt: `CA::WindowServer::Display::tonemap_surface` (`0x184618548`) is a
3-line function that returns 0. Only the `IOMFBDisplay` override does work, so a virtual
display (or any non-IOMFB display) never reaches the HDR processor.

---

## 2. `IOMFBDisplay::tonemap_surface` (`0x1847af320`) - instruction-level guards

Signature from the mangled name:
`(CA::WindowServer::Surface*, CA::WindowServer::Surface*, CA::Render::DisplayAttributes const*, CA::Render::Update*, unsigned long long, unsigned int, ... , bool)`.

In order, before the call:

| addr | condition | what it gates |
|---|---|---|
| `0x1847af348` | `cbz x1` -> return 0 | first Surface non-null |
| `0x1847af350` | `cbz x2` -> return 0 | second Surface non-null |
| `0x1847af380-88` | `ldrb [0x1e3fd85e8]; cmp w8,#1; b.ne` -> return 0 | `CADeviceHasHardwareAcceleratedHDR` capability. Device property, not app state. |
| `0x1847af38c-98` | if `[this+0x6870]==0` -> `CAHDRProcessor::new_hdr_processor` and store | the `HDRProcessorInternal` object must exist |
| `0x1847af39c-3d0` | if `DisplayAttributes != 0 && DisplayAttributes[0x58] == 0` | optional SDR/EDR pre-step: calls `src->vfunc(0xd0)(1.0 / DisplayAttributes[0x14])` (inverse of a nits value) |
| `0x1847af3d4-3e0` | `src[0x10c] &= ~0x200000000` | clears a source-surface status bit before the attempt |
| `0x1847af478-47c` | `blraa` / `movk #0x1873` | the call to `HDRProcessorInternal::tonemap_surface` |

Arguments of the call (`0x1847af43c-0x1847af474`):

```
x0 = hdr processor (this[0x6870])
x1 = src->vfunc(0xa8)()          ; first IOSurface
x2 = dst->vfunc(0xa8)()          ; second IOSurface
x3 = src[0x10]                  ; surface id/seed
x4 = dst[0x10]
x5 = DisplayAttributes*
x6 = Update*
x7 = 0
stack: [sp] = caller arg6, [sp+8] = caller arg7 (bool), [sp+0x10] = 0
```

Post-call bookkeeping on the **first** surface word `src[0x10c]` (`0x1847af484-4d8`):

- bit 35 (`0x800000000`) set iff the returned result is 0 (tonemap did not fail);
- on result 0: bit 37 (`0x2000000000`) set;
- on result != 0: bit 36 (`0x1000000000`) set iff `Update[0x238] == 2`;
- finally `src->vfunc(0xe0)(1, dst[0x44])` (`0x1847af4dc-f8`).

Note these are `CA::WindowServer::Surface` flags at `+0x10c`, **not** `CA::Render::Surface+0x330`.

**App influence:** none of these guards is a layer property. An app cannot create the
`IOMFBDisplay`, set the device capability, or invoke this virtual. It can only change the
surface state that backboardd feeds in.

---

## 3. `HDRProcessorInternal::tonemap_surface` (`0x1846ccf0c`)

```
0x1846ccf80  bl get_config(...)                 ; fills HDRConfigurationParameters + operation
0x1846ccf84  cbz x25, 0x1846cd014              ; x25 = Update*
                                                ; Update == NULL -> accelerator type := 2
0x1846ccf8c  cmp [this+0x51], #1                ; processor state byte
0x1846ccfb8  bl get_or_create_hdr_processor_instance
0x1846cccff4 bl should_switch_accelerator
0x1846cd000  str #2, [Update+0x238]             ; if it says switch
0x1846cd0d8  bl tonemap_surface_internal        ; branch A (Update != NULL)
0x1846cd130  bl tonemap_surface_internal        ; branch B (Update == NULL)
```

Both branches call `tonemap_surface_internal`. `Update[0x238]` is the accelerator/decision
word later read by `IOMFBDisplay::tonemap_surface` for bit 36. The `Update*` is the render
update produced by the compositor; an app influences its *contents* (via layers) but not
whether it exists.

Immediately after the call (`0x1846cd2ec-0x1846cd340`) the same second IOSurface is re-read:

```
0x1846cd2e8  x0 = IOSurface #2
0x1846cd2ec  bl IOSurfaceGetBulkAttachments     ; must return 0 ...
0x1846cd2f8  cmp size, #0x84                   ; ... and size == 0x84
0x1846cd300  bl IOSurfaceCopyAllValues
0x1846cd30c  x1 = [kHDRProcessingDolbyVisionRPUDataKey]
0x1846cd314  bl CFDictionaryGetValue
0x1846cd318  cbz x0, 0x1846cd3ac             ; RPU absent -> build HDRProcessing config
0x1846cd340  cbnz w0, 0x1846cd888             ; logging on -> "HDR surface with RPUData
                                                unsupported for display tone map"
```

So in the display-pipe arm an RPU-bearing surface is explicitly **not** given the further
HDRProcessing display configuration (the framework log calls it unsupported). The vulnerable
parse, however, happens earlier inside `tonemap_surface_internal` (section 4) - the outer
check is only the framework-config decision.

---

## 4. `tonemap_surface_internal` (`0x1845ed340`) - the RPU parse gates

Prologue map (from the instructions, not the decompiler's inferred ABI):
`x1/x2` = the two `__IOSurface*` (x24/x22), `x3` Update (x23), `x4/x5` shared events,
`x6` `HDRConfigurationParameters&` (x27 initially), `x7` `float&`, and stack arguments
including `DisplayAttributes*` at `[x29+0x18]`.

Sequence:

```
0x1845ed448  IOSurfaceGetBulkAttachments(dst, buf, &size)
0x1845ed464  IOSurfaceGetBulkAttachments(src, buf, &size)
0x1845ed46c-47c  both must return 0 AND size == 0x84
0x1845ed484  x0 = dst; IOSurfaceCopyAllValues
0x1845ed494  x1 = [kHDRProcessingDolbyVisionRPUDataKey]
0x1845ed49c  CFDictionaryGetValue
0x1845ed4a0  x27 = result                          ; the RPU CFData
0x1845ed4b0-55c  content-type selection:
             - if RPU != 0 and (transfer_index & ~2) == 0x10  -> DolbyVision
             - transfer 0x12                                 -> HLG
             - transfer 0x10 with primaries in {9,12,1}       -> HDR10
             - else dictionary bool / fourcc heuristics
0x1845ed55c  x25 = content-type constant
0x1845ed560  cbz x25 -> cleanup and return          ; unrecognized content -> no parse
0x1845ed564  x19 = DisplayAttributes (incoming stack arg)
...
0x1845ed61c  bl get_or_create_hdr_processor_instance
0x1845ed624  cbz x0 -> error path                  ; HDRProcessing.framework instance required
...
0x1845ed7cc  cbz x27 -> skip                       ; RPU must be non-null
0x1845ed7d0  ldrb [0x1e3fd87a8]                     ; gate B, device capability
0x1845ed7dc  ldrb [x19,#0x49]; cmp #1              ; gate A, DisplayAttributes[0x49]
0x1845ed7ec  ldrb [0x1e702520a]                     ; gate C, global flag must be 0
0x1845ed818  resolve CMGetDMVersionLevelFromRPU
0x1845ed884  x0 = x27; blraaz x20                 ; the parse
0x1845ed88c  cmp w0,#3; b.gt                       ; post-parse DV path only
```

**Correction to `QUARTZCORE_CONSUMER.md` §1 / `INPROC_HDR.md` §3:** gate A at
`0x1845ed7dc` is `DisplayAttributes[0x49]`, not `this[0x49]`. At `0x1845ed564`
`x19 = [x29+0x18]`, the incoming `DisplayAttributes*` stack argument; `this` is kept at
`[sp+0x98]` and is only written through at `0x1845ed5a0` (`[x10+0x51]`).

### Meaning of gate A (CONFIRMED)

`CA::WindowServer::Display::display_attributes()` (`__ZNK...18display_attributesEv`,
around `0x184437530`) fills the struct:

```
0x184437530  strb w0, [x19, #0x48]      ; bool from a virtual
0x184437564  blraa  (vtable +0x598)     ; returns float s0
0x18443756c  fcmp s0, #0.0
0x184437570  cset w8, gt
0x184437574  strb w8, [x19, #0x49]      ; gate A = (s0 > 0.0)
0x184437578  ldr w26, [x20, #0x3b8]; ubfx #12 -> [x19,#0x4b]
```

`s0` is a display headroom / maximum-luminance value: gate A is "display headroom is
positive". Display attributes `[0x4e]` (HDR-capable EDID attributes) are set by
`Display::recording_display_attributes` (`0x184688934`: `strb [x2+0x4e], 0/1`), and
`[0x58]` is the HDR/display type word also consumed by `get_config` (`x3->field_58` compared
to 1 and 4) and by `IOMFBDisplay::tonemap_surface` for the gamma pre-step.

---

## 5. `get_config` (`0x1845f116c`) - second RPU read

`get_config` inspects the same second IOSurface's bulk attachments. The RPU branch is
(`L_1845f1534` region):

```
if (arg5 == 0) {                                  ; arg5 = HDRProc::tonemap_surface x7 = 0 in display path
  if (DisplayAttributes[0x4e] == 1 && bulk status == 0 && bulk size == 0x84) {
      rpu = CFDictionaryGetValue(IOSurfaceCopyAllValues(dst), RPUKey);
      if (rpu != 0 || primaries_byte != 0x10) {
          CFRelease(rpu);
      } else {
          /* choose source transfer function from transfer byte:
             0x0c -> BT.2100 PQ, 0x09 -> HLG, 0x01 -> SDR */
      }
  }
}
```

This does not call the parser; it only selects the transfer function when **no** RPU is
present. It is a disposition of the same RPU attachment, and confirms that the display path
passes `x7 = 0` (from `0x1846ccf4c: mov x7, #0`), so the branch is always evaluated in the
display arm.

---

## 6. Display update path - the state that feeds the call

These functions do not call `tonemap_surface` directly (the caller is external), but they
define the display state that the backboardd arm reads.

### 6.1 `IOMFBDisplay::can_update` (`0x184435238`) - display admission

`field_330` is a display-state/mode structure. In order, a non-zero error aborts the update:

| condition | error |
|---|---|
| `state[0] != 1 && state[1] != 1` | `0xff` |
| `state[3] != 2` when a flag bit is set, else `state[3] != 0` | `0xff` |
| `state[5] != 1` | `0xe9` |
| `[this+0x2b8] == 0` (no framebuffer) | `0xfe` |
| `this[0x7555] bit0 != 0` | `0xfd` |
| `state[0] == 2 || state[0] == 3` (AOD-like states) | `0xfc` |
| `[this+0x3b9] bit3` | `0xfb` |
| `can_update_` returns 0 | `0xfa` |

These are screen-on / awake / display-mode conditions, all display-global.

### 6.2 `finish_update` (`0x184471af8`) / `finish_update_` (`0x18447a60c`)

`finish_update` reads `[this+0x330]` (`0x184471bb8`, `add x8,x8,#3; ldarb; cmp #2`) and calls
`is_on_with_power`, `is_enabled_for_vsync_render` before the swap work, and calls
`set_tonemapping_state` at `0x18447ed0c` / `0x18447eec4` in the later (not yet decompiled)
part of the function. It does not call `tonemap_surface`.

### 6.3 `set_tonemapping_state` (`0x1845f3fb8`) - display-pipe ICC/curve state

- If `surface == 0`, `surface[0x22] bit5 == 0`, or `surface[0xb] == 0`: bypass/identity
  curves (`0x1845f3f...`).
- Else if the surface transfer function (vtable `+0x28`) is `0x12` (PQ) or `0x10` (HLG):
  program real ICC curves/matrices from the surface colour space.
- Else if it is something else: identity.
- It only calls `swap_set_icc_curve` / `swap_set_icc_matrix`; it does **not** invoke the HDR
  processor.

So the display-pipe "tonemap" has two independent mechanisms: the IOMFB ICC/curve programming
(this function), and the `HDRProcessorInternal` Metal/HDRProcessing path (section 2-4).

### 6.4 `swap_hdr_metadata` (`0x184479dd8`)

Handles HDR10+ SEI / static metadata for the display: it reads the display's attached surface
(`[this+0x66e8]`, `+0x10`), copies CFData metadata, and converts HDR10+ SEI via
`hdr_processor_class` when `hdr_handle` is loaded. It is a metadata feed for the swap, not a
caller of `tonemap_surface`.

### 6.5 `Surface::set_hdr_processor` (`0x1845c9800`) and `ImageQueue::hdr_processor` (`0x18445867c`)

- `Surface::set_hdr_processor`: refcounted store of the processor at `surface[0xb]`
  (`+0x58`).
- `ImageQueue::hdr_processor`: lazily `new_hdr_processor()`, stored at `queue[0x37]`
  (`+0x1b8`), releasing any previous one.

These are the two places a `HDRProcessorInternal` gets attached to a surface/queue in the
render tree. `new_hdr_processor` is the same object whose vtable slot `+0x10` is the display
tonemap; an app-reachable `ImageQueue` processor is what `create_surface_with_forward_dm`
uses in-process (see `INPROC_HDR.md`).

---

## 7. Minimal prerequisites checklist

For the **display-pipe** RPU parse (`IOMFBDisplay::tonemap_surface` ->
`HDRProcessorInternal::tonemap_surface` -> `tonemap_surface_internal` ->
`CMGetDMVersionLevelFromRPU`):

- [ ] **P1. Display arm is dispatched.** `IOMFBDisplay::tonemap_surface` is invoked through
      vtable `+0x2b0` by backboardd. - PROVEN slot, SHAPE caller.
- [ ] **P2. Both display surfaces exist.** `src != 0 && dst != 0`. - PROVEN `0x1847af348/350`.
- [ ] **P3. Device HDR capability.** `CADeviceHasHardwareAcceleratedHDR == 1`. - PROVEN
      `0x1847af380-88`; device-global.
- [ ] **P4. HDR processor object.** `this[0x6870]` non-null (created on demand). - PROVEN
      `0x1847af38c-98`.
- [ ] **P5. HDRProcessing.framework loadable and an instance created.**
      `hdr_handle != 0` and `get_or_create_hdr_processor_instance` non-null. - PROVEN
      `0x1845ed3b4`, `0x1845ed61c-624`.
- [ ] **P6. Both IOSurfaces expose 0x84-byte bulk attachments.**
      `IOSurfaceGetBulkAttachments` returns 0 with size `0x84` for both. - PROVEN
      `0x1845ed448-47c`.
- [ ] **P7. RPU attachment present on IOSurface #2.**
      `DolbyVisionRPUData` in `IOSurfaceCopyAllValues` of the second surface. - PROVEN
      `0x1845ed484-4a0`, CONFIRMED key string (`LAYER_PRESENTATION.md` §3).
- [ ] **P8. Recognized content type.** transfer/primaries combination maps to DV, HDR10 or
      HLG (or the dictionary heuristic succeeds). - PROVEN branch `0x1845ed4b0-560`.
- [ ] **P9. Gate B.** global device-capability byte `0x1e3fd87a8` bit 0. - PROVEN test,
      CONFIRMED name (`CADeviceSupportsTwilight` in `INPROC_HDR.md`), SHAPE semantics.
- [ ] **P10. Gate A.** `DisplayAttributes[0x49] == 1`, i.e. display headroom > 0. - PROVEN
      test `0x1845ed7dc`, CONFIRMED field source `0x184437564-574`.
- [ ] **P11. Gate C.** `0x1e702520a` bit 0 == 0. - PROVEN test, SHAPE meaning (global
      feature/bypass flag).
- [ ] **P12. Symbol resolves.** `CMGetDMVersionLevelFromRPU` dlsym'd from CoreMedia. - PROVEN
      resolver block, CONFIRMED call `0x1845ed888`.

For the **display HDR state** that the external caller is likely to consult first
(`can_update`, `display_attributes`):

- [ ] **D1. Display online/awake.** `state[0]/state[1] == 1`, `state[5] == 1`. - PROVEN
      `can_update`.
- [ ] **D2. Not in an AOD-like state.** `state[0] != 2 && != 3`. - PROVEN `can_update`.
- [ ] **D3. Framebuffer present.** `this[0x2b8] != 0`. - PROVEN `can_update`.
- [ ] **D4. HDR-capable display attributes.** `DisplayAttributes[0x4e] == 1` (drives
      `get_config`'s RPU branch), `[0x58]` = HDR type. - PROVEN field use, CONFIRMED setter
      `recording_display_attributes`.
- [ ] **D5. Headroom > 0.** gate A (P10). - CONFIRMED.
- [ ] **D6. Screen on, not powering down, app content on screen.** - SHAPE (implied by D1-D3;
      the exact backboardd predicate is outside this image).

---

## 8. App-influenceable vs display/global

**An app can influence (through public or private CA/CV/IOSurface APIs):**

| Input | Mechanism | Grade |
|---|---|---|
| RPU attachment on its own IOSurface | `CVBufferSetAttachment(..., ShouldPropagate)` or `IOSurfaceSetValue(surface, "DolbyVisionRPUData", data)` | CONFIRMED (API; prior PoC read-back) |
| Colour primaries, transfer function, YCbCr matrix, bit depth | `CVBufferSetAttachment` / surface bulk attachments | CONFIRMED |
| Surface headroom | `kIOSurfaceContentHeadroom`; `CALayer.contentsHeadroom` (`0x18445e1818`) | CONFIRMED API; effect on display headroom SHAPE |
| Layer HDR flags | `CALayer.contentsFormat` (`0x1845e1544`), `wantsExtendedDynamicRangeContent` (`0x184517ea8`), `preferredDynamicRange` (`0x184517e50`), `toneMapMode` (`0x18457f214`), `allowsLimitedHeadroom` (`0x1844bb1c0`), `contentsEDRStrength` (`0x18444c4b80`), `CAMetalLayer.EDRMetadata` (`0x18472ce60`) | CONFIRMED API presence; exact mapping to gates SHAPE |
| Whether the layer/surface is on screen, app foreground | window/layer visibility, idle timer | CONFIRMED (observable in `LAYER_PRESENTATION.md`) |
| Indirect rise of EDR headroom while HDR content is shown | system-managed response to layer headroom | SHAPE |

**App cannot influence (display/global/device state):**

- `CADeviceHasHardwareAcceleratedHDR` (P3), gate B (P9), gate C (P11) - device or global
  defaults.
- `IOMFBDisplay` existence, the backboardd vtable dispatch (P1), the display surfaces
  (P2).
- Display mode, online/awake state, AOD state, framebuffer presence (D1-D3).
- EDID/display attributes (`[0x4e]`, `[0x58]`, Dolby Vision mode list), display HDR mode,
  brightness/ambient-derived headroom (D4-D5).
- HDRProcessing.framework availability (P5), Metal accelerator selection.

An app can raise the odds through P7/P8 and the HDR layer properties, but P1-P3, P9-P11 and
D1-D5 are outside its control. That is the honest boundary of "playing HDR content".

---

## 9. Must the RPU surface be scanned out? (question 3)

Code fact (CONFIRMED): the RPU is fetched from **IOSurface #2**, the second `__IOSurface*`
argument of `tonemap_surface_internal` (`x22`, `0x1845ed484`). In
`IOMFBDisplay::tonemap_surface` this is the second `Surface*` argument's IOSurface
(`0x1847af434: x2 = dst->vfunc(0xa8)()`), and the processor is the display's own
(`this[0x6870]`). The display pipe processes the surfaces handed to it for a display update;
it does not walk the layer tree.

Therefore:

- A composited HDR layer does **not** automatically get its RPU parsed. Compositing writes
  pixels into the scanout surface; IOSurface key/value attachments do not follow pixels.
- The RPU-bearing surface must be the surface the display pipeline passes as IOSurface #2:
  either the app surface is directly scanned out (overlay plane, flipbook, single-layer
  direct scanout), or backboardd copies/propagates the attachment onto the scanout surface.
- Which of those happens is **SHAPE** here: the deciding code is in backboardd, outside this
  QuartzCore image, and `LAYER_PRESENTATION.md` §8 records the same open question.

In the in-process forward-DM arm (`create_surface_with_forward_dm`, `0x1845f0300`) the same
`tonemap_surface_internal` is called with the render-tree surfaces, so the RPU lookup is on
whatever the caller passes as IOSurface #2 there too - the attachment must be on that exact
surface, not merely on some layer in the tree.

---

## 10. Corrections and caveats raised by this pass

1. **Gate A owner.** `0x1845ed7dc` reads `DisplayAttributes[0x49]`, not `this[0x49]`
   (`QUARTZCORE_CONSUMER.md` §1, `INPROC_HDR.md` §3). `this` lives at `[sp+0x98]`; `x19` at
   that point was loaded from `[x29+0x18]` at `0x1845ed564`.
2. **`+0x330` HDR bits.** `INPROC_HDR.md` §6 lists `surface+0x330` bits 7/8/9 as
   `did_gpu_tonemap` / `should_display_tonemap` / `should_hdr_tonemap`. In this 27.0 image
   every `#0x330]` access I found is an 8-byte pointer or double load (for example
   `IOMFBDisplay::can_update` reads `[this+0x330]` as a pointer to the display-state struct,
   then `state+3` and `state+5`). I found no 32-bit flags word test at `+0x330`. Treat that
   line as unverified/SHAPE until re-derived from the actual `CA::Render::Surface` object.
3. **`set_tonemapping_state` is not the HDR processor path.** It programs IOMFB ICC curves
   and matrices; the HDR processor path is the vtable call documented in sections 2-4.
4. **RPU present != RPU parsed, and RPU parsed != RPU processed.** The display-pipe arm logs
   "HDR surface with RPUData unsupported for display tone map" after the parse; the parse
   inside `tonemap_surface_internal` still runs first if gates P7-P12 hold.

---

## 11. Limits

- The backboardd call site into vtable `+0x2b0` was not disassembled here; it is the one hop
  this QuartzCore-only pass cannot prove. Extracting backboardd from the dyld cache
  (`ipsw dyld extract ... /usr/libexec/backboardd`) would close it.
- Gate B/C semantics come from prior docs (`INPROC_HDR.md`, `QUARTZCORE_CONSUMER.md`) and
  were not re-derived from their setters.
- `finish_update` is large and the decompiler returned only part of it; the
  `set_tonemapping_state` call sites (`0x18447ed0c`, `0x18447eec4`) were located by
  disassembly line, not read in full context.
- All of this is static. The runtime values of gates A/B/C and the identity of the surface
  passed as IOSurface #2 need a device receipt to settle.
