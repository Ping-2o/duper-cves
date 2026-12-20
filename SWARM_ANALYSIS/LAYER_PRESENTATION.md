# LAYER_PRESENTATION - why AVSampleBufferDisplayLayer is (not) ready and how the RPU surface reaches backboardd

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> project owner's device and Mac, Apple's publicly-shipped firmware, coordinated disclosure.
> Crash-oracle only; no code execution is attempted. Every claim below is tied to a log line,
> an instruction address or a command receipt; re-verify before trusting.

**Date:** 2026-12-19
**Device build under test:** iPhone 16e (iPhone17,5), iOS 27.0 RC (24A435)
**Mac used for the reproduction:** macOS 27.0 (26A5368g), AVFoundation/QuartzCore of the same release family
**Files touched:** `amskiy/poc_backboardd_rpu.m` (only) and this report.

---

## 0. Short answer

1. **`readyForDisplay` is not the blocker, and the premise "it never becomes ready" is
   contradicted by our own device receipt.** In `amskiy/out/console.log` (run of 2026-12-18
   19:44) the layer is ready from the first poll: `present[enqueue] ... status=1
   readyForDisplay=1` (line 40) and stays `readyForDisplay=1` every second through 29 s. At
   30 s it flips to `status=2 ... AVFoundationErrorDomain Code=-11847 "Operation Interrupted"`
   (line 169) right after `appState` went to `2` (background) at 29 s. The app was almost
   certainly auto-locked/backgrounded; AVFoundation then interrupts the renderer. The old
   watch loop treated that interruption as "presentation failed" and switched to the
   CAContext path, whose `displayId=0` cannot show anything.
2. **The DV key string is correct.** `kHDRProcessingDolbyVisionRPUDataKey` (the key QuartzCore
   actually reads) has the value **`"DolbyVisionRPUData"`**, identical to CoreVideo's
   `kCVImageBufferDolbyVisionRPUDataKey`. Extracted at runtime from HDRProcessing.framework on
   macOS 27.0. Hint 3 is a dead end.
3. **What is not guaranteed is that the RPU-bearing surface reaches the render server.**
   The RPU lives only on the app's IOSurface: `CMVideoFormatDescriptionCreateForImageBuffer`
   copies the colour attachments into the format description but **not** the DV RPU
   (verified on macOS). `AVSampleBufferDisplayLayer` renders through its own opaque buffers
   (its `CALayer.contents` is `nil`), so forwarding of the DV attachments through it is
   unproven. A plain `CALayer` whose `contents` is that exact `IOSurface` forwards the same
   object (verified pointer-equal on macOS). The patch composites that surface in the window
   in addition to the video layer.

---

## 1. Device receipt, re-read

Source: `amskiy/out/console.log` (pulled from the 2026-12-18 run; `kread_backboardd_rpu.log`
on the device). Selected lines:

```
38  present[enqueue]: window=0x1032b90c0 key=1 hidden=0 alpha=1.00 level=0.0 appState=0
39  present[enqueue]: view=... view.window=0x1032b90c0 superlayer=0x107e13840 frame=390x844 bounds=390x844 hidden=0 opacity=1.00
40  present[enqueue]: status=1 readyForDisplay=1 readyForMoreMediaData=1 error=(null)
41  present[enqueue]: toneMapMode=ifSupported preferredDynamicRange=standard contentsHeadroom=4.00 wantsEDR=0
...
168 present[29s]: ... appState=2
169 present[30s]: status=2 readyForDisplay=0 readyForMoreMediaData=1 error=Error Domain=AVFoundationErrorDomain
                 Code=-11847 "Operation Interrupted" ... NSUnderlyingError ... Code=-12084
170 presentation not ready after 30 s - switching to the CAContext path
...
176 CAContext: id=1484823495 displayId=0
```

`UIApplicationState` is `active=0, inactive=1, background=2`, so the app was active
(`appState=0`) while the layer was ready, went background at 29 s, and the renderer was
interrupted at 30 s. `readyForDisplay` therefore tracked the *app's foreground state*, not the
Dolby Vision content. The "30 s" in the task summary is exactly this first interruption, not
30 s of never-ready.

---

## 2. Mac reproduction: what makes `readyForDisplay` true

Harness: a command-line AppKit program (`dslayer.m`, in the session temp dir) that creates a
borderless `NSWindow`, adds an `AVSampleBufferDisplayLayer`, builds a `CMSampleBuffer` with
`CMSampleBufferCreateReadyWithImageBuffer`, enqueues it, runs the run loop and polls
`readyForDisplay` every 250 ms. One mode per process so each starts from a fresh layer.

| mode | frame content | window | timing / attachment | first `readyForDisplay=1` |
|---|---|---|---|---|
| `bgra` | 32BGRA | visible | valid, DisplayImmediately | 0.25 s |
| `plain` | 420v 10-bit | visible | valid, DisplayImmediately | 0.25 s |
| `dv` | 420v 10-bit + `DolbyVisionRPUData`/`DolbyDMVersion`/`DolbyCompatibilityID` on the pixel buffer | visible | valid, DisplayImmediately | 0.25 s |
| `dvfmt` | as `dv`, RPU also in format-description extensions | visible | valid, DisplayImmediately | 0.25 s |
| `nowindow` | 420v 10-bit | **not added to the view** | valid, DisplayImmediately | 0.25 s |
| `notiming` | 420v 10-bit | visible | **invalid timing, no DisplayImmediately** | 0.25 s |
| `timebase` | 420v 10-bit | visible | valid + running `controlTimebase` | 0.25 s |

Observed with:

```
$ ./dslayer bgra|plain|dv|dvfmt|nowindow|notiming|timebase
t=0.25s status=1 ready=1 err=nil
RESULT mode=<mode> ready=1 status=1
```

Conclusions for the Mac twin:

- `readyForDisplay` is **content-independent**: the DV attachments, the 10-bit 420v format,
  valid timing, `DisplayImmediately`, `controlTimebase`, `videoGravity` and even the window
  are not individually required on macOS. Status went to `1` (`Rendering`) and the layer
  became ready on the first poll in every variant.
- Therefore none of the candidate knobs in the task list is a *sufficient* explanation for a
  never-ready layer. On the device the layer was in fact ready (section 1), so this agrees.
- The one thing macOS does not reproduce is the iOS interruption on backgrounding, because
  the test window stayed visible and the process stayed foreground for the 10 s poll.

**Minimal recipe that does make it present** (both platforms, from the above + the device
log): put the layer in a visible window with non-zero bounds, enqueue a valid
`CMSampleBuffer` (420v 10-bit is accepted; `DisplayImmediately` or valid timing), and keep
the app foreground. Everything else is optional.

---

## 3. The DV key string (hint 3)

QuartzCore does not hard-code the key. `load_hdrprocessing_symbols` at `0x1846cb93c`
(macOS 27.0 QuartzCore, extracted at
`.../T/opencode/qc_ext/QuartzCore`) does:

```
0x1846cb94c  x0 = "/System/Library/PrivateFrameworks/HDRProcessing.framework/HDRProcessing"
0x1846cb958  bl dlopen
0x1846cb968  x1 = "kHDRProcessingDolbyVisionRPUDataKey"
0x1846cb970  bl dlsym
0x1846cb978  ldr x8,[x0]            ; the exported CFStringRef global
0x1846cb994  str x8,[0x1e3fd9f80]  ; cached QuartzCore global
```

Resolving the exported symbol in the real HDRProcessing.framework on macOS 27.0 gives:

```
kHDRProcessingDolbyVisionRPUDataKey            = DolbyVisionRPUData
kHDRProcessingDisplayDolbyVisionDMVersionKey   = DisplayDolbyVisionDMVersionKey
kHDRProcessingDolbyVisionHDMIDataKey           = DolbyVisionHDMIData
kCVImageBufferDolbyVisionRPUDataKey            = DolbyVisionRPUData
kCVImageBufferDolbyDMVersionKey                = DolbyDMVersion
kCVImageBufferDolbyCompatibilityIDKey          = DolbyCompatibilityID
kCMSampleAttachmentKey_DisplayImmediately      = DisplayImmediately
```

So the PoC's key (`DolbyVisionRPUData`, resolved from CoreVideo with the same literal
fallback) is exactly the key QuartzCore looks up. **No change is needed here.**

---

## 4. Where the RPU actually is, and what gets forwarded

`dsinspect.m` on macOS 27.0 builds the same 420v 10-bit IOSurface-backed pixel buffer with
the DV + colour attachments and prints:

```
source pixel buffer surface: surface=0x755ad15650 id=43 values=8 rpuLen=64
format extensions: {
    CVBytesPerRow = 1924;
    CVImageBufferColorPrimaries = "ITU_R_2020";
    CVImageBufferTransferFunction = "SMPTE_ST_2084_PQ";
    CVImageBufferYCbCrMatrix = "ITU_R_2020";
    Version = 2;
}
video layer ready=1 status=1
video layer contents = 0x0 class=-
video layer contents is not an IOSurface
plain layer contents=0x755ad15650 (source=0x755ad15650 same=1)
```

Three facts:

1. The RPU is on the **IOSurface property dictionary** (`IOSurfaceCopyAllValues` sees
   `DolbyVisionRPUData`, length 64 here / 337 on the device where the PoC logs
   `surfaceRPU=337 expectedRPU=337`).
2. The **format description does not carry the RPU** even though the pixel buffer does; only
   the colour keys are copied. The PoC's explicit-format attempt is rejected anyway
   (`sample buffer: st=-12743`), so the surviving format description is the image-buffer one,
   which has no RPU extension.
3. `AVSampleBufferDisplayLayer` exposes no contents surface (`nil`); its renderer's internal
   buffers are opaque. A plain `CALayer` set to the surface keeps the **same** `IOSurfaceRef`,
   so its attachments are necessarily what the render server receives.

On the other attachment details: the buffer is `420v` (video range) and no `FullRangeVideo`
extension appears in the format description, so the full-range/field question does not arise;
`kIOSurfaceContentHeadroom=4.0` is present on the surface (the device log reads it back as
`headroom=4`) and changed nothing about readiness in the `dv`/`plain` Mac runs. The only
attachment that matters for the DV consumer is the RPU, and it is present on the surface but
absent from the format description.

This is the one delivery step the PoC did not guarantee: it added the plain surface layer only
`if (!enqueued && pb)`, i.e. never, because the enqueue succeeded.

---

## 5. What backboardd does with the surface (the consumer)

`CA::HDRProcessorInternal::tonemap_surface_internal` (`0x1845ed340` in 27.0) reads the RPU from
the surface, not from the sample buffer or the format description:

```
0x1845ed484  mov x0,x22                 ; x22 = source IOSurface
0x1845ed488  bl  IOSurfaceCopyAllValues
0x1845ed494  ldr x1,[kHDRProcessingDolbyVisionRPUDataKey]
0x1845ed49c  bl  CFDictionaryGetValue
0x1845ed4a0  mov x27,x0                 ; RPU CFData
...
0x1845ed7cc  cbz x27, skip             ; RPU must be non-null
0x1845ed7dc  ldrb w8,[x19,#0x49]; cmp #1  ; gate A
0x1845ed7d4  ldrb w8,[0x1e3fd87a8]     ; gate B (global flag)
0x1845ed7ec  ldrb w8,[0x1e702520a]     ; gate C (global flag)
0x1845ed884  mov x0,x27
0x1845ed888  blraaz x20                ; CMGetDMVersionLevelFromRPU
0x1845ed88c  cmp w0,#3
0x1845ed890  b.gt  0x1845ed8fc         ; DM version > 3 skips the DV post-path
```

Notes:

- The gates are the ones already documented in
  `18_coremedia_ace/QUARTZCORE_CONSUMER.md` §1; this report re-confirms the RPU source
  (`IOSurfaceCopyAllValues`) and the call.
- The `cmp w0,#3; b.gt` is **after** the call: `DolbyDMVersion="4"` (cmv4.0) skips the
  DV-specific post-processing, but the vulnerable parse inside
  `CMGetDMVersionLevelFromRPU` has already run at `0x1845ed888`. So DM version 4 does not
  prevent the parse, it only changes what happens afterwards.
- Because the RPU is read from `IOSurfaceCopyAllValues(x22)`, the surface that must reach this
  function is the one carrying the attachment - exactly the app surface the plain layer
  forwards.

---

## 6. Root cause and the fix

**Root cause of the symptom in the receipt:** the layer *was* presenting; the app went to the
background at 29 s (auto-lock), AVFoundation interrupted the layer at 30 s, and the watch loop
abandoned the working UI path for a `CAContext` with `displayId=0`, which cannot display
anything. The DV key, the 10-bit format, timing, `DisplayImmediately` and the window were all
already correct.

**Root cause of "backboardd never sees the RPU" (delivery):** the RPU exists only on the app's
IOSurface. The video layer's internal render buffers are opaque, so nothing guarantees that
surface (and its attachments) is the one composited. The direct route - a `CALayer` whose
`contents` is the surface - was never used because it was gated on enqueue failure.

**Patch to `amskiy/poc_backboardd_rpu.m` (single file):**

1. `compositeSurfaceOf:` - a persistent corner-thumbnail `CALayer` whose `contents` is the
   exact RPU-bearing IOSurface is added next to the video layer on every submit (not only on
   enqueue failure). The video layer is never fully occluded.
2. `setIdleTimerDisabled:YES` on `UIApplication` at launch, so the display does not auto-lock
   and background the app mid-run.
3. `watchPresentation:` now distinguishes "never ready" from "was ready, then interrupted":
   it re-enqueues the retained sample buffer when `status == 2`, and only falls back after 10
   consecutive down seconds if the layer was never ready, or 30 if it had been ready. A
   transient interruption no longer tears down a presenting layer.
4. The `CAContext` fallback now always adds the surface layer as well (it used to add it only
   when the video enqueue failed), and logs the video layer's `readyForDisplay`.

Nothing else in the repository was modified.

---

## 7. Check result

iOS syntax and link checks (the same commands as `BACKBOARD_RPU_DELIVERY.md` §5):

```
$ xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
    -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_backboardd_rpu.m
(no output, exit 0)

$ xcrun --sdk iphoneos clang -fobjc-arc -isysroot $(xcrun --sdk iphoneos --show-sdk-path) \
    -miphoneos-version-min=17.0 -framework Foundation amskiy/poc_backboardd_rpu.m -o bb_rpu_link
$ file bb_rpu_link
bb_rpu_link: Mach-O 64-bit executable arm64
```

Mac-side reproduction checks (same commands, summarized in sections 2-4):

```
dslayer  bgra|plain|dv|dvfmt|nowindow|notiming|timebase  -> ready=1 status=1 in all modes
dsinspect -> format extensions carry colour keys only; surface carries the RPU;
             video layer contents=nil; plain layer contents == source IOSurface
```

---

## 8. Limits / falsifiers

- The device run after this patch has not happened; the interruption and auto-lock link is
  inferred from `appState=2` at 29 s immediately followed by `-11847` at 30 s. The idle-timer
  change is the direct countermeasure but needs a device receipt.
- Whether `AVSampleBufferDisplayLayer` forwards the source surface's attachments internally
  is **unproven** (its buffers are opaque). The patch sidesteps the question by compositing
  the exact surface; it does not prove the video layer would have lost it.
- The HDRProcessor gates (B/C global flags, `[this+0x49]`) are not decoded to their source
  settings here; if they are off for this content, the tonemapper will not call
  `CMGetDMVersionLevelFromRPU` even with the surface present. That would be the next receipt to
  chase (the existing `19_data_only` reports analyse the post-call consumers).
- The CAContext fallback still has `displayId=0`; it is kept only as a last resort and remains
  unable to present. The primary path no longer falls into it on a transient interruption.
