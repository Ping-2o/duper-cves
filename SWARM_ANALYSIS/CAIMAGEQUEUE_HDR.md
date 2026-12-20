# CAIMAGEQUEUE_HDR - the most direct app-callable way to hand an RPU-bearing IOSurface to the render server (QuartzCore 27.0)

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim carries an
> address or a command receipt; re-verify before trusting. Static analysis only - nothing was
> run on a device.

**Question (from the parent session).** `backboardd`'s
`CA::HDRProcessorInternal::tonemap_surface_internal` reads the Dolby Vision RPU from the
IOSurface attachment `kHDRProcessingDolbyVisionRPUDataKey`. Our delivery through
`AVSampleBufferDisplayLayer` enqueues into opaque internal buffers, so the RPU-bearing
surface may never reach that code. Which app-callable API (`CAImageQueue`,
`CARenderServer*`, `CAContext`, `CALayer.contents`, `CARenderer`, private SPI) hands the
*exact* IOSurface - and therefore its attachments - to the render server?

**Binaries (all shipped, iOS 27.0 RC 24A435):**

| Tag | Path |
|---|---|
| QC-270 | `<workdir>/qc_ext/QuartzCore` (Mach-O arm64e, base `0x1843e7000`) |
| Cache | `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*` |

Tools: `zword` 0.2.x (own store, e.g. `$TMPDIR/zword_ciq`; the receipts below use
`S=$TMPDIR/zword_ciq`), `nm`, `otool`, `strings`.

Grades: **PROVEN** = instruction-level receipt for the exact edge; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist in the code.

---

## 0. Verdict

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Can an app hand an IOSurface to the render server through a documented object? | **YES** - `CALayer.contents` accepts a raw `IOSurface`, a `CAIOSurface`, a `CVPixelBuffer`, or a `CAImageQueue`; each becomes a `CA::Render::Surface`/`ImageQueue` in the layer tree | **CONFIRMED** (surface branches PROVEN; the final `setContents` -> `CA_copyRenderValue` msgSend edge is not instruction-traced) |
| 2 | Does the app's exact IOSurface survive (attachments intact)? | **YES** - the surface is wrapped, never copied: `Render::Surface` keeps the IOSurface at `+0x88`; the image queue transfers an IOSurface **Mach port** and the server does `IOSurfaceLookup` on the ID | **PROVEN** |
| 3 | Where does the RPU live? | **IOSurface attachment** (`kHDRProcessingDolbyVisionRPUDataKey`), read with `IOSurfaceCopyValue`/`IOSurfaceCopyAllValues`; **not** in CAImageQueue flags | **PROVEN** |
| 4 | Does the render server read the RPU from that surface? | **YES** - `Updater::prepare_layer` does `IOSurfaceCopyValue(surface->IOSurface, RPUKey)` and gates on it via `can_display_tonemap` / `is_hdr10plus_screen_recording` | **PROVEN** |
| 5 | Is `tonemap_surface_internal` reached from there? | The display path `IOMFBDisplay::tonemap_surface` -> HDR processor -> `HDRProcessorInternal::tonemap_surface` -> `tonemap_surface_internal` exists; the exact runtime trigger (display capability, headroom, chosen accelerator) is not settled statically | **CONFIRMED** (chain) / **SHAPE** (trigger) |
| 6 | Best app-side sequence | `CAImageQueue` with `CAImageQueueRegisterIOSurfaceBuffer` + `CAImageQueueInsertImage`, then `layer.contents = queue` (or simply `layer.contents = surface`) | **CONFIRMED** (surface handoff) |

Short version: **a layer's `contents` is the shortest app-callable route that puts the exact
IOSurface into the render tree. The `CAImageQueue` variant is the one that also instantiates
the per-queue HDR processor (`ImageQueue::hdr_processor`). RPU carriage is on the surface, not
on the queue, so both variants preserve it; only the HDR-processor plumbing differs.**

---

## 1. App-callable surface inventory

`-[NSObject(CARenderValue) CA_copyRenderValue]` (`0x1844db21c`) is the conversion hook that
`CALayer.contents` uses; it calls `CA::Render::copy_render_value` (`0x1844dac80`). The CF type
of the contents object selects the branch, and `CA::Render::initialize_types`
(`____ZN2CA6RenderL16initialize_typesEv_block_invoke`, `0x18451db2c`) shows exactly which type
each branch is:

| Contents object | Type global | Source of type | What CA builds | Evidence |
|---|---|---|---|---|
| `IOSurfaceRef` | `surface_type` | `IOSurfaceGetTypeID` (`0x188150850`) | `CA::Render::Surface::Surface(s, w,h, fourcc, ...)` around the **exact** surface | `copy_render_value` branch; ctor `0x184532c60` |
| `CAIOSurface` | `caiosurface_type` | `CAIOSurfaceGetTypeID` (`0x184630638`) | `Render::Surface` around `*(CAIOSurface+0x10)` (its IOSurface), `+0x74 = 3` | `copy_render_value` branch |
| `CVPixelBufferRef` | `cvpixelbuffer_type` | `CVPixelBufferGetTypeID` | `CVPixelBufferGetIOSurface` then `Render::Surface` | `copy_render_value` branch |
| `CAImageQueueRef` | `queue_type` | `CAImageQueueGetTypeID` (`0x18475b064`) | `CAImageQueueCopyRenderValue` (`0x184584e20`) -> `CA::Render::ImageQueue` (`0x18455ba34`) + `Context::add_image_queue` | `copy_render_value` -> `CAImageQueueCopyRenderValue` |
| `CABackingStore`, `CGImage`, ... | `backing_type`, `image_type` | - | backing/image objects (not surfaces) | `copy_render_value` |

The full app-callable inventory, with what each does to the surface:

| API | Visibility | Surface handling | Grade |
|---|---|---|---|
| `CALayer.contents` (`-[CALayer setContents:]` `0x1843fb8dc`) | **public** property; IOSurface/queue value types undocumented | exact surface wrapped (`Render::Surface`/`Render::ImageQueue`); `CA::Layer::prepare_contents` (`0x1844d3a8c`) sends `CA_prepareRenderValue` to non-CGImage contents, and `CA_copyRenderValue` (`0x1844db21c`) tail-calls `copy_render_value` | **CONFIRMED** |
| `CATransaction` (`+begin/+commit/+flush`) | **public** | commits the layer tree (all contexts) to the render server | **PROVEN** (mechanism) |
| `CAMetalLayer` / `CAMetalDrawable` | **public** | `-[CAMetalLayer init]` (`0x1845693a4`) creates a `_CAImageQueue` (`CAImageQueueCreate_(0, 6)`); `register_drawable` (`0x18453287c`) registers the drawable surface; `layer_private_present_impl` (`0x184540a34`) calls `CAImageQueueInsertImage_(queue, 3, drawable)` | **PROVEN** |
| `CAImageQueueCreate` (`0x1845861ac`) | private C SPI (exported) | creates `_CAImageQueue` + shmem ring; width/height at `+0x20/+0x24` | **PROVEN** |
| `CAImageQueueRegisterIOSurfaceBuffer` (`0x184532b08`) | private C SPI (exported) | `Render::Surface` from the exact IOSurface, then `register_buffer` | **PROVEN** |
| `CAImageQueueRegisterCVImageBuffer` (`0x18475a6a0`) | private C SPI (exported) | `CVPixelBufferGetIOSurface` -> `Render::Surface` -> `register_buffer` | **PROVEN** |
| `CAImageQueueRegisterBuffer` / `RegisterPixelBuffer` (`0x18475aa20` / `0x18475a050`) | private C SPI (exported) | **copies** raw bytes into a new `Render::Shmem` - does not preserve an app IOSurface | **PROVEN** (not the path) |
| `CAImageQueueInsertImage` (`0x184759e84`) / `...WithRotation` (`0x18457d43c`) | private C SPI (exported) | writes the image record (surface ID, flags, time) into the shmem ring | **PROVEN** |
| `CAImageQueueSetFlags` (`0x1845721d4`) | private C SPI (exported) | 64-bit flags in shmem header `+8` | **PROVEN** |
| `CAImageQueueSetEDRDeadline` (`0x1845724cc`) | private C SPI (exported) | writes a 64-bit deadline at shmem `+0x88` | **PROVEN** |
| `CAImageQueueSetEnhancementMode` (`0x18475af50`) | private C SPI (exported) | byte at shmem `+0x66` | **PROVEN** |
| `CAImageQueueCopyRenderValue` (`0x184584e20`) | internal (called from `copy_render_value`) | builds the `Render::ImageQueue` and attaches it to the context | **PROVEN** |
| `CAContext` (`+remoteContextWithOptions:` `0x18451f560`, `setLayer:` `0x1845201a8`, `setLevel:`, `createImageSlot:hasAlpha:` `0x1847c6e54`, `setObject:forSlot:` `0x18453005c`, `invalidate`) | private ObjC SPI | remote context whose layer tree the server composites; image slots transfer objects by slot | **PROVEN** (tree), **SHAPE** (slot path) |
| `CARenderServerRenderLayer` (`0x1846dbdb0`), `CaptureLayer` (`0x1846dc050`), `RenderDisplay*`, `CaptureDisplay*` | exported C SPI | take a server **layer ID** and display ID; **no app surface argument** | **REFUTED** as surface submission |
| `CARenderServerSetRootQueue` (`0x1846dce8c`) | exported C SPI | despite the name it installs a **dispatch/workloop queue** (`CA::L::root_queue`, `0x1847ccc84`), not a `CAImageQueue` | **REFUTED** as image submission |
| `CARenderer` (`+rendererWithMTLTexture:options:` `0x1847d7914`, `render` `0x1847d8254`) | QuartzCore class (not in the public iOS SDK) | renders a layer tree into an **app-provided destination texture**; does not submit to the render server | **REFUTED** |
| `AVSampleBufferDisplayLayer` (AVFoundation) | **public** | out of scope here; its internal buffers are the opacity problem this note works around | - |

---

## 2. How the surface and the HDR metadata travel

### 2.1 The surface object, not a copy

`CA::Render::Surface::Surface(IOSurface*, ...)` (`0x184532c60`) sets the object type byte
`+0xc = 0x3b` and stores the IOSurface pointer at **`+0x88`**. It also reads the surface's
own attributes at construction (`IOSurfaceGetWidth/Height/PixelFormat/ProtectionOptions`,
`CA::Render::iosurface_get_edr_factor`). So the render-tree object points at the same
kernel IOSurface the app created - attachments included.

### 2.2 The image queue path is a port transfer, not a copy

`CAImageQueueRegisterIOSurfaceBuffer(queue, surface, flags)` (`0x184532b08`) builds that
`Render::Surface` and calls `register_buffer` (`0x184534230`). When the queue has a client
port (`queue->+0x50` set by `CA::Render::ImageQueue::set_client_port` from the render
context, `0x184455bbdc`), `register_buffer`:

* calls `IOSurfaceCreateMachPort` (`0x188150720`) on the surface,
* builds an XPC message with keys **`"iosurfacePort"`** and **`"iosurfaceRenderId"`**
  (`xpc_dictionary_set_mach_send` `0x188151310`), and sends it to the render server.

On the server side, `update_image_sample` (`0x18444ea20`) starts with
`IOSurfaceLookup` (`0x1881508e0`) on the ID from the shared ring, then
`IOSurfaceInitDetachModeCode`/`SetDetachModeCode`. `IOSurfaceLookup` returns the same global
surface object, so every attachment set by the app is visible in `backboardd`.

`CAImageQueueInsertImage_` (`0x1845418b8`) itself, for the drawable image type (3), looks up
the `Render::Surface` in the queue hash table, checks `type == 0x3b`, takes `surface->+0x88`,
`CFRetain`s it, calls `IOSurfaceIncrementUseCount` (`0x1881508a0`) and
`IOSurfaceGetID` (`0x1881507f0`), and stores the **ID** in the image record (`v14[0xe]`).

### 2.3 Where each HDR datum is carried

| Datum | Carrier | Evidence |
|---|---|---|
| Dolby Vision RPU | IOSurface attachment `kHDRProcessingDolbyVisionRPUDataKey` | read at `0x1845ed494` in `tonemap_surface_internal`, at `0x184441cec` in `prepare_layer`, and in 6 other HDR functions (see §3.4) |
| Surface EDR factor / headroom | IOSurface attachment read by `CA::Render::iosurface_get_edr_factor` at `Render::Surface` construction (`+0x9c`) | `0x184532c60` |
| Layer headroom / EDR strength / max EDR / tone-map mode | `CALayer` properties: `setContentsHeadroom:` (`0x1845e1818`, atom `0x93`), `setContentsEDRStrength:` (`0x184594f54`, atom `0x8c`), `setContentsMaximumDesiredEDR:` (`0x1845b3b34`, atom `0x94`), `setToneMapMode:` (`0x1845b3970`) | setters |
| HDR10/HLG mastering metadata | `+[CAEDRMetadata setMetadata:onSurface:]` (`0x1847904ac`) writes IOSurface values with `IOSurfaceSetValue` (`0x18814cd20`); it does **not** write the Dolby RPU key | decompilation |
| EDR deadline | CAImageQueue shmem header `+0x88` | `0x1845724cc` |
| Generic queue flags | CAImageQueue shmem header `+8` | `0x1845616b0`, `0x18475ab64` |
| RPU in queue flags? | **No** - no RPU/HDR metadata field exists in the queue image record; the record carries time, ID, flags, size | `0x1845418b8` |

The "contents dictionary" question: `CALayer.contents` is a single object, not a dictionary.
The only dictionary involved is the IOSurface's attachment dictionary, read by
`IOSurfaceCopyAllValues` in `tonemap_surface_internal`.

---

## 3. Render-server trace

### 3.1 `Updater::prepare_layer` reads the RPU off the content surface

`CA::Render::Updater::prepare_layer` (`0x184438980`):

```
0x184441c60  ldr  x8, [x19, #0x100]        ; resolved content surface (Render::Surface)
0x184441c64  ldr  x24, [x8, #0x88]         ; its IOSurface
0x184441c98  bl   IOSurfaceGetBulkAttachments
0x184441cec  bl   IOSurfaceCopyValue(x24, kHDRProcessingDolbyVisionRPUDataKey)
0x184441e78  bl   CFDictionaryGetValue(...)
```

### 3.2 Two HDR gates keyed on that surface

```
0x184443ac8  ldr  x8, [x19, #0x100]
0x184443acc  ldr  x0, [x8, #0x88]
0x184443ad0  bl   CA::CAHDRProcessor::can_display_tonemap            ; 0x1846ce038
0x184443ad4  tbz  w0, #0, 0x184443b80
0x184443ad8  ldr  x0, [x19, #0x100]
0x184443adc  bl   CA::CAHDRProcessor::is_hdr10plus_screen_recording  ; 0x1846ce174
...
0x184443bd4  ldr  x8, [x19, #0x100]
0x184443bdc  ldr  x0, [x8, #0x88]
0x184443be0  bl   CA::CAHDRProcessor::can_display_tonemap            ; second call on the same surface
```

`can_display_tonemap` (`0x1846ce038`) does `IOSurfaceGetBulkAttachments` and then
`IOSurfaceCopyAllValues` + `CFDictionaryGetValue(kHDRProcessingDolbyVisionRPUDataKey)`:
when the RPU is present it returns 0, steering the update into the other HDR branch. So RPU
presence on the surface is an explicit input to the server's HDR routing.

### 3.2b `ImageQueue::hdr_processor`

`CA::Render::ImageQueue::hdr_processor(CA::Render::Context*)` (`0x18445867c`) lazily creates and
caches the per-queue HDR processor (`this+0x1b8`). It is called from:

* `Updater::prepare_layer0` (`0x184420e4c`): call sites `0x184422828`, `0x184422894`
  (`x28` is the `Render::ImageQueue` - proven by `[x28+0x1fc]`, `ImageQueue::flush_cache`
  at `0x1844227c0`, and the `+0x1a` type of its child object);
* `Updater::prepare_layer` (`0x184438980`): call site `0x184428004`, immediately followed by
  `blraa [vtable+0x30]` = `HDRProcessorInternal::configure_display_pipe_tonemap`
  (`0x1846cd240`) with the `Render::Surface` (`type 0x3b`) and the update as arguments.

The `HDRProcessorInternal` vtable (`0x1e90047a0`) decoded from the cache pointers:

| slot | target | name |
|---|---|---|
| +0x20 | `0x1846ccf0c` | `tonemap_surface` |
| +0x28 | `0x1845ef74c` | `create_surface_with_forward_dm` |
| +0x30 | `0x1846cd240` | `configure_display_pipe_tonemap` |
| +0x38 | `0x184450b1c` | `supports_rotation_transforms` |
| +0x40 | `0x18445d330` | `supports_scaling_transforms` |
| +0x48 | `0x1845ef63c` | `prefers_async` |
| +0x50 | `0x1845bf5dc` | `release_surface_pool` |

### 3.3 `set_hdr_processor` and the display path

`CA::WindowServer::IOMFBDisplay::copy_surface` (`0x1845c8ff0`) at `0x1845c9144` calls
`CA::WindowServer::Surface::set_hdr_processor(dst, src->+0x58)` (`0x1845c9800`), i.e. the HDR
processor attached to the layer's `Render::Surface` is propagated to the display's surface.

`CA::WindowServer::IOMFBDisplay::tonemap_surface` (`0x1847af320`) then invokes the HDR
processor's virtual method with the source and destination IOSurfaces (obtained through the
`Surface` vtable accessor at `+0xa8`). `CA::HDRProcessorInternal::tonemap_surface`
(`0x1846ccf0c`) calls `tonemap_surface_internal` (`0x1845ed340`) at `0x1846cd0d8` and
`0x1846cd130` (PROVEN by callee list).

`CA::WindowServer::IOMFBDisplay::swap_hdr_metadata` (`0x184479dd8`) is called from
`finish_update` (`0x184471af8`, site `0x1844737d4`) and `clone_update` (`0x1847b0eb8`, site
`0x1847b31e0`). It handles HDR10+ SEI metadata from the update (HDRProcessing conversion and
IOMFB metadata push); the Dolby RPU attachment is not read here.

### 3.4 RPU key cross-references in the HDR code

`zword xrefs 0x1e3fd9f80` lists data reads in:
`prepare_layer`, `tonemap_surface_internal` (3 sites), `create_surface_with_forward_dm`,
`output_pixel_format`, `get_config`, `should_switch_accelerator`,
`configure_display_pipe_tonemap`, `can_display_tonemap` - i.e. the RPU is a first-class input
across the HDR decision, not only at the final tonemap call.

---

## 4. Recommended minimal app-side sequence

### 4.1 Variant A - image queue (recommended: it instantiates the HDR processor)

```c
// private C SPI, exported from QuartzCore
CAImageQueueRef q = CAImageQueueCreate(width, height, capacity /* e.g. 3 */);

// attach the RPU to the exact surface we own
IOSurfaceSetValue(surface, CFSTR("HDRProcessingDolbyVisionRPUDataKey"), rpuData);

// register the surface in the queue (no copy)
uint64_t image = CAImageQueueRegisterIOSurfaceBuffer(q, surface, 0);

// publish a frame
CAImageQueueInsertImage(q, CACurrentMediaTime(), image, 0, /* ... */ 0);

// optional HDR hint on the queue itself
CAImageQueueSetEDRDeadline(q, deadline);

// public property, private value type
layer.contents = (__bridge id)q;   // -> CAImageQueueCopyRenderValue -> Render::ImageQueue
[CATransaction commit];
```

Receipts for each hop: `copy_render_value` `queue_type` branch -> `CAImageQueueCopyRenderValue`
(`0x184584e20`) -> `Render::ImageQueue` (`0x18455ba34`) -> `Context::add_image_queue`;
`register_buffer` sends the IOSurface Mach port; `prepare_layer0` calls
`ImageQueue::hdr_processor`.

### 4.2 Variant B - direct surface contents (shortest)

```c
IOSurfaceSetValue(surface, CFSTR("HDRProcessingDolbyVisionRPUDataKey"), rpuData);

layer.contents = (__bridge id)surface;   // copy_render_value surface_type branch
layer.contentsHeadroom = 1.0f;           // private CALayer property
layer.contentsMaximumDesiredEDR = 1.0f;  // private CALayer property
layer.toneMapMode = CAToneMapModeAutomatic; // private getter/setter, exported constants
[CATransaction commit];
```

`copy_render_value` wraps the raw IOSurface with `Render::Surface`; `prepare_layer` then reads
the RPU from `surface->+0x88`. This path does not create an `ImageQueue`, so it relies on the
display-pipe HDR processor (`IOMFBDisplay::tonemap_surface` creates one with
`CAHDRProcessor::new_hdr_processor` when `display+0xd0e == 0`).

### 4.3 Public vs private

| Call | Public? |
|---|---|
| `CALayer.contents`, `CATransaction` | **public** |
| `CAMetalLayer` / `CAMetalDrawable` | **public** |
| `IOSurfaceCreate`, `IOSurfaceSetValue` | private framework on iOS (public on macOS) |
| `CAImageQueue*` C API | **private** (exported SPI) |
| `CALayer.contentsHeadroom/contentsEDRStrength/contentsMaximumDesiredEDR/toneMapMode` | **private** |
| `CAContext`, `CARenderer`, `CARenderServer*` | **private** on iOS |
| `CAEDRMetadata` | QuartzCore class (private on iOS) |

### 4.4 What actually guarantees the RPU surface reaches the HDR processor

* The surface handoff itself is guaranteed by both variants (same IOSurface object).
* The HDR **trigger** is not: it depends on display capability
  (`CADeviceHasHardwareAcceleratedHDR`), headroom/display attributes, layer visibility, and
  which accelerator `should_switch_accelerator` picks. Variant A exercises the
  `ImageQueue::hdr_processor` object that the rest of the HDR code is built around, so it is
  the better basis for a runtime oracle.
* A runtime receipt (breakpoint on `0x1845ed340` with the surface ID logged, or on
  `0x1846ce038`) is the only way to turn the trigger from SHAPE to PROVEN.

---

## 5. Open items

1. **Runtime receipt** that a `CAImageQueue`-delivered surface reaches `0x1845ed340` with the
   RPU attachment present. Static analysis cannot settle the accelerator/headroom branch.
2. Which exact vtable hop connects `IOMFBDisplay::tonemap_surface` (`0x1847af320`) to
   `HDRProcessorInternal::tonemap_surface` (`0x1846ccf0c`) - the wrapper class in between was
   not resolved slot by slot.
3. Whether `AVSampleBufferDisplayLayer` registers the sample's own `CVPixelBuffer` in its
   queue (`CAImageQueueRegisterCVImageBuffer`) or copies into an internal pool. If it
   registers the same buffer, attaching the RPU to that pixel buffer's IOSurface would be
   enough; if it copies, Variant A/B is required.
4. Whether the per-image queue flags in `CAImageQueueInsertImage` include an HDR bit. No
   named constants are present in this binary; only the generic 64-bit flag word was proven.

---

## 6. Reproduce

```bash
S=$TMPDIR/zword_ciq
QC=<workdir>/qc_ext/QuartzCore
CACHE="<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"

# layer contents type dispatch (surface / CAIOSurface / queue / CVPixelBuffer)
zword decompile "$QC" 0x1844dac80 --text --store $S
# type globals: surface_type = IOSurfaceGetTypeID, caiosurface_type = CAIOSurfaceGetTypeID, queue_type = CAImageQueueGetTypeID
zword decompile "$QC" 0x18451db2c --text --store $S
# exact-surface wrapping and +0x88
zword decompile "$QC" 0x184532c60 --text --store $S
# queue -> Render::ImageQueue
zword decompile "$QC" 0x184584e20 --text --store $S
# server-side surface lookup by ID
zword decompile "$QC" 0x18444ea20 --text --store $S
# RPU reads and HDR gates in the updater
zword instructions-at 23d734e1de1a748adeb10f07bd909a3d08a3a6fb33f46e9007138693b5977a3e 0x184441c60 --count 40 --store $S
zword instructions-at 23d734e1de1a748adeb10f07bd909a3d08a3a6fb33f46e9007138693b5977a3e 0x184443ac8 --count 20 --store $S
# RPU key xrefs
zword xrefs "$QC" 0x1e3fd9f80 --store $S
# display -> tonemap_surface_internal
zword callees "$QC" 0x1846ccf0c --store $S
zword decompile "$QC" 0x1845c8ff0 --text --store $S
# resolve shared-cache stubs used above
zword dyld-cache "$CACHE" resolve --address 0x1881508e0 --image QuartzCore --store $S  # IOSurfaceLookup
zword dyld-cache "$CACHE" resolve --address 0x188150720 --image QuartzCore --store $S  # IOSurfaceCreateMachPort
```
