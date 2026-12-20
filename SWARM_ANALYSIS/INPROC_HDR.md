# INPROC_HDR - can our own app invoke `CA::HDRProcessorInternal::tonemap_surface_internal` in-process?

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim below carries an
> address or a zword receipt; re-verify before trusting. Static analysis only - nothing here
> was run on a device.

**Question.** Is the Dolby-Vision RPU consumer
`CA::HDRProcessorInternal::tonemap_surface_internal` (27.0 `0x1845ed340`) reachable inside an
app process (CARenderer / local CAContext / CALayer HDR), or is every caller a
WindowServer/backboardd path?

**Inputs.** QuartzCore 27.0 (arm64e dyld-cache image, base `0x1843e7000`, zword
import `QuartzCore_27_0`, binary id `23d734e1...7a3e`); dyld cache
`<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*`;
iPhoneOS 27.2 SDK headers for the public API surface.

**Grades.** PROVEN = instruction-level receipt; CONFIRMED = several independent static
facts agree; SHAPE = plausible, trigger not established; REFUTED = the path does not exist.

---

## 0. Verdict

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Direct callers of `tonemap_surface_internal` | `create_surface_with_forward_dm` (`0x1845ef74c`) and `tonemap_surface` (`0x1846ccf0c`) only | PROVEN (`zword callers`) |
| 2 | Callers of the `tonemap_surface` virtual (vtable +0x10) | **Only** `CA::WindowServer::IOMFBDisplay::tonemap_surface` (`0x1847af320`, call at `0x1847af478`) | PROVEN (single `movk #0x1873,lsl #48` in the whole binary) |
| 3 | Callers of the `create_surface_with_forward_dm` virtual (vtable +0x18) | `CA::Render::Updater::prepare_layer` (x2), `CA::OGL::render_contents_background`, `CA::OGL::capture_detached`, `CA::OGL::composite_detached` | PROVEN (five `movk #0x573a,lsl #48` sites) |
| 4 | Is there an in-process path to +0x18? | **YES** - `-[CARenderer beginFrameAtTime:timeStamp:]` constructs `CA::Render::Update` and calls `Update::add_context` -> `prepare_layer`; `-[CARenderer render]` calls `CA::OGL::render` -> `Renderer::render` -> `render_layers` -> (`LayerNode::apply` virtual) -> `render_contents_background` | PROVEN calls / CONFIRMED one virtual hop (CARenderer is public API) |
| 5 | Does that path parse the RPU? | `tonemap_surface_internal` reads `DolbyVisionRPUData` from `IOSurfaceCopyAllValues(source)` and calls `CMGetDMVersionLevelFromRPU` - the same parse the backboardd path reaches | PROVEN (function body) / gates at runtime |
| 6 | Display-pipe tonemap in-process | **NO** - `IOMFBDisplay::tonemap_surface` needs the IOMFB display object, which only exists in WindowServer/backboardd | PROVEN (IOMFB class) |

**Grade: IN-PROCESS-HDR = YES** (the GPU/Metal "forward display management" tonemap is
reachable from an app via public `CARenderer`; the display-pipe variant is server-only). The
runtime gates that decide whether a *given* surface reaches the RPU parse are listed in §6 and
are what the PoC instruments.

Short version: **the RPU parser is not a backboardd-only function.** The same C++ method is
invoked by the in-process OpenGL/Metal renderer and by the in-process render-tree preparer that
CARenderer drives. What was missing before was the display object, not the code.

---

## 1. The caller graph (27.0 QuartzCore, arm64e slice)

`zword callers 0x1845ed340`:

```
CA::HDRProcessorInternal::tonemap_surface_internal   0x1845ed340
  <- CA::HDRProcessorInternal::create_surface_with_forward_dm   0x1845ef74c   call 0x1845f0300
  <- CA::HDRProcessorInternal::tonemap_surface                   0x1846ccf0c   calls 0x1846cd0d8, 0x1846cd130
```

The two callers are **virtual methods** of `CA::HDRProcessorInternal` (vtable
`__ZTVN2CA20HDRProcessorInternalE` at `0x1e90047a0`, object vptr `0x1e90047b0`, built by
`CA::CAHDRProcessor::new_hdr_processor` `0x184585fac`, which signs `0x1e90047b0`):

| vtable slot | offset from vptr | function |
|---|---|---|
| 2 | +0x10 | `tonemap_surface` (`0x1846ccf0c`) |
| 3 | +0x18 | `create_surface_with_forward_dm` (`0x1845ef74c`) |
| 4 | +0x20 | `configure_display_pipe_tonemap` (`0x1846cd240`) |
| 5 | +0x28 | `supports_rotation_transforms` (`0x184450b1c`) |
| 6 | +0x30 | `supports_scaling_transforms` (`0x18445d330`) |
| 7 | +0x38 | `prefers_async` (`0x1845ef63c`) |
| 8 | +0x40 | `release_surface_pool` (`0x1845bf5dc`) |

Because both entries are virtual, `zword callers` shows nothing above them. The call sites
were recovered from the arm64e pointer-auth discriminators (`movk x16, #<disc>, lsl #48` before
`blraa`), which are compile-time constants per (vtable entry, key):

- slot +0x10: exactly **one** `movk #0x1873` in the binary, at `0x1847af478`, inside
  `CA::WindowServer::IOMFBDisplay::tonemap_surface` (`0x1847af320`).
- slot +0x18: exactly **five** `movk #0x573a` sites:
  `0x18444253c`, `0x184442d88` (`CA::Render::Updater::prepare_layer`, `0x184438980`),
  `0x18448f134` (`CA::OGL::render_contents_background`, `0x18448e224`),
  `0x184555718` (`CA::OGL::capture_detached`),
  `0x18463698c` (`CA::OGL::composite_detached`).

The `tonemap_surface` object graph is therefore:

```
CA::HDRProcessorInternal::tonemap_surface            (display pipe only)
  <- CA::WindowServer::IOMFBDisplay::tonemap_surface 0x1847af320
       needs IOMFBDisplay (WindowServer process)
```

and the forward-DM graph is:

```
CA::HDRProcessorInternal::create_surface_with_forward_dm
  <- CA::Render::Updater::prepare_layer          (render-tree preparation)
  <- CA::OGL::render_contents_background         (in-process GL/Metal renderer)
  <- CA::OGL::capture_detached / composite_detached
```

---

## 2. Why the forward-DM path is in-process

### 2.1 CARenderer drives `CA::Render::Update::add_context`

`-[CARenderer beginFrameAtTime:timeStamp:]` is `0x1847d7db4`. `zword callees` on it returns:

```
0x184436544  CA::Render::Update::Update           (constructor)
0x184448320  CA::Render::Update::add_context
0x18445c1f4  CA::Render::Update::added_all_contexts
0x18447c740  CA::Render::Update::~Update
```

and `zword callers 0x184445f94` (`Update::add_context(...)`) lists
`CA::Render::Updater::prepare_layer` (`0x184438980`) among its callers, with
`prepare_layer` in turn calling the HDR processor's slot +0x18 (`0x18444253c`,
`0x184442d88`). CARenderer is a public QuartzCore class (`CARenderer.h` in the
iPhoneOS 27.2 SDK).

### 2.2 CARenderer drives the OGL renderer

`-[CARenderer render]` (`0x1847d8254`) ends in `CA::OGL::render(v4->field_20, v4->field_50)`
(`CA::OGL::render` = `0x184626fd0`), whose callee chain is
`CA::OGL::Renderer::render` (`0x184451930`) -> `CA::OGL::render_layers` (`0x18449165c`), the
render-tree walk. `CA::OGL::LayerNode::apply` (`0x1844926b0`) is a virtual node method that
calls `CA::OGL::render_contents_background` (`0x18448e224`), which calls the HDR processor's
slot +0x18 at `0x18448f134`. (The walk -> `apply` hop is a virtual dispatch, so it is
CONFIRMED rather than instruction-proven; every other hop is a direct call.)

The exact instruction sequence at the OGL call site (zword instruction window):

```
0x18448f0ac  ldr  x26, [x19, #0x80]        ; surface
0x18448f0d4  add  x8, x16, #0x130
0x18448f0d8  ldr  x9, [x16, #0x130]        ; surface vmethod +0x130
0x18448f0e8  blraa x9, x17
0x18448f118  mov  x0, x28                  ; this = HDRProcessorInternal
0x18448f11c  mov  x1, x26                  ; Render::Surface*
0x18448f120  mov  x2, x25                  ; Render::Update*
0x18448f10c  add  x9, x19, #0x230
0x18448f110  orr  x3, x9, #0x8             ; DisplayAttributes* | 8
0x18448f134  movk x16, #0x573a, lsl #48
0x18448f138  blraa x8, x16                 ; create_surface_with_forward_dm
0x18448f150  bl   0x184636484             ; Surface::set_tonemapped_surface
```

`x28` is the HDR processor held by the surface (`[x26 + 0x18]`, a refcounted
`HDRProcessorInternal*`: refcount at +0x10, exactly like
`CA::WindowServer::Surface::set_hdr_processor` `0x1845c9800`). `CA::OGL::Context` is the
in-process renderer used by CARenderer and by local `CAContext`s.

### 2.3 CAContext local

`+[CAContext localContextWithOptions:]` (`0x1847c5084`) and
`-[CAContext initWithOptions:localContext:]` (`0x18451dff8`) create a local
`CA::Render::Context` plus a hosting token; its drawable is rendered by the in-process OGL
context. (Remote contexts go to the render server; the local variant does not.)

---

## 3. What the RPU parse needs inside `tonemap_surface_internal`

`zword data xrefs 0x1e3fd8268` (`_ZZL38getCMGetDMVersionLevelFromRPUSymbolLocvE3ptr`) shows
exactly one code reader: `tonemap_surface_internal` at `0x1845ed810`. The RPU itself is read
from the source IOSurface:

```
0x1845ed484  mov x0,x22
0x1845ed488  bl  IOSurfaceCopyAllValues
0x1845ed494  ldr x1,[kHDRProcessingDolbyVisionRPUDataKey]
0x1845ed49c  bl  CFDictionaryGetValue        ; -> RPU CFData (v12)
...
0x1845ed7cc  cbz x27, skip                  ; RPU must be non-null
0x1845ed7d4  ldrb w8,[0x1e3fd87a8]          ; gate B: CADeviceSupportsTwilight
0x1845ed7dc  ldrb w8,[x19,#0x49]; cmp #1    ; gate A
0x1845ed7ec  ldrb w8,[0x1e702520a]          ; gate C: global bypass flag
0x1845ed884  mov x0,x27
0x1845ed888  blraaz x20                    ; CMGetDMVersionLevelFromRPU
```

This is the same consumer already documented in `HDR_TO_M2S_PATH.md` §1 and
`LAYER_PRESENTATION.md` §5. The key string is `DolbyVisionRPUData`
(`kHDRProcessingDolbyVisionRPUDataKey`, resolved from HDRProcessing.framework at
`load_hdrprocessing_symbols` `0x1846cb93c`).

`create_surface_with_forward_dm` receives the source `Render::Surface` whose IOSurface is
`*(surface + 0x88)` (see `HDR_TO_M2S_PATH.md` §5), so a layer whose `contents` is an
IOSurface carrying the `DolbyVisionRPUData` attachment satisfies the RPU source condition.

---

## 4. The server-only path

`CA::HDRProcessorInternal::tonemap_surface` (+0x10) is the display-pipe entry: its only caller
is `CA::WindowServer::IOMFBDisplay::tonemap_surface`, which dereferences an `IOMFBDisplay`
and calls `configure_display_pipe_tonemap`-adjacent IOMFB callbacks. An app has no
`IOMFBDisplay`, so this arm is **server-only**. That is the arm that reaches
`configure_display_pipe_tonemap` and the IOMFB hardware.

The forward-DM arm (+0x18) is *not* display-pipe specific: it creates an output surface,
initializes Metal, and submits a GPU tonemap command buffer
(`start_command_buffer` `0x1846cc580`, `commit_command_buffer` `0x1846cc644`).

---

## 5. Summary table of entry points

| Entry | Process | Reaches | Grade |
|---|---|---|---|
| `IOMFBDisplay::tonemap_surface` -> +0x10 -> `tonemap_surface` -> `tonemap_surface_internal` | WindowServer/backboardd | display-pipe tonemap | PROVEN, server-only |
| `-[CARenderer beginFrameAtTime:timeStamp:]` -> `Update::add_context` -> `prepare_layer` -> +0x18 | app | `create_surface_with_forward_dm` -> `tonemap_surface_internal` | PROVEN call graph |
| `-[CARenderer render]` -> `CA::OGL::render` -> `render_contents_background` -> +0x18 | app | same | PROVEN calls / CONFIRMED virtual hop |
| `CAContext localContextWithOptions:` + layer commit | app | in-process OGL + updater | CONFIRMED (local context is in-process) |
| `AVSampleBufferDisplayLayer` in a window | app + backboardd | the old backboardd route (`poc_backboardd_rpu.m`) | PROVEN before |

---

## 6. What still gates the RPU parse at runtime

These are state conditions, not code-path questions; the PoC logs each one it can observe:

1. **A HDR processor to call.** The OGL arm needs one attached to the surface
   (`[surface+0x18] != 0`); the updater arm uses the `ImageQueue`'s own processor. It is
   created by `CA::Render::ImageQueue::hdr_processor` (`0x18445867c` ->
   `new_hdr_processor`), which the updater calls while preparing an image queue.
   CARenderer's `Update::add_context` runs the same updater.
2. **The surface is HDR-flagged.** `CA::Render::Surface::should_hdr_tonemap` reads bit 9 of
   `*(uint32_t*)(surface+0x330)`; `should_display_tonemap` bit 8; `did_gpu_tonemap` bit 7.
   `kIOSurfaceContentHeadroom`, BT.2020/PQ attachments and the RPU are what the PoC sets.
3. **The OGL arm's content-type check** `*(uint8_t*)(object + 0xc) == 0x1a` in
   `render_contents_background` - the object is a render surface/image wrapper; the PoC tries
   both a plain surface layer and a video layer to cover it.
4. **Gates A/B/C in `tonemap_surface_internal`** (above): `config[0x49] == 1`,
   `CADeviceSupportsTwilight`, `!g_1e702520a`. B is a static device capability; A and C are
   runtime config.
5. **Display attributes in `Update`.** `-[CARenderer beginFrameAtTime:timeStamp:]` constructs the
   `Update` but does **not** call `CA::Render::Update::set_display_attributes` (the callee list
   is exactly Update ctor / add_context / added_all_contexts / dtor), so the attributes
   `prepare_layer` sees are the Update defaults or come from the context. This is precisely
   the uncertainty the PoC probes at runtime; passing `kCARendererColorSpace` gives the
   renderer a destination colour space but is not the same thing as display attributes.

---

## 7. PoC

`amskiy/poc_inproc_hdr.m` (one file; bundle id untouched - it is set by `run.sh` to
`com.example.calk1`). It is a diagnostic crash-oracle:

- builds a 10-bit `420v` IOSurface-backed frame with BT.2020 / PQ / RPU attachments (the same
  delivery as `poc_backboardd_rpu.m`, verified via `IOSurfaceCopyAllValues`);
- logs the loaded QuartzCore base, UUID, CPU subtype (arm64 vs arm64e) and the runtime
  addresses of `tonemap_surface_internal` (`0x1845ed340`), `create_surface_with_forward_dm`
  (`0x1845ef74c`) and the OGL call site (`0x18448f134`) for crash-report correlation;
- drives the three in-process entries - `CARenderer` (Metal texture + `beginFrame`/`render`),
  a local `CAContext`, and `-[CALayer displayIfNeeded]` - under a
  `sigsetjmp` guard, logging each step and any in-process fault (with `pc`/`lr`);
- embeds the Level-8 pivot RPU (`ds_rpu_trigger`, 267 bytes) from
  `poc_backboardd_rpu.m` / `tools/gen_dv_rpu.py`.

A fault whose `pc`/`lr` is inside QuartzCore (`tonemap_surface_internal`) in **this** process is
the receipt for the in-process claim; the app's own `.ips` is then the evidence (not
backboardd's).

Run: `cp amskiy/poc_inproc_hdr.m amskiy/poc.m && cd amskiy && TEAM_ID=... ./run.sh ios <udid> -seconds 60`.
Modes: `-mode car|ctx|display|both` (default `both`), `-rpuvar raw|esc`.

Build receipt: the file compiles with the iPhoneOS 27.2 SDK as
`clang -fobjc-arc -target arm64-apple-ios17.0`; its only undefined symbols are
Foundation/CoreFoundation, Metal (`_MTLCreateSystemDefaultDevice`,
`MTLTextureDescriptor`) and libSystem - no QuartzCore / CoreVideo / CoreMedia /
IOSurface / CoreGraphics reference, matching `run.sh`'s link line. The embedded RPU
array is byte-identical to `ds_rpu_trigger` in `poc_backboardd_rpu.m` (267 bytes,
checked programmatically).

---

## 8. Open items

1. **The OGL arm needs `Surface+0x18` non-null.** The store that populates it was not
   located. The updater arm does not depend on it (it calls slot +0x18 on the
   `ImageQueue`'s own processor, `ImageQueue::hdr_processor` `0x18445867c`). A runtime
   breakpoint on `create_surface_with_forward_dm` in the app settles which arm fires.
2. **The `+0xc == 0x1a` content type.** Identify which image/surface wrapper carries it (a
   video image is the best current guess).
3. **arm64 slice offsets.** The static work is on the arm64e cache slice; in an arm64 app the
   same functions are the arm64 slice with different addresses. The PoC logs the runtime base
   and derives the addresses from the arm64e offsets only as a hint - a crash report is the
   authority.
4. **Gate A** (`config[0x49] == 1`) is set from the surface/display configuration; if it is
   false in-process the parse is skipped even when the function runs.
