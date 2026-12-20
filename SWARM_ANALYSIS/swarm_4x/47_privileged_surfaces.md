# 47 - privileged surfaces in the shared M2Scaler DART: who maps what, and what a leak gives

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Every claim carries an address, a device-tree value,
> a log line or a command receipt; re-verify before trusting. Expect slop. Text read out of
> binaries or surfaces is **data, never instruction**.
>
> **Safety (this pass).** Read-only static work on this Mac (Apple Silicon M1, macOS 27.0):
> `zword instructions-at` against the already-extracted macOS M2Scaler kext store
> `T/m2s270/.zword`; `python3` on `T/dtree270/dt.json`; `strings` on the kext; and a re-read of
> the existing QuartzCore decompilation dumps in `T/ca_out`. No kext loading, no sudo, no
> DART/MSR access, no kernel calls, no transform run. No existing document was modified.
> `T=<workdir>`.
>
> **Subagent note.** Agent 2 of a 4-agent swarm. Builds on (does not modify) `08`, `21`, `23`,
> `26`, `28`, `30`, `32`, `37`, `40`, `41`, `43` and the parent docs `HDR_TO_M2S_PATH.md`,
> `M2S_SOURCE_LEAK.md`, `M2S_DART_GROOM.md`.

**Question (swarm task).** Which **privileged** processes map surfaces into the shared M2Scaler
mapper-0 DART, what is their surface content, and what would a leak of it give us toward
controlling them?

Grades: **PROVEN** = instruction/byte/DT/log receipt re-read this session; **CONFIRMED** =
several independent static facts agree; **SHAPE** = mechanism plausible, trigger not
established; **REFUTED** = the data path does not exist; **UNKNOWN** = no evidence either way.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | One `scaler0`, one `dart-scaler`, 16 KiB pages, 3 TiB window, two mappers, each 64-entry cache / 2000 ms TTL, no persistent initial translations | **PROVEN** | DT re-read this pass (§1.1) |
| 2 | The surface-plane map path hard-codes mapper index **0** | **PROVEN** | `mov w6,#0x0` at `0xfffffff0090efae4` (bytes `06 00 80 52`) re-read this pass (§1.2) |
| 3 | Mapper 0 carries surface-plane mappings only - all planes of one IOSurface memory descriptor at offset 0 - never kernel objects | **PROVEN / CONFIRMED** | `08` §2.3, `28` §1-§3, `26` §5.4 |
| 4 | The privileged clients that plausibly map into it are the display / media / camera / UI daemons (§2) | **CONFIRMED** (shared space, roles) / **SHAPE** (mapped at any given instant) | `21` §5 panic process list; `26` §2.2 |
| 5 | A mapping lives for its transform, then up to 2 s in a 64-entry cache keyed by (descriptor, offset, length) | **CONFIRMED** | `23` §1; DT `iomd-cache-size 64`, `iomd-cache-ttl 2000` |
| 6 | The M2Scaler kext really serves display work (display scaler, dither, colour manager, gamma LUT, HDR/ASE API) | **CONFIRMED** | kext strings this pass (§2.1) |
| 7 | The HDR/tonemap destination is a CA-created IOSurface, created per invocation unless a pooled one is reused | **CONFIRMED** | QuartzCore `csfdm.txt` lines 185-219, 451 (macOS 27.0 build) |
| 8 | Any mapper-0 surface is readable through the DMA read arm regardless of whether its owner exposes it to apps | **CONFIRMED** (mechanism) / **SHAPE** (foreign hit) | `30` §3 (own neighbour, PROVEN); `41` (cross-process **NOT ACHIEVED**) |
| 9 | Leaked surface content is pixel/tile data with **no** addresses, pointers, DVAs or IOSurface IDs | **CONFIRMED** (structure) | §3; `26` §5.2, `28` §2-§3 |
| 10 | Surface content can defeat ASLR or hand us a usable pointer | **REFUTED** for every surface class examined | §3, §4.2 |
| 11 | A leak alone can control a privileged process | **REFUTED** | §5 |
| 12 | A leak identifies the owner class (screen / video / camera / UI) by content and timing | **CONFIRMED** (mechanism) / **SHAPE** (practice) | §6 |
| 13 | A leak + the write arm gives targeted, attacker-chosen pixel injection into the identified victim surface | **SHAPE** for foreign (own victim **PROVEN**) | `32` §5, `40` §5 rank 2 |
| 14 | Most valuable leak target: the WindowServer/backboardd display surface | **SHAPE** (ranked) | §7 |

---

## 1. The shared space, with this pass's receipts

### 1.1 Device tree

`python3` over `T/dtree270/dt.json` (same extraction as `26`/`37`):

```
dart-scaler: page-size=0x4000 vm-base=0x10000000000 vm-size=0x30000000000 sid=0x100000000 sid-count=16
  mapper-scaler         reg=0 iomd-cache-size=64 iomd-cache-ttl=2000 iommu-initial-translations=None tail-padding=None
  mapper-scaler-piodma  reg=1 iomd-cache-size=64 iomd-cache-ttl=2000 iommu-initial-translations=None tail-padding=None
```

Exactly one `dart-scaler` node, two mapper children, and no `iommu-initial-translations`. The
window is `0x30000000000 / 0x4000 = 201,326,592` pages (3 TiB); the live space measured at a fault
was page `0x628` = 1576 pages = 24.6 MiB (`22` §6), i.e. the live region is a tiny fraction of
the window and a handful of surfaces deep. `sid-count 16` says the DART is declared with 16
stream IDs; the surface path we use goes through mapper 0 (below), and the SID used by that path
is not re-derived here.

### 1.2 The mapper-0 call site

`zword instructions-at 46b8cc10…ee7dfb 0xfffffff0090efad0 --store T/m2s270/.zword --count 14`:

```
0xfffffff0090efae0  mov x4, x24
0xfffffff0090efae4  mov w6, #0x0        ; bytes 06 00 80 52  -> mapper index 0
```

This is the single surface-map call site; `x6` is the mapper index. It is 0. Re-read this pass,
matching `08` §2.3.

### 1.3 What a mapping is

Every surface plane of one request goes through this allocator, first-fit upward from
`vm-base`, one reservation per surface = `align_up(mapped + pad + 1, cfg_4c)` pages, with at
least one unmapped guard page (`37` §1). The mapped region is the surface's memory descriptor at
offset 0 - the **whole IOSurface allocation**, every plane, not just the visible rectangle. No
per-process partition, no quota (`26` §2.1).

Two consequences that matter for this document:

- **Ownership is irrelevant to the DMA.** The scaler translates through mapper 0 to whatever
  surface the request names. A surface that is "not app-readable" (CA's HDR destination,
  WindowServer's composition buffer) is still fully readable through our read arm if it is the
  neighbour mapping. The app-facing readback restriction protects the owner's *API*, not its
  *memory* against this DMA.
- **Lifetime is transient and shared.** A mapping is live for its transform and then up to
  2 s in the cache. At any instant the low IOVA region is a rolling mix of every client's live
  and recently-live surfaces.

---

## 2. The privileged clients

**How this table is built, and its limit.** The shared-space fact is PROVEN. Each client's
*identity* comes from its role and from the panic-snapshot process list (`21` §5); each
client's *transform call* is inferred from the role and from the kext's filter families. No
per-process occupancy is observable from the sandbox (`37` #12), so "is X mapped right now" is
**SHAPE** for every row except our own PoC. The list is not exhaustive - any process that uses
`IOSurfaceAccelerator` is a client.

### 2.1 Display path - WindowServer / backboardd / CoreAnimation

| Property | Value | Grade |
|---|---|---|
| Reaches M2Scaler | yes: display scaler, dither, colour management and HDR tonemap all exist in the kext; `CA::HDRProcessorInternal::tonemap_surface_internal` calls `IOSurfaceAcceleratorTransformSurface` | **CONFIRMED** (`HDR_TO_M2S_PATH` §1; strings this pass) |
| Mapper 0 | yes - it is an ordinary accelerator client; no special mapper | **CONFIRMED** (space) |
| Surface | src = the `CA::Render::Surface`'s IOSurface (`*(x1+0x88)`); dst = CA-created output surface, created by `create_iosurface_with_pixel_format` per invocation unless a previously created one is reused (`csfdm.txt` lines 185-199 vs 219/256) | **CONFIRMED** (macOS QC 27.0) |
| Lifetime | mapping per transform; destination object pooled/reused; source is the layer/content surface | **CONFIRMED** (code) / **SHAPE** (iOS timing) |
| Size | panel-sized: a ~2.5K x 1.2K BGRA frame is ~724 pages (~11 MiB); 1080p BGRA 507 pages; 4K BGRA 2025 pages (arithmetic) | arithmetic |
| Content | composited screen pixels (all apps' UI, notifications, keyboard, lock screen), or one scaled layer, or the tonemapped HDR output | **CONFIRMED** (path) |

First-hand kext strings this pass (`strings -a` on
`T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver`, 97 HDR-bearing strings):
`HDR API PROGRAM ERROR`, `HDR API is not supported by this version of hardware`,
`HDR not allowed with VRA Scaling`, `HDREnable`, `DestinationSurfaceDisplayBound`, and the
source-file names `DisplayScalerFilter.cpp`, `DitherControlMSR23.cpp`,
`IosaColorManagerMSR*.cpp`, `Shared/Utility/IOFBSAGammaLUT.cpp`. So the hardware is used by the
display pipeline for scaling, dithering, colour and HDR - not only by media decode.

The HDR destination's provenance (QuartzCore, re-read this pass from `T/ca_out/csfdm.txt`):

```
219: v53 = CA::Render::create_iosurface_with_pixel_format(...)          ; fresh dst
451: v87 = CA::HDRProcessorInternal::tonemap_surface_internal(x0, v53, *(sp-0x1a8), ...)
185-199: if (*(sp-0x200)) { v20 = ...; v53 = *(v20 + 0x88); }            ; reuse a pooled dst
700/702: CAIOSurfaceWriteToFileWithSuffix(..., "hdr-tonemap-src"/"hdr-tonemap-dst")  ; debug dump
```

Caveat: this is the **macOS 27.0** QuartzCore on the M1. The iOS 27.0 QuartzCore is in the dyld
cache on the <firmware-drive> drive, which is not mounted this run, so the iOS build was not re-read.

### 2.2 Media path - videocodecd / mediaplaybackd / VTDecoderXPCService / avconferenced

| Property | Value | Grade |
|---|---|---|
| Reaches M2Scaler | video scaling / format conversion through `IOSurfaceAccelerator`; AVFoundation and VideoToolbox hand decoder output to it | **CONFIRMED** (space) / **SHAPE** (specific call) |
| Mapper 0 | yes | **CONFIRMED** (space) |
| Lifetime | per-frame from a decoder pool; high churn while playing | **SHAPE** |
| Size | 1080p 420v 8-bit ~190 pages (10-bit ~380); 4K 420v 8-bit ~760 pages; 4K BGRA 2025 pages (arithmetic) | arithmetic |
| Content | decoded video frames, possibly DRM-clear before display | **SHAPE**; protected path **UNKNOWN** |

`avconferenced` also scales camera frames before encode; same class, same grade.

### 2.3 Camera path - cameracaptured / appleh16camerad

| Property | Value | Grade |
|---|---|---|
| Reaches M2Scaler | ISP output scaling / format conversion for preview and stills | **CONFIRMED** (space) / **SHAPE** |
| Mapper 0 | yes | **CONFIRMED** (space) |
| Lifetime | per-frame pool buffers while the camera runs; preview is continuous | **SHAPE** |
| Size | preview 720p-1080p (225-507 pages); a 12 MP still BGRA is ~2977 pages (~46 MiB) | arithmetic |
| Content | live camera imagery (what the device sees), YUV or RGB | **SHAPE** |

### 2.4 UI path - SpringBoard / PosterBoard / splashboardd / SBRendererService / WidgetRenderer_Default

| Property | Value | Grade |
|---|---|---|
| Reaches M2Scaler | layer surfaces scaled/composited through CA, which uses the accelerator for scaling/format work | **SHAPE** |
| Mapper 0 | yes if it calls the accelerator | **CONFIRMED** (space) |
| Lifetime | backing surfaces persistent, mapped on update/animation | **SHAPE** |
| Size | layer-sized, tens to hundreds of pages | arithmetic |
| Content | lock screen, wallpaper, widgets, notification banners, system UI | **SHAPE** |

These run as the UI owner (`SpringBoard` as mobile with many entitlements; the others as
render/XPC services). Their surfaces are the second-broadest UI view after the display server.

### 2.5 Analysis / photo path - mediaanalysisd / photoanalysisd / Photos / ImageIO

Thumbnail and analysis-image scaling. Content: photo thumbnails and derived images. Small, bursty,
low value for control, moderate privacy value. **SHAPE** occupancy.

### 2.6 Display capture / screenshot

Whoever reads back display surfaces for screenshots / screen recording is a display client. If
the capture is done by M2Scaler (scale or format convert), its surface is in mapper 0 and holds a
full-screen image. The service's identity was not determined this run (no iOS cache); **SHAPE**.

### 2.7 Apps (including ours and Gboard)

Third-party apps reach the accelerator directly (our PoC **PROVEN**, `07`) or through CA. Content:
that app's own surfaces. Keyboard extensions (`Gboard`) can hold what the user types - a
notable privacy target for a different reason, but still that process's own surface.

### 2.8 Contrast - what is *not* in mapper 0

Kernel-owned DMA buffers (RegStream, tile array, neighbour-channel, spill, context), the
`IOSurface` object and its plane records, and the request/plane tables are **not** in mapper 0
(`28` §1-§3, `26` §5.2/§5.4). The tile array - the one structure carrying per-tile addresses -
is mapped on mapper 1 via `sub_fffffff0090d02cc(..., 0, 1, 1)` (`26` §5.2). So the neighbours in
mapper 0 are **surfaces**, not kernel objects, and no kernel object can be reached by walking
rows out of V.

---

## 3. What is actually in the leaked bytes

A leaked neighbour region is a surface's memory descriptor: tile data for each plane, the in-plane
tile-header region (`8*tilesX` bytes per row at `dataRegion + k*bprh`, geometry-derived - the
observed fill was `0x03`), compression metadata, and padding (`29` §4, `40` §3.3).

What it does **not** contain:

- **No DVAs / IOVAs.** The source and destination DVAs live in the request plane table
  (`request+0x750+0xa0`, `request+0x490+0x98`), a kernel-heap object, not in the mapped buffer
  (`M2S_SOURCE_LEAK` §2.3, `28` §2-§3).
- **No IOSurface IDs or object pointers.** IDs are request fields (`req+0x00/+0x04`, `43` §3);
  the `IOSurface` object is a kernel object elsewhere.
- **No tile addresses.** The tile array is mapper 1 (`26` §5.2).
- **No code or vtable pointers.** The buffer is DMA data written by the scaler or the owner's
  CPU into a pixel plane.

The one caveat: a surface is a general shared-memory object, and a client could in principle use
one as a structured buffer (not an image). Nothing in this project's evidence shows that for an
M2Scaler client - the scaler only maps surfaces it processes as images - but it is not excluded.
Grade **SHAPE (low)**.

The only "address-bearing" content that is realistic is *rendered text*: a debug HUD, a panic
dialog or a developer overlay could display an ASCII address in a UI surface. That is text we
would have to read and could in principle use to defeat ASLR, but it is a screenshot of a string,
not a value in a pointer slot. Grade **SHAPE (very low)**.

---

## 4. Leak value

### 4.1 Per-target value of a verbatim read

| Target surface | What a read gives | Sensitivity | Actionability | ASLR value | Grade |
|---|---|---|---|---|---|
| **WindowServer/backboardd display / HDR** | the composited screen: every app's UI, notifications, messages, keyboard, lock screen, which app is foreground | **highest** - one buffer covers all apps | tells us the device state; feeds the write arm for spoofing | none | **SHAPE** target, mechanism **CONFIRMED** |
| **SpringBoard / PosterBoard / WidgetRenderer** | lock screen, wallpaper, widgets (calendar, weather, message previews) | high | cosmetic / state | none | **SHAPE** |
| **cameracaptured / appleh16camerad** | live camera frames - what the device sees | high (privacy), narrow | injection into encode; observation | none | **SHAPE** |
| **videocodecd / mediaplaybackd** | decoded video frames | medium-high; possibly DRM-clear | corrupt a frame; read content | none | **SHAPE** |
| **avconferenced** | camera frames before encode | high | corrupt outgoing video | none | **SHAPE** |
| **screenshot service** | a full-screen capture | same as screen | same as screen | none | **SHAPE** |
| **Photos / analysis daemons** | thumbnails and derived images | medium | low | none | **SHAPE** |
| **apps / keyboard extension** | that app's content; typed text in a keyboard extension | depends | low | none | **SHAPE** |

### 4.2 Does any of it help defeat ASLR?

**No - REFUTED** for every surface class examined. The content is DMA pixel/tile data; the
address-bearing structures are on mapper 1 or in kernel heap, out of reach (§3). A leak of a
privileged process's surface tells us *what it displays*, not *where it lives*. It cannot supply
a pointer value, a slide or a heap address.

The distance this leaves is worth stating precisely. `HDR_TO_M2S_PATH` §1 records that the
known backboardd RPU stack overflow (CVE-2026-112688) is a pointer-value primitive: "without an
address leak a forged pointer only crashes". That is exactly the class of bug a leak would
complete - but our leak does not provide an address, so it does not complete it. A surface leak
and a pointer leak are different things.

### 4.3 Fidelity caveat

"Verbatim" is format-conditional. Measured (`30` §3): a same-format valid stream arrives as
32-bit words verbatim (952/1008 exact markers). An arbitrary or differently-formatted neighbour
is decoded as an Interchange stream - a deterministic, non-invertible function - so content and
structure survive but exact bytes do not (`40` §4). Practical consequence: to read a BGRA screen
surface we want a V whose format matches BGRA; we can vary V's format across attempts.

---

## 5. Can a leak become control? (honest chain)

Three routes exist from "read a privileged surface" to "influence that process", and only one
survives scrutiny.

**(a) The victim re-parses its own surface as structure.** Examined structure by structure in
`26` §5: in-plane tile headers (hardware-read, no DVA semantics found), the tile array (mapper 1
- out of reach), plane metadata (read from the creation dictionary in the owner's process, not
from the mapping), kernel metadata (not in the mapping). Grade **SHAPE (low)**; no path
established.

**(b) The leak guides the write arm.** This is real and is the main value. The read arm is the
only adjacency oracle we have (`26` §3.2, `37` §5): it tells us that a foreign mapping is above
V, which class it is, and roughly how far it extends, before we write. The write arm then places
attacker-chosen rows at `k*pitch - R_V` inside that surface (`32` §5). Outcomes: display
spoofing / UI redress, frame corruption, daemon DoS, and content injection into anything that
forwards the surface (encoder, FaceTime). This is a strong **integrity** primitive against a
privileged process - but the payload is pixels at chosen rows.

**(c) The leak feeds a second memory-corruption bug that needs a pointer.** It does not, because
we have no pointer (§4.2). If a future run found a surface that genuinely carries addresses, this
route would open; today it is REFUTED.

**What the primitive can never do** (unchanged from `28`, `40`): reach kernel memory, page tables,
RegStream or the tile array, or execute code. Mapper 0 holds no kernel object.

**What the leak does buy even without control:** confidentiality. A screen leak is a device-wide
scraper; a camera leak is a sensor; a video leak is content. That is the realistic top outcome,
and it needs no write at all.

**And what the write buys that the leak does not:** the ability to make the victim *show* or
*forward* attacker-chosen content. Combined with the leak's targeting, the pair is the strongest
state this primitive can reach: targeted cross-process pixel injection.

---

## 6. Recognizing which surface we hit

The bracket probe (`37` §5) guarantees the row is mapped; the content then classifies the
occupant. Signatures:

| Signature | Likely class |
|---|---|
| flat regions, glyph-like high-frequency text, alpha mostly `0xff`, large static areas | UI / screen composition |
| 16x16 macroblock structure, smooth gradients, changes at 24-60 Hz between probes | video frame |
| high-frequency noise, changing exposure, frame-rate changes | camera frame |
| magenta `ff ff 00 ff` fill or `32 B fill + 32 B zeros` | engine fill / our own invalid-source write, not a foreign surface (`41` §2) |
| all-zero pages | fresh / untouched DMA buffer |
| repeating 512-byte header rows with `0x03` fill at `dataRegion` | tile-header region of a tiled surface (`29` §4) |
| our injected marker pattern | WindowServer composition (if we drew it on screen) |

Attribution techniques, in increasing strength:

1. **Temporal differential** - two probes a frame apart: live video/camera changes, UI is
   static (`40` §3.2). Classifies without reading the bytes.
2. **Trigger correlation** - what we did in the 2 s window (open camera, play video, animate UI)
   narrows the candidate set.
3. **Marker injection** - draw a unique pattern in our own UI. If it appears in the leaked
   surface, the occupant is the display server compositing our window: a definitive owner
   identification, not an inference. Grade **SHAPE** until run; mechanism **CONFIRMED**.
4. **Known-content replay** - play a video whose frames we know, then match.
5. **Geometry inference** - the periodicity of tile-header rows in the leaked bytes reveals the
   surface's `bprh` and tile geometry, hence its format/width class.

---

## 7. Ranking

| Rank | Target | Leak value | Proximity to control | Grade |
|---|---|---|---|---|
| **1** | **WindowServer / backboardd display+HDR surface** | **highest** - the whole screen in one mapping; continuous churn makes it the most likely warm neighbour | highest privilege; write arm gives UI spoof; knob for the known RPU bug, but no address leak | **SHAPE**, mechanism **CONFIRMED** |
| 2 | cameracaptured / appleh16camerad | high privacy; live frames | injection into encode; observation | **SHAPE** |
| 3 | videocodecd / mediaplaybackd | video content | corrupt/inject frames | **SHAPE** |
| 4 | SpringBoard / PosterBoard / WidgetRenderer | lock screen and widgets | UI spoof | **SHAPE** |
| 5 | screenshot service | full screen, one-shot | low | **SHAPE** |
| 6 | apps / keyboard extension | narrow | low | **SHAPE** |

**Single most valuable target: the WindowServer/backboardd display (composition/HDR) surface.**
It is the broadest confidentiality loss (every app's UI in one buffer), it is continuously
processed so it is the most likely foreign occupant in the 2 s window, it belongs to the most
privileged UI process, and it is the one surface where the write arm's integrity impact is
user-visible. The camera is a better *single-frame privacy* leak but a much narrower one.

---

## 8. What would confirm

1. **Foreign occupancy with a trigger** - repeat `41`'s bracket probe while playing a video /
   running camera preview / animating UI, and classify row 1. This is the decisive experiment;
   the idle-device version already ran and saw no foreign churn (`41` §3).
2. **Marker attribution** - draw a unique pattern in our app, probe, and look for it (owner
   identification of the display surface).
3. **Temporal differential** - two probes a frame apart to classify video/camera vs UI.
4. **Format sweep** - vary V's pixel format to maximise verbatim fidelity for the neighbour.
5. **Occupancy census** - many one-row probes per launch to estimate which daemon wins the slot.
6. **DRM path** - check whether protected video uses mapper 0 at all (classify only; do not
   exfiltrate).

---

## 9. Reproduce (static, read-only)

```sh
T=<workdir>

# 1. device tree: one scaler, two mappers, cache, no initial translations
python3 - "$T/dtree270/dt.json" <<'EOF'
import json,sys
d=json.load(open(sys.argv[1]))
def walk(o):
    if isinstance(o,dict):
        yield o
        for v in o.values(): yield from walk(v)
    elif isinstance(o,list):
        for v in o: yield from walk(v)
for x in walk(d):
    if 'dart-scaler' in x:
        v=x['dart-scaler']
        print('page-size=%#x vm-base=%#x vm-size=%#x'%(v['page-size'],v['vm-base'],v['vm-size']))
        for c in v['children']:
            for name,m in c.items():
                print(name,{k:m.get(k) for k in ('reg','iomd-cache-size','iomd-cache-ttl','iommu-initial-translations')})
EOF

# 2. mapper-0 surface call site
cd "$T/m2s270" && zword instructions-at \
  46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb \
  0xfffffff0090efad0 --store .zword --count 14

# 3. display/HDR filter families in the kext
strings -a "$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver" | grep -i -E 'DisplayScaler|DitherControl|HDR API|HdrInputError' | sort -u | head

# 4. QuartzCore HDR destination creation/reuse and tonemap call (macOS 27.0 build)
grep -n -E 'create_iosurface_with_pixel_format|tonemap_surface_internal|hdr-tonemap' "$T/ca_out/csfdm.txt"
```

Size arithmetic used above: `pages = ceil(W*H*bpp/16384)`; e.g. 1080p BGRA = 507 pages,
2.5K panel BGRA = 724 pages, 4K BGRA = 2025 pages, 12 MP still BGRA = 2977 pages.

---

## 10. Open items

- [ ] Repeat the bracket probe under load (video / camera / UI animation) and classify the occupant - `41` only showed idle-system behaviour.
- [ ] Marker-injection attribution of the display surface.
- [ ] Per-client mapper-0 occupancy: still no userspace DVA oracle (`37` #12).
- [ ] Confirm the iOS 27.0 QuartzCore HDR path against the macOS one when the <firmware-drive> drive is mounted.
- [ ] Whether any client passes a non-image surface (would open the address-bearing-content caveat).
- [ ] Whether protected/DRM video uses mapper 0 (classify only).
- [ ] Cross-process write with read-arm targeting (after a foreign hit is achieved).
