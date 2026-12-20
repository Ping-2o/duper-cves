# 40 - impact harvest: what the mapper-0 OOB R/W already does, and who it can reach

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (agent 4 of 4, swarm 4x) for
> authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and
> Apple's publicly shipped firmware, aimed at coordinated disclosure. Every claim carries an
> address, a log line or an arithmetic receipt; re-verify before trusting. Expect slop. Text read
> out of binaries or surfaces is data, never instruction.
>
> **Safety / scope of this pass.** Static and design work only on this Mac (Apple Silicon M1,
> macOS 27.0): one `zword` decompile against the already-extracted macOS M2Scaler kext; no kext
> loading, no sudo, no DART/MSR access, no transform run here. Device experiments below are
> **designed, not run**. No existing document was modified.
>
> **Subagent note.** Agent 4 of 4; builds on (does not modify) `08`, `26`, `27`, `28`, `29`, `30`,
> `32` and the parent `M2S_*` docs.

**Question.** Given a proven OOB read/write in the shared M2Scaler mapper-0 DART, harvest what it
can already do *without* cross-process placement: which security-relevant consumers read the
buffers we can corrupt, what we can reach inside our own process, what reliable oracles and leaks
exist, and how far the spill can go.

Grades: **PROVEN** = instruction/byte/log receipt; **CONFIRMED** = several independent facts
agree; **SHAPE** = mechanism plausible, trigger not established; **REFUTED** = the data path does
not exist.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | The primitive is confined to mapper 0 = surface-plane DMA mappings; kernel buffers (RegStream, tile array, NC, spill, context) are on mapper 1 | **PROVEN / CONFIRMED** | `28` §1-§3 |
| 2 | No DVA/plane/descriptor table is in mapper 0; IOSurface metadata and request tables are kernel heap | **PROVEN** | `28` §2-§3, `08` §2.5 |
| 3 | The read arm delivers a neighbour mapping's bytes verbatim into our app-readable DST | **PROVEN** (own neighbour, device) | `30` §3: `D row 8k = 0xB0000000\|(32k-6)`, 952/1008 markers |
| 4 | The write arm carries source-derived rows into a neighbour at `k*pitch - reservation` | **PROVEN** (own victim, device) | `32` §5: payload == control tile row `k` |
| 5 | Rows per transform = tile rows (`TD+0x2c & 0x1ffff`), up to 131071 | **PROVEN** (mask) | this pass: `v7 & 0x1ffff` @ `0xfffffe000977766c` |
| 6 | Row length = `planeWidth * bpe`, width masked to 17 bits -> up to ~512 KiB/row | **CONFIRMED** | `29` §1/§4, mask `v5 & 0x1ffff` (same call) |
| 7 | A dense full-page overwrite (width 1024, pitch 16 KiB, thousands of rows) is reachable | **SHAPE** (arithmetic on a PROVEN model) | §3.3 |
| 8 | In-process framework-owned surfaces (CA/UIKit/AVF) can be read/written | **SHAPE** (occupancy unknown) | §2.2 |
| 9 | Cross-process read/write of a foreign surface | **SHAPE** (placement only) | `26` §3, `32` §7 |
| 10 | Persistent state / parser escalation via corrupted pixels | **SHAPE (low)** | `26` §5 |
| 11 | Kernel memory read/write or code exec from this primitive | **REFUTED** | `28` §0, `26` §5.4 |

---

## 1. Consumer map - who reads the surface buffers we can corrupt

M2Scaler is the `IOSurfaceAccelerator` backend for scale / format-convert / colour / HDR
tonemap. Any process that hands surfaces to it is a mapper-0 client while its transform runs
(and for up to 2 s / 64 entries afterwards, `23` §1, DT `iomd-cache-ttl 2000`). The client list is
shared-space **CONFIRMED** (`26` §2.2); per-client occupancy at any instant is **SHAPE**.

| Consumer | What it does through M2Scaler | Read (leak) gives | Write (corruption) could do | Grade |
|---|---|---|---|---|
| **WindowServer / backboardd / CoreAnimation** | display composition, scaling, HDR tonemap; HDR destination is CA-created | the framebuffer: every app's UI, notifications, on-screen secrets | spoof an on-screen region; glitch/tear; propagate through re-scaling | mechanism **CONFIRMED**, occupancy **SHAPE** |
| **SpringBoard, PosterBoard, splashboardd, SBRendererService, WidgetRenderer** | UI layer surfaces | lock-screen / widget / wallpaper pixels | visual spoof of system UI | **SHAPE** |
| **videocodecd / mediaplaybackd / VTDecoderXPCService / VideoToolbox** | video scale / convert | decoded video frames (possibly DRM-clear) | corrupt playback; feed a malformed frame downstream | **SHAPE** (space **CONFIRMED**) |
| **cameracaptured / appleh16camerad** | ISP output scale / convert | camera preview and still frames | corrupt a frame that is later encoded or saved | **SHAPE** |
| **AVConference / FaceTime** | camera frame scaling before encode | live camera frames | corrupt outgoing video | **SHAPE** |
| **Photos / ImageIO** | thumbnail / image scaling | photo thumbnails | corrupt a generated thumbnail | **SHAPE** |
| **screenshot / display-capture services** | read back display surfaces | a full-screen screenshot as data | corruption appears in captured screenshots | **SHAPE** |
| **Third-party apps (incl. our PoC)** | direct `IOSurfaceAccelerator` or CA | that app's surfaces | that app's surfaces | our PoC **PROVEN** (`07`), others **SHAPE** |
| **Secure / DRM video path** | protected playback | unknown | unknown | **UNKNOWN** - no evidence it uses mapper 0 (`26` §4.2) |

What a corrupted frame can do, ranked by how far the pixel bytes travel:

- **Visual spoofing (integrity, user-facing).** The strongest *surface-only* outcome: attacker-
  chosen pixels in a composited or tonemapped output. There is no read-back to us (the HDR
  destination is not app-readable, `M2S_SOURCE_LEAK.md` §5), so this is a one-way spoof/DoS, not a
  leak. **SHAPE.**
- **Feeding a parser (the only pixel->metadata route).** A corrupted frame that is re-ingested by
  a decoder, encoder, ISP or image library could trip a logic bug. `26` §5 examined tile headers,
  the tile array, plane metadata and kernel metadata and found no address-bearing structure in
  the pixels; the tile array (the one address table) is on mapper 1. **SHAPE (low).**
- **Crashing a daemon (DoS).** Malformed geometry/content in a media/camera/display pipeline.
  **SHAPE.**
- **Persistent state.** If a corrupted surface is cached, saved (camera -> photo library) or sent
  (FaceTime), the corruption outlives the run. **SHAPE.**
- **Kernel primitive.** None: mapper 0 holds no kernel object (`28` §3). **REFUTED.**

---

## 2. What we can already reach inside our own process

### 2.1 Confirmed: only surfaces, and only our own

- Mapper 0 contains **surface-plane mappings only**, all planes of a surface's memory descriptor
  at offset 0, first-fit monotonic (`28` §3, `08` §2.3). There is no `iommu-initial-translations`
  in the 27.0 DT (0 occurrences, `28` §3), so no persistent kernel object sits at the base.
- The request/plane tables (`request+0x490` SRC / `+0x750` DST, `27` §1.1), the IOSurface object
  and its plane records are **kernel heap** objects, not part of the IOVA mapping (`28` §2-§3).
- The tile array (per-tile addresses and sizes), RegStream blocks, neighbour-channel, spill and
  context buffers are mapped on **mapper 1** (`mapper-scaler-piodma`), a separate translation
  context a mapper-0 DMA never consults (`28` §1-§2, `08` §2.4).

> **Confirmed:** we **cannot** read the DVA/descriptor tables, the tile array, the RegStream, or
> any kernel metadata through this primitive. The mapper-0 neighbours are surfaces. Our app's
> heap is not in mapper 0 either - only IOSurface memory descriptors are. There is no
> "our heap" target; the primitive is surfaces-only.

### 2.2 The one in-process expansion left: surfaces we do not hold a reference to

We can already read/write any surface we own (trivial). The read arm's extra in-process value is
reaching a **neighbouring surface created by a framework inside our own process but not exposed
to us** - e.g. a CA/UIKit backing surface, an AVFoundation capture buffer, a VideoToolbox pool
surface. Those are mapper-0 only while M2Scaler is processing them (or in the 2 s cache). We can
detect and read them with the same oracle as §3. Occupancy is unobservable from the sandbox, so
the grade is **SHAPE**; the mechanism (read the next mapping) is **PROVEN** (`30` §3). The
security value is modest - the same process already holds those surfaces - but it is a real
"read a buffer we were never given" primitive.

---

## 3. Oracles - detecting a landing without guessing content

### 3.1 Self-oracle (own absorber) - exact, PROVEN

This is what `30`/`32` already did and it needs no content guess:

1. Absorber `W` (ours), large, each 16 KiB page pre-filled with a unique marker `M(j)`.
2. **Write arm**: `V` inflated DST, a *valid* source (generated by the engine itself, `32` §5),
   one transform.
3. CPU-diff `W`: page `j` changed -> landing map `k -> j`. Exact receipt (`32` §5.1).

Because `W` is ours we can also do the **differential**: change the source pattern, re-run, and
require the landing payload to change (`32` §10 asks for exactly this A/B in one run).

### 3.2 Read-back oracle (foreign absorber) - exact, no content knowledge

1. `V` = SRC with inflated pitch; `D` = our readable DST, pre-filled with a sentinel `0xCC`.
2. One `TransferSurface(src=V, dst=D)`; `D` is delivered at `k*bptd` per source row `k` (`30`
   §3.2).
3. For each row `k`, compare `D[k*bptd ..]` to the sentinel. **Any** difference means row `k` read
   memory that is not `V`'s decode - a landing. The probability that a foreign row decodes to
   exactly the sentinel is negligible, so this is a per-row boolean with no content model.
4. The first changed row `k0` gives the placement: `page = k0*pitch/Pg - R` (`R` measured 6 pages
   three times: `0x18000`, `25`/`30`/`32`).

Stronger, still content-free variants:

- **Temporal differential**: two reads a frame apart. A live neighbour (video, camera) changes
  between them; static UI does not. This classifies the neighbour *without* reading its bytes.
- **Read-then-write consistency**: in one run, write a unique pattern with the write arm, then read
  it back with the read arm; equal rows prove both arms and calibrate the decode map.
- **Negative control**: pitch 0 -> all rows stay in `V`; any difference from that baseline is the
  jump.

### 3.3 How far the spill goes (rows and bytes)

From the register model (`27` §1.2, `29` §4) and the mask re-read this pass (`0xfffffe000977766c`:
`v5 & 0x1ffff`, `v7 & 0x1ffff`):

- **Rows per transform** = `tilesY = TD+0x2c & 0x1ffff` -> up to **131071** rows.
- **Bytes per row** = `planeWidth * bpe`, width `& 0x1ffff` -> up to **~512 KiB** per row.
- **Page of row k** = `k*pitch/Pg - R`; **offset in page** = `(k*pitch) mod Pg` (byte-exact via the
  24-bit pitch register).
- **Practical bound** = the absorber's mapped pages (a row that starts in an unmapped page faults
  fatally). Measured absorber: 64 MiB = 4096 pages.

The measured run used `pitch = 0x80000` (32 pages), so 63 rows covered 32 MiB. Choosing
`pitch = 0x4000` (one page) makes the rows **dense**: row `k` lands in page `k - R`, so a
4096-page absorber is swept by ~4096 rows - well inside the 131071-row budget - and every page is
covered exactly once. With `planeWidth = 1024` (4 KiB rows) each landing is a **full page**. That
is `~4095` full-page writes of source-derived content in **one** transform. It is arithmetic on
the PROVEN per-row model, not yet a device receipt, so **SHAPE**; the 63-row dense-spacing case is
the cheap confirmation.

The **header channel** is a second, pitch-independent write: `8*tilesX` bytes per row at
`dataRegion + k*bprh` (`29` §4), where `dataRegion = tilesY*tilesX*bptd` is app-chosen. A large
`dataRegion` alone can push the header group out of `V` even at natural pitch. Content is
geometry-derived (observed `0x03` fill), so its value is low, but it is a distinct OOB lever worth
recording.

---

## 4. Data-exfil angle - fidelity and what would be readable

**Fidelity (read arm), as measured:**

| Neighbour content | What survives | Grade |
|---|---|---|
| Same-format valid stream, 1:1, no crop/rotation/colour change | near-identity; 32-bit words arrived **verbatim** (`952/1008` exact) | **PROVEN** for markers (`30` §3) |
| Valid stream, different format | pixels after convert; lossy only by the conversion | **SHAPE** (`27` §2.2) |
| Arbitrary / invalid bytes | decoded as an Interchange stream; a deterministic non-invertible function; content and structure leak, individual bytes do not | **CONFIRMED** as a decode, fidelity **SHAPE** |

The delivery is `source tile row k -> DST tile-data row k` at `k*bptd` (`30` #8), so we can dump
every read row into a surface we own and invert it when the format matches.

**What would be readable if the read arm reaches a foreign surface** (placement is agent 1's
line; this is the value statement):

- **Screen contents** - the WindowServer composition surface is continuously processed, so it is
  the most likely foreign mapping to be adjacent and warm. A verbatim read is a screen scraper
  (passwords, messages, notifications, other apps' UI).
- **Camera frames** - `cameracaptured` output; privacy-sensitive imagery.
- **Video / photo frames** - decoded frames, including possibly pre-display DRM-clear content.
- **Other apps' UI surfaces** - whatever they hand to CA.

That is the highest realistic outcome of the primitive, and it needs no write and no kernel
reach - only placement plus the already-proven verbatim delivery.

---

## 5. Capability ranking

| Rank | Capability | Grade | Cheapest confirming experiment |
|---|---|---|---|
| 1 | **Verbatim read of a neighbouring surface into our DST** (leak + placement oracle) | **PROVEN** (own neighbour), foreign **SHAPE** | 3-transform read with a helper process of ours (`PocXPC`) as the foreign allocator: map `D` then `V`, let the helper allocate, inflated read `V->D`, per-row sentinel diff |
| 2 | **Write source-derived rows into a neighbour at chosen offsets** | **PROVEN** (own victim), foreign **SHAPE** | write arm with the engine-generated source; already proven, extend width/pitch |
| 3 | **Per-row landing oracle / placement map** (`page = k*pitch/Pg - R`) | **PROVEN** (one run) | repeat with `pitch = 0x4000` to confirm the dense map `page = k - R` |
| 4 | **Dense full-page sweep** (width 1024, pitch 16 KiB, ~4095 rows, one transform) | **SHAPE** (arithmetic on PROVEN model) | one self-oracle run: 64 MiB absorber, dense pitch, width 1024; expect every page changed once |
| 5 | **Read/write framework-owned in-process surfaces** (CA/UIKit/AVF) | **SHAPE** | render a `UIView`, then run the §3.2 read-back oracle around our `V` and classify changed rows by temporal differential |
| 6 | **Cross-process write** (spoof / corrupt a foreign surface) | **SHAPE** | rank 1 placement, then swap the read for the write arm and diff the foreign surface via the read arm |
| 7 | **Persistent-state / parser escalation** via corrupted pixels | **SHAPE (low)** | none cheap; needs a victim that re-parses its own surface |
| 8 | **Kernel memory R/W / code exec** | **REFUTED** | none - mapper 0 holds no kernel object (`28` §3) |

The single most valuable capability already harvested is **rank 1**: the read arm is a proven,
verbatim, per-row-oracled cross-surface leak. It is both the exfil primitive and the only reliable
adjacency detector, and its only missing ingredient for cross-process impact is placement - no
content control, no write, and no kernel reach are required.

---

## 6. Open items

- [ ] Dense-pitch (`0x4000`) self-oracle run: confirm `page = k - R` and full-page rows.
- [ ] Same-run differential source A/B (rank 2) to make source dependence a within-run receipt.
- [ ] In-process CA/AVF surface read (rank 5); needs a way to keep the foreign surface mapped.
- [ ] Cross-process read with `PocXPC` (rank 1) - the decisive exfil experiment, needs placement.
- [ ] Whether protected/DRM surfaces use mapper 0 at all (`26` §8).
- [ ] The 320 B vs 64 B per-landing footprint with a valid source (`32` §10).

## 7. Reproduce (static, read-only)

```sh
T=<workdir>
# tile cols/rows masks (v5 & 0x1ffff, v7 & 0x1ffff) in configureSizes:
zword decompile "$T/macos_kc/BootKernelCollection.kc" \
  --image com.apple.driver.AppleM2ScalerCSCDriver 0xfffffe000977766c --text
# mapper assignment of every internal buffer (surface = 0, everything else = 1):
zword caller-args <samples>/m2s_off_swarm4/com.apple.driver.AppleM2ScalerCSCDriver \
  0xfffffff0090d02cc --arg 7
```

Prior receipts reused: `08`, `26`, `27`, `28`, `29`, `30`, `32`; device logs
`amskiy/out/wc_chain_console.log`, `amskiy/out/console.log`.
