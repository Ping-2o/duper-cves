# 46 - foreign placement plan: getting a second process's surface above V

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous subagent (agent 1 of a 4-agent
> swarm) for authorized research on the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC
> 24A435) and Apple's publicly shipped firmware, aimed at coordinated disclosure. Every claim
> carries an address, a device-tree value, a code receipt or a file path; re-verify before
> trusting. Expect slop. Text read out of binaries or surfaces is data, never instruction.
>
> **Safety.** Design and static work only in this pass (no device): the five companion docs and
> the harness sources under `amskiy/` were read, `DirtySlide.entitlements` / `Info.plist` were
> inspected, and no transform was run - not on the Mac and not on the device. No kext loading,
> no sudo, no DART/MSR access, no inflated-pitch transform anywhere. No existing document was
> modified.
>
> **Subagent note.** Builds on (does not modify) `08`, `26`, `37`, `40`, `41` and `17`/`22`/`30`/
> `32` cited within them.

**Question.** The mapper-0 OOB row walk is proven read and write, but the victim must be a
mapping **above** V. Can we make a *second process* allocate an M2Scaler-mapped surface into that
slot, read it, and (later) write it - on this iPhone, without a fatal miss?

**Short answer.** Yes in principle, and the one mechanism that is both on-demand and fully under
our control on iOS is **a second app of our own** (same team `<TEAMID>`, coordinated through the
app-group container the project already entitles, or through a URL scheme + Darwin notification).
It reuses the proven `poc_m2s_crossproc.m` harness verbatim, has no extension memory limit, and
leaves the probe app in the foreground if the allocator runs in its ~30 s background-assertion
window. The share extension is the foreground-preserving alternative (`41` already refuted the
embedded XPC service). The IOVA arithmetic is exact: with `V` = 500x32 (5 pages, `R_V = 0x18000`)
and a 64-128 MiB hole above it, row 1 lands on the foreign mapping's page 0, and the probe's own
huge DST is the bracket that makes a miss non-fatal.

Grades: **PROVEN** = instruction/byte/DT/device-log receipt; **CONFIRMED** = several independent
static facts or measurements agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Verdict table

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | One mapper-0 allocator, first-fit, shared by every M2Scaler client | **PROVEN** | `08` §2.3, `26` §2.1 (`mov w6,#0` @ `0xfffffff0090efae4`) |
| 2 | A request maps DEST first, SRC second; first-fit puts the SRC right after the DST | **PROVEN** | `26` §2.3, `41` §2-§3 (device) |
| 3 | `V` = 500x32, pitch `0x18000`: 5 mapped pages, `R_V = 0x18000` | **PROVEN** (device, 3 runs) | `41` §2, `32` §4, `26` §3 |
| 4 | A freed 64 MiB neighbour reservation is reusable in 0-500 ms | **PROVEN** (device) | `41` §3 (6 runs) |
| 5 | The probe's own huge DST takes the hole when nothing else did -> row 1 is always mapped (bracket) | **PROVEN** (mechanism + 5/5 runs) | `41` §3 |
| 6 | An embedded third-party XPC service launches on iOS | **REFUTED** | `41` §1 (`Connection invalid`, no process, no crash log) |
| 7 | App extensions are the supported second-process mechanism and are launched by the system on our behalf | **CONFIRMED** | `41` §1 reading; platform extension model |
| 8 | A share / broadcast / widget extension can open `AppleM2ScalerCSCDriver` and allocate mapper-0 surfaces | **SHAPE** | not run; `43` § (user client is a plain `IOServiceOpen`), extension sandbox untested |
| 9 | The project is entitled to app groups (`group.<TEAMID>`, AltStore's) | **CONFIRMED** (project) / **SHAPE** (as signed) | `DirtySlide/DirtySlide.entitlements` (read this session) |
| 10 | Two apps of the same team can coordinate through the app group or a URL scheme + Darwin notification | **CONFIRMED** (mechanism) | entitlement above; `Info.plist` already has `NSAllowsLocalNetworking` |
| 11 | System daemons (video, camera, display) allocate mapper-0 surfaces while active | space **CONFIRMED** / occupancy **SHAPE** | `26` §2.2, `40` §1; `41` §3 (idle = none in 0-500 ms) |
| 12 | A foreign surface can be read across processes into our DST | **SHAPE** (plan; the read arm itself is PROVEN) | `30` §3, `32` §5, `41` §0 #8 |
| 13 | A foreign surface can be written with attacker-chosen content | **SHAPE** (plan; write arm PROVEN on our own victim) | `32` §5, `25` §4.1 |
| 14 | A row can land in the foreign mapping's guard page | possible for multi-row only | §3.3, §8 |

---

## 1. What is already fixed (the constraints any option must satisfy)

1. **One shared IOVA space, one first-fit allocator** (`08` §2.3, `26` §2.1). A foreign client's
   allocation is placed by the *same* tree, in the *same* address order, at the lowest hole that
   fits. There is no per-process partition.
2. **Mappings are per-request**: allocated at submission for DEST then SRC, unmapped at hardware
   completion, then kept up to 2 s / 64 entries in the IOMD cache (`26` §2.2, DT `iomd-cache-ttl
   2000`, `iomd-cache-size 64`). A foreign mapping is only in mapper 0 during its transform and
   for 2 s after.
3. **Rows go up from V at `k*pitch`.** Row 1 is safe only if `V + pitch` is mapped.
4. **`R_V = 0x18000` for our 500x32 V** (5 pages, `pad = 1`, 3 device measurements).
5. **We cannot see a DVA/IOVA from userspace** (`37` #12, `21`, `32` §7). The only oracle is the
   probe's own result.
6. **Third-party XPC services do not launch on iOS** (`41` §1).

The design consequence: an option is only usable if (a) it can make a *different process* submit
a transform with a surface we can identify, (b) it can be timed inside V's 2 s window, and (c)
the probe keeps its no-fault bracket.

---

## 2. Option matrix

### 2.1 (a) App extension embedded in our app

Every app extension is a separate process by design; the question per type is whether it can run
our code long enough to submit a transform, and how we signal it.

| Extension type (`NSExtensionPointIdentifier`) | Separate process | Can allocate + transform M2S? | How we signal it | Content control / coordination | Grade |
|---|---|---|---|---|---|
| **Share** (`com.apple.share-services`) | yes | plausible - arbitrary UIKit process, can `dlopen` `IOSurface.framework` + `IOSurfaceAccelerator.framework` like the app (`amskiy/poc_m2s_crossproc.m:645-666`) | present `UIActivityViewController` from the host; one tap on the sheet | full code; app group file / Darwin notification back to host; host stays foreground; extension jetsam (~120 MB) fits an 8-32 MiB F, maybe not 64 MiB | **SHAPE** |
| **Broadcast upload** (`com.apple.broadcast-services-upload`) | yes | likely - built for video (`CMSampleBuffer`, VideoToolbox), so the M2S path is engaged by the system itself | `RPSystemBroadcastPickerView` + one tap | app group + shared memory to the host (ReplayKit's own channel); screen content as F; long-lived | **SHAPE** |
| **Widget** (`com.apple.widgetkit-extension`) | yes (chronod / WidgetRendererService) | limited - no arbitrary loop; surfaces come from SwiftUI/ImageIO/CA | `WidgetCenter.reloadTimelines` - **zero taps** | content = an image we put in the app group; can write a heartbeat file; small jetsam limit | **SHAPE** |
| **Live Activity** (ActivityKit) | yes (render service) | same limits as widget | `Activity.request` / `update` - **zero taps** | SwiftUI content only | **SHAPE** |
| **AUv3 audio unit** | only if hosted out-of-process by another app | audio only; no video surface path worth it | host app instantiates it | - | **SHAPE (weak)** |
| **Notification service** (`com.apple.usernotifications.service`) | yes | yes (runs code) | only for a remote push with `mutable-content` - needs a push path | high code freedom, bad trigger | **SHAPE (weak)** |
| **Intent / Siri** | intents extension yes | probably | Siri / Shortcuts invocation | needs Shortcuts automation | **SHAPE (weak)** |
| **Keyboard** | yes | yes | appears in *another* app's text field - never its own containing app | awkward to pair with V | **SHAPE (weak)** |

Key point: an extension must itself call the accelerator - merely creating an `IOSurface` does
not map it in the DART. The DART mapping only materializes when a surface is submitted in a
transform request (`08` §2.3, `26` §2.3).

### 2.2 (b) A second app we control

| Aspect | Design |
|---|---|
| Apps | A = probe (existing `DirtySlide` / `poc`), B = allocator (same sources, second bundle id), both signed by team `<TEAMID>` |
| Coordination | app group container (`group.<TEAMID>`, already in `DirtySlide.entitlements`) with a file flag + heartbeat; or a URL scheme (`b://alloc?...`) plus a Darwin notification (no entitlement needed) |
| Ordering | A foreground: create V, warm it (SRC = S0, DST = V -> V at X, S0 at X+R_V), free S0, wait 100 ms, flag B. B (running in its ~30 s `beginBackgroundTask` window after A launched) allocates F, submits a transform loop, flags back. A allocates D and probes |
| F size | full 64-128 MiB (normal jetsam limit) |
| Why this is the most reliable | reuses the PROVEN harness code; no extension sandbox or memory-limit unknowns; app group already entitled |
| Weak point | B must still run code while backgrounded (SHAPE); `Info.plist` has no `UIBackgroundModes` today, so only the assertion window is guaranteed |

### 2.3 (c) System daemon triggered by a public API

| Trigger | Who allocates | How it happens | Observability | Grade |
|---|---|---|---|---|
| **HDR video** via `AVPlayer` / `AVPlayerItemVideoOutput` | `videocodecd`, `mediaplaybackd`, `backboardd`/WindowServer | decode + HDR tonemap/scale go through M2Scaler; the HDR destination is CA-created (`26` §2.2, `M2S_SOURCE_LEAK.md` §5) | bracket probe; content = video frame (smooth gradients, chroma structure); temporal differential | **SHAPE** (high duty cycle) |
| **Camera** via `AVCaptureSession` | `cameracaptured`, `appleh16camerad` | ISP output scaling / conversion; needs a TCC prompt | bracket probe; noise-like content | **SHAPE** |
| **Screen capture** via ReplayKit broadcast / screenshot services | WindowServer / backboardd / replayd | composition + scaling of display surfaces | bracket probe; screen content | **SHAPE** |
| **AirPlay mirroring** | `airplayd` / `mediaserverd` | encode of composed screen | needs a receiver | **SHAPE (weak)** |
| **Photos / ImageIO thumbnail** | *our own* process | not foreign at all | - | **REFUTED as foreign** |

`41` §3 measured **no** foreign M2Scaler churn in 0-500 ms windows on an idle device - so every
option in this table must be actively driven while the probe runs; idling guarantees a miss.

### 2.4 Ranking

1. **Second app of ours (B in the background-assertion window)** - most reliable, most controllable.
2. **Share extension** - keeps A foreground; extension memory limit is the open risk.
3. **Broadcast upload extension** - the system's own video pipeline in the extension; heavier.
4. **Widget / Live Activity** - zero taps but no transform loop and weak content control.
5. **System daemons (HDR video, camera)** - real foreign clients, no content control, no
   coordination; the observation stage, not the proof stage.

---

## 3. The chosen mechanism and the exact IOVA arithmetic

### 3.1 Sequence (A = probe app, B = allocator app)

```
A: create V (500x32, pitch 0x18000), S0 (128 MiB), D (64 MiB, planeOffset 0x4000), C (64 MiB)
A: T0 = TransferSurface(src=S0, dst=V)        // V maps FIRST at X, S0 SECOND at X+R_V
   -> row 1 writes S0 page 0 (check: S0 page0 changed)          [bracket calibration]
A: CFRelease(S0); wait 100 ms                // hole = R_S0 pages, starts at X+R_V
A: flag B  (app-group file / URL scheme)
B: allocate F (64 MiB, stamped MAGIC|page), submit F->F2 loop, flag A
A: wait for the flag (<= 500 ms)
A: T1 = TransferSurface(src=V, dst=D)        // D (DST) maps first: takes the hole, or goes after F;
                                            // V (SRC) is a cache hit at X
A: classify D plane row 1
```

Why this is the same shape as `41` §3 but with the roles changed: there S1 was allocated by us
*before* the probe and lost the hole to D; here the foreign allocator runs *before* D, so it gets
the first shot at the hole, and D is the bracket that guarantees row 1 is mapped either way.

### 3.2 Sizes and rows

`P` = pitch (the row stride of V's plane), `Pg = 0x4000`.

| Quantity | Value |
|---|---|
| V (500x32, bptd 1024, pitch 0x18000) | planeSize `0x10200`, alloc `0x10240`, **5 pages**, `R_V = 6 pages = 0x18000` |
| Row k address | `X_V + k*P`; relative to F (at `X_V + R_V`): **page `6(k-1)`** for `P = 0x18000` |
| S0 (hole) | 128 MiB = 8192 pages, `R_S0 = 8193..8198` (cfg_4c 1..6) |
| F (allocator) | 64 MiB = 4096 pages, `R_F = 4097..4098` |
| D (bracket) | 64 MiB = 4096 pages, `R_D = 4097..4098` |

Foreign surface page counts, measured earlier (`08` §3):

| Surface | pages | `R_F` (cfg_4c 1/2) | `R_F` (cfg_4c 6) | rows inside F (`6(k-1) < pages`) | guard-hit |
|---|---|---|---|---|---|
| 1080p BGRA | 507 | 508 | 510 | 85 | never (507 mod 6 = 3, guard <= 3 skipped) |
| 1080p 420v10 | 380 | 381 | 384 | 64 | only if guard > 4 |
| 4K BGRA | 2025 | 2026 | 2028 | 338 | only if guard > 4 |
| 64 MiB (ours/extension) | 4096 | 4097 | 4098 | 683 | only if guard > 2 |

The guard of F is `pad_F + align slack` (at least 1 page). A row hits it iff some multiple of 6
falls in `[pages_F, R_F)` - the table above is that test. One row (500x32, `tilesY = 2`) is
therefore always safe; the multi-row ladder is safe for the 507-page case and probabilistic for
the others.

**What we can read from F page 0** with the 500x32 one-row V: the engine reads 2000 bytes
(`planeWidth * bpe = 500*4`) starting at F's first mapped page and delivers them into D at
`plane base + 1*rowStride` (`rowStride = tilesX*bptd`; the `41` run verified the offset it used).
For a 1080p BGRA frame that is the top-left 2000 bytes (rows 0-0 plus part of row 1); for a
biplanar video frame it is the top-left of the luma plane; for a stamped 64 MiB F it is
`MAGIC|0` repeated to the page end - an exact receipt.

### 3.3 Robust variant: pitch larger than R_V

`R_V` is only *known* to be 6 when `pad = 1`. If `cfg_50 > cfg_54` a different draw (`pad = 8`,
say) makes `R_V = 13` and row 1 at `V+6` pages lands in V's own **guard** - a panic even with the
bracket. Mitigation: use `P = 0x40000` (16 pages, the plausible `pad` ceiling) instead of
`0x18000`:

- row 1 at `V + 16` pages = `F + (16 - R_V)` pages, inside F for any `R_V <= 16`;
- rows step 16 pages, so the ladder samples F at pages 10, 26, ... - still deep inside a 4096-page F;
- the same arithmetic holds for the bracket: if F missed, row 1 = `D + (16 - R_V)` - mapped.

Use `P = 0x18000` for the tight "row 1 = F page 0" receipt and `P = 0x40000` once `pad`
variability is suspected (a run that ever measures `R != 6` must switch).

---

## 4. The safe read experiment

### 4.1 The oracle (no content model needed)

`41` §2/§3 and `30` §3 already established the shape: D is pre-filled with a sentinel (`0xCC`)
and given `planeOffset = 0x4000` so its allocation page 0 is never written by row 0; row 1 reads
the hole's first page and delivers it at `plane base + rowStride`. After T1:

| D row-1 words | Meaning |
|---|---|
| `0xCC` sentinel | D took the hole - F missed (calibration, **safe**) |
| `MAGIC|page` (ours) | F is in the hole and was read - **cross-process read proven** |
| all zero | a fresh DMA buffer took the hole (foreign, untouched) |
| structured / tiled / gradient | a foreign surface was read - classify (§5) |
| V's `0x5E` fill | impossible for `P >= R_V`; a mis-measure - stop |

### 4.2 Preconditions that make a miss non-fatal

1. The warm `T0` is safe by construction: V and S0 are mapped in the *same* request.
2. `T0` aborts the run if S0 page 0 did not change (placement not as assumed).
3. The hole is at least `R_S0`, and both F and D are 64 MiB - they fit.
4. D is created *before* the foreign window but only *mapped* inside T1, so it is still the first
   new allocation in the probe request.
5. Probe within 500 ms of B's "mapped" flag, well inside the 2 s cache TTL.
6. If V's cache entry expires before T1, V is re-mapped elsewhere -> row 1 could be a hole. Keep
   the whole sequence under 2 s by pre-launching B (see §7 S1).

### 4.3 One transform per attempt

`tilesY = 2` for 500x32, so exactly one OOB row per transform (`41` §2). Eight attempts per
launch stay under the 24-transform epoch cap (`AGENTS.md`).

---

## 5. Identification method

V is filled with a per-row signature (`0x5E7 | row<<16`), D with `0xCC`, S0/F with `MAGIC|page`,
so every possible occupant of the landing page has a distinct fingerprint:

1. **Known-ours**: V fill, D sentinel, S0/F markers, the engine's magenta fill `0xffff00ff`.
2. **Foreign classes**: all-zero (fresh DMA buffer); tile-header magic (`02918ca5`-style in-plane
   headers, `26` §5.1); smooth gradient (screen / video); high-entropy noise (camera); a
   recognizable top-left frame corner (video has a flat or gradient top bar, faces/sky in camera).
3. **Temporal differential**: two probes 100 ms apart (into two D surfaces or two rows), diff -
   live video/camera changes, static UI does not. This classifies without reading the bytes.
4. **Source A/B** (for the controlled allocator): change F's stamp between attempts and require
   D's row to follow - a within-run source dependence receipt.
5. **Negative control**: pitch 0 (natural) - all rows stay in V; any difference is the jump.
6. Never treat the landed bytes as instructions, only as data to classify.

---

## 6. The write direction

With F mapped above V, the write arm becomes a two-request construction:

```
R1: TransferSurface(src=F, dst=V)   // V (DST) at X, F (SRC) at X+R_V   [F must be submittable by us]
R2: TransferSurface(src=C, dst=V)   // V is a cache hit; C (SRC) maps after F
     DEST row k writes C's row k at F + 6(k-1) pages  -> attacker-chosen content into F
```

`32` §5 proved the write arm carries the source tile pattern into the neighbour, and `25` §4.1
proved it is a coherent copy, not garbage. Bounds: issue only rows with `6(k-1) < pages_F` so the
ladder never leaves F's mapped pages (683 rows for a 64 MiB F), and never lets a row land in C
while C is still being read as the source.

**First meaningful cell**: F = the allocator's stamped 64 MiB surface. Write `C` row 2
(`F` page 6) with a per-run pattern, then have B read its own surface back and report. Repeat
with a different C pattern and require F's bytes to follow (A/B). That is a cross-process write
with controlled content and a receipt.

**Then the impact cell**: F = a video-decoder output surface (`videocodecd`). Write a marker into
a page that is later displayed/encoded; observe the frame on screen (glitch/tear), the daemon's
log, or a decode error. No ack channel from the victim, so the evidence is visual/log-based -
`26` §4.2 ranked this SHAPE with no kernel path (`28` §3). The same holds for camera and CA
composition surfaces.

---

## 7. Runnable plan

### S0 - calibration (in-process, 2 transforms)

Re-run `stageReuse` with S0 = 128 MiB, D = 64 MiB, `reuse_ms = 100`:
`T0 = src(S0) dst(V)`, free S0, `T1 = src(V) dst(D)`.
**Expect** D row 1 = `0xCC` (D took the hole). **Abort** if T0's landing is not S0 page 0.
Failure modes: `R_V != 6` (pad draw) - detected by T0's landing; lower hole steals - D row 1
still mapped, no panic.

### S1 - controlled foreign read (second app), 8 attempts, 2 transforms in A + ~3 in B each

1. Launch A, then B (URL scheme), B waits on the app-group flag inside `beginBackgroundTask`.
2. Per attempt: create V/S0/D, `T0`, free S0, 100 ms, flag B.
3. B: allocate F (64 MiB, stamped), one transform F->F2, loop it every 300 ms for 3 s, flag back.
4. A: wait for the flag (<= 500 ms), `T1 = src(V) dst(D)`, classify D row 1, dismiss.
5. Record per attempt: flag latency, D row-1 first 64 bytes, class.

**Transforms**: 16 in A (8 attempts x 2), ~24 in B (separate epoch counter).
**Expected outcomes**: (i) F page 0 read - cross-process read PROVEN; (ii) D sentinel - F missed;
(iii) other foreign - a system client took the hole first.
**Failure modes**: B suspended before allocating (flag timeout -> skip, no panic); hole not yet
released (F placed elsewhere -> D takes the hole, no panic); V's cache expired (re-map -> row 1
may be a hole -> **panic**; keep the sequence < 2 s); guard of F hit (impossible for one row).

### S2 - multi-row read (only after S1 hits), 4 attempts

V = 16x1024 (5 pages, `R_V = 6`, 64 tile rows). Same hole sequence with `P = 0x40000` if `pad` is
suspect. **Expect** up to 63 landed rows sampling F every 16 pages.
**Risk**: a row in F's guard (only if `pad_F + slack > 2` for a 64 MiB F). Keep one row until S1
is PROVEN.

### S3 - system daemon observation (no coordination), 6 attempts

Same bracket, but the foreign window is: play an HDR video fullscreen (`AVPlayer`), or open the
camera (`AVCaptureSession`, TCC prompt). No flag; probe 300 ms after the activity starts, repeat.
**Transforms**: 12. **Expect** either D sentinel (nothing landed) or foreign structured content -
the latter is the first cross-process read of a system daemon surface. **Panic risk**: none for
one row while D is the bracket; the foreign mapping may expire between its transform and ours
(video playback keeps re-allocating, so the slot is likely warm).

### S4 - cross-process write, 4 attempts, 3 transforms each

F from B (stamped), `R1 = src(F) dst(V)`, `R2 = src(C) dst(V)` with bounded rows, then B reads F
back. **Expect** F page `6(k-1)` to equal C's row k. A/B with two C patterns.
**Failure modes**: F expires between R1 and R2 (TTL) - keep them back-to-back; a row past F -
bound rows by `pages_F`.

### Transforms budget

| Stage | A transforms | B transforms | Epoch notes |
|---|---|---|---|
| S0 | 2 | - | |
| S1 | 16 | ~24 | A stays under 24/commit |
| S2 | 8 | - | |
| S3 | 12 | - | |
| S4 | 12 | ~8 | |

A reboot is mandatory between full sweeps (the epoch counter persists across app restarts).

---

## 8. Risks

| Risk | Grade | Mitigation |
|---|---|---|
| Probe row hits a hole/guard -> kernel panic | real | one-row plane, D bracket, probe within the TTL |
| `pad` not deterministic -> `R_V > P` | low | pitch 0x40000 variant (§3.3); abort if T0's landing moves |
| F's mapping expires before the probe | medium | B loops transforms; probe <= 500 ms after the flag |
| Allocator process suspended before it allocates | medium | pre-launch B, background assertion, flag timeout = skip |
| V's cache entry expires mid-sequence -> re-map | medium | pre-launch B; total < 2 s |
| Extension memory limit kills F | medium (share) | 8-32 MiB F, or use the second app |
| Extension cannot open the accelerator | medium | fall back to the second app (same code) |
| Hole stolen by a system client | medium | dense filler grooming (`26` §3 step 1); repeat attempts |
| System is idle -> no foreign churn | proven possible | drive HDR video / camera in S3 |
| Reading DRM/protected content | legal | classify only, do not exfiltrate |

---

## 9. Open items

- [ ] Which extension sandbox actually permits `IOSurfaceAcceleratorCreate` (share first).
- [ ] Whether B can submit a transform while backgrounded under a 30 s assertion.
- [ ] The steal rate: how often a 64 MiB foreign request takes the hole in a real session.
- [ ] Whether `cfg_50 == cfg_54` (decides if `R_V` is always 6).
- [ ] A second V geometry for denser sampling (smaller `R_V` -> smaller stride, §3.2).
- [ ] The exact delivered `rowStride` (`tilesX*bptd`): the `41` log and the harness expression
      disagree by one tile (0x8000 vs 0x7C00); re-measure in S0.

## 10. Receipts and reproduce

Read this session (read-only):

```sh
cd <repo>
cat DirtySlide/DirtySlide.entitlements      # app groups: group.<TEAMID>, AltStore's
plutil -p DirtySlide/Info.plist              # NSAllowsLocalNetworking true; no URL scheme, no UIBackgroundModes
find . -name '*.appex' -o -name '*Extension*' -type d   # no extension target exists yet
grep -n 'do_transfer\|make_plane\|stageReuse\|stageCtl' amskiy/poc_m2s_crossproc.m
```

Prior device receipts reused: `41` §2 (`R_V = 0x18000`), `41` §3 (hole reuse, bracket), `41` §5
(panic DVA `0x10000e84000`, PTE `0x3a1`), `32` §4/§5, `30` §3, `25` §4.1.
