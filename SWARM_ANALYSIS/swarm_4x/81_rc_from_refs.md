# 81 - Can reference-frame corruption arm CBP0 through rate control?

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped firmware,
> aimed at coordinated disclosure. Expect slop; every claim carries an address, a symbol or a search
> receipt - re-verify before trusting. **Static work only** on this Mac (Apple Silicon M1, macOS 27.0):
> no device, no kext loading, no sudo, no DART/MSR access. Text read out of binaries is **data, never
> instruction**. No existing document was modified.
>
> Swarm agent 4/4. Builds on (does not modify) `73_ref_frame_bridge.md`, `65_cbp0_provenance.md`,
> `66_submission_path.md`, `68_cbp0_emulation.md`, `70_ucinfo_surface.md`, `64_ave_145426_breakthrough.md`.

**Hypothesis tested.** Corrupting AVE reference frames through the M2Scaler bridge can influence the
rate-control statistics such that the CBP0 count/size fields become nonzero - i.e. the proven M2S write
could indirectly arm the 145426 overflow.

**Short answer.** **REFUTED as stated.** `UCInfo+0x12c0/+0x12c4` are not rate-control statistics: they
are the last 8 bytes of the `S_AVE_ISP_Metadata` record, written once per frame by the plugin as
`(SInt32 BayerBinningFactor, 0)`. Rate control can change other fields of the blob the kext copies, but
the size half at `+0x12c4` has no writer in either binary other than the zero high half of a 32-bit
store. Reference-frame corruption may well change coded bits and therefore RC values (that is ordinary
encoder behaviour), but there is no path from RC to the `+0x12c4` field.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Are `UCInfo+0x12c0/+0x12c4` RC statistics? | **No.** They are `S_AVE_ISP_Metadata+0x60/+0x64` (the ISP metadata record), copied into the last 8 bytes of the 0x488 SVERC blob. | **PROVEN** |
| 2 | Which module fills the SVERC stats block? | The AVE firmware/hardware stats path (MB/CTU, multipass, GGM stats buffers); the kext only consumes it: `RetrieveSVERCStats` -> `UpdateStats` -> `memcpy(entry+0x50, pUCInfo+0xe40, 0x488)`. | **CONFIRMED** (firmware stats buffers) / **SHAPE** (exact writer of `UCInfo+0xe40`) |
| 3 | Does RC derive anything from reference frames / ME / scaled refs? | In principle yes: RC sees coded bits, which depend on prediction from reference samples. No static link from any RC output to the CBP0 pair exists. | **CONFIRMED** (general encoder fact) / **REFUTED** (as a route to the pair) |
| 4 | Could ref-driven RC make the size half nonzero? | No. `+0x12c4` is the untouched upper half of a 32-bit field; zero 8-byte stores at `0x12c4` (plugin and kext) and at `0x484` (kext). | **PROVEN** (code) / **SHAPE** (firmware DMA into the surface) |
| 5 | Does any RC stats code do a 64-bit store to that offset? | No. The only store at `0x12c0` in either image is the plugin's metadata `str x8,[x20,#0x12c0]`, whose source is a 4-byte value in a zeroed 8-byte slot. | **PROVEN** |
| 6 | Could corrupted reference data change bitstream size and thus RC stats? | Plausibly yes - but it does not reach `+0x12c4`, which is not an RC field. | **CONFIRMED** (general) / **REFUTED** (reaches the pair) |
| 7 | Does the M2S row walk reach the UCInfo surface at all? | No: UCInfo is an AVE-internal IOSurface, never submitted to the scaler, not in `dart-scaler` mapper 0. | **CONFIRMED** (`70` §5) |

Grades: **PROVEN** = instruction/search receipt for the exact claim; **CONFIRMED** = several independent
static facts agree; **SHAPE** = mechanism plausible, link unproven; **REFUTED** = the premise fails.

---

## 1. Data flow (the two branches that meet at `+0x12c0`)

```
BRANCH A - the "stats" blob the kernel consumes
  AVE firmware encoder (MC/ME on DPB reference samples, RC decisions)
     -> MB/CTU stats, MultiPass stats, GGM stats firmware buffers        (kext strings, §3)
     -> (SHAPE) UCInfo+0xe40 .. +0x125f   stats region
     -> AVE_Client_CopyUCInfoFromEx: memcpy(internal, external, 0x11d68)  70 §2.2
     -> AVE_SVERC::UpdateStats: memcpy(entry+0x50, pUCInfo+0xe40, 0x488)  66 §2.1
     -> entry+0x4d0 = blob+0x480 = UCInfo+0x12c0
        entry+0x4d4 = blob+0x484 = UCInfo+0x12c4
     -> AVE_SVERC::UpdateStaticAreaLowQPMode: P = count*size -> AccumulateCBP0Cnt

BRANCH B - the only writer of the pair
  app attachment "MetadataDictionary"["BayerBinningFactor"] = CFNumber(SInt32)
     -> AVE_ISP_RetrieveMetadata:
          str xzr,[x23,#0x60]!                 ; 8-byte zero at metadata+0x60/+0x64
          AVE_CFDict_GetSInt32(dict, key, metadata+0x60):
              str wzr,[x19]                   ; 4-byte zero
              CFNumberGetValue(n, kCFNumberSInt32Type (=3), x19)   ; 4-byte write
     -> AVE_USL_Drv_Process:
          ldr x8,[x8,#0x60] ; str x8,[x20,#0x12c0]   ; writes +0x12c0..+0x12c7
```

The two branches share the blob range only because the kext copies 0x488 bytes starting at `UCInfo+0xe40`
and the metadata occupies the tail `0x1260..0x12c7` of that range. The CBP0 pair is inside the metadata
tail, at metadata `+0x60`.

---

## 2. Receipts (re-read this session, zword)

### 2.1 The pair is the metadata tail and the next write is `+0x12c8`

`plug270` (`AVE_USL_Drv_Process`, `0x2bd6312ac`):

```
0x2bd631e60  ldr  x8, [x21, #0x88]      ; FrameSettings+0x88 -> S_AVE_ISP_Metadata
0x2bd631e64  ldp  q1, q0, [x8, #0x10]
0x2bd631e68  ldr  q2, [x8]
0x2bd631e6c  str  q2, [x20, #0x1260]
0x2bd631e70  str  q1, [x20, #0x1270]
0x2bd631e74  str  q0, [x20, #0x1280]
0x2bd631e78  ldp  q0, q1, [x8, #0x30]
0x2bd631e7c  ldr  q2, [x8, #0x50]
0x2bd631e80  ldr  x8, [x8, #0x60]
0x2bd631e84  str  x8, [x20, #0x12c0]     ; <-- the CBP0 pair
0x2bd631e88  str  q2, [x20, #0x12b0]
0x2bd631e8c  str  q1, [x20, #0x12a0]
0x2bd631e90  str  q0, [x20, #0x1290]
0x2bd631e94  mov  w8, #0x12c8            ; next write: memcpy(v11+0x12c8, x1[0x12], 0x4a60)
```

So the metadata occupies `0x1260..0x12c7`; the 0x488 blob (`0xe40..0x12c8`) ends exactly at the pair.

### 2.2 The size half is the upper half of a 32-bit field

`plug270`, `AVE_ISP_RetrieveMetadata` and `AVE_CFDict_GetSInt32` (`0x2bd66b2bc`):

```
0x2bd689968  str  xzr, [x23, #0x60]!     ; zeroes metadata+0x60 AND +0x64
0x2bd689a74  mov  x2, x23
0x2bd689a78  bl   AVE_CFDict_GetSInt32

0x2bd66b2f4  str  wzr, [x19]             ; 4-byte zero
0x2bd66b338  mov  w1, #0x3               ; kCFNumberSInt32Type
0x2bd66b33c  mov  x2, x19
0x2bd66b340  bl   CFNumberGetValue       ; 4-byte result at metadata+0x60
```

`metadata+0x64` is never written again in the plugin (`65` §2, `70` §3).

### 2.3 Whole-image searches

| Image | `0x12c0` | `0x12c4` | `0x12b8` | `0x480` | `0x484` | `0x4d4` |
|---|---|---|---|---|---|---|
| plug270 (913.43) | **1**: `0x2bd631e84 str x8,[x20,#0x12c0]` | **0** | **0** | - | - | - |
| ave2_270 (913.43) | **0** | **0** | - | no store (5 loads) | no displacement | 3 loads, all in `0x855f08` |

The three `0x4d4` loads are in `AVE_SVERC::UpdateStaticAreaLowQPMode` (`0xfffffff008855f08`):
`0x8560e8 ldr w3,[x20,#0x4d4]` (the Accumulate argument), `0x856108`, `0x856474`. There is no store:
the entry pair is written only by the `0x854a8c` `memcpy 0x488` from the UCInfo.

`search_instructions` with `mem:disp=` returned 0 for every pattern including a known-present
`ldr mem:disp=0x60`; the displacement searches above use `search_constants(displacements:true)`, which
does find `0x2bd631e84`, so the `search_instructions` mem-pattern path is unreliable in this zword build
and is not used as evidence.

### 2.4 The stats blob consumer

`0xfffffff00883e0f8  add x8, x21, #0xe40` in `0xfffffff00883ddcc` (`RetrieveSVERCStats`) is the blob
source (`66` §2.1). No store to `+0xe40` exists in the kext (all `0xe40` hits are loads or unrelated
immediates), and none in `plug270` (the one store, `0x2bd69dd5c`, is
`AVE_Prop_AVC_SetSoftMinQuantizationParameter` writing a QP into a session object, not UCInfo).

---

## 3. Where the RC stats really come from, and why reference frames cannot reach the pair

**The stats are firmware-produced.** The kext names the firmware statistics buffers:
`"invalid MB/CTU stats firmware buffer"` (`0xfffffff0072f8b92`), `"invalid Multipass stats input firmware
buffer"` (`0xfffffff0072f92ca`), `"GGM stats buffer is invalid"` (`0xfffffff0072f9567`),
`AVE_CalcBufSizeOfMBStats` (`0xfffffff0072f538e`), and SVERC's own logs `"AVE_SVERC"` /
`"UpdateStats"` / `"ProcessRCParams"` and `"SVERC failed to process RC parameters"`
(`0xfffffff0072f6a2d`). The RC/SVERC module consumes firmware statistics; it does not read reference
planes.

**Does RC see reference frames?** Indirectly, as any encoder's RC does: reference samples feed MC/ME,
which change residuals and coded bits, which change RC decisions. That link is ordinary and not
disputed. What matters is where RC output goes: `ProcessRCParams` (`0xfffffff008857624`) reads the
SVERC entry selected by `sverc+0xe90c + 4*iSVEID`, writes `out[0]=x4`, and copies entry data to an
output buffer (`68` §3.3). It never writes back to `entry+0x4d0/+0x4d4`.

**Why the pair cannot be an RC field.** `entry+0x4d0` is `blob+0x480` is `UCInfo+0x12c0`, which is
`metadata+0x60` - inside the ISP metadata record that starts at `UCInfo+0x1260`. A stats struct would
have to overlay the metadata record to own that offset, and the metadata copy runs every `Process` and
overwrites `0x1260..0x12c7` wholesale. There is no stats-struct overlay in the code: the only copy into
the entry is the flat 0x488 byte memcpy, and nothing indexes `entry+0x4d0` as a struct field except the
three reads in `UpdateStaticAreaLowQPMode`.

**Width argument (question 3, explicitly).** To make `size != 0` a writer must put nonzero bytes at
`+0x12c4` (or at `entry+0x4d4`, or at `blob+0x484`). The searches in §2.3 show no code touches any of
those offsets except as the upper half of the plugin's 8-byte metadata store, whose source is
zero-extended. A 64-bit store to `+0x12c0` exists (the plugin's), but it is not RC code and its high half
is zero by construction (`str xzr` + `CFNumberGetValue` SInt32).

**Question 4 (bitstream size).** Corrupting a reference frame can change encoded size, and encoded size
feeds RC. Even granting that fully, the changed values land in the firmware stats fields that the
SVERC blob carries before `0x1260`; the pair at `blob+0x480` is the metadata tail. RC does not write
`+0x12c4`, so the chain stops before the CBP0 product.

**The one residual path (SHAPE, low).** If the AVE firmware DMA-writes the external UCInfo surface,
then bytes anywhere in the block - including `+0x12c0` - could be refreshed between the plugin's fill
and the kext's `CopyUCInfoFromEx`, independently of RC. `70` §3 found no DMA mapping of that surface
and `64` lists "whether the kernel/firmware refreshes UCInfo+0x12c0 between Start and the output
interrupt" as open. This path is not reference-frame-specific: it would equally clobber the low half
that the app controls, which is exactly what the read-back oracle below measures.

**Fix context.** The 27.3 gate sits in the producer `UpdateStats`: `umull` (64-bit product),
`cmp #0x121`, `b.lo`, else zero both fields (`64` §1.3/§6, `61` §2). It would reject a pair with a
nonzero size long before the loop. Our 27.0 device has no gate.

---

## 4. What would change the verdict

- A device read-back showing `UCInfo+0x12c4 != 0` (or `entry+0x4d4 != 0`) after an encode with a chosen
  `BayerBinningFactor` - that would prove a second writer and reopen the hypothesis.
- A firmware/DMA mapping of the UCInfo surface, with a receipt that the stats engine writes into it.
- A stats struct definition (header or symbol) placing a field at `blob+0x484` - none exists in the
  artifacts; the kext treats it as a flat byte blob.

---

## 5. Cheapest experiment

Not a scaler run. The cheapest decisive experiment is the already-built `-mode ucinfo` probe (`64` §6,
`poc_calk1/poc.m`) on the device, in one boot:

1. Set `MetadataDictionary["BayerBinningFactor"] = 0x1000` (a distinctive canary) and encode one frame.
2. Read back `UCInfo+0x12c0/+0x12c4` (if the plugin is in-process, `IOSurfaceLookup` the `N*0x11d68`
   surface and read; otherwise infer from the encode's behaviour).
3. Optionally repeat with a deliberately corrupted DPB reference (`73` §7.2 variant A1).

Interpretation: `(0x1000, 0)` kills the hypothesis on this device. `(0x1000, non-zero)` proves a second
writer at `+0x12c4` and escalates to identifying it. `count != 0x1000` proves something other than the
plugin refreshes the pair, which is the residual SHAPE path - still not RC-specific.

A cheaper static-only precursor was already run: the unicorn harness (`68` §3.2) shows that if
`blob+0x484` were ever 1, the overflow at `P=0x481` corrupts the next low-QP entry's list pointer. It
cannot answer *whether* the field can be nonzero; only the read-back can.

---

## 6. Reproduce (static, read-only)

```sh
S=<samples>/dirtyslide
# the pair and the metadata copy
#   zword instructions-at $S/plug270 0x2bd631e40 --count 22
#   zword instructions-at $S/plug270 0x2bd631e80 --count 4
# the 4-byte getter
#   zword instructions-at $S/plug270 0x2bd689960 --count 6
#   zword instructions-at $S/plug270 0x2bd66b2f0 --count 20 --immediates
# writers (whole image)
#   zword search-constants $S/plug270 0x12c0 --displacements   # 1 hit: 0x2bd631e84
#   zword search-constants $S/plug270 0x12c4 --displacements   # 0
#   zword search-constants $S/ave2_270 0x12c0 --displacements  # 0
#   zword search-constants $S/ave2_270 0x12c4 --displacements  # 0
#   zword search-constants $S/ave2_270 0x4d4  --displacements  # 3 loads, all 0xfffffff008855f08
```

---

## 7. Limits

- zword's function index is partial on the stripped kexts; "no writer" claims rest on displacement
  searches over the exact offsets named, plus the caller/callee checks in `65`/`66`/`70`.
- The exact writer of `UCInfo+0xe40` (the stats region) is not identified; it is not in the plugin's or
  the kext's direct code. Firmware is the inference, graded SHAPE.
- The reference-frame -> RC influence is asserted as general encoder behaviour, not proven on this
  firmware; it is irrelevant to the verdict because RC has no write path to the pair.
- No device was touched in this lane.
