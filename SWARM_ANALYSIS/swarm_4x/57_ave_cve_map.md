# 57 — AVEVideoEncoder (AppleAVE2) iOS 27.3 advisory: CVE → fix map, with the CAL-K1/candidate-A cross-check

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's devices and Apple's publicly-shipped firmware, coordinated-disclosure
> aim. Every claim cites an address, a string, or a command receipt; nothing here is a weapon.
> Swarm agent 1/4, **static only** (no device access).

Inputs (absolute paths, read-only):
`<firmware>/{24A435__iPhone17,5,24B115__iPhone17,5}/kexts/com.apple.driver.AppleAVE2`,
`.../k273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` (27.3 kernelcache; AppleAVE2 extracted with
`ipsw kernel extract`), the 27.3 dyld cache at `.../273_dsc/24C65__iPhone17,5/` (ave.videoencoder),
`docs/CURRENT_STAGE.md`, `REPORT_CALIF_CHAIN.md` §3.1/§4a–4e/§7, `analysis/ave2_weaponize.md`,
`analysis/ave2_extcal_v192.md`, `analysis/ave2_candA_other_channels.md`, and the sibling swarm report
`58_ave_poc_reconcile.md` (public AVETemporalPoC vs CAL-K1).

Grades (project convention, defined here for this file):

| Grade | Meaning |
|---|---|
| **PROVEN** | Both-side instruction receipts for the exact compare/bound being described. |
| **CONFIRMED** | Both-side function receipt + a named refusal string or assert that only exists on the fixed side. |
| **SHAPE** | Fix shape and Apple's impact wording agree, but the CVE→site assignment cannot be proven from the advisory. |
| **REFUTED** | The code said to carry the fix is unchanged (or the claim's premise fails). |

---

## 0. Verdict up front

| CVE (27.3 advisory, 150141) | Best-fit fix family | Grade (site / CVE) | Matches candidate A? |
|---|---|---|---|
| **CVE-2026-132485** — integer overflow, input validation; system termination | `AVE_CalcBufSizeOfDPB` + `AVE_CalcBufSizeOfMCTFOutput`: 32-bit size products with the store **before** the overflow check → 64-bit products and check **before** the store | **PROVEN / SHAPE-STRONG** | **No** |
| **CVE-2026-132490** — OOB write, bounds checking; termination or corrupt kernel memory | `AVE_Client_Enc_Check_Process` (layer-ID bound, frame-number range, ANFD entry/rect checks) + `AVE_CHM_SetDataInfo_Frame` (signed frame number) | **CONFIRMED / SHAPE** | **No** (different consumer; same per-layer arrays) |
| **CVE-2026-145426** — OOB write, input validation; termination or **write kernel memory** | `AVE_SVERC::UpdateStats` CBP0 flag-size product bound + `AVE_UCCmd_CheckParam_{Prepare,Start}` client-name/UCInfo checks + `AVE_Client_Start` UCInfo epoch checks | **CONFIRMED / SHAPE** | **No** |
| (CAL-K1 / AVETemporalPoC bug) | VPS sub-layer fill loop `pClient[0x4678+4i]` etc. | fixed in **27.2**, not 27.3 | **It is the candidate-A channel** |

**The single most important attribution:** CVE-2026-132485 is the size-overflow family
(`AVE_CalcBufSizeOfDPB` / `AVE_CalcBufSizeOfMCTFOutput`), and the fix is a genuine integer-overflow fix
(64-bit arithmetic + validate-before-store). None of the three 27.3 CVEs is the candidate-A / CAL-K1
VPS-fill bug: that function is **byte-identical** in 913.72.1 (zword diff: similarity 1000).

---

## 1. Premise correction: which window owns the 27.3 CVEs

The task brief asked to diff **27.0 (913.43) vs 27.2 (913.64.1)**. That window is the **iOS 27.2**
advisory wave (support.apple.com/149230) and carries *different* CVE IDs (CVE-2026-112705 Calif.io,
112689, 112470/112469/112468, 112466). The **27.3** advisory (support.apple.com/150141, released
2026-12-14) lists **CVE-2026-132485, CVE-2026-132490, CVE-2026-145426** for AVEVideoEncoder, and the
fixed AVE2 build is **913.72.1** in 24C65. I therefore did both windows:

- **27.2 → 27.3** for the three CVEs in scope (the main map, §4–§7);
- **27.0 → 27.2** for candidate A, to answer "does the CAL-K1 bug belong to one of the three?" (§8).

The 27.0 build remains the device build (iPhone16e / 24A435), so "live on 27.0" is stated per family.

---

## 2. Artifacts and version receipts

| Artifact | Version | `__text` size | Source | Receipt |
|---|---|---|---|---|
| AppleAVE2 (27.0, 24A435) | **913.43.1** | `0x1d0028` | `24A435__iPhone17,5/kexts/` | `strings`; `otool -l` |
| AppleAVE2 (27.2 RC, 24B115) | **913.64.1** | `0x1d3ef8` | `24B115__iPhone17,5/kexts/` | `strings`; `otool -l` |
| AppleAVE2 (27.3, 24C65) | **913.72.1** | `0x1d46f8` | extracted from `k273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` | `ipsw kernel kexts`; `otool -l` |
| ave.videoencoder (27.2) | 913.64.x | — | `24B115__iPhone17,5/plugins_24B115/` | strings |
| ave.videoencoder (27.3) | **913.72.1** | — | `273_dsc/24C65__iPhone17,5` via `ipsw dyld extract … /System/Library/VideoCodecs/ave.videoencoder` | `strings` |

Kernel versions (`ipsw kernel version`): 27.0.0 `xnu-13432.2.10~2`, 27.2.0 `xnu-13432.42.3~28`,
27.3.0 `xnu-13432.62.1~10` (all `RELEASE_ARM64_T8140`).

`zword diff ave2_272 ave2_273` summary: **2920 matched, 258 changed, 1 removed, 199 unmatched-new /
198 unmatched-old, 74 ambiguous groups**; `__text` grows by exactly `+0x800`.

---

## 3. Method

- Both-side function pairing by `zword diff --view changed`, then per-pair pseudocode hunks
  (`--view pair --function <addr> --side new --limit 256`) and raw instruction pages
  (`zword instructions-at <binary-id> <addr> --count 64`, paged to the function end).
- New strings located with `zword find_string` and attributed to their referencing functions; the
  added/removed CString set computed with `strings -a | sort -u | comm`.
- Stores and checks are quoted from the **original bytes**, not from the decompiler alone. zword
  reports `partial` on the function index (unreached executable bytes / unresolved indirect calls);
  absence of a hit is therefore treated as inconclusive unless backed by a string-set delta.

Stores used (all under `T=<workdir>`):
`T/zw_d270` (27.0↔27.2), `T/zw_d273` (27.2↔27.3), `T/zw_plug` (ave.videoencoder 27.2↔27.3).
Copies of the binaries live under `<samples>/dirtyslide/` (the MCP import root).

---

## 4. The main map

Apple's advisory gives no CVE→site map. The assignments below are ours, by fix shape; the "CVE"
column grade says how far the evidence carries the assignment.

| CVE | Apple impact (verbatim) | Apple description (verbatim) | Credit | Fixed site(s) in 913.72.1 | Grade (site / CVE) |
|---|---|---|---|---|---|
| **132485** | "An app may be able to cause unexpected system termination" | "An integer overflow was addressed with improved input validation." | Hcamael and 章鱼哥@aipy | `0x874058c` (DPB size) and `0x87430e8` (MCTFOutput size) | **PROVEN / SHAPE-STRONG** |
| **132490** | "An app may be able to cause unexpected system termination or corrupt kernel memory" | "An out-of-bounds write issue was addressed with improved bounds checking." | Hcamael and 章鱼哥@aipy | `0x875e6bc` (AVE_Client_Enc_Check_Process), `0x87487bc` (AVE_CHM_SetDataInfo_Frame) | **CONFIRMED / SHAPE** |
| **145426** | "An app may be able to cause unexpected system termination or write kernel memory" | "An out-of-bounds write issue was addressed with improved input validation." | Anna Groza (@pwnlambda) of Calif.io, Franco Belman at Blackwing Intelligence | `0x8899a18` (AVE_SVERC::UpdateStats CBP0), `0x88b98c4`/`0x88b9b8c` (AVE_UCCmd_CheckParam_{Prepare,Start}), `0x8780104` (AVE_Client_Start UCInfo) | **CONFIRMED / SHAPE** |
| — | (candidate A / CAL-K1) | — | — | unchanged in 913.72.1 (`0x8841794`, similarity 1000) | **REFUTED as a 27.3 CVE** |

---

## 5. CVE-2026-132485 — integer overflow of DPB / MCTFOutput sizes

**Fixed functions.** The function logging `DPB size overflow` (27.3 `0xfffffff00874058c`; 27.2
`0xfffffff008729d90`; 27.0 `0xfffffff0086ff508`, identical 27.0↔27.2) and its MCTF twin logging
`MCTFOutput size overflow` (27.3 `0xfffffff0087430e8`; 27.2 `0xfffffff00872c80c`).

**27.2 (vulnerable) — size fields stored first, checked afterwards, with 32-bit multiplies:**

```
0xfffffff00872a3d4  mul  w9, w10, w9            ; 32-bit product
0xfffffff00872a3e4  cbz  x8, …
0xfffffff00872a3e8  stp  w26, w19, [x8]          ; <-- OOB-relevant size fields written
0xfffffff00872a3ec  stp  w28, w27, [x8, #0x8]
0xfffffff00872a3f0  sxtw x8, w19
0xfffffff00872a3f4  add  x8, x8, w26, sxtw
0xfffffff00872a3f8  add  x8, x8, w28, sxtw
0xfffffff00872a3fc  add  x24, x8, w27, sxtw
0xfffffff00872a400  tbnz w26, #0x1f, error
0xfffffff00872a404  tbnz w19, #0x1f, error
0xfffffff00872a408  tbnz w28, #0x1f, error
0xfffffff00872a40c  tbnz w27, #0x1f, error
0xfffffff00872a410  mov  w8, #0x80000000
0xfffffff00872a414  cmp  x24, x8
0xfffffff00872a418  b.lt ok                     ; check AFTER the store
```

The MCTF twin is the same shape: `0x872ca00 mul w27, w8, w9` → `0x872ca08 stp w25, w26, [x7]` /
`0x872ca0c stp w27, w28, [x7, #0x8]` → sign checks at `0x872ca20..0x872ca2c` → `0x872ca34 cmp x23, x8`.

**27.3 (fixed) — 64-bit products and the bound before the store:**

```
0xfffffff008740c10  add  x8, x22, x19
0xfffffff008740c14  add  x8, x8, x27
0xfffffff008740c18  add  x23, x8, x28
0xfffffff008740c1c  tbnz x27, #0x3f, error
0xfffffff008740c20  tbnz x22, #0x3f, error
0xfffffff008740c24  tbnz x19, #0x3f, error
0xfffffff008740c28  tbnz x28, #0x3f, error
0xfffffff008740c2c  mov  w8, #0x80000000
0xfffffff008740c30  cmp  x23, x8
0xfffffff008740c34  b.ge error                  ; <-- check BEFORE the store
0xfffffff008740c40  stp  w27, w22, [x25]
0xfffffff008740c44  stp  w19, w28, [x25, #0x8]
```

plus `smull x13, w11, w12` / `mul x27, x13, x10` earlier (64-bit widening products) replacing the
`mul w…` forms. The MCTF twin: `0x8743408..0x8743420` (same sign checks + `cmp x23,#0x80000000` +
`b.ge`) precedes `0x87434bc stp w26,w27,[x19]` / `0x87434c0 stp w28,w20,[x19,#0x8]`.

**String receipts.** The old log strings are removed and longer ones added in 27.3 (both contain more
64-bit arguments), e.g. added `"%lld %d AVE %s: %s:%d %s | DPB size overflow %d %d %d %d %lld %lld
%lld %lld %lld"` and `"... MCTFOutput size overflow %d %d %d %lld %lld %lld %lld %lld"`.

**Liveness.** The 27.2 function is *identical* to 27.0 (`zword diff` pair `class=identical`,
similarity 1000, `0x86ff508 ↔ 0x8729d90`), so the bug is live on our device; 27.3 is the only fix in
this data set.

**Why SHAPE-STRONG and not CONFIRMED for the CVE:** the site and the integer-overflow mechanism are
proven, and the advisory's wording ("integer overflow … improved input validation") fits the
32-bit→64-bit + validation reordering exactly. Apple publishes no site map, so the ID assignment
itself remains an inference. No other 27.3 AVE change we localized is an arithmetic size overflow,
so the family-level match is unique in what we could map.

---

## 6. CVE-2026-132490 — layer / frame / ANFD index bounds

**Fixed function A: `AVE_Client_Enc_Check_Process`** (27.3 `0xfffffff00875e6bc`; 27.2
`0xfffffff008747ca8`; 27.0 counterpart `0xfffffff00871d3fc`). Exact layer-ID bound:

```
0xfffffff00875e7d8  ldr  w8, [x20, #0x2c]       ; pIn->iLayerID
0xfffffff00875e7dc  ldr  w9, [x19, #0x1bb8]     ; pClient->sSessionCfg.sEnc.iLayerNum
0xfffffff00875e7e0  cmp  w8, w9
0xfffffff00875e7e4  b.hs reject                 ; iLayerID >= iLayerNum -> refuse
```

with the 27.3-only assert string
`"pIn->iLayerID < (uint32_t)pClient->sSessionCfg.sEnc.iLayerNum"` and log
`"… | layer ID out of range %p %lld %u %d"` (0 occurrences in 27.0/27.2, 2 in 27.3).

The same function adds (all new in 27.3):
- `"… | non-contiguous frame number %p %lld %p %u %lld"` and assert
  `"pIn->frameNumber == (uint32_t)(pClient->iLastFrameNumber + 1)"`;
- `"… | invalid ANFD entry %d %p %lld %d (%d %d %d %d %d)"` and assert
  `"pEntry->iBase > 0 && pEntry->sRect.iX >= 0 && pEntry->sRect.iY >= 0 && pEntry->sRect.iWidth >= 0 && pEntry->sRect.iHeight >= 0"`.

**Fixed function B: `AVE_CHM_SetDataInfo_Frame`** (27.3 `0xfffffff0087487bc`; 27.2
`0xfffffff008731e84`; 27.0 `0xfffffff0087075f4`). Signed frame-number validation:

```
0xfffffff008748824  ldr  w8, [x22, #0x228c]
0xfffffff008748828  cmp  w8, #0x1
0xfffffff00874882c  b.ne …
0xfffffff008748830  ldr  w8, [x22, #0x2040]
0xfffffff008748834  cmp  w8, #0x1
0xfffffff008748838  b.lt …
0xfffffff00874883c  ldrsw x8, [x20, #0x1828]
…
0xfffffff0087488b0  ldr  w8, [x20, #0x28]       ; the other select arm
0xfffffff0087488bc  lsr  x8, x8, #0x1f          ; sign bit
0xfffffff0087488c0  cbnz x8, reject             ; negative frame number -> refuse
```

with `"… | frame number out of range %p %lld %lld (range: [0,%d])"` and assert
`"pFrameData->sGOPInfo.iFrameNum >= 0 && pFrameData->sGOPInfo.iFrameNum <= 2147483647"`
(0 in 27.0/27.2, 2 in 27.3).

**Grade.** The added compares are receipted on both sides, so the *site* is CONFIRMED. The layer-ID
check is a textbook index bound into the per-layer arrays (OOB-write shape), and the ANFD `iBase`/
rect checks are entry-index bounds; that matches "out-of-bounds write … improved bounds checking".
The exact CVE→function assignment stays SHAPE.

**Note on adjacency to candidate A.** The per-layer arrays bounded here are the same family the
candidate-A fill walks (SPS[0]/SPS[1] at `pClient+0x6228`, stride `0x1c74` in 27.0). But this check
is in the frame/process consumer, not in `AVE_PSGen::Init`/`HEVC_VPS::Generate`; the fill loop itself
is unchanged in 27.3 (§8).

---

## 7. CVE-2026-145426 — CBP0 / client-name / UCInfo validation

Credited to Anna Groza (@pwnlambda) of Calif.io and Franco Belman (Blackwing). Three fixed
functions:

**A. `AVE_SVERC::UpdateStats`** (27.3 `0xfffffff008899a18`; 27.2 `0xfffffff008882ce8`; 27.0
`0xfffffff00885488c`, identical 27.0↔27.2). New product bound:

```
0xfffffff008899c24  ldr   w8, [x20, #0x4d0]     ; count/size field
0xfffffff008899c28  ldr   w9, [x20, #0x4d4]     ; second field
0xfffffff008899c2c  umull x8, w9, w8            ; 64-bit product
0xfffffff008899c30  cmp   x8, #0x121
0xfffffff008899c34  b.lo  ok                    ; reject when product >= 0x121 (289)
0xfffffff008899c38  …    log "CBP0 flag size out of range"
0xfffffff008899c…   str   xzr, [x20, #0x4d0]    ; oversized value cleared
```

with `"… | AVE_SVERC::UpdateStats CBP0 flag size out of range %p %lld | %u %u"` (new in 27.3).

**B. `AVE_UCCmd_CheckParam_Prepare` / `AVE_UCCmd_CheckParam_Start`** (27.3 `0xfffffff0088b98c4`
from 27.2 `0xfffffff0088a2a9c`; 27.3 `0xfffffff0088b9b8c` from 27.2 `0xfffffff0088a2c84`). New
`"client name not NUL-terminated"` refusal, plus `pIn->iUCInfoSID > 0` and `pIn->iUCInfoIdx >= 0`
asserts in the Start path (both strings absent from 27.0/27.2).

**C. `AVE_Client_Start`** (27.3 `0xfffffff008780104` from 27.2 `0xfffffff008769328`). New UCInfo
epoch/teardown checks: `"UCInfo epoch still live, prior stop not drained"` and
`"prior stop not drained"`, plus the pool assert
`pClient->pcUCInfoPool == NULL && pClient->pcExUCInfoPool == NULL && …`.

**Grade.** All three sites are CONFIRMED both-side; the CBP0 product bound is the most directly
write-shaped (two attacker-influenced fields multiplied into an index/size, then the value is
cleared on overflow), and the advisory's "OOB write … improved input validation" fits. Exact
CVE→site assignment is SHAPE. Note the 145426 credit is the only Calif.io credit among the three,
and this family is in the SVE rate-control / userclient-command area, not the VPS serializer.

---

## 8. Candidate A / CAL-K1 / AVETemporalPoC cross-check

### 8.1 Candidate A is unchanged in 27.3

| Object | 27.0 (913.43) | 27.2 (913.64.1) | 27.3 (913.72.1) | zword diff 27.2↔27.3 |
|---|---|---|---|---|
| `vps_encode_independent_layer_parameters` (the fill function, contains the `0x87fcc38` loop) | `0xfffffff0087fc86c` | `0xfffffff00882aa5c` | `0xfffffff008841794` | **identical**, similarity 1000 |
| fill loop (derived at the same function offset `+0x3CC`) | `0xfffffff0087fcc38` | `0xfffffff00882ae28` | `0xfffffff008841b60` | same instruction shape (`ldrb`/`tbz`/`strb w?,[x?,w?,uxtw]`) |
| `AVE_HEVC_CheckVPSExtBounds` (the gate) | `0xfffffff00875e6c8` (27.2 addr) | `0xfffffff00875e6c8` | `0xfffffff0087753b4` | **identical** 1000 |
| `AVE_Client_CheckLRMEInfo` | — | `0xfffffff008761c10` | `0xfffffff0087788fc` | **identical** 1000 |
| `AVE_Client_CheckMCTFInfo` | — | `0xfffffff00876108c` | `0xfffffff008777d78` | changed, similarity 994 — offset churn only (`0x1b84→0x1b8c`, `0x1b88→0x1b90`, log-base swaps), same check set |
| `AVE_PSGen::Init` | `0xfffffff0087de0b4` | `0xfffffff00880bff8` | `0xfffffff008822d58` | changed, similarity 948 — pClient fields shift by `+8` (`0x1f6c→0x1f74`, `0x1f50→0x1f58`, `0x1bb0→0x1bb8`), log bases change; the `iLayerNum < 1` gate is pre-existing, no new bound |
| `AVE_Prop_HEVC_SetDPBRequirements` (plugin composer) | 27.0 plugin | 27.2 plugin | 27.3 `0x2cc22356c` | **not in the 18 changed plugin functions**; `cmp w8,#0x11; b.ge` still at `0x2cc223a48` |

Consequence: the 27.3 AVE advisory's three CVEs are **not** the candidate-A VPS-fill bug. The
candidate-A gate wave is the **27.2** one (CVE-2026-112705 family); the 27.3 kext keeps the same
fill loop, the same ext-bounds gate, and the same plugin DPB cap (`N ≤ 16`).

### 8.2 The public PoC trigger vs the code

From `58_ave_poc_reconcile.md` and `analysis/ave2_vps_injection_key.md` (not re-derived here):
`NumberOfTemporalLayers = N` is stored raw at plugin `session+0x12438`; the plugin composes
`VPS+8 = vps_max_sub_layers_minus1 = N−1` (via `str w8,[x19,#0xc50]`). `AVE_PSGen::Init` then runs
the do-while fill:

```
0x87de2f4  ldr  w11, [x8, #0x3760]      ; count = VPS+8, 32-bit, client-blob field
0x87de2fc  str  w24, [x10, x9, lsl #2]  ; pClient+0x4678 + 4*i  (loop 1)
            ... same for pClient+0x6424 (loop 2) and pClient+0x8098 (loop 3)
0x87de30c  b.lo 0x87de2fc
```

It writes `count+1` u32 slots of `w24` (a small layer-id-derived value; `w24 ∈ {1,9}` with the
driver-refnum flag clear) and walks out of the `pClient` allocation into the in-object pool array
`pcaSurfacePool[3]` at `+0x147b0`, then past the `0x18000` page run. The teardown consumer
`AVE_Client_UninitSurfacePool` dereferences `pool[i]`; the fault stub is `0x86cfce8`
(`stp x0,x0,[x0]`) called with `x0 = pool[i] + 0x58`.

Documented receipts:
- public AVETemporalPoC: `N=16462` survives, **`N=16463` → `x19=1`, FAR=`0x59`**,
  `N=16464` → `x19=0x100000001`, FAR=`0x100000059`;
- CAL-K1 (ours): `N=16463` CLEAN, **`N=16464` → `x19=1`, FAR=`0x59`** (the one-slot shift is the
  `VPS+8 = prop−2` vs `prop−1` count difference; the reconciliation is §3 of `58_…md`).

### 8.3 Which of the three CVEs fits the PoC best?

**By impact wording alone, CVE-2026-132490** ("corrupt kernel memory", OOB write, bounds checking)
is the closest: the PoC is a length-controlled linear heap OOB write that corrupts a pool pointer
and crashes on teardown. **But the code attribution is REFUTED**: the fill function, the ext gate
and the DPB composer are all unchanged in 27.3, so the PoC's bug cannot be any of the three 27.3
CVEs. CVE-2026-132485 is an arithmetic size overflow (not this), and CVE-2026-145426 is in the
SVERC/UCCmd area (not this). The PoC's actual fix is the 27.2 VPS gate wave.

---

## 9. Other security-relevant functions checked

| Function | 27.2 | 27.3 | Result |
|---|---|---|---|
| `AVE_HEVC_CheckVPSExtBounds` | `0x875e6c8` | `0x87753b4` | identical |
| `AVE_Client_CheckLRMEInfo` | `0x8761c10` | `0x87788fc` | identical |
| `AVE_Client_CheckMCTFInfo` | `0x876108c` | `0x8777d78` | similarity 994; offset/log churn only |
| `AVE_PSGen::Init` | `0x880bff8` | `0x8822d58` | similarity 948; pClient `+8` layout shift, no new bound |
| `vps_encode_independent_layer_parameters` (candidate A) | `0x882aa5c` | `0x8841794` | identical |
| `AVE_Prop_HEVC_SetDPBRequirements` (plugin) | `0x2c567c444` | `0x2cc22356c` | unchanged; `N ≤ 16` gate still present |

The 27.3 plugin delta (18 changed functions: `AVE_DLB_ParseCfg`, `AVE_DRL_Retrieve`, MCTF
strength/gating, HEVC ST-RPS retrieve, `AVE_HEVC_Encode`, `AVE_Session_HEVC_StartSession`,
`AVE_Session_HEVC_ProcessMultiFrame`, `_AVE_Plugin_*_CreateInstance`, …) is receipted but **not
attributed** here: the advisory's kernel-memory impact lines require kernel code, and the plugin
changes carry no CVE-shaped string of their own. It is a follow-up surface for the 27.3 wave.

---

## 10. Honest limits

- Apple publishes no CVE→site map; the assignment is by fix shape and impact wording. Only
  CVE-2026-132485 has a mechanism-level match strong enough to call SHAPE-STRONG; the other two are
  SHAPE.
- The kext is stripped (no symbols). Function names such as `AVE_CalcBufSizeOfDPB` come from the
  prior Binary Ninja symbol-set work; the strings and addresses are the verifiable part.
- zword's function index is `partial` on these builds (unreached executable bytes, unresolved
  indirect calls). Absence of a check is only claimed when the CString set also lacks the
  corresponding refusal string.
- No device access in this lane: the "live on 27.0" statements are static (27.0 function identical
  to 27.2, or the 27.3 refusal string absent from 27.0).
- The 27.3 kext was extracted from the kernelcache, not from an `ipsw`-provided kext directory; its
  `__TEXT` vmaddrs are image vmaddrs and will differ from a differently based extraction.
