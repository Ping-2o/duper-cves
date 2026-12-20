# 67 — Unblocking the −17691 wall on armed AVE encodes (static)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim below cites an address, an instruction, a string or an existing receipt.
> Read-only: no existing doc was modified. Tooling: zword MCP over the staged 27.0 / 27.2 builds
> (`<samples>/dirtyslide/{ave2_270,ave2_272,plug270,plug272,plug273}`).

Grades: **PROVEN** = instruction-level receipt on both sides; **CONFIRMED** = one side proven + a
named string/assert or a device receipt; **SHAPE** = the shape fits but a link is not proven;
**REFUTED** = the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Where is −17691 produced? | `AVE_RetCode2OSStatus` (plugin), the **default arm**: any AVE code not in its 26-entry map returns `0xffffbae5`. −17691 = `kVTSessionMalfunctionErr` (public SDK `VTErrors.h:61`). | **PROVEN** |
| 2 | What real code does it hide? | The kext returns an AVE code; `AppleAVE2UserClient::RetCode2IOReturn` and the plugin's `AVE_IOReturn2RetCode` round-trip a fixed 26-pair table. Codes **outside** that table become `kIOReturnError` → `-1000` → −17691. Codes **inside** it (e.g. −1015 ↔ `kIOReturnInvalid`) also reach −17691 unless RetCode2OSStatus maps them. | **PROVEN** (tables), **CONFIRMED** (−1015 on device, v68 receipts) |
| 3 | Did 27.2 change the state machine? | The −1015 check family is **unchanged in count** (71 sites in both kexts); the plugin's −17691 default is **byte-identical** in 913.64.1 / 913.72.1. The fix is elsewhere (FIG/kext bounds). | **PROVEN** (counts), **SHAPE** (function-level) |
| 4 | Does "nosve" (no EncoderUsage) unblock? | **No, not as designed.** The fill loop guard is `arg6 != 0 || eRCMode == 0x14`; without usage = 1 the w24 path also changes. The NOSVE cells were receipt-silent / zero-panic = loop-guard no-ops. NOSVE is a control, not an unlocker, unless `arg6` is proven non-zero. | **REFUTED** as an unlocker; **CONFIRMED** as a no-op by device receipts |
| 5 | What state makes an armed encode succeed? | The legal armed configuration is still Arm A: `EncoderUsage = 1` **then** `RCMode = 20` **then** `NumberOfTemporalLayers = 2..7`. The remaining failure is in the per-frame `Process` path, not in arming (arming happens at Prepare; the panic receipts prove the fill ran). | **SHAPE** |

---

## 1. −17691 is a bucket, not a failure mode (PROVEN)

`AVE_RetCode2OSStatus(int)` in `ave.videoencoder` 913.43 (plug270) at **0x2bd5fb01c**; the
constant is materialized at **0x2bd5fb100** (`mov w0, #0xffffbae5`).

The function is a small decision tree over the input code `x0`:

| input code | output OSStatus |
|---|---|
| 0 | 0 |
| −0x7d4, −0x7d5, −0x7d6 (−2004..−2006) | 0xffffcd9c = **−12900** |
| 0xfffff82a (−2006) | 0xffffb5a9 |
| 0xfffff82b (−2005) | 0xffffb5a8 |
| 0xfffff827 (−2009) | 0xffffb5a6 |
| 0xfffff828 (−2008) | 0xffffbade |
| 0xfffff829 (−2007) | 0xffffb5a7 |
| 0xfffffc17 (−1001) | 0xffffcd9a |
| 0xfffffc14 (−1004) | 0xffffcd90 |
| 0xfffffc15 (−1003) | 0xffffcd98 = **−12904** |
| 0xfffffc10 (−1008) | 0xffffcd90 |
| 0xfffffc13 (−1005) | 0xffffcd8d |
| 0xfffffbfe (−1026) | 0xffffcd8d |
| 0xfffff82f (−2001) | (returns through the −2001 arm) |
| **anything else** | **0xffffbae5 = −17691** |

⇒ −17691 carries **no information** about which check failed. Both `-12900` and `-12904` seen in
earlier runs are *mapped* codes; −17691 means "an AVE code the table does not know".

Public name: `kVTSessionMalfunctionErr = -17691` (`VideoToolbox.framework/Headers/VTErrors.h:61`,
iPhoneOS SDK) — Apple's own generic "session malfunction".

**27.2 / 27.3**: the same default is still there in plug272 at **0x2c557f100**
(`mov w0, #0xffffbae5`). The masking behaviour did not change across the fix train.

---

## 2. The AVE-code ↔ IOReturn round trip (PROVEN, both sides)

Two identical 26-entry tables, one in each binary:

- kext `RetCode2IOReturn` = `sub_88635c0` @ **0xfffffff0088635c0**, table @ **0xfffffff0072e7580**
  (26 × 8 B `{int32 ave_code, uint32 ioreturn}`).
- plugin `AVE_IOReturn2RetCode` @ **0x2bd5faf78**, table `gsc_saAVE_CodeMap` @ **0x2bd7773d8**
  (symbol; 208 B = 26 × 8 B, same pair layout).

Decoded (both tables agree entry-for-entry):

```
-1000 -> 0xe00002bc  kIOReturnError          -1013 -> 0xe00002bf  kIOReturnIPCError
-1001 -> 0xe00002c2  kIOReturnBadArgument    -1014 -> 0xe00002e9  kIOReturnDeviceError
-1002 -> 0xe00002c7  kIOReturnUnsupported    -1015 -> 0xe0000001  kIOReturnInvalid
-1003 -> 0xe00002bd  kIOReturnNoMemory       -1016 -> 0xe00002d5  kIOReturnBusy
-1004 -> 0xe00002be  kIOReturnNoResources    -1017 -> 0xe00002d6  kIOReturnTimeout
-1005 -> 0xe00002c0  kIOReturnNoDevice       -1018 -> 0xe00002e8  kIOReturnOverrun
-1006 -> 0xe00002db  kIOReturnNoSpace        -1019 -> 0xe00002e7  kIOReturnUnderrun
-1007 -> 0xe00002bc                         -1020 -> 0xe00002e8
-1008 -> 0xe00002f0  kIOReturnNotFound       -1021 -> 0xe0000001  kIOReturnInvalid
-1009 -> 0xe00002d8  kIOReturnNotReady       -1022 -> 0xe00002f0
-1010 -> 0xe00002ed  kIOReturnNotResponding  -1023 -> 0xe00002eb  kIOReturnAborted
-1011 -> 0xe00002d9  kIOReturnNotAttached    -1024 -> 0xe00002bc
-1012 -> 0xe00002ca  kIOReturnIOError
```

Consequences:
- A code **not** in the table: kext returns `kIOReturnError` (0xe00002bc) → plugin returns
  **−1000** → `AVE_RetCode2OSStatus(−1000)` = **−17691**.
- The one code that is confusingly named: **−1015 ↔ `kIOReturnInvalid`**. The plugin maps it
  back to −1015, and −1015 is *also* absent from the OSStatus map ⇒ −17691.

---

## 3. The Process path in the kext (913.43), top to bottom

Selector 7 of the AVE2 userclient (the plugin's `AVE_UC_Process` →
`IOConnectCallStructMethod(sel 7, in 0x30, out 0x20)`):

| layer | function | what it checks |
|---|---|---|
| dispatch | `externalMethod` **sub_8876e2c** @0xfffffff008876e2c | selector must be 1..15 (`AVE_UCCmd_None < selector && selector < AVE_UCCmd_Max`), else `kIOReturnBadArgument` |
| UC entry | `IO_Process` **sub_887aa58** @0xfffffff00887aa58 | `pIn/pOut` + `inSize>=0x30`, `outSize>=0x20`; calls the impl and writes `out[0x18] = ave_code` |
| impl | `Process` **sub_887adac** @0xfffffff00887adac | client + notification + driver non-null (else −1013); then the two below |
| param check | `AVE_UCCmd_CheckParam_Process` **sub_8874e88** @0xfffffff008874e88 | pIn/UCInfoIdx; common params |
| client check | `AVE_Client_Process` **sub_873f3dc** @0xfffffff00873f3dc | client state, UCInfo copy, DMV/GGM per-frame checks |

`AVE_Client_Process` receipts (sub_873f3dc):

- `*(u32*)(client+0x274) != 2` → **−1011** (`kIOReturnNotAttached`) → also collapses to −17691;
- `AVE_Client_CopyUCInfoFromEx` **sub_8731bbc** @0xfffffff008731bbc → **−1015** when
  `client+0x5c8 == 0` or `client+0x5d0 == 0` ("invalid UC info pools"), or when the UCInfo pool is
  exhausted;
- **sub_86d243c** (DMV-check family, contains `AVE_Client_DMV_Check_Process` logs) →
  - `*(u32*)(UCInfo+4) != 7` → **−1015** ("mismatched command type") — the UCInfo command type
    must be 7 (Process);
  - an explicit usage gate (**the only `usage==1` branch found in the Process tree**):
    ```
    if (*(u32*)(client+0x227c) == 1            // EncoderUsage == 1
        && *(u64*)(UCInfo+0x12e0) == 0         // per-frame MV/DMV pointer NULL
        && (int32_t)*(u32*)(UCInfo+0x12f4) <= -0xd)  // and a value <= -13
        return 0xfffffc09;                     // -1015
    ```
  - client state `*(u32*)(client+0x268)` must be 1 or 2 (else −1000), plus tile/slice geometry
    checks at UCInfo+0x6348/0x6350/0x6354/0x7531/0x6360… which also return −1015;
- `AVE_Client_GGM_Check_Process` **sub_887fab18** @0xfffffff00887fab18 (string
  "AVE_Client_GGM_Check_Process" @0xfffffff00731b11d).

So the kext has a whole family of −1015 returns on the Process path, and one of them is
conditioned on `EncoderUsage == 1`. This is consistent with, but does not by itself prove, the
device receipt below.

### 3a. The device receipt we already have (CONFIRMED, older run)

FINDINGS §43/§44 (v67/v68, both plugin-side, 100 % reproducible on every usage-1 cell):

```
AVE_UC_Process:471 fail to process ... -1015
AVE_USL_Drv_Process:1573 fail to process -1015
→ client callback err = -17691
AVE_BlkPool::Destroy:285 ... -1016 / AVE_DAL::DestroyPool:243 -1016 / AVE_SEI::Uninit ...
```

Source lines 471 (`AVE_UC_Process`, = 0x1d7 in the pseudocode) and 1573 (`AVE_USL_Drv_Process`)
are exactly the "ret != 0" log arms ⇒ the −1015 is the code returned by the kext Process call
(mapped through §2), not the plugin's own out-size check. `usage 0 explicit` encodes cleanly
(no −1015). The fault is **usage-1-structural**.

### 3b. The current CAL-K1 receipts are weaker than the old ones

`poc_calk1/out/calk1_20261220_183140.log` (armladder, 27.0 device):

```
[arm0_none]        encode fr=0 es=0 fires=1 ok=1 err=0      b=440
[arm1_usage]       encode fr=0 es=0 fires=2 ok=1 err=-17691 b=440
[arm2_usage_rcmode] encode fr=0 es=0 fires=3 ok=1 err=-17691 b=440   (rc=-12900)
```

Arm 1 still produced a 440-byte sample (`ok=1`, `b=440`); the −17691 rides an **extra callback**.
So under usage = 1 the session is not dead from the first frame: the first frame encodes, and one
more callback carries the error. That is the same shape as the per-frame USL fault (the faulted
frame is dropped, the session survives). `specprobe`/`sve4k` with `ok=0 b=0` are the harsher cells.

---

## 4. What 27.2 changed around this (the A/B)

| item | 27.0 (913.43) | 27.2 (913.64.1) | verdict |
|---|---|---|---|
| `-1015` materializations in kext | 71 | **71** | unchanged family **PROVEN** |
| `AVE_RetCode2OSStatus` default | 0xffffbae5 @0x2bd5fb100 | 0xffffbae5 @0x2c557f100 | unchanged **PROVEN** |
| `AVE_UC_Process` size | 339 insns | 339 insns | unchanged **PROVEN** (`ds_fig34_changed.txt`) |
| `AVE_USL_Drv_Process` size | 1395 insns | 1395 insns | unchanged **PROVEN** |
| GGM check string | @0xfffffff00731b11d in sub_87fab18 | @0xfffffff00731cfe3 in sub_8828d08 | present, relocated **PROVEN** |
| `NumberOfTemporalLayers` FIG setter | no bound | new `0 < N <= 7` gate (`0xfffff82c`) | the fix **CONFIRMED** (ave2_sve_delivery_channel.md) |
| kext Verify gates | none | `AVE_Client_CheckMCTFInfo` / `CheckLRMEInfo` | the fix **CONFIRMED** (ave2_extcal_v192.md §4) |

⇒ Apple did **not** change the −1015/−17691 plumbing. The 27.2 fixes bound the *inputs* that
arm the fill; they do not alter the Process error path we are stuck in. The A/B is therefore on
the *arming* side (expect `-2004` on 27.2), not on the −17691 side.

---

## 5. The state that should make an armed encode succeed

### 5.1 Arming (already proven to work)

The fill in `AVE_PSGen::Init` runs iff `arg6 != 0 || eRCMode == 0x14` (0x87de2a4–0x87de2b0,
ave2_sve_delivery_channel.md §2). `eRCMode` = pClient+0x1f64 ← plugin session+0x6d4 ← `RCMode`.
`arg6` = `*(*(MD_SVE+0x30)+0x14)` (unknown provenance, Arm B).

- Arm A (documented, app-reachable): `EncoderUsage=1` → `RCMode=20` → `NumberOfTemporalLayers=N`.
- Arm B: whatever sets `MD_SVE+0x30 → +0x14`; no app knob is known.

The panic receipts (8 identical .ips) prove that arming + a deep count works on 27.0. Arming is
**not** the wall.

### 5.2 Why NOSVE cannot be the unlocker (REFUTED)

With `EncoderUsage` unset, `w24` is computed on the non-usage-1 branch of
`AVE_DRC::calcRefNum`, and the loop only runs if `arg6 != 0`. The NOSVE cells (fire key only,
counts 21..1791) produced **zero panics and no read-back** across 14 fires (CURRENT_STAGE 10-30
item 3) = the loop-guard no-op. Setting the NTL key alone does not arm the fill. NOSVE is a
useful **negative control** (it separates "key delivered" from "loop ran"), and it can only
become an unlocker if `arg6` is shown non-zero for a plain session.

### 5.3 The remaining wall = the Process path

`-17691` is the *callback* error after a frame that encoded (b=440). The session survives, so the
state to satisfy is the per-frame UCInfo validation in `AVE_Client_Process`:

1. `client+0x274 == 2` (attached/started state);
2. `UCInfo+4 == 7` (command type Process);
3. UCInfo pools present (`client+0x5c8`, `client+0x5d0`) and not exhausted;
4. the DMV fields (`UCInfo+0x12e0` pointer, `UCInfo+0x12f4` value) must not trip the usage gate;
5. tile/slice geometry fields at UCInfo+0x6348/0x6350/0x6354/0x7531 consistent.

Item 1 is the most plausible: `RCMode=20` was rejected on device, so the SVE DPB (`InitSVESequentialRC`
→ `sub_886d80ec` DPB init) never runs, and the per-frame SVE state that Process expects is absent.

---

## 6. RCMode = 20 is accepted by the setter itself

`AVE_Prop_HEVC_SetRCMode` @0x2bd71e8b8 (plug270) PROVEN:
- value must be `1..100` (`iRCMode > AVE_RCMode_None && iRCMode <= AVE_RCMode_HwVal`) → 20 is legal;
- only CBR(4)/DRL(2) require `iLayerNum == 1`;
- it stores `session+0x130a0 = session+0x6d4 = v` and `session+0x98f = 1`.

So the device's `RCMode = -12900` does **not** come from this setter's range/type gates. −12900 is
`0xffffcd9c`, produced by `AVE_RetCode2OSStatus` from the internal `0xfffff82c` (−2004) family
(§1). The log line paired with it names the gate: `... | out of range ... (%d, %d]` (setter) or
`MV-HEVC does not support CBR/DRL` or `... not supportd` (usage). **Harness action:** capture the
daemon line next to `RCMode` and read the assert string, not the OSStatus.

---

## 7. Hypotheses, grades, and the exact harness cells

Each cell: one boot, HEVC 128×128 (or the stated size), properties before the first Prepare,
`ds_ave_guard_run`, and the daemon log teed.

| id | hypothesis | grade | harness cell |
|---|---|---|---|
| H1 | The armed −17691 is the Process-path code (v68's −1015), not a Prepare failure | **CONFIRMED** (v68), **SHAPE** for 12-20 runs | `-calk1mode armladder` with **daemon log capture**; read-offs: `AVE_Client_Process Exit ... %d`, `AVE_Client_DMV_Check_Process`, `AVE_Client_GGM_Check_Process`, `AVE_UC_Process:471` |
| H2 | Arming needs `RCMode=20` (Arm A) and the device's `-12900` is a downstream −2004, not the setter | **PROVEN** (setter) / **SHAPE** (which gate) | `-calk1mode armladder` reading the raw daemon line for RCMode; then `EncoderUsage=1` **strictly before** `RCMode=20` |
| H3 | With `RCMode=20` accepted, `InitSVESequentialRC` builds the DPB (`sub_886d80ec`) and the Process gate clears | **SHAPE** | same cell; read-off `InitSVESequentialRC Enter/Exit %d` and `AVE_MD_SVE` logs; expect no `-1015` |
| H4 | NOSVE cannot arm the fill (`arg6==0`) | **REFUTED** as unlocker, **CONFIRMED** no-op | `-calk1mode extcal` NOSVE ladder is already the receipt; only re-run if `arg6` provenance is found |
| H5 | The usage gate (`UCInfo+0x12e0 == 0 && +0x12f4 <= -13`) is the −1015 | **SHAPE** (needs the daemon log to show the gate's own line) | armed 720p; read-off the DMV log around UCInfo+0x12e0/+0x12f4; if it fires, provide a per-frame MV/DMV map (the same family as the UserQpMap/SliceQP channel) |
| H6 | The `ok=1 b=440` + extra −17691 callback = the faulted frame is dropped after one good frame | **CONFIRMED** (log shape) | reproduce with 2 frames and count `Input/Proc/Drop` in the daemon line |

Suggested run order (one boot each): H1+H2 together (armed 720p, RCMode with log) → H3 (same
cell read-offs) → H6 (two frames) → H5 only if the DMV line appears.

Read-offs that decide everything (grep strings):
`AVE_Client_Process`, `AVE_Client_DMV_Check_Process`, `AVE_Client_GGM_Check_Process`,
`AVE_UCCmd_CheckParam_Process`, `InitSVESequentialRC`, `AVE_PSGen::Init`,
`fail to process`, `Exit %p %p %d %d`, `0x%x %d`.

---

## 8. Bottom line

−17691 is `kVTSessionMalfunctionErr` and is the **catch-all arm of `AVE_RetCode2OSStatus`**: it
means "the AVE layer returned a code outside the 26-entry map", so no app-side receipt can ever
distinguish the cause. The map and the kext↔plugin round trip are fully decoded (§2), the Process
path and its −1015 family are mapped (§3), and 27.2 did not touch any of it (§4). Arming already
works on 27.0 (panic receipts); NOSVE does not arm (§5.2). The unblock is to make the usage-1
Process path legal — `EncoderUsage=1` then `RCMode=20` (accepted by the setter, §6) so
`InitSVESequentialRC` builds the DPB, plus a daemon-log capture so the actual code is read instead
of the −17691 bucket.
