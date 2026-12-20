# 64 — CVE-2026-145426 (AVEVideoEncoder CBP0 / UCInfo): breakthrough attempt, stage receipts

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, a string, an instruction or a command error; nothing here is a weapon.
> Starting point: `61_ave_145426.md` (read-only). No existing doc was modified.

Grades (same convention as 57/61): **PROVEN** both-side instruction receipts for the exact bound;
**CONFIRMED** both-side function receipt + a named string/assert only on the fixed side; **SHAPE** fix shape
and impact wording agree but a data-flow link cannot be proven from the artifacts; **REFUTED** premise fails.

---

## 0. Verdict up front (highest stage reached = 3 of 5; stage 4 = HARD WALL)

| Stage | What was asked | Result | Grade |
|---|---|---|---|
| 1. Provenance of `+0x480/+0x484` | app struct → UCInfo → the two u32 | **byte path closed**: app `IOConnectCallStructMethod` input → SID → Ex UCInfo surface → `memcpy 0x11d68` → internal UCInfo → `memcpy 0x488` from `UCInfo+0xe40` → count/size at `UCInfo+0x12c0/+0x12c4`. The plugin-side writer of `UCInfo+0x12c0` is pinned to one instruction. The exact VT property is still open. | **PROVEN** (byte path) / **CONFIRMED** (app input fields) / **SHAPE** (which property) |
| 2. Arithmetic / overflow geometry | exact product, write length, write value, layout | iterations = `(count*size) mod 2^32`; 8-byte RMW per iteration; value = `part1by1` of each source byte; accumulator `0x2400 @ +0x28` inside a `0x2428` object | **PROVEN** |
| 3. Harness design | a cell that reaches `UpdateStats` with a chosen product | design + `-mode ucinfo` probe implemented in `poc_calk1/poc.m`, built for macOS and iphoneos | **CONFIRMED** (code/build) |
| 4. Device run | install and observe | **blocked**: provisioning profile expired 2026-12-11 and no Xcode account in this environment; the old app is no longer installed | **HARD WALL** |
| 5. Breakthrough doc | length/value control, victim placement | partially: length and value are attacker-influenced, victim = low-QP entry + following heap; the exact app knob remains open | **SHAPE-STRONG** |

**One-sentence breakthrough:** the CBP0 fields are bytes of a `0x11d68` UCInfo buffer that the plugin fills
and the kext copies wholesale; the plugin writes `UCInfo+0x12c0` at exactly `0x2cc15dab0`
(`str x8,[x20,#0x12c0]`) from `*(u64*)(*(u64*)(FrameSettings+0x88)+0x60)`, and the consumer loop is a
length-`P` 8-byte read-modify-write linear heap overflow with `P = (count*size) mod 2^32`.

---

## 1. Stage 1 — provenance of `+0x480/+0x484`

### 1.1 The app input reaches `AVE_Client_Start` (27.0, `ave2_270` = 913.43)

`AppleAVE2UserClient::Start` is `sub_fffffff008879d0c` (its own log strings: `"AppleAVE2UserClient"` @
`0xfffffff00732d3e2`, `"Start"` @ `0xfffffff007317b8f`). The IO_Start entry is `sub_fffffff0088796fc`
(assert string `"pIn != nullptr && inSize >= sizeof(S_AVE_UCInParam_Start) && pOut != nullptr && outSize >= sizeof(S_AVE_UCOutParam_Start)"`
@ `0xfffffff00732d8d5`). Its size gate, instruction-level:

```
0xfffffff0088798ac  ... v34 = x2->field_58 ; v35 = x2->field_60
0xfffffff0088798b8  cmp w6, #0x12c17          ; inSize
0xfffffff0088798bc  b.ls reject               ; inSize must be >= 0x12c18 (S_AVE_UCInParam_Start)
                    cmp w35, #0x14f            ; outSize must be >= 0x150 (S_AVE_UCOutParam_Start)
```

Then the forwarding call (`sub_fffffff008879d0c`, decompiled line 224):

```
v5 = sub_fffffff00873b548(x0->field_160, x1 + 0x18, *(uint32_t*)(x1 + 0x28),
                         *(uint32_t*)(x1 + 0x12c10), x1 + 0x22c, x1 + 0x340, x1 + 0x2c)
```

`x1` is the kernel copy of the `IOConnectCallStructMethod` input. So **SID = pIn+0x28**, **pool index =
pIn+0x12c10**, **client name = pIn+0x2c** are all app-supplied. (61 quotes pIn+0x12c18 for the 27.3 build;
in 27.0 the index is read at pIn+0x12c10. Both are inside the 0x12c18-byte struct.)

### 1.2 `AVE_Client_Start` → Ex UCInfo surface → internal UCInfo

`sub_fffffff00873b548` ("AVE_Client_Start", asserts `pClient != nullptr && idx >= 0 && ppUCInfo != nullptr`
@ `0xfffffff0072ff017`):

```
0xfffffff00873b...  strlcpy(client+0x68, 0x200, "%s", name)
                    v8 = sub_fffffff008730ee4(x0, x2)       ; InitUCInfoPool(client, SID)
                    v8 = sub_fffffff008731bbc(x0, x3, sp-0x98) ; CopyUCInfoFromEx(client, idx, &pUCInfo)
                    v8 = sub_fffffff0086d1e84(x0, *(u64*)(sp-0x98))
```

`AVE_Client_InitUCInfoPool` (`0x8730ee4`) creates the external surface with the SID
(`sub_fffffff0088356f4` = `AVE_SurfaceMgr::CreateSurface`, which logs `"CreateSurface"` @
`0xfffffff0073209e1`), then the internal surface.

`AVE_Client_CopyUCInfoFromEx` (`0x8731bbc`) copies the whole UCInfo:

```
0xfffffff008732140  mov  w2, #0x1d68
0xfffffff008732144  movk w2, #0x1, lsl #16   ; w2 = 0x11d68
0xfffffff008732148  bl   0xfffffff008892978 ; memcpy(dst=x25, src=x23, 0x11d68)
0xfffffff00873214c  str  w20, [x25]          ; UCInfo[0] = idx
0xfffffff008732154  str  w8,  [x25, #0xcb4]  ; = -1
0xfffffff00873215c  str  w8,  [x25, #0x998]  ; = 5
0xfffffff008732160  str  x25, [x21]          ; *ppUCInfo = the internal buffer
```

### 1.3 `UpdateStats` copies the blob and multiplies it

`AVE_SVERC::UpdateStats` = `0xfffffff00885488c` (its log names `"AVE_SVERC"` / `"UpdateStats"`):

```
0xfffffff008854a80  add x0, x28, #0x50        ; entry+0x50 = blob copy
0xfffffff008854a84  mov x1, x26              ; blob = pUCInfo+0xe40  (x21+0xe40 in RetrieveSVERCStats)
0xfffffff008854a88  mov w2, #0x488
0xfffffff008854a8c  bl  0xfffffff008892978  ; memcpy(entry+0x50, pUCInfo+0xe40, 0x488)
...
0xfffffff0088560e4  ldr w2, [x20, #0x4d0]     ; = blob+0x480 = UCInfo+0x12c0
0xfffffff0088560e8  ldr w3, [x20, #0x4d4]     ; = blob+0x484 = UCInfo+0x12c4
0xfffffff0088560ec  add x5, x25, #0x28        ; accumulator
0xfffffff0088560fc  bl  0xfffffff008857a8c   ; AccumulateCBP0Cnt(this, blob, count, size, i, acc)
```

The 8th argument (`x4`) is the array index `v17` (0 for the first qualifying stats entry) — see §2.2 for why
that matters (plain store vs read-modify-write).

`RetrieveSVERCStats` (`0x883ddcc`) asserts `pUCInfo != nullptr && pHdr != nullptr` @ `0xfffffff007322264`
and is called by `RetrieveRCStats` (`0x883e21c`, line 219 `sub_fffffff00883ddcc(x0, x1, ...)`), which is
called from `ProcessIntr_Enc_OutputData` (`0x87bc184`, line 354
`sub_fffffff00883e21c(v21, v17, v25, *(u32*)(x1+0x28), *(u64*)(x2+0x28), sp-0x1b0)`) with
`v17 = v16[4]`, `v16 = *(u64**)(x2+0x60)`.

### 1.4 The plugin side: who writes `UCInfo+0x12c0`

The userspace `ave.videoencoder` (`plug273`, 913.72.1) has full C++ symbols, which lets us close the
provenance from the other end:

- `AVE_DAL::UCStart` @ `0x2cc1841e8` line 100: `*(u32*)(x1+0x28) = AVE_USurface::GetID(x0->field_18)` then
  `AVE_UC_Start(x0->field_28, x1, x2)` (and zeroes `+0x28` after success). So SID is a surface the plugin owns.
- `AVE_UC_Start` @ `0x2cc184c1c` line 85: `sub_2d00cb0a0(x0, 5, x1, 0x12c20, x2, &local_68)` = the
  `IOConnectCallStructMethod` wrapper, **selector 5**, input size `0x12c20`.
- `AVE_USL_Drv_Process` @ `0x2cc15ced8`:
  - line 296: `AVE_DAL::Alloc(..., 0x11d68, sp-0xf0)` → the UCInfo buffer (`v11`);
  - line 297: `AVE_DAL::Addr2Idx(..., v11, sp-0xf4)`, line 334: `*(u32*)v11 = idx`;
  - line 563: `*(u64*)(v11+0x12c0) = *(u64*)(v102+6)` with `v102 = *(u128**)(x1+0x88)`.

Raw instructions (`instructions_at`):

```
0x2cc15da8c  ldr x8, [x21, #0x88]     ; x21 = FrameSettings (2nd arg)
0x2cc15daac  ldr x8, [x8, #0x60]
0x2cc15dab0  str x8, [x20, #0x12c0]    ; UCInfo+0x12c0 = the count/size pair
```

In `AVE_HEVC_Encode` (`0x2cc157d6c`) the same `FrameSettings` is `sp-0x6440` (line 2258
`AVE_USL_Drv_Process(*(u64*)(*(u64*)(sp-0x64c8)+0x88), sp-0x6440)`), and line 2200 sets
`*(u64*)(sp-0x63b8) = sp-0x64b0` = `FrameSettings+0x88`. The object at `sp-0x64b0` is the
`S_AVE_ISP_Metadata` filled by `AVE_ISP_GetMetadata(v196, sp-0x64b0)` (line 1514); `+0x60` is filled by
`AVE_ISP_RetrieveMetadata` (`0x2cc1b56dc`) line 90, `AVE_CFDict_GetSInt32(dict, key, x1+0x60)`.

**Honest caveat:** `AVE_CFDict_GetSInt32` has signature `(..., int*)` (symbol
`__Z20AVE_CFDict_GetSInt32PK14__CFDictionaryPK10__CFStringPi` @ `0x2cc197044`), so it writes only 4 bytes;
the high half at `+0x64` stays 0 from the preceding zeroing store (`0x2cc1b56dc` line 77/78). In this HEVC
path the pair is `(SInt32, 0)` ⇒ `product = 0`. So this particular producer **cannot** be the overflow
source as-is; either another Process flavour (AVC / tile) points `FrameSettings+0x88` at a different
record, or the pair is refreshed in the kernel. This is the open link.

---

## 2. Stage 2 — exact arithmetic and overflow geometry

### 2.1 The loop (`AVE_SVERC::AccumulateCBP0Cnt`, 27.0 `0xfffffff008857a8c`, unchanged in 27.3)

Decompiled (27.0, lines 205-244), `x1`=flag blob, `x2`=count, `x3`=size, `x4`=index, `x5`=accumulator:

```c
uint32_t v12 = x3 * x2;                 // 32-bit product (mod 2^32)
if (x4 == 0) {                         // first qualifying entry: PLAIN STORE
    if ((int32_t)v12 < 1) {}
    else { v13 = v12 + 1;
        do { v = *(u32*)src; src += 4;
             *(u64*)dst = composed(v);        // 8-byte write
             v18 = v13 - 1; v13 = v18;
             if (v18 <= 1) break; dst += 8; } while (1); }
} else {                               // later entries: READ-MODIFY-WRITE (add)
    ... *(u64*)dst = composed(v) + *(u64*)dst; ...
}
```

Iteration count: `v13` starts at `P+1`, decrements after each store, breaks when `v18 <= 1` ⇒ exactly `P`
stores for `P >= 1` (verified by the model script). Each store reads 4 source bytes, writes 8.

### 2.2 The value function `composed(v)`

256-entry u16 table at `0xfffffff0072e7320` (27.0). The table bytes were read from the Mach-O
(`__TEXT`, vmaddr `0xfffffff00729c990`, fileoff 0 → file offset `0x4a990`):

```
T[0..7] = 0000 0001 0004 0005 0010 0011 0014 0015   ... T[0xff] = 0x5555
T[i] = part1by1(i): bit k of i -> bit 2k
composed(v) = T[v&0xff] | T[(v>>8)&0xff]<<16 | T[(v>>16)&0xff]<<32 | T[(v>>24)&0xff]<<48
composed(0xffffffff) = 0x5555555555555555
```

So each 16-bit lane of the written u64 has only its even bits attacker-controlled (8 of 16), and the odd
bits are always 0.

### 2.3 Layout and boundaries

- accumulator: `0x2400` bytes at low-QP entry `+0x28`, `memset` receipt `0xfffffff008855...`
  (`sub_fffffff008892908(v12+0x28, 0x2400)`);
- the low-QP entry object is `0x2428` bytes: `mov w25, #0x2428` at `0xfffffff0088534fc` indexes a
  3-slot array at `this+0xeb40` (`mul x8,x20,x25; add x1,x24,x8`), i.e. `0x28+0x2400 = 0x2428` exactly;
- source blob: `0x488` bytes copied from `UCInfo+0xe40`.

Model script: `<workdir>/ave145426/model.py`
(self-contained, re-runnable). Output:

| a | b | 64-bit product | 32-bit P | iterations | write bytes | 27.3 gate | acc OOB | source OOB |
|---|---|---|---|---|---|---|---|---|
| 0x120 | 1 | 0x120 | 0x120 | 288 | 2304 | accept | no | no |
| 0x121 | 1 | 0x121 | 0x121 | 289 | 2312 | **REJECT** | no | no |
| 0x122 | 1 | 0x122 | 0x122 | 290 | 2320 | REJECT | no | no (last word) |
| 0x123 | 1 | 0x123 | 0x123 | 291 | 2328 | REJECT | no | **yes (+4 B)** |
| 0x480 | 1 | 0x480 | 0x480 | 1152 | 9216 | REJECT | no (exactly full) | yes |
| **0x481** | **1** | 0x481 | 0x481 | 1153 | **9224** | REJECT | **yes (first 8 B past the object)** | yes |
| 0x1000 | 1 | 0x1000 | 0x1000 | 4096 | 32768 | REJECT | yes | yes |
| 0x10000 | 1 | 0x10000 | 0x10000 | 65536 | 524288 | REJECT | yes | yes |
| 0x10000 | 0x10000 | 0x100000000 | **0** | **0** | 0 | REJECT | no | no |
| 0xffffffff | 1 | 0xffffffff | 0xffffffff | 4294967295 | 32 GiB | REJECT | yes | yes |

Key asymmetry: the 27.3 gate uses the **64-bit** product (`umull`), while the vulnerable loop uses the
**32-bit** product (`mul w8,w22,w21`). A pair like `(0x10000,0x10000)` is rejected by 27.3 but is a no-op on
27.0; conversely any pair whose 32-bit product is ≥ 0x481 overflows on 27.0.

### 2.4 Secondary effect (`AVE_SVERC::ProcessRCParams`, 27.0 `0xfffffff008857624`)

Decompiled line 121-123: the low-QP entry is found by key, `v15 = *(u32*)(entry+0x20)` (the max product
stored by `UpdateStaticAreaLowQPMode`, or `0x480` default), then

```
*(u32*)(x5 + 4) = v15;
memcpy(x5 + 8, entry + 0x28, (u64)v15 << 3);
```

with the default path `memset(x5+8, 0x2400)` (line 117) showing the destination is also `0x2400` bytes.
So the same product causes a second oversized copy (source = the already-overflowed accumulator,
destination = the output buffer) once `P > 0x480`.

---

## 3. Stage 3 — harness design

Design (one value per boot, epoch cap 24):

1. **Arm SVE:** `EncoderUsage=1`, `RCMode=20` (the SVE sequential-RC gate; note the 10-30 device receipt
   that `RCMode=20` was rejected `-12900` on one build, so the arm must be checked per run).
2. **Drive the UCInfo producer:** HEVC session, one frame, pixel buffer with the ISP/MetadataDictionary
   attachment carrying a chosen `SInt32` at the key that `AVE_ISP_RetrieveMetadata` reads into
   `S_AVE_ISP_Metadata+0x60`.
3. **Read-off:** `pstat` and callback receipts; the overflow itself is in the output-interrupt path
   (`ProcessIntr_Enc_OutputData → RetrieveRCStats → RetrieveSVERCStats → UpdateStats`), so a crash there
   (or a silent `max` change) is the oracle. Bounded panic, reboot between values.

Implemented in `poc_calk1/poc.m` as `-mode ucinfo` (new; existing modes untouched):
- IOServiceGetMatchingService/IOServiceOpen probes for `AppleAVE2`, `AppleAVE2UserClient`, `AppleAVE2Ave`
  (type 0 then 1) — the direct-userclient question: if the app can open it, the app owns `pIn` and the
  whole struct is directly controllable;
- `VTSessionSetProperty("StaticAreaCBP0Cntr", CFData[64]=0)` and `CFNumber(0)` acceptance probe (the lone
  string the plugin shares with the kext's CBP0 buffer-set code) with zero values only, so nothing fires;
- a normal encode tail and guarded teardown.

Build receipts:
- macOS: `./run.sh mac -mode ucinfo` compiled and ran. Output:
  `[uc] service AppleAVE2 = 0x0` (macOS has no AVE2), `arm EncoderUsage=0 RCMode=-12900`,
  `set StaticAreaCBP0Cntr CFData[64]=0 sig=0 rc=-12900`, `set ... CFNumber(0)=-12900`,
  `encode fr=0 es=0 fires=1 ok=0 err=-17691`.
- iphoneos: `xcrun -sdk iphoneos clang -arch arm64 ... -framework IOKit poc.m -o out/Poc.new` → built
  (`out/Poc.new`, 90992 bytes), signed with the local development identity and the existing embedded
  profile.

---

## 4. Stage 4 — device run: HARD WALL

The physical iPhone 16e is present (`xcrun devicectl list devices`: `available (paired)`,
UDID `<UDID>`), but deployment is impossible from this environment:

1. `xcodebuild` provisioning fails: `No Accounts: Add a new account in Accounts settings.` and
   `No profiles for 'com.example.calk1.<TEAMID>' were found`.
2. The only embedded profile on disk (`poc_calk1/out/build/Poc.app/embedded.mobileprovision`,
   "iOS Team Provisioning Profile: com.example.calk1.<TEAMID>") **expired Fri Dec 11 2026**.
   Re-signing the freshly built binary with it and installing gives:
   `Failed to install embedded profile ... : 0xe8008011 (This provisioning profile has expired.)`
   (`MIInstallerErrorDomain error 13`, `ApplicationVerificationFailed`).
3. The previously installed app is gone: launching `com.example.calk1.<TEAMID>` returns
   `The requested application ... is not installed` (`OSStatus -10814`).

So no device cell could be run. Resuming needs the owner to sign/sideload with a fresh profile
(`TEAM_ID=<TEAMID> ./run.sh ios <udid> -mode ucinfo`), which is the documented division of labour in
AGENTS.md ("the user re-signs/sideloads").

---

## 5. What is established vs open

**Established (instruction-level):**
- the count/size are bytes of the app-side UCInfo (whole-buffer copy `0x11d68`, then `0x488` from
  `UCInfo+0xe40`), consumed with no bound in 27.0;
- the consumer is a `P`-iteration, 8-byte, forward linear write (`P = (count*size) mod 2^32`) into a
  `0x2428`-byte low-QP object with the accumulator at `+0x28`; source read goes OOB at `P >= 0x123`,
  accumulator/object overflow at `P >= 0x481`; the value is a `part1by1`-expanded 32-bit word
  (max `0x5555555555555555`, 32 of 64 bits controlled);
- the 27.3 fix is gate-only (`umull`/`cmp #0x121`/`b.lo`, then zero both fields), while the loop is
  unchanged;
- the plugin's only store to `UCInfo+0x12c0` is `0x2cc15dab0`, sourced from
  `*(u64*)(*(u64*)(FrameSettings+0x88)+0x60)`.

**Open:**
- which VT/app property (or CVBuffer attachment) makes the pair nonzero in both halves; the HEVC path we
  traced writes `(SInt32, 0)`;
- whether the kernel/firmware refreshes `UCInfo+0x12c0` between Start and the output interrupt;
- on-device effect (blocked by the provisioning wall).

---

## 6. Addendum 2026-12-20 (owner fixed signing; device lane reopened)

The provisioning wall is gone: five fresh profiles are in `~/Library/Developer/Xcode/UserData/Provisioning Profiles`
(dated 2026-12-20) and `TEAM_ID=<TEAMID> ./run.sh ios <UDID> ...` now builds, installs and
launches the harness on the iPhone 16e (27.0 RC 24A435). All runs below are one boot each, no panic, device usable.

### 6.1 Device receipts

| Cell (mode) | Receipt |
|---|---|
| `ucinfo` | `[uc] service AppleAVE2 = 0x0` (also `AppleAVE2UserClient`, `AppleAVE2Ave`) ⇒ the app **cannot** open the AVE2 userclient directly; `EncoderUsage(32)=0`, `RCMode(32)=RCMode(64)=-12900`, `StaticAreaCBP0Cntr` CFData/CFNumber `-12900`; encode async `err=-17691` |
| `usagescan` (9 sessions, no encode) | `EncoderUsage` accepted only for 0 and 1; for every usage 0..8, `RCMode=20` and `SVENum=1` return `-12900` |
| `specprobe` (encoderSpecification at create) | `EncoderUsage` readback = 1; `RCMode`, `SVENum`, `SVEMap` readback `-12900` |
| `armladder` (720p, NTL=2) | arm0 (no props) callback ok; arm1 (`EncoderUsage=1`) and arm2 (+`RCMode` attempt) produce one more callback each but **no ok** (`err=-17691`) |
| `sve4k` (3840x2160, `EncoderUsage=1`, NTL=2) | same `err=-17691`, **no panic, no .ips** ⇒ the CBP0 product did not reach `0x481` in this cell |

So on this build the app-facing `RCMode`/`SVENum`/`SVEMap` keys are not accepted, and `EncoderUsage=1`
armed encodes fail asynchronously at both 720p and 4K. No CBP0 accumulator panic was observed.

### 6.2 Static correction: the CBP0 consumer also runs on the frame-submission path

`AVE_SVERC::UpdateStaticAreaLowQPMode` is reached not only from the output interrupt but also from
`AVE_Client_VerifyDataResource` (`0xfffffff008743c38`), which calls `sub_fffffff00885526c` at
`0xfffffff008743f58`:

```
v15 = sub_fffffff00885526c(v6[0x3837], x4->field_998, x4->field_28, x4->field_9a0, v22, &local_b0) == 0
...
0xfffffff008855f08(v13, v11, sp - 0x90, 3)      ; UpdateStaticAreaLowQPMode(entries, 3)
```

`x4` is the UCInfo (`field_998` is the value `CopyUCInfoFromEx` writes at `UCInfo+0x998 = 5`). This means the
overflow can in principle happen synchronously in the Process/verify path, without a successful encode
output. Our armed 720p/4K cells exercise this path and did not panic, so the pair stays small there.

### 6.3 Harness additions (in `poc_calk1/poc.m`, existing modes untouched)

`-mode ucinfo` (userclient-open + property probes), `-mode armladder` (arm0/arm1/arm2 at 720p),
`-mode specprobe` (encoderSpecification keys + readback), `-mode usagescan` (usage 0..8 × RCMode/SVENum,
no encode), `-mode sve4k` (3840x2160 armed cell). All build on macOS and iphoneos and were run on the device.

### 6.4 Where this leaves 145426

The byte path and the loop geometry are proven; the app-level producer of a nonzero `(count,size)` pair is
still unidentified. The one plugin store to `UCInfo+0x12c0` we found sources `S_AVE_ISP_Metadata+0x60`,
which is an `int` (high half zero), so either another Process flavour fills it differently, or the pair is
refreshed in the kernel/firmware. Without a knob we cannot bisect the product on device; the 720p and 4K
armed cells are the negative controls.
