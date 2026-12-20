# 65 — CBP0 pair provenance: every writer into the UCInfo buffer, and what can make both halves nonzero

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string or a decompiled construct; nothing here is
> a weapon. Static only (zword on local binaries; no device, no kext loading, no sudo).
> No existing doc was modified; this corrects one assumption of `61_ave_145426.md` §3 in passing (§8).

Inputs: `64_ave_145426_breakthrough.md` (+ §6), `61_ave_145426.md`, `57_ave_cve_map.md`,
`58_ave_poc_reconcile.md`; zword samples `plug270` (913.43, our 27.0 device build), `plug273`
(913.72.1), `ave2_270` (AppleAVE2 913.43).

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing;
**SHAPE** fix shape and impact wording agree but a data-flow link cannot be proven from the artifacts;
**REFUTED** the premise fails.

---

## 0. Verdict up front

| Question | Answer | Grade |
|---|---|---|
| How many stores write `UCInfo+0x12c0` in the plugin? | **Exactly one**, in `AVE_USL_Drv_Process`: `str x8,[x20,#0x12c0]` @ `0x2bd631e84` (27.0) / `0x2cc15dab0` (27.3). A whole-binary instruction search for any `str`/`stp`/`strb`/`strh` at displacement `0x12c0`/`0x12c4`/`0x12b8` returns only this one. | **PROVEN** |
| What is its source? | `ldr x8,[x8,#0x60]` from `S_AVE_ISP_Metadata` (the object `FrameSettings+0x88` points at) → the 8-byte pair is `(metadata+0x60, metadata+0x64)`. | **PROVEN** |
| What is `metadata+0x60`? | `BayerBinningFactor`, read as a **SInt32** from the pixel buffer's `MetadataDictionary` attachment. | **PROVEN** (key name, width, offset) |
| What is `metadata+0x64`? | **Always 0.** The struct is zeroed 8 bytes at `+0x60`, then only a 4-byte `CFNumberGetValue(kCFNumberSInt32Type)` writes `+0x60`; no other function in the plugin ever writes `+0x64`. | **PROVEN** |
| Consequence for the CBP0 product | `P = count*size = BayerBinningFactor * 0 = 0` for **every** app input through this producer. | **PROVEN** |
| Can any app input make both halves nonzero? | **No, not through the plugin's UCInfo producer.** The only app-reachable knob is the low half. A nonzero pair would have to come from something writing the shared UCInfo outside this code (kernel/firmware), which is not observable in these artifacts. | **PROVEN (negative, plugin)** / **SHAPE (firmware)** |

**One sentence:** the CBP0 pair is `(BayerBinningFactor, 0)`; the app can set `BayerBinningFactor`
through the `MetadataDictionary` pixel-buffer attachment, but the size half is architecturally the
zero high half of a 32-bit field, so the product stays 0 and the proven overflow geometry is not
reachable from app input via this path.

---

## 1. Writer table for the `0x11d68`-byte UCInfo buffer (`AVE_USL_Drv_Process`, 27.0 `0x2bd6312ac`)

The buffer is `v11` (`AVE_DAL::Alloc(..., 0x11d68, ...)`), zeroed by
`memset(v11+8, 0x11d60)` and then filled. All direct stores, in decompiled order:

| Offset | Width | Source expression | App-influenced? | Address |
|---|---|---|---|---|
| whole `+8..0x11d68` | — | `sub_2c00e6280(v11+8, 0x11d60)` (zeroing) | no | in `0x2bd6312ac` |
| `+0x00` | u32 | `*(u32*)(sp-0xf4)` = `AVE_DAL::Addr2Idx(v11)` | no (pool index) | idem |
| `+0x04` | u32 | constant `7` | no | idem |
| `+0x10` | u8 | `*(u64*)(x0+0x12a68) != 0` (session) | indirectly (session mode) | idem |
| `+0x14` | u32 | `*(u32*)(x0+0x12a70)` (session) | indirectly | idem |
| `+0x2c` | u32 | `*(u32*)(x1+0xbc)` (FrameSettings) | indirectly | idem |
| `+0x9d0`, `+0x9d4` | u32 | `AVE_CF*` conversions of FrameSettings buffers | indirectly | idem |
| `+0xa1c..+0xa78` | mixed | FrameSettings fields / `AVE_CFDict_*` / timestamps | indirectly | idem |
| `+0x1230..+0x1248` | 16B each | `x1[0xe]`, `x1+0x78`, … (FrameSettings) | indirectly | idem |
| `+0x8260` | u64 | `x1[0x14]` | indirectly | idem |
| `+0x1260..+0x128f` | 16B×3 | `metadata+0x00..0x2f` (`ldr q2/[x8]`, `ldp q1,q0,[x8,#0x10]`) | **yes** | `0x2bd631e68..0x2bd631e74` |
| `+0x1290..+0x12bf` | 16B×3 | `metadata+0x30..0x5f` (`ldp q0,q1,[x8,#0x30]`, `ldr q2,[x8,#0x50]`) | **yes** | `0x2bd631e78..0x2bd631e90` |
| **`+0x12c0`** | **u64** | **`ldr x8,[x8,#0x60]; str x8,[x20,#0x12c0]` = `metadata+0x60/+0x64`** | **yes (low half only)** | **`0x2bd631e80` / `0x2bd631e84`** |
| `+0x12c8` | 0x4a60 | `memcpy(v11+0x12c8, x1[0x12], 0x4a60)` | indirectly | `0x2bd631ea4` |
| `+0x5d28` | 0x1810 | `memcpy(v11+0x5d28, x1[0x13], 0x1810)` | indirectly | idem |
| `+0x8278` | u64 | timestamp | no | idem |

Indirect writers that receive `v11` or `v11+offset` (all checked, none can touch `+0x12c0`):

| Callee | Region written | Max offset reached | Overlaps `0x12c0`? |
|---|---|---|---|
| `PrepareMBInputCtrl(v9, v11, n)` @ `0x2bd665364` | reads `v11+0x12e0`, `v11+0x12e8`; `memcpy` to a **USurface**, not into `v11` | `+0x12e8` (read) | no |
| `PrepareMultiPassStats(v9, v11)` @ `0x2bd68c978` | `+0x18`, `+0x80`, `+0x9660`; copies **from** `+0x5bfe`, `+0x185c` | `+0x9660` | no |
| `AVE_RetrieveDataUSurfaces(x, v11+0x9c4)` @ `0x2bd65b090` | `x1[1..0x1e]` → `+0x9c4+0x08..0xf0` | `+0xab4` | no |
| `AVE_DPB_RetrieveSnapshot(x, v11+0xcb8)` @ `0x2bd75cc84` | direct `x1+0x550..0x55c` and entry array `x1 + i*0x50` (stride is `0x50`: `(i + i*4)<<4`) | `i≤16` ⇒ `0xcb8+0x500+0x4c = 0x1204`, direct `+0x1214` | no |
| `AVE_DPB_RetrieveSnapshotEntry` @ `0x2bd75c1bc` | entry `+0x04..+0x4c` only (`AVE_DRC_RetrieveMetaData(x1+0x48)` writes `+0x4c`) | `+0x4c` | no |
| `AVE_Ref_MakeArray(v11+0x130c, …)` @ `0x2bd761e40` | starts at `+0x130c` | ≥`+0x130c` | no (above) |

So the bytes at `+0x12c0` are written **once** per `Process` call, by the metadata copy alone.
The neighbouring writes are strictly separated: `+0x12b0` (metadata+0x50) ends at `0x12bf`, and the
next write starts at `+0x12c8`.

---

## 2. The pair's two halves, instruction-level

`S_AVE_ISP_Metadata` is a stack object (`0x64`-ish bytes used). In every one of the four `Process`
call sites it is the same object, filled by `AVE_ISP_GetMetadata(CVBuffer, &meta)`:

| Caller | `FrameSettings` | `FrameSettings+0x88` assigned | Metadata object |
|---|---|---|---|
| `AVE_HEVC_Encode` `0x2bd62c258` | `sp-0x6440` | `*(u64*)(sp-0x63b8) = sp-0x64b0` (line 2148) | `sp-0x64b0`, filled at line 1505 |
| `AVE_Session_HEVC_ProcessTile` `0x2bd62633c` | `sp-0x63c0` | `*(u64*)(sp-0x6338) = sp-0x6430` | `sp-0x6430` |
| `AVE_Session_AVC_Process` `0x2bd681880` | `sp-0x6430` | `*(u64*)(sp-0x63a8) = sp-0x64a0` | `sp-0x64a0` |
| `AVE_Session_AVC_ProcessTile` `0x2bd69192c` | `sp-0x63e8` | `*(u64*)(sp-0x6360) = sp-0x6450` | `sp-0x6450` |

**The low half** (`AVE_ISP_RetrieveMetadata` @ `0x2bd689904`):

```
0x2bd689968  str  xzr, [x23, #0x60]!          ; 8-byte zero at metadata+0x60, x23 := metadata+0x60
...
0x2bd689a6c  adrp x1, 0x2d28e4000 ; add x1, x1, #0x7e8   ; CFString "BayerBinningFactor"
0x2bd689a74  mov  x2, x23                       ; &metadata+0x60
0x2bd689a78  bl   0x2bd66b2bc                  ; AVE_CFDict_GetSInt32(dict, key, int*)
```

`AVE_CFDict_GetSInt32` (`0x2bd66b2bc`) does `*(u32*)x2 = 0`, checks the key exists, then
`CFNumberGetValue(number, kCFNumberSInt32Type (=3), x2)` — a **4-byte** store. `metadata+0x64` is
never written again: the object's address is passed only to `AVE_Dump_WriteISPMetadata`
(read-only: `*(u32*)(x3+0x60)` at line 89), `AVE_MCTF_AdjustStrength` (const pointer) and
`AVE_SEI::SetLuxLevel` (reads `+0x4c`).

**The high half:** `metadata+0x64` keeps the zero written by `str xzr,[x23,#0x60]!`.

---

## 3. `S_AVE_ISP_Metadata` field map (decoded, 27.0)

The 16 `CFString` keys were decoded from the `__cfstring` objects at `0x2d28e4688..0x2d28e4888`
(Mach-O addresses: for these constant strings, target = `0x280000000 + (q[2] & 0xffffffff)`; see §9):

| Offset | Type | Key / source |
|---|---|---|
| `+0x00` | double | `SNR` |
| `+0x08` | double | `NormalizedSNR` |
| `+0x10` | double | `ExposureTime` |
| `+0x18` | double | `AGC` |
| `+0x20` | double | `ispDGain` |
| `+0x28` | double | `sensorDGain` |
| `+0x30` | double | `ispDGainRangeExpansionFactor` |
| `+0x38` | double | `ScalingFactor` |
| `+0x40` | double | `Fnumber` |
| `+0x48` | int32 | `SensorID` |
| `+0x4c` | int32 | `LuxLevel` |
| `+0x50` | int32 | `TemporalNoiseReductionBand0Strength` |
| `+0x54` | int32/bool | `TemporalNoiseReductionBand0StrengthModulationEnabled` |
| `+0x58` | int32 | camera port (from `PortType` string via `gs_saAVE_CamPortMap`) |
| `+0x5c` | int32 | `QuadraBinningFactor` |
| **`+0x60`** | **int32** | **`BayerBinningFactor`** |
| `+0x64` | — | **never written** (zero) |

---

## 4. Source chain to the app

```
app: CVBufferSetAttachment(inputPixelBuffer, "MetadataDictionary", dict, propagate)
       dict["BayerBinningFactor"] = CFNumber(SInt32 n)
  → AVE_ISP_CopyCFMetadata (0x2bd659c88): CVBufferCopyAttachments(buf, 1) → CFDictionaryGetValue(attachments, "MetadataDictionary")
  → AVE_ISP_GetMetadata (0x2bd6889cc) → AVE_ISP_RetrieveMetadata (0x2bd689904)
  → metadata+0x60 = n (4 bytes), metadata+0x64 = 0
  → AVE_USL_Drv_Process: str x8,[x20,#0x12c0]   (UCInfo+0x12c0 = n, UCInfo+0x12c4 = 0)
  → kext AVE_Client_Start / CopyUCInfoFromEx (0x8731bbc, memcpy 0x11d68 from the SID surface)
  → AVE_SVERC::UpdateStats: memcpy(entry+0x50, pUCInfo+0xe40, 0x488)
  → count = [entry+0x4d0] = n, size = [entry+0x4d4] = 0
  → AccumulateCBP0Cnt: P = n * 0 = 0   (no overflow, no OOB read)
```

The attachment key is literally `MetadataDictionary` (CFString @ `0x2d28e4888`, decoded the same
way). The app can set it because it is an ordinary `CVBuffer` attachment on the buffer handed to
`VTCompressionSessionEncodeFrame`; the plugin reads it directly (`CONFIRMED` by API shape, not
device-proven).

---

## 5. Why no app input can make both halves nonzero (through this producer)

1. The pair is one 8-byte load from `metadata+0x60` (`0x2bd631e80`). **PROVEN**
2. `metadata+0x60` is zeroed as 8 bytes and then written only as 4 bytes. **PROVEN**
3. No other function receives a writable `metadata` pointer (only Dump/const-MCTF/SEI-read). **PROVEN** for the plugin's named functions; `SHAPE` for the possibility of a writer through an aliased pointer not visible in the symbol graph.
4. Therefore `size = 0` for every input, and `P = 0`. **PROVEN**
5. A nonzero pair would require a writer of the shared UCInfo surface outside this code (kernel
   firmware/DMA, or a UCInfo slot reused from another command). `ave2_270` has no store at
   `disp 0x480/0x484/0x4d4` and its only two `disp 0x4d0` stores (`0xfffffff00876fafc`,
   `0xfffffff00880885c`) are in unrelated functions, not the SVERC stats entry. **CONFIRMED (kext
   code)** / **SHAPE** for firmware.

---

## 6. Metadata type / session-mode variations

All four encode paths (HEVC encode, HEVC tile, AVC process, AVC tile) call the same
`AVE_ISP_GetMetadata` → `AVE_ISP_RetrieveMetadata` on the same struct; the field at `+0x60` is
always the SInt32 `BayerBinningFactor`. `EncoderUsage`, `RCMode`, SVE, multi-layer and MV-HEVC
change which SVERC stats entries are consumed (`entry[6] == 1`) in the kernel, not the producer of
`+0x12c0`. There is no 64-bit metadata getter in this path (`AVE_CFDict_GetSInt64` @ `0x2bd68b8e4`
exists but is not called with the metadata object).

Device receipts from `64` §6.1 remain the empirical negatives: `RCMode`/`SVENum`/`SVEMap` and
`StaticAreaCBP0Cntr` are rejected (`-12900`); `EncoderUsage=1` armed encodes fail async
(`-17691`); no CBP0 panic at 720p or 4K.

---

## 7. The one app-reachable input (best available recipe)

```
VTCompressionSessionCreate(HEVC, 1280x720)
EncoderUsage = 1                        // accepted on 27.0 (readback 1)
input pixel buffer:
  CVBufferSetAttachment(buf, "MetadataDictionary", d, kCVAttachmentMode_ShouldPropagate)
  d["BayerBinningFactor"] = CFNumber(0x1000)   // any SInt32
```
Expected (from this analysis): `count = 0x1000`, `size = 0`, `P = 0` → **no overflow**.
This is a falsifiable oracle: if a device run ever shows `size != 0` or a CBP0 panic with this
input, the static model above is wrong and the size half must have another writer.

---

## 8. Kext-side note (corrects an assumption in 61 §3)

`AVE_Client_Start` (`0xfffffff00873b548`) **never dereferences** its second argument `x1`
(= `pIn+0x18`): the only two mentions are the null check at the top and the log arguments. The
UCInfo bytes are taken from the **IOSurface identified by the SID** (`x2`), via
`InitUCInfoPool(client,SID)` → `CopyUCInfoFromEx(client,idx,&pUCInfo)`
(`memcpy(dst, src, 0x11d68)` @ `0xfffffff008732148`). So `pIn+0x18` is not the UCInfo base; the
`0x12c18` input struct carries the SID/idx, and the data comes from the shared surface the plugin
fills. This does not change the provenance conclusion (the plugin is still the only userspace
writer of `+0x12c0`), but it removes the "UCInfo = pIn+0x18" mapping used in 61 §3.

---

## 9. Method nugget (reusable): decoding CFString pointers in dyld-cache dylibs

The `__cfstring` constant objects store a PAC-signed/rebased pointer in `q[2]`
(`{isa, flags, ptr, length}`). For these cache dylibs the target is recovered as
`0x280000000 + (q[2] & 0xffffffff)` (validated on 17 keys: all decode to plausible ISP/CV names).
A one-off Python dump of `__cfstring` objects + this formula resolves any such key.

---

## 10. What would change the verdict

- A firmware/DMA write into the shared UCInfo surface (not visible in `ave2_270` code) — would make
  the pair hardware-produced and app-influenced only indirectly.
- A second UCInfo producer with a biased base pointer writing `+0x12c0` (instruction search covers
  direct displacements only; the checked callees cover every pointer passed in `AVE_USL_Drv_Process`).
- A `CFNumber` of a wider type reaching `AVE_CFDict_GetSInt32`'s `x2` — refuted: the getter passes
  `kCFNumberSInt32Type` (3) explicitly.
