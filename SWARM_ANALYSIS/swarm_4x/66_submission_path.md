# 66 — CVE-2026-145426: the frame-submission path (`AVE_Client_VerifyDataResource`)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction or a decompiled construct; nothing here is a weapon.
> Swarm agent 2/4, **static only** (no device, read-only Mac, zword MCP only).
> Read-only inputs: `64_ave_145426_breakthrough.md`, `61_ave_145426.md`, `58_ave_poc_reconcile.md`.
> No existing doc was modified.

Binaries: `ave2_270` (913.43, 24A435 = our device), `plug270` (AVE videoencoder plugin, 913.43-era),
from `<samples>/dirtyslide/`. VAs are the images' own `__TEXT` VAs.

Grades (project convention, same table as 57/61/64): **PROVEN** both-side instruction receipts for the
exact bound; **CONFIRMED** function receipt + a named string/assert; **SHAPE** fix shape and impact agree
but a data-flow link cannot be proven; **REFUTED** the premise fails.

---

## 0. Verdict up front

| Question | Verdict | Grade |
|---|---|---|
| Does the submission path reach `AccumulateCBP0Cnt`? | YES: `ProcessInputCmd_Process` / `AVE_CHM_CheckDataReady` → `AVE_Client_VerifyDataResource` (0x743c38) → `sub_0x85526c` → `AVE_SVERC::UpdateStaticAreaLowQPMode` (0x855f08) → `AccumulateCBP0Cnt` (0x857a8c) | **PROVEN** |
| Is the (count,size) pair a different one from the interrupt path? | **NO.** Same entry fields `entry+0x4d0/+0x4d4` = blob+0x480/0x484 = UCInfo+0x12c0/+0x12c4, from the same entry pool | **PROVEN** |
| Is there an independent source of the pair on this path? | **NO.** `AVE_SVERC::UpdateStats` (0x85488c) is the only writer of `entry+0x50..+0x4d8` (`memcpy 0x488`), and the kext never writes UCInfo+0x12c0 | **PROVEN** |
| Can the pair be non-zero? | The plugin's only store to UCInfo+0x12c0 copies the u64 at ISP-metadata+0x60, whose low half is an `int` from `AVE_CFDict_GetSInt32` and whose high half is zeroed ⇒ `(v, 0)` ⇒ `P = 0`. No other producer found | **CONFIRMED** (store + zeroing) / **SHAPE** ("no other producer") |
| Can a per-frame property / attachment choose the product? | The values come from the ISP-metadata dictionary, a propagated CVBuffer attachment; but even a fully chosen dictionary yields `size = 0`. Not product-steerable | **REFUTED** (as a route to `P ≠ 0`) |
| What *is* app-influenced on this path? | which entry is selected: `UCInfo+0x9a0` (index) and `UCInfo+0x998` (key, forced to 5) reach `AVE_SVESched_TimingMgr_Sync`; the sync list itself is kernel timing data | **CONFIRMED** |

**One-sentence answer:** the submission path is *not* an independent source of the CBP0 pair — it
re-consumes the identical `(count,size)` that `UpdateStats` copied out of the app-side UCInfo, and the
only producer of that pair writes `(SInt32, 0)`, i.e. a zero product.

---

## 1. Call chain (instruction receipts)

### 1.1 Who calls `VerifyDataResource` (0x743c38)

`callers(0x743c38)` → two sites, no more:

| Caller | Call site | Identity |
|---|---|---|
| 0x871b1bc | 0x871b2d4 | `AVE_CHM_CheckDataReady` (its own log string `"AVE_CHM_CheckDataReady"` @0x72fae64) |
| 0x87b1b98 | 0x87b1d94 | `AVE_HwC::ProcessInputCmd_Process` (log `"AVE_HwC"` + `"ProcessInputCmd_Process"`) |

Both are input/process-path functions (the frame is being submitted, not completed).
`AVE_CHM_CheckDataReady` calls it as
`sub_0x743c38(x0[3], v9, v7, x0[7], v9[4])` where `v9 = CHM-entry->field_60`, and `v9[4]`
(`*(u64*)(v9+0x20)`) is the UCInfo pointer handed in as `x4`.

### 1.2 `VerifyDataResource` → `sub_0x85526c`

Observed instructions (0x743c38):

```
0x743f40  ldr x0, [x22, #0x8]        ; AVE_SVERC instance
0x743f44  ldr w1, [x25, #0x998]      ; UCInfo+0x998  (key; =5, forced by CopyUCInfoFromEx)
0x743f48  ldr w2, [x25, #0x28]       ; UCInfo+0x28   (frame number: logged as "Frame %d")
0x743f4c  ldr w3, [x25, #0x9a0]      ; UCInfo+0x9a0  (index)
0x743f50  ldr w4, [x21, #0x28]
0x743f54  sub x5, x29, #0xa0         ; &sync-info (local_b0, 0x50-byte struct, zeroed at entry)
0x743f58  bl  0x85526c
```

That `x25` is the internal UCInfo is **CONFIRMED** by two fields the kernel itself wrote:
`UCInfo+0x998 = 5` and `UCInfo+0xcb4 = -1` are exactly the two stores in `CopyUCInfoFromEx`
(0x8731bbc: `0x73215c str w8,[x25,#0x998]` (5), `0x732154 str w8,[x25,#0xcb4]` (-1)). `field_cb4` is
read later in 0x743c38 (`0x744028 ldr w8,[x25,#0xcb4]`, sign test) and is the only reason the function
returns early in normal operation.

Inside 0x85526c, two helpers run in sequence:

1. `0x85a1fc` = `AVE_SVESched_TimingMgr_Sync(sverc, UCInfo+0x998, UCInfo+0x28, UCInfo+0x9a0,
   chm->field_28, &syncinfo)`:
   - guard rejects `x3 >= x4`, `x4 > 4`, `x3` sign-set, `x5 == 0`;
   - indexes the per-port record array `sverc+0x1218 + 32*UCInfo+0x9a0`, finds the record with
     `+0x20 == UCInfo+0x998`, then walks the per-index list and fills the sync info:
     `record16->field_0 = index`, `record16->field_8 = key` (see §1.4).
2. `0x854de4` = `AVE_SVERC::CheckSyncReady(sverc, syncinfo, &ready)`:
   `*(u32*)syncinfo` is the record count; it is compared against `sverc+0xe908`
   (`"sync info invalid"` string at 0x73269af); each record `+8+i*16` is matched against list entries
   at `sverc+0xe888 + (idx<<5)`.

Then:

```
0x855ca0  mov x0, x19               ; sverc
0x855ca4  mov x1, x23
0x855ca8  mov w3, #0x3              ; 3 entries
0x855cac  bl  0x855f08             ; UpdateStaticAreaLowQPMode(sverc, x1, entries&, 3)
```

### 1.3 `UpdateStaticAreaLowQPMode` → `AccumulateCBP0Cnt`

```
0x8560e0  add x27, x20, #0x50       ; x20 = entry
0x8560e4  ldr w2, [x20, #0x4d0]     ; count = entry[0x134]
0x8560e8  ldr w3, [x20, #0x4d4]     ; size  = entry[0x135]
0x8560ec  add x5, x25, #0x28        ; accumulator (0x2400 bytes, memset just before)
0x8560fc  bl  0x857a8c             ; AccumulateCBP0Cnt(sverc, entry+0x50, count, size, i, acc)
```

`UpdateStaticAreaLowQPMode` is entered only when `sverc+0xeb38 != 0` and a low-QP entry is obtained
(`0x86cffd4`), then `0x86d0128` publishes it. Loop: `for i in [0,x3)`: `v18 = entries[i]`;
`if (v18 && v18[6] == 1) AccumulateCBP0Cnt(..., v18[0x134], v18[0x135], i, ...)`.

`callers(0x855f08)` = **only** 0x85526c. `callers(0x85526c)` = **only** 0x743c38.
So every CBP0 accumulation in this kext runs on the submission path.

### 1.4 Where the entries come from

In 0x85526c, after `CheckSyncReady` succeeds, the entry array at `sp-0x90` is filled from the lists:

```
v53 = (sverc + 0xe888) + (v52 << 5)          ; one list head per SVE slot
v54 = sub_0x86d0340(v53)                     ; list head
while (v54 != sub_0x86d0360(v53)) {
    if (v54->+0x18 == 1 && v54->+0x30 == sync_record[+8]) {   ; key match
        if (slot < 3 && v54->+0x40) entries[slot++] = v54;
    }
    v54 = sub_0x86cfeb0(v54);                ; next
}
```

So the selected entries are exactly the SVERC stats-entry objects in the pool at `sverc+0xe888`,
keyed by a kernel timing record. `sverc+0xe888` is the *same* pool `UpdateStats` uses
(§2.1), and the index table `sverc+0xe90c` is the same one (`0x854a14 mov w8,#0xe888` /
`0x854a18 add x8,x19,x8`).

---

## 2. The pair is the same one, and there is only one writer

### 2.1 `UpdateStats` fills the entry

`AVE_SVERC::UpdateStats` (0x85488c), args `(sverc, ?, iSVEID, ?, ?, ?, ?, ?, blob, uid, ...)`:

```
0x854a10  ldrsw x21, [x10]                   ; slot index
0x854a14  mov  w8, #0xe888
0x854a18  add  x8, x19, x8
0x854a1c  lsl  x9, x21, #0x5
0x854a24  add  x20, x8, w9, sxtw             ; entry = &sverc->lists[idx]
0x854a34  mov  x0, x20
              ... sub_0x86d00f4 -> v16 (the entry)
0x854a80  add  x0, x28, #0x50                ; entry+0x50
0x854a84  mov  x1, x26                      ; blob = argument #9
0x854a88  mov  w2, #0x488
0x854a8c  bl   0x8892978                   ; memcpy(entry+0x50, blob, 0x488)
```

and earlier `v16[6] = 1` (the flag the submission path tests), `v16[0xa] = slot`,
`v16+0xc = x3`, `v16[0xe..0x13] = x4..x7,uid,type`.

The caller (`RetrieveSVERCStats`, 0x883ddcc) passes `blob = pUCInfo + 0xe40`
(`0x883e0f8 add x8, x21, #0xe40`). Therefore:

```
entry+0x4d0 = blob+0x480 = UCInfo+0x12c0   (count)
entry+0x4d4 = blob+0x484 = UCInfo+0x12c4   (size)
```

### 2.2 No other writer

* `search_constants(0x4d0, displacements:true)` over the whole kext: the only accesses to the entry's
  `+0x4d0` are the reads in `UpdateStaticAreaLowQPMode` (`0x8560e4`, `0x856104`, `0x856470`). The one
  other 8-byte store, `0x880885c str d2,[x19,#0x4d0]`, is in `AVE_Prop_Cfg_HEVC_Init` (0x88086cc) and
  writes a VPS/SPS record, not a SVERC entry.
* `search_constants(0x480 / 0x488, displacements:true)`: no store into `blob+0x480`; the only
  0x488-wide copy into a stats entry is the `0x854a8c` memcpy above.
* `search_constants(0x12c0 / 0x12c4)` over the **kext**: **0 hits** ⇒ the kernel never writes the pair
  in the UCInfo; the only writes are the wholesale `memcpy 0x11d68` from the external UCInfo surface
  (`CopyUCInfoFromEx`) and the `0x488` copy out of it.

### 2.3 The producer of UCInfo+0x12c0

`search_constants(0x12c0, displacements:true)` over `plug270`: exactly **one** store,
`0x2bd631e84 str x8,[x20,#0x12c0]`, in `AVE_USL_Drv_Process` (0x2bd6312ac). The decompiled context:

```c
uint128_t *v102 = *(uint128_t **)(x1 + 0x11 /* 0x88 bytes */);   // FrameSettings+0x88 -> S_AVE_ISP_Metadata
*(uint128_t*)(v11 + 0x1260) = *v102;
*(uint128_t*)(v11 + 0x1270) = v102[1];
*(uint128_t*)(v11 + 0x1280) = v102[2];
*(uint128_t*)(v11 + 0x1290) = v102[3];
*(uint128_t*)(v11 + 0x12a0) = v102[4];
*(uint128_t*)(v11 + 0x12b0) = v102[5];
*(uint64_t*)(v11 + 0x12c0) = *(uint64_t*)(v102 + 6 /* 0x60 bytes */);  // <-- the pair
```

So `UCInfo+0x12c0/+0x12c4` is the single `u64` at `S_AVE_ISP_Metadata+0x60/+0x64`.

### 2.4 Why the product is zero

`AVE_ISP_RetrieveMetadata` (plug270 0x2bd689904) fills that struct from the ISP-metadata dictionary:

```c
*(uint128_t*)(x1 + 0x50) = *(uint128_t*)(x1 + 0x40) = 0;
*(uint64_t*)(x1 + 0x60) = 0;                       // zeroes +0x60 AND +0x64
...
AVE_CFDict_GetSInt32(x0, &g_2d28e47e8, x1 + 0x60); // 4-byte write at +0x60 only
```

`AVE_CFDict_GetSInt32` has the signature `(..., int*)`
(`__Z20AVE_CFDict_GetSInt32PK14__CFDictionaryPK10__CFStringPi` @0x2bd66b2bc), so `+0x64` stays 0.
Hence `count = (int)value`, `size = 0`, `P = count*size = 0`: `AccumulateCBP0Cnt` immediately
returns (the loop is entered only for `P >= 1`). This is the same conclusion 64 reached for the HEVC
path, now shown to be *path-independent*: it is a property of the only producer of the pair.

---

## 3. What triggers it, and what app data it carries

`VerifyDataResource` is called on every input command (frame submission) by
`AVE_HwC::ProcessInputCmd_Process`, and by `AVE_CHM_CheckDataReady` when the CHM queue entry is a
type-8 data entry. It validates the data resources (surfaces, pools) referenced by the frame; the CBP0
work is a side effect of `UpdateStaticAreaLowQPMode` inside it.

App data reaching it:

| Input | Where from | App-influenced? |
|---|---|---|
| UCInfo pointer (`x4`) | CHM entry → `v9[4]` / cmd struct | no (kernel handle to the internal UCInfo) |
| `UCInfo+0x998` (key) | forced to 5 by `CopyUCInfoFromEx` | no |
| `UCInfo+0x28` (frame no.) | copied from external UCInfo | via plugin only |
| `UCInfo+0x9a0` (index) | copied from external UCInfo | via plugin only |
| sync records | `sverc+0x1218` timing-mgr records, kernel-filled | no |
| entries | `sverc+0xe888` pool, filled by `UpdateStats` | no |
| count/size | `entry+0x4d0/+0x4d4` ← `UCInfo+0x12c0` ← ISP metadata | via the ISP-metadata dictionary |

---

## 4. Per-frame properties / attachments

The only app-data ingress in this chain is the ISP-metadata dictionary. `AVE_ISP_GetMetadata`
(0x2bd6889cc) does `dict = AVE_ISP_CopyCFMetadata(pixelBuffer)` then
`AVE_ISP_RetrieveMetadata(dict, &S_AVE_ISP_Metadata)`.
`AVE_ISP_CopyCFMetadata` (0x2bd659c88) = `attachments = sub_0x2c01029c0(buffer, 1)` (mode 1),
`dict = CFDictionaryGetValue(attachments, &g_2d28e4888)`, retain, release attachments. So the metadata is
a **propagated CVBuffer attachment**, and the string `"MetadataDictionary"` is present in the plugin
(0x2bd7a78a1) alongside `"ISPMetadata"` / `"SetISPMetadata"`.

The keys `AVE_ISP_RetrieveMetadata` reads are the CFString globals `g_2d28e4688 … g_2d28e4888`
(0x20 apart), writing the struct fields `+0x00 +0x08 +0x10 +0x18 +0x20 +0x28 +0x30 +0x38 +0x40
+0x48 +0x4c +0x50 +0x54 +0x58 +0x5c +0x60`. Only **+0x60** reaches the CBP0 pair.
The exact key strings could not be resolved statically: the globals are dyld-bound (their on-disk
value is a chained-fixup/signed pointer, `dyld_info -fixups` refuses this arm64e image:
`section '__TEXT/__objc_stubs' align field ... does not match address`), so this is **SHAPE**,
not proven either way.

What matters independently of the key names: whatever dictionary the app attaches, `+0x64` is zeroed
and only `+0x60` is written as an `int`, so the pair is `(v, 0)` and the product is 0.

No `kVTFrameProperty_*` key is read anywhere on this path (`VerifyDataResource` reads only UCInfo
fields; `AVE_USL_Drv_Process` reads the ISP dictionary). The one VT property connected to the CBP0
buffer-set code elsewhere is `"StaticAreaCBP0Cntr"` (64 §3), which is rejected `-12900` on device.

---

## 5. Comparison with the "output-interrupt" path of 64

They are the same path. The accumulation site `0x8560fc` quoted in 61/64 is inside
`UpdateStaticAreaLowQPMode` (0x855f08), whose only caller is 0x85526c, whose only caller is
`VerifyDataResource`. `UpdateStats` (0x85488c) does *not* accumulate; it only fills the entry and
memcpy's the blob. So `ProcessIntr_Enc_OutputData → RetrieveRCStats → RetrieveSVERCStats → UpdateStats`
is the **producer**, and `ProcessInputCmd_Process → VerifyDataResource → 0x85526c → 0x855f08` is the
**consumer**; the 27.3 gate sits in the producer (`UpdateStats`), which is why it protects both.

---

## 6. App sequence to reach it with a chosen product

**None exists through properties or attachments.** To get `P != 0` one needs an 8-byte write of two
non-zero halves to `S_AVE_ISP_Metadata+0x60` or to `UCInfo+0x12c0`. No artifact shows such a writer:
one plugin store (SInt32 + zeroed high half), zero kext stores, one entry memcpy.

The remaining (unproven) avenue is direct tampering with the UCInfo bytes, not a property: the UCInfo
lives in an IOSurface created in-process by the plugin (`AVE_SurfaceMgr::CreateSurface`, SID handed to
the kext). If an app could `IOSurfaceLookup` that surface (IDs are kernel-assigned but enumerable) and
write `+0x12c0` between `CreateSurface` and `CopyUCInfoFromEx`, it would own the pair. That is a
**SHAPE** lead, not a result: no receipt that the surface is global/accessible, and the plugin
rewrites `+0x12c0` on every `AVE_USL_Drv_Process`.

A weaker but real knob: `UCInfo+0x9a0` (index) and `UCInfo+0x28` (frame number) decide *which* entry
and *which* port record are used in `AVE_SVESched_TimingMgr_Sync`. They select among entries but
cannot change the pair's arithmetic (all entries come from the same blob).

---

## 7. Limits

- zword's function index is `partial` on these stripped kexts; "no writer" claims rest on
  displacement searches plus the refusal-string set, and are stated only for the exact offsets
  searched (0x480, 0x488, 0x4d0, 0x12c0, 0x12c4).
- Key names for the ISP dictionary are unresolved (§4) because the globals are dyld-bound.
- `S_AVE_ISP_Metadata` may be filled by another function in another Process flavour that does not
  zero `+0x64`; not found in plug270, not excluded by proof.
- No device access in this lane; the device receipts quoted are 64's, not re-run here.
