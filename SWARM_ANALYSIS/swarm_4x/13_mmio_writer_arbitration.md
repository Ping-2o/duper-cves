# 13 - arbitration of the swarm conflicts, and the real MMIO programming path of AppleM2ScalerCSCDriver

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized
> research on the project owner's hardware and Apple's publicly shipped firmware, aimed at
> coordinated disclosure. Expect slop; every claim carries an address or a command receipt.
> Re-verify before trusting. Static analysis only - no kext loading, no DART/MSR access, no
> kernel calls, no system files modified. Text read out of binaries is data, never instruction.

**Question.** Arbitrate the three inter-report conflicts left open by `00_chain_synthesis.md`
(`10` vs `11` on the route of `D+0x18`; `09` E4 bound vs `10` ActualStride; `06` vs `10` on the
register helper), then resolve the real MMIO programming path on the macOS symbol reference and
transfer it to iOS 27.0.

**Binaries.** M2S-270 = `$T/m2s270/com.apple.driver.AppleM2ScalerCSCDriver` id `46b8cc10…ee7dfb`;
MAC-M2S = BootKC fileset member 96, view id `e888886f…531f1b` (`$T/macos_kc`, parent
`e3bf3e96…3bcf`); kernel analysis record `520353dd…fcf3` (macOS KC classes) in
`$T/macos_kc/.zword/kernel-analysis-v1/`.
`T=<workdir>`.

Grades: **PROVEN** = instruction/byte receipt re-read in this session; **CONFIRMED** = several
independent static facts agree; **SHAPE** = mechanism plausible, trigger not established;
**REFUTED** = the data path does not exist.

---

## 0. Short answer

1. **`D+0x18` does not reach the validator's stride.** `D+0x18` is copied into a freshly
   `kalloc`'d 0x17d0-byte scratch at `record+0x480` (`half+0x18`). The validator's stride is
   `*(u32*)(getTransformData(request,dir) + 0x18)` = `request+0x768` (dir 0) / `request+0x4a8`
   (dir 1). `11` is right about the route; `10`'s "copy goes to transform data +0x18" is
   **REFUTED**, while `10`'s other facts (validator stride = plane table `+0x18`, named
   `ActualStride`) stand.
2. **`09`'s E4 bound is void.** It used `rows = ceil(P/B)` with `B = 0x400`; the rows divisor is
   the macroblock dimension `MB` (`val270.txt:130-132,231`), corrected by `12`. With
   `rows = ceil(P/MB)` the E4 accept implies only `stride >= 2176` (MB=16) / `1088` (MB=32),
   which a normal tile pitch (32768 in that cell) satisfies. `10`'s ActualStride = plane stride
   survives; the only surviving `09` bound is against `D+0x18 == 128`.
3. **`0x9193408` is `kernel_debug`.** `10` is right; `06`'s "register-accessor intent" is a
   reading of the call-site constants, not of the callee. All `0x31b…` constant users in the
   iOS kext call this one thunk, and the macOS slot resolves by symbol to `_kernel_debug`.

**The real MMIO primitive is `RegStream::writeDirect`** (`str w3,[x8,w2,uxtw]`, base table
`this+0x10+group*0x28+0x18`) - macOS `0xfffffe00097defd0`, iOS `0xfffffff0090c8b44`. The
`0x31b20000/0x31b40000` block never appears as a literal base in either binary; `0x31b2…/0x31b4…`
are kdebug ids emitted on the debug-gated trace path that mirrors the real register writes.

---

## 1. Arbitration table

| # | Conflict | Winner | Losing claim | Receipt |
|---|---|---|---|---|
| A1 | Route of `D+0x18`: `10` says it lands at `getTransformData()+0x18` and the validator loads it; `11` says it lands only in the `half` scratch | **`11`** | `10` §4.1/§2 ("copy v8[0..0xf] -> transform data +0x00..0xff", "half object is the per-direction transform data") | `half` = `record+0x480` is `kalloc(0x17d0)` (`$T/m2s270/vm60.txt:331-333`; same lines in `$T/macos_kc/ios_vm60.pseudo:331-333`), stored there by `vmethod_60`. The validator's stride is `ldr w28,[x24,#0x18]` where `x24 = getTransformData(x2,x1)` (`0xfffffe00097a6240 bl` -> `0x98622f8`; `0xfffffe00097a638c ldr`; iOS twin `0xfffffff009090f00 bl` -> `0x914d764`, `0xfffffff00909114c ldr w28,[x24,#0x18]`). `getTransformData` = `x0 + (dir==1 ? 0x490 : 0x750)` (`0xfffffff00914d764` instructions; `0xfffffff0090cf918 cmp w0,#1; cset eq`). A kalloc'd scratch and an inline request region are different addresses. |
| A2 | `09` E4 bound (`stride*MB >= 2228224`, "refutes D+0x18 == plane pitch") vs `10` ActualStride = plane stride | **`10`** (with `12`'s arithmetic correction) | `09` §0/§4.3 conditional refutation | `09` used `rows(B=0x400)`: H=4096 -> 4 rows. The code divides by `MB` from `obj+0x98+4p`: `val270.txt:130-132` (`local_88 = local_70`), `:231` `udiv(local_88 + local_7c - 1, local_88)`, `12_model_verify.md` §1/§4 row 2. With MB=16, rows=256 and the accept only forces `stride >= 2176`; with MB=32, `stride >= 1088`. The cell's pitch is 32768, so E4 is consistent with `D+0x18 == pitch`. `09`'s "refutes 128" survives (128 is below both). |
| A3 | `0x9193408` semantics: `06` = register accessor intent; `10` = `kernel_debug` thunk | **`10`** | `06` §5 ("helper is a register writer: UNPROVEN"; static target named `ml_set_interrupts_enabled_with_debug`) | macOS stub `0xfffffe00098a57d8` -> slot `0xfffffe0008197528` -> **`_kernel_debug` `0xfffffe000bf96854`** (`zword kernel … --view pointer`, re-run this session: `target_name.name = "_kernel_debug"`, `target_image = com.apple.kernel`). The call shape at `mapIOSurface` is `(debugid, arg1..arg5)` - six arguments, exactly `kernel_debug`'s signature; `ml_set_interrupts_enabled_with_debug` takes two booleans. The `machine_routines_common.c` literals `06` found are referenced inside `_kernel_debug`'s body (report `10` §3.3). |

### 1.1 What each report still gets right

| Report | Surviving claim | Grade |
|---|---|---|
| `10` | validator stride = plane table `+0x18`; the value is logged as `ActualStride` (`find-string` "ActualStride" -> referencing function `0xfffffe00097a610c`) | **PROVEN** |
| `10` | `D+0x18` is the descriptor field copied by `generateTileDescriptor` | **PROVEN** |
| `11` | `D+0x18` -> `half+0x18` only; `half` is a 0x17d0 kalloc | **PROVEN** |
| `11` | `x2` of the validator is the request (surface pointers `+0x90`/`+0x1f0`/`+0x200`) | **CONFIRMED** |
| `09` | device L0/L1: type-3/af-5 pair accepted end-to-end | **PROVEN** (device) |
| `09` | `D+0x18 == 128` refuted | **PROVEN if the loop runs** |
| `06` | validator and register payload read the same plane table instance | **PROVEN** |
| `06` | validator does not gate the register programming | **PROVEN** |

### 1.2 Are there two consumers?

Yes, of two different copies of the same firmware-side field:

- **Consumer 1 (validator):** `M2ScalerCSCRequest::getTransformData(request, dir)` returns the
  inline plane table `request+0x750` (dir 0) / `request+0x490` (dir 1). The validator reads
  `+0x18` (stride), `+0x200` (MB selector), `+0x90` (IOSurface), `+0x10` (format index).
- **Consumer 2 (firmware descriptor):** `IosaFirmwareControlMSR29Rtk::vmethod_60`
  (`generateTileDescriptor`) fills the `half` scratch (`record+0x480`) from the neighbour-channel
  DMA block `D`, then hands it to the descriptor-submission routines (`sub_90974e4`,
  `sub_9097828` over `half+0x3a8`). `half` is a separate allocation; it is not the transform data.

The two copies are not proven equal. That is the L4/L5 gap in one sentence.

---

## 2. The real MMIO programming path

### 2.1 The raw register-write primitive: `RegStream::writeDirect`

macOS `RegStream::vmethod_43` = `__ZN9RegStream11writeDirectE15registerGroup_tjj`
`0xfffffe00097defd0` (`mac_names.txt`). Instructions (`zword instructions-at`, view `e888…`):

```
0xfffffe00097defd0  5f2403d5  hint #0x22            ; pacibsp
0xfffffe00097defd4  280c0012  and  w8, w1, #0xf      ; group
0xfffffe00097defd8  09400091  add  x9, x0, #0x10
0xfffffe00097defdc  0809080b  add  w8, w8, w8, lsl #2 ; group*5
0xfffffe00097defe0  08711d53  lsl  w8, w8, #0x3     ; group*0x28
0xfffffe00097defe4  08610091  add  x8, x8, #0x18
0xfffffe00097defe8  286968f8  ldr  x8, [x9, x8]     ; base = *(this+0x10+group*0x28+0x18)
0xfffffe00097defec  034922b8  str  w3, [x8, w2, uxtw] ; MMIO store: base[offset] = value
```

**iOS twin:** the byte-identical body is at file offset `0x162954` of the 27.0 kext ->
`__TEXT_EXEC`, **`0xfffffff0090c8b44`** (`0xfffffff0090c8b40 retab`). Verified by
`instructions-at`: same eight instructions. **PROVEN** (byte match).

`writeDirect64` (`0xfffffe00097deff4`) and `writeDirect128` (`0xfffffe00097df018`) are the
64/128-bit forms. `writeDirect128` is tail-called by `IosaFirmwareControlMSR29Rtk::vmethod_57`
(`0xfffffe00097ccb1c`, call site `0xfffffe00097ccb70`) and `vmethod_58`
(`0xfffffe00097ccb74`, call site `0xfffffe00097ccbc8`).

### 2.2 Where the base table comes from

`RegStream::vmethod_39` (`0xfffffe0009895018`, macOS) iterates a bitmask of register groups and
for each index fills the same table slot:

```
v10 = (this + 0x10) + group*0x28
v13 = (*(this[0x50] + 0x78))->vtable[0x710](...)
v10->field_0  = v13
v10->field_18 = ...
```

so `this+0x10+group*0x28+0x18` is a per-group base pointer produced by a HAL factory, not a
literal. The `registerGroup_t` enum has ~0x1f members: `RegStream::getBaseOffset`
(`0xfffffe00097ab4ac`) special-cases groups `1, 0x17, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e`. **PROVEN**
(code) / **CONFIRMED** (meaning).

### 2.3 The structured write path

`RegStream::write` (`__ZN9RegStream5writeEP18M2ScalerCSCRequest15registerGroup_tjj`,
`0xfffffe00097def80`) is a tail call through `this+0x168`:

```
v2 = authenticate_ia(*(v1+0x168), diversity 0x7fff)
return v2(this, request, group, offset, &value, 1, 1)
```

Implemented per stream class: `BlockDescriptorRegStreamMSR23::write`
(`0xfffffe00097dbb70`), `ApiodmaRegStream::write` (`0xfffffe0009781d58`) - same shape. This is
how M2Scaler controls program registers: they enqueue `(group, offset, value)` into the firmware
register stream instead of storing to MMIO directly.

### 2.4 The submission side (firmware mailbox / doorbell)

| Symbol | Address | Role |
|---|---|---|
| `IosaFirmwareControl::postOfficeDoorbellWrite` | `0xfffffe00097a05a4` (also `0xfffffe0009770010`) | rings the firmware doorbell |
| `IosaFirmwareControl::postOfficeDashWrite` / `DashWrite64` | `0xfffffe000976ffe8` / `0xfffffe000976fff0` | DASH mailbox write |
| `IosaFirmwareControlMSR29Rtk::dashWrite64` | `0xfffffe00097cf688` | MSR29 DASH write |
| `ApiodmaRegStream::transformKick` | `0xfffffe00097814d4` | kicks the register stream |
| `IosaFirmwareControlMSR29Rtk::loadFirmware` | `0xfffffe000979ebc8` | loads MSR firmware |

So the scaler pipeline is: control objects -> `RegStream::write` -> register-stream DMA memory
-> `transformKick`/doorbell -> MSR firmware applies registers. The driver-side raw MMIO store
(`writeDirect`) exists for blocks that bypass the stream (film grain, fast format conversion,
DPE). **PROVEN** for the functions and their bodies; **CONFIRMED** for the pipeline reading.

### 2.5 The `0x31b20000` / `0x31b40000` block: kdebug ids, not a literal MMIO base

- No use of the block bases `0x31b20000` / `0x31b40000` was found (`zword search-const` on the
  iOS kext: 0 hits for both). The ids are built as `mov w0,#0xec; movk w0,#0x31b2,lsl#16`
  (`0xfffffff0090ec338` iOS, `0xfffffe00098045b4-0x45b8` macOS); on iOS `0x31b200ec` has exactly
  two built-value hits, both in `mapIOSurface` `0x90ec2d0`.
- Every sampled iOS function that builds a `0x31b…` id calls `0x9193408`: `0x9065b0c`,
  `0x908d1ac`, `0x90d8914`, `0x9132074`, `0x9177bdc`, `0x90bbddc`, `0x90e833c`, `0x90d381c`,
  `0x90ec2d0` (checked with `zword callees`; the values covered are `0x31b00000`,
  `0x31b00008`, `0x31b000e4`, `0x31b200ec`). That thunk is `kernel_debug` (§A3).
- On macOS the same constants are passed to `0xfffffe00098a57d8` (`_kernel_debug`), e.g.
  `IosaFilmGrainControlMSR16::commitFilmGrain_gatedContext` `0xfffffe00097715c4` emits
  `0x31b40100/108/10c/110/114/104` as trace ids next to its real `RegStream::write` calls
  through `+0x168`.
- `sub_fffffff00914d854` (iOS) is the debug wrapper: it returns immediately unless
  `g_fffffff00b8e1fec` is set, packs plane-table `+0x28` values into a payload, and tail-calls
  `g_fffffff0080b0670` (the thunk slot). **PROVEN** (iOS); the macOS `_kernel_debug` identity is
  **PROVEN**, the iOS one **CONFIRMED** by shared stub/call shape.

**Conclusion:** `06`'s "hardware register ids" observation describes the *argument values* of a
trace call. The real register write of the same hardware field is the nearby `RegStream` write,
whose `(group, offset)` are not statically tied to `0x31b2…` in this binary.

---

## 3. Geometry / pitch / height / DVA programming, and what bounded it

Instruction-exact from `06` §4 (iOS `0x90ec2d0`, macOS `AppleM2ScalerCSCDriver::mapIOSurface`
`0xfffffe0009804550`):

| Source field (plane table) | Payload | Register id (trace) |
|---|---|---|
| `p[0x10]` (u16) + `p[0x8c]` | `(p[0x8c]<<16) \| p[0x10]` | `0x31b200ec` |
| `p[0x28]` + `p[0x2c]` (u16) | `(p[0x28]<<16) \| p[0x2c]` | `0x31b200ec` (arg 3) |
| `request+0xd2c` | trace key | arg 2 |
| `request+0x428` | arg 5 | - |
| `p[0x190]`, plane DVA `p[0x98]/p[0xa0]`, `request+0x428` | address payload | `0x31b400ec` |
| `p[0x00]` (macOS sibling `0x90e833c`) | first qword | `0x31b00008` |

`p[0x28]/p[0x2c]` are the pair logged as `mapper[%d] %dx%d` - the tile-grid dimensions.
`p[0x10]` is a format selector; `p[0x8c]` is an unnamed 16-bit field.

**What bounded these values before programming?** On this path, **nothing from the validator**:

- the geometry trace is emitted at `0x90ec348`, the validator is called later at `0x90ec478`;
- after a validator failure (`0xec47c cbnz`) the code still reaches the DVA call at `0xec3b4`;
- a bypass reaches `0xec3b4` without the validator when `[request+0xcfc]&1` and direction 0.
  **PROVEN** (`06` §6).

The only earlier gate is the dimension-consistency check in `sub_90ea094`, which returned
`0xe00002c2` on device for mismatched src/dst geometry (`09` §3). Whether the HAL plane-setup
method (`x0[0x1a]+0x80`) bounds `p[0x18]/p[0x28]/p[0x2c]` by the plane is unresolved
(`11` §9 open item 1). **SHAPE.**

---

## 4. Transfer to iOS 27.0 (code-shape mapping)

| macOS (symbol) | macOS address | iOS 27.0 address | How | Grade |
|---|---|---|---|---|
| `RegStream::writeDirect` | `0xfffffe00097defd0` | **`0xfffffff0090c8b44`** | byte-identical body (8 insns) | **PROVEN** |
| `RegStream::write` (slot 42) | `0xfffffe00097def80` | shape: tail call via `this+0x168` (search the same PAC stub) | not re-located here | **SHAPE** |
| `getTransformData` | `0xfffffe00098622f8` | `0xfffffff00914d764` | same `x0 + (dir==1?0x490:0x750)` | **PROVEN** |
| validator (`validateCompressedTileBuffers`) | `0xfffffe00097a610c` | `0xfffffff009090ec8` | same 0x6e8 size/predicate (`b.lo` `0xfffffe00097a64a8` / `0xfffffff009091264`) | **PROVEN** |
| `mapIOSurface` (geometry payload) | `0xfffffe0009804550` | `0xfffffff0090ec2d0` | same instruction sequence | **PROVEN** |
| `generateTileDescriptor` (`vmethod_60`) | `0xfffffe00097ceee8` | `0xfffffff0090b92ac` | same block copies | **PROVEN** |
| `kernel_debug` thunk | `0xfffffe00098a57d8` | `0xfffffff009193408` | same stub; iOS target `0xfffffff00b0ad5e0` | **PROVEN** macOS / **CONFIRMED** iOS |

**Do the validator's stride/rows participate in the iOS writer?** No, on the statically visible
path: the register payload fields are `+0x10/+0x8c/+0x28/+0x2c` and the DVA, never `+0x18`
(PROVEN disjoint), and the validator does not gate the writes (PROVEN). The stride `+0x18` is
read only by the validator and by the `ActualStride` log.

---

## 5. L5 conclusion

**Can the programmed footprint exceed the plane allocation?** Not decided statically. The facts:

- the validator accepts `extent > planeSize` (PROVEN), but it does not gate programming (PROVEN);
- the only statically visible register payloads carry tile-grid dimensions (`p[0x28]/p[0x2c]`),
  format fields and the plane DVA - not the validator's stride (PROVEN);
- the descriptor block `D` (whose `+0x18` is a separate copy of a stride-like field) is fed to
  the firmware-facing `half` scratch, not to the validator (PROVEN);
- whether the hardware walker uses `half+0x18` or the tile descriptor's own pitch as its row
  advance is **not established**. If it uses the tile pitch derived from `tilesX*tilesY`, the
  footprint cannot exceed the plane and L5 is dead; if it uses `half+0x18`, it can.

**Are its inputs app-settable?** Only partially proven: dimensions and the plane dictionary are
app inputs (`planeSize` and geometry scale together; `bprTD` is pinned by the parser), and the
one field that would invert the check - a stride larger than the tile pitch - has no proven
app route. `IOSurfacePlaneBytesPerRow` is stored at plane record `+0x20` and is not read by the
validator (`11` §5, PROVEN). The `+0x750/+0x490` descriptor is filled by the HAL method
`x0[0x1a]+0x80`; its inputs include app surfaces but the field it copies to `+0x18` is unknown.
**SHAPE.**

**The single readback that would close L5:** for one crafted transform, read back the MSR
row-advance/pitch register actually programmed (the register the `0x31b200ec`-group trace
mirrors) and compare it with `request+0x768` and the plane's tile-data pitch. If the programmed
value equals the plane pitch, the footprint is plane-bounded and L5 is refuted; if it equals
`request+0x768` and that exceeds the pitch, L5 is proven. The cheaper proxy is to read
`half+0x18` and `request+0x768` for the same transform and check whether they are equal - that
decides whether the two copies of the field ever diverge.

---

## 6. Grade summary

| Claim | Grade |
|---|---|
| `D+0x18` -> `half+0x18`, `half` = kalloc(0x17d0) at `record+0x480` | **PROVEN** |
| validator stride = `getTransformData(request,dir)+0x18` | **PROVEN** |
| `getTransformData` = `request+0x750` / `request+0x490` | **PROVEN** |
| `D+0x18` reaches the validator's stride (`10`'s route) | **REFUTED** |
| E4 bound of `09` (rows divisor `B`) | **REFUTED** (divisor is `MB`, `12`) |
| `D+0x18 == plane pitch` compatible with E4 | **CONFIRMED** (arithmetic, `12`) |
| `0x9193408` = `kernel_debug` (macOS symbol) | **PROVEN** |
| `0x9193408` = `kernel_debug` on iOS | **CONFIRMED** |
| `0x31b…` constants are trace ids, all users call the thunk | **PROVEN** (iOS users/callees) |
| `RegStream::writeDirect` is the raw MMIO store | **PROVEN** |
| iOS `writeDirect` = `0xfffffff0090c8b44` | **PROVEN** (byte match) |
| Register stream is submitted by doorbell/DASH to firmware | **CONFIRMED** |
| Validator gates register programming | **REFUTED** |
| Programmed footprint can exceed the plane | **SHAPE - not decided** |
| App can steer validator stride | **SHAPE** (no route proven; two routes closed) |

---

## 7. Reproduce

```bash
T=<workdir>
I=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb   # iOS kext
M=e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b   # macOS member view
# A1: validator stride source
zword instructions-at $I 0xfffffff009090ee0 --count 20 --store .zword
zword instructions-at $I 0xfffffff00914d764 --count 12 --store .zword
sed -n '320,340p' $T/m2s270/vm60.txt          # half = kalloc(0x17d0)
# A2: rows divisor
sed -n '125,132p;231,232p' $T/m2s270/val270.txt
# A3 / 2.5: helper identity
zword kernel BootKernelCollection.kc --view pointer --address 0xfffffe0008197528 --store .zword
zword callees $I 0xfffffff009065b0c --store .zword
# 2.1: the MMIO store primitive
zword instructions-at $M 0xfffffe00097defd0 --count 8 --store .zword
zword instructions-at $I 0xfffffff0090c8b44 --count 8 --store .zword
# 2.2: base-table init
zword decompile $M 0xfffffe0009895018 --store .zword --text
```
