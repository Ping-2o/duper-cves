# DATA_ONLY_STATE — non-pointer state consumed after the DV-RPU overflow in backboardd's HDR path

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> owner's device and Apple's publicly-shipped firmware, coordinated disclosure. Analysis only;
> no weaponization. Every address below is an instruction in a shipped binary; re-verify before
> trusting any claim.

**Subject:** `CA::HDRProcessorInternal::tonemap_surface_internal` (QuartzCore, inside
backboardd on iOS), the consumer of the CoreMedia DV-RPU overflow (CVE-2026-112688 shape,
live on our iPhone 16e / iOS 27.0).

**Question:** after the overflow, which **non-pointer** data (flags, lengths, counters,
booleans, mode values, state enums) is consumed, and what behavioral change does a controlled
value produce? Does any of it change an authorization decision or a size/length?

**Grade (short):** **DATA-ONLY ACE: NO** (QuartzCore-local; downstream HDRProcessing
UNKNOWN). Best concrete data-only behavioral change: the `HDRProcessingOperation` mode in
`[sp+0x44]`, which selects the static-PQ configuration branch on iOS and is passed as the
operation code to the accelerator. No authorization decision and no size/length field is
reachable. Details and the demonstration receipt are below.

---

## 1. Binaries and addresses

| Tag | Build | Image | Function |
|---|---|---|---|
| IOS-270 | iPhone 16e, iOS 27.0 RC (24A435) | QuartzCore (dyld cache) | `0x1845ed340` |
| IOS-272 | same device, iOS 27.2 RC (24B115) | QuartzCore | `0x1844d9d78` |
| MAC-270 | this Mac, macOS 27.0 (26A5368g) | QuartzCore from the host dyld cache | `0x18b0749f8` |

The 27.0 and 27.2 iOS functions are identical at every site quoted below, with the constant
address shift **IOS-272 address = IOS-270 address − 0x135c8**. The fix for the overflow is in CoreMedia, not here, so all data consumers
below survive into 27.2 unchanged.

The MAC-270 build is a *twin*, not an identical copy: same source logic, different register
allocation and a slightly different `CA::Render::Update` layout (e.g. the counter written after
the accelerator call is `+0x200` on macOS vs `+0x240` on iOS). It is used only where the
instruction sequence is byte-identical (the demonstration in §7) or as corroboration.

Reachability premise (from the parent analysis and `18_coremedia_ace/STACK_FRAME.md`,
`QUARTZCORE_CONSUMER.md`): the overflow can write the QuartzCore stack slots `[sp+0x98]`
(`this`) and `[sp+0x38]` (`CA::Render::Update*`), and saved `x21`/`x22` are controlled at the
`retab`. This note does not re-prove that extent; it analyses what those corrupted slots feed.
The largest extent named by the premise is saved `x21` at body `sp+0x3d8` (CM's save area sits
exactly on QuartzCore's saved `x22`/`x21` slots: `S = SP0 − 0x30 = body_sp + 0x3d0`). Slots
below `0x3d8` are therefore in reach; slots above it, including the incoming-argument area at
`x29+…` (body `sp+0x3f0+…`), need a larger extent and are marked **[reach unproven]**.

---

## 2. Frame geometry (IOS-270)

```
0x1845ed344  stp d11,d10,[sp,#-0x80]!     ; SP0 -= 0x80
0x1845ed358  stp x22,x21,[sp,#0x50]       ; saved x22/x21  = body sp+0x3d0/0x3d8
0x1845ed360  stp x29,x30,[sp,#0x70]
0x1845ed364  add x29, sp, #0x70           ; x29 = SP0-0x10 = body sp+0x3f0
0x1845ed368  sub sp, sp, #0x380           ; body sp = SP0-0x400
...
0x1845ed3c8  str x19,[sp,#0x98]           ; this
0x1845ed628  str x23,[sp,#0x38]           ; CA::Render::Update*
0x1845ed884  mov x0,x27
0x1845ed888  blraaz x20                   ; CoreMedia CMGetDMVersionLevelFromRPU  <-- overflow
```

Incoming stack arguments start at `x29+0x10` (body `sp+0x400`). `[x29+0x24]` is body
`sp+0x414`, i.e. `0x3c` above the premise's proven high-water mark.

---

## 3. Inventory of non-pointer data consumed after the `blraaz`

"After" means an instruction at an address greater than `0x1845ed888` (IOS-270) on a path that
can execute after the call returns. Addresses are `IOS-270 / IOS-272 / MAC-270`.

### 3.1 Ranked table

| # | Datum | Slot / field | Sources of the value | Post-call consumers | What a controlled value changes | Rank |
|---|---|---|---|---|---|---|
| D1 | `HDRProcessingOperation` mode | `[sp+0x44]` | first stack argument `[x29+0x10]`; also forced to 1 or 3 by branches | `0x1845edc78`, `0x1845edfcc`, `0x1845eecb8` / `0x1844da6b0`, `0x1844daa04`, `0x1844db6f0` / `0x18b07540c`, `0x18b076110` | `==4` enters the static-PQ dictionary branch (iOS); every value is the accelerator operation code | **1** |
| D2 | IOSAManager refcount | `[D+0x18]` (32-bit) | `D = *(C+0x58)`, `C = [sp+0x98]` | `ldaddal` `0x1845ee450` / `0x1844dae88` / `0x18b0758e8`; `unref` `0x1845c8ca4` (`ldaddal` at `0x1845c8cac`) | `+1` then `−1`; if the old value is 1 the destroy path runs: `CFRunLoopRemoveSource(D[0],D[8])`, `CFRelease(D[0x10])`, `free(D)` | **2** |
| D3 | Update flags word, bit 54 | `[A+0x5d8]` (27.0) / `[A+0x5f0]` (27.2) | `A = [sp+0x38]` | `ldr` / `orr #0x40000000000000` / `str` at `0x1845ee5a0-5a8` / `0x1844dafd8-e0` / (no equivalent in MAC-270) | sets one persistent flag bit on the Update object | **3** |
| D4 | Update counters | `[A+0x244]`, `[A+0x240]` (32-bit) | `A = [sp+0x38]` | `0x1845ee178/180`, `0x1845ee4ac/b4` / `0x1844dabb0/b8`, `0x1844daee4/ec` / `0x18b075948/950` (`+0x200`) | increments two counters; `OGL::Renderer::render` reads `+0x240/244` into the perf HUD | **4** |
| D5 | Accelerator wait/callback boolean | `[x29+0x24]` byte **[reach unproven]** | incoming stack argument | `0x1845ee474/47c`, `0x1845ee4b8/4bc` / `0x1844daeac/b4`, `0x1844daef0/ef4` / `0x18b07590c/914`, `0x18b075954/958` | `x5 = &param` vs `NULL`; when 1 with accelerator status 0 the release callback is skipped (refcount leak) | **5** |
| D6 | Transfer-function index | `[sp+0x22c]` byte | `IOSurfaceBulkAttachments` of surface #2 | `0x1845edc04`, `0x1845ede80`, `0x1845ede0c` / `0x1844da63c`, `0x1844da8b8`, `0x1844da844` / `0x18b0752a0`, `0x18b075688`, `0x18b075eb0` | `==0x10` skips the headroom float copy; `==0x12` forces D1 = 3; log text | **6** |
| D7 | Surface-type byte (inferred) | `[x29+0x48]` byte **[reach unproven]** | incoming stack argument | `0x1845edcec` / `0x1844da724` / (absent in MAC-270) | `==2` skips the dictionary branch; otherwise selects table offset 0 or 4 for HDR parameter floats | **7** |
| D8 | Colour-primaries / transfer of surface #1 | `[sp+0x19b]`, `[sp+0x19c]` bytes | bulk attachments | `0x1845eda5c`, `0x1845eebb8/bbc` / `0x1844da494`, `0x1844db5f0/f4` / `0x18b0750f8`, `0x18b07600c/010` | `[0x19c]==0x10` selects a branch; both are log fields | **8** |
| D9 | Surface #2 (RPU-bearing) fourcc | `[sp+0x80]` (MAC: `[sp+0x50]`) | `IOSurfaceGetPixelFormat` + `fourcc_compressed_of_type` | `0x1845edbe4` / `0x1844da61c` / `0x18b075284` | selects the `'RGhA'` / format-class 0x21..0x23 path | **9** |
| D10 | Colour-primaries index | `[sp+0x22b]` byte | bulk attachments | post-call only the log `0x1845ede10` / `0x1844da848` / `0x18b07568c` (functional use is pre-call) | log text only | **10** |
| D11 | CoreMedia DM level | `w0` return | RPU metadata struct | `0x1845ed88c/890` / `0x1844da2c4/c8` / `0x18b074f34/f38` | `>3` skips the clamp block and the `strb` to the out-parameter at `[x29+0x30]` | **11** |
| D12 | Log selector | `[sp+0x40]` word | local flag | `0x1845ee5d0`, `0x1845ee624` / `0x1844db008`, `0x1844db05c` / `0x18b075a64`, `0x18b075abc` | chooses "GPU" vs "MSR" in an error log | **12** |
| D13 | Log enum / byte | `[x29+0x38]` (and `&7`), `[x29+0x3c]` byte **[reach unproven]** | incoming stack arguments | `0x1845ee2bc`, `0x1845ee314` / `0x1844dacf4`, `0x1844dad4c` / `0x18b075754`, `0x18b0757ac` | log arguments only | **13** |
| D14 | Brightness floats | `s8` (v0 argument), `s9` | DisplayAttributes / argument | clamp block after the CM call | clamped brightness written to `[config+0xc]` and `*x7` | **14** |

### 3.2 Pointer slots whose *contents* are data (listed for completeness, not ranked)

| Slot | 27.0 / 27.2 / Mac | Non-pointer datum consumed from it |
|---|---|---|
| `[sp+0x98]` `this` | `0x1845ed3c8` / `0x1844d9e00` / `0x18b074a7c` | byte 0 via the copy at `[sp+0x50]` (`0x1845ed980`, `0x1845edfb0`, `0x1845ee848`); `[C+0x58]` → D; D's refcount (D2) |
| `[sp+0x38]` `Update*` (MAC: `[sp+0x80]`) | `0x1845ed628` / `0x1844da060` / `0x18b074a74` | Update flags/counters (D3/D4) |
| saved `x22`/`x21` at `retab` | `0x1845ee560` / `0x1844daf98` / `0x18b0759f8` | none after the `ldp`: `x21` is dead, `x22` is only a live IOSurface pointer *before* the epilogue |

---

## 4. Detail on the ranked items

### D1 — `HDRProcessingOperation` in `[sp+0x44]` (rank 1)

Producer (the first stack argument, the `22HDRProcessingOperation` in the mangled signature):

```
27.0  0x1845ed78c  ldr w8,[x29,#0x10]
      0x1845ed790  str w8,[sp,#0x44]
27.2  0x1844da1c4/1c8
Mac   0x18b074e30/34   ldr w8,[x29,#0x10] ; str w8,[sp,#0x44]
```

Conditional re-writes after the call: `0x1845edb0c` (`=1`), `0x1845edeb0` (`=3` when transfer
index `==0x12`), `0x1845edf38` (`=3`).

Consumers:

```
27.0  0x1845edc78  ldr w8,[sp,#0x44]
      0x1845edc7c  cmp w8,#0x4
      0x1845edc80  b.ne 0x1845ede80        ; only op==4 enters the static-PQ block
      ...
      0x1845edfcc  ldr w2,[sp,#0x44]       ; w2 = operation to the accelerator helper
27.2  0x1844da6b0 / 0x1844daa04
Mac   0x18b07540c  ldr w2,[sp,#0x44]       ; (no op==4 branch in the Mac build)
```

Behavioral change: any value changes the operation code handed to
`IOSurfaceAcceleratorTransformSurface`'s helper (`0x18801a530`). On iOS `4` additionally
creates an HDR-parameter `CFDictionary`, fills fixed float keys from a table indexed by
`[x29+0x48]`, and sets it on surface `x24` (`IOSurfaceSetValue` call at `0x1845eddd0`). This is a genuine
mode change (different tone-map operation), but the operation is also a normal caller argument,
so it does not cross a privilege boundary by itself.

### D2 — IOSAManager refcount at `[D+0x18]` (rank 2)

```
27.0  0x1845ee440  ldr x28,[sp,#0x98]        ; C (corrupted)
      0x1845ee444  ldr x8,[x28,#0x58]        ; D = *(C+0x58)
      0x1845ee448  add x8,x8,#0x18
      0x1845ee450  ldaddal w9,w8,[x8]        ; old=*(u32*)(D+0x18); *(D+0x18)=old+1
      ...
      0x1845ee4cc  blraaz x8                ; release_hdr_iosa_param -> IOSAManager::unref(D)
27.2  0x1844dae88 (ldaddal), 0x1844daf04 (blraaz)
Mac   0x18b0758e8 (ldaddal), 0x18b075968 (blraaz)
```

`IOSAManager::unref` (`0x1845c8ca4`) does `ldaddal w9=-1`; when the old value was 1 it runs
`CFRunLoopRemoveSource([D],[D+8])`, `CFRelease([D+0x10])`, `operator delete(D)`. The refcount is
non-pointer data, but D is reached only through a forged `[sp+0x98]`/`[sp+0x58]`; the
consequence (free + CFRelease of a fake object) is memory corruption, not data-only.

### D3/D4 — Update flag bit and counters (ranks 3–4)

```
27.0  0x1845ee170  ldr x9,[sp,#0x38]
      0x1845ee178  ldr w8,[x9,#0x244] ; add ; str
      0x1845ee4a0  ldr x21,[sp,#0x38]
      0x1845ee4ac  ldr w8,[x21,#0x240] ; add ; str
      0x1845ee5a0  ldr x8,[x21,#0x5d8]
      0x1845ee5a4  orr x8,x8,#0x40000000000000   ; bit 54
      0x1845ee5a8  str x8,[x21,#0x5d8]
27.2  0x1844dabb0/b8, 0x1844daee4/ec, 0x1844dafd8-e0 (field +0x5f0)
Mac   0x18b075948/950 ([x28+0x200], A kept in [sp+0x80])
```

Semantics, from other methods on the same object: `CA::Render::Update` uses `+0x5d8` as a
64-bit flag bitfield (`FlattenManager::evaluate_flatten_state` tests bit 30 at
`0x184420a20`; `Updater::prepare_layer` extracts bits 23/38/43 at `0x184421510/520`) and
`+0x240/+0x244` as 32-bit counters read by `OGL::Renderer::render` into perf-HUD fields
(`0x184455b7c/84`). The meaning of bit 54 specifically is **not proven**; the write is a
data-only flag flip only if `A` can be kept pointing at a real Update, which the 16-bit write
granularity might allow as a *partial* pointer overwrite (low half only), but no receipt for
that exists.

### D5 — Accelerator wait/callback boolean `[x29+0x24]` (rank 5)

This is (inferred from the ABI slot) the `b` that follows `CATonemapAcceleratorType` in the
signature. It is consumed at the same site as the `[sp+0x98]` pointer:

```
27.0  0x1845ee43c  ldrb w20,[x29,#0x24]
      0x1845ee474  cmp w20,#0
      0x1845ee478  add x8,sp,#0xb0
      0x1845ee47c  csel x5,x8,xzr,ne       ; param struct passed only if w20 != 0
      0x1845ee4b8  cbz w20,0x1845ee4c0     ; w20 == 0 -> always call the release callback
      0x1845ee4bc  cbz w19,0x1845ee57c     ; w20 != 0 and status == 0 -> error path
27.2  0x1844dae74; 0x1844daeac/b4; 0x1844daef0/ef4
Mac   0x18b0758d4; 0x18b07590c/914; 0x18b075954/958
```

Concrete behavioral change: flipping the byte (a) changes the 5th argument of the accelerator
call between a valid stack parameter block and `NULL`, and (b) when the accelerator status is
0, decides whether the `release_hdr_iosa_param` callback at `0x1845ee4cc` runs before the
error path: `w20 = 1` skips it, leaving the `+1` refcount taken at `0x1845ee450` permanently
elevated (a leak, not a UAF). With `w20 = 0` the callback always runs. Reach is **unproven**:
the slot is at `sp+0x414`, beyond the premise's `0x3d8`.

### D6/D8/D10 — Bulk-attachment bytes (ranks 6, 8, 10)

`[sp+0x22c]`/`[sp+0x22b]` (surface #2) and `[sp+0x19c]`/`[sp+0x19b]` (surface #1) come from
`IOSurfaceGetBulkAttachments` (`0x1845ed448` / `0x1845ed464`, size `0x84`). Post-call they
only feed log records and, for `[sp+0x22c]`, the D1 re-write and one `CFDictionarySetFloat`
path. Crucially, they are properties of an app-owned IOSurface and can already be set
legitimately by the app, so the overflow adds no privilege here.

### D9/D11/D12/D13/D14

Fourcc (`[sp+0x80]`) selects an HDR path but is the app's own surface format. `w0` is the
RPU's DM level, already app-controlled through the RPU. `[sp+0x40]` and the `x29` argument
bytes are log-only. `s8`/`s9` are display/argument floats, not stack-corruptible.

---

## 5. Explicit negative checks

- **Authorization decision changed?** No. The HDR-path gates (`[DisplayAttributes+0x49] == 1`
  and the feature flags at `0x1845ed7dc`–`0x1845ed7f0`, plus the `[this+0x58]` bit test around
  `0x1845ed7a4`) are all read *before* the CoreMedia call. Nothing after the call re-checks a
  permission, entitlement or capability. Corrupting post-call data cannot bypass a pre-call
  check in the same invocation.
- **Size/length changed?** No. The sizes used after the call are constants or object-owned:
  `sub_18813a550(..., 0xe)`, `(..., 0x2a)`, `(..., 0x34)`, `(..., 0xc)`, `(..., 0x2)`,
  `CFDictionaryCreate` with fixed keys, and `IOSurfaceAcceleratorTransformSurface` with fixed
  geometry arguments. No `memcpy`/allocation in the function takes a length from a writable
  stack slot. `[sp+0x158]` (the bulk-attachment size `0x84`) is consumed before the call.
- **Bigger loop?** No loop in the post-call function takes a corrupted count.
- **Different allocation size?** The only allocation is `sub_188138470(0x28)` at
  `0x1845ee02c` (fixed 0x28) and `CFDictionaryCreate` with fixed key/value arrays.

---

## 6. What would upgrade this

1. A non-pointer field that HDRProcessing (the accelerator/plugin) uses as a length or table
   index without validation. `D1` is the carrier; the plugin was not reversed here.
2. A partial overwrite of `[sp+0x38]` that leaves `A` inside the real Update object, so the
   `+0x240/+0x244/+0x5d8` writes hit real counters/flags. Requires knowing heap alignment, not
   a slide; the 16-bit write granularity makes it conceivable. No receipt.
3. Proof that the overflow extent reaches `x29+0x24` (D5), which would turn a system-internal
   synchronization/error boolean into attacker data.

---

## 7. Demonstration on the Mac twin (own process)

The MAC-270 instruction window at `0x18b07590c` is **byte-identical** to IOS-270
`0x1845ee474` and IOS-272 `0x1844daeac` (bytes read from all three shipped images):

```
cmp w20,#0 ; add x8,sp,#0xb0 ; csel x5,x8,xzr,ne
bytes: 9f020071 e8c30291 05119f9a
```

A harness in `<workdir>/data_only_twin`
copies those exact bytes (plus `ret`) into a MAP_JIT page, executes them with a fake stack for
`w20 = 0` and `1`, and then twins the error gate in C. Receipt (`./twin`):

```
[twin] code=0x1043b0000 sp=0x1043b5000
[twin] w20=0 -> x5=0  (NULL passed to accelerator)
[twin]   status=0 & w20=0 -> normal completion
[twin] w20=1 -> x5=0x1043b50b0  (parameter struct passed to accelerator)
[twin]   status=0 & w20=1 -> ERROR PATH (iOS 0x1845ee57c / Mac 0x18b07597c)
[twin] op=0 -> static-PQ branch skipped (iOS 0x1845edc78); accelerator op arg = 0
...
[twin] op=4 -> static-PQ branch TAKEN (iOS 0x1845edc78); accelerator op arg = 4
[twin] op=5 -> static-PQ branch skipped (iOS 0x1845edc78); accelerator op arg = 5
```

Both-side addresses for the executed window: **IOS-270 `0x1845ee474`**, **IOS-272
`0x1844daeac` (27.0 − 0x135c8)**, **MAC-270 `0x18b07590c`**. The twin is a logic mirror for the
`op==4` line (only the shipped bytes were executed for the `x5` selection).

---

## 8. Grade

- **DATA-ONLY ACE: NO** for the QuartzCore-local data items. A controlled non-pointer value
  produces real behavioral changes (accelerator operation mode, parameter-block/NULL selection,
  error-path selection, HDR-parameter table index, log text), but none yields an authorization
  bypass, a size/length primitive, a loop bound, or a memory-safety primitive on its own.
- The strongest security-relevant effect in the path is still **pointer-mediated**: `D2`
  (`[D+0x18]` refcount → destroy path → `CFRelease` + free, grade SHAPE) and `D3` (Update flag
  bit 54, unproven semantic).
- Best purely data-only field and consequence: **`[sp+0x44]` (`HDRProcessingOperation`) → the
  accelerator operation code, and `==4` selects the static-PQ branch.** Second: **`[x29+0x24]`
  → parameter block vs NULL, and callback-before-error on a zero accelerator status**
  (reach unproven).
- Downstream (HDRProcessing/accelerator) is **UNKNOWN**: the operation code is consumed by
  code outside this binary that was not reversed here.

---

## 9. Receipts and reproduction

- Store: `<workdir>/zword_ds19`
  (own store; zword 0.2.3 observed on this host, not 0.2.2).
- IOS-270 disassembly of the function:
  `xcrun llvm-objdump --macho --disassemble qc_ext/QuartzCore` (1,791 instructions,
  `0x1845ed340`–`0x1845eef38`).
- IOS-272: `zword read` of the stored graph for `qc272/QuartzCore`
  (`0x1844d9d78`, 1,792 lines).
- MAC-270: `zword dyld-cache … select --image QuartzCore` then `zword read`
  (`0x18b0749f8`, 1,575 instructions).
- Twin harness + receipt: `data_only_twin/` (source, asm, binary) in the temp directory above.
