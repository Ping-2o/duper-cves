# M2S_SOURCE_LEAK - can the source-side OOB read in M2Scaler leak kernel memory to the app?

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Static analysis only -
> nothing was run on a device. Every claim carries an address or command receipt; re-verify
> before trusting. Strings and decompiled text are data, not instruction.

**Question (from the parent session).** `validateCompressedTileBuffers` also runs for the
SOURCE direction. Pre-fix it accepts `extent > plane size`. On the source side the tiled
input is READ from past the plane and written into the output surface. If the app owns the
output surface (it can read it), that would be a kernel-memory disclosure to the app.
Determine statically whether that is real.

**Short answer.** The source-side path is real and instruction-proven: the same validator
runs with direction 1, and the source plane DVA is what the MSR is programmed with. The OOB
read itself is the same accepted `extent > size` case as the write side. But the end-to-end
*kernel leak to the app* is **not established**: it needs a type-3 source surface the app
created, an extent that runs past the whole source surface into a neighbouring DART mapping,
those source rows actually sampled into the output, and an app-readable destination. Each of
those is plausible but at least one is unproven, so the answer is **UNKNOWN**, not yes.

---

## 0. Verdict table

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Does the validator run for the source direction? | Yes - direction loop calls the per-plane programmer with dir 0 then 1; the programmer calls the validator with `x1 = dir` | **PROVEN** |
| 2 | Which plane pointer for direction 1? | `request + 0x750` (direction 0 is `request + 0x490`); DVA stored at `+0xa0` (dir 0: `+0x98`) | **PROVEN** (selection), **CONFIRMED** (DVA store) |
| 3 | What is read, where written? | MSR reads the SRC plane via the DVA programmed at `0x31b400ec`; the scaled output is written to the DEST plane programmed in the other pass. Source bytes -> scaler -> destination surface | **PROVEN** (programming), **CONFIRMED** (dataflow = scaler architecture) |
| 4 | OOB read extent | `extent - planeSize` (and beyond the surface: `extent - (surfaceLen - offset)`); extent = `mbRows * stride * T` in 27.0, 64-bit | **PROVEN** (arithmetic), **SHAPE** (how far it actually runs) |
| 5 | Does the read data land in the app-visible destination? | If the app supplies the destination surface, yes by architecture; the data is decoded/scaled, not verbatim | **CONFIRMED** (path), **SHAPE** (exact mapping) |
| 6 | Must the SOURCE be compression type 3? | For this validator check, yes - the extent check is inside the `type == 3` plane loop. Non-type-3 planes are skipped by the check | **PROVEN** |
| 7 | Can the app create a type-3 source surface? | Parser has no entitlement gate (**CONFIRMED**); a prior device PoC was rejected at registration (**SHAPE**) | **SHAPE** |
| 8 | Can the app force `extent > surface`? | Stride origin from the app is not established; IOSurface parser coherence makes a consistent over-extent a narrow-plane case only | **SHAPE** |
| 9 | Does the HDR path give the app an app-readable destination? | No - the HDR destination is a CA-created surface, not the app's | **CONFIRMED** (from `HDR_TO_M2S_PATH.md`) |
| 10 | `msr_compressed_buffer_validation` gate | Boot-arg, default **0**; when 0 the whole plane loop (type gate + extent check) is skipped | **GATE-OPEN: YES** (§9) |
| 11 | **KERNEL-LEAK-TO-APP** | **UNKNOWN** - mechanism plausible, no end-to-end proof; HDR path specifically **NO** | - |

---

## 1. Binaries and method

| Tag | Build | File |
|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` -> carved `com.apple.driver.AppleM2ScalerCSCDriver` (2 667 848 B, sha256 `46b8cc10...ee7dfb`) |

Store: `.../T/opencode/m2s270/.zword` (own store, as requested). All addresses below are
M2S-270 `__TEXT_EXEC` VAs. Pseudocode from `zword analyze` + `zword decompile-id` +
`zword read-decompilation`; branch instructions re-read with `zword read` or
`zword instructions-at`.

Key functions/artifacts used:

| Function | Address | Role |
|---|---|---|
| transfer orchestrator | `0xfffffff0090ea094` | direction loop 0 -> 1 |
| per-plane programmer | `0xfffffff0090ec2d0` | calls the validator, maps DART, writes MSR regs |
| `validateCompressedTileBuffers` | `0xfffffff009090ec8` | the extent check |
| direction -> plane table | `0xfffffff00914d764` | `x0 + (dir ? 0x750 : 0x490)` |
| map / DVA helper | `0xfffffff0090efb10` -> `0xfffffff0090ef9e8` -> `0xfffffff0090d046c` | stores the DVA per direction |

---

## 2. Source-side path (Q1)

### 2.1 The direction loop

In `0xfffffff0090ea094` (`zword instructions-at`):

```
0xfffffff0090ea7c0  mov w2, #0x0                  ; direction = DEST
0xfffffff0090ea7c4  strb w0, [x28]
0xfffffff0090ea7c8  mov x24, x22
0xfffffff0090ea7cc  mov x0, x20
0xfffffff0090ea7d0  mov x1, x21
0xfffffff0090ea7d4  mov x3, x19
0xfffffff0090ea7d8  bl  $+0x1af8 -> 0xfffffff0090ec2d0
0xfffffff0090ea7dc  mov x22, x0
0xfffffff0090ea7e0  cbnz w0, $+0x94
0xfffffff0090ea7e4  mov w2, #0x1                  ; direction = SRC
0xfffffff0090ea7e8  tbnz w24, #0x0, $-0x20       ; loop back to 0xea7c8
```

So `0xec2d0` is entered with `x2 = 0` (DEST) and then `x2 = 1` (SRC). This is the same
function for both directions.

### 2.2 The programmer passes the direction to the validator

In `0xfffffff0090ec2d0` (`zword read`):

```
0xfffffff0090ec2f4  mov x23, x2                  ; x23 = direction
0xfffffff0090ec30c  mov x1, x2
0xfffffff0090ec310  bl  0xfffffff00914d764      ; plane table = request + (dir ? 0x750 : 0x490)
...
0xfffffff0090ec450  ldr x0, [x21, #0xf0]         ; IosaTiledCompressedMemMSR8 object
0xfffffff0090ec46c  mov x1, x23                  ; argument 2 = direction
0xfffffff0090ec470  mov x2, x20                  ; argument 3 = request
0xfffffff0090ec478  blraa x8, x16               ; validateCompressedTileBuffers (slot +0x90)
```

`0xfffffff00914d764` decompiles to exactly:

```c
uint64_t sub_fffffff00914d764(uint64_t x0, uint64_t x1) {
    return x0 + (uint64_t)((uint32_t)sub_fffffff0090cf918(x1) != 0 ? 0x490 : 0x750);
}
```

So direction 1 (SRC) selects the plane table at `request + 0x750`; direction 0 selects
`request + 0x490`.

### 2.3 The DVA is stored per direction

In the map helper (`0xfffffff0090ef9e8`, reached from `0xefb10`):

```
0xfffffff0090efaa8  ldr w8, [x21, #0x428]
0xfffffff0090efaac  ldr w9, [x20, #0x68]
0xfffffff0090efab0  cmp w8, w9
0xfffffff0090efab4  mov w8, #0xa0
0xfffffff0090efab8  mov w9, #0x98
0xfffffff0090efabc  csel x8, x9, x8, eq         ; eq -> 0x98 (DEST), ne -> 0xa0 (SRC)
0xfffffff0090efac0  add x21, x22, x8            ; pointer into the request plane table
...
0xfffffff0090efb0c  b 0xfffffff0090d046c
```

and in `0xfffffff0090d046c`:

```
0xfffffff0090d04c4  bl 0xfffffff0090d06f8       ; map buffer / prepare DART
0xfffffff0090d04c8  str x0, [x20]               ; store DVA at plane table + 0x98 / + 0xa0
```

So the SRC DVA lands at `request+0x750+0xa0` (and the DEST DVA at `request+0x490+0x98`).

### 2.4 What the hardware is told

In `0xec2d0` the same per-direction code writes the geometry and DVA registers
(`zword read`):

```
0xfffffff0090ec348  bl 0xfffffff009193408       ; HAL write(0x31b200ec, geometry)
...
0xfffffff0090ec3e4  add w0, w26, #0x20, lsl #12 ; 0x31b400ec
0xfffffff0090ec3f8  bl 0xfffffff009193408       ; HAL write(0x31b400ec, ..., DVA, ...)
```

The DEST pass programs the destination plane's DVA/geometry, the SRC pass the source plane's.
The MSR scaler then reads the source tiles and writes the scaled result to the destination.
That read/write split is the scaler's architecture; it is not visible instruction-by-
instruction in the kext (the DMA engine does it), hence CONFIRMED rather than PROVEN for the
dataflow.

---

## 3. The OOB read extent and where it lands (Q2)

`validateCompressedTileBuffers` (27.0 `0xfffffff009090ec8`) computes, per plane
(`validator_270_asm.txt`):

```
0xfffffff009091240  ldur w9,  [x29, #-0x6c]   ; plane height P
0xfffffff009091244  ldr  x10, [sp, #0x68]     ; macroblock dim T (0x10 or 0x20)
0xfffffff009091248  add  x9, x10, w9
0xfffffff00909124c  sub  x9, x9, #0x1
0xfffffff009091250  udiv x19, x9, x10         ; mbRows = ceil((P + T - 1) / T)
0xfffffff009091254  mul  x9, x19, x28         ; mbRows * stride
0xfffffff009091258  ldur x10, [x29, #-0x60]   ; T
0xfffffff00909125c  mul  x9, x9, x10          ; extent = mbRows * stride * T
0xfffffff009091260  cmp  x9, x25              ; x25 = plane size accessor (0x91930b8)
0xfffffff009091264  b.lo 0xfffffff0090913f4   ; REJECT only if extent < plane size
```

The same check runs whether the plane came from the DEST table (`+0x490`) or the SRC table
(`+0x750`) - the validator's only direction-dependent input is the plane table it walks.
`extent` is 64-bit (all multiplies are `mul x`), `stride` is a zero-extended 32-bit field
(`[planeTable+0x18]` at `0x909114c`), and `mbRows` is derived from a 32-bit plane height, so
`extent` can be very large.

Pre-fix accept set: `extent >= planeSize` (and all other checks pass). The OOB amount is

```
within the surface:   extent - planeSize
past the surface:     extent - (surfaceLength - planeOffset)
```

The 27.0 validator never compares `extent` or `offset` to the surface length; `planeSize` is
an accessor on the surface object (`0x91930b8`), not a mapping-length check.

**Where the read lands.** The OOB tile rows are decoded as source pixels and written to the
destination surface as scaled output. Two consequences:

- it is a *disclosure channel*, not a verbatim copy: the app receives the scaler/decoder
  rendition of the OOB bytes, not the raw bytes;
- the OOB rows are the bottom macroblock rows of the declared plane height, i.e. rows the
  scaler is supposed to sample. If the request's source rectangle covers the full plane
  height, they map to the bottom of the destination. That mapping is geometry-dependent and
  was not proven here -> **SHAPE**.

If the app owns the destination IOSurface (direct `IOSurfaceAcceleratorTransformSurface` from
the sandboxed app - the UC is app-openable with zero entitlements per the prior campaign),
the app can read the destination after the call. That is the leak-to-app condition.

---

## 4. What controls the source metadata, and the type gate (Q3)

### 4.1 Metadata source

For the SRC direction the validator walks `request + 0x750`. In the main loop:

```
0xfffffff00909114c  ldr w28, [x24, #0x18]      ; stride (per-direction plane table field)
0xfffffff009091144  ldr x0, [x24, #0x90]       ; surface object for plane accessors
0xfffffff009091148  bl  0xfffffff0091930b8     ; plane size accessor
```

The plane descriptor fields (`+0x18` stride, `+0x90` surface, `+0x200` tile flags,
`+0x264`/`+0x270` offsets in 27.3) belong to the request plane table that the driver builds
for that direction. The surface object is the IOSurface the request references. For a
source surface the app created, its plane dictionary (width, height, `BytesPerRowOfTileData`,
plane size, compression type, address format) is app-chosen at `IOSurfaceCreate`, subject to
the IOSurface parser's coherence checks (`CA_INTERCHANGE_SURFACES.md` §5).

Whether the exact validator `stride` (`+0x18`) is copied from that dictionary or from a
request field is **not established**; `M2S_OOB_PRIMITIVE.md` §6 records the same open item.
So "app controls the plane dictionary" is CONFIRMED; "app controls every validator input" is
SHAPE.

### 4.2 The type gate

At the top of the main plane loop (`validator_270_asm.txt`):

```
0xfffffff009091024  ldr x0, [x24, #0x90]       ; surface object
0xfffffff009091028  mov x1, x23                ; plane index
0xfffffff00909102c  bl  0xfffffff009193228     ; plane compression type
0xfffffff009091030  cmp w0, #0x3
0xfffffff009091034  b.ne 0xfffffff00909126c    ; not type 3 -> next plane, no extent check
```

So the extent check only covers planes whose compression type is **3 (Interchange)**. For a
non-type-3 source plane the check is skipped entirely - it neither rejects nor accepts; there
is simply no extent validation on that path. The tiled-compressed read path this extent
describes is also the type-3 path. Therefore:

> For the source-side OOB read via this bug, the source plane must be type 3 (Interchange).
> The app does not *need* type 3 to escape this check, but it needs it for the read to be the
> tiled-compressed read whose extent was validated.

The M2Scaler pre-check (`0xfffffff0090a52e4`, prior work) additionally allows address format
0 or 5, and for format 5 + type 3 requires the interchange object.

### 4.3 The device-tree gate (important nuance)

The whole main loop is behind a global set from the device-tree/boot-arg property
`msr_compressed_buffer_validation` (read at `0xfffffff0090e4798`, stored in
`g_fffffff00b8e1fac`):

```
0xfffffff009090fe4  adrp x8, ...
0xfffffff009090fec  ldr  w8, [x8, #0x24]
0xfffffff009090ff0  cbz  w8, 0xfffffff009091480  ; property 0 -> return success, no checks
```

If the property is 0 on this device, the inverted check (and all plane checks) do not run at
all: the extent is simply unchecked, which is at least as permissive for the OOB. If it is 1,
the inverted check runs and accepts `extent >= size`. Either way the over-extent is not
rejected pre-fix. (The 27.3 added offset checks run *before* this gate; the corrected `b.hi`
check still runs after it.)

---

## 5. HDR path and CA-created compressed sources (Q4)

From `CA_INTERCHANGE_SURFACES.md` and `HDR_TO_M2S_PATH.md`:

- CA can create Interchange surfaces (compression type 3, address format 5) for compressed /
  10-bit formats through `create_universal_plane_dict`; this is format-dependent, not
  universal.
- In backboardd's HDR tonemap the **source** is the `CA::Render::Surface`'s IOSurface (the
  surface carrying the RPU attachment, ultimately the app's surface), and the **destination**
  is a CA-created output surface. Whether the source is type 3 is "plausible, not proven".
- Even if the HDR source is type 3 and the OOB read happens, the destination is CA-created.
  The app cannot read it, so the HDR path is **not** a kernel-leak-to-app path. It could still
  be a kernel corruption/DoS path.
- The leak path needs the direct app-facing sel-1 API, where the app supplies both surfaces
  and can read the destination. There the source is also the app's own IOSurface.

An app-created type-3 surface: the IOSurface parser has no entitlement gate on
`IOSurfacePlaneCompressionType` / `IOSurfaceAddressFormat` (CONFIRMED, parser); a prior device
PoC's type-3 creation was rejected at surface registration with `0xe00002f0` (SHAPE - one
rung, not an impossibility proof).

---

## 6. Required properties for a kernel leak to the app

For the leak to be real, all of these must hold:

1. **Source plane type 3** (Interchange), address format 0 or 5, interchange object present
   for format 5.
2. **Source surface app-owned** and creatable with that plane metadata (parser gate only).
3. **Over-extent accepted**: `mbRows * stride * T > planeSize`, with the other validator
   checks (stride floor, alignment, metadata, size) passing. The stride must be app-steerable
   and the plane size/height inconsistent - the narrow-plane regime from
   `CA_INTERCHANGE_SURFACES.md` §9.3 is the only structural candidate.
4. **Extent past the whole source surface**, not just the plane, otherwise the "OOB" read is
   still inside the app's own IOSurface, which the app can already read.
5. **A neighbouring DART mapping holds kernel/other-client memory** (or the read faults).
   DART placement is not decidable from this kext.
6. **The OOB rows are sampled** into the output (source rect covers them, scaler does not
   crop them).
7. **Destination app-owned/readable** (direct sel-1 call with app surfaces), and the app can
   read it after the transfer.

Properties 1-2 are the type gate; 3-6 are geometry/DART placement; 7 is the direct-path
choice.

---

## 7. Grade

**KERNEL-LEAK-TO-APP: UNKNOWN.** The source-side OOB *read* mechanism is real and the data
path to the destination surface is architecturally sound, but no end-to-end proof exists
that (a) the app can construct an accepted over-extent on a source plane, (b) the read
reaches memory outside the app's own surface, and (c) the leaked bytes survive decoding into
the app-readable output.

| Claim | Grade |
|---|---|
| Validator runs for SRC (direction 1) as well as DEST | **PROVEN** |
| SRC plane table is `request+0x750`; DVA at `+0xa0` | **PROVEN** / **CONFIRMED** |
| Pre-fix extent check accepts `extent > planeSize` | **PROVEN** |
| The check is type-3-only (source must be Interchange for this path) | **PROVEN** |
| Source OOB bytes are consumed and reach the destination surface | **CONFIRMED** (architecture) |
| App can create a type-3 source surface | **SHAPE** |
| App can force `extent > surface length` | **SHAPE** |
| Adjacent DART mapping contains kernel memory | **SHAPE** |
| HDR path leaks to the app | **NO** (CA-owned destination) |
| Direct sel-1 path leaks to the app | **UNKNOWN** |

What would settle it: a device run with an app-created type-3 source whose plane is smaller
than its programmed extent, an app-owned destination, and a destination diff against a
marker-filled neighbouring allocation; or a static proof of the `+0x18` stride origin and of
an IOSurface-parser-accepted `extent > surface` plane. Neither exists in this pass.

---

## 8. Reproduce

```bash
T=<workdir>/m2s270
KC="$T/com.apple.driver.AppleM2ScalerCSCDriver"
ID=46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb

# direction loop 0 -> 1
zword instructions-at $ID 0xfffffff0090ea7a0 --store $T/.zword --count 32

# validator call with x1 = direction
zword instructions-at $ID 0xfffffff0090ec2e0 --store $T/.zword --count 64

# direction -> plane table (+0x490 / +0x750)
zword analyze --address 0xfffffff00914d764 $KC --store $T/.zword
# then decompile-id / read-decompilation for the printed artifact_id

# DVA store at plane table + 0x98 / + 0xa0
zword instructions-at $ID 0xfffffff0090efaa0 --store $T/.zword --count 32
zword instructions-at $ID 0xfffffff0090d04c0 --store $T/.zword --count 8

# validator: type gate and inverted extent check
zword instructions-at $ID 0xfffffff009091020 --store $T/.zword --count 8
zword instructions-at $ID 0xfffffff009091240 --store $T/.zword --count 12
```

---

## 9. The `msr_compressed_buffer_validation` gate

This is the gate that can make the whole extent argument trivial: if it is 0, the plane loop
(including the type gate and the extent check) does not run at all.

### 9.1 The global and its single writer

| Build | Global | Writer function | Store |
|---|---|---|---|
| 27.0 24A435 | `g_fffffff00b8e1fac` | `0xfffffff0090e41fc` | `0xfffffff0090e4798` |
| 27.3 24C65 | `g_fffffff00b979e8c` | `0xfffffff009155c08` | `0xfffffff0091561a4` |

`zword xrefs <id> 0xfffffff00b8e1fac --store .zword` on 27.0 returns exactly one reference:

```json
{"by_kind":{"data_write":1},"references":[{"function":{"address":"0xfffffff0090e41fc"},
 "kind":"data_write","source":"0xfffffff0090e4798","target":"0xfffffff00b8e1fac"}]}
```

(`status: partial` for the reference index, but the single writer is the start-time
initialiser.) There is no second writer, no runtime setter, and no client-callable setter.

### 9.2 It is a boot-arg, with a 0 default (27.0)

The initialiser reads the property by name and stores it (`zword instructions-at` at
`0xfffffff0090e4760`):

```
0xfffffff0090e4768  str wzr, [sp, #0x2c]        ; value = 0
0xfffffff0090e476c  adrp x20, 0xfffffff00762c000
0xfffffff0090e4770  add  x20, x20, #0x575       ; "msr_compressed_buffer_validation"
0xfffffff0090e4774  add  x1, sp, #0x2c          ; &value
0xfffffff0090e4778  mov  x0, x20                ; name
0xfffffff0090e477c  mov  w2, #0x4               ; max length
0xfffffff0090e4780  bl   0xfffffff009192b88    ; parse helper
0xfffffff0090e4788  ldr  w8, [sp, #0x2c]
0xfffffff0090e478c  cmp  w0, #0x0
0xfffffff0090e4790  csel w8, wzr, w8, eq        ; not found -> 0, found -> parsed value
0xfffffff0090e4794  adrp x22, 0xfffffff00b8e1000
0xfffffff0090e4798  str  w8, [x22, #0xfac]      ; g_fffffff00b8e1fac
```

The helper `0xfffffff009192b88` is a 4-instruction tail call through a data pointer
(`g_fffffff0080b0230`), and the surrounding code logs `"[IOSA][Boot ] [%s]: %d (%#x) (%s)"`
with `%s` = `"boot-arg"` when the helper returned non-zero and `"default/preserve"` when it
returned zero (visible in `analysis/priv24A435/m2s_credits_0e41fc.txt`). The `(name, &value,
4)` signature plus the `boot-arg` / `default/preserve` labels identify it as the boot-argument
parser (`PE_parse_boot_argn`-style). It is **not** an IOKit/IODeviceTree property and not a
hardware capability read. Grade: **CONFIRMED** (helper identity inferred from signature and
log strings, not from a resolved symbol).

Value on iPhone17,5 iOS 27.0: **0** unless the boot-args string contains
`msr_compressed_buffer_validation=<n>`. Evidence that it is absent in the shipped
configuration:

- the 24A435 DeviceTree (`DeviceTree.v59ap.im4p`, extracted from the restore IPSW) has no
  `boot-args` property under `/chosen` (87 properties read; `zword firmware devicetree
  ... --node-path /chosen`), and `/options` holds only `name` and `AAPL,phandle`;
- `strings` of that DeviceTree contains no `msr` or `compressed_buffer` text at all.

Boot-args could still be supplied at boot (NVRAM / iBoot command line), so this is the
shipped default, not an impossibility. But on a normal boot the gate is **0**.

### 9.3 What "0" means in the validator

27.0, entering the plane loop (`validator_270_asm.txt`):

```
0xfffffff009090fe4  adrp x8, 0xfffffff00b8e1000
0xfffffff009090fe8  add  x8, x8, #0xf88
0xfffffff009090fec  ldr  w8, [x8, #0x24]        ; g_fffffff00b8e1fac
0xfffffff009090ff0  cbz  w8, 0xfffffff009091480 ; 0 -> return success
```

If 0, the function returns success without walking planes: no type gate, no size/metadata/
stride/alignment check, and no extent check. The inverted `b.lo` is irrelevant - the extent is
simply unchecked. That is at least as permissive as the inverted check, so the OOB does not
require the inversion either way.

The OOB in that case is still the tiled DMA footprint of the programmed geometry:

- **DEST direction**: a WRITE into the destination plane, extent = `mbRows * stride * T`
  (27.0) bytes; overflow = `extent - planeSize` (and unbounded against the surface length).
- **SRC direction**: a READ from the source plane of the same extent; the bytes are consumed
  as input and written (scaled) to the destination. Overflow past the source plane and the
  source surface = `extent - (surfaceLength - planeOffset)`.

`mbRows = ceil((planeHeight + T - 1)/T)`, `stride` is the 32-bit plane pitch, `T` is 16 or 32,
all 64-bit multiplies - so the magnitude is the same GB-scale expression as the inverted-check
case. The type-3 requirement for the *tiled compressed* read is a property of the hardware
path, not of the validator; with the gate at 0 the validator does not even look at the type.

### 9.4 Did 27.3 change the gate?

No. The 27.3 initialiser is the same code (`zword` decompilation of `0xfffffff009155c08`):

```c
local_64.field_0 = 0;
bool v70 = sub_fffffff009205110("msr_compressed_buffer_validation", &local_64, 4) == 0;
g_fffffff00b979e8c = v70 ? 0 : local_64.field_0;
... log "[IOSA][Boot ] [%s]: %d (%#x) (%s)" with "default/preserve" / "boot-arg" ...
```

Same boot-arg name, same "absent -> 0" default, same global-single-writer shape
(`xrefs` on 27.3 returns one data_write at `0xfffffff0091561a4`).

The gate check in the 27.3 validator is still present:

```
0xfffffff009101dc8  adrp x8, 0xfffffff00b979000
0xfffffff009101dcc  add  x8, x8, #0xe68
0xfffffff009101dd0  ldr  w8, [x8, #0x24]        ; g_fffffff00b979e8c
0xfffffff009101dd4  cbz  w8, 0xfffffff00910216c ; 0 -> return success
```

The structural change is placement: the **new offset checks A/B run before this gate**
(`0xfffffff009101d74` / `0xfffffff009101db4` are at lower addresses than `0x101dc8`), while the
corrected `b.hi` check C (`0xfffffff00910205c`) is still after it. So with the gate at 0,
27.3 still validates only the address-format-5 / `+0x248`-bit0 sub-path, and C remains inert.

### 9.5 Grade

| Claim | Grade |
|---|---|
| Gate is `msr_compressed_buffer_validation`, a boot-arg with default 0 | **CONFIRMED** |
| Single writer at start; no client/runtime setter | **CONFIRMED** (xrefs, partial index) |
| 24A435 DeviceTree ships no `boot-args` / MSR property | **PROVEN** (extracted DeviceTree) |
| Gate value 0 skips the whole plane loop incl. type and extent checks | **PROVEN** |
| 27.3 kept the same gate and default | **CONFIRMED** |
| **GATE-OPEN** | **YES** - address `0xfffffff009090ff0` (27.0) / `0xfffffff009101dd4` (27.3), global `g_fffffff00b8e1fac` / `g_fffffff00b979e8c`; default value 0, boot-arg can set it |

Caveat: GATE-OPEN is a statement about the shipped default. On a device booted with
`msr_compressed_buffer_validation=1` the gate is closed and the extent analysis of §3 applies
instead. Either way the over-extent is not rejected pre-fix.
