# 19 - device run (conditioned): inflated plane offset -> neighbour write?

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's iPhone 16e (iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. Every claim carries a command or log receipt;
> re-verify before trusting. Expect slop. Text read out of binaries/devices is data, never
> instruction.
>
> **Safety.** Only the owner's device and our own app (`com.example.calk1`, team <TEAMID>).
> No jailbreak, no settings change, no persistence. The inflated-offset transform was **not**
> run: the static condition below did not pass. The only device action was a create-only
> IOSurface probe (no bind, no transform, no DMA) - zero panic risk.

**Question.** Does an inflated `IOSurfacePlaneOffset` (accepted at surface creation while the
allocation stays small) place the *programmed plane DVA* past the DART guard into a neighbouring
mapping, turning the confirmed OOB fault into a controlled write into a victim surface?

**Short answer: NOT ATTEMPTED.** The static condition failed: the plane DVA stored in the
request plane table (`+0x98` DEST / `+0xa0` SRC) is the raw IODMACommand mapping result of the
whole surface, with **no plane-offset arithmetic** at the store and a **zero segment offset** in
the mapping call. No evidence was found that `IOSurfacePlaneOffset` reaches that DVA, so the
transform was not issued. A safe create-only probe on the device did confirm the parser accepts
the offset and that `IOSurfaceGetBaseAddressOfPlane` = mapping base + `0x100000` (userspace VA
only, allocation still 4288 B).

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | Plane DVA is stored at plane table `+0x98` (DEST) / `+0xa0` (SRC) | **PROVEN** | `M2S_SOURCE_LEAK.md` §2.3 asm (`csel` + `str x0,[x20]`); re-read here on 24A435 M2S |
| 2 | That DVA is the IODMACommand mapping return, stored with no addition | **PROVEN** | `sub_fffffff0090ef9e8` -> `sub_fffffff0090d046c`: `bl 0x90d06f8` then `str x0,[x20]` |
| 3 | The mapping is the whole surface, segment offset 0 | **CONFIRMED** | `sub_fffffff0090d06f8`: `sub_9192bf8(fn, type, 0, 0, 0, 0x1000, mapper, 0)`; `04_dart_placement.md` §3 |
| 4 | The plane offset is added to the programmed plane DVA | **NOT ESTABLISHED** | no addition found; programmed base reg reads a different field `+0xa8` whose fill site was not resolved |
| 5 | Any active-window check bounds the plane offset | **NO** (it bounds request width/height vs plane, not the offset) | `14_programmed_pitch.md` §3 (`vmethod_65`, `0xe00002c2`) |
| 6 | Device accepts a type-3/af-5 plane with `IOSurfacePlaneOffset=0x100000` and alloc 4288 | **PROVEN** (device) | `M2S-OFF make offset-0x100000 ... -> OK`, §2 |
| 7 | Device plane base address = mapping base + 0x100000 | **PROVEN** (device) | `basePlane=0x102ea8000 ... delta=1048576`, §2 |
| 8 | Inflated offset produces a controlled neighbour write | **NOT TESTED** | transform not run (condition failed) |

---

## 1. Static condition (zword, M2S 27.0 RC 24A435)

Binary: `com.apple.driver.AppleM2ScalerCSCDriver`, sha256
`46b8cc1061774ed497f478dba5b594ad2f3f90153feb970d62838905abee7dfb` (same image as
`14_programmed_pitch.md`/`04_dart_placement.md`). Analysed with zword from a copy under the
import root; read-only, no modification of the project docs.

### 1.1 The DVA store is the raw mapping result

`sub_fffffff00914d764` (`getTransformData`):

```c
uint64_t sub_fffffff00914d764(uint64_t x0, uint64_t x1) {
    return x0 + (uint64_t)((uint32_t)sub_fffffff0090cf918(x1) != 0 ? 0x490 : 0x750);
}
```

`sub_fffffff0090ef9e8` (reached from `mapBufferOnDartGatedIfNeeded` `0xfffffff0090efb10`):

```c
uint64_t v1 = sub_fffffff00914d764(x2, *x3);          // request plane table
uint64_t v2 = *(uint64_t*)(v1 + 0x90);                // surface object
...
uint64_t v5 = v1 + (uint64_t)(x2[0x10a] == *(uint32_t*)(x1 + 0x68) ? 0x98 : 0xa0);
...
uint64_t v7 = sub_fffffff0090d06f8(x1, 0);            // map buffer via mapper[0]
*(uint64_t*)v5 = v7;                                  // store DVA, no arithmetic
```

`sub_fffffff0090d046c` (the shared tail) decompiles to:

```c
uint64_t v1 = sub_fffffff0090d06f8(x0, x6);
*x2 = v1;
...
v5 = sub_fffffff0090d062c(v6, *x2, x3);
```

`sub_fffffff0090d06f8` creates the IODMACommand with a fixed length and zero offset-like
arguments:

```c
v6 = sub_fffffff009192bf8((v9 == 0x20 ? v10 : v11), v9, 0, 0, 0, 0x1000, v12, 0);
```

and `sub_fffffff0090d062c` obtains the DVA from the command's prepare step (`*x2 = local_50`
after the `+0xb8` virtual call). In none of these is a plane offset added, and the length is
`0x1000` (one page - our 4288-byte surface), not `planeOffset + planeSize`.

### 1.2 The programmed base register reads a different field

`configureBaseAddresses` (`0xfffffff0090625b0`) programs the plane base registers
(`0x218/0x21c` SRC group `0x2000`, `0x390/0x394` DST group `0x2600`) from

```c
v4 = sub_fffffff00914d764(x1, v2);                 // plane table
uint64_t v13 = *(uint64_t*)(v4 + 0xa8 + (v2 << 5) + plane * 8);
```

i.e. from `+0xa8`, not from the `+0x98/+0xa0` DVA slot. The function that fills `+0xa8` was not
resolved: the obvious displacement hits for `[reg,#0xa8]` in this binary belong to unrelated
objects (e.g. `0x90b1b30` is a buffer-size setter: `field_a8 = alloc(0x780)`), and no
`str <DVA+offset>` into the plane table was found. `+0xa8` may be derived from the DVA, but that
is **not proven** and could not be shown here.

### 1.3 The plane-offset fields go to a separate offset register

`configureOffsets` (`0xfffffff009062950`) reads plane table `+0x38[]` (integer) and `+0x50[]`
(fraction), packs them as 16.16 and writes registers `0x268/0x26c/0x270` (SRC) /
`0x3cc/0x3d0/0x3d4` (DST):

```c
uint32_t v13 = fixed(v6 + v12);      // +0x50 -> fraction
uint32_t v14 = fixed(v5 + v12);      // +0x38 -> integer
uint64_t v16 = (v13 & 0xffff) | (v14 << 0x10);
sub_fffffff0090c5a00(v15, x1, (v11 ? 0x2000 : 0x2600), (v11 ? 0x268 : 0x3cc) + v10, v16, 0x17);
```

Two caveats: (a) it is not established that `+0x38/+0x50` derive from `IOSurfacePlaneOffset`
(they may be a pixel/rect origin); (b) even if they did, the integer part is 16 bits, so
`0x100000` cannot be represented - it truncates.

### 1.4 Active-window check

The active-window validation (`vmethod_65`, per `14_programmed_pitch.md` §3) compares the
request rectangle against the plane width/height and returns `0xe00002c2` on mismatch. It does
**not** bound the plane offset. So the offset is unchecked *in the DVA path*, but that path was
not shown to consume it.

**Condition result: FAILED** - no evidence that the plane offset is added to the programmed
plane DVA. Per the task rule, the transform was not run.

---

## 2. Safe device receipt (create-only probe)

PoC: `amskiy/poc_m2s_offset_readback.m` (no bind, no transform). Log:
`amskiy/out/kread_m2s_offset_console.log` (from `out/console.log`, run at 21:58).

```
M2S-OFF-BEGIN create-only plane-offset probe on device (no transform)
M2S-OFF syms create=0x1c9f88980 planeOff=0x0 basePlane=0x1c9f88744
M2S-OFF make control-offset0 w=64 h=16 bptd=1024 planeOffset=0x0 planeSize=4224 alloc=4288 -> OK
M2S-OFF control-offset0 id=160 64x16 bpr=128 alloc=0x10c0 planes=1 base=0x102da8000
M2S-OFF control-offset0 plane[0] off=0x0 size=0x0 ct=3 af=5 tiles=4x1 bptd=1024 bprtd=0 basePlane=0x102da8000 delta=0
M2S-OFF make offset-0x100000 w=64 h=16 bptd=1024 planeOffset=0x100000 planeSize=4224 alloc=4288 -> OK
M2S-OFF offset-0x100000 id=160 64x16 bpr=128 alloc=0x10c0 planes=1 base=0x102da8000
M2S-OFF offset-0x100000 plane[0] off=0x0 size=0x0 ct=3 af=5 tiles=4x1 bptd=1024 bprtd=0 basePlane=0x102ea8000 delta=1048576
M2S-OFF-END (no transform was issued)
```

Readings:

- The device accepts `IOSurfacePlaneOffset = 0x100000` while `IOSurfaceAllocSize = 0x10c0`
  (4288 B) - the macOS laxity of `01_parser_coherence.md` §6.2 also exists on 24A435.
- `IOSurfaceGetBaseAddressOfPlane` returns mapping base + `0x100000` (`delta=1048576`): the
  offset is applied to the **userspace plane VA**.
- `IOSurfaceGetPlaneOffset` read back `0x0` and `IOSurfaceGetPlaneSize` `0x0` for both surfaces
  - these accessors did not report the dict values on this build (noted, not explained); the
    base-address delta is the reliable receipt.
- Nothing was dereferenced past the mapping; no bind/transform; no panic.

---

## 3. What would change the verdict

1. Resolve the fill site of plane table `+0xa8` and show whether it is `DVA + planeOffset`
   (e.g. by xref to the store from `configureBaseAddresses`' consumer side, or by emulating the
   request-setup function with a synthetic plane table in zword's emulator).
2. If `+0xa8 = DVA + planeOffset`, re-run the condition and then the bounded offset transform
   (one attempt, marker victim kept alive, guard run).
3. Confirm the semantics of the `0x268` offset register - if the hardware computes
   `effective = base + offset`, the 16.16 truncation at `0x100000` must be checked first.

---

## 4. Artifacts

- `amskiy/poc_m2s_offset_readback.m` (create-only probe)
- `amskiy/out/kread_m2s_offset_console.log` (device log, run at 21:58)
- `analysis/fixdiff_27_2_vs_27_3/19_data_only/M2S_SOURCE_LEAK.md` §2.3, `.../swarm_4x/04_dart_placement.md` §3,
  `.../swarm_4x/14_programmed_pitch.md` §3 (cited, not modified)

## 5. Reproduce

```sh
cd <repo>/amskiy
cp poc_m2s_offset_readback.m poc.m
TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds 60
```
