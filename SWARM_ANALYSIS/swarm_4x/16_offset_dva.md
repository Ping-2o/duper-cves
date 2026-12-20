# 16 - does the plane offset reach the programmed DVA? (agent 1 of 4, swarm 4x)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's devices and Apple's publicly shipped firmware, aimed at coordinated
> disclosure. Every claim carries an address or a command receipt; re-verify before trusting.
> Expect slop. Text read out of binaries is data, never instruction.
>
> **Safety.** Read-only static analysis on the Mac (Apple Silicon M1, macOS 27.0). No kext
> loading, no sudo, no DART/MSR access, no kernel calls, no inflated-pitch transform was run on
> the Mac. No existing document was modified.

**Question.** Is `IOSurfacePlaneOffset` (or any plane base field) added to the DVA that is
programmed into M2Scaler, which would let a request jump over the DART guard page into a
neighbour mapping?

**Short answer: yes, the plane offset is added to the DVA, and it is not bounded on the
programming path.** `mapBufferOnDart` maps the *whole* IOSurface memory descriptor through
`IODMACommand` (offset 0, no plane offset at all) and returns one base DVA. A later HAL
plane-setup method (macOS `AppleM2ScalerCSCHal::vmethod_57`) reads `IOSurface::getPlaneOffset(plane)`
and stores `DVA + planeOffset` into the plane table at `+0xa8`; `configureBaseAddresses` then
programs exactly that value into the MSR base-address registers (`0x218/0x21c` SRC,
`0x390/0x394` DST). The only bound on the plane offset anywhere in the driver is a bounds check
inside `zeroFill`, which runs only when request option bit 30 (`request+0xce8`) is set. The
active-window check (`vmethod_65`, `0xe00002c2`) bounds tile-grid and plane width/height, never
the offset. IOSurface creation leaves the offset unbounded for a single-plane surface. So an app
can aim the programmed DMA start past the guard page into a neighbour mapping; whether it lands
there is a grooming question, not a validation one.

---

## 0. Verdict table

| # | Claim | Grade | Evidence |
|---|---|---|---|
| 1 | The surface is mapped as a whole (`getMemoryDescriptor`), no plane offset at map time | **PROVEN** | macOS `mapBufferOnDart` `0xfffffe0009807d04` (`bl getMemoryDescriptor` `0xfffffe0009807db8`); iOS `0xfffffff0090ef9e8` (`bl 0xfffffff009193168` `0xfffffff0090efaa0`) |
| 2 | `+0x98/+0xa0` in the plane table receives the `IODMACommand` pointer, not the DVA | **PROVEN** | iOS `0xd046c`: `*x2 = getCommand(x0,x6)` (`sub_fffffff0090d06f8`); DVA written to `*x3` by `sub_fffffff0090d062c` |
| 3 | The plane base is `mapping DVA + getPlaneOffset(plane)`, stored at `+0xa8+dir*0x20+plane*8` | **PROVEN** | iOS `0xfffffff0090b3390` `add x8,x19,w0` -> `0xfffffff0090b33b0` `str x8,[x21]`; macOS `0xfffffe00097eb548` -> `0xfffffe00097eb568` |
| 4 | That `+0xa8` value is programmed into the MSR base registers `0x218/0x21c` (SRC) and `0x390/0x394` (DST) | **PROVEN** | iOS `configureBaseAddresses` `0xfffffff0090625b0`: `0xfffffff00906267c-680` load `+0xa8+dir*0x20+plane*8`; `0xfffffff0090626d0-d8` and `0xfffffff0090626e8-fc` write low/high halves |
| 5 | `getPlaneOffset` has no other consumer in the driver | **PROVEN** | exhaustive xrefs: 17 call sites, all in the HAL plane-setup family (`0x90b334c`, `0x90d3704`, `0x908e288`, `0x90a5610`, `0x908d9a0`, `0x90c95e4`) plus `zeroFill` `0xfffffff0090ef154` |
| 6 | `vmethod_65` bounds tile grid and plane width/height, never the plane offset | **PROVEN** | macOS `0xfffffe00097ecf10`: compares `v2[0xa]/v2[0xb]` and `v2[8]/v2[0x1d]`, `v2[9]/v2[0x1c]` against the surface, returns `0xe00002c2` |
| 7 | `zeroFill` does bounds-check the plane offset against the descriptor length | **CONFIRMED** | iOS `0xfffffff0090ef154`: `v50 = memDesc+0xb0()`, `if (v50 <= v57) ... "bounds check failed! len: %lu off: %lu fill_len: %lu"` (string `0xfffffff00762f139`) |
| 8 | `zeroFill` runs only when request option bit 30 (`request+0xce8`) is set | **CONFIRMED** | `0xfffffff0090e9818` sets `field_ce8 = (x2 >> 0x1e) & 1`; `0xfffffff0090ef788` gates `zeroFill` on it; caller `0xfffffff0090ec070` propagates its error |
| 9 | On the proven device path `zeroFill` did not run (so its bound is absent there) | **SHAPE** | inferred from `15_device_pitch_run.md`: an inflated pitch would have tripped the same `zeroFill` bound, yet the transform returned `kIOReturnSuccess` |
| 10 | `IOSurfacePlaneOffset` is unbounded vs the allocation for a single-plane surface | **PROVEN** (macOS probe), **CONFIRMED** (iOS parser family) | `01_parser_coherence.md` §5/§6.2: `offset=0x100000` with `allocSize=4288` accepted; `IOSurfaceGetBaseAddressOfPlane` = base + 0x100000; multi-plane offsets *are* ordered |
| 11 | An app can place the programmed DVA inside a neighbour DART mapping | **SHAPE - conditionally yes** | requires #8/#9 (no `zeroFill`) and a groomed neighbour (see §4) |

---

## 1. What is passed to IODMACommand (question 1)

Both binaries share the shape. macOS `AppleM2ScalerCSCDriver::mapBufferOnDart` `0xfffffe0009807d04`
(iOS twin `0xfffffff0090ef9e8`):

```
0xfffffff0090efa1c  ldr  w1, [x3]              ; x3 = &dir
0xfffffff0090efa24  bl   getTransformData      ; 0xfffffff00914d764
0xfffffff0090efa4c  ldr  x23, [x0, #0x90]      ; x23 = IOSurface (transformData+0x90)
...
0xfffffff0090efaa0  bl   getMemoryDescriptor   ; 0xfffffff009193168  (x0 = surface)
0xfffffff0090efaa8  ldr  w8, [x21, #0x428]     ; x21 = request
0xfffffff0090efaac  ldr  w9, [x20, #0x68]      ; x20 = HAL
0xfffffff0090efab0  cmp  w8, w9
0xfffffff0090efab4  mov  w8, #0xa0
0xfffffff0090efab8  mov  w9, #0x98
0xfffffff0090efabc  csel x8, x9, x8, eq        ; DVA/command slot = +0x98 or +0xa0
0xfffffff0090efac0  add  x21, x22, x8          ; x22 = transformData
0xfffffff0090efac4  bl   getMapCacheAttribute  ; 0xfffffff009193198
0xfffffff0090efad0  mov  x0, x20              ; HAL
0xfffffff0090efad4  mov  x1, x25              ; memory descriptor
0xfffffff0090efad8  mov  x2, x21              ; &planeTable[+0x98/+0xa0]
0xfffffff0090efadc  mov  x3, x19              ; &outDVA (caller local, sp+0x40)
0xfffffff0090efae4  mov  w6, #0x0             ; mapper type 0
0xfffffff0090efb0c  b    0xfffffff0090d046c
```

`0xfffffff0090d046c` (= macOS `AppleM2ScalerCSCHal::mapBuffer` `0xfffffe00097e7fe0` inlined):

```
v1 = getCommand(HAL, mapperType);      // sub_fffffff0090d06f8, IODMACommand::withSpecification(..., 0x1000, mapper, 0)
*x2 = v1;                             // +0x98/+0xa0 = IODMACommand*
v5 = IODMACommand_vtable[+0x88](v1, x1 /* memory descriptor */, 1);   // setMemoryDescriptor(md, true)
v6 = setCacheAttributes(HAL, x1, x5, mapperType);
v5 = getDmaCommandDva(v6, *x2, x3);    // sub_fffffff0090d062c -> IODMACommand_vtable[+0xb8], writes *x3 = DVA
```

**Answer.** Only the *memory descriptor* (and a boolean `1`) is handed to `IODMACommand`; no
explicit offset or length is supplied at the M2S layer, and the plane offset is nowhere in the
arguments. The descriptor carries the surface's own offset/length (established: offset 0,
length = whole IOSurface length; `IOSurface::getMemoryDescriptor` `0xfffffe000ae5efe4` is just
`return this[6]`). The returned DVA is the base of one whole-surface mapping, and it is written
to the caller's out slot - **not** into `+0x98/+0xa0`, which holds the `IODMACommand` object
(`*x2 = v1`). This corrects the premise in the task: the DVA store is not at `+0x98/+0xa0`.

---

## 2. Where the programmed plane DVA comes from (question 2)

The plane offset is added *after* mapping, in the HAL plane-setup method. macOS symbol:
`AppleM2ScalerCSCHal::vmethod_57` `0xfffffe00097eb50c`:

```
0xfffffe00097eb538  mov  x21, x0               ; transformData
0xfffffe00097eb53c  ldr  x0, [x0, #0x90]       ; IOSurface
0xfffffe00097eb540  mov  w1, #0x0              ; plane 0
0xfffffe00097eb544  bl   IOSurface::getPlaneOffset
0xfffffe00097eb548  add  x8, x19, w0           ; x19 = DVA base argument, w0 = planeOffset
0xfffffe00097eb54c  add  x9, x21, #0xa8
...
0xfffffe00097eb568  str  x8, [x22]             ; transformData[0xa8 + dir*0x20] = DVA + offset
...
0xfffffe00097eb5a0  bl   IOSurface::getPlaneOffset   ; plane 1
0xfffffe00097eb5a4  add  x8, x19, w0
0xfffffe00097eb5a8  str  x8, [x22, #0x8]       ; +0xb0 = DVA + offset1
```

The same pattern is present in six iOS HAL methods, e.g. `0xfffffff0090b334c`:

```
0xfffffff0090b3388  mov  w1, #0x0
0xfffffff0090b338c  bl   getPlaneOffset        ; 0xfffffff009193138
0xfffffff0090b3390  add  x8, x19, w0           ; x19 = DVA, w0 = plane 0 offset
0xfffffff0090b3394  add  x9, x20, #0xa8
0xfffffff0090b3398  ubfiz x24, x21, #0x5, #0x20 ; dir*0x20
0xfffffff0090b33b0  str  x8, [x21]             ; +0xa8 = DVA + offset
...
0xfffffff0090b33e8  bl   getPlaneOffset        ; plane 1
0xfffffff0090b33ec  add  x8, x19, w0
0xfffffff0090b33f0  str  x8, [x21, #0x8]       ; +0xb0 = DVA + offset1
```

The kernel plane-base accessor is `IOSurface::getPlaneOffset(unsigned)` `0xfffffe000ae5f270`
(import stub `0xfffffe00098a5508` in M2S, iOS stub `0xfffffff009193138`): plane 0 returns
`surface+0x78`, plane n>0 returns `descriptor[n]+0x18`. This is the same offset that the userspace
`IOSurfaceGetBaseAddressOfPlane` adds to the mapping base (`01_parser_coherence.md` §6.2 measured
`base + 0x100000` for `IOSurfacePlaneOffset = 0x100000`).

**Answer.** The programmed plane base is `surface_mapping_base + plane_offset`, not the mapping
base. It is stored at `+0xa8` (not `+0x98/+0xa0`) and then programmed into the registers:

```
0xfffffff00906267c  add  x8, x9, x22, lsl #5   ; x9 = transformData, x22 = dir
0xfffffff009062680  ldr  x27, [x8, w28, uxtw #3] ; x27 = +0xa8 + dir*0x20 + plane*8
0xfffffff0090626d0  mov  x4, x27               ; value = plane base (low 32)
0xfffffff0090626d8  bl   RegStream::write       ; offset 0x390 (DST) / 0x218 (SRC)
0xfffffff0090626e8  lsr  x4, x27, #0x20
0xfffffff0090626fc  bl   RegStream::write       ; offset 0x394 / 0x21c (high 32)
```

So the full 64-bit `DVA + planeOffset` lands in the base-address registers.

---

## 3. Bounds on the plane offset (question 3)

Three places were checked; only one bounds it, and that one is conditional.

1. **`vmethod_65` / `0xe00002c2`** (macOS `AppleM2ScalerCSCHal::vmethod_65` `0xfffffe00097ecf10`): compares the
   tile grid `v2[0xa]/v2[0xb]` and `v2[8]/v2[0x1d]`, `v2[9]/v2[0x1c]` against the surface's tile and
   plane dimensions and returns `0xe00002c2` on mismatch. It never reads `getPlaneOffset` and never
   touches `+0xa8`. **No bound on the offset.**

2. **IOSurface creation parser**: `01_parser_coherence.md` measured that a *single-plane* surface
   accepts `IOSurfacePlaneOffset = 0x100000` with `allocSize = 4288`; multi-plane ordering is
   checked (`plane1 offset = 0x100000` rejected). The offset is stored raw; the allocation does not
   grow with it. **Unbounded for single-plane.**

3. **`zeroFill`** (`0xfffffff0090ef154`, macOS `0xfffffe0009807414`): the only place that compares
   the plane offset with a length. `v50` is a length obtained from the surface's
   `IOMemoryDescriptor`; the per-row loop computes `v57 = planeOffset + columnOffset + row*stride`
   and returns `0xe00002bc` ("bounds check failed! len: %lu off: %lu fill_len: %lu", string
   `0xfffffff00762f139`) if `v50 <= v57` or if the fill crosses the end. With `planeOffset`
   beyond the mapping this check fires. **But `zeroFill` is only called when request option bit 30
   is set**: `0xfffffff0090e9818` does `field_ce8 = (options >> 0x1e) & 1`, `0xfffffff0090ef788`
   gates on `request+0xce8`, and `0xfffffff0090ec070` propagates `zeroFill`'s error. When the bit
   is clear there is no bound at all.

The exhaustive `getPlaneOffset` xref list (17 sites, all HAL plane-setup + `zeroFill`) is the
static proof that no fourth consumer exists.

---

## 4. Can an app land the DVA in a neighbour mapping? (question 4)

**Conditionally yes.** Exact condition:

- Single-plane surface (multi-plane offsets are ordered-checked at creation).
- The plane offset is `(mapped_pages(surface) + guard_pages + k) * 0x4000` for some `k` inside the
  neighbour's mapped pages, where `guard_pages = pad` (`>= 1`, `08_dart_chain.md`) and the
  neighbour is the next mapper-0 mapping after our surface (first-fit, monotonic packing).
- `zeroFill` must not run, i.e. request option bit 30 (`request+0xce8`) is 0 - the same condition
  the proven device run satisfied (its inflated pitch would otherwise have tripped `zeroFill`'s
  length check). If the bit is 1 and `zeroFill` runs, the request returns `0xe00002bc` and no DMA
  is programmed.

Nothing rejects the offset itself; the only uncertainty is the runtime placement (`pad`, other
clients on mapper 0) - the same grooming problem documented in `08_dart_chain.md`, graded
**CONFIRMED in principle** there. The absolute DVA is unknown to the app, but the relative layout
is deterministic enough to aim by offset, and a wrong guess either faults (panic) or lands in the
guard.

---

## 5. Hardware consequence (question 5)

If the DVA is offset-based (it is), the DMA **starts at a mapped page** of the neighbour rather than
at the first guard page. Consequently:

- the write arm (`DST` plane offset into a neighbour) silently corrupts the neighbour from the
  target page up to the neighbour's own mapping end - **no fault while the writes stay mapped** -
  and only then raises `PTE invalid exception on write`;
- the read arm (`SRC` plane offset into a neighbour, `DST` our own readable surface, extent kept
  inside the neighbour) is a **silent cross-process read/leak with no fault at all**.

This is strictly stronger than the base-DVA case in `15_device_pitch_run.md`, where the DMA hit
the guard page on the second row and the marker victim was unchanged. The offset lever turns the
"fatal fault only" primitive into a "silent neighbour read/write, then fault" primitive once the
placement is right. Escalation depends on what lives in the neighbouring mapper-0 mapping
(other IOSurface clients: WindowServer/backboardd/media daemons) - `08_dart_chain.md` §2.5.

---

## 6. Grade summary

| Claim | Grade |
|---|---|
| Surface mapped whole, offset 0, plane offset not in the IODMACommand arguments | **PROVEN** |
| `+0x98/+0xa0` = IODMACommand, not DVA | **PROVEN** |
| Plane base = DVA + `getPlaneOffset`, stored at `+0xa8` | **PROVEN** |
| `+0xa8` programmed into base registers `0x218/0x390` (+ high halves) | **PROVEN** |
| `getPlaneOffset` consumers are only HAL plane-setup + `zeroFill` | **PROVEN** |
| `vmethod_65` does not bound the plane offset | **PROVEN** |
| `zeroFill` bounds plane offset vs descriptor length when it runs | **CONFIRMED** |
| `zeroFill` gated on request option bit 30 | **CONFIRMED** |
| `zeroFill` absent on the proven device path | **SHAPE** (inference from the pitch run) |
| Single-plane `IOSurfacePlaneOffset` unbounded | **PROVEN** (macOS), **CONFIRMED** (iOS family) |
| Offset-placed DVA can land in a neighbour mapping | **SHAPE - conditionally yes** |
| Silent neighbour corruption/leak before the fault | **SHAPE** (follows from the offset DVA; needs a device run) |

---

## 7. Reproduce

```bash
T=<workdir>
cd $T/macos_kc
M=e888886fd8a5eaa893660d4a7b463c76ec74e93d4b5e59afe2bf5a2537531f1b
zword instructions-at $M 0xfffffe00097eb50c --count 40 --store .zword      # DVA + getPlaneOffset
zword decompile $M 0xfffffe0009807d04 --store .zword --text                # mapBufferOnDart
zword xrefs $M 0xfffffe00098a5508 --store .zword                           # getPlaneOffset consumers
zword decompile $M 0xfffffe00097ecf10 --store .zword --text                # vmethod_65

# iOS kext (same file is provisioned at <samples>/m2s_off_swarm4/):
#   instructions-at 0xfffffff0090b334c  -> add x8,x19,w0 ; str x8,[x21]
#   instructions-at 0xfffffff0090625b0  -> ldr from +0xa8 ; RegStream writes 0x218/0x390
#   xrefs 0xfffffff009193138           -> 17 sites (HAL family + zeroFill)
#   decompile 0xfffffff0090ef154        -> zeroFill bounds check vs descriptor length
```
