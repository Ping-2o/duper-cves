# M2S chain synthesis - what is proven, what is not (swarm 2 consolidation)

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> owner's devices and Apple's publicly-shipped firmware, aimed at coordinated disclosure.
> Consolidates `swarm_4x/01..08_*.md`; quotes their addresses and grades, adds no new binary
> claims. Re-verify before trusting.

**Question.** Can an app-controlled compressed IOSurface drive `AppleM2ScalerCSCDriver` into
an out-of-bounds DMA, and is that a full proven chain?

**Short answer.** Not yet a fully proven chain. Five links are PROVEN/CONFIRMED; two links
remain SHAPE (app-reachability of an inverting triple, and check-pass => real OOB DMA). The
mechanism is now sharply framed: the validator bounds one quantity, the register programming
uses a different one.

## Chain links

| # | Link | Status | Evidence |
|---|---|---|---|
| L0 | App creates an Interchange surface (compression type 3, address format 5) | **PROVEN on macOS**, CONFIRMED for the shared IOSurface parser family; iOS-device acceptance from an app still open | `01_parser_coherence.md`; native probe `m2s_probe`: `&BGA`/`&8v0`/`&xv0` -> compType 3, addrFmt 5 |
| L1 | M2Scaler pre-check admits af-5 + type-3 | **CONFIRMED** on modern SoC; exact iPhone17,5 table entry SHAPE | `02_precheck_interchange.md`: interchange object = static per-SOC table entry (`0xfffffff0075b86f8`, stride 0x298, 47 entries) |
| L2 | The 27.0/27.2 extent check is inverted and 27.3 corrects it | **PROVEN** | `M2S_FIX_SEMANTICS.md`: `b.lo` 27.0/27.2 vs `b.hi` 27.3 |
| L3 | `P` = plane height; stride = request block `D+0x18`; `B >= 0x100` | **PROVEN** | `05_request_block_writer.md`: `half+0x18 = D+0x18`; `03_validator_arith.md` corrected |
| L4 | An inverting triple `extent > planeSize` is app-reachable | **SHAPE - NOT PROVEN** | requires `stride > pitch` (~11x for 1080p 10-bit); writer of `D+0x18` not located; plane dict pins `bprTD = tilesX*bptd`; CommApi not a direct alias |
| L5 | An accepted over-extent becomes an OOB DMA footprint | **SHAPE - NOT PROVEN** | `06_hw_footprint.md`: programmed register payload uses plane table `+0x10/+0x28/+0x2c/+0x8c`, never `+0x18`; geometry written before the check; `0x9193408` target identity unproven |
| L6 | DART placement is groomable to a chosen neighbour | **CONFIRMED in principle** (first-fit, guard page, deterministic order); target class limited | `08_dart_chain.md`: surface planes -> mapper 0, RegStream -> mapper 1; >=1-page unmapped guard; fault semantics needs a device run |

## The mechanism we have

1. Apple's own 27.3 strings call the validated quantity a **tiled write extent** and compare
   it to the **plane tile-data size** - i.e. Apple's model is "the hardware writes exactly
   this extent into this plane".
2. Statically, the validator computes `rows(planeHeight) * stride(D+0x18)` while the driver
   programs the scaler from a different set of plane-table fields (`+0x10`, `+0x28`, `+0x2c`,
   `+0x8c`) plus the DVA. The two input sets are PROVEN disjoint.
3. Therefore the validator is not a guard for the programmed footprint, and the 27.3 fix
   bounds a quantity that is not demonstrably the DMA length. That is the interesting
   security observation of this campaign.

## What is NOT proven

- **No app-reachable inverting triple** (`stride > pitch`).
- **No proof that check-pass = OOB** (hardware walk from the programmed fields).
- **No type-3 acceptance receipt from the iOS device** (only macOS + parser statics).
- **No DART adjacency receipt** (guard size, fault continuation, cfg values are runtime).

## Closing experiments (ordered)

| # | Experiment | Closes | Where |
|---|---|---|---|
| E1 | Live capture of block `D` during a transform, or a write-watch on `X+0x18` | L4 (stride origin, steerability) | device, debug kernel |
| E2 | Resolve the real target/patch of slot `0x80b0670`, or read back `0x31b200ec`/`0x31b400ec` | L5 (hardware footprint) | static + device |
| E3 | CoreVideo-created type-3 surface pair through sel-1 (distinct src/dst), watch `0xe00002c2/c7/d1` | L0/L1 on device | device |
| E4 | Marker-filled victim surface + self-oracle DEST-before-SRC run | L6 (adjacency, guard, fault semantics) | device |

## Update after swarm 3 (device + macOS symbols)

- **L0/L1 now PROVEN on device** (iPhone 16e, 27.0 RC): CoreVideo `'&BGA'` yields `ct=3 af=5`
  with the same plane dict as macOS, and a distinct type-3 pair through
  `IOSurfaceAcceleratorTransferSurface` returns `kIOReturnSuccess` (`09_device_run.md`).
- **`D+0x18` = `ActualStride`**, the plane stride, copied by
  `IosaFirmwareControlMSR29Rtk::generateTileDescriptor` into
  `M2ScalerCSCRequest::getTransformData()+0x18` and loaded by the validator; names come from
  the macOS kext's 18 388 symbols (`10_macos_compare.md`). The exact store inside `D` stays SHAPE.
- **Inversion condition corrected**: `rows = ceil(P/MB)` with MB from `obj+0x98` (not `B`);
  27.3 inverts iff `stride/pitch > MB/t`. On a 32x32-tile plane with MB=16 natural pitch
  inverts for H >= 17. The earlier ~11x figure (`05 §8`) is refuted (`12_model_verify.md`).
- **The register "HAL write" helper `0x9193408` is a `kernel_debug` import thunk**: the
  `0x31b...` calls are kdebug tracepoints, not MMIO. The real programming path is open again
  (`10` vs `06`).
- **The validator's second loop sits behind `msr_compressed_buffer_validation` (default 0)**;
  on the shipped device the reject oracle never fires (7 accepted / 3 rejected cells,
  `09_device_run.md`).
- The macOS 265.0.0 validator is still pre-fix (`b.lo`, no A/B loop).

**Open inter-report conflicts to arbitrate with receipts**: `10` vs `11` (route of `D+0x18`),
`09` E4 bound vs `10` ActualStride, `06` vs `10` (register helper semantics).

## Final state after the device pitch run (`15_device_pitch_run.md`)

- **OOB WRITE CONFIRMED on device**: an inflated destination `IOSurfacePlaneBytesPerRow`
  (64 KiB and 1 MiB, allocation unchanged at 0x10c0) is accepted, the transform returns
  `kIOReturnSuccess`, and the hardware DMA-writes past the plane's DART mapping: two panics,
  `dart-scaler ... PTE invalid exception on write` (DVAs `0x10000020000`, `0x10000628000`,
  vm-base `0x10000000000`), followed by watchdog reboots.
- The marker-filled victim was **unchanged in every cell**: the invalid PTE aborts the DMA at
  the first unmapped guard page. The primitive is therefore a **fatal fault (reliable kernel
  panic / DoS), not a silent neighbour write**.
- The hardware walker does use the programmed pitch (the fault address tracks it), so L5 is
  closed for "footprint = pitch x rows".
- To escalate past DoS one needs mapped memory inside the spill range beyond the guard: e.g.
  an unbounded plane offset that jumps into a neighbour's mapping (the parser accepted
  `IOSurfacePlaneOffset = 0x100000` with alloc 4288, `01_parser_coherence.md`), or a DART
  instance without a guard page. **Open.**

## Honest bottom line

The campaign has a **proven OOB-capable mechanism up to the validator** (inverted bound on
a real compressed plane, now with macOS symbol names) and a **proven DART grooming
substrate**, but the links that turn it into a memory-safety primitive - app-reachable
over-extent and hardware footprint - are still SHAPE. A "full proven chain" needs E1 and E2
first; E3/E4 then confirm the device side. E3 is now done on device; E1 could not capture
`D` (no kread primitive, and the validator loop is gated off on the public path).
