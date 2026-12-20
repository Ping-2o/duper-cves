# SWARM_ANALYSIS - index

Agent-swarm analyses over the iPhone17,5 line (27.0 RC 24A435 / 27.2 RC 24B115 / 27.3 24C65),
December 2026. Every document is AI-generated research with its own grade table
(PROVEN / CONFIRMED / SHAPE / REFUTED) and instruction-level or device receipts.

## Top level (this folder)

- `DATA_ONLY_SUMMARY.md`, `DATA_ONLY_STATE.md`, `DATA_FLOW_GAPS.md`, `OBJECT_GRAPH_REUSE.md`,
  `WRITE1_ESCALATION.md`, `CFDATA_TYPE_CONFUSION.md`, `G1_IMPACT.md` - the data-only attack
  survey over the RPU/M2Scaler path.
- `M2S_FIX_SEMANTICS.md`, `M2S_OOB_PRIMITIVE.md`, `M2S_SOURCE_LEAK.md`, `M2S_DART_GROOM.md`,
  `M2S_27_4_DELTA.md` - the M2Scaler extent validator, the OOB primitive, the source-side
  leak, DART grooming and the 27.4 delta.
- `CA_INTERCHANGE_SURFACES.md`, `CAIMAGEQUEUE_HDR.md`, `HDR_TO_M2S_PATH.md`,
  `INPROC_HDR.md`, `LAYER_PRESENTATION.md`, `TONEMAP_DISPLAY_CONDITIONS.md` - the
  QuartzCore/CoreAnimation HDR route into M2Scaler.
- `CACHE_SLIDE.md`, `INTERNAL_BUILD_FLAG.md`, `PENDING_DEVICE_RUNS.md`,
  `ALL_LIB_UNSIGNED_CALLS.md` - supporting analyses.

## swarm_4x/ (numbered)

| Range | Theme |
|---|---|
| 00-08 | M2Scaler core: parser, pre-check, validator arithmetic, DART placement, request block, hardware footprint, MMIO arbitration, programmed pitch |
| 09-16 | Device runs and arbitration: device pitch run, macOS symbol comparison, `D+0x18` writer, model verification |
| 17-25 | Guard integrity, offset probe, device offset runs, IOVA puzzle, row walker, new paths, panic-free jump |
| 26-34 | Cross-process, SRC leak, kernel targets, write content, device oracle runs, 27.0-vs-27.3 and 27.3-vs-27.4 diff reviews |
| 35-41 | 27.0-vs-27.2 diff, recon gaps, foreign placement, tile-header redirect, kernel-pointer seed, impact harvest, Stage-0 cross-process attempt |
| 42-49 | IOSurfaceAccelerator: diff, userspace audit, kernel-side audit, Mac harness probes, foreign placement plan, privileged surfaces, write-to-influence, kernel leftovers |
| 50-56 | SPTM UAT/GMMU race: emulation fidelity, app reachability, hardware semantics, groom + post-R/W, device witness, stale-vs-deferred discrimination, breakthrough hunt |
| 57-68 | AppleAVE2: 27.3 CVE map, public PoC reconciliation, Logging and SMB CVE passes, 145426 deep reversal and breakthrough, CBP0 provenance / submission path / encode unblock / emulation |
| 69-73 | M2Scaler + AVE composition: DART sharing, UCInfo identity, AVE input path, composition design, reference-frame bridge |
| 74-81 | UCInfo protection: cross-process IOSurface oracle, plugin process placement, creation emulation, race/ID, in-process route, aliasing, size writers, RC-from-reference-frames |

## The bottom line

The mechanisms are proven at the grades stated in each file. **There is no entry**: no
app-reachable path to the kernel primitives was established. See the README section for the
per-primitive statement.
