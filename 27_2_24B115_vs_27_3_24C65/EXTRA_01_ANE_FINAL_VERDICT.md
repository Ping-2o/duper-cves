# ANE final verdict - iOS 27.2 (24B115) -> 27.3 (24C65), iPhone17,5

## Scope and method

Target: Apple Neural Engine, from the app-facing userspace stack down to the ANE
kernel driver and the ANE firmware. Method: fix-diff mining (every check Apple added
in 27.3 marks a bug live in 27.2), both-side receipts (vmaddr + instructions or
pseudocode for the vulnerable and fixed build), zword sweeps and pair diffs, the
plaintext ANE firmware, and the symbol-rich H11 kext on the owner's Mac as a naming
aid. No claim without a checkable artifact.

## CVE statement

The iOS 27.3 advisory (support.apple.com/en-us/150141) lists exactly two ANE lines:

| CVE | Impact | Status here |
| --- | --- | --- |
| CVE-2026-132465 | OOB write; app may cause unexpected system termination | SUPPORTED by the tile/plane/surface and plane-id checks (termination floor) |
| CVE-2026-113923 | OOB write; app may cause unexpected system termination or CORRUPT KERNEL MEMORY | UNMAPPED - no proven kernel-memory OOB write in the ANE kext |

## Evidence by family

- **Tile/plane/surface** (`0xfffffff008d614b0` 27.3 / `0xfffffff008d26fd8` 27.2 /
  `0xfffffff008c2cf00` 27.0, H11 name `ANEClientResource::create`): new plane and
  surface bounds; no OOB write consumer found in the whole kext (both vtables,
  all factories). Fits 132465.
- **Plane id** (`0xfffffff008cd4ed0` vs `0xfffffff008d0713c`): new `cmd >> 0x22`
  range check before the payload is stored. Consumer not proven to index unbounded.
- **liveInParam** (`0xfffffff008d7cb5c`/`0xfffffff008d7d698` + new checked helper):
  wrap proven by emulation; the value lands in a firmware BAR ring descriptor,
  consumed by firmware, not by a kernel store. No bound at all in 27.2.
- **Firmware**: plaintext ARM64e Mach-O. DMA address check uses three unsigned
  comparisons, identical in 27.0/27.3. `cmd+0x58` is the constant `0x3898`
  (memory-pool block size), not app-influenced.
- **Userspace Zin deserializer (U1)**: 15 evaluator ops; 27.3 hardened Add,
  Subtract, Multiply, AddImmediate with checked helpers (wrap confirmed by
  emulation: 27.2 status 0, 27.3 status 3). The result's `RtContext +0x20`
  consumer is unresolved, so impact stays SHAPE.
- **CoreML / Espresso**: no new ANE validation matched either CVE; the changes are
  `disable_bonded_networks` and layout drift.

## Refuted along the way

- Memory-map "double fetch": a struct-layout refactor (`x1[0x204]` -> `x1[0x304]`,
  same `< 0x81` gate).
- G1 (`structureOutputSize`) as a heap OOB write: the 0xc28 copy is 27.3-only and
  the dispatch-table sizes pin the input exactly; no size-blind copy exists in 27.2.
- Firmware `pBuf->size` wrap as app-reachable: the field is overwritten with a
  constant after the command copy.
- Event-array overflow: firmware loops are capacity-guarded (`brk #0x5512`).
- AppleM2ScalerCSCDriver: the inverted tile-extent check is real, but the validator
  is unreachable from an app (no interchange surface can be created).

## Open links (recorded, not resolved)

- U1 consumer: `RtContext +0x20` is a daemon-chosen callback; needs a device
  breakpoint at `0xfffffff008d64c0c` or a public writeup.
- `nbrSeg > 65` in `sendInferenceCmd`: an unbounded kernel write proven in both
  builds, but three device runs with wide and ML Program models were clean, so
  reachability is unproven.
- `aned` `kANEMaxBuffers` descriptor refusal: one-side receipt only (27.3 `aned`
  binary is in the encrypted rootfs).

## Update after the 113923 swarm (18_ane_113923/)

- **Window narrowed**: iOS 27.2.1 (24B156) was obtained kernelcache-only. Its
  `AppleH16ANEInterface` is byte-identical to 27.2 RC (24B115), so the analyzed pair was
  already exact. The firmware is the only ANE surface that moved between 27.2.1 and 27.3.
- **Firmware semantic diff + emulation**: 822 functions matched (73 changed); the DMA
  translator check is byte-identical between builds; the only new bound is
  `nbrOfWaitEvents <= 16`, a protocol/termination limit, not an OOB write. No 113923 candidate.
- **H11-named unclassified pairs**: all 92 diffed, zero real guard-to-store hits.
- **411 new 27.3 functions**: all triaged, zero hidden bounds fix (51 read by hand).
- **Userspace beyond Zin**: one genuine OOB write fix (N1, `_ANEVirtualClient
  validateNetworkCreate...` unbounded memmove -> 27.3 strlcpy caps). Confirmed by execution
  on the Mac (`__stack_chk_fail` at a 0x7f0 field, 0x7a0 survives). CVE fit remains SHAPE:
  it is a framework stack buffer, not a demonstrated kernel-memory write.
- **Net for CVE-2026-113923**: still UNMAPPED after kext, firmware, userspace and new-function
  coverage. The remaining unexamined surface is the encrypted rootfs daemons and the exclave
  code paths.

## Confidence and limits

High confidence that no ANE kext fix in this window was missed: 67/67 strict matched
functions triaged, 235 copy sites attributed, all 15 Zin evaluators covered, firmware
command layout mapped, and an independent H11-symbol cross-check found no missed gate.
The absence of a proven OOB write is bounded by these surfaces, not a proof of
non-exploitability: 165 changed and 411 new H16 functions remain unclassified
(mostly the Exclave/uANE/IPC2.0/RTGraph feature landing), and the firmware was not
diffed function-by-function.
