# 50_sptm_emulation_fidelity.md — how much of the "SPTM race → arbitrary physical R/W, panic-free" proof is emulation assumption?

> AI-generated security research (same notice as AGENTS.md). Static/emulation-only, on this Mac; no
> device, no kernel calls. Every claim below cites an address, a command, or a reproduced output.
> Grades: **PROVEN** (formal/instruction-level with full context), **CONFIRMED** (reproduced
> observation), **SHAPE** (mechanism plausible, dependencies assumed), **REFUTED** (does not hold
> as stated).
>
> Inputs (read-only): `analysis/sptm_ppl_bypass_static_proof.md`, `analysis/sptm_uat_gmmu_race.md`,
> `analysis/uat_reachability_t8140.md`, `docs/CURRENT_STAGE.md` stage-4 row,
> `scripts/ds_sptm_{verify,xref,twin_pair,window_divergence,machomap,fullfn_emu}.py`.
> Local binaries: **present** at `$T/sptm_hw/{a435,b115}.macho` (a435 = SPTM-820.0.22, 1,196,064 B;
> b115 = 1,212,448 B; `$T` = `<workdir>`).
> The <firmware-drive> drive was not needed and is not mounted.

## 0. Verdict in one paragraph

The emulation is honest about being a *logic* model, but the logic it validates is narrower than
the doc's "PROVEN WITHOUT DEVICE" wording suggests. The real SPTM window does execute in unicorn
and does reach the TLBI with the documented operands (**CONFIRMED**). Everything after the TLBI
is a hand-written Python model whose central parameter — whether the GMMU's invalidation
completes inside or outside SPTM's TLBI+DSB completion domain — is **asserted by a string in the
constructor, not simulated**. Flip that parameter and the "stale translation survives" result
disappears (matrix M1–M4 below). The phase-3 "surgical PPL write" is, in the baseline script,
three tautologies (landing offset, target modification, canary intact) over a Python dict. Overall
grade for the chain as emulated: **SHAPE**. The only **CONFIRMED** parts are the executed
instructions and the static barrier/TLBI structure.

## 1. Re-run receipt (baseline reproduced)

Environment built in `$T` (nothing installed into the repo): `python3 -m venv $T/sptm_emu_venv &&
$T/sptm_emu_venv/bin/pip install unicorn capstone` → **unicorn 2.1.4, capstone 5.0.7** (same
unicorn as the doc). `ds_sptm_window_divergence.py` copied to `$T/sptm_run/wd.py` with
`machomap.py` next to it, run as
`$T/sptm_emu_venv/bin/python wd.py $T/sptm_hw/a435.macho`.

Output is byte-for-byte the §6a transcript of `sptm_ppl_bypass_static_proof.md`: 21 real
instructions, schedule A "consistent", schedule B "*** SPTM-GUARANTEE VIOLATION ***" + the phase-3
block + `monitor.clean = True`. So the doc's transcript is reproducible from the saved binary.

## 2. Emulator anatomy: what is modelled, assumed, stubbed

`ds_sptm_window_divergence.py` on `$T/sptm_hw/a435.macho`:

| element | implementation | status |
|---|---|---|
| SPTM instructions | unicorn ARM64 for 20 insns `0x270abb94..0x270abc10` | **real** |
| SPTM memory | 3 flat pages (`TABLE`, `PERCPU`, stack), hand-set registers | **assumed** |
| `dsb`/`dmb`/`isb` | intercepted, `pc += 4`, logged "model: no-op vs GMMU engine" | **stubbed** |
| the TLBI itself | unicorn faults on the Apple-impl encoding; the fault is declared "the issue boundary" | **modeled at the boundary** |
| GMMU / GPU peer | a Python dict `{ipa_page: pa}`; `invalidate_async()` pops the key on schedule A and does *nothing* on schedule B | **asserted, not simulated** |
| GMMU timing / queue / completion protocol | none | **absent** |
| page-table walk | none (a TLB hit is assumed to skip it; a miss is just recorded as an abort) | **modeled as a branch** |
| SAPT / stage-2 permissions on the device access | none | **absent** |
| PPL / SPTM violation detection | lists that no code path ever appends to | **vacuous** |
| panic monitor | counts `brk` in the real window (none on the executed path) + the empty lists | **vacuous beyond `brk`** |
| phase-3 PPL page | `dict {0x10: canary, 0x40: target}`; the "DMA" writes `target_after` into the dict | **hand-written** |

`ds_sptm_fullfn_emu.py` is the other emulator. On the real binary it does **not** work end-to-end:
with the default 6000 steps and with 200,000 steps it never finishes, intercepts **0** TLBI and
**0** barriers, and spends ~3971 of every 4000 steps at `0x270bcad4` (a `ccmp; b.ne` spin in the
UAT-lock path at `0x270bcac0..0x270bcad8`). The synthetic zeroed memory sends the function down a
lock-spin/error path, so the "full-function" harness never reaches the window it is supposed to
exercise. Its barrier/`mrs`/`msr`/CAS handling is also a stub layer (`skipped` dict; unknown
sysregs return the instruction counter).

## 3. What the real window actually does (disassembly receipts)

From `$T/sptm_hw/a435_exec.txt` (linear disassembly of `__TEXT_EXEC.__text`):

```
0x270abb54  ldr  x9,[x8,#0x78]
0x270abb58  add  x9,x9,w20,uxtw #4        ; x9 = [x21+0x78] + count*16  (16-byte per-VMID entry)
0x270abb94  str  x10,[x9,#8]              ; clear entry qword 1
0x270abb9c  str  x10,[x9]                 ; clear entry qword 0
0x270abba4  tbz  w9,#0,0x270abbbc
0x270abbc0  ldrh w8,[x0,#0x18]            ; count again
0x270abbc8  cmp  w8,#0xffff ; b.eq 0x270abc18   ; sentinel -> skip TLBI
0x270abbbc  dsb  oshst                    ; the tbz target join; orders the stores
0x270abc08  cmp  w8,#0x40 ; b.hs 0x270abe6c     ; too many -> assert/log path
0x270abc10  lsl  x8,x8,#0x30
0x270abc14  tlbi aside1osnxs,x8           ; ASID/VMID in bits [63:48]
0x270abc18  dsb  oshnXS                   ; the architected completion point
```

Consequences for the model:

1. **The two "PTE stores" are not PTE stores.** They clear a 16-byte per-CPU VMID/SAPT entry
   (`x9 = [x21+0x78] + count*16`). The harness sets `x9 = TABLE` and `x10 = 0` by hand, then reads
   `[TABLE]` and calls it "the PTE". Nothing in the real code ties that word to the IPA the TLBI
   targets. (The doc's §8 already corrects §2's "PTE-composition loop" reading; the window script
   still models the store as a PTE.)
2. **The TLBI operand is an ASID/VMID, not an IPA.** `aside1osnxs, x8` uses `x8[63:48]` as the
   ASID field; `x8 = count << 48`. The script computes `ipa_page = x8 >> 12` (`0x4000000000` for
   count 4) and keys the GMMU dict on it. The real invalidation is "all entries for that
   ASID/VMID", which is *broader*, not page-granular.
3. **There is a `dsb oshnXS` one instruction after the TLBI.** "No completion poll anywhere" is
   literally true (no loop), but non-synchronizing TLBIs are *defined* to complete by the next
   DSB. The window ends exactly at the TLBI, so "peer completion deferred past the window" is
   true by construction of the window, not an observation.
4. **The window path depends on harness-chosen `count`.** Re-running with different `[x0+0x18]`
   values: `count=0xffff` → branch to the DSB, **no TLBI**; `count=0x40` → `b.hs` to the
   assert/log path, **no TLBI**; `count in 0..0x3f` → TLBI with ASID = count (0 → ASID 0).
   The baseline uses 4.
5. **The 8 leaf stubs** at `0x270ac0a4..0x270ac0fc` are `bti c; tlbi rva*/rv*osnxs; ret` with no
   barriers (**CONFIRMED**), but they are only reached from the `b.hs` range path, which the
   emulated window does not take.
6. **Barrier census nit (does not change the conclusion).** Within the function bounded by the
   next `pacibsp` I count **2** barriers pre-fix (`dsb oshst 0x270abbbc`, `dsb oshnXS 0x270abc18`)
   and **10** in the fix twin (`0x270abad4..`, 373 vs 268 insns, +105 = the doc's `0x1a4`). The
   doc's "3 → 11" includes `dmb osh 0x270ac208`, which is past a `pacibsp` boundary and therefore
   in another function. The *direction* of the delta (ordering added around the gate) stands; the
   exact numbers are heuristic-boundary dependent.

## 4. Assumption register (each with the hardware mechanism that could break it)

| # | assumption the emulation makes | hardware mechanism that could flip it | grade |
|---|---|---|---|
| A1 | The GMMU invalidation is **not** ordered/completed by SPTM's `aside1osnxs` + `dsb oshnXS` | Stage-2 TLBI is broadcast to agents in the shareability domain; if the GPU MMU/SMMU participates, the DSB completes only after its ack. Conversely, SMMU TLBs are normally invalidated by their own commands (`CMD_TLBI`), and the GPU firmware has `SWWA_TLBI_*` counters, so the GMMU may be an independent domain. **Both readings are live.** | SHAPE |
| A2 | The GMMU holds a cached translation for the IPA at TLBI time | The GMMU may have evicted it, may re-walk on every access, or the firmware may have invalidated it earlier | SHAPE |
| A3 | The GPU firmware's TLBI is concurrent with the SPTM window | `AGXSecureGart::unmap` waits for FW (`Timed out waiting for FW to process secure unmap`), so the peer may be synchronous and early rather than late | SHAPE |
| A4 | `dsb oshnXS` waits for the CPU TLBI only | Microarchitectural: what a DSB includes for device-side MMUs is exactly what silicon decides | SHAPE |
| A5 | The SAPT/VMID stores are visible to a GMMU walker by the TLBI | `dsb oshst` precedes the TLBI, so this is the *best-supported* assumption | CONFIRMED (static ordering) |
| A6 | A stale GMMU TLB hit performs no walk and no permission check | Permission bits are cached with the entry (old perms apply) or re-checked per access; some MMUs validate on hit | SHAPE |
| A7 | The GPU stream may write the PPL-retyped page (SAPT allows it) | The doc's own §8 says the PPL page is SAPT-deny for GPU streams; the DMA must beat SAPT-deny landing | SHAPE (contradicted by §8) |
| A8 | The freed frame's successor is the same PA the stale entry maps | Allocator may hand the frame elsewhere; the stale entry then points at a different page (possible kernel corruption/panic, not a surgical PPL write) | SHAPE |
| A9 | The PPL page's canary/target content is present and stable at DMA time | SPTM zeroes/initializes the page after retype; PPL writes it later; ordering matters | SHAPE |
| A10 | The device write is exactly 8 bytes at the chosen offset | GPU writes have sector/line granularity (32/64/128 B) and can be combined | SHAPE |
| A11 | The stale entry is writable by the GPU | The cached permissions are those of the old mapping; a read-only buffer blocks a write | SHAPE |
| A12 | unicorn faithfully models the 20 instructions | No caches, no memory ordering, no atomics unless supported; the `ldaddb` at `0x270abbb8` is not even on the executed path (the `tbz` at `0x270abba4` skips it) | CONFIRMED for executed insns |
| A13 | The window ends at the TLBI | Window choice, not hardware | by construction |
| A14 | The TLBI fault is the issue boundary | Reasonable modeling choice; the TLBI effect is supplied by the model | SHAPE |

## 5. Alternative-configuration matrix

Harness: `$T/sptm_run/matrix.py` (my own, in the temp dir; repo scripts untouched). It executes the
same real window, then sweeps the model parameters. `peer=pre|deferred`, `dsb=cpu_only|sync_peer`,
`poll=none|bounded_ok|bounded_timeout`, `access=inside_window|after_dsb|none`,
`walk=current_pte|stale_pte`. Reproduced with unicorn 2.1.4 on `a435.macho`:

```
config                                               outcome
M0 baseline B (peer deferred, dsb cpu-only, no poll) stale_hit
M1 baseline A (peer completed before tlbi)           gmmu_abort_invalid_pte
M2 dsb waits for GMMU (access inside window)         stale_hit
M3 dsb waits for GMMU (access after dsb)             gmmu_abort_invalid_pte
M4 bounded poll acks                                 gmmu_abort_invalid_pte
M5 bounded poll TIMEOUT                              stale_hit+DETECTED
M6 walk sees pre-store PTE (store not visible)       stale_revived_by_walk
M7 peer independent of CPU TLBI domain               stale_hit
M8 no GPU access after window                        stale_unused
```

Reading the matrix:

- The stale translation survives **iff** the GMMU invalidation is not complete at the moment of the
  GPU access. That is a one-bit parameter; the emulator sets it by the schedule string. Nothing in
  the emulation derives it from hardware behavior.
- If the DSB does wait for the GMMU (M2/M3), the outcome is a **GMMU abort on the invalid PTE**, not
  a stale mapping (unless the access happens before the DSB, M2).
- A peer that completes **early** (M1) also gives an abort, not a stale mapping: a walk after the
  PTE store sees invalid. The *silent* stale hit needs the access before peer completion, or a
  walk that read the PTE before the store became visible (M6).
- The only configuration where the fix's own verification would matter is M5: with a bounded poll
  the lost TLBI becomes a **detected** failure ("Failed to verify TLBI"), which is exactly what the
  27.2 fix adds. That supports the fix-shape argument (CONFIRMED static), not the exploit.

## 6. Phase-3 sensitivity

Same harness, stale translation assumed present. The PPL page is a 4 KB buffer with a canary at
`0x10` and a target descriptor at `0x40`; the DMA payload is attacker-chosen.

```
dma_off  dma_sz  init        sapt   perm  direction  verdict
0x40     8       before      allow  rw    ap2_set    canary_intact, target_modified
0x40     32      before      allow  rw    ap2_set    canary_intact, target_modified
0x40     64      before      allow  rw    ap2_set    canary_intact, target_modified
0x48     8       before      allow  rw    ap2_set    canary_intact, target_not_modified
0x10     8       before      allow  rw    ap2_set    canary_CLOBBERED, target_not_modified
0x08     16      before      allow  rw    ap2_set    canary_CLOBBERED, target_not_modified
0x40     8       after_dma   allow  rw    ap2_set    canary_intact, target_not_modified
0x40     8       before      deny   rw    ap2_set    dma_blocked(sapt_deny)
0x40     8       before      allow  ro    ap2_set    dma_blocked(gpu_perm_ro)
0x40     8       before      allow  rw    ap2_clear  canary_intact, target_modified
```

Findings:

- **Canary intact is a property of displacement, not of surgicalness.** Any write whose span does
  not cover `0x10` leaves the canary intact; an 8-byte write at `0x10`, or a 16-byte write at
  `0x08`, clobbers it. The baseline's 8-byte write at `0x40` cannot touch `0x10`.
- **Modification survival depends on ordering against the page's initialization.** If the PPL page
  is initialized after the DMA (SPTM scrub / PPL first use), the write is overwritten
  (`target_not_modified`) even though the DMA landed.
- **SAPT and the stale entry's permissions gate the whole phase.** With SAPT deny (the doc's §8
  says this is the real state for a PPL-retyped page and GPU streams) or a read-only stale entry,
  the DMA does not land at all.
- **The "desired modification" is not justified.** `0x…801 → 0x…881` sets bit 7. In an arm64
  stage-1 descriptor that is `AP[2]`, which makes the page *more* read-only (gaining write access
  would be the opposite direction); in a stage-2 descriptor bit 7 is `S2AP[1]`, where the same
  change means something else entirely. The target value `0xFFFFFFF004000801` is also not a
  plausible arm64 descriptor (high bits `[63:48]` set). The model's PTE is fictional; the actual
  PPL/SAPT descriptor format was not checked, so the direction of the modification proves nothing.

### Tautology audit of the baseline phase-3 block

The §6a phase-3 output is guaranteed by its construction, independent of the race:

1. `landed = (pa_hit - PA) == target_off` with `pa_hit = tlb[page] + (ipa & 0xfff)` and
   `ipa_dev = (ipa << 12) | target_off` → algebraically always `True`.
2. `model_page[target_off] = target_after` is executed unconditionally after a truthy
   `dma_write`; the DMA payload is never applied to memory.
3. The canary is read from a dict key the write never touches → always intact.
4. `PPL violation events: 0   SPTM VIOLATION events: 0` because no code path can append to those
   lists; `GMMU aborts: 0` because a TLB hit is checked first.
5. The read side returns a PA and prints "PPL-region content" without reading any content.

So the phase-3 transcript demonstrates the *logic* of the §5 protocol ("if the stale entry hits,
the DMA reaches PA+offset and nothing CPU-side is consulted"), not that any of it happens.

## 7. Grades

| claim | grade | why |
|---|---|---|
| The real window `0x270abb94..0x270abc14` executes and reaches the TLBI with the documented operands | **CONFIRMED** | reproduced (21 insns, `x8=4<<48`) |
| The stores are ordered before the TLBI (`dsb oshst`) | **CONFIRMED** (static) | disassembly |
| There is no gate/serialization against the GMMU engine pre-fix, and the fix adds one | **CONFIRMED** (static) | 2 vs 10 barriers in the twin span, gate strings, +105 insns |
| The TLBI is fire-and-forget with no completion mechanism | **REFUTED as stated** | `dsb oshnXS` at `0x270abc18` is the architected completion point for `*nXS`; there is no *poll loop*, but there is a completion barrier |
| "The 3-barrier pre-fix census / 629-insn function" | **REFUTED as exact numbers** | next-`pacibsp` bounds give 268 insns / 2 barriers (the third `dmb osh` is in the next function) |
| The stale GMMU translation survives the unmap | **SHAPE** | true only under A1/A2/A3; not simulated |
| The race window is reachable from userspace | **SHAPE** (chain static) | reachability doc; no device receipt |
| The surgical PPL write lands with the canary intact | **SHAPE** | model tautologies + A7/A8/A9/A10 |
| Panic-free | **SHAPE** | the monitor cannot observe a panic: only `brk` on the executed path and lists nobody appends to |
| Arbitrary physical R/W | **SHAPE** | one IPA/page in the model; "arbitrary" rests on unmodeled grooming (A8) |
| `ds_sptm_fullfn_emu.py` is an end-to-end harness | **REFUTED** | never reaches the window; spins at `0x270bcad4` |

## 8. The single assumption that most needs hardware confirmation

**A1: that the GPU GMMU's TLB invalidation is not part of the completion domain of SPTM's
`aside1osnxs` followed by `dsb oshnXS`.** This one bit is the entire race: if the GMMU
participates in the stage-2 TLBI broadcast (or the DSB waits for its ack), the stale entry is
gone one instruction after the TLBI and the phase-3 chain has nothing to write through (matrix
M2/M3). If it does not participate (M7), the stale entry is plausible and everything downstream
follows. No amount of local emulation can settle it: it is a property of how the A18 GPU MMU sits
behind the DART/SMMU and how Apple's SPTM stage-2 invalidation is routed. It needs one on-device
observation (e.g., a GPU access after the SPTM unmap hitting or missing, with the GMMU/SWWA_TLBI
counters as the witness) before the "arbitrary physical R/W" claim can be raised above SHAPE.

Runner-up, for phase 3: **A7** (SAPT permits the GPU stream to write the PPL-retyped page), which
the project's own SAPT appendix says is deny.

## 9. Reproduction

```
# binaries (saved):  $T/sptm_hw/a435.macho  $T/sptm_hw/b115.macho
# venv:              $T/sptm_emu_venv  (unicorn 2.1.4, capstone 5.0.7)
# baseline:          cd $T/sptm_run && $T/sptm_emu_venv/bin/python wd.py $T/sptm_hw/a435.macho
# matrix:            cd $T/sptm_run && $T/sptm_emu_venv/bin/python matrix.py $T/sptm_hw/a435.macho
```
`$T` may be purged; the binaries can be re-carved from the IPSW per `docs/METHODOLOGY.md §4a`, the
venv recreated with `pip install unicorn capstone`, and `wd.py` is a copy of
`scripts/ds_sptm_window_divergence.py` plus `machomap.py` from `scripts/ds_sptm_machomap.py`.
`matrix.py` is the fidelity harness described in §5–6.
