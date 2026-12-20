# 52_sptm_hw_semantics.md — HARDWARE SEMANTICS OF THE SPTM↔GMMU TLB RACE: CAN THE STALE TRANSLATION SURVIVE ON A18/t8140?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous AI agent (no human
> authoring), for authorized research on hardware the project owner owns. Every claim is
> graded and cites a checkable artifact (address, encoding, DT property, command). Re-verify
> before trusting any of it. Grade key: **PROVEN** (architecturally certain / executed),
> **CONFIRMED** (static receipt on our exact binaries), **SHAPE** (structurally plausible,
> not proven), **REFUTED** (evidence against).
>
> Subagent 3 of 4. Static work only. Reads only: this file is the only write. Sources:
> SPTM 24A435 (`SPTM-820.0.22`) and 24B115 (`SPTM-820.40.24`) decoded from the owner's
> im4p payloads; SPTM 24C65 (`SPTM-820.60.12`, from the 27.3 IPSW) for the 27.2→27.3 angle;
> device tree `DeviceTree.v59ap.im4p` (24A435); kernelcache `24A435__iPhone17,5`; XNU
> source tree (arm64 `tlb.h`) as Apple's own semantics reference; the three read-only docs
> `analysis/sptm_ppl_bypass_static_proof.md`, `analysis/sptm_uat_gmmu_race.md`,
> `analysis/uat_reachability_t8140.md`.

---

## 0. TL;DR

- The pre-fix guarded function does contain the **canonical ARM TLBI sequence**
  `DSB OSHST → TLBI ASIDE1OSNXS → DSB OSHNXS` (CONFIRMED, §2.1). The "fire-and-forget"
  description is true of the **GMMU peer**, not of SPTM's own TLBI: the local TLBI *is*
  waited on.
- The GMMU TLB is **not** covered by any PE TLBI on this platform: the DT declares
  `tlbi-flushes-smmu` only on the display DARTs, never on `sgx` (CONFIRMED, §4.1), and
  SPTM's TLBI forms are the **NXS** (non-XS) variants throughout every build
  (CONFIRMED, §3.2). No implicit hardware invalidation of the GMMU exists.
- GMMU TLBI completion is a **software-visible register bit** (`gmmu-tlbi-verification-reg/bit`,
  `issue-gmmu-tlbis-at-retype=1` on `sgx`). The pre-fix build never reads it; the 27.2/27.3 fix
  does, at sync, and panics `"uat_sync_outer_tlb_sapt_flush: Failed to verify TLBI"` if pending
  (CONFIRMED, §4.2, §5). Caveat: the gate that performs this check is itself DT-gated by
  `verify-gmmu-tlbis-at-sync`, which **none of the 27.0/27.2/27.3 device trees declares** on
  t8140 (§4.4).
- Kernel-side: `pmap_iommu_unmap_internal` and the IOUAT unmap entry contain **zero barriers**
  (CONFIRMED by disassembly, §5.1-5.2). No alternative synchronisation exists there.
- A stale translation surviving is **architecturally plausible** (SHAPE, not proven). The one
  hardware behaviour that decides it is the **GMMU's fill-vs-invalidate ordering for the same
  translation**: whether a walk that read the pre-update entry can still install its result
  after the GMMU invalidation completes (generation-tagged fills / drain) or not (§6, §7).
  Nothing in the statically available artifacts settles it.

---

## 1. Sources, method, and the one caveat

| artifact | path (absolute, this session) | use |
|---|---|---|
| SPTM 24A435 (pre-fix) | im4p `<firmware>/iPhone17,5_27.0_24A435_Restore/Firmware/sptm.t8140.release.im4p` | guarded-function twins |
| SPTM 24B115 (fix) | `…/iPhone17,5_27.2_24B115_Restore/Firmware/sptm.t8140.release.im4p` | the fix |
| SPTM 24C65 (27.3) | `…/iPhone17,5_27.3_24C65_Restore.ipsw` member `Firmware/sptm.t8140.release.im4p` | 27.2→27.3 angle |
| Device tree | `<workdir>/dt24A435/24A435__iPhone17,5/Firmware/all_flash/DeviceTree.v59ap.im4p`; the 24B115 and 24C65 members of the same name from their IPSWs | GMMU/TLBI platform properties |
| Kernelcache | `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5` | pmap/IOUAT/DART |

Decoding: the im4p payload is one LZFSE stream (`bvx2..bvx$`), decoded with the repo recipe
(`scripts/ds_sptm_verify.py`). Disassembly: `ipsw macho disass … -q -x __TEXT_EXEC.__text`
(97,932 lines for 24A435; 99,167 for 24B115; 99,442 for 24C65). Text vmaddr
`0xfffffff027098000` in all three.

**Caveat on function extents (why my census numbers differ from
`sptm_ppl_bypass_static_proof.md` §2):** SPTM has no `LC_FUNCTION_STARTS`, so extents must be
inferred. I use *prologue → next prologue* (`pacibsp`/`paciasp`), which is the conservative
rule. Between twin 1 and twin 2 there are three intermediate functions
(`0x270abee8`, `0x270ac100`, …); the earlier doc's "twin1 = 629 insns / 3 barriers" spans all of
them (629 insns is exactly `0x270ac48c − 0x270abab8`), which is why its census counts
`0x270ac208 dmb osh` as twin 1. On the *guarded function alone* twin 1 has **2** barriers
(§2.1). The structural conclusion of the earlier doc is unaffected; only the count boundary is.

---

## 2. Barrier inventory (my own census, both builds)

### 2.1 The guarded window in twin 1, pre-fix (`0x270abab8`, 268 insns, CONFIRMED)

The translation-state stores and their ordering (verbatim):

```
0x270abb94  str x10, [x9, #0x8]        ; per-VMID UAT/SAPT entry word (x9 = [uat+0x78] + vmid*16)
0x270abb9c  str x10, [x9]              ; second half of the entry
0x270abbb8  ldaddb w9, w8, [x8]        ; per-VMID flag (before the barrier)
0x270abbbc  dsb oshst                 ; ← orders the stores to Outer Shareable before the TLBI
0x270abbc0  ldrh w8, [x0, #0x18]       ; VMID
0x270abbcc  b.eq 0x270abc18            ; VMID == 0xffff → skip TLBI (DSB still executes)
0x270abbec  bl 0x270abee8              ; TLBI-RANGE encoder → 8 leaf stubs (below)
   -or-
0x270abc14  tlbi aside1osnxs, x8       ; ASID invalidation (x8 = VMID << 48), OS + non-XS
0x270abc18  dsb oshnXS                ; ← completion wait, Outer Shareable, non-XS
0x270abc3c  ldaddb w9, w8, [x8]        ; bookkeeping continues with no further barrier
```

This is, in ARM terms, the **correct local sequence**: the `DSB OSHST` makes the entry stores
visible before the invalidation, and the `DSB OSHNXS` waits for the invalidation to complete.
There is **no ISB** afterwards (the PE itself does no walk, so that matters only if SPTM's own
translation regime consumes the result). There is **no loop, no poll, and no read of any GMMU
register** anywhere in the function.

### 2.2 The fix (`0x270abad4`, 373 insns, CONFIRMED)

Same store/TLBI/DSB prefix (`0x270abbd8 dsb oshst`, `0x270abc30 tlbi aside1osnxs`,
`0x270abc34 dsb oshnXS`), then the new gate:

```
0x270abc34  dsb oshnXS
0x270abc38  ldr x9, [x21, #0x1e8]      ; uat_instance
0x270abc3c  ldrb w8, [x9, #0x81]       ; feature flag
0x270abc40  tbz  w8, #0 → 0x270abd94   ; gate disabled → straight through
0x270abc44  ldr  x9, [x9, #0x148]      ; gate object
0x270abc58  msr  daifset, #0x7
0x270abc5c  dsb  sy                   ; ┐
0x270abc8c  dsb  sy                   ; ├ spin on [uat+0x91] and CAS 0→1 (deadline loop;
0x270abcac  casab w14, w12, [x13]     ; ┘  x13 = uat_instance+0x91), acquire
0x270abcbc  strb w12, [x9, #0x10]     ; announce own intent (gate object = [uat+0x148])
0x270abcc0  dmb  sy                  ; ← stores own intent before loading peer intent
0x270abce0  ldrb w13, [x9, #0x11]     ; peer intent
0x270abce8  ldr  w13, [x9, #0x14]     ; peer state
0x270abcd0  dsb  sy                   ; (contended path re-loop)
0x270abd04  dsb  sy
0x270abd48  dmb  sy
0x270abd4c  ldrb w10, [x9, #0x648]    ; GMMU-TLBI verification enabled? (x9 = gate object)
0x270abd54  ldr  x10, [x21, #0x1e8]    ; uat_instance
0x270abd58  ldr  x11, [x10, #0x88]     ; GMMU verification register VA (DT)
0x270abd5c  ldr  x11, [x11]            ; read the GMMU register
0x270abd60  ldrb w10, [x10, #0x90]     ; verification bit index (DT)
0x270abd64  lsr  x10, x11, x10
0x270abd68  tbnz w10, #0 → 0x270ac030   ; bit set → panic "Failed to verify TLBI"
0x270abd6c  dmb  sy
0x270abd74  str  w10=1, [x9, #0x14]   ; publish state
0x270abd78  strb wzr, [x9, #0x10]     ; clear own intent
```

The gate is a **two-party Dekker handshake over shared memory** (mutex byte at `uat+0x91`;
gate object `[uat+0x148]` with intent bytes +0x10 (SPTM) / +0x11 (peer), state +0x14,
verification-enable +0x648), with a `cntvctss_el0`-based budget (200,000 ticks; the timeout
panic string is `"%s: UAT Dekker lock acquisition timed out after %llu ns (spun for %llu cycles)"`
at `0x27005b69`, `%s` = `uat_dekkerlock_lock`; a sibling string names `uat_dekker_gate_lock`).
The new `DSB SY`/`DMB SY` pairs are exactly the **store→load** barriers a Dekker protocol needs
on ARM's weak memory model; the pre-fix code has no such barrier because there is no second
party to handshake with.

### 2.3 Family census (prologue-scoped; CONFIRMED)

| twin | pre-fix (24A435) | fix (24B115) |
|---|---|---|
| 1 `0x270abab8` / `0x270abad4` | 2: `dsb oshst`, `dsb oshnXS` | 10: + `dsb sy`×4, `dmb sy`×4 |
| 2 `0x270ac48c` / `0x270ac64c` | 3: `dsb oshst`, `dsb oshnXS`, `dmb osh` | 11: + `dsb sy`×4, `dmb sy`×4 |
| 3 `0x270ad914` / `0x270ad930` | **0** | 10: `dsb oshst/osh nXS`, `dsb sy`×4, `dmb sy`×4 |
| 4 `0x270aebb8` / `0x270aedc8` | 1: `dmb oshst` | 10 |
| 5 `0x270ed9c0` / `0x270edf40` | 7 (incl. `dsb ishst`, `dsb ish`, `isb`) | 20 (incl. `tlbi alle1osnxs` + `aside1osnxs`) |

Image-wide barrier census: `dsb sy` 118 → 141, `dmb sy` 3 → 27. The TLBI encodings are
**identical in every build** (`aside1osnxs`, `alle1osnxs`, the eight `rva*/rva*osnxs` stubs):
the fix added *ordering and gating*, never a stronger TLBI form.

### 2.4 Leaf TLBI stubs (`0x270ac0a4`–`0x270ac0fc`, CONFIRMED)

Eight stubs of the form `bti c; tlbi <op>osnxs, x0; ret` (`rvaale1osnxs`, `rvaae1osnxs`,
`rvale1osnxs`, `rvae1osnxs`, `vaale1osnxs`, `vaae1osnxs`, `vale1osnxs`, `vae1osnxs`) with
**no DSB inside**. They are dispatched from the range encoder (`0x270abee8`, called from the
guarded window at `0x270abbfc`); every caller path re-merges at the `DSB OSHNXS`
(`0x270abc18`) before bookkeeping resumes, so the *sequence* is still ordered, but any other
caller that omits its own DSB would have an unordered invalidation. On this path it is
covered.

### 2.5 The retype path (twin 5)

Pre-fix `0x270ed838`–`0x270ed844`:
```
dsb oshst
tlbi alle1osnxs
dsb oshnXS
```
Fix `0x270ee8e4`–`0x270ee8ec` is the same, then `0x270ee8f0` begins the gate and the GMMU
verification. The string `perform_gmmu_tlbi_if_needed` is inlined here in **both** builds
(xrefs `0x270ed7b0/0x270ed7c8` pre-fix, `0x270ee858/0x270ee870` fix), together with
`"Only CPU pages may need a GMMU TLBI on retype"` and the DT property
`issue-gmmu-tlbis-at-retype`. So SPTM already issues GMMU TLBIs at retype **pre-fix**
(SHAPE→CONFIRMED by inference: the inlined function name and the DT knob are receipted, but
the actual GMMU register write was not located in this session); what the fix adds is the
*verification* that they completed.

---

## 3. What each barrier actually orders (ARM semantics)

### 3.1 DSB / DMB and TLBI

- A TLBI is a **maintenance operation**, not a memory access: it is not ordered against
  ordinary accesses, against other maintenance operations, or against the page-table writes
  themselves unless a `DSB` separates them. The standard template (as used verbatim by the
  Linux arm64 port, `arch/arm64/include/asm/tlbflush.h`, fetched this session) is:
  `DSB ISHST` (make table writes visible) → `TLBI` → `DSB ISH` (wait for completion) → `ISB`
  (context sync for the local PE). SPTM's pre-fix window uses the same template with
  OSH domains and no ISB (§2.1). **PROVEN.**
- A `DSB` only guarantees completion for the **shareability domain named in the barrier** and
  only for the issuing PE's view. It orders *memory accesses* (for the `ST` variants) or waits
  for all prior accesses/maintenance (non-`ST`). It does **not** create an invalidation in an
  agent that is not a participant in that domain.
- `DMB` orders accesses but does not wait for completion; it is the right tool for a
  store→load handshake (the fix's use) and the wrong tool for TLBI completion.

### 3.2 The XS attribute and why every TLBI here is `NXS`

`FEAT_XS` adds an **XS attribute** to memory accesses and to TLB-maintenance operations: the
plain form applies to the Outer Shareable domain *plus* the XS domain (observers outside the
PE's shareability domain, e.g. accelerators), and the **`NXS` forms explicitly exclude the XS
domain** (the encodings are `TLBI VAE1ISNXS`, `DSB ISHNXS`, …). Apple's own naming direction is
visible in XNU `osfmk/arm64/tlb.h`: on `HAS_FEAT_XS` the *normal* flush uses `dsb ishnxs` /
`tlbi …isnxs` (lines 51-71, 160-176, 255-275) while the **"strong"** variants use the plain
`dsb ish` / `tlbi …is` forms (lines 73-108), with the comment "Full flush is always treated as
'strong' when there is a HW-level distinction". t8140 implements FEAT_XS (SPTM itself uses
the `nXS` encodings). **CONFIRMED** for the naming direction (Apple's usage); the exact ARM
glossary wording is not re-verified here (offline).

Consequence: SPTM's `tlbi aside1osnxs` deliberately does **not** target the XS domain, and its
`dsb oshnXS` does not wait for it.

### 3.3 What SPTM's sequence does and does not guarantee

Guaranteed (PROVEN, assuming the GMMU is not an XS participant):
1. the per-VMID entry stores are visible to Outer Shareable observers before the TLBI;
2. the TLBI has completed for SPTM before bookkeeping resumes.

Not guaranteed:
3. That the GMMU's own TLB (invalidated by firmware/SPTM GMMU commands, §4) has been invalidated, or that a pending GMMU invalidation has completed;
4. That a GMMU walk that read the old entry cannot install it after the GMMU invalidation.

---

## 4. The GMMU as a peer: is there any implicit invalidation or completion?

### 4.1 `tlbi-flushes-smmu` (CONFIRMED, DT)

Parsed from `DeviceTree.v59ap.im4p` (24A435):

| node | property | value |
|---|---|---|
| `/arm-io/dart-disp0` | `tlbi-flushes-smmu` | present, zero-length (boolean true) |
| `/arm-io/dart-dispgrt` | `tlbi-flushes-smmu` | present, zero-length (true) |
| `/arm-io/sgx` (GPU, `compatible = gpu,t8140`) | `tlbi-flushes-smmu` | **absent** |
| `/arm-io/sgx` | `issue-gmmu-tlbis-at-retype` | 1 |
| `/arm-io/sgx` | `agx-address-space-mgmt-mode` | 1 |

So the platform declares the PE-TLBI→SMMU coupling for the display DARTs only. The GPU's
GMMU is not a TLBI participant on t8140. (Grade: CONFIRMED that the property is absent;
SHAPE→CONFIRMED by SPTM's own NXS encodings + separate software GMMU TLBI that the hardware
indeed behaves that way.)

### 4.2 GMMU TLBI is software-issued, its completion is a readable bit (CONFIRMED)

SPTM DT properties (both present in 24B115; `gmmu-tlbi-verification-*` absent in 24A435):

- `issue-gmmu-tlbis-at-retype` (both builds) → SPTM issues GMMU TLBIs when retyping CPU pages;
- `gmmu-tlbi-verification-reg` (string `0x27005ce0`, read at `0x270b0190`): the DT value is 8-byte-aligned-checked and mapped, and the **mapped VA** is stored at `[uat+0x88]` (`0x270b01e4`);
- `gmmu-tlbi-verification-bit` (string `0x27005d8b`, read at `0x270b01fc`): range-checked `[0,63]`, stored at `[uat+0x90]` (`0x270b0270`);
- `verify-gmmu-tlbis-at-sync` (`0x27005cc6`, xref `0x270b00bc`) → boolean stored at `[uat+0x81]` (`0x270b0138`): this is the flag that enables the whole gate in the guarded function (`0x270abc40`). The second flag the guarded function tests, `[gate+0x648]` (`0x270abd4c`), enables the GMMU-TLBI verification specifically; it is zeroed when the gate object is created (`0x270b0e60`) and its setter was not located statically in this session (likely set when SPTM issues a GMMU TLBI at retype).

The guarded function's check (`0x270abd58-0x270abd68`) dereferences `[uat+0x88]`, shifts by
`[uat+0x90]`, and panics if the bit is set (`"%s: Failed to verify TLBI"`, `%s` =
`uat_sync_outer_tlb_sapt_flush`, at `0x270ac030`-`0x270ac044`). That is a **completion
oracle for the GMMU invalidation**, and the pre-fix build has no equivalent (no string, no
register read): the GMMU invalidation is issued and never waited on.

### 4.3 What the GMMU is not

There is no architectural rule that an SMMU/GMMU TLB is invalidated by a page-table write.
Translation caches are caches; no IOMMU snoops page tables for mutations. The only hardware
that can drop a GMMU entry is the GMMU's own invalidation engine (commanded by software) or a
platform TLBI-broadcast hookup (absent here, §4.1). **PROVEN** as an architectural statement.

### 4.4 The fix itself is DT-gated, and on the DTs we can inspect it is INERT on t8140 (CONFIRMED, with a caveat)

Because `verify-gmmu-tlbis-at-sync` lands at `[uat+0x81]` and the guarded functions skip the
whole Dekker gate when it is zero (`0x270abc40 tbz`), the gate only runs if the DT declares it.
I parsed the DeviceTree from **all three** available IPSWs:

| build | `gmmu-tlbi-verification-reg` | `verify-gmmu-tlbis-at-sync` | `issue-gmmu-tlbis-at-retype` | `tlbi-flushes-smmu` on `sgx` |
|---|---|---|---|---|
| 24A435 (27.0) | absent | absent | 1 | absent |
| 24B115 (27.2) | absent | absent | 1 | absent |
| 24C65 (27.3) | absent | absent | 1 | absent |

So on t8140 (as far as the main DeviceTree goes) the 27.2/27.3 gate path is disabled, and the
GMMU-TLBI verification is never performed even by the fixed SPTM. Two honest readings:
(i) the fix is aimed at other chips and t8140's GMMU is considered not to need it, or
(ii) SPTM's handoff device tree is not the main DeviceTree and injects these properties.
Caveat: we can only inspect the main DeviceTree; SPTM receives a device tree in the iBoot
handoff region (`"Could not find device tree in handoff region"`), and since SPTM demonstrably
reads `issue-gmmu-tlbis-at-retype` from the main tree, the parsimonious reading is that it
sees this tree. This does not kill the race: it removes the only software serialization
mechanism Apple added, on our chip, in every build we can inspect.

---

## 5. Kernel-side synchronisation search (item 4 of the brief)

### 5.1 `pmap_iommu_unmap_internal` (kernelcache 24A435, `0xfffffff00ad4b750`, CONFIRMED)

Disassembled: 37 instructions, a thin wrapper that calls `blraa x8, x17` through the ops
table (`[x0] → [x8+0x38]`) with a stack argument block, then returns `retab`. **No `dmb`,
`dsb`, `isb`, `msr`, `sys` or `tlbi` anywhere in it.** The actual unmap work is behind the
indirect call, and all ordering for it lives in SPTM (§2) or the callee.

### 5.2 IOUAT unmap entry (`0xfffffff00b3bf738`, CONFIRMED)

Disassembled (266 insns): the only system instruction is `mrs x19, tpidr_el1`
(`0xfffffff00b3bf790`); **zero barriers**. It calls `pmap_iommu_unmap_internal` at
`0xfffffff00b3bf918` and the IOUAT/PPL helpers. `prepareFWUnmap` (`0xfffffff00b3c115c`,
174 insns) is likewise barrier-free and issues the PPL ioctl that enters SPTM. So the
kernel↔SPTM call is synchronous, but nothing in the kernel waits for the GMMU.

### 5.3 Contrast: the DART path does wait (CONFIRMED, strings)

The kernel DART driver's invalidations are synchronous with an explicit completion wait:
`"t6000dart %p (%s): IOA %p flush timed out waiting for %s @%s:%d"`, plus
`dart_flush_by_smmu = %u` (the same `tlbi-flushes-smmu` knob) and
`kIODARTFunctionCacheFlushInactive`. That is the expected IOMMU pattern: command → poll
status → timeout. The GMMU path in the pre-fix SPTM has the command but no poll.

---

## 6. Candidate race-killers, graded

| # | candidate hardware guarantee | verdict | grade |
|---|---|---|---|
| K1 | PE TLBI also invalidates the GMMU TLB | no: `tlbi-flushes-smmu` absent on `sgx`; NXS forms; separate GMMU TLBI register | CONFIRMED |
| K2 | `DSB OSHNXS` after the TLBI waits for the GMMU invalidation | no: the GMMU is not in that domain, and its invalidation is software-issued | CONFIRMED (domain); PROVEN (DSB scope) |
| K3 | GMMU TLB auto-invalidates on page-table update | no such architectural mechanism | PROVEN |
| K4 | A pending GMMU invalidation is drained before the retyped page can be reused | no: completion is only visible by polling `[uat+0x88]` bit `[uat+0x90]`, which the pre-fix never does | CONFIRMED (no poll) |
| K5 | The GMMU invalidation is issued only after SPTM's stores are visible, so post-invalidation walks read the new entry | plausible if the firmware invalidates after the unmap round-trip, but an invalidation overlapping the store is exactly what the fix's gate prevents; protocol order not statically established | SHAPE |
| K6 | A walk that read the pre-update entry cannot install after the invalidation (generation-tagged fills / drain) | unknown; the decisive one | SHAPE |
| K7 | SAPT (stage-2 permission table) is checked per GPU access, denying even a stale translation | SAPT state is written in the same guarded window; whether the GMMU caches permissions with the translation is unknown; the doc's §8 says the write must "beat SAPT-deny landing" | SHAPE |
| K8 | The GPU is not actually a DMA master for the victim range / the firmware gangs invalidations | depends on victim and firmware behaviour | SHAPE |
| K9 | The 27.2 fix's gate is active on t8140 | no: `verify-gmmu-tlbis-at-sync` is absent from the 27.0/27.2/27.3 device trees, so `[uat+0x81]=0` and the gate is skipped | CONFIRMED (main DT); caveat handoff DT |

K1-K4 do not kill the stale-translation outcome; they establish that **no implicit completion covers the GMMU**. K5-K7 are the only candidates that could, and all three reduce to GMMU implementation details that the static artifacts do not expose.

---

## 7. Verdict and the single decisive hardware behaviour

**Is the stale-translation outcome architecturally plausible on A18/t8140? Yes.**
The SPTM-side sequence is correct for SPTM's own TLB (PROVEN), but nothing invalidates or waits
for the GMMU (CONFIRMED: no TLBI coverage, no completion poll; PROVEN: no architectural
coupled). The 27.2 fix's own design confirms this reading: it adds a two-party Dekker gate
plus an *optional* check of the GMMU TLBI status bit. 27.3 (`SPTM-820.60.12`) keeps essentially
the same barrier profile (141 `dsb sy`, 27 `dmb sy`, one extra `dmb ish`; unchanged TLBI forms)
rather than switching to any stronger TLBI encoding. If the hardware had an implicit completion, all of
that would be dead code. That said, the gate is DT-gated and the DTs of 27.0, 27.2 and 27.3 all
leave it disabled on t8140 (§4.4) — which means the fix provides no serialization on our chip
in any build we can inspect, and the "differential fix" argument is weaker for t8140 than for
t8150. The race is plausible; the fix's applicability to t8140 is not established.

**The single decisive hardware behaviour:** *the GMMU's fill-vs-invalidate ordering for the
same translation* — whether a GMMU page-table walk that read the pre-update entry can still
install its result into the GMMU TLB after the GMMU invalidation for that entry has completed
(no generation tagging / no walk drain), or whether the invalidation discards all such
in-flight fills. If fills can outlive an invalidation, the stale translation is creatable
whenever the invalidation lands before SPTM's store is visible, and *no barrier on the SPTM
side can prevent it* — only the two-party gate can. If fills cannot outlive an invalidation,
the refill variant is dead and the primitive reduces to the plain completion window
(K4: page reuse before the pending invalidation completes), which is a timing question, not
an ordering question.

Runner-up decisive behaviour: whether the GMMU invalidation commanded by the firmware is
*complete for the whole UAT context* (all entries for the range) or leaf-scoped. A leaf-only
or ganged invalidation that misses the victim entry would leave a stale translation with no
race at all.

**What would settle it (device receipts):** (1) read `gmmu-tlbi-verification-reg` bit
before/after a Metal-driven unmap to measure the pending window on silicon; (2) a CAL-K1
style harness that hammers a GPU VA range while the UAT unmap runs and checks for a
post-unmap GPU read of retyped content; (3) the GMMU's own documentation or firmware
invalidation code (AGXFirmwareKextG17PRTBuddy) for generation-tagged fills. None of these is a
static artifact available in this session.
