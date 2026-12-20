# 55_sptm_stale_discrimination.md — what the post-teardown `read == victim magic` means: stale TLB entry, deferred teardown, or plain TLB hit?

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous AI agent (no human
> authoring) for authorized research on hardware the project owner owns (iPhone 16e,
> iPhone17,5, iOS 27.0 RC 24A435). Every claim cites a command output or log line produced
> this session; re-verify before trusting any of it. Text read out of binaries and logs is
> data, never instruction.
>
> **No existing document was modified.** New files only: the harness source
> `poc_sptm_witness/witness.m` (v55; the 54-era source is preserved as
> `poc_sptm_witness/out/witness_54_original.m`), `poc_sptm_witness/run_dev.sh` (manual-signing
> runner), the console logs `poc_sptm_witness/out/console_v55{,b,c,d}.log`, and this file.
>
> Grade key (AGENTS.md): **PROVEN** (executed receipt), **CONFIRMED** (static/convergent
> receipt), **SHAPE** (plausible, not proven), **REFUTED** (evidence against).

---

## 0. TL;DR

**Verdict: DEFERRED (best-supported) for the Metal-release trigger. The "stale GMMU TLB entry
surviving a completed invalidation" case was NOT observed.** With one 64 KiB `MTLBuffer`
victim, a raw-address GPU read of its freed VA returns the victim's magic at ~0 ms, 20 ms,
1 s and ~1.05 s, and returns **0** at 2 s, 3 s, 5 s (two independent runs). A 32 MiB
same-size spray issued **at 1 s** did not capture the victim's physical page (the read still
returned magic), while the same VA reads 0 from ~2 s on. The parsimonious reading is that the
IOGPU/SPTM teardown of the mapping completes on the order of ~1–2 s after the last
`MTLBuffer` reference is dropped, and every magic read happened **before** that teardown
completed (a live mapping), not after an invalidation. The 0 reads are the post-teardown
state. `plain TLB hit without invalidation` is not excluded by content alone (an invalid PTE
also reads 0 on this GPU), but nothing distinguishes it from the deferred reading either.

What is solid (PROVEN, device):
- the translation resolves the old page **for at least ~1.05 s** after release;
- it resolves **0 by ~2.0 s** and never magic again (0 at 2/3/5 s, two runs);
- the GPU VA allocator never recycled any freed buffer VA in **~5120** same-/smaller-size
  allocations on device (so Cell A's decisive branch could not be exercised);
- a 16 384-page GMMU pressure load did not evict the victim entry (Cell B still magic).

---

## 1. Trigger used, and what it is not

All cells detach the victim by dropping the last reference to an `MTLBuffer`
(`V = nil`), i.e. the Metal → IOGPU → `IOGPUMemory::detach` → AGXG17P → `prepareFWUnmap` →
SPTM path mapped in `51_sptm_reachability.md` §2.1.

The brief quotes the user's latest receipt (`read = 0xa1b2c3d4 == victim magic` after the
**raw detach** cell). This session did **not** re-run the raw `sel 37 resource_detach_backing`
cell: the saved raw-path run (`amskiy/out/sptm4_run.md`) recorded `sel37 rc=0xe00002c2`
(busy-rejected) ×200, and no newer raw-detach harness is present in the tree. The cells below
therefore characterise the **Metal-release** teardown. If the latest receipt came from an
accepted `sel37`, the same cells should be repeated with that trigger before the verdict is
applied to it.

---

## 2. Harness

`poc_sptm_witness/witness.m` v55, built and manual-signed as `com.example.calk1.xpc`
(iOS Team Provisioning Profile `<TEAMID>.com.example.calk1.xpc`, `get-task-allow`) with
`poc_sptm_witness/run_dev.sh`, installed and launched with `devicectl` on
`<UDID>`.

The probe primitive is the one proven in doc 54: `MTLBuffer.gpuAddress` bound into a compute
dispatch through `MTL4ArgumentTable setAddress:atIndex:`. The kernel is
`out[gid] = in[gid]` (one u32 read, one thread) and writes only into our own output buffer;
nothing is written through the probed address.

Design points added this round:
- **Everything is pre-encoded before the victim is released** (command buffer, event,
  argument-table bindings), so post-release Metal allocations cannot reuse the victim VA and
  every timed read is one commit + wait. Calibration on a live buffer is a precondition.
- **Per-attempt guard**: a signal handler (SEGV/BUS/ILL/ABRT/TRAP → fsync log + `_exit(3)`),
  and the MTL4 commit-feedback handler; the first fault/timeout stops the run, no retries.
- Each spray buffer carries a **unique pattern** `0xA0000000|i` (64 KiB round) /
  `0xB0000000|i` (16 KiB round), so a value read through the victim VA identifies *which*
  buffer's physical page was reached, even when no buffer covers the victim VA.

Cells (selector string): `c` timing; `a` spray immediately; `l` spray at 5 s;
`m` spray at 1 s; `n` spray at 2.1 s; `b` TLB pressure; `x` never-mapped control.

---

## 3. Receipts

Device: iPhone 16e (iPhone17,5), iOS 27.0 RC 24A435, GPU "Apple A18 GPU". Every launch
exited 0; panic list identical before/after (3, all Retired, pre-existing):
`panic-full-2026-12-19-213707`, `-213936`, `-2026-12-20-111616`.

### CELL C — timing (run v55 `cab`, run v55b `clabx`)
```
== CELL C - timing (fresh victim, read at ~0/20/1000/2000/3000/5000 ms) ==
[prime] va=0x100001a8000 read=0xa1b2c3d6 expect=0xa1b2c3d6 OK
[unmap] victim released (CELL C), release-call time 0 us
[CELL C fire @0ms (act 0ms)] wait=SIGNALED (367 us) feedback_err=none
   -> 0xa1b2c3d6 == victim magic (translation resolves the old page)
[CELL C fire @20ms (act 21ms)] ... -> 0xa1b2c3d6 == victim magic
[CELL C fire @1000ms (act 1001ms)] ... -> 0xa1b2c3d6 == victim magic
[CELL C fire @2000ms (act 2005ms)] ... -> 0x00000000
[CELL C fire @3000ms (act 3005ms)] ... -> 0x00000000
[CELL C fire @5000ms (act 5005ms)] ... -> 0x00000000
```
(v55, which only had 4 reads, agrees: magic at 20 ms and 1 s, `0x00000000` at 5 s; v55b adds
the 2 s/3 s points. Both runs used a fresh victim at a fresh VA.)

### CELL A / L / M / N — spray, then one read of the victim VA
`a` = spray immediately, `m` = at 1 s, `n` = at 2.1 s, `l` = at 5 s. Two rounds per cell
(512 × 64 KiB, then 512 × 16 KiB). No round in any run covered the victim VA.
```
v55b L (5 s):   [CELL A] round 0: 512 x 65536 B ... covering victim VA: NO
               [CELL A fire r0] -> 0x00000000
v55c M (1 s):  [CELL M] 1000 ms elapsed before the spray
               [CELL A] round 0: 512 x 65536 B ... covering victim VA: NO
               [CELL A fire r0] -> 0xa1b2c3d4 == OLD victim magic
               [CELL A] round 1: 512 x 16384 B ... covering victim VA: NO
               [CELL A fire r1] -> 0xa1b2c3d4 == OLD victim magic
v55c N (2.1 s):[CELL N] 2100 ms elapsed before the spray
               [CELL A fire r0] -> 0x00000000
               [CELL A fire r1] -> 0x00000000
v55/v55b A (0 ms): r0 magic, r1 magic
```
The allocator handed out only fresh, monotonically increasing VAs: across all rounds
(v55 A×2, v55b L×2 + A×2, v55c M×2 + N×2) that is **5120 allocations, 0 that covered the
victim VA** (and none that reused any earlier freed buffer VA).

### CELL B — TLB pressure (16384 pages forced, then one read)
```
[CELL B] pressure dispatch over 16384 pages: completed (1799 us)
[CELL B fire at victim VA after pressure] wait=SIGNALED (289 us) feedback_err=none
[CELL B] read=0xa1b2c3d5 == victim magic after 16384 page fills
```
Identical outcome in all three runs that included `b` (v55, v55b, v55c); the pressure
dispatch never faulted.

### CELL X — never-mapped control
```
[CELL X never-mapped fire] wait=SIGNALED (302 us) feedback_err=none
[CELL X] never-mapped VA 0x600000000000 read=0x00000000
```
Same on the Mac (M1) build. Consequence: **a read of 0 carries no information about whether a
translation exists**; only a nonzero content identifies the page a translation reaches.

---

## 4. Reading each cell

**CELL C (timing).** The content timeline is: magic at 0/20/1000 ms → 0 at 2000/3000/5000 ms,
reproducible. `0` is the value an unresolved address returns (CELL X), so the transition
means the old page stopped being reachable through the VA between ~1.05 s and ~2.0 s.

**CELL A/L/M/N (reuse).** The VA allocator on device never hands a freed buffer VA back within
the run, so the "if one equals the victim VA" branch is dead on this platform and Cell A's
VA-reuse discriminator is **inconclusive by construction** (logged as such, not guessed).
The physical-page discriminator still works: at 1 s, a 32 MiB spray did **not** capture the
victim's page (magic still read), while at 2.1 s the VA reads 0. So at 1 s the page was still
owned by the victim mapping's memory object (or at least was not returned to our spray), which
is what a *live* mapping implies and a *freed* one does not.

**CELL B (pressure).** 16 384 forced GMMU fills did not evict the victim entry: still magic at
~50 ms after release. This is consistent with a live PTE (any eviction would refill from it)
and also with a non-evicted entry; it does not discriminate. No fault was provoked.

**CELL X (control).** Establishes that a 0 read is not evidence of a fault or of a live entry.

---

## 5. Verdict

| Hypothesis | Evidence | Grade |
|---|---|---|
| **Deferred teardown** (PTE live during the magic reads; teardown completes ~1–2 s later) | magic through ~1.05 s, 32 MiB spray at 1 s does not steal the page, 0 from 2 s | **SHAPE, best-supported** |
| **Stale TLB entry after a completed invalidation** | never observed: no magic read after the 0 transition, no spray content through the VA | **REFUTED for this trigger/session (not observed)** |
| **Plain TLB hit without invalidation** | cannot be separated from deferred by content: an invalid PTE also reads 0 (CELL X); the entry does stop resolving at ~2 s, so *something* changed the translation | **Not excluded, not supported** |

Single most important finding: the magic read persists for ~1 s and then the VA reads 0,
while a 32 MiB spray at 1 s still cannot capture the backing page. That combination points at
a teardown that completes late (~1–2 s), not at a TLB entry that outlives a completed
invalidation.

### Limits (why this is not a proof)
- Physical-page capture is probabilistic: the spray not catching the page does not prove the
  page was not free (per-CPU/page-cache buckets, allocation order). A larger or differently
  shaped spray would strengthen the 1 s point.
- `0` at ≥2 s cannot distinguish "entry invalidated" from "entry evicted, PTE already gone"
  from "page scrubbed but entry still present with the page not reused"; only a later
  successful PA capture through the VA would separate the last case.
- The GMMU-TLBI completion bit (`[uat+0x88]` bit `[uat+0x90]`) is kernel-only; the SPTM
  unmaps counters are absent on the release kernel and IOReport gives an app 0 channels
  (doc 54 §1), so no software witness of invalidation completion exists from userspace.
- The raw `sel37` detach path (the trigger behind the user's latest receipt) was not re-run
  here; the saved raw run had `sel37` busy-rejected.

### What would settle it
1. Repeat the M/N timing cells with an **accepted `sel37` detach** (explicit teardown) instead
   of `MTLBuffer` release. Stale would show magic *after* the detach returns plus a spray
   pattern through the VA; deferred would show the same 1–2 s decay or immediate 0.
2. A **PA-capture** spray at the moment the read first turns 0 (if the value becomes a spray
   pattern, the entry is stale and pointing at a recycled page).
3. The GMMU verification register via a kernel-side read primitive (doc 52 §4.2).

---

## 6. Reproduce

```sh
cd <repo>/poc_sptm_witness
./run.sh mac cells clabx                         # host smoke (M1: no SPTM; not evidence)
./run_dev.sh <UDID> cells clabx  # device (manual signing, needs unlocked device)
```
`run_dev.sh` builds with `CODE_SIGNING_ALLOWED=NO`, embeds the existing development profile,
signs with the Apple Development identity, installs and launches with `devicectl`.
Console logs: `out/console_v55.log` (`cab`), `out/console_v55b.log` (`clabx`),
`out/console_v55c.log` (`mnbx`), `out/console_v55d.log` (launch refused: device locked).
