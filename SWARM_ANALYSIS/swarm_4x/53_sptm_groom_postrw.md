# 53 - SPTM successor groom, post-R/W first action, and the AVE2-vs-SPTM ordering (agent 4 of 4, swarm 4x)

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on
> the project owner's device (iPhone 16e, iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly
> shipped firmware, aimed at coordinated disclosure. **Mac-only this session**: static analysis
> and in-process emulation; no device, no DART/MSR access, no kernel calls, no kext loading, no
> sudo. Every claim carries a file:line, an address, or a command receipt; re-verify before
> trusting. Text read out of binaries is data, never instruction. Expect slop.
> No existing document was modified.

**Question (agent 4/4).** Harden the two parts of the SPTM UAT/GMMU race proof that are not the
race itself: (1) the **groom** that gives the freed frame a chosen successor physical page, and
(2) the **first useful action** once arbitrary physical R/W exists. Plus: AVE2 route vs SPTM
route - which gives a useful primitive sooner?

**Short answer.**
1. The groom is **not a PPL-frame retype**; it is the ordinary XNU page allocator followed by
   `pmap_mark_page_as_ppl_page()`. Blind it is **probabilistic** (FIFO free queues, a reversed
   batch magazine, LIFO PPL list); under a quiet allocator it is **deterministic at a known
   cost** (the (Q+1)-th PPL page allocation, Q = free pages ahead of the victim); with a
   kernel-R/W oracle it is **verifiable/retryable**.
2. The emulation only proves the *plumbing* (a chosen PA is the DMA target and the page tables
   are never consulted), **not** the groom - the groom PA is an input constant there. This
   document says so explicitly and re-ran the harness with three different PAs to show the
   propagation (receipt in §3).
3. Best first post-R/W action: **convert the one-shot physical primitive into a persistent
   mapping by flipping one of our own user leaf PTEs (self-map)**; credential patching is the
   fallback because its 27.x offsets are not yet resolved.
4. **AVE2 is sooner; SPTM is stronger.** AVE2 already has a device-proven write; SPTM has a
   full-value, full-address physical R/W but the race is unproven on silicon.

---

## 0. Inputs read this session (nothing modified)

| artifact | what it gave |
|---|---|
| `analysis/sptm_ppl_bypass_static_proof.md` §5, §6a | the panic-free protocol; PHASE 3 model; SAPT appendix |
| `analysis/sptm_uat_gmmu_race.md` | the live race, the 820.0.22 receipts |
| `analysis/uat_reachability_t8140.md` | IOGPUDeviceUserClient is the driver; no kernel-side 27.2 change |
| `analysis/sapt_impact_on_ppl_bypass.md` | SAPT deny-class for PPL pages; the GATED-not-killed verdict |
| `analysis/kernel_rw_static_proof.md` | AVE2 kernel R/W, device receipts, §7 open hops |
| `analysis/darwin27_offsets_worksheet.md` | proc/task/ucred/label offsets (27 = TO-DERIVE) |
| `docs/CURRENT_STAGE.md` | chain scoreboard, epoch/reboot discipline |
| `xnu/osfmk/{vm,arm/pmap}/*` (repo source drop) | **the allocator itself** - the groom receipts |
| `scripts/ds_sptm_window_divergence.py` | the emulation re-read and re-run (§3) |
| `$T/sptm_hw/a435.macho` + `.exec.txt` | SPTM 820.0.22 disassembly for the retype strings |
| `$T/sptm_run/{wd.py,machomap.py}`, `$T/sptm_emu_venv` | the working harness copy + unicorn 2.1.4 venv |

`$T` = `<workdir>`.

Grade vocabulary (AGENTS.md): **PROVEN** = instruction/byte or source-line receipt;
**CONFIRMED** = independent facts agree; **SHAPE** = mechanism plausible, trigger unestablished;
**REFUTED** = the path does not exist.

---

## 1. Verdict table

| # | Claim | Grade | Where |
|---|---|---|---|
| 1 | The freed GPU frame is released to the **VM free queues**, not to a PPL list | CONFIRMED (source path; not re-verified in the 24A435 kernel binary this session) | §2.1 |
| 2 | The successor becomes PPL-owned only via `pmap_mark_page_as_ppl_page()` from `pmap_alloc_page_for_ppl()` - a **VM page grab first**, PPL marking second | PROVEN (source) | §2.2 |
| 3 | The PPL free list is **LIFO** (prepend on give, pop front on get) | PROVEN (source) | §2.2 |
| 4 | The VM free queues are **FIFO per colour cluster**, and a grab takes a **batch of `4*vm_colors`** that the per-CPU magazine delivers **LIFO (reversed)** | PROVEN (source) | §2.3 |
| 5 | Blind groom success is **probabilistic**; with no competing allocations it is **deterministic at the (Q+1)-th PPL allocation** | CONFIRMED (model from 2-4) | §2.4 |
| 6 | "PPL frame retype" (SPTM `sptm_retype`) is **downstream bookkeeping**, not the selection mechanism | CONFIRMED (source + SPTM strings) | §2.5 |
| 7 | The emulation proves the PA propagates to the DMA target and that the page tables are not consulted; it does **not** model the groom | PROVEN (re-run, §3) | §3 |
| 8 | First post-R/W action: **self-map via a leaf-PTE flip** is the best primitive-extender | SHAPE (architecture CONFIRMED, end-to-end unproven) | §4.1 |
| 9 | Credential/sandbox patch is a solid fallback but needs 27.x offset resolution | SHAPE | §4.2 |
| 10 | PPL-page patching is the highest-risk target (micro-PPL magic validation, GMMU TLBI on retype) | SHAPE (risk PROVEN by strings) | §4.3 |
| 11 | AVE2 gives the sooner primitive; SPTM gives the stronger one | CONFIRMED | §5 |

---

## 2. The groom re-derived

### 2.1 What "successor" means, mechanically

The race leaves a GMMU TLB entry for IPA `I` holding `I -> PA_v`, where `PA_v` is the frame that
was mapped at `I` when the entry was filled, after SPTM has torn the UAT entry down. The frame
`PA_v` is a page of the GPU buffer's `IOMemoryDescriptor`. When the resource is detached the
descriptor releases its pages through the kernel memory allocator (`vm_page_free()` family), so
`PA_v` re-enters the general page pool and some later allocation reuses it. The exploit's
"successor groom" is the choice of **who gets `PA_v` next**. Nothing in SPTM selects it.

Receipts (repo XNU source): `vm_page_free()` -> `vm_page_release()` ->
`vm_page_free_queue_enter_list()` (`xnu/osfmk/vm/vm_resident.c:5189-5209, 5232-5244`).

*Caveat (honest negative):* I could not check the 24A435 IOGPU/IOGPUFamily release path in a
binary this session (the kernelcache is on the unmounted <firmware-drive> drive). That the GPU buffer pages
are `vm_page`-backed is the standard IOBufferMemoryDescriptor shape, not re-receipted here.

### 2.2 The PPL half (this is the part that is deterministic)

`pmap_alloc_page_for_ppl()` (`xnu/osfmk/arm/pmap/pmap_data.c:1475-1495`):

```
pa = pmap_alloc_page_for_kern(options);   // = vm_page_grab(): WHO gets selected here is the hard part
if (pa) pmap_mark_page_as_ppl_page(pa);   // XPRR -> PPL RW, pp_attr |= MONITOR, push on PPL list
```

and the PPL free list is a stack (`pmap_data.c:1049-1066`, `1074-1098`):

```
give: page_entry->next = pmap_ppl_free_page_list; pmap_ppl_free_page_list = page_entry; count++;
get : page_entry = pmap_ppl_free_page_list; pmap_ppl_free_page_list = page_entry->next; count--;
```

Consequence: **as soon as `PA_v` is marked PPL it is the next PPL allocation** (LIFO), because the
refill caller immediately retries the failed PPL pop. So the PPL half contributes probability
~1 (modulo another CPU pushing between the two locked sections). The uncertainty is entirely in
the VM grab.

Also receipted: when PPL pages are freed they go back to the same LIFO
(`pmap_data.c:1509-1541`), and under memory pressure PPL pages are drained back to the kernel
keeping a minimum (`pmap_ppl_interface.c` / `pmap_data.c:1197-1215`) - a concurrent drain that can
remove our page from the list before it is popped.

### 2.3 The VM half (this is the probabilistic part)

Facts, all from the repo source:

- **Tail insert (FIFO) per colour queue** for regular pages:
  `vm_resident.c:953-985` (`enter_first = false` for the default class;
  `vm_page_queue_enter()` is documented "Insert a new element at the tail", `vm_page.h:580-607`).
- **Colours** come from the L2/L3 cache geometry: `cpuid.c:456`
  (`(NumSets+1)*linesize/PAGE_SIZE`), `DEFAULT_COLORS = 32`, `MAX_COLORS = 128`
  (`vm_page.h:1179-1180`). On 16 KB pages this is typically 16-32, i.e. a **128-page default
  cluster** (`MAX_COLORS`).
- **Grab**: `vm_page_grab_slow()` takes a **batch of `B = vm_colors * 4`** pages
  (`COLOR_GROUPS_TO_STEAL = 4`, `vm_resident.c:1529,1563`) and pushes them on the per-CPU
  magazine (`vm_resident.c:4607-4729`); the magazine is a **stack**, so within a batch delivery
  is **reversed** relative to queue order. The cluster mask logic (`vm_resident.c:1457-1499`)
  returns consecutive free PA bits of a 128-page cluster together, in ascending order - pushed
  ascending - so a **contiguous run is delivered descending**.
- Consecutive grabs therefore consume the FIFO head in batches of B, delivered backwards, then
  the next batch.

### 2.4 Probability model (constants from §2.3)

Let Q = free pages ahead of the victim's first page in its colour cluster at free time,
N = contiguous victim pages sprayed, B = 4*vm_colors (128 at 32 colours).

- **No competing allocations** (single-threaded exploit, quiet device): every PPL refill
  consumes one page of the queue, so the victim is reached at exactly the **(Q+1)-th PPL
  allocation** - deterministic, but the cost is Q+1 PPL pages. On a fresh boot Q is on the
  order of the free-page count (10^4-10^5 pages = 160 MB-1.6 GB); after an app-side memory
  drain Q can be pushed down to hundreds.
- **With competitors** at consumption rate lambda against our PPL refill rate mu, the victim at
  position Q is a race: P(we get it) ~ Q/(Q+S) = 1/(1+lambda/mu), S = their consumption while we
  cross the queue (uniform-position argument). A tight single-threaded loop gives mu >> lambda
  (>0.9); a busy system gives 0.3-0.7. A loss is not a panic - the competitor simply used the
  page - so attempts are retryable.
- **Batch reversal helps**: the victim was enqueued late within its batch, so it is delivered
  early in that batch; a spray of N >= B guarantees one of our pages in the batch that reaches
  us.
- **Blind, no drain, no oracle**: success needs the victim to be in the very next batch - of
  order **1/B = ~0.8 %** per attempt (and 0 % while Q > B). That is the honest blind number:
  **probabilistic, sub-1 % per attempt, dominated by Q**.

The model is arithmetic over the source facts; it is a **SHAPE** grade until a device run
measures Q and the contention. No device was used here.

### 2.5 "PPL frame retype" - what it really is

SPTM's `sptm_retype()` is called by the PPL when an already-PPL page is handed to SPTM for use
as a page-table page (`xnu/osfmk/arm64/sptm/pmap/pmap.c:3025-3026, 5735-5778`;
`xnu/osfmk/arm64/sptm/pmap/pmap_data.c:2404-2405`). The page is already PPL-marked and already came off the PPL free list;
retype only changes SPTM's frame type/PAPT permissions. **It never selects an arbitrary PA.**
The SPTM strings confirm the machinery and its side effects:
`issue-gmmu-tlbis-at-retype` @ `0xfffffff027005bac`,
`Only CPU pages may need a GMMU TLBI on retype` @ `0xfffffff02700541f`,
`VIOLATION_UAT_INVALID_MICROPPL_MAGIC_VALUE` @ `0xfffffff027005326` (micro-PPL pages carry a
validated magic - relevant to §4.3), `sapt_perm_for_retype_default_allow` and
`retype_paddr_will_be_uat_page_table` (retype touches SAPT and can target UAT page tables).

So the chain's own wording ("frame retyped by SPTM into PPL region") is a **simplification**:
the real order is VM allocation -> PPL marking -> SPTM retype. The emulation's model is
acceptable for the address-flow proof but must not be quoted as the groom mechanism.

### 2.6 Groom grade

**CONFIRMED mechanism, SHAPE reliability.** Deterministic levers: (a) drain free memory so Q
shrinks, (b) keep the CPU quiet so lambda ~ 0, (c) free a contiguous spray N >= B, (d) with
kernel R/W read `vm_page_free_count`, the per-CPU magazine and `pmap_ppl_free_page_list` to
verify before firing. Blind it is a low-probability lottery; observed-and-retried it is
effectively reliable.

---

## 3. Emulation verification (what the existing harness does and does not prove)

Harness: `scripts/ds_sptm_window_divergence.py` (identical working copy `$T/sptm_run/wd.py`).
Re-run this session in `$T/sptm_emu_venv` (unicorn 2.1.4, capstone 5.0.7) against
`$T/sptm_hw/a435.macho`:

- Real code: the 21 executed instructions of the 820.0.22 store->TLBI window
  (`0xfffffff0270abb98 .. 0xfffffff0270abc14`), ending at the Apple-impl TLBI
  (`sys #0,c9,c1,#2,x8`, capstone-rendered at the hardware boundary).
- Race model: schedule B defers the GMMU invalidation -> the GMMU TLB keeps `IPA 0x4000000000 ->
  PA 0x55555000` while the page-table PTE is `0x0` (invalid).
- `Gmmu._resolve()` (`wd.py:70-79`) reads **only** `self.tlb`; the PTE is never consulted on a
  TLB hit. That is the bypass claim, and the run shows it: `PTE after window = 0` yet the write
  resolves.

**Groom propagation check** (scratch driver `$T/sptm_run/wd_param.py`, repo untouched):
setting `wd.PA_FRAME` to `0x55555000`, `0x77777000`, `0x12345000` gives, each time:

```
GMMU TLB after window : {'0x4000000000': '<PA>'}
page-table PTE after  : 0x0 (tables say invalid; TLB does not consult them)
groom input PA (argv) : <PA>
PA held by stale entry: <PA> == groom input: True
DMA landed at PA offset 0x40 (target offset = 0x40): True
target qword: 0xfffffff004000801 -> 0xfffffff004000881
canary at 0x10: 0xcafef00dbeef0001 (intact)
PPL violation events: 0   SPTM VIOLATION events: 0   GMMU aborts: 0
```

**Verdict.** The harness proves the address flow `chosen PA -> stale TLB entry -> DMA target ->
modified qword`, and that no table walk / violation path is entered. It proves **nothing about
how that PA is chosen** - `wd.py:38,105,159` inject `PA_FRAME` as a constant and phase 3
(`wd.py:181-231`) reads it back from the TLB. The "groom" in the harness is an input assumption
(`wd.py:168,192`), exactly as this task suspected. Grade: plumbing PROVEN in-emulation, groom
NOT modeled.

---

## 4. Post-R/W: the first concrete action

Assumption: arbitrary physical R/W via GPU DMA through a stale UAT entry, one-shot (the entry
dies on any completed GMMU invalidation for that IPA, including SPTM's own TLBI on retype -
`issue-gmmu-tlbis-at-retype`). The first action must therefore **extend** the primitive, not
spend it on a single patch. Generic hazard for every DMA patch below: **D-cache incoherence** -
a DMA write to DRAM is not visible to a CPU that holds the line; mitigate by evicting (touch a
buffer larger than L2) and by verifying through a mapping the hardware walker itself created.

### 4.1 Option A (recommended): self-map - flip one of our own leaf PTEs

**Goal:** turn one-shot PA-space access into a persistent VA-space window in our own process.

**Recipe (deterministic, slide-independent):**
1. Allocate a page `M` (16 KB), fill it with a magic.
2. Scan physical memory (read side) for a stage-1 leaf descriptor whose output address is
   `PA(M)` and whose table index matches `VA(M)` for a 16 KB-granule L3 table. This finds our
   own L3 page-table page `PT3` - no symbols, no offsets, independent of KASLR.
3. Walk up: find the L2/L1/L0 descriptors that point at `PT3` (same scan by PA); we now have our
   TTBR0 hierarchy in PA space.
4. Choose a VA in the same 32 MB L3 range that was `mmap`ed but **never accessed** (no TLB
   entry, so no invalidation is needed from EL0), write a leaf descriptor into a free slot
   mapping a chosen kernel PA.
5. Verify by reading the VA: the hardware walker either sees the new PTE (coherent) or not
   (then evict the line and retry).

**Needed data:** 16 KB-granule descriptor format (ARM ARM), our VA layout, the magic page.
**Stability:** high - page-table format is architectural, the scan needs no Darwin 27 offset.
**What can go wrong:** pmap teardown of the VA (keep the region alive, never munmap it);
foreign PTEs confusing pmap pv bookkeeping (choose a free slot, not a live mapping); SAPT
gating if the target table page is deny-class for the stale entry (§2(d) of the SAPT doc - the
open silicon question); the stale entry dying before the write lands.
**Grade: SHAPE** (architecture CONFIRMED, end-to-end unproven).

### 4.2 Option B (fallback): patch our own credential/sandbox state

**Needed data:** `proc.p_name` `0x57D`, `p_pid` `0x60`, `p_proc_ro` `0x18`, `proc_ro.p_ucred`
`0x28`, `ucred.cr_label` `0x78`, `label.l_perpolicy[sandbox]` `0x10`, `[amfi]` `0x8`
(`analysis/darwin27_offsets_worksheet.md`, 27.x values TO-DERIVE). Locate `proc` by a two-field
signature (name + pid) in a physical scan; then follow pointers - which needs a VA->PA walker,
i.e. Option A anyway.
**Stability:** the proc block has been stable 18.x-26.0; 27 unverified.
**What can go wrong:** multiple matches (patch a wrong process -> panic), shared labels (the
sandbox label is shared - swap the pointer or clone the label), and it gives root+unsandboxed but
**not unsigned-code execution** (TXM/AMFI still evaluate signatures).
**Grade: SHAPE.**

### 4.3 Option C (highest risk): patch a PPL page directly

PPL pages carry a micro-PPL magic (`VIOLATION_UAT_INVALID_MICROPPL_MAGIC_VALUE`) and SPTM does
GMMU TLBIs on retype, which can kill the very stale entry used for the write. A surgical PTE edit
inside a PPL page table would have to preserve the magic, survive SPTM's next operation, and win
the SAPT race. Only worth it when the target is unreachable any other way (e.g. defeat of PPL
itself). **Grade: SHAPE, high risk.**

### 4.4 Option D (weakest): code-signing globals / trust cache

`cs_config` is `SECURITY_READ_ONLY_LATE` (`xnu/bsd/kern/kern_codesigning.c:112`) and TXM also
consumes a code-signing config (`kern_codesigning.c:335-360`); the kernel comment says some AMFI
mask bits are not respected on RELEASE builds. Patching it is a one-int write but plausibly
ignored by the real enforcement path. Trust-cache structure is not mapped. **Grade: SHAPE, low
expected value.**

### 4.5 Recommendation

**A first, then B.** A is the only action that converts a one-shot physical primitive into a
reusable one and it needs no Darwin offset. B is what A unlocks. C only after A+B work.

---

## 5. AVE2 route vs SPTM route

| axis | AVE2 (stage 3, `kernel_rw_static_proof.md`) | SPTM UAT/GMMU race (stage 4) |
|---|---|---|
| device status | **write PROVEN on device** (surgical +/-1 slot, pool[0] partial overwrite, FAR receipts), read channel staged | not fired on device; race static + in-emulation only |
| address control | retarget within +/-8 GB of pClient; pool pointer forge | **arbitrary physical address** (groomed successor PA) |
| value control | {1,9} / {0,2,4} today; arbitrary-value hop open (MCTF/LRME downgraded) | **arbitrary 64-bit value** (GPU command buffer content) |
| read | heap disclosure into the VPS bitstream (blocked on the encode shape) | **arbitrary physical read** (DMA read direction) |
| bypasses PPL | no | yes (writes PPL pages without entering SPTM) |
| reliability | panic on OOB bands; epoch cap 24 | panic-free by construction if the race is lost cleanly; retryable |
| prerequisites | AVE2 session shape | two races (GMMU TLBI + SAPT deny), groom, stale entry lifetime |

**Verdict:** AVE2 is the **sooner** primitive (device-proven, offsets known) but value-limited;
the SPTM route is the **stronger** one (full-value arbitrary physical R/W, PPL-reachable) and
is exactly what the AVE2 primitive is for: stage the victim mappings, drive kernel churn, and
build the allocator oracle for the groom. They compose; they do not compete.

---

## 6. Recommended one-boot on-device test plan

Discipline from AGENTS.md: one boot, one CAL-K1 row, epoch cap 24 commits, reboot before another
sweep. The plan is a harness mode (`-calk1mode sptm4`) with a quiet-allocator groom and an
oracle-verified fire.

**Boot sequence (expected receipts in brackets):**

1. **Quiet + drain.** Pin to one CPU; allocate and touch D MB to shrink the free queue; keep the
   buffer held. [`vm_page_free_count` before/after if a kernel read is available; otherwise log
   the allocation sizes]
2. **Victim.** Create a Metal buffer (IOGPU resource), record its GPU VA/IPA range; fill it with
   a per-run tag. [IOGPU resource receipts]
3. **Hold the translation.** Start continuous GPU work touching the victim range.
   [AGX command submissions]
4. **Teardown.** Drive `resource_detach_backing` on the victim. [the SPTM window now opens:
   UAT unmap -> SAPT drop -> TLBI; `kern.sptm.event_counters.UAT_UNMAP_{MARKED,PROCESSED,
   UNMARKED}` move]
5. **Successor.** Immediately force PPL allocation demand (map a large fresh region in a child /
   allocate ledgers) so `PA_v` is consumed and marked PPL; the next PPL pop takes it
   (LIFO, §2.2).
6. **Fire.** GPU DMA write of `0x4d4f4441_5441<run>` ("MODE") to `IPA | 0x40`, then GPU DMA read
   of `IPA | 0x10` (canary probe). [DMA completion counters]
7. **Verify.** Scan/read the intended successor page through the kernel read channel and look
   for the tag; record `landed` / `stolen` / `entry-died`.
8. **Classify.** `landed` = groom success; a SAPT error signature
   (`SAPT access violation! ...` path is DCE'd on G17P -> generic GPU reset) = loss oracle;
   clean retry otherwise. Repeat up to the epoch budget.

**Expected receipts for a successful run:** UAT counters advanced, no panic, the run tag found
at the successor PA+0x40, canary region unchanged, and the stale-entry lifetime (time between
step 4 and step 6) logged for the "window width on silicon" open question.
**Expected receipts for a loss:** either the tag absent (page stolen by another allocation), or
a GPU error/reset (SAPT/TLB miss), never a silent kernel corruption.

---

## 7. Open questions (ranked)

1. Measure Q (free pages ahead) and the per-CPU magazine on device - the groom's real odds.
2. Does the GMMU stale entry carry the SAPT allow, or is the successor's deny applied
   per-transaction? (SAPT doc §2(d)(i); decides whether a PPL successor is writable at all.)
3. How long does the stale entry live on silicon (window width, competing full flushes)?
4. Does the 24A435 IOGPU release path free the victim pages to the VM queues (assumed, not
   re-receipted this session)?
5. Resolve the 27.x proc/ucred/label offsets for Option B.

---

## 8. Reproduce (Mac only)

```sh
T=<workdir>
cd $T/sptm_run && ../sptm_emu_venv/bin/python3 wd.py ../sptm_hw/a435.macho     # baseline A/B
cd $T/sptm_run && ../sptm_emu_venv/bin/python3 wd_param.py ../sptm_hw/a435.macho 0x77777000
# allocator facts (repo source):
R=<repo>
sed -n '1049,1098p;1114,1155p;1475,1495p;1509,1541p' $R/xnu/osfmk/arm/pmap/pmap_data.c
sed -n '953,985p;1390,1499p;1529,1563p;4607,4729p'    $R/xnu/osfmk/vm/vm_resident.c
# SPTM retype strings:
grep -n 'issue-gmmu-tlbis-at-retype\|MICROPPL_MAGIC' $T/sptm_hw/a435_exec.txt
```
