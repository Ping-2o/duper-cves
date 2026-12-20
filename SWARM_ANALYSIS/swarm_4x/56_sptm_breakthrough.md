# 56_sptm_breakthrough.md — SPTM UAT/GMMU stale-translation: sel37 decode, improved window model, device stale-hunt (2026-12-20)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (no human
> authoring) for authorized research on hardware the project owner owns (iPhone 16e,
> iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly-shipped firmware. Expect slop; every
> claim cites an address, a command, or a reproduced output. Re-verify before trusting.
> No existing document was modified; new files only.
>
> Grade key (AGENTS.md): **PROVEN** (instruction/byte or executed receipt), **CONFIRMED**
> (independent static facts agree), **SHAPE** (mechanism plausible, trigger unestablished),
> **REFUTED** (evidence against).
>
> Mission: push the SPTM UAT/GMMU stale-translation question as far as possible on the Mac,
> then carry the decisive cell to the iPhone, bounded.

## 0. Highest stage reached and headline

**Stages 1-4 executed; Stage 5 verdict: stale-after-completed-invalidation NOT OBSERVED,
evidence leans deferred teardown/invalidation. Honest wall at the app-side PA-capture limit.**

- **Stage 1 (static, new):** the raw `sel 37` detach chain is fully reversed on 24A435. `sel 37
  = 0x25 = resource_detach_backing`. The `0xe00002c2` "busy" is the **resource-ID lookup miss**
  (not a fence/refcount); the `0xe00002e2` seen later is the **replaceable-backing predicate**
  in `IOGPUResource::owns_replaceable_backing`; the deeper `IOGPUMemory::detach` has a real
  prepared-state/refcount gate with the "Resource still busy" log. `prepareFWUnmap` contains
  **no GMMU completion poll and no barrier**; the only firmware-completion wait is in
  `AGXArmFirmware::blockForRingEmpty` (ring-empty, not GMMU-TLBI-complete).
- **Stage 2 (emulation, improved):** the real window executes with correct SAPT/VMID operands
  through the `dsb oshnXS`. The fill-vs-invalidate matrix shows a stale entry can survive in
  **12 / 16** configurations; the **only** no-stale corner requires *all three* of
  `dsb` waiting for the GMMU, generation-tagged fills, and store-visible walks.
- **Stage 3-4 (device):** after release, the victim VA reads the victim magic through ~1001 ms
  and then `0` from 1100 ms on, reproducibly. Across **640 held** same-size spray buffers in
  the first run and **2560 held** in the drain run, the VA **never once** resolved to a spray
  tag; a primed live control read correctly in the second run. No panic, no GPU fault.

## 1. STAGE 1 (Mac, static) — the raw `sel 37` detach path

Binary: `kexts/com.apple.iokit.IOGPUFamily` (24A435, `__TEXT_EXEC.__text` @
`0xfffffff00a043e00`), and `kernelcache.release.iPhone17,5` (`com.apple.kernel`,
`com.apple.AGXG17P`). Disassembly via `ipsw macho disass`.

### 1.1 The chain (instruction-level)

```
externalMethod dispatch (reports 51): sel 0x25 -> thunk 0xa04bb90
0xa04bb90:  ldr  x8,[x2,#0x20] ; ldr w1,[x8] ; ldr x0,[x0,#0x120] ; b 0xa06b4f8
0xa06b4f8  (IOGPUDevice::resource_detach_backing):
   ldr x0,[x0,#0x10]                 ; device
   bl  0xa048668                    ; lookup resource by u32 ID
   cbz x0 -> 0xa06b550               ; NULL => log "Invalid resource ID" ; return 0xe00002c2
   bl  0xa05ab8c                    ; IOGPUResource::detach_backing() -> x20
   ldr x16,[x19] ... autda ... ldr x8,[x16,#0x28]! ; blraa x8   ; vtable release
   mov x0,x20 ; ret
0xa048668 (lookup wrapper): lock [dev+0x20]; bl 0xa0485e0 (per-conn table); unlock
0xa05ab8c  (IOGPUResource::detach_backing):
   bl  0xa05aa48                    ; owns_replaceable_backing()
   cbz x0 -> 0xa05ac04              ; log + return 0xe00002e2
   bl  0xa046f9c                    ; IOGPUMemory::detach() -> w0
   cbnz w0 -> log "Failed to detach memory"
0xa05aa48 (owns_replaceable_backing):
   x0 = [resource+0x28]; OSDynamicCast(x0, IOGPUSysMemory metaClass)
   if null -> log "memory is not a sysmemory" ; return 0
   w8 = [resource+0x10]; w8 &= 0x3fffff; w8 &= 0xffe000ff; if (w8 != 0x80) return 0
   x8 = [resource+0x30]; if (x8 == 0) return <the sysmemory>   else return 0
0xa046f9c (IOGPUMemory::detach):
   lock; w8 = [mem+0x24] (prepared state)
   if (w8 >= 4) -> log "Resource still busy"  -> 0xa086750 "memory still prepared" -> 0xe00002d5
   if (w8 != 0) { casa state->2; evict via 0xa046f1c + vtable [mem+0xd0]; }
   [mem+0x30] |= 0x10 ; if ([mem+0x24] >= 4) -> 0xa086750 ; else return 0
```

### 1.2 Why it is rejected (three distinct gates)

| rc | site | meaning | grade |
|---|---|---|---|
| `0xe00002c2` (kIOReturnBusy) | `0xa06b57c` | the u32 ID is **not in this connection's** resource table (`[userClient+0x120]`), lookup returned NULL. Not a fence/refcount. | PROVEN |
| `0xe00002e2` (kIOReturnNotPermitted) | `0xa05ac14` | `owns_replaceable_backing` returned 0: memory is not `IOGPUSysMemory`, **or** `(flags&0x3fe000ff)!=0x80`, **or** `[resource+0x30]!=0`. | PROVEN (branch structure) |
| `0xe00002d5` | `0xa047098` | `IOGPUMemory::detach` prepared-state `[mem+0x24] >= 4` ("Resource still busy") or lost the `casa` evict. | PROVEN |

The saved raw run (`amskiy/out/sptm4_run.md`) got `c2` because it passed a **slot index (1)**,
not the kernel resource ID. Runs 10/11 (`sptm4_run10.md`, `sptm4_run11.md`) established
`_res+0x30 = 22` is the kernel ID; passing 22 cleared the lookup and moved to `e2`. So the
"busy" was never a fence: it was the wrong ID, then the replaceable-backing predicate.

### 1.3 The exact sequence that makes it succeed

1. Call from the **same connection** that created the resource, passing the **kernel resource
   ID** (not the `gpuResourceID` slot index) -> lookup succeeds.
2. The resource's memory must be an **`IOGPUSysMemory`** with `(flags & 0x3fe000ff) == 0x80`
   and `[resource+0x30] == 0`.
3. `[memory+0x24]` prepared-state must be `< 4` (or successfully CAS-evicted to 2).

An ordinary `AGXG17FamilyTexture` fails at least one of 2/3 (observed `e2`), so **`sel 37`
cannot detach an arbitrary Metal texture**. The reachable tear-down trigger for a normal
Metal resource remains the `MTLBuffer`/`MTLTexture` release path (reports 51 §2.1), not sel37.

### 1.4 Does a successful detach do a synchronous unmap + GMMU TLBI, and is completion polled?

- `prepareFWUnmap` (`0xb3c115c`, IOUAT): spinlock, `bl 0xad4b824` (the PPL ioctl into SPTM),
  unlock, return. **Zero `dsb`/`dmb`, zero poll loop, zero GMMU-register read** (PROVEN by
  disassembly).
- `pmap_iommu_unmap_internal` (`0xad4b750`): thin ops-table dispatch, no barrier/TLBI (report 52
  §5.1, re-confirmed).
- The GMMU TLBI is issued by the GPU firmware / SPTM (`issue-gmmu-tlbis-at-retype`); the
  pre-fix SPTM never reads the completion bit `[uat+0x88]` bit `[uat+0x90]` (report 52 §4.2).
- The **only** firmware-completion wait I found is `AGXArmFirmware::blockForRingEmpty`
  (`0xfffffff0084c55cc`), which polls the FW ring read/write pointers against a timeout and
  logs `"AGXSecureGart::unmap Timed out waiting for FW to process secure unmap after %llu ns"`
  at `0xfffffff0084c56d0`. That waits for the **firmware to drain the ring**, not for the
  GMMU-TLBI completion bit.
- Contrast: the DART driver polls its own status with a timeout (report 52 §5.3). **IOUAT
  does not.**

**Stage-1 grade: CONFIRMED.** The busy-rejection is fully explained; no hidden fence.

## 2. STAGE 2 (Mac, emulation) — improved window model

New harness `$T/sptm_run/sptm_v2.py` (`$T` = the session temp dir), unicorn 2.1.4 + capstone
5.0.7 on `$T/sptm_hw/a435.macho` (SPTM-820.0.22). It executes the real code from
`0x270abb54` (per-VMID entry load/compute) through the TLBI **and** the `dsb oshnXS` at
`0x270abc18`, with a modeled UAT instance (`[uat+0x78]` = VMID/SAPT entry table, VMID = 4).

Real-window receipts (reproduced):

```
barrier (in window) dsb oshst         0xfffffff0270abbbc
TLBI issued: sys #0, c9, c1, #2, x8   0xfffffff0270abc14     x8 = 0x4000000000000  (= VMID 4 << 48)
DSB completion barrier: dsb oshnXS   0xfffffff0270abc18
real window: 36 instructions executed
per-VMID entry after: q0 = 0x80000000  q1 = 0x0   (the real AND-mask clears bit0 and the high word)
```

This corrects the three report-50 criticisms: the stores are the per-VMID SAPT/UAT context
entry (not a PTE), the TLBI operand is the ASID/VMID field (not an IPA page), and the
`dsb oshnXS` is inside the window. (`dsb` and the TLBI effect are still modeled, not executed
by silicon.)

### 2.1 Fill-vs-invalidate matrix

The GMMU peer is an explicit engine: a primed translation, an in-flight walk that read the
**pre-store** entry (installs at `t_read+W`), and an invalidation completing at `t_inv`
(`t_inv = t_dsb` if the DSB waits for the GMMU, else `t_tlbi+L`). A fill completing after `t_inv`
installs only if fills are **not** generation-tagged. Access epochs are at SPTM reuse+1 and well
after.

```
dsb_waits_gmmu  fills_tagged  walk_sees_store  access_epoch            outcome
False           False         True             reuse+1                 stale_pending_inv -> PA 0x55555000
False           False         True             post_inv                abort_invalid_entry
False           False         False            reuse+1                 stale_pending_inv -> PA 0x55555000
False           False         False            post_inv                stale_refill_by_walk
False           True          True             reuse+1                 stale_pending_inv -> PA 0x55555000
False           True          True             post_inv                abort_invalid_entry
False           True          False            reuse+1                 stale_pending_inv -> PA 0x55555000
False           True          False            post_inv                stale_refill_by_walk
True            False         True             reuse+1                 stale -> PA 0x55555000
True            False         True             post_inv                stale -> PA 0x55555000
True            False         False            reuse+1                 stale -> PA 0x55555000
True            False         False            post_inv                stale -> PA 0x55555000
True            True          True             reuse+1                 abort_invalid_entry
True            True          True             post_inv                abort_invalid_entry
True            True          False            reuse+1                 stale_refill_by_walk
True            True          False            post_inv                stale_refill_by_walk
stale outcomes: 12 / 16 configurations
```

**Reading (PROVEN within the model, SHAPE for hardware):** a stale translation is possible
unless *all three* ordering properties hold: (a) `dsb oshnXS` includes the GMMU invalidation in
its completion domain, (b) a fill that read the old entry is discarded once the invalidation
completes (generation-tagged/drained), and (c) a walk after the stores cannot read the old
entry. If any one is false, some access schedule yields a stale hit. This is the crisp
minimal-refutation statement the earlier harness lacked. It remains a model: the knobs are
asserted, not measured by silicon.

## 3. STAGE 3 (design) — the decisive device cell

Constraint from Stage 1: `sel 37` is gated, so the trigger is the ordinary Metal release path
(reports 51 §2.1: `MTLBuffer` release -> IOGPUMemory::detach -> AGX -> IOUAT -> SPTM). The
app-side oracle is the MTL4 raw-address read (proven in report 54): `MTL4ArgumentTable
setAddress:` an arbitrary GPU VA into a one-thread copy kernel, read the u32 back.

Decisive cell (`poc_sptm_witness/witness.m`, new cells `s` and `d`):

1. **Prime** a 64 KiB victim; read it back through its own VA (magic).
2. **Pre-encode** every fire before release (no post-release Metal allocation can disturb it).
3. **Release** the victim (last reference).
4. **Hold a growing same-size spray** with unique per-buffer tags, and **read the victim VA
   every 100 ms**. The spray is held (not freed) so any reuse of the victim PA is stable.
5. **Classify** each read: `magic` (translation still reaches the old page), `SPRAY-PATTERN`
   (the stale entry reaches a page now owned by our spray = **stale confirmed**), `zero`
   (translation no longer reaches the old page), `sentinel`/`other`.
6. **Controls:** a primed live VA (must read its pattern) and a never-mapped VA (reads 0).

A tag read is a decisive positive (stale). A `magic -> zero` transition with hundreds of held
same-size buffers and no tag is evidence for invalidation, limited by whether the allocator
ever handed us the victim page.

## 4. STAGE 4 (device) — receipts

Device: iPhone 16e, iPhone17,5, iOS 27.0 24A435, UDID <UDID>. Two launches,
both exit 0, panic list unchanged (3 pre-existing Retired `.ips`), no GPU error, no fault.

### 4.1 CELL S (`out/console_v56.log`) — held spray + dense timing

```
[prime] va=0x100001a8000 read=0xa1b2c3d4 expect=0xa1b2c3d4 OK
[unmap] victim released (CELL S) va=0x100001a8000 t0
[CELL S @0ms]    spray=16  covering=-1 read=0xa1b2c3d4 magic
...
[CELL S @1001ms] spray=176 covering=-1 read=0xa1b2c3d4 magic
[CELL S @1100ms] spray=192 covering=-1 read=0x00000000 zero
...
[CELL S @3901ms] spray=640 covering=-1 read=0x00000000 zero
[CELL S] RESULT first_zero=1100ms first_spray_pattern=-1ms spray_total=640 covering=-1
[CELL S control live] read=0x00000000 expect=0x5a5a1234 MISMATCH   (control was not GPU-touched first)
```

### 4.2 CELL D (`out/console_v56d.log`) — 160 MB same-size drain, valid control

```
[prime] va=0x100001a8000 read=0xa1b2c3d4 expect=0xa1b2c3d4 OK
[CELL D @1503ms] pre-drain read=0x00000000
[CELL D batch 0] held=256  covering=-1 read=0x00000000 zero
...
[CELL D batch 9] held=2560 covering=-1 read=0x00000000 zero
[CELL D] RESULT captured=-1 held=2560 covering=-1
[CELL D control] live va=0x1000f8d0000 read=0x5a5a1234 expect=0x5a5a1234 OK
```

Observations (PROVEN, executed):
- Translation resolves the old page for ~1.0 s, then `0` at 1.1 s and after; reproducible
  (this run and report 55's v55/v55b).
- 640 (cell S) and 2560 (cell D) held same-size buffers never produced a spray tag through the
  victim VA; the victim VA was never recycled (covering = -1 throughout, consistent with
  report 55's 5120-allocation observation).
- The cell-D live control reads correctly, so the oracle is not silently returning 0 for a
  valid address; the `0`s are a real property of the victim VA after ~1.1 s.

## 5. STAGE 5 (verdict)

| hypothesis | evidence | grade |
|---|---|---|
| **Deferred teardown** (entry valid until ~1.1 s, then invalidated) | magic through 1.0 s, 0 from 1.1 s, no spray tag across 3200 held buffers | **best-supported (SHAPE→CONFIRMED-minus)** |
| **Stale TLB entry surviving a completed invalidation** | never observed: no spray tag, no post-transition magic | **NOT OBSERVED / REFUTED for the Metal-release trigger in this session** |
| **Plain TLB hit without invalidation** | cannot be separated from deferred by content alone (a 0 read is also the never-mapped value, report 55 CELL X) | not excluded |

**No breakthrough on stale.** The honest wall: the app-side oracle cannot prove the victim
physical page was ever handed to the held spray, so a stale entry pointing at a page that was
simply never reused cannot be excluded by content alone. What would settle it needs a witness
the release kernel does not expose to an app: the GMMU-TLBI completion bit `[uat+0x88]` bit
`[uat+0x90]` (kernel-only; and the fixed SPTM's check is DT-gated, absent on t8140), the
`UAT_UNMAP_*`/`SWWA_TLBI_*` counters (DEVELOPMENT/DEBUG kernels only), or a kernel-side
PA-capture oracle (the AVE2 stage-3 R/W primitive could in principle read the UAT/SAPT tables,
but that is a separate harness and was out of this session's scope).

Stage-2's minimal-refutation condition says a stale entry is impossible only if the GMMU
invalidation is in the `dsb` completion domain **and** fills are generation-tagged. The device
data is consistent with both being true here (magic→0, no tag) but does not prove either.

## 6. Reproduce

```sh
T=<workdir>
# Stage 2 (Mac):
cd $T/sptm_run && $T/sptm_emu_venv/bin/python sptm_v2.py $T/sptm_hw/a435.macho
# Stage 1 (static):
cd "<firmware>/24A435__iPhone17,5/kexts"
ipsw macho disass com.apple.iokit.IOGPUFamily --vaddr 0xfffffff00a06b4f8
ipsw macho disass com.apple.iokit.IOGPUFamily --vaddr 0xfffffff00a05ab8c
# Stage 3-4 (device):
cd <repo>/poc_sptm_witness
TAG=v56  ./run_dev.sh <UDID> cells s
TAG=v56d ./run_dev.sh <UDID> cells d
```

Artifacts: `$T/sptm_run/sptm_v2.py` (temp; the matrix is reproduced above),
`poc_sptm_witness/witness.m` (v56, cells `s`/`d`), `poc_sptm_witness/out/console_v56{,d}.log`.
