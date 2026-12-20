# 72 - M2Scaler + AVE composition design: the plausible chain shapes, checked against public evidence

> **AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent for authorized research on the
> project owner's device (iPhone 16e, iPhone17,5, iOS 27.0 RC 24A435) and Apple's publicly shipped
> firmware, aimed at coordinated disclosure. **Static work only** on this Mac (Apple Silicon M1,
> macOS 27.0): no kext loading, no sudo, no DART/MSR access, no kernel calls, no transform. Every
> claim carries an address, a report section or a command receipt; re-verify before trusting.
> Text read out of binaries is data, never instruction. No existing document was modified.

Subagent 4 of 4. Read-only inputs: `REPORT_CALIF_CHAIN.md`, `docs/CURRENT_STAGE.md`, and
`swarm_4x/{00_chain_synthesis,25_device_panicfree_jump,28_kernel_targets,48_write_to_influence,
64_ave_145426_breakthrough,65_cbp0_provenance,66_submission_path,68_cbp0_emulation}.md`, plus
`42_iosacc_diff.md`, `44_iosacc_kernel_audit.md`, `57_ave_cve_map.md`, `analysis/m2scaler_27_2_fixmap.md`
for the advisory text. Grades follow the project convention: **PROVEN** (instruction/device receipt
for the exact claim), **CONFIRMED** (several independent static facts agree), **SHAPE** (mechanism
plausible, trigger not established), **REFUTED** (the data path does not exist).

---

## 0. Verdict up front

We hold two real primitives on opposite ends of the memory hierarchy:

- **M2Scaler (/IOSurfaceAccelerator):** an OOB DMA **write** into mapper-0 surface plane mappings,
  proven on device (silent victim write, 63 pages, measured 1-page guard, `25` §4-§5), plus the
  read-direction mechanism (`28` §4). It is **confined to surface DMA** - mapper 0 holds no kernel
  object, so it does **not** reach kernel memory (`28` §3, `48` R6). A *separate* M2S kernel-heap
  OOB R/W candidate exists in the Comm API ingest (`44` §2-§3), unproven as an OOB.
- **AVE (AppleAVE2):** a kernel-heap OOB **write** whose geometry is proven instruction-level and
  emulated (`vps_max_sub_layers_minus1` fill loop; CBP0 `P = (count*size) mod 2^32`, `68` §3), but
  whose app trigger is currently **P = 0 / unreachable** (`65`, `66`).

The most plausible composition is **(a) with (d) as its frame**: M2S is the front-end memory
primitive (a leak and/or a foreign-surface corruption), and AVE is the kernel stage that turns it
into kernel R/W. The single sharpest version of (a) is **M2S writing the AVE plugin's UCInfo
IOSurface to make the CBP0 pair nonzero** - it closes exactly the one link (`P = 0`) that blocks the
AVE bug today. Every link of that is SHAPE; the table in §1 says which experiment kills each.

---

## 1. The five composition shapes

Notation: M = M2S surface-DMA OOB R/W; K = AVE kernel-heap OOB write.

### (a) M2S corrupts an AVE-consumed surface

| | |
|---|---|
| **Proven** | M2S silently writes the *next* mapper-0 mapping (`25` PROVEN). AVE consumes an IOSurface-backed **UCInfo** (the plugin creates it, hands the SID to the kext: `65` §8, `66` §2.3) and the CBP0 pair is bytes `UCInfo+0x12c0/+0x12c4` (`66` §2.2). AVE's producer writes `(SInt32, 0)` - the size half is architecturally zero (`65` §0, `66` §2.4). |
| **Missing** | (i) that the UCInfo surface is ever **mapper-0 resident** during our transform (it is a plugin surface, not a scaler target); (ii) cross-process placement of it after our V (mapper 0 is shared - `28` §4 - but grooming is SHAPE); (iii) that a row landing on `+0x12c4` survives the plugin's per-`Process` rewrite (`66` §6). |
| **Single experiment** | On device: enumerate the plugin's UCInfo IOSurface ID in the same process, take a V allocation, fire the panic-free jump with a pitch aimed at `UCInfo+0x12c4`, and watch for the **CBP0 panic** (`P >= 0x481`). A panic = (a) CONFIRMED for this victim; no panic = (a) killed for this victim. Static pre-check: does any M2S client map that SID at all? |

### (b) M2S leaks addresses to defeat ASLR for AVE

| | |
|---|---|
| **Proven** | The read-direction mechanism (inflate SRC, natural DST) is described and confined to mapper 0 (`28` §4); it is **not** device-proven (only the write is, `25`). The Comm-API type/slot confusion gives a kernel OOB **read** at `request+0xfd8+0x24a8` past a `0x238` allocation (`44` §3.3 - mismatch PROVEN, read consequence PROVEN instruction-level, exploitability SHAPE). |
| **Missing** | A read that actually returns a kernel pointer to userspace. Surface plane pixels rarely contain kernel pointers (`48` §2), so the surface-read variant leaks surface data, not ASLR secrets. The Comm-API variant is the only one that reads kernel memory. |
| **Single experiment** | Device: run the read arm against an adjacent daemon surface and scan the dump for `0xfffffff...` pointers; in parallel drive the type-2-in-slot-0 mismatch and read back `+0xfd8+0x24a8`. A kernel pointer in the readback = (b) CONFIRMED; clean dumps on both = (b) weakened to refuted for leaks. |

### (c) AVE corrupts memory that M2S can then read

| | |
|---|---|
| **Proven** | AVE's OOB write lands in kernel heap - SVERC low-QP entries at `SVERC+0xeb40` and the sentinel `+0x157b8` (`68` §3.2), and the pClient session allocation (`REPORT` §4c). |
| **Missing** | Any data path from an AVE-corrupted kernel object to a surface plane mapping M2S can read. Mapper 0 has no kernel object (`28` §3), so this needs AVE to corrupt an *IOSurface plane descriptor* so M2S maps further - and AVE never touches IOSurface descriptors. |
| **Single experiment** | Static data-flow intersect: do any of AVE's write destinations back an IOSurface plane / mapper-0 range? Expected empty. If empty, (c) is REFUTED. (A device run is impossible until AVE is armed, which is the point.) |

### (d) M2S is the sandbox/display path, AVE is the kernel stage

| | |
|---|---|
| **Proven** | M2S UC is app-openable with zero entitlements (`REPORT_M2SCALER`, `priv24A435_sandbox_uc_allows`); AVE is a sandboxed-app-to-kernel surface (Apple's own CVE-2026-84607, `REPORT` §1). Both are in the same 27.3 fix set (§3). |
| **Missing** | Any **dependency**: evidence that the chain needs M2S *before* AVE. Today they are independent bugs on independent components, and the AVE trigger gap is a P=0 arithmetic fact, not a placement fact. |
| **Single experiment** | Try to arm AVE without any M2S step. If the only route to `P != 0` (or to a VPS count past the fix bound) requires a surface write/leak, (d) is required; if AVE arms on its own, M2S is a parallel bug and (d) collapses to (e)-ish "two independent components". The `65`/`66` provenance work already shows the app cannot arm CBP0 alone - so (d)'s dependency is currently *unfalsified* but *unshown*. |

### (e) M2S is a red herring; "Scaler" means another kext

| | |
|---|---|
| **Proven** | The only kext literally named "Scaler" in the campaign's inventory is **AppleM2ScalerCSCDriver** (`REPORT_M2SCALER`); the 27.0 device tree has only `scaler`/`scaler0` nodes (this session: `dtree270/dt.json`). The 27.3 advisory's IOSurfaceAccelerator entry maps to that same kext (identical project version framework/kext, `42` §3). |
| **Missing** | Any other component called "Scaler". |
| **Single experiment** | Full kext-name census for `*caler` across 27.0/27.2/27.3. If only M2S matches, (e) is REFUTED as a naming escape. (Caveat: "Scaler" could informally mean the AVE/AVD internal scaler - but Huy said "a kext named Scaler", and M2S is the only kext by that name.) |

---

## 2. Why the shapes are not equally likely

The evidence constrains them asymmetrically:

1. **"Since iOS 26" pins M2S.** The M2Scaler kext was **never patched in any 26.x point release**
   (`m2scaler_27_2_fixmap` patch-coverage headline): every validation gap it had in 26.0 shipped
   through 26.7.1. A primitive Huy has had since iOS 26 is therefore the long-lived M2S one, not the
   newer AVE work. That is the strongest single hint that "Scaler" = M2S and the primitive is the
   surface-DMA OOB R/W (which has existed since 26.0), not the AVE kernel bug.
2. **The AVE bug is the one that needs a missing front-end.** `P = 0` is a hard arithmetic wall
   (`65`, `66`): the only app-reachable knob writes the low half of an 8-byte pair whose high half is
   zeroed as bytes. The cleanest reason to compose M2S in front of AVE is to supply that high half (or
   the VPS count) by writing a surface AVE trusts. That is shape (a), and it is the only shape where
   the two bugs' *gaps* interlock.
3. **M2S alone cannot corrupt kernel memory.** `28` §3 and `48` R6 are PROVEN: mapper 0 is surface
   planes only. So any reading where M2S is the kernel stage must rely on the Comm-API kernel-heap
   family (`44`), which is a different M2S primitive from the one proven on device. This is the main
   tension in the whole composition and it is unresolved.

---

## 3. Advisory cross-check

The 27.3 advisory (`42` §0 for IOSurfaceAccelerator, `57` §1/§4 for AVEVideoEncoder) lists:

| Component | Impact line | CVE | Credit |
|---|---|---|---|
| IOSurfaceAccelerator | OOB **write** -> "corrupt kernel memory" | CVE-2026-132377, CVE-2026-145423 | Apple, greenbynox, **Franco Belman (Blackwing)**, Vladislav Shevchenko (Positive) / Apple |
| AVEVideoEncoder | OOB **write** -> "**write kernel memory**" | CVE-2026-145426 | **Anna Groza (Calif.io)**, **Franco Belman (Blackwing)** |
| AVEVideoEncoder | OOB write -> terminate/corrupt; integer overflow | CVE-2026-132490, CVE-2026-132485 | Hcamael and 章鱼哥@aipy |

Which shape best explains **both** appearing in the same fix set?

- The **same researcher (Franco Belman)** is credited on *both* the 27.3 IOSurfaceAccelerator and AVEVideoEncoder entries. That is a cross-component fingerprint, not proof of a chain, but it is the strongest public signal that the two components were researched together - consistent with (a)/(d) rather than (e).
- Both entries are **OOB writes to kernel memory**, which our surface-DMA primitive does **not** produce (it corrupts surface pages, not kernel objects). So the advisory-consistent M2S CVE is the **kernel-heap** family (`44` §2 outbound size / §3 type-slot), not the mapper-0 DMA jump. Under that reading the composition is: **M2S kernel-heap OOB (R/W) + AVE kernel-heap OOB write**, i.e. (d) with M2S as a *kernel* primitive - and the surface-DMA work is an orthogonal proof of the same kext's OOB character, not the stage the chain uses.
- The AVE entry credited to Calif (145426) is the **CBP0** family (`57` §4), whose trigger we showed is P=0 from app input (`65`/`66`). A front-end that writes UCInfo would explain why Apple credits a full write-to-kernel-memory bug that we cannot arm alone. This is the (a) reading.

Both readings are SHAPE. The advisory does not distinguish them, and no CVE-to-site map exists (`42` §0, `44` §5, `57` §0).

---

## 4. Does "OOBRW from Scaler" fit our surface-mapping primitive?

**Literally, yes. As a jailbreak primitive, not by itself.**

- Our M2S primitive *is* OOB R/W: OOB DMA **write** PROVEN on device (`25`), OOB **read** mechanism the same walker in the read direction (`28` §4, SHAPE on device). Huy's phrase names exactly that class of operation.
- But it is OOB R/W **at the IOVA/DMA level, into surface plane mappings** - not OOB R/W of kernel memory. `28` §3 is PROVEN that no kernel object lives in mapper 0. So the primitive alone cannot give kernel code execution, only cross-process surface corruption/leak (`48` §1, §5), and the privileged-consumer link is SHAPE at best (`48` §6).
- Therefore "OOBRW from Scaler" fits our proven primitive only if one of these is true:
  1. Huy describes the DMA-level OOB loosely (it is OOB R/W, from the Scaler kext) and the chain's real kernel step is elsewhere (AVE) - shape (d);
  2. "OOBRW" includes the **Comm-API kernel-heap** OOB (`44` §2-§3), which *does* touch kernel memory and is the better match for the advisory's "corrupt kernel memory";
  3. the surface OOB is used to corrupt a privileged consumer's surface (a decoder's reference frames or a daemon's buffers) - shape (a)/(b), all SHAPE.
- What it does **not** fit: a claim that the surface-mapping primitive alone corrupts kernel memory. That is REFUTED by `28` §3 / `48` R6.

So: our primitive is exactly the "OOB" and "RW" words, but the "from a kext named Scaler" only becomes a *kernel* primitive through the Comms family or through composition with AVE. This is the honest fork.

---

## 5. Recommendation and next steps

**Top shape: (a) framed by (d)** - M2S supplies a foreign-surface write/leak, AVE is the kernel stage.
Concretely, test the UCInfo-arming hypothesis first because it is the one link that closes a proven
gap rather than adding a new one.

Ordered plan (device steps are the owner's; static steps are mine):

1. **Static, cheap, decisive for (a):** trace whether the AVE plugin's UCInfo IOSurface (SID from
   `AVE_SurfaceMgr::CreateSurface`) can ever be a mapper-0 target - i.e. is any surface ID ever shared
   between an AVE session and an M2S transform in the daemon/app? If no sharing exists, (a)'s
   UCInfo variant is dead and (a) reduces to decoder-surface corruption (`48` R1/R2).
2. **Static, decisive for (c):** intersect AVE's write destinations (SVERC entries, pClient,
   UCInfo-adjacent) with IOSurface plane/mapper-0 backing. Expected empty -> (c) REFUTED.
3. **Static, cheap for (e):** kext-name census `*caler` across 27.0/27.2/27.3 -> only M2S.
4. **Device, safe, for (b) and the read arm:** run the read-direction transform (inflate SRC, natural
   DST) against an adjacent daemon-owned surface; dump and scan for kernel pointers. This is the
   missing adjacency oracle `48` §7.4 asks for, and it is non-crashing (read only, no pitch past
   guard in the write direction).
5. **Device, risky, for (a):** only after 1 says the UCInfo surface is reachable: one jump cell with
   the UCInfo victim and panic-oracle. Bounded, one boot, reboot after.
6. **Priority check on the advisory reading:** if "OOBRW from Scaler" is kernel-memory, the real M2S
   target is the Comm-API family (`44` §3.3), so a watchpoint on `request+0xed0/+0xfd8` during a
   transform would settle the M2S CVE identity better than more surface-DMA work. That is a device
   step too.

If only one thing is done: **step 1** - it decides whether the interlocking (a) story is even possible,
and it is pure static work.

---

## 6. Limits

- No device access in this lane; all device claims are quoted from `25`/`00` with their own receipts.
- The CVE-to-check mapping is UNMAPPED in every source (`42` §0, `44` §5, `57` §0); every "best explains"
  statement here is SHAPE.
- Huy Nguyen's "OOBRW from a kext named Scaler since iOS 26" is a paraphrase from an NDA chat, not an
  artifact; it is used only to rank shapes, never as proof.
- The M2S Comm-API kernel-heap OOB is a candidate, not a proven OOB; the surface-DMA OOB is proven but
  kernel-confined. The composition chain is therefore SHAPE end-to-end.
