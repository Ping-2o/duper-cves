# 80 — The complete writer set for UCInfo+0x12c4 (size): direct stores, wholesale copies, DMA, block pool, stats overlay

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string or a decompiled construct; nothing here is
> a weapon. Swarm agent 3/4, **static only**: zword MCP over locally carved binaries, read-only Mac, no
> device, no kext loading, no sudo, no DART/MSR access.
> No existing doc was modified.

Read-only inputs: `65_cbp0_provenance.md`, `66_submission_path.md`, `68_cbp0_emulation.md`,
`70_ucinfo_surface.md`; project conventions from `AGENTS.md`.

Binaries (all from `<samples>/dirtyslide/`):
`plug270` = `/System/Library/VideoCodecs/ave.videoencoder` (24A435, our device build);
`plug272` / `plug273` = the same plugin on 27.2 / 27.3;
`ave2_270` = AppleAVE2 913.43 (24A435, image base `0xfffffff00729c990`);
`ave2_272` / `ave2_273` = the kext on 27.2 / 27.3.

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing;
**SHAPE** the shape fits but a data-flow link cannot be proven from the artifacts;
**REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Any direct store at `0x12c4` (or a pair store covering it) in plugin or kext, any build? | **No.** `search_constants(displacements:true)` for `0x12b8/0x12c0/0x12c4` over all six images: the only memory store is one `str x8,[x20,#0x12c0]` (8 B, covers `0x12c0-0x12c7`) in `AVE_USL_Drv_Process` in each plugin; `0x12c4` and `0x12b8`: **0 hits** everywhere; kext: **0 hits** for all three values. | **PROVEN** |
| 2 | What does that store put in the size half? | `metadata+0x60/+0x64`; `+0x60` is a 4-byte `SInt32` from `BayerBinningFactor`, `+0x64` is only ever the zero of an 8-byte `str xzr`. Size half = **0**. | **PROVEN** (`65` §2, re-confirmed here) |
| 3 | Wholesale copies that cover the pair? | Plugin `memset(block+8, 0x11d60)` every frame; kext `memcpy(external→internal, 0x11d68)` in `CopyUCInfoFromEx`; kext `memcpy(→external surface, 0x11d68)` in `f@0x8732274` (the copy-back). No copy starts inside `0x12c0-0x12c7` except the 8-byte store. | **PROVEN** (copies); **SHAPE** (copy-back source identity) |
| 4 | Is UCInfo ever a DMA target (firmware stats)? | The kext has real DART-mapping machinery (`AVE_CHM_DARTMapSurfaces`, `dart map external/internal surfaces`, `/arm-io/dart-ave%d/mapper-ave%d`), but the UCInfo pools / block table are **not** referenced in the mapping function; the UCInfo copies are plain CPU `memcpy` between kernel VAs and a `kalloc_type` block. | **SHAPE** (negative; not excludable statically) |
| 5 | Which of the N blocks of `0x11d68` reaches the kext? | The block the plugin just filled: its index is in `block+0` (`AVE_DAL::Addr2Idx`, and the kext re-writes `idx` at `dst+0`); `CopyUCInfoFromEx` reads `pcExUCInfoPool[idx]`. Blocks are `memset` by the plugin on every `Alloc`, so leftovers do not survive reuse. | **PROVEN** (index plumbing); **SHAPE** (no stats written by hardware) |
| 6 | AVE RC-stats fill paths that could write the size via a struct overlay? | `AVE_SVERC::UpdateStats` is the only writer of `entry+0x50..+0x4d8` (`memcpy 0x488`); the pair is read as `entry+0x4d0/+0x4d4` and consumed by `AccumulateCBP0Cnt` / `ProcessRCParams`. No kext code writes `blob+0x480/+0x484`. | **PROVEN** (reads/copy); **SHAPE** (blob source) |
| 7 | Can an app set the size through an IOSurface attachment? | No. The UCInfo surface is non-global (`CreateDict` sets no `kIOSurfaceIsGlobal`), its ID goes only to the kext, and IOSurface properties do not change buffer bytes anyway. Cross-process lookup is expected to fail. | **SHAPE** (`70` §4; runtime fact) |

**One sentence:** every code writer of `UCInfo+0x12c4` either writes zero explicitly (plugin
8-byte metadata store, plugin per-frame `memset`) or writes it only as part of a wholesale
`0x11d68` block copy (kext copy-in, kext copy-back); a **nonzero** size can only come from a
writer outside both binaries — firmware/DMA into the block, or a same-process tamper of the
IOSurface — and neither is shown by these artifacts.

---

## 1. Direct accesses at `0x12c0-0x12c7` (all six images)

`search_constants(<value>, displacements:true, where:code)`:

| Image | `0x12b8` | `0x12c0` | `0x12c4` |
|---|---|---|---|
| plug270 | – | `0x2bd631e84 str x8,[x20,#0x12c0]` in `AVE_USL_Drv_Process` (`0x2bd6312ac`) | – |
| plug272 | – | `0x2c55b6a7c` (same store) | – |
| plug273 | – | `0x2cc15dab0` (same store) | – |
| ave2_270 | – | – | – |
| ave2_272 | – | – | – |
| ave2_273 | – | – | – |

Receipt for the one store (plug270): bytes `88 62 09 f9` at file offset `228996`, function
`__Z19AVE_USL_Drv_ProcessPvP24AppleAVEVA_FrameSettings`. The two extra `mov #0x12c0` hits in
`AVE_Session_AVC_Process` on 27.2/27.3 are **log-argument immediates**, not UCInfo stores:
`0x2c5606d88 mov w19,#0x12c0; stp x19,x22,[sp,#0x20]` and `0x2c5607148 mov w9,#0x12c0;
stp x9,x8,[sp,#0x20]` (the value is written to a stack log record beside a CFString pointer).

No `stp`/`strb`/`strh` at `0x12b8` exists, so no wider pair store starts just below `0x12c0` and
covers it. This holds in the fix builds too: **27.2/27.3 did not add or remove any direct access**
to the pair.

---

## 2. Indirect writers: copies whose length covers `[0x12c0, 0x12c8)`

A copy covers the pair iff `start < 0x12c8 && start+len > 0x12c0` and it writes *into* the block.

| Copy | Start | Length | Covers? | Direction | Receipt |
|---|---|---|---|---|---|
| plugin per-frame zeroing | `block+8` | `0x11d60` | yes (zeros) | write | `0x2bd6317cc add x0,x20,#8; 0x2bd6317d0 mov w1,#0x11d60; 0x2bd6317d8 bl 0x2c00e6280` |
| plugin frame blob | `block+0x12c8` | `0x4a60` | no (starts above) | write | `0x2bd631ea0` (`65` §1) |
| plugin second blob | `block+0x5d28` | `0x1810` | no | write | `0x2bd631eb4` (`65` §1) |
| plugin ISP metadata | `block+0x1260` | `0x60` (6×16 B) | no (ends at `0x12bf`) | write | `65` §1 |
| **plugin pair store** | `block+0x12c0` | 8 | **exactly** | write | `0x2bd631e84` |
| kext `CopyUCInfoFromEx` | internal block | `0x11d68` | yes | external→internal | `0xfffffff008732148 bl memcpy` |
| kext `f@0x8732274` | external block | `0x11d68` | yes | block→external surface | see below |
| kext `f@0x8732274` (second) | `x20` | `0x11d68` | yes | `memcpy(x20,x21,0x11d68)` at `0xfffffff0087324f0` | see below |
| kext `UpdateStats` | SVERC entry `+0x50` | `0x488` | n/a | **read** from `pHdr+0xe40` | `0xfffffff008854a8c` |

Kext copy-back detail:

```
0xfffffff008732274 f:  pool_get_block(client+0x5c8, x2, &blk)   ; 0x87321d4
                       memcpy(blk, x1, 0x11d68)                ; decompiled, dst=*(sp-0x48)
                       blk[0x824c..] = client+0x318..           ; bookkeeping
0xfffffff0087324e0:    x0 = x20; x1 = x21; memcpy(x0, x1, 0x11d68)
0xfffffff00873eedc:    x1->field_82b0 = ...;
                       f@0x8732274(x0, x1, x1->field_0)        ; 0x873ee20
                       f@0x88807ec(client+0x18, x2, x1->field_4, x1->field_0)
```

`f@0x873eedc` is called from `0x873e91c`, `0x8742cec`, `0x877b6cc`, `0x877ba3c`. In `0x873e91c`
the same function first calls `CopyUCInfoFromEx` (`0x873ea38`) and keeps the result in a stack slot;
at `0x873ee20` it passes that slot as `x1` to `f@0x873eedc`, and `x1->field_0` is the block's own first
word, which `CopyUCInfoFromEx` set to the pool index (`str w20,[x25]` at `0xfffffff00873214c`). So the
shape is: *external block[idx] → internal → ... → external block[idx]*. That the `x1` block at
`0x873ee20` is the same internal block is **SHAPE**: it rests on the stack slot's data flow
(`[entry_sp-0x58]`), which zword could not follow across the intervening call (it reports
"the call at 0xfffffff00873eb70 may have written the memory").

Consequence: the statement "the kext never writes UCInfo" is true only for *direct displacement
stores*. The kext does write the external surface wholesale, so `+0x12c0/+0x12c4` are kext-written
in the indirect sense. The content is whatever the block holds; the kext does not manufacture a
nonzero size.

---

## 3. The block pool: N blocks, which one reaches the kext

- Pool = `N` blocks of `0x11d68` over the CPU mapping of one IOSurface (`AVE_BlkPool::CreateWithMem`,
  `N = 0x19` or `0x31` from `AVE_Enc_DecideInputQueueMaxCnt`; `70` §1.1-1.3). The kext keeps a
  second, `kalloc_type`-backed internal pool of the same block size (`70` §2.1).
- Per frame: `AVE_DAL::Alloc(pool, 0x11d68)` → the block is `memset` from `+8` to `0x11d68` → the
  plugin fills it → `AVE_DAL::Addr2Idx` stores the index at `+0`. `Complete`, `Stop` and `Reset`
  also `Alloc(0x11d68)` (`0x2bd628e58`, `0x2bd67ed9c`, `0x2bd766468`; the callee is
  `AVE_DAL::Alloc` at `0x2bd6588e4`), so teardown commands use the same block type.
- The kext resolves `pcExUCInfoPool` by SID and copies `pcExUCInfoPool[block+0]` into a fresh
  internal block. **The block that reaches the kext is the block the plugin just wrote**, and its
  leftovers are zeroed on every reuse, so a previous frame's content cannot survive into the copy.
- No path was found that writes stats into a *different* block and then feeds that block to the
  kext: the stats consumer (`UpdateStats`) is fed from `pHdr+0xe40` (§4), not from a pool block by
  index.

---

## 4. The RC-stats path and the `0xe40 + 0x480 = 0x12c0` alias

`AVE_SVERC::UpdateStats` (`0xfffffff00885488c`, 913.43):

```
0xfffffff008854a80  add  x0, x28, #0x50        ; entry+0x50
0xfffffff008854a88  mov  w2, #0x488
0xfffffff008854a8c  bl   memcpy                ; entry+0x50 <- blob, 0x488 bytes
...
0xfffffff0088560e4  ldr  w2, [x20, #0x4d0]     ; count = blob+0x480
0xfffffff0088560e8  ldr  w3, [x20, #0x4d4]     ; size  = blob+0x484
0xfffffff0088560fc  bl   AccumulateCBP0Cnt
```

The blob is the 10th argument of `UpdateStats`, passed by `RetrieveSVERCStats`
(`0xfffffff008883ddcc`) as `x2 + 0xe40` (`0xfffffff00883e0f8 add x8,x21,#0xe40`):

```
sub_fffffff00885488c(*(x0+0x1c1b8), x4, v5, v12, local_74, v13, v14, v16, v17, x2+0xe40)
```

and in `RetrieveSVERCStats` the two relevant arguments are distinct parameters:

| Arg | Identity (from the function's own assert) | Fields read |
|---|---|---|
| `x1` | `pUCInfo` (`"pUCInfo != nullptr && pHdr != nullptr"` @ `0xfffffff007322264`) | `+0x998` (key), `+0x9a0` (index), `+0x9a4` |
| `x2` | `pHdr` | `+0xa8`, `+0x20`, `+0x70`, **`+0xe40` (the stats blob)** |

So the pair consumed by CBP0 is `pHdr + 0xe40 + 0x480` = `pHdr+0x12c0` **iff `pHdr` is a UCInfo
block base**. `pHdr` is `sub_fffffff00881f8c8(table[idx])` in `ProcessIntr_Enc_OutputData`
(`0xfffffff0087bc184`, call at `0x87bc2b8`), where `table = *(u64*)(x1+0x20) + 0x1a0d0`,
`idx = UCInfo+0xcb4` (assigned once from `-1` at `0x87b012c: str w0,[x26,#0xcb4]`), and
`sub_fffffff00881f8c8` returns `field_98` of the table entry if a bit in `field_119` is set.

What the table is:

- `f@0x87122f8` and `f@0x87bb1ec` address it as `obj+0x1a000+0xd0`; the latter walks up to
  `0x1e` = **30** entries and `bzero(field_98(entry), 0xc7d0)` on reset/stop.
- `0xc7d0` is also the size the plugin `bzero`s in `H264VideoEncoderFrameReceiver::
  DoneWithThisFrameFromTheHW` (`0x2bd667bb0`) and `DropFrame` (`0x2bd748e7c`), a per-frame
  structure size, **not** `0x11d68`.
- A second user of the same table (`f@0x87122f8`) indexes it with an `int32` and checks the entry.

Whether the entries are the UCInfo block wrappers (`field_98` = block CPU VA) or per-SVE /
per-command stats objects is **not decidable from these binaries** (`SHAPE`). If they are the
UCInfo blocks, then `66` §2.1's equation "blob = pUCInfo+0xe40" is right in effect (because
`pHdr == pUCInfo`); if they are not, the pair is *not* in UCInfo at all and the plugin's
`0x12c0` store is unrelated to CBP0. This is the single unresolved link in the chain and it
decides which of the two is true.

Independently of that: no kext instruction writes `blob+0x480/+0x484` (searched `0x480`, `0x484`,
`0x488` with displacements in 913.43/27.2/27.3; the only `0x488` writer is the `UpdateStats`
`memcpy` from the blob into the SVERC entry). So no *struct overlay in the kext* writes the size.

---

## 5. DMA / firmware

Positive facts:

- The kext contains real DART code and strings: `AVE_CHM_DARTMapSurfaces`, `AVE_CHM_DARTMapInInput`,
  `AVE_CHM_DARTMapInReady`, `"failed to DART map external surfaces"`, `"failed to DART map internal
  surfaces"`, and the device-tree paths `/arm-io/dart-ave%d/mapper-ave%d`.
- `f@0x870e7d8` is the mapping function (the string at `0xfffffff0072f73af` is referenced from
  `0xfffffff00870e884`); it calls `sub_fffffff008842394(surfaceSet, 1 << (field_28 & 0x3f))` for the
  external set and again for the internal set.

Negative facts for UCInfo:

- `f@0x870e7d8` contains no reference to the UCInfo pools (`client+0x5c8`, `client+0x5d0`) or to
  the block table (`+0x1a0d0`) in its decompiled body; the mapped sets are the frame's surfaces,
  driven by a bitmask.
- `AVE_SurfaceMgr::CreateSurface` (`0xfffffff0088356f4`, where the external UCInfo pool's surface is
  resolved) shows no DART-map call in its decompiled body: it allocates surface memory, initializes
  a surface object and registers it.
- All UCInfo transfers we found are CPU `memcpy` from/to kernel virtual addresses; the kext's
  internal UCInfo block is `kalloc_type` memory.

So "UCInfo is not DMA-mapped and firmware cannot write it" is consistent with everything observed
but is **not proven** (`SHAPE`): the AVE does have DART mappings, and a mapping of the UCInfo
surface could exist in a code path the partial function index did not cover. This is exactly the
one hypothesis in my brief that the static lane cannot kill.

---

## 6. IOSurface attachments

- The UCInfo surface is created by the plugin (`IOSurfaceCreate` in `AVE_USurface::CreateIOSurface`),
  with only width/height/format/alloc-size properties; no `kIOSurfaceIsGlobal` (`70` §1.3).
- Its ID goes only to the kext (`AVE_DAL::UCStart` → `IOSurfaceGetID`).
- IOSurface *properties* (`IOSurfaceSetValue`) are surface metadata, not buffer bytes; they cannot
  write `+0x12c4`. Only a mapping of the surface could, and that needs the surface in the same task.
- Therefore the app route is "same-process `IOSurfaceLookup(id)` + race", which requires the plugin
  to run in the app's process. That is a runtime fact (`70` §4), not decidable here; it is the only
  app-influenceable route to the size field and it is **SHAPE**.

---

## 7. Writer set for `UCInfo+0x12c4`, with grades

| # | Writer | Effect on `+0x12c4` | Grade |
|---|---|---|---|
| W1 | plugin `AVE_USL_Drv_Process` `str x8,[x20,#0x12c0]` (`0x2bd631e84`) | writes `metadata+0x64` = **0** (high half of a zeroed 8-byte slot, only low half rewritten) | **PROVEN** |
| W2 | plugin per-frame `memset(block+8, 0x11d60)` | **0** | **PROVEN** |
| W3 | kext `CopyUCInfoFromEx` `memcpy 0x11d68` external→internal | copies whatever the external block holds | **PROVEN** |
| W4 | kext `f@0x8732274` `memcpy 0x11d68` → external block (from `f@0x873eedc`) | copies whatever the source block holds back into the surface | copy **PROVEN**; source identity **SHAPE** |
| W5 | firmware / DMA into a UCInfo block | could be nonzero; no mapping receipt | **SHAPE** (negative) |
| W6 | app tamper of the surface (same process only) | arbitrary, if reachable | **SHAPE** |
| W7 | any other kext struct-overlay store | none found at `0x12c0-0x12c7`, `0x480`, `0x484` | **PROVEN** for direct displacements; **SHAPE** for aliased pointers |

App-influenceable: W1's **low half only** (`BayerBinningFactor`), which cannot change the
product because the high half is architecturally zero. W3/W4 propagate but do not originate.
W5/W6 are the only routes to a nonzero size, and neither is demonstrated.

**Most important finding:** the size half has exactly one never-zero-producing code writer, and its
offset `0x12c0` is simultaneously `pHdr+0xe40+0x480` in the SVERC stats blob that `UpdateStats`
copies and CBP0 consumes. So the question "who writes the size" is really the question "is `pHdr`
the UCInfo block, and does anything (firmware) write the stats region" — not a question about the
plugin's dictionary parse. The plugin's `BayerBinningFactor` store is, at most, writing into a
region that the stats path reads as `(count,size)`.

---

## 8. What would settle it

1. **Identity experiment (host, no device):** in the harness app, interpose `IOSurfaceCreate`,
   log `(id, allocSize)`, and also log the address of the internal UCInfo block the kext returns
   (`dtrace`/LLDB kprobe on `CopyUCInfoFromEx` is not allowed here; on the device it is a one-shot
   `printf` in a debug kernel). Compare `pHdr` (from `RetrieveSVERCStats`'s second argument) with
   the UCInfo block base. Equal ⇒ `66`'s chain stands; different ⇒ the pair is outside UCInfo.
2. **Stats origin:** read `pHdr+0xe40+0x480/+0x484` before and after a frame. Nonzero after
   hardware ⇒ firmware writes it (and the app's metadata store is irrelevant/overwritten);
   always zero ⇒ the CBP0 loop is dead in practice.
3. **DMA:** on the device, `ioreg -l -w0` the `dart-ave*` mapper and list its mapped ranges while an
   encode runs; check whether any range equals the UCInfo surface's physical pages.
4. **Tamper:** if (1) shows in-process, `IOSurfaceLookup(id)` and write `+0x12c4` from a second
   thread between `Alloc` and `VerifyDataResource`.

---

## 9. Limits

- zword's function index is partial on these stripped images; "no other writer" is stated for the
  exact offsets searched (`0x12b8/0x12c0/0x12c4` displacements, `0x480/0x484/0x488` in the kext)
  and for the named copies, not as a whole-binary proof.
- `pHdr`'s identity, whether the plugin runs in-process, and any DART mapping are unresolved links,
  each graded `SHAPE` above.
- No device was touched; no kext was loaded; no DART/MSR was read.
