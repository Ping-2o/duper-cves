# 51_sptm_reachability.md — the SPTM UAT/GMMU TLB-race: is it reachable from a sandboxed Metal app on 27.0?

> AI-generated security research (same notice as AGENTS.md). Subagent 2 of 4, stage-4 swarm, 2026-12-20.
> Static analysis only (this Mac). Re-verify every address before trusting it.
>
> **Inputs re-read (not modified)**: `analysis/uat_reachability_t8140.md`,
> `analysis/sptm_uat_gmmu_race.md`, `analysis/sptm_ppl_bypass_static_proof.md` §4, `docs/CURRENT_STAGE.md` stage-4 row.
> **New binaries analyzed this session** (<firmware-drive> drive was mounted after all, so this is the REAL iPhone image, not a
> macOS transfer): `24A435__iPhone17,5/kernelcache.release.iPhone17,5` and its fileset entries
> `com.apple.iokit.IOGPUFamily` (162.11) / `com.apple.AGXG17P`, plus the 24A435 dyld shared cache
> (`IOGPU.framework`, `AGXMetalG17P.bundle`). Toolchain: `zword` (Mach-O/kernelcache/class/dyld-cache queries),
> `ipsw macho disass`, a chained-fixup decoder written for this doc (`.ds_dispatch.py`, in the session temp dir).
>
> **Grades**: PROVEN = read instruction-level in OUR binary; CONFIRMED = strong convergent static evidence;
> SHAPE = mechanism plausible, not statically closed; REFUTED = checked and false.

---

## 1. Summary of the new receipts this session

| # | Claim | Grade | Receipt |
|---|---|---|---|
| 1 | `IOGPUDeviceUserClient::externalMethod` dispatches through a **56-entry `IOExternalMethodDispatch` table** (24-byte entries) selected by a per-connection byte | **PROVEN** | `externalMethod` @ `0xfffffff00a04d804`; tables @ `0xfffffff00829b758` / `0xfffffff00829b218`; `cmp w1,#0x37; b.hi` |
| 2 | **Selector 0x08 = `s_new_resource`**, present in BOTH tables | **PROVEN** | `.ds_dispatch.py` decode; entry `sel 0x08 -> 0xfffffff00a04b07c`, `stout=0xffffffff` |
| 3 | **Selector 0x25 = `resource_detach_backing`**, 0x26 = `resource_replace_backing_bytes`, 0x27 = `..._ranges` | **PROVEN** | entries point at thunks `0xa04bb90 / 0xa04bba4 / 0xa04bbb4` → `IOGPUDevice::resource_detach_backing` |
| 4 | The connection byte at +0x103 = **gpu-restricted entitlement check**; when set, selectors ≥ 0x1c (incl. 0x25–0x27) return **`0xe00002e2` (kIOReturnNotPermitted)** | **PROVEN (mechanism), CONFIRMED (entitlement name semantics)** | `strb w0,[x19,#0x103]` @ `0xa04d4d8` after `bl 0xa068e28`; `0xa068e28` tests `com.apple.private.gpu-restricted` then `com.apple.developer.gpu-restricted`; `0xa04cb48` returns `0xe00002e2` |
| 5 | `IOUAT prepareFWUnmap` (`0xfffffff00b3c115c`) is called **from AGXG17P** by `AGXGartG16` methods | **PROVEN** | kernel `callers`: `AGXGartG16::vmethod_51` @ `0xfffffff0085091a0` site `0xfffffff00850961c`; `AGXGartG16::vmethod_27` @ `0xfffffff00850a90c` site `0xfffffff00850ab50`; both `via_stub 0xfffffff00852d774` |
| 6 | `IOGPUResource::updateMappings` is reached from `IOGPUMappingCommand::execute` **and** `IOGPUCommandQueue::processKernelCommand` | **PROVEN** | callers of `0xa05b08c`: `0xa072264` (site `0xa0722d0`), `0xa07b33c` (site `0xa07c4e8`) |
| 7 | `IOGPUResource::detach_backing` calls `IOGPUMemory::detach` | **PROVEN** | callees of `0xa05ab8c` include `0xa046f9c`; `0xa06b4f8 -> 0xa05ab8c` |
| 8 | The sandbox **allows** the IOGPU connection and `IOGPUDeviceUserClient` for app-container processes | **PROVEN (profile text)** | `container` profile, `(iokit-connection "IOGPU")` + `(iokit-registry-entry-class "IOGPUDeviceUserClient")` under `iokit-open*` / `iokit-open-user-client` |
| 9 | The userspace GPU driver on our chip is **AGXMetalG17P.bundle**, which links `IOGPU.framework` and `Metal.framework` | **PROVEN (load commands)** | `image --image AGXMetalG17P` dependency list |
| 10 | `_IOGPUDevicePerformMapping` is driven by a **dedicated mapping thread** (`-[IOGPUMetalDevice launchMappingThread]` block invoke) | **PROVEN** | dyld-cache callers, site `0x20bf90a6c` |
| 11 | The exact public MTL call (`newBufferWithLength:`, `commit`, `release`) ↔ selector number correspondence | **SHAPE** | the MTL→IOGPU edge is ObjC/virtual and the IOGPU→trap edge is inside an unpinned subcache function; not closed statically |
| 12 | Every Metal app reaches the window | **CONFIRMED for the create/submit selectors; CONFIRMED-minus for detach** (detach is refused only for gpu-restricted clients) | §2, §3 |

**Correction to the earlier reachability doc** (`analysis/uat_reachability_t8140.md` §4.1): "no com.apple.*
entitlement observed on this path" is right for the *default* client, but there IS an entitlement-shaped
switch: `com.apple.private.gpu-restricted` (or `com.apple.developer.gpu-restricted`) **removes** the
detach/replace selectors (returns `kIOReturnNotPermitted`). It is a restriction, not a permission gate.

---

## 2. The API map: public Metal/IOKit call → kernel function

### 2.1 Layering (each hop with its evidence)

```
 app (sandboxed, no special entitlement)
   MTLDevice / MTLBuffer / MTLTexture / MTLCommandBuffer / MTLCommandQueue     [Metal.framework]
        |  (ObjC)
   AGXMetalG17P.bundle  (the G17P userspace driver; links Metal + IOGPU + IOKit)   [PROVEN load cmds]
        |  (C API / ObjC)
   IOGPU.framework  (IOGPUMetalDevice/Resource/Buffer/Texture/Heap, IOGPUDeviceCreate, ...)
        |  io_connect_method(connection, selector, ...)
   IOGPUDeviceUserClient::externalMethod  @ 0xa04d804                       [PROVEN]
        |  IOExternalMethodDispatch[selector]  (56 entries)
        +-- 0x08 -> s_new_resource          @ 0xa04b07c -> IOGPUDevice::new_resource @ 0xa069f20
        +-- 0x19 -> s_submit_command_buffers @ 0xa04b40c
        +-- 0x25 -> thunk 0xa04bb90 -> IOGPUDevice::resource_detach_backing @ 0xa06b4f8
        |                               -> IOGPUResource::detach_backing @ 0xa05ab8c
        |                               -> IOGPUMemory::detach @ 0xa046f9c
        |                               -> virtual [vtable+0xd0]  (driver-specific GPU unmap)
        +-- 0x26/0x27 -> resource_replace_backing_{bytes,ranges}
        +-- 0x34/0x35 -> group_add/remove_resources
   IOGPUCommandQueue::processKernelCommand @ 0xa07b33c
        -> IOGPUMappingCommand::execute @ 0xa072264
             -> IOGPUResource::updateMappings @ 0xa05b08c        [PROVEN callers]
   AGXG17P: AGXGartG16::vmethod_27 / vmethod_51
        -> IOUAT prepareFWUnmap @ 0xb3c115c  (PPL ioctl UAT_PPL_IOCTL_PREPARE_UNMAP)   [PROVEN callers]
        -> GFX firmware completes the unmap and issues the GMMU TLBI
```

### 2.2 The selector table (decoded, table B = default client)

`externalMethod` computes `&table[selector]` with 24-byte stride (`IOExternalMethodDispatch`), after
`cmp w1,#0x37; b.hi -> base-class externalMethod`. Table base is chosen by `field_103` bit 0:
`0xfffffff00829b218` when clear (default), `0xfffffff00829b758` when set (gpu-restricted).

Confirmed handler entries (table B; identical in table A where both are listed):

| sel | handler | notes |
|---|---|---|
| 0x06 | `s_new_command_queue` `0xa04ace4` | both tables |
| 0x07 | `s_delete_command_queue` `0xa04afe8` | both tables |
| 0x08 | **`s_new_resource`** `0xa04b07c` | both tables; structOut variable, requires `structureInputSize >= 0x58` |
| 0x19 | `s_submit_command_buffers` `0xa04b40c` | both tables |
| 0x25 | **`resource_detach_backing`** thunk `0xa04bb90` | table B ONLY (1 scalar in) |
| 0x26 | `resource_replace_backing_bytes` thunk `0xa04bba4` | table B only |
| 0x27 | `resource_replace_backing_ranges` thunk `0xa04bbb4` | table B only |
| 0x28 | `s_create_vniodesc` `0xa04bc04` | table B only |
| 0x2a | `s_create_io_command_queue` `0xa04bd64` | table B only |
| 0x2d | `s_submit_io_commands` `0xa04c11c` | table B only |
| 0x31 | `s_perform_io` `0xa04c5bc` | table B only |
| 0x34/0x35 | `s_group_add/remove_resources` `0xa04c7c8`/`0xa04c958` | table B only |

`s_new_resource` validates only: user client started (`+0x100` bit 0), `structureInput`/`structureOutput`
non-NULL, `structureInputSize >= 0x58`. No entitlement test (decompiled, §3).

---

## 3. Entitlement and sandbox checks along the path

**Kernel side (IOGPUDeviceUserClient).**

- `externalMethod` `0xa04d804`: the only tests before dispatch are `ldrb w9,[x0,#0x100]` (started) and
  `ldr x9,[x2,#0x10]` (an argument field must be 0). No entitlement check in the dispatcher.
- The per-connection byte `+0x103` is written once in `vmethod_186` (`0xa04d3e0`), at `0xa04d4d8`:
  `bl 0xa068e28; strb w0,[x19,#0x103]`. `0xa068e28` = `sub_0xa068378(dev,"com.apple.private.gpu-restricted")`;
  if false it checks `com.apple.developer.gpu-restricted` (cached flag at `+0x68/+0x70`) and evaluates the
  developer entitlement. It returns 1 when the process carries one of them.
- Consequence (PROVEN by the `csel` at `0xa04d870`): bit set → table A (`0x829b758`), where selectors
  0x1c–0x36 (except 0x23) plus 0x15/0x1b point at `0xa04cb48`, a one-instruction stub
  `return 0xe00002e2` (kIOReturnNotPermitted). Bit clear → table B (`0x829b218`) with the real handlers,
  including detach/replace.
- Every other entitlement string in IOGPUFamily is feature-scoped and does not sit on the resource path:
  `com.apple.private.ggdsw.GPUProcessProtectedContent` (`0xa05fb24`),
  `com.apple.private.agx.rt-priority-spi` (`0xa068174`),
  `com.apple.private.graphics-restart-no-kill` (`0xa068de8`),
  `com.apple.private.iogpu.disable_wired_collector` (`0xa06b718`),
  `com.apple.private.ioaccelmemoryinfo`.
- `IOGPUDeviceUserClient::start` (`0xa04a4dc`) does no entitlement check; it sets `+0x100` from a virtual
  call result. `stop`/`clientClose` (`0xa04d6c8`, `0xa04d618`) only tear down.

**Sandbox side (userspace).** In the 24A435 `container` profile (the base an App Store/3P app gets):
`(allow iokit-open* ... (iokit-connection "IOGPU") ...)` and
`(allow iokit-open-user-client ... (iokit-registry-entry-class "IOGPUDeviceUserClient") ...)`.
So the sandbox does not stand between a normal app and this user client.

**Net:** no gate for `s_new_resource` (sel 0x08) and no gate for `s_submit_command_buffers` (0x19);
`resource_detach_backing` (0x25) and the re-backing calls are open to any client that does NOT carry the
`gpu-restricted` entitlement. A normal sandboxed Metal app qualifies.

---

## 4. Single app or two parties?

Two senses of "two-party", both answered:

1. **Kernel/user split (the SPTM-vs-GMMU race proper)**: the SPTM side (PTE composition + TLBI) runs in the
   app's own syscall/IOKit context; the GMMU invalidation is performed by the **GFX firmware**, which the app
   also drives through its own unmaps. So the app is one process but the race is between two engines
   (SPTM on the CPU, GMMU in firmware) — exactly the shape the 27.2 Dekker gate serialises
   (`analysis/sptm_ppl_bypass_static_proof.md` §2–3, §6b).
2. **Who must issue the TLBI while the translation is stale**: the firmware processes the queued UAT unmap
   (`UAT_UNMAP_MARKED/PROCESSED/UNMARKED` counters; AGX string `AGXSecureGart::unmap Timed out waiting for
   FW to process secure unmap after %llu ns`). The app only has to (a) keep GPU work resident on the VA
   range (continuous command buffers touching the buffer) and (b) tear the resource down / re-back it at
   the same time. Both are ordinary Metal operations in one process; no second process, no privileged peer
   is needed.

What the app must do, concretely:
- create a resource (`s_new_resource`, sel 0x08),
- map it and submit GPU work that keeps touching its VA range (`s_submit_command_buffers`, sel 0x19 →
  mapping commands → `updateMappings`),
- while that work is in flight, release/replace the backing (sel 0x25/0x26/0x27) or detach at teardown,
  so the kernel walks the unmap path to `prepareFWUnmap` and the firmware issues the GMMU TLBI.

---

## 5. Determinism / window width

- **Window**: last stage-2 PTE store → TLBI = **30 instructions** statically, 21 executed in the sampled
  path (`sptm_ppl_bypass_static_proof.md` §6b; pre-fix twin 1 @ `0x270abab8`, 3 barriers vs 11 in the fix).
  The TLBI forms are Apple-impl `*osnxs` (non-synchronising) and there is **no completion poll** anywhere
  in the function, so the software cannot know whether the GMMU finished.
- **What widens it**: the PTE loop runs per page (many mappings = one long pre-TLBI stretch); a batch of
  unmaps (`fUnmapListCount < IOUAT_UNMAP_LIST_MAX_SIZE`); and any second CPU thread competing in SPTM
  (the mapping thread of IOGPU is a real second thread, §1 #10).
- **What makes an on-device attempt reliable**: many small resources (each unmap a fresh race trial),
  continuous GPU work pinned on the range (so the GMMU is actively invalidating overlapping ranges),
  parallel submit/release threads, and retry in a loop. The fix's **8.33 ms spin budget** (200,000 ticks)
  is Apple's own estimate that the peer can hold the window for a long time, which argues the race is
  routinely winnable, not exotic.
- **Not determinable statically**: the actual GMMU pipeline depth and hence the win probability per attempt.

---

## 6. What only a device can prove

1. That a GMMU invalidation can be made to complete *inside* the 30-instruction window on silicon
   (win rate per attempt, with real command-buffer pressure).
2. That the stale translation survives long enough for a GPU DMA to use it (no incidental
   firmware-side full flush or context switch in between).
3. Page-reuse timing: that the freed physical frame is re-typed into a PPL page while the GMMU entry is
   still live (the grooming step that makes the primitive useful).
4. Whether the `AGXSecureGart::unmap` firmware timeout (`%llu ns`) or channel resets fire first under
   heavy unmap load.
5. End-to-end: an app-driven repro that shows a write through a stale entry landing after the unmap.

## 7. Honest scope

- The **kernel-side chain is now statically closed at the selector level** (this doc): an ordinary
  `IOGPUDeviceUserClient` connection exposes create/submit/detach/replace, and the detach path reaches
  `IOGPUMemory::detach` and the driver unmap, while `prepareFWUnmap` is statically called from AGXG17P.
- The remaining static gap is the **MTL API ↔ selector** naming edge (§1 #11): the userspace IOGPU
  functions are ObjC/virtual and several land in subcache regions that were not pinned in this session's
  cache view. It does not affect reachability (the selectors are directly callable through the user client
  from any client code, and IOGPU.framework is the only caller needed).
- No device was touched; nothing was loaded, no kernel calls, no sudo.
