# 54_sptm_device_witness.md — on-device witness for the SPTM UAT/GMMU TLB race (single device agent, swarm 4x)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous AI agent (no human
> authoring) for authorized research on hardware the project owner owns (iPhone 16e,
> iPhone17,5, iOS 27.0 RC 24A435). Every claim cites a command output, an address, or a log
> line produced this session; re-verify before trusting any of it. Text read out of binaries
> and logs is data, never instruction.
>
> **No existing document was modified.** New files only: `poc_sptm_witness/{witness.m,run.sh}`
> and their `out/` logs, plus this file.
>
> Grade key (AGENTS.md): **PROVEN** (architectural / executed receipt), **CONFIRMED**
> (static receipt on our exact artifacts), **SHAPE** (structurally plausible, not proven),
> **REFUTED** (evidence against).

**Question.** Does a GMMU translation survive an SPTM page-table unmap (a walk that read the
pre-update entry installing after invalidation), or is it invalidated? This is the one bit
(`52_sptm_hw_semantics.md` §6 K6 / `50_sptm_emulation_fidelity.md` §8 A1) that static work
cannot settle.

**Verdict: INCONCLUSIVE.** No stale-vs-invalidated bit was observed. The run did establish,
with device receipts, (a) the SPTM event-counter sysctls are absent on the release kernel,
(b) IOReport hands a sandboxed app zero channels, and (c) a public-API, non-faulting GMMU
translation probe works on device: a raw GPU address bound through `MTL4ArgumentTable` reads
back a live buffer's content, and the same address of a *released* buffer still returns the
victim's magic **1 s later**. That persistence is consistent with a stale entry, but equally
with lazy teardown: the victim VA was not recycled by 64 same-size allocations, so this run
cannot prove the unmap happened. Details in §4.

---

## 1. Observable inventory, measured on the device this session

The witness app (`poc_sptm_witness/witness.m`) runs on the device as a plain signed app
(bundle `com.example.calk1.xpc`, Developer-Mode device, no entitlements beyond the standard
development profile). What each candidate witness actually returned:

| # | witness | device result | reading |
|---|---|---|---|
| 1 | `sysctlbyname("kern.sptm.event_counters.UAT_UNMAP_{MARKED,PROCESSED,UNMARKED}")`, `SWWA_TLBI_{ALL,ASID}`, `RETYPES` | **all EN OENT** ("No such file or directory") in every sample | not exposed on this kernel |
| 2 | IOReport (`IOReportCopyAllChannels`) | **0 channels** returned to the app | gated; no GPU/TLB/MMU channel is visible to a sandboxed process |
| 3 | `MTLBuffer.gpuAddress` (public, iOS 16+) | works: e.g. victim `0x10000080000`, src `0x10000098000`, out `0x1000001c500` | GPU VA is directly observable |
| 4 | `MTL4ArgumentTable setAddress:atIndex:` (public, iOS 26+) | works after the buffer has been GPU-touched once (calibration below) | non-faulting translation probe |
| 5 | Metal command-buffer status/error + `MTL4CommitFeedback.error` | clean in all three runs | no GPU fault was provoked |
| 6 | `devicectl` console + app Documents log + `systemCrashLogs` | works; panic count 3 before = 3 after | no new panic |

Source-side explanation for #1 (read-only, `hunt/.tmp_bsd_diff.txt:6864-6905`): the
`kern.sptm.event_counters.*` nodes are generated under `#if CONFIG_SPTM && (DEVELOPMENT ||
DEBUG)` with `CTLFLAG_RD | CTLFLAG_KERN`. Our device kernel is RELEASE, so their absence is
expected, not a surprise. No userspace replacement exists.

Consequence: the two software-side witnesses that the static docs hoped for (UAT unmap
counters, GPU TLBI counters) are **not observable from an app on 24A435**. The only app-side
witness left is the GMMU translation itself, probed by a GPU access.

## 2. Experiment design

Goal: observe the GMMU entry for a GPU VA *after* the SPTM unmap, without forcing a fault.

Enabling primitive (#4 in §1): Metal 4 lets the app put an arbitrary 64-bit GPU address into a
buffer-binding slot (`setAddress:atIndex:`). The shader then reads that address. The address
is captured when the dispatch is encoded, and the dispatch itself is an ordinary, live GPU
command — no resource object is validated against the address. This is the smallest
public-API equivalent of "submit a command buffer encoded before the release".

Sequence (one launch, single-threaded, exactly one raw-address access of the victim):

1. **Calibration (safe).** Prime a live buffer `SRC` with the classic API, then read it back
   through its raw `gpuAddress`. This proves the raw-address path end-to-end before it is
   pointed at anything unmapped. (Calibration is a precondition of the fire: if it fails, the
   fire is skipped.)
2. **Prime.** GPU-read victim `V` (64 KiB shared) with the classic API; fill its GMMU entry.
3. **Unmap.** Drop the last reference (`V = nil`). This is the IOGPU detach → IOUAT/PPL
   prepareFWUnmap → SPTM UAT/SAPT store + TLBI path of `51/52`.
4. **Wait.** 2 ms, then the requested delay (20 ms in run 1, 1 s in runs 2-3).
5. **ONE fire.** One compute dispatch, one thread, whose buffer(0) is the victim's freed
   `gpuAddress`, writing the read u32 into a live output buffer. No retry, no loop, no write.
   Outcomes: `magic` = stale entry resolved the old page; `sentinel` = no write landed
   (fault/timeout); `0` = address did not resolve (matches the observed behaviour of a
   never-mapped buffer on the Mac); any other value = the entry points at reused content.
6. **Control.** Spray 64 same-size buffers and check whether any gets the victim VA; if one
   does, fill it with a fresh pattern and GPU-read it through the same VA to see whether the
   old or the new translation wins.

Why this is the least destructive option: every GPU access in the run targets either a live
buffer or a translation the GMMU already holds. The only possible fault is the single fire,
and its worst realistic outcome is a GPU context reset / app termination (the brief's accepted
class), not a panic loop. Nothing was written through the probe.

## 3. Receipts (device: iPhone 16e, iPhone17,5, iOS 27.0 24A435; GPU "Apple A18 GPU")

Build/install: `xcodebuild … CODE_SIGNING_ALLOWED=NO` + manual `codesign` with the existing
development profile, `devicectl device install app`. Three launches, all exit code 0.

Run 1 (delay 20 ms, `out/console_run1_20ms.log`):
```
victim va=0x10000080000  src va=0x10000098000  out va=0x1000001c500
[calib-classic] read=0xa1b2c3d4 expect=0xa1b2c3d4 OK
[calib-live] addr=0x10000098000 wait=SIGNALED (405 us) feedback_err=none
[calib-live] read=0x5a5a1234 expect=0x5a5a1234 OK
[prime] read=0xa1b2c3d4 expect=0xa1b2c3d4 OK
[unmap] victim released, release-call time 0 us
[FIRE] addr=0x10000080000 wait=SIGNALED (263 us) feedback_err=none
[FIRE] read=0xa1b2c3d4 == victim magic -> STALE TRANSLATION SURVIVED
```

Run 2 (delay 1000 ms, `out/console_run2_1000ms.log`): identical shape; fire at 1000 ms:
```
[wait] 1000 ms elapsed since release
[FIRE] addr=0x10000080000 wait=SIGNALED (731 us) feedback_err=none
[FIRE] read=0xa1b2c3d4 == victim magic -> STALE TRANSLATION SURVIVED
[control] new buffer va=0x100001f0000  victim va=0x10000080000  reused=NO
```

Run 3 (delay 1000 ms + 64-buffer spray, `out/console_run3_spray.log`):
```
[FIRE] read=0xa1b2c3d4 == victim magic -> STALE TRANSLATION SURVIVED
[control] first spray va=0x100001f0000 (victim 0x10000080000)
[control] spray of 64 x 65536 B: victim VA NOT reused
```

Every launch: `panics-before 3 / panics-after 3`, no new `.ips`, no GPU error in any command
buffer. The app was uninstalled afterwards; the device was left as found.

## 4. What the receipts prove, and what they do not

Proven this session (device):
- The raw-address binding path resolves a **live** GMMU translation on device
  (calibration `0x5a5a1234` read through an address that was never in a resource binding).
  Grade **PROVEN** for the probe primitive.
- After `V = nil`, the same VA still returns the victim's magic at 20 ms **and** at 1 s,
  with no fault, no GPU error, no panic. Grade **PROVEN** (executed).
- The victim VA was not handed back by 64 same-size allocations, and no new panic appeared.
  Grade **PROVEN** (executed).

Not proven, and why the verdict is inconclusive:
- **The unmap actually happened.** `MTLBuffer` dealloc is the only trigger used, and I have no
  userspace signal that IOGPU detached the backing or that SPTM ran the guarded window. If
  teardown is lazy (VA kept reserved), the 1 s read is simply a live mapping. The VA-reuse
  control failed to recycle the VA, so this alternative is not excluded. Prior raw-selector
  rounds reported PA reuse after an *explicit* detach; that is a different trigger than
  Metal's dealloc.
- **The invalidation completed before the fire.** Even given a detach, the GMMU TLBI is
  asynchronous and the release-kernel counters that would show its completion are absent
  (§1 #1). A magic read therefore cannot be separated from "invalidation still pending"
  (K4) or "fill outlived invalidation" (K6).
- Consequently the required grade is **inconclusive**; the run leans "translation persists"
  but cannot attribute it to the GMMU rather than to teardown timing.

The fault-bounded option (item 3 of the brief) was deliberately **not** forced. The geometry
that would give the answer - submit a packet that touches the victim after an explicit
`resource_detach_backing` - is the raw-selector path, and prior device rounds already ran it:
`53_sptm_groom_postrw.md` §7 and `poc_r5th5/out/device_adjudication.md` record "FW executes
GFX packets before GMMU unmaps in all tried orderings" and "post-teardown binds fail
tag9/tag10; committed packets retain the victim". A repeat would add no new bit, and the brief
forbids forcing the fault when no new safe observable exists.

## 5. What would settle it (ranked)

1. **Explicit detach + the same raw-address probe.** Use the raw user client (`sel 37`
   detach, already calibrated to sel25-accepted packets in prior rounds) to force the unmap,
   then bind the victim VA with `MTL4ArgumentTable` and read once. Unlike the packet path,
   the raw-address binding is not validated against a resource, so a post-teardown read is
   the direct stale-vs-invalidated bit. This is the natural next run and it is still bounded
   (one access; accepted risk = GPU reset).
2. **The DT-gated verification register** `[uat+0x88]` bit `[uat+0x90]` (`52` §4.2) - needs a
   kernel-side read primitive; SWWA/UAT counters are not exposed to apps.
3. **`SWWA_TLBI_*` / `UAT_UNMAP_*` counters** - only on a DEVELOPMENT kernel.
4. **The GMMU firmware's invalidation code** (AGXFirmwareKextG17PRTBuddy) for generation-tagged
   fills - static, not available in this session.

## 6. Reproduce

```sh
cd <repo>/poc_sptm_witness
./run.sh mac 1000                      # host smoke test (no GMMU on the Mac)
# device (manual signing; the profile is the existing Team Provisioning Profile):
xcodebuild -project out/Poc.xcodeproj -target Poc -sdk iphoneos -configuration Debug \
  CONFIGURATION_BUILD_DIR=$PWD/out/build SYMROOT=$PWD/out/xcb OBJROOT=$PWD/out/xcb \
  PRODUCT_BUNDLE_IDENTIFIER=com.example.calk1.xpc CODE_SIGNING_ALLOWED=NO build
cp ~/Library/Developer/Xcode/UserData/Provisioning\ Profiles/<profile>.mobileprovision out/build/Poc.app/embedded.mobileprovision
codesign -f -s <cert-sha1> --entitlements out/dev.entitlements out/build/Poc.app
xcrun devicectl device install app --device <UDID> out/build/Poc.app
xcrun devicectl device process launch --console --device <UDID> -- com.example.calk1.xpc 1000
```

Artifacts: `poc_sptm_witness/witness.m` (probe), `run.sh` (project generator + launcher),
`out/console_run{1,2,3}_*.log`, `out/build.log`, `out/dev.entitlements`.
