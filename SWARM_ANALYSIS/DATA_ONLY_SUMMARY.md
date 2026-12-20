# DATA_ONLY_SUMMARY - consolidation of the data-only attack swarm (19_data_only)

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> owner's devices and Apple's publicly-shipped firmware, aimed at coordinated disclosure.
> This file only summarises the seven reports in this folder; it modifies none of them.
> Every address below is quoted from one of those reports - re-verify before trusting.

**Inputs (read, unchanged):** `DATA_ONLY_STATE.md`, `OBJECT_GRAPH_REUSE.md`, `DATA_FLOW_GAPS.md`,
`WRITE1_ESCALATION.md`, `CACHE_SLIDE.md`, `CFDATA_TYPE_CONFUSION.md`, `G1_IMPACT.md`.

---

## 1. Verdict

One data-only class gave a usable **primitive**, none gave a usable **capability**. The RPU
count alias (G2) is the only PROVEN data-only control: four RPU-derived u16 fields overwrote a
caller stack slot and that slot was then branched through in our own process, with the 27.0 twin
faulting exactly on the planted value (`0x33334444aaaabbbb`) while the count-10 control kept the
sentinel intact - and 27.2 closes it with the array-C guard. Everything downstream of that
primitive is blocked: the same count machinery is the disputed route to backboardd's
`[sp+0x98]`/`[sp+0x38]` slots (SHAPE, not demonstrated in backboardd), the x22 type-confusion
read is real but only faults or hangs, the CFData type confusion is a clean abort and nothing
more, the write-1 primitive flips feature and debug booleans rather than permissions, the G1
pivot off-by-one is a confirmed overflow of dead metadata, and the dyld-cache slide - the one
address question that is settled - only makes cache addresses computable, never backboardd's
heap or stack. So: no address-free capability change, no leak back to the app, and no path yet
to presenting the frame.

---

## 2. Table

| class | report | strongest receipt | grade | ACE |
|---|---|---|---|---|
| RPU count alias: L8 fields overwrite array-A count, L10 indexes on it (G2) | `DATA_FLOW_GAPS.md` | Mac 27.0 twin `dv_harness98`, RPU L8 `0x243..0x245 = 11`: `sig=10 fault=0x33334444aaaabbbb pc=0x33334444aaaabbbb lr=0x100030a14`; count 10: "SAFE TARGET reached (sentinel intact)" | **PROVEN** (own process, 27.0 twin); fixed in 27.2 by C guard `0x18ef5bd18` and A guard `0x18ef5b6c0` | no |
| Pivot-count loop bound one past the per-layer stride (G1) | `G1_IMPACT.md` | `g1_harness counts={0,0,15}`: `changed 0x2140..0x2140 (1): 03`, `0x2168..0x222b (196 bytes)`; control `counts={0,0,14}`: `out+0x2140 = aa aa aa aa ...` | **CONFIRMED** overflow / **INERT** impact (no reader of the range) | no |
| Object-reuse and type-confused x22 | `OBJECT_GRAPH_REUSE.md` | `A=0x1e8ffa730 -> p=0x1845fec40 -> T=0x25503237f`, `[T+0x78]` invalid -> fault in `copySniffKeyFromStruct`; 10,062 of 10,062 decoded chains fault | TYPE-CONFUSION-READ **yes**; OBJECT-REUSE ACE **no** | no |
| CFData type confusion on the RPU attachment | `CFDATA_TYPE_CONFUSION.md` | `CMGetDMVersionLevelFromRPU` (`0x1992ef22c`, Mac): only `cbz x19` at `+68`, then `CFDataGetLength` `+76` / `CFDataGetBytePtr` `+88`; CFString gives `-length = 0x8fff` then `-[__NSCFString bytes]` throws -> abort | TYPE-CONFUSION **yes**; primitive **DoS only** | no |
| Non-pointer state after the overflow (mode, flags, counters, booleans) | `DATA_ONLY_STATE.md` | `op==4` selects the static-PQ branch at `0x1845edc78`; executed twin bytes `9f020071 e8c30291 05119f9a` at IOS-270 `0x1845ee474` = IOS-272 `0x1844daeac` = MAC-270 `0x18b07590c` | **DATA-ONLY ACE: NO** | no |
| Fixed-value byte write (`*byte = 1`) and refcount path | `WRITE1_ESCALATION.md` | `0x1845ed8f8 strb w9,[x8]` (x8 from `[x29,#0x30]`); 240 writable byte/word targets; `+1/-1` pair destroys only when the initial count is 0 (`0x1845ee450`, `0x1845c8cac-8cb8`) | **unknown** (no demonstrated escalation; capability flips confirmed; UAF conditional) | no |
| dyld shared-cache slide: per boot or per process | `CACHE_SLIDE.md` | 60 `.ips` from one boot `D6E8BC83-...`: `sharedCache.base=0x19C408000` for `Poc` and `videocodecd`; Mac slide `0xbab8000` in 5 fresh processes and Finder | **SETTLED** - per boot, shared, 15-bit (2^15) | n/a |

---

## 3. The positives

### 3.1 G2 - the main RPU count alias (PROVEN)

Array C's sixth record is written at index 5 (`0x18eed3ca8`, `0x18eed3cc0`) although the
increment was skipped, so its fields `0x243/0x244/0x245` land on `struct+0x7334`, which is
array A's count. The next L10 block reads that count *before* its own clamp
(`0x18eed3620 ldr w8,[x23,#0x334]`, `0x18eed3648 umull x8,w8,#0x1c`) and writes a record at
`A_base + count*0x1c`. The harness receipt in our own process shows the whole chain: with L8
count 11 the four marker u16 land on the caller's `C+0x98` and the process takes `sig=10` on
exactly `0x33334444aaaabbbb`; with count 10 the window is `C+0x78..0x87` and the sentinel
survives (`rc=52`). This is the swarm's only PROVEN end-to-end data-only control, and it is the
one that 27.2 (and 27.3) actually fixed.

### 3.2 The x22 type-confusion read (yes, but no capability)

The overflow rewrites saved `x22` completely - four independent u16 fields, so the attacker
chooses the whole 64-bit value - and `x22` is live afterwards (`0x1845edc18`, `0x1845edf40`,
`0x1845ee120`, `0x1845ee480`). Combined with the per-boot slide, a cache address is choosable,
so this is a genuine controlled-reference primitive. It is not a capability because every
consumer treats x22 as an object argument of an IOSurface C API, never as an isa or vtable, and
the bounded target scan found no non-faulting target: all 10,062 decodable chains fault at the
sniff dereference. Outcomes are crash, hang, or a silent transient lock word - nothing returns
to the app.

### 3.3 The write-1 capability flips

`strb` replaces a byte with `1`, so the primitive is a reduction for anything non-zero. The
QuartzCore census found 240 writable targets and flips exist: `CADeviceHasInternalBuild`
(`0x1e7024fb8`, internal-only branches), `gpu_access_allowed` (`0x1e3fdbc59`) and
`gpu_access_override` (`0x1e3fd90b8`), `accel_enabled` (`0x1e3fda921`),
`page_flipping_disabled` (`0x1e3fdbd1d`, DoS). None is a permission, entitlement or validation
byte - the census found no such name in writable QuartzCore data. The one real escalation shape
is arithmetic, not a boolean: a refcount low byte `B >= 2` becomes `1`, so a legitimate release
frees an object that still has `N-1` holders.

### 3.4 The shared per-boot cache slide (settled)

The kernel draws the slide once per boot (`read_random() % maxSlide`, `SLIDE_AMOUNT_MASK`) and
every process reuses it via `__shared_region_check_np`. Within a boot, cache addresses are
therefore computable from our app (`unslid_vmaddr + slide`) and identical in backboardd. Across
boots the slide changes, so harnesses must re-derive it. Per-launch ASLR still applies to the
app's own Mach-O and to non-cache dylibs.

### 3.5 G1 (confirmed but inert)

`v4[layer]` is checked only `< 0x10` (`0x18f067ba4`), the loop runs `v4[layer]+1` iterations
(`0x18f06ffb0`-`0x18f06ffc0`), and the layer stride `0xa8c` holds exactly 15 pivot slots of
`0xb4`. Pivot 15 therefore writes one layer further: layer 2 lands on `struct+0x2140`, proven in
our own process. It is inert because the only reader of the struct after parsing,
`CMGetDMVersionLevelFromRPU`, reads `+0x71cf` and `+0x73ad` - far above the written range - and
a scan of the full 27.0 CoreMedia disassembly finds no reference to `0x2140` or `0x1fa4`. The
same off-by-one survives 27.2 and 27.3.

---

## 4. The blockers that stay

1. **No address-free capability change.** Every candidate needs an address we do not have for
   the interesting target: the cache slide is known per boot, but backboardd's heap and stack
   are per launch (`OBJECT_GRAPH_REUSE.md` §5), and the pre-write value is unknown
   (`WRITE1_ESCALATION.md` §6). The one data-only control that needed no address (G2) only
   produced a crash in our own process.
2. **No leak to the app.** The confused ID is used internally, the copied CFType becomes an HDR
   float, output pixels go to the destination surface through the accelerator, and the `.ips`
   gives registers and a backtrace but not target memory (`OBJECT_GRAPH_REUSE.md` §6.3,
   `WRITE1_ESCALATION.md` §6). The only app-visible effect is backboardd's crash or restart.
3. **PAC per process for signed pointers.** Signed pointers cannot be transplanted between
   processes even with a known address; the `blraaz` callback at `0x1845ee4cc` is re-signed
   after the overflow and its target is produced at `0x1845ee45c`, so it is neither corruptible
   nor forgeable. Plain data pointers such as x22 are exempt from this limit - which is why the
   x22 read is real and the callback is not.
4. **Presentation of the frame is not solved yet.** The reports trace the frame to the
   tonemapped destination surface and no further; no path that hands that surface, or its
   contents, back to the app was found. Until one exists, the work stays a crash oracle.

---

## 5. What would change the verdict (falsifiers)

- **An in-process HDR entry.** Reaching `tonemap_surface_internal` (or the HDR path) in our own
  process would turn the backboardd-specific claims from SHAPE into PROVEN - the frame offsets
  `0x98`/`0x420`, the index-11 control of `[sp+0x98]` (`WRITE1_ESCALATION.md` §3), and the
  refcount contents of `D`.
- **A display path that presents the frame.** Any route that returns the tonemapped surface, or
  a value derived from the confused object, to the app would turn the x22 read into disclosure
  and the whole chain into a capability.
- **A consumed non-pointer field.** A length, table index or loop bound in HDRProcessing or the
  accelerator that is taken from the metadata without validation would upgrade G1 from inert
  and D1 (`HDRProcessingOperation` at `[sp+0x44]`) from a mode change to a primitive; the
  plugin was not reversed, so this is the largest unexamined surface.

Secondary falsifiers from the reports: `count_A` controllable to 8 or 11 (would make
`[sp+0x98]`/`[sp+0x38]` reachable, `OBJECT_GRAPH_REUSE.md` §1.3); a cache target with a valid
`[T+0x78]` and a CFDictionary at `[T+0x10]` containing the fixed key `0x1e901a580`; a 32-bit
heap-address oracle (would make the refcount low-byte UAF real); and backboardd's own Mach-O
(its `__DATA` was never analysed - the binary is not on this machine).
