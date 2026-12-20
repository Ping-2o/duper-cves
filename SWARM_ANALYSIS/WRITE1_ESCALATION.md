# WRITE1_ESCALATION - escalating the fixed-byte write / refcount primitive in backboardd

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> project owner's device and Apple's publicly-shipped firmware, for coordinated disclosure.
> Analysis and documentation only: no weaponization, no payload against a non-owned system.
> Every claim is tied to an instruction address in a shipped binary, to a symbol in our
> extracted image, or is explicitly labelled **inferred / shape**. Re-verify before trusting.
>
> **Scope of this note.** It answers five questions about the CVE-2026-112688 write primitive:
> (1) exactly what a fixed byte write of `1` can flip in writable data; (2) whether any `0->1`
> target grants a capability (the DirtyCred-style angle); (3) the refcount arithmetic of the
> `[sp+0x98]` path and whether a UAF is reachable; (4) what the app can verify versus what is
> only inferred; (5) a grade.
>
> **Bases.** QuartzCore 27.0 `<UUID>` (`__TEXT` `0x1843e7000`,
> extracted at `qc_ext/QuartzCore`, also staged as `zword/samples/QuartzCore_27_0`, identical
> SHA-256 `23d734e1...`). Prior notes reused: `BACKBOARD_WRITE1.md`, `QUARTZCORE_CONSUMER.md`,
> `DV_RPU_GRAMMAR.md`. The public reference
> (`github.com/0xjohnnydev/CVE-2026-112688-backboardd`) is cross-check only.
>
> **Limit stated up front.** `backboardd`'s own Mach-O was not available on this machine (it is
> not in `rootfs_24A435*`, not in the system cryptex, and not in the dyld shared cache; only
> `BackBoardServices` and the BackBoard frameworks are). Everything below about
> backboardd's *own* `__DATA` is therefore a class-level statement, not a symbol census. The
> QuartzCore census is real and reproducible.

---

## 0. Answer in one paragraph

The primitive is `*byte = 1` (a byte **replacement**, not an OR) at an address whose low 32
bits are attacker-chosen and whose high 32 bits are inherited from a stack pointer, so the
target must be in the same 4 GB as backboardd's stack (`0x1_00000000..0x1_ffffffff` in the
reference receipt). A census of QuartzCore's writable sections finds 240 distinct
byte/word objects that code touches with `ldrb/strb`, dominated by *feature/capability
booleans*, *lazy-init guards*, *once tokens*, *lock words* and *debug-option bytes*. No
sandbox, entitlement, permission or "validated" byte exists among them. The closest thing to
a capability is `CADeviceHasInternalBuild` (grants internal-only branches) and
`gpu_access_allowed` / `accel_enabled` (enable accelerator paths). The refcount path is
**net-zero**: `ldaddal +1` followed by `ldaddal -1` only reaches the destroy path when the
count was **0**, so it cannot over-release a live object by itself; a UAF needs a
type-confused `D` or an object already at count 0 but still referenced. The byte write is
more interesting against a refcount **low byte** because `strb` replaces it: a count
`N < 256, N >= 2` becomes exactly `1`, and the next legitimate release frees an object that
still has `N-1` references. That is the only genuine DirtyCred-shaped escalation here, and
it is blocked by the missing heap-address oracle. **Grade: WRITE1-ESCALATION = unknown
(no demonstrated privilege escalation; capability flips confirmed; UAF path conditional).**

---

## 1. The primitive, the pointer's origin, and the window

### 1.1 Origin (verified)

In `CA::HDRProcessorInternal::tonemap_surface_internal` (QuartzCore 27.0 `0x1845ed340`):

```
0x1845ed894  ldr  x8, [x29, #0x30]    ; incoming bool* argument
0x1845ed8f0  cbz  x8, 0x1845ed8fc
0x1845ed8f4  mov  w9, #1
0x1845ed8f8  strb w9, [x8]           ; *x8 = 1
```

The caller (`CA::HDRProcessorInternal::create_surface_with_forward_dm`, `0x1845ef74c`)
initialises a stack byte to 0 (`0x1845f00d8 strb wzr,[sp,#0xea]`), passes `&byte` in the
outgoing slot `[Cc+0x20]` (`0x1845f02bc/0x1845f02c0`), and reads it back after the call
(`0x1845f07cc ldrb; cmp #1`). Because the callee's frame is `C = Cc - 0x400`
(`stp ...[sp,#-0x80]!`, `add fp,sp,#0x70`, `sub sp,sp,#0x380`), the slot is `C+0x420`.

So the *original* pointer is a stack address of a one-byte flag, high 32 bits = the stack's
high word. The public receipt records `sp=0x1040f0410` and target `0x1f9c49088`: both have
high word `0x1`, consistent with the 4 GB rule (not proof of the run's pointer value -
`BACKBOARD_WRITE1.md` §3).

### 1.2 What is in the window

For a `backboardd` thread stack in `0x1_04...`, the reachable window
`0x1_00000000..0x1_ffffffff` contains, from low to high:

| region | approximate location | writable? | notes |
|---|---|---|---|
| backboardd `__TEXT/__DATA` (main executable) | `0x100000000+slide` | `__DATA` yes, `__TEXT` no | not analyzed here (binary unavailable) |
| thread stacks | around `0x104...` | yes | the original pointer lives here |
| malloc zones / heap | grows upward from the executable | yes | refcounted objects live here |
| dyld shared cache (`0x180000000` unslid + slide <= `0x20000000`) | QuartzCore data at `0x1e05...`-`0x1e90...` | `__DATA`, `__DATA_DIRTY`, `__AUTH` yes; `__DATA_CONST`, `__AUTH_CONST` no | 15-bit ASLR slide, per process |

QuartzCore segment protections (this image): `__DATA` rw, `__DATA_DIRTY` rw, `__AUTH` rw,
`__DATA_CONST` r, `__AUTH_CONST` r, `__TEXT` r-x. A `strb` into a read-only page faults;
`__DATA_CONST`/`__AUTH_CONST` targets are therefore *not* usable for a surviving write even
though they are inside the 4 GB window.

The slide is the main address-knowledge problem: the cache is slid **per process**, so the
app knows its own QuartzCore slide but not backboardd's (up to `0x20000000`, page
granularity -> ~2^15 candidate pages; `QUARTZCORE_CONSUMER.md` §11.1, `KREAD_ASSISTED_PAC.md`).

### 1.3 Semantics of the write: replacement, not OR

`strb` writes the whole byte:

```
before:  b7 b6 b5 b4 b3 b2 b1 b0
after :  0  0  0  0  0  0  0  1
```

Consequences used throughout:
- If the byte was `0`, it is a clean `0->1` bit set.
- If it was non-zero, all bits except bit 0 are **cleared**; e.g. `0x05 -> 0x01`,
  `0xff -> 0x01`. For masks, flags and refcounts this is a *reduction*, not an increment.
- The value is fixed; only the address is chosen.

---

## 2. What write-1 can flip in writable data (QuartzCore census)

Method: `nm -m` for all symbols in `__DATA*`/`__AUTH*`, then scan `otool -tV` for
`adrp xN,<page>` followed by `ldrb/strb wM,[xN,#off]` resolving into a symbol. 240 distinct
objects are touched this way in QuartzCore 27.0. The classes:

| class | count / examples (unslid vmaddr) | `0->1` meaning | consequence |
|---|---|---|---|
| lazy-init guard bytes (`__ZGV*`) | 85, e.g. `0x1e3fdaa98 __ZGVZ20get_setters_for_typeI...Layer...E9layer_map` | "already initialised" | later calls skip init and use the zero-initialised object |
| `dispatch_once` tokens | e.g. `0x1e3fda300 __ZL23hdrprocessing_init_once`, `0x1e7021358 __ZL10accel_once` | not a valid "done" value; `1` looks like in-progress | contending threads wait forever (deadlock) |
| feature/capability booleans | ~150, e.g. `0x1e3fda921 accel_enabled`, `0x1e3fdbc59 gpu_access_allowed`, `0x1e7024fb8 CADeviceHasInternalBuild`, `0x1e3fdb970 CADeviceIsSystemSessionClient`, `0x1e3fd8ff9 force_disable_all_compression`, `0x1e3fdbd1d page_flipping_disabled` | enables/selects a path | feature enable, mode switch, or DoS - see §4 |
| lock words | e.g. `0x1e3fd8ec8 IOMFBDisplay::_displays_lock`, `0x1e7020648 Transaction::transaction_lock` | `0 = free`, `1 = held` | taking a free lock permanently -> deadlock |
| counters (low byte) | e.g. `0x1e3fd8e98 _compressed_display_count`, `0x1e7026530 Render::Object::instance_counts`, `0x1e3fd9a58 CGL::_released_objects_count` | +1 if low byte 0; else forced to 1 | arithmetic corruption; only useful if consumed as a bound |
| debug option bytes | ~50 at `0x1e702516c..0x1e70251ac` (`_ca_debug_options`) | enables a debug/diagnostic branch | mostly DoS/noise; some change rendering paths |
| padding / string / pointer bytes | remainder | usually shifts a pointer by `+1` or changes a name | crash |

Verified example of the guard class (`__Z20get_setters_for_typeIN2CA6Render5LayerEERKDav`,
`0x18463b06c`):

```
0x18463b080  add   x8, x8, #0xa98        ; &__ZGV...
0x18463b084  ldaprb w8, [x8]             ; acquire-load guard byte
0x18463b088  tbz   w8, #0, 0x18463b098   ; 0 -> acquire/init
0x18463b094  retab                      ; 1 -> return uninitialised static
0x18463b0a0  bl    0x188145a70          ; __cxa_guard_acquire
```

Writing `1` before initialisation makes every later caller take the `retab` path with the
static object still zero-filled.

What the primitive **cannot** do to any of these: clear bit 0, choose a different value,
write more than one byte, reach the high 32 bits of its own target, or write to a read-only
page without faulting.

---

## 3. New: the RPU can deliver several writes, and the `[sp+0x98]` slot is fully controllable

This is derived from the validated grammar in `DV_RPU_GRAMMAR.md` (proven in our own process
on the macOS 27.0 twin, §7 there) applied to the QuartzCore 27.0 frame layout. Marked
**SHAPE** for backboardd until the frame is reproduced there.

Notation: `C` = `sp` at the CoreMedia `bl`; `struct = C - 0x73e4`; the Level-10 element for
array-A index `n` starts at `element(n) = struct + 0x7338 + n*0x1c = C - 0xac + n*0x1c`, and
its first store is at `element+4`. The tail fields (`0x261..0x264`) are four attacker `u16`s
at `element+0x10, +0x12, +0x14, +0x16`, pulled when field `0x25c >= 0x13`.

**`[sp+0x98]` (the `D` path):** `[sp+0x98] = C+0x98 = element(11)+0x10`. Index `11` puts
`0x261..0x264` exactly on the 8-byte slot:

```
0x261 -> C+0x98 0x99
0x262 -> C+0x9a 0x9b
0x263 -> C+0x9c 0x9d
0x264 -> C+0x9e 0x9f
```

So `C` can be an arbitrary 64-bit value assembled from four `u16` fields - **the full-pointer
controllability that `QUARTZCORE_CONSUMER.md` §10.6 listed as a falsifier is satisfiable for
this slot.**

**`[Cc+0x20]` (the write-1 `bool*`):** `Cc+0x20 = C+0x420 = element(43)+0x18`. Index `43`
covers `C+0x408..C+0x423`, so only the low 32 bits are replaced:

```
0x263 -> C+0x420 0x421      (low 32 = 0x263 | 0x264<<16)
0x264 -> C+0x422 0x423
```

which reproduces the public "low 32 bits only" observation from the grammar.

**Multiple writes in one RPU:** after five Level-8 blocks array C's count is `5`; the clamp
`cmp #4; b.hi` skips only the increment, so *every later Level-8 block writes again at index
5* and can re-program the Level-10 count. Sequence: `5 x L8`, `L8 pivot=11`, `L10` (writes
`[sp+0x98]`), `L8 pivot=43`, `L10` (writes the `bool*` low half). The count is re-read by each
Level-10 block (`0x18eed3620 ldr w8,[x23,#0x334]`), so each write uses its own pivot.
Caveats: the CRC must cover the final payload; both writes land in the same invocation;
the exact backboardd frame offsets (`0x98`, `0x420`) are from our 27.0 static analysis and
the `0x73e4` struct base from the macOS twin.

---

## 4. The DirtyCred-style angle: is there a `0->1` capability target?

### 4.1 What DirtyCred needs, and why this primitive is not it

DirtyCred (CVE-2022-2588 family) is a *pointer swap*: free a credential object and reclaim
its slab with a lower-privileged one (or vice versa) so a dangling reference now points at a
different `struct cred`. It needs a **write of a pointer** (or a reclaim of a freed object),
not a one-byte constant write. The write-1 primitive cannot write a pointer, cannot write
more than one byte, and cannot choose its value. The credential itself lives in kernel memory,
which a userspace daemon write cannot reach. So **DirtyCred proper is not reachable**;
the only DirtyCred-shaped residue is reference-count manipulation (§5).

### 4.2 Capability-flavoured `0->1` targets actually found (QuartzCore)

| address | symbol | how `1` is consumed | capability gained | security weight |
|---|---|---|---|---|
| `0x1e7024fb8` | `CADeviceHasInternalBuild::internal` | compared `== 1` in `-[CAContext initWithOptions:localContext:]` (`0x18451e164`, gated further by a counter `>= 0x201`) and tested `tbz #0` in `-[CASecureFlipBookLayer forceTransitionToState:]` (`0x18467cc50`) | internal-only branches/debug behaviour on a customer build | **medium** - internal-only code is the least hardened code |
| `0x1e3fdbc59` | `gpu_access_allowed` | `ldrb` + bit 0 in `CAIOSurfaceIsAcceleratable` (`0x1847d0b18`) | surface becomes accelerator-eligible | low-medium - later size/format checks still run |
| `0x1e3fd90b8` | `gpu_access_override` | skips the `gpu_access_allowed` check entirely | accelerator eligibility without the pref | low-medium |
| `0x1e3fda921` | `accel_enabled` | `tbnz #0` in `-[CALayer _display]` (`0x1844d15d8`) and `tiled_layer_render` (`0x18466a764`) | forces accelerated backing | low |
| `0x1e3fdb970` | `CADeviceIsSystemSessionClient::enabled` | `cmp #1` in `CARenderServerGetServerPort` (`0x1843ff31c`) | selects the system-session server-port path | low-medium, unproven |
| `0x1e3fd8ff9` | `force_disable_all_compression` | read by `CADeviceUseCompression`, `CADeviceUseFramebufferCompression`, ... | forces uncompressed buffers | low (behaviour change) |
| `0x1e3fdbd1d` | `page_flipping_disabled` | `cmp #1` in `IOMFBDisplay::can_update_` (`0x1844359c8`) | disables page flipping | **DoS** (display freeze) |
| `0x1e3fdc225` | `Render::Server::_stopping` | server loop state | stops the render server | DoS |

No target named `secure*`, `trust*`, `permit*`, `entitle*`, `authoriz*`, `privileg*` or
`validat*` exists in writable QuartzCore data (the secure-mode machinery is code plus heap
per-context state; its globals are only locks and log once-tokens). So within the one image we
can actually analyze, **write-1 grants features and debug modes, not a security capability.**

### 4.3 What remains unanalyzed

backboardd's own `__DATA` could contain server-state booleans (secure-mode enable, client
trust, display ownership) that we cannot name without the binary. That is the only place a
true "permission bit" could hide, and it is **not verified either way** here.

---

## 5. Refcount arithmetic (`[sp+0x98]` path)

### 5.1 The sequence (verified instructions)

```
0x1845ee440  ldr  x28,[sp,0x98]        ; C (corrupted)
0x1845ee444  ldr  x8,[x28,0x58]        ; D = *(u64*)(C+0x58)
0x1845ee448  add  x8,x8,0x18
0x1845ee44c  mov  w9,1
0x1845ee450  ldaddal w9,w8,[x8]        ; old = R; R = R+1
...
0x1845ee4cc  blraaz x8                 ; release_hdr_iosa_param(D)
```

and inside `CA::IOSAManager::unref` (`0x1845c8ca4`):

```
0x1845c8ca8  mov  w9,#-1
0x1845c8cac  ldaddal w9,w8,[x0,0x18]   ; old2 = R; R = R-1
0x1845c8cb4  cmp  w8,#1
0x1845c8cb8  b.ne 0x1845c8d28          ; not 1 -> ret
0x1845c8cd0  ldr  x8,[x0,0x10]         ; CF object
0x1845c8ce8  bl   _CFRunLoopRemoveSource
0x1845c8cf0  bl   _CFRelease
0x1845c8cf4  str  xzr,[x0,0x10]
0x1845c8d24  b    <dealloc>
```

### 5.2 Why the `+1/-1` pair is net zero

Let `R` be the initial 32-bit count at `D+0x18`.

```
after +1 : R1 = R+1 (mod 2^32), old returned = R
after -1 : R2 = R,           old2 returned = R+1
destroy  <=> old2 == 1 <=> R == 0
```

So for any live object (`R >= 1`) the pair changes nothing and never frees. It can only
enter the destroy path for an object whose count is already **0**. That is not an
over-release of a live object; it is a free of something already at zero.

UAF requires one of:
- **(i) `[D+0x10]` is a CF object still referenced elsewhere.** `CFRelease` drops it to 0 and
  frees it while other raw references remain -> UAF. Needs `R == 0` and a real CFType at
  `D+0x10` with external refs.
- **(ii) `D` itself is still referenced elsewhere despite `R == 0`.** e.g. a cached/immortal
  object, or a type-confused `D` where `+0x18` happens to be zero but `D` is a live object ->
  `free(D)` while in use.
- **(iii) a race.** Our `+1` and `-1` are separated by the accelerator call. With initial
  `R = n`, a concurrent release sees `n+1` and leaves `n`; our `-1` then sees `n` and frees
  iff `n == 1`. The object is still freed exactly once; this shifts *who* frees, it does not
  by itself dangle a reference. A third uncounted reference would be needed.

The `[D+0x18] == 0` requirement is the killer: live refcounted objects have `R >= 1`. It is
satisfiable only for zero-count cached objects or by type confusion - both of which need a
runtime address/contents oracle (the slide is unknown; `QUARTZCORE_CONSUMER.md` §11.2 found
only one junk cache window in QuartzCore with a target inside QuartzCore, not a refcounted
object).

### 5.3 The byte write against a refcount low byte (the real escalation shape)

Because `strb` **replaces** the low byte, let `N = H*256 + B`:

```
N' = H*256 + 1
delta = 1 - B
B = 0 : N' = N+1          (if N = 0: 0->1, prevents a free / leak)
B = 1 : unchanged
B >= 2: N' = N - (B-1)    (a reduction)
```

If `H == 0` and `B >= 2` (any `2 <= N <= 255`), then `N' = 1`: **one** legitimate release
afterwards frees an object that still has `N-1` references -> UAF with `N-1` dangling
pointers. Example: a CF object with `retainCount == 7`, low byte 7 -> 1; six other holders
still believe they own it; the next `CFRelease` deallocs it.

This is the only variant that turns the primitive into a genuine premature free, and it needs
the target to be a **heap object's refcount low byte** - i.e. a 32-bit-heap-address oracle we
do not have.

Related `0->1` effects on non-refcount words:
- **lock word** `0 -> 1` (`os_unfair_lock`): the lock is taken forever; the next owner blocks
  -> deadlock/DoS (not escalation).
- **dispatch_once predicate** `0 -> 1`: `1` is not the "done" value; waiters can spin
  forever -> deadlock. (Different from `__cxa_guard`, where `1` means done.)
- **counter low byte** consumed as a bound: `0x105 -> 0x101` lowers a bound by 4, which could
  turn a checked copy into an OOB copy if the same field is a capacity - speculative, not
  found in QuartzCore.

---

## 6. What the app can verify vs. what is only inferred

| claim | status | how it could be verified |
|---|---|---|
| `strb 1,[x8]` site, `x8` = incoming `bool*`, caller slot `Cc+0x20` | **VERIFIED** (static, 27.0) | done (`BACKBOARD_WRITE1.md` §1-2) |
| `[sp+0x98] -> D -> ldaddal/CFRelease/dealloc` sequence | **VERIFIED** (static, 27.0/27.2) | done (`QUARTZCORE_CONSUMER.md` §10) |
| 240 writable byte/word targets and their gate functions | **VERIFIED** (static census, this note) | re-run the §2 method (`nm -m` + `otool -tV` adrp/ldrb scan) |
| guard byte `1` skips `__cxa_guard_acquire` | **VERIFIED** (static, `0x18463b084`) | done |
| RPU index math: `[sp+0x98]` = 4 u16, `bool*` low32 = 2 u16, multi-pivot | **SHAPE** (grammar proven on macOS twin; frame offsets from 27.0) | reproduce with `gen_dv_rpu.py --shape b` against a frame mirror |
| backboardd's QuartzCore slide | **UNKNOWN** | needs a leak; none in this consumer (`QUARTZCORE_CONSUMER.md` §6) |
| target value before the write (is it really 0?) | **UNKNOWN** | needs a read primitive or a crash dump with memory |
| the write's effect in backboardd | **INFERRED** | only the fault oracle is app-visible: backboardd PID/restart or an `.ips` fault address |
| read-back of the written byte | **NOT APP-VISIBLE** | no leak path; `.ips` gives registers/backtrace, not target memory |
| refcount contents of `D` | **UNKNOWN** | runtime; needs a read primitive |

The app can, however, reproduce the *semantics* in its own process: QuartzCore is mapped in
the app too, so setting e.g. `accel_enabled` or a guard byte locally and observing the branch
is a valid mechanism receipt - explicitly not a backboardd receipt.

---

## 7. Grade

**WRITE1-ESCALATION: unknown.**

- **Not yes**: no privilege boundary is crossed in the analyzed image; no permission, sandbox
  or validated byte exists in writable QuartzCore data; the refcount pair is net-zero and the
  UAF variant needs a heap-address oracle that this bug does not provide.
- **Not no**: backboardd's own `__DATA` was not analyzed (binary unavailable), and the
  refcount-low-byte UAF is arithmetically real if such an oracle ever appears.
- **Best target class**: (a) for a *capability* flip, a writable global boolean in a
  shared-cache `__DATA,__bss` image (`CADeviceHasInternalBuild` `0x1e7024fb8` is the most
  security-flavoured); (b) for an *escalation*, the 32-bit refcount low byte of a
  refcounted heap object in backboardd's malloc zones (premature-free/UAF).
- **Address class**: (a) shared-cache global, slide unknown (~2^15 page candidates);
  (b) backboardd heap, address entirely unknown.

---

## 8. Evidence ledger

| # | Claim | Evidence | Grade |
|---|---|---|---|
| 1 | Store is `strb 1,[x8]`, `x8` from `[fp+0x30]`, caller slot `Cc+0x20` | `0x1845ed8f8`, `0x1845ed894`, `0x1845f02bc/2c0` | VERIFIED |
| 2 | Byte write is a replacement, not an OR | ISA semantics of `strb`; `w9=1` fixed | VERIFIED |
| 3 | Target high 32 bits inherited from stack pointer -> 4 GB window | Slot mapping; public receipt `sp=0x1040f0410`, target `0x1f9c49088` both high word `1` | SHAPE for the run, VERIFIED for the mapping |
| 4 | 240 distinct writable byte/word objects are `ldrb/strb`-touched in QuartzCore | §2 census method over `QuartzCore_27_0` | VERIFIED |
| 5 | 85 `__ZGV` guards; guard `1` skips `__cxa_guard_acquire` | `0x18463b084 ldaprb`, `0x18463b088 tbz`, `0x18463b0a0 bl` | VERIFIED |
| 6 | `CADeviceHasInternalBuild` gates internal-only branches | `0x18451e164 cmp #1`, `0x18467cc50 tbz #0` | VERIFIED |
| 7 | `gpu_access_allowed`/`gpu_access_override` gate acceleration eligibility | `0x1847d0b18`, `0x184791b58-0x184791b88` | VERIFIED |
| 8 | `accel_enabled` bit 0 selects accelerated backing | `0x1844d15d8`, `0x18466a764`, `0x184528894-8a0` | VERIFIED |
| 9 | `page_flipping_disabled == 1` disables page flipping | `0x1844359c8 cmp #1` | VERIFIED |
| 10 | No sandbox/entitlement/permission/validated byte in writable QuartzCore data | Census + symbol grep | VERIFIED (for this image only) |
| 11 | `+1/-1` pair destroys only when initial count is 0 | `0x1845ee450`, `0x1845c8cac-8cb8` | VERIFIED |
| 12 | Byte write on a count `2..255` yields exactly `1` | `strb` replacement arithmetic | VERIFIED (arithmetic) |
| 13 | Multi-pivot RPU, `[sp+0x98]` = four u16, `bool*` low32 = two u16 | `DV_RPU_GRAMMAR.md` §3-5 + frame offsets `0x98`/`0x420` | SHAPE |
| 14 | backboardd slide, target pre-value, refcount contents | not observable from the app | UNKNOWN |
| 15 | backboardd's own `__DATA` capability bits | binary not available on this machine | NOT ANALYZED |
