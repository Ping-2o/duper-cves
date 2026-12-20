# 77 — UCInfo +0x12c4: IOSurface ID semantics, reuse/race, and the SID path

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a string or a decompiled construct; nothing here is
> a weapon. Swarm agent 4/4, **static only**: zword MCP + capstone over locally carved binaries, read-only
> Mac, no device, no kext loading, no sudo, no DART/MSR access. No existing doc was modified.

Read-only inputs: `70_ucinfo_surface.md`, `67_encode_unblock.md`, `68_cbp0_emulation.md`; `AGENTS.md`
conventions; the macOS IOSurface framework and the iOS `IOSurface` userspace dylib for the client side.
`74_iossurf_oracle.md` (agent 1's oracle) **did not exist** in `swarm_4x/` when this was written, so the
cross-check with it could not be done.

Binaries (all local, none modified):

| tag | file | what |
|---|---|---|
| `IOSurface.kext` | `kernelcache.release.iPhone17,5` (24A435) → `ipsw kernel extract ... com.apple.iokit.IOSurface` → `ds270_kc/iosurf_kext/com.apple.iokit.IOSurface` | **com.apple.iokit.IOSurface 402.8**, the kernel side (image base of `__TEXT_EXEC` `0xfffffff00a34e240`) |
| `IOSurface.framework` | `<samples>/IOSurface_27_0` (= <firmware-drive> `24A435__iPhone17,5/IOSurface`) | the 27.0 userspace dylib (arm64e, has symbols) |

Grades (project convention): **PROVEN** instruction-level receipt for the exact claim; **CONFIRMED**
one-side receipt plus a named string/assert/structure agreeing; **SHAPE** the shape fits but a link
cannot be proven from the artifacts; **REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | How are surface IDs assigned? | From a **global bitmap** in `IOSurfaceRoot`: one bit per ID, 64 bits per `u64` word, allocated lowest-free-bit from a cursor (`root+0xe0`), table `root+0xd0`/count `root+0xd8`, bitmap `root+0xe8`/words `root+0xf0`, all under `root+0x140`. Initial capacity **0x200**, grows by doubling, **hard cap 0x10000 (65536)**. ID 0 is reserved (bitmap word 0 is seeded with `1`; freeing it asserts "bogus surface handle"). | **PROVEN** |
| 2 | Is the ID ever reused? | **Yes, immediately by design.** On free the bitmap bit is cleared *and* the cursor is pulled back to the freed ID (`if (cursor > id) cursor = id`), so the next allocation hands the same number out again. | **PROVEN** |
| 3 | Can an app predict or brute-force a live ID? | It can predict the *number* (small dense space), but the number alone buys nothing: the lookup is gated by task ownership (§3). Brute force only works **if the plugin runs in the app's own process**. | **PROVEN** (numbering) / **REFUTED** (cross-process) |
| 4 | Is the surface table global or per-task? | The **table is global** (one `IOSurfaceRoot`, one map keyed by ID). The **access check is per-task**: `surface->fClientTask(+0x170) == caller task`, else the caller's client handle map, else the `IsGlobal`/`iosurface_debug` policy gate, which is **default-deny**. | **PROVEN** |
| 5 | Can the app influence the SID the plugin passes? | Only by interposing `IOSurfaceGetID` **inside the plugin's process**; that premise (plugin in-process) is agent-1/agent-2's open SHAPE, unchanged here. No API lets a process choose its surface ID. | **SHAPE** (in-process premise), **REFUTED** otherwise |
| 6 | Race: force free + ID reuse under the plugin? | **No app route.** The map entry and bitmap bit are updated together under `root+0x140`; the AVE side resolves the SID once at Start and keeps the surface for the session; an app cannot drop the plugin's last reference. ID reuse gives the app the *new* surface, never the old memory. | **PROVEN** (locking/order), **CONFIRMED** (no release path) |
| 7 | Alternative writers (firmware/DMA, other pools, attachments)? | No DMA mapping of UCInfo is shown (70), the internal copy is `kalloc_type` private memory, and there is no IOSurface API to attach to or alias a foreign surface. | **SHAPE** negatives, unchanged from 70 |

**One sentence:** the surface ID is a small globally-allocated bitmap index that is reused lowest-first
the instant a surface dies, but the kernel hands a surface out only to the task that owns it (or that
already holds it), so knowing or guessing the UCInfo SID is worthless from another process; the only
app-side routes are the ones that already require the plugin to live in the app's process.

---

## 1. The ID allocator (`IOSurfaceRoot::alloc_surface_id`)

`alloc_surface_id` is at **`0xfffffff00a36eee0`** (reached from `IOSurfaceRoot::create_surface` at the
call site `0xfffffff00a353ce0`). The string `"IOSurfaceRoot::alloc_surface_id: Map said entry free but
something was there"` lives at `0xfffffff007a11649` and is referenced by the assert stub
`0xfffffff00a38252c`, whose only caller is `0xfffffff00a36f0d0` inside it.

### 1.1 Fields (IOSurfaceRoot, offsets in 402.8)

| offset | type | meaning | receipt |
|---|---|---|---|
| `+0xd0` | `u64 *` | surface table, indexed by ID → `IOSurface*` | `ldr x9,[x19,#0xd0]` @ `0xfffffff00a36f114`, `0xfffffff00a36c8b4` |
| `+0xd8` | `u32` | table entries (capacity) | `ldr w8,[x19,#0xd8]` @ `0xfffffff00a36f108` |
| `+0xe0` | `u64` | allocation cursor (next ID to try) | `ldr x8,[x19,#0xe0]` @ `0xfffffff00a36ef10`, stored @ `0xfffffff00a36f06c` |
| `+0xe8` | `u64 *` | allocation bitmap | `ldr x8,[x19,#0xe8]` @ `0xfffffff00a36f1ec` |
| `+0xf0` | `u32` | bitmap words (`capacity/64`) | `ldr w9,[x19,#0xf0]` @ `0xfffffff00a36f1f0` |
| `+0x140` | lock | guards table+bitmap+cursor | lock @ `0xfffffff00a36ef0c`, unlock @ `0xfffffff00a36f08c` |
| `+0x1a4` | `u32` | `iosurface_debug` policy word (boot arg) | §3.3 |
| `+0x3e8` | lock | guards the task→client map | `0xfffffff00a36cc88` |
| `+0x400`,`+0x410` | ptr | two special clients checked first | `0xfffffff00a36cc94`, `0xfffffff00a36cc9c` |
| `+0x3f0`/`+0x428` | `u32`/array | client count / 16-byte `{task, client}` entries | `0xfffffff00a36ccc0` |

### 1.2 The scan (instruction receipts)

```
0xfffffff00a36ef10  ldr   x8,[x19,#0xe0]      ; cursor
0xfffffff00a36ef14  lsr   x25,x8,#6           ; word index
0xfffffff00a36ef2c  ldr   w10,[x19,#0xf0]     ; bitmap words
0xfffffff00a36ef30  subs  x12,x10,x25
0xfffffff00a36ef34  b.ls  ...                 ; past the end -> try to grow
     per word:  ldr x0,[x15]                  ; 0xfffffff00a36efac
                cmn x0,#1                    ; 0xfffffff00a36efb0  all 64 bits set?
                b.ne found                   ; 0xfffffff00a36efb4
                ... advance word, k++        ; 0xfffffff00a36efb8..0xfffffff00a36efcc
found:
0xfffffff00a36f020  mvn   x10,x0
0xfffffff00a36f024  rbit  x10,x10
0xfffffff00a36f028  clz   x10,x10              ; lowest zero bit in the word
0xfffffff00a36f02c  sub   x9,x10,x9            ; global bit index g = 64*(x25+k) + clz
0xfffffff00a36f060  ldr   x11,[x11]            ; table[g]
0xfffffff00a36f064  cbnz  x11,<assert stub>    ; must be empty
0xfffffff00a36f068  add   x9,x9,#1
0xfffffff00a36f06c  str   x9,[x19,#0xe0]       ; cursor = g+1
0xfffffff00a36f074  lsl   x9,x21,x10           ; bit = 1<<clz
0xfffffff00a36f078  ldr   x11,[x15]
0xfffffff00a36f07c  orr   x9,x11,x9
0xfffffff00a36f080  str   x9,[x15]             ; set the bit
0xfffffff00a36f084  sub   w8,w10,w8            ; w10 = clz (x10 was clobbered at 0xfffffff00a36f020)
0xfffffff00a36f088  str   w8,[x20]             ; *out = ID
```

`w8` starts at `-(x25<<6)` (`0xfffffff00a36ef68`) and is decremented by `0x40` per full word, so
`w8 = -(64*(x25+k))` at the found word and the stored ID is exactly the global bit index `g`. The
"policy word" read in §1.1's table is a red herring for the ID arithmetic: `w10` at the `sub` is the
`clz` result, not the earlier count.

### 1.3 Growth and the cap (`sub_fffffff00a36b570`, also called from `0xfffffff00a36a9b0`)

```
0xfffffff00a36b594  ldr  w23,[x0,#0xd8]     ; old capacity
0xfffffff00a36b598  cbz  w23,init           ; 0 -> initial 0x200
0xfffffff00a36b59c  lsr  w8,w23,#0x10
0xfffffff00a36b5a0  cbnz w8,<give up>       ; capacity >= 0x10000 -> return 0 (no growth)
0xfffffff00a36b5a4  lsl  x26,x23,#1         ; else double
0xfffffff00a36b5ac  mov  w26,#0x200         ; initial capacity
```

So the reachable ID range is **0 .. 0xFFFF** (65536), initial 512, doubling. `IOSurfaceRoot::init`
sets the cursor to 0 (`str xzr,[x19,#0xe0]` @ `0xfffffff00a36ac54`) and the zeroed fields at
`0xfffffff00a36a054..0xfffffff00a36a068`. ID 0 is reserved: the growth path writes `1` into the first
bitmap word (`mov w8,#1; str x8,[x0]` @ `0xfffffff00a36b7e4`), and the release path asserts
`"trying to free apparently bogus surface handle %d"` (`0xfffffff007a116ed`) when the ID is 0
(`cbz w20` @ `0xfffffff00a36f104`).

### 1.4 Free (ID reuse) — `sub_fffffff00a36f0d4`

Reached from `IOSurface::free` (`0xfffffff00a3584d4`, call site `0xfffffff00a358584`), on the path
taken when the surface's last reference is dropped:

```
0xfffffff00a36f100  lock(root+0x140)
0xfffffff00a36f108  ldr  w8,[x19,#0xd8]
0xfffffff00a36f10c  cmp  w8,w20 ; b.ls <assert>
0xfffffff00a36f114  ldr  x9,[x19,#0xd0]
0xfffffff00a36f17c  ldr  x10,[x9]            ; table[id]
0xfffffff00a36f180  cbz  x10,ok              ; empty is fine
0xfffffff00a36f184  cmp  x10,x21 ; b.eq ok   ; or must be exactly this surface
0xfffffff00a36f1d8  ldr  x10,[x19,#0xe0]
0xfffffff00a36f1dc  cmp  x10,x8
0xfffffff00a36f1e0  b.ls skip
0xfffffff00a36f1e4  str  x8,[x19,#0xe0]      ; <<< cursor = freed ID
0xfffffff00a36f1e8  str  xzr,[x9]            ; table[id] = 0
0xfffffff00a36f244  mov  w9,#1
0xfffffff00a36f248  lsl  x9,x9,x20
0xfffffff00a36f24c  mvn  x9,x9
0xfffffff00a36f250  ldr  x10,[x8]            ; bitmap word at id>>6
0xfffffff00a36f254  and  x9,x10,x9
0xfffffff00a36f258  str  x9,[x8]            ; clear the bit
```

**Both updates happen under one lock acquisition, and the cursor is lowered to the freed ID**, so the
next `alloc_surface_id` (from any process) returns it. ID reuse is not a rare wrap-around; it is the
steady state whenever surfaces are created and destroyed.

---

## 2. What an ID is worth: the surface object

`IOSurface` fields used here: `+0x10` handle (== ID, asserted in the lookup), `+0x170` `fClientTask`
(the owning task, ptrauth'd), `+0x3d0` flags word, `+0x120`/`+0x121` one-shot warning bytes.

- The owner task is set **at creation**: `x17 = pacda(task, &surface[0x170]); str x17,[x19,#0x170]`
  (`0xfffffff00a353d9c..0xfffffff00a353da4`) in `IOSurfaceRoot::create_surface`.
- It is cleared at free (`0xfffffff00a358cd0`) and never written on lookup (no store to `+0x170` in the
  lookup path).
- `+0x3d0` bit 1 is `kIOSurfaceIsGlobal`: `bfi w9,w8,#1,#1` after the `"IOSurfaceIsGlobal"` property
  read (`0xfffffff00a3573f8..0xfffffff00a357418`, key at `0xfffffff007a0fe2c`).
- 70 already proved `AVE_USurface::CreateDict` sets **no** `kIOSurfaceIsGlobal` (no `IsGlobal` string in
  the plugin), so the UCInfo surface is a private surface of the plugin's task.

---

## 3. The lookup gate (`sub_fffffff00a36c868`, the key answer)

This is the function every surface lookup funnels through. Two wrappers call it:

- `0xfffffff00a36cbb0` (userclient path): `client = find_client_for_task(root, task)` (locks
  `root+0x3e8`, scans `root+0x400/0x410/0x428`), then locks `client+0xd8`, then calls the gate with
  `(root, id, task, client)`.
- `0xfffffff00a36cd6c` (kernel-client KPI path, the one AVE's `AVE_Surface::Create` thunk uses):
  locks `root+0x140`, calls the gate with `(root, id, task, x3)`.

The gate itself:

```
0xfffffff00a36c8a8  ldr  w9,[x0,#0xd8]        ; capacity
0xfffffff00a36c8ac  cmp  w9,w20 ; b.ls not-found
0xfffffff00a36c8b4  ldr  x8,[x22,#0xd0]       ; GLOBAL table
0xfffffff00a36c91c  ldr  x19,[x8]             ; surface = table[id]
0xfffffff00a36c920  cbz  x19,not-found
0xfffffff00a36c924  ldr  w8,[x19,#0x10]
0xfffffff00a36c928  cmp  w8,w20 ; b.ne assert ; surface->handle == id
0xfffffff00a36c930  ldr  x16,[x19,#0x170]     ; fClientTask (ptrauth-checked)
0xfffffff00a36c958  cmp  x21,x16
0xfffffff00a36c95c  b.eq ALLOW                 ; (a) same task
0xfffffff00a36c960  cbz  x3,check_flags
0xfffffff00a36c96c  bl   0xfffffff00a378970    ; (b) is id in this client's handle map?
0xfffffff00a36c970  tbnz w0,#0,ALLOW
check_flags:
0xfffffff00a36c974  ldr  w8,[x19,#0x3d0]
0xfffffff00a36c978  tbnz w8,#0x13,DENY        ; (c) bit19 -> deny
0xfffffff00a36c97c  ldr  w9,[x22,#0x1a4]      ; iosurface_debug policy
0xfffffff00a36c980  tbnz w8,#1,global         ; (d) IsGlobal?
0xfffffff00a36c984  tbz  w9,#2,DENY           ; policy bit2 clear -> deny
0xfffffff00a36c988  b    ALLOW_WARN
global:
0xfffffff00a36c9f4  tbnz w9,#2,ALLOW_WARN
      ... log "Security: Process %s (%d) failed global (insecure) IOSurface lookup for surface id %08x"
      ... -> DENY
```

- `0xfffffff00a378970(client, surface)` → `0xfffffff00a37834c(client, surface->handle, out)` reads the
  **per-client** handle map at `client+0x108`/`client+0x110` (bounds `0xfffffff00a378360`). It is a
  registration check, not an entitlement check.
- `ALLOW` returns the surface (`0xfffffff00a36c9c0`), `DENY` returns 0 after logging
  (`0xfffffff00a36ca70 → 0xfffffff00a36ca98 → 0xfffffff00a36c994`).
- `ALLOW_WARN` (`0xfffffff00a36ca9c`) logs the ASCII-art warning plus
  `"Security: Process %s (%d) relying on global (insecure) IOSurface lookups"`
  (`0xfffffff007a1562b`) and returns the surface.
- The not-found line is `"SID: 0x%X task: %p buffer: %p buffer->fClientTask = %p not found"`
  (`0xfffffff007a156ce`).

### 3.1 Meaning

1. **The table is global.** Any process's ID maps to the same object.
2. **The access decision is per-task.** A process gets a surface only if (a) it owns it, (b) its
   userclient already registered the ID, or (c) the surface is `IsGlobal` **and** the `iosurface_debug`
   policy allows insecure lookups, or (d) that policy allows lookups at all.
3. There is **no** path by which an app that has never held the surface can look it up while the policy
   is default.

### 3.2 Applied to UCInfo

The UCInfo surface is created by the plugin's task, is not global (70), and is registered only in the
plugin's client map. An app's `IOSurfaceLookup(sid)` runs with `task = app`:
(a) fails (not the plugin's task), (b) fails (the ID is not in the app's client map), (c) fails (not
global), (d) fails (default policy) → **denied**.

If the plugin runs **inside the app's process**, (a) succeeds and the surface is handed out. That
premise is still the open SHAPE from 70 §4 (agent 1's oracle was meant to settle it and is not in the
folder).

### 3.3 The `iosurface_debug` policy word

`IOSurfaceRoot::init` (`0xfffffff00a36a9b0`) reads the boot arg `iosurface_debug`
(`0xfffffff007a113cd`) into `root+0x1a4`:

```
0xfffffff00a36b19c  cbz  w0,<default>
0xfffffff00a36b1a4  tbz  w8,#1,...
0xfffffff00a36b1b8  tbz  w8,#2,...            ; bit2 -> "IOSurface allowing global lookups (with warnings)"
0xfffffff00a36b1d0  ...                       ; else  -> "IOSurface disallowing global lookups"
0xfffffff00a36b1c8  mov  w8,#0x10 ; str w8,[x23]   ; read failed -> 0x10 (bit2 clear)
```

Default is therefore **disallow**. On a stock device the boot arg is absent, so global-lookup policy is
off; that the deployed value is really 0x10 on our iPhone is a runtime fact (**SHAPE**, one `sysctl
debug.iosurface`-class read on device would settle it).

---

## 4. Race analysis

| step | fact | grade |
|---|---|---|
| free vs. alloc | table[id] and bitmap bit are changed under `root+0x140`; no window where one is stale | **PROVEN** (`0xfffffff00a36f100`…`0xfffffff00a36f1d4`) |
| lookup vs. free | the gate runs under the same lock (`0xfffffff00a36cd98` for kernel clients, `client+0xd8`+`root+0x140` for userclient), and the wrapper retains/validates the result (`0xfffffff00a35866c`; kept only if it returns non-zero) | **PROVEN** (locking), **CONFIRMED** (retain semantics) |
| AVE holds the surface | `AVE_Client_InitUCInfoPool` resolves the SID once at Start and the per-frame path uses the pool over the surface's CPU VA (70 §1.4, §2.2) | **PROVEN** (70) |
| can an app drop the plugin's last reference? | no: it does not own the surface, has no port to it, and cannot call release on another task's object | **CONFIRMED** (no release path found) |

Consequences:

- Even in the contrived case where the plugin's surface died and the ID was reused, the app's lookup would return the **new** surface, not the old memory. The AVE keystone would still hold the old surface object (its own reference), so there is no use-after-free on the keystone side to aim at.
- The one direction that matters for a race is the opposite one: an app writing into UCInfo *while the plugin fills it and the kext copies it* (`CopyUCInfoFromEx` `memcpy 0x11d68` @ `0xfffffff008732148`). That is a data race on the surface contents, not on the ID, and it is only available if the app already has the surface (§3.2 in-process case).

---

## 5. The SID path (plugin → driver)

- The plugin calls `AVE_USurface::GetID` → `IOSurfaceGetID` (`0x2bd656b10` → `0x2c0102cd0`, 70 §1.4); in
  userspace `IOSurfaceGetID` is just `IOSurfaceClientGetID(surface->impl)` (`_IOSurfaceGetID` @
  `0x1c2844360` in `IOSurface.framework`: `if (surface == 0) return 0; IOSurfaceClientGetID(...)`), a
  field read of the ID the kernel assigned.
- No userspace API sets an ID. `IOSurfaceCreate` takes a property dictionary (W/H/format/alloc size
  from the plugin; `kIOSurfaceIsGlobal` possible but not used by the plugin).
- The kernel-side registration of an ID into a client map is `set_surface_handle`
  (`0xfffffff00a36f0d4`, assert `"IOSurfaceRootUserClient::set_surface_handle asked to set handle %08x
  that was not free: %p"` `0xfffffff007a1208f`), reached from create/free paths, not from a
  user-chosen ID.
- **Interposition**: if (and only if) the plugin is loaded in the app's process, the app can interpose
  `IOSurfaceGetID` at build time and return any ID it likes, including one of its own surfaces. The
  keystone would then resolve the app's surface as the UCInfo pool (same-task lookup succeeds). This
  is a full 0x11d68-byte control of UCInfo contents, i.e. the +0x12c4 write for free, and is strictly
  stronger than the metadata-only write of 70 §3. It is gated on the same in-process SHAPE.

---

## 6. Alternative writers (brief, with the new facts)

| candidate | verdict | why |
|---|---|---|
| firmware/DMA into UCInfo | **SHAPE negative** (unchanged from 70 §3.3) | the kext uses a CPU kernel VA copy, destination `kalloc_type`; no DART address on this path |
| another pool block | **REFUTED** as a route | `AVE_BlkPool` over the *same* surface only; `Addr2Idx` maps the block to an index the kext reads; no other holder |
| IOSurface attachments/aliasing | **REFUTED** (API-wise) | attachments (`IOSurfaceSetValue`, `IOSurfaceCopyValue`) and memory pools operate on a surface you already hold; there is no "attach to a foreign surface" entry point. Sharing is by Mach send right of the surface port, and the plugin sends its UCInfo port nowhere |
| the ID bitmap/table as a target | **REFUTED** | it is `IOSurfaceRoot` kernel memory, not reachable from the app; and it is not UCInfo |

---

## 7. Best route and grade

| route | grade | note |
|---|---|---|
| A. Cross-process `IOSurfaceLookup(sid)` after predicting/brute-forcing the SID | **REFUTED** | gate §3.2: task check + client-map check + `IsGlobal` + default-deny policy |
| B. Brute force 0..0xFFFF **if the plugin is in-process** | **SHAPE** | ID space is bounded and dense (**PROVEN** §1.3); same-task allow is **PROVEN**; the in-process premise is the only unproven link (70 §4). Identify the surface by alloc size `round_up(N*0x11d68,0x4000)` = **0x1c0000** (N=0x19) or **0x36c000** (N=0x31) and the `+0x12c0` pair |
| C. Interpose `IOSurfaceGetID` **if in-process** | **SHAPE** | strongest variant: full UCInfo content control instead of one 4-byte field |
| D. Force ID reuse / free race | **REFUTED** | §4 |

**Best route: B/C, both conditional on the same runtime fact.** The single most important finding is on
the negative side: the surface map is global but **access is per-task**, so the ID is not a capability
and no amount of ID prediction or reuse gives an app the plugin's surface from outside. The decisive
experiment is unchanged from 70 §6 step 1 (log `IOSurfaceCreate` in-process); if it fires, B and C both
become available in one boot, and if it does not, the UCInfo tamper route is dead for the app.

---

## 8. Limits

- This is IOSurface 402.8 of 24A435. The offsets are for that build only; other builds shift them.
- `fClientTask` retention semantics at the lookup return (`0xfffffff00a35866c`) are inferred from the
  refcount pattern, not symbolically named.
- The runtime value of `iosurface_debug` on the device is not observed (**SHAPE**), though the code's
  default is unambiguous.
- Whether the plugin lives in the app's process remains a runtime fact; no doc in `swarm_4x/` settles
  it yet (`74_iossurf_oracle.md` absent at write time).
