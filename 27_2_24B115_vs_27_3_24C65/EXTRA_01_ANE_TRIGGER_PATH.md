# ANE_TRIGGER_PATH.md — walking UP from the ANE tile/plane checker to the external-method selector (iOS 27.0)

> **AI-generated security research** (same notice as AGENTS.md). Authorized research on the
> owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle PoCs
> only. Every claim cites a checkable artifact (function VA, call site, string, pseudocode).
> Re-verify before trusting. Produced by a subagent in one session.
>
> Target build: iOS 27.0 (24A435), `com.apple.driver.AppleH16ANEInterface`
> (`<workdir>/ane/24A435/…`,
> binary_id `b951012f230a799cd6c415187d8ceaa29615398980b9a3c6a5c5670afd17d27b`).
> 27.2 (24B115) and 27.3 (24C65) used for both-side receipts. Tool: zword v0.2.2, own `--store`.
>
> Grade key: **PROVEN** = both-side instruction/pseudocode decisive · **CONFIRMED** = one side
> proven + advisory/shape match · **SHAPE** = structural match only · **UNMAPPED** = no edge found.

---

## 0. Verdict summary

| Question | Answer | Grade |
|---|---|---|
| Where does the checker sit? | `0xfffffff008c2cf00`, called from 4 named ANEClientInterface methods: `addStatsBuffer`, `createInputBuffers`, `createOutputBuffers`, `createClientResource` | **PROVEN** |
| How is it reached from userspace? | External-method dispatch table **B** at `0xfffffff007ff0148` (count `0x10`): **selector 7** (`memoryMapRequest`) and **selectors 2/3/4** (`programChainingPrepare`) call into it by direct calls | **PROVEN** (downward closure) |
| Which selector creates the object? | **Selector 4 of dispatch table A** (`0xfffffff007ff03c8`) enters the `ANEClientInterface` constructor at `0xfffffff008cb9cd0` | **PROVEN** |
| User-structure fields | `reference+0x810` = memory-map descriptor count (must be `< 0x81`); plane data reaches the checker through `ANEClientInterface+0x1f40` (stride `0x10`) and `+0x1f60` (stride `0x200`), indexed by plane | **SHAPE** (partial) |
| How the dispatch functor itself is invoked | No static pointer to the functor `operator()` exists in `__DATA_CONST`/`__DATA` (full-segment byte scan) | **UNMAPPED** |

**Bottom line:** the concrete entry is **selector 7 of table B** (`memoryMapRequest`) for the
buffer path, and **selectors 2/3/4 of table B** (`programChainingPrepare`) for the
client/shared-resource path. Both require the **ANEClientInterface created by selector 4 of
table A** to exist first (`x0->field_d8 == 2` is checked by the dispatch wrapper before either
table is used).

---

## 1. The checker and its direct callers on 27.0

`zword callers <bin> 0xfffffff008c2cf00` → 4 callers. Each caller is a block inside a function
that logs a request name (found by `zword find-string` of the `__func__`-style string):

| Caller (function start) | Call sites | Name string found at that function | Role |
|---|---|---|---|
| `0xfffffff008c24d40` | `0xfffffff008c24e38` | `addStatsBuffer` | stats buffer |
| `0xfffffff008c2712c` | `0xfffffff008c274d4`, `0xfffffff008c27884` | `createInputBuffers` | input buffers |
| `0xfffffff008c27be8` | `0xfffffff008c27f48`, `0xfffffff008c28274` | `createOutputBuffers` | output buffers |
| `0xfffffff008d59440` | `0xfffffff008d595f4` | `createClientResource` | client resource |

(These are the same four roles the 27.3 build has: `addStatsBuffer 0x8c72bf4`,
`createInputBuffers 0x8c7456c`, `createOutputBuffers 0x8c750a0`, `createClientResource 0x8dc94c8`,
`createSharedResource 0x8c76e00`; 27.3 checker `0x8d614b0`.)

---

## 2. Upward closure by direct calls (27.0)

BFS over `zword callers` from `0xfffffff008c2cf00`, depth 8 (all edges below are direct `call`
or `tail_jump` with recorded call sites):

```
memoryMapRequest     0xfffffff008cb9318
  └─ 0xfffffff008c26148
       └─ 0xfffffff008c23bd0
            ├─ createInputBuffers   0xfffffff008c2712c ──► checker
            ├─ createOutputBuffers  0xfffffff008c27be8 ──► checker
            └─ ...

programChainingPrepare 0xfffffff008cb8c30
  └─ 0xfffffff008d5fb98
       └─ 0xfffffff008d5fc28
            └─ 0xfffffff008d58118
                 └─ createClientResource 0xfffffff008d59440 ──► checker

addStatsBuffer        0xfffffff008c24d40
  └─ 0xfffffff008c21ec0
       └─ 0xfffffff008c212b0
            └─ 0xfffffff008c20d50
                 └─ 0xfffffff008cb5578
                      └─ 0xfffffff008cbd920   (logs "ANE_ProgramSendRequest")

ANE_MemoryMapRequest  0xfffffff008cbdde4
  └─ 0xfffffff008cb9318 (memoryMapRequest)

ANE_ProgramChainingPrepare 0xfffffff008cbd788
  └─(tail) 0xfffffff008cb8c30 (programChainingPrepare)
```

Top-of-closure nodes (`0xfffffff008cbd788`, `0xfffffff008cbd920`, `0xfffffff008cbdde4`) log
`ANE_ProgramChainingPrepare`, `ANE_ProgramSendRequest`, `ANE_MemoryMapRequest` respectively
(`local_68.field_0` / `local_0` string stores in their pseudocode). No direct caller exists for
them inside the kext.

---

## 3. Object model / virtual dispatch

There is no RTTI and no symbol table, but the constructors carry the class names:

```
0xfffffff008cbc8dc (metaclass init):
  sub_...d65930(&g_…b43d8, "ANEClientInterface",              super, 0x1a0);  vtable = 0xfffffff007fee650
  sub_...d65930(&g_…b4400, "H11ANEInUserClient",              &…b43d8, 0x1a0); vtable = 0xfffffff007feecd8
  sub_...d65930(&g_…b4428, "H11ANEInDirectPathClient",        &…b43d8, 0x1a0); vtable = 0xfffffff007fef360
  sub_...d65930(&g_…b4450, "H1xANELoadBalancerClient",        &…b4400, 0x1a0); vtable = 0xfffffff007fef9e8
  sub_...d65930(&g_…b4478, "H1xANELoadBalancerDirectPathClient", &…b4428, 0x1a0); vtable = 0xfffffff007ff0070
```

- `ANEClientInterface` is a base class (size `0x1a0`) with two user-client subclasses
  (`H11ANEInUserClient`, `H11ANEInDirectPathClient`), each with a load-balancer subclass.
- Vtables are contiguous in `__DATA_CONST` (`0xfffffff007fee650` = ANEClientInterface,
  `0xfffffff007feecd8` = H11ANEInUserClient, `0xfffffff007fef360` = H11ANEInDirectPathClient, …).
- **The dispatch-table entries are not function starts.** `0xfffffff007ff0148` entry 2/3/4
  (`0xfffffff008cb8ccc`, `…8e74`, `…901c`) all fall inside `0xfffffff008cb8c30 …
  0xfffffff008cb9160` (`programChainingPrepare`), and entry 7 (`0xfffffff008cb9340`) falls
  inside `0xfffffff008cb9318 … 0xfffffff008cb9404` (`memoryMapRequest`). The compiler merged
  many methods into shared multi-entry functions; a vtable slot can point at a block in the
  middle of another method's extent. This is why "no call edge" from a selector handler into the
  cluster appears when you only look at function starts.

---

## 4. The external-method tables and selector → checker mapping

Both tables are `IOExternalMethodDispatch`-shaped arrays (40-byte stride observed:
`{function(8), packed checkScalarIn/checkStructIn(8), packed checkScalarOut/checkStructOut(8), 16 bytes}`),
referenced from two `operator()` functors:

| Table | VA | Count arg | Referencing functor | Entries |
|---|---|---|---|---|
| A | `0xfffffff007ff03c8` | `0xb` | `0xfffffff008cbbb98` | 11 |
| B | `0xfffffff007ff0148` | `0x10` | `0xfffffff008cbb994` | 11 non-null (5 null) |

Both functors check `x0->field_d8 == 2` before calling
`sub_fffffff008d65bd0(x0, selector, args, &table, count, x0->field_198, 0)`, which tail-calls the
global function pointer `g_fffffff008009920` (the real `IOUserClient::externalMethod`).

Selector → entry (index = selector):

- Table A: `0` `0x8a8c`, `1` `0x8be4`, `2` `0x9920`, `3` `0x9c04`, `4` `0x9cf4`, `5` `0x9de4`,
  `6` `0x9f78`, `7` `0xa0f8`, `8` `0xa280`, `9` `0xa370`, `10` `0xa62c`
- Table B: `0` `0x8a8c`, `1` `0x8be4`, `2` `0x8ccc`, `3` `0x8e74`, `4` `0x901c`,
  `5` `0x9160`, `6` `0x9250`, `7` `0x9340`, `8` `0x9430`, `9` `0x95dc`, `10` `0x9788`

**Selector 4 of table A is the ANEClientInterface factory:** `0xfffffff008cb9cf4` is inside
`0xfffffff008cb9cd0 … 0xfffffff008cb9d1c`, and `0xfffffff008cb9cd0` is the constructor that
passes `"ANEClientInterface"` and size `0x1a0` to the OSMetaClass allocator (§3).

**Selectors of table B that reach the checker** (downward BFS, depth 4, intersecting the
upward closure of §2):

| Selector | Entry | First cluster node hit | Path |
|---|---|---|---|
| 2 | `0xfffffff008cb8ccc` | `0xfffffff008d5fb98` | programChainingPrepare → createSharedResource/createClientResource → checker |
| 3 | `0xfffffff008cb8e74` | `0xfffffff008d5fb98` | same |
| 4 | `0xfffffff008cb901c` | `0xfffffff008d5fb98` | same |
| 7 | `0xfffffff008cb9340` | `0xfffffff008c26148` | memoryMapRequest → createInputBuffers/createOutputBuffers → checker |

Table A has **no** selector whose direct-call closure reaches the checker; it is the control
table (open/close/create interface), not the data path.

---

## 5. What the user-supplied structure contributes

- **Memory-map descriptor count.** Selector 7 tail-calls
  `sub_fffffff008c26338(device=[self+0x20], reference, args)`; the first thing it does is
  `validateMemoryMapParams(reference)`:

  ```c
  uint32_t v4 = x1[0x204];      // = reference + 0x810
  if (v4 < 0x81) return 0;      // 129 descriptors max
  ... log ... return 0xe00002c2;
  ```

  So `reference+0x810` is a user-influenced count, already bounded in 27.0.

- **Plane / tile data.** In `createInputBuffers` the checker is called as
  `checker([this+0x10], &params, &resourceInfo)` (sites inside `0xfffffff008c2712c`). The
  `params` block is filled from `this` fields `0x248`, `0x1f40 + plane*0x10`,
  `0x1f60 + plane*0x200`, a resource descriptor `v7` and `v7[0x10..]`; the `resourceInfo` block
  is `{ planeIndex, *((uint64*)(v7+0x38)), … }`. The plane index is the loop variable and the
  two arrays at `+0x1f40/+0x1f60` are the per-plane descriptors consumed by the checker.

  The exact selector/field that writes `ANEClientInterface+0x1f40/+0x1f60` was **not** located
  in this session (`memoryMapRequest` itself does not write them), so the field-level mapping
  from the user structure to the plane offsets is **SHAPE**, not proven.

---

## 6. Prerequisites

1. The ANEClientInterface object must exist: **table A selector 4** runs its constructor
   (`0xfffffff008cb9cd0`).
2. The dispatch wrapper requires `x0->field_d8 == 2` (client state/enabled); otherwise
   `0xe00002e2`.
3. For the memory-map path, the reference object's descriptor count at `+0x810` must be
   `< 0x81` (`validateMemoryMapParams`).
4. For the chaining path, `programChainingPrepare` looks up a resource with magic `0xa630`
   (`sub_fffffff008d65c60(args, 0xa630, 0x20003, x0[6])`), i.e. a program must already be
   loaded and a resource registered.
5. For a real surface plane, a mapped surface (IOSurface-backed) must be attached to the client.

---

## 6b. Client obtainability (27.0) — can an app get the Table B client?

Device facts this section builds on (iPhone 16e, 27.0, signed app, no ANE special
entitlements): `ANEDriver` type 1 → success (client selector set matched Table A); `ANEDriver`
types 0, 2, 3 → `0xe00002c7` (`kIOReturnUnsupported`); `H11ANEIn` types 0–3 → `0xe00002c7`.

### 6b.1 ANE services and their `newUserClient`

`zword kernel <27.0 kc> --view names --kext com.apple.driver.AppleH16ANEInterface --query newUserClient`
returns exactly four:

| Service class | `newUserClient` | Behaviour |
|---|---|---|
| `ANEDriver` | `0xfffffff008c1612c` (vtable slot 141) | real type switch (§6b.2) |
| `ANEHWDevice` | `0xfffffff008d0a970` | returns `0xe00002c9` (unsupported) |
| `ANEPrivilegedVMAccess` | `0xfffffff008d41c64` | returns `0xe00002c1` |
| `ANEClientHints` | `0xfffffff008d4610c` | hints client, not the ANE compute client |

There is **no `H11ANEIn::newUserClient`** override in the names index, which matches the device
result (types 0–3 → `kIOReturnUnsupported`, the `IOService` default).

### 6b.2 `ANEDriver::newUserClient` type map (PROVEN, `0xfffffff008c1612c`)

Pseudocode (`x3` = type, `x4` = &handler):

```c
if (type == 1) { /* falls through to the class-X block */ }
else if (type == 6) return 0xe00002c9;            // unsupported
else if (type != 4) {                             // 0, 2, 3, 5, 7, ...
    v9 = alloc(g_fffffff007fef3d8);               // class Y
    if (auth(v9, task) fails) return 0xe00002c9;
    ... v9->vtable[0x360](v9, self); v9->vtable[0x2b0](v9, self); ...
    *x4 = v9; return 0;                          // SUCCESS
}
// type == 1 or 4
v9 = alloc(g_fffffff007fefa60);                   // class X
if (auth(v9, task) fails) return 0xe00002c9;
... *x4 = v9; return 0;
```

So: **type 1 and 4 → class X**, **type 6 → unsupported**, **every other type → class Y**.
`newUserClient` returning 0 for Y is not the end of the open: the created client's `init`
(§6b.4) is what rejects an unentitled caller on device (`0xc7`).

### 6b.3 Which class owns which dispatch table

- **Device receipts (authoritative, iPhone 16e / 27.0, signed app, no ANE special
  entitlements):** `ANEDriver` type 1 → success; types 0, 2, 3 → `0xe00002c7`
  (`kIOReturnUnsupported`); `H11ANEIn` types 0–3 → `0xe00002c7`.
- Therefore **class X (`g_fffffff007fefa60`, type 1/4) = the Table A client** (the only client
  the app actually obtained), and **class Y (`g_fffffff007fef3d8`, types 0/2/3/5/…) is not
  obtainable unentitled** — the earlier "type 0 → Table B by elimination" guess is **retracted**.
- Y's identity is now anchored by a string: its init routine `0xfffffff008d16674` logs
  `virtual bool ANEDriverDebugClient::init(task_t, OSDictionary *)`. So Y = **`ANEDriverDebugClient`**
  (a debug client), not a normal app client.

Grade: type map **PROVEN** (§6b.2); X = Table A **CONFIRMED** (device); Y = entitlement-gated
**CONFIRMED** (device + §6b.4); Y = Table B **SHAPE** (ownership still unresolved, §8).

Naming: only Y has a recovered name (`ANEDriverDebugClient`, from its init log string). X's
class name was not recovered; it is the client an app gets from `ANEDriver` type 1 and it uses
Table A. The earlier DirectPath/`H11ANEInUserClient` naming guess is dropped.

### 6b.4 Entitlement gate

Strings in the kext: `com.apple.ane.iokit-user-access`, `IOUserClientEntitlements`,
`com.apple.private.ane.*`, `com.apple.ane.allow-dataChaining-access`.

| String | Referencing function(s) |
|---|---|
| `com.apple.ane.iokit-user-access` | `0xfffffff008cb43b4`, `0xfffffff008d16674` |
| `IOUserClientEntitlements` | `0xfffffff008cbc484`, `0xfffffff008d16874` |

`0xfffffff008d16874` is a client `start` routine: it installs
`IOUserClientDefaultLocking`, `…SetProperties`, `…SingleThreadExternalMethod` and the
`IOUserClientEntitlements` property from `g_fffffff00800a110`. No explicit
`com.apple.private.ane.*` comparison exists inside `ANEDriver::newUserClient`; the per-class
gate is in the client's `init`:

`0xfffffff008d16674` (`ANEDriverDebugClient::init`, per its own log string) does

```c
uint64_t v3 = sub_fffffff008d65990(task, "com.apple.ane.iokit-user-access"); // 0xfffffff00744ff94
if (v3) { obj[0x178] = (v3 == *g_fffffff00800a118); ... release ... }
if (obj[0x178] == 0) { log(...); return 0; }        // not entitled -> init fails
...
```

i.e. the exact check is `task_has_entitlement(owningTask, "com.apple.ane.iokit-user-access")`
stored at client+0x178. The adjacent stub `0xfffffff008d16664` returns `0xe00002c7`
(`mov w0,#0x2c7; movk w0,#0xe000`) and is the closest static source of the device's
`kIOReturnUnsupported` for the Y types. Type 1 (class X) succeeded without this entitlement on
device, so class X is not `ANEDriverDebugClient`; the type-0/2/3 class Y is.

### 6b.5 Answer (corrected)

- **An unentitled app cannot reach Table B.** The only ANE client it can open is `ANEDriver`
  type 1/4 (class X, Table A, device-confirmed success). Types 0/2/3/5/… instantiate the
  `ANEDriverDebugClient` class Y, which fails `0xc7` without
  `com.apple.ane.iokit-user-access` (checked in `0xfffffff008d16674`).
- **`H11ANEIn` is a dead end**: no `newUserClient` override; types 0–3 → `0xc7`.
- **Is Table B only for hints/privileged clients?** The evidence says Table B belongs to a
  privileged client, not an app client: Y is the debug client and is the only non-type-1
  ANEDriver client. Whether Table B is Y's or `ANEClientHints`' cannot be proven statically
  (functor ownership unresolved), but either owner is entitlement-gated, so the conclusion
  "not app-reachable" holds for both. Grade: **CONFIRMED** (not reachable), owner **SHAPE**.
- To obtain it, a process would need `com.apple.ane.iokit-user-access` (platform/debug
  entitlement) and then `ANEDriver` type 0; that is outside a normal app's entitlements.
- Correction note: the earlier §6b.3/§6b.5 claim "type 0 yields Table B" was wrong; the device
  receipts §6b.3 supersede it.

---

## 7. Both-side receipts (key edges)

| Edge | 27.0 (24A435) | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|---|
| checker | `0xfffffff008c2cf00` | `0xfffffff008d26fd8` | `0xfffffff008d614b0` |
| checker ← createInputBuffers | `0xfffffff008c2712c` (sites `…c274d4`, `…c27884`) | `0xfffffff008ccc19c` (sites `…ccc544`, `…ccc8f8`) | `0xfffffff008c7456c` (sites `…c7493c`, `…c74d40`) |
| checker ← createOutputBuffers | `0xfffffff008c27be8` | `0xfffffff008cccc5c` | `0xfffffff008c750a0` |
| checker ← createClientResource | `0xfffffff008d59440` | `0xfffffff008d94b64` | `0xfffffff008dc94c8` |
| checker ← addStatsBuffer | `0xfffffff008c24d40` | `0xfffffff008ccaa54` | `0xfffffff008c72bf4` |
| createInputBuffers `__func__` site | `0xfffffff008c2719c` | `0xfffffff008ccc20c` | — |

27.2 checker callers were obtained with `zword callers … 0xfffffff008d26fd8`; 27.3 with
`zword callers … 0xfffffff008d614b0`. The 27.0 role names came from `zword find-string` on the
`__func__` strings (`addStatsBuffer`, `createInputBuffers`, `createOutputBuffers`,
`createClientResource`).

---

## 8. Negatives / open edges (checked surface)

- **No data pointer** to `ANE_ProgramChainingPrepare (0x…d788)`, `ANE_ProgramSendRequest
  (0x…d920)`, `ANE_MemoryMapRequest (0x…dde4)`, or the two dispatch functors
  (`0x…bb994`, `0x…bbb98`) exists in `__DATA_CONST` (`0xfffffff007fe9f20 + 0x24000`) or
  `__DATA` (`0xfffffff00b8aedb0 + 0x8000`) under the `target = 0xfffffff007000000 + low32`
  encoding (full-segment scan; a known vtable entry was used to validate the scanner).
  Consequence: how the functor/`operator()` objects are invoked is **UNMAPPED**; it is likely
  through an authenticated `blraa` from a stub not indexed as a caller.
- `zword classes` on 27.0: 0 RTTI classes (image built without RTTI) — class identity comes
  only from the constructor strings in §3.
- Table A selectors 0–10: none reaches the checker by direct-call closure (depth 4).
- The `104`-entry region after table A (`0xfffffff007ff0620` onward) is the tail of the
  `H1xANELoadBalancerDirectPathClient` vtable (`0xfffffff007ff0070`), whose entries are a mix of
  intra-function blocks and kernel stubs; it is not a separate dispatch table.
- No on-device oracle was run; all statements are static.

---

## 9. Artifacts (session-local, not in the repo)

`<workdir>/ane_trace/`:
`zstore/` (zword store), `up.py` (upward BFS), `down.py` (downward BFS),
`dec.py` (pseudocode printer), `vt.py` (vtable dumper), `scan_data.py` (segment pointer scan),
`up2.txt`, `cif.txt` (`createInputBuffers`), `mmr.txt` (`memoryMapRequest`).
