# ANE "kernel call / remote call" hunt — AppleH16ANEInterface

Authorized security research on the owner's device and Apple's publicly shipped firmware.
Crash-oracle discipline only. Everything below is instruction-level evidence from the
binaries named in §1; inferred semantics are labelled as such.

Grading used throughout:

| grade | meaning |
|---|---|
| **PROVEN** | instruction-level verified on our binary, and bounded (no user-controlled target) |
| **CONFIRMED** | decompiled + data-table verified, semantics clear |
| **SHAPE** | structural evidence only; part of the semantics is inferred |
| **UNMAPPED** | not reachable / not resolvable with the current index |

---

## 0. Verdict

**There is no generic "kernel call" primitive in this kext** — no interface that takes a
handle plus an arbitrary routine/opcode and makes the kernel call it. Concretely:

* No `ANE_ProgramFunctionCall` or equivalent exists: the string `FunctionCall` has **0**
  matches in the image; the only "procedure call" objects are the *firmware* SNE command
  builders (`buildFirmwareProcedureCallRequest`, `sCSneCmdProcedureCall*`), §5.
* No external-method argument becomes a function pointer or an unchecked dispatch index.
  The one opcode dispatcher found (`ZinRtDeserializeUtil::HandleOperationCommand`) is a
  compiler-generated computed-goto over a fixed opcode range with a static table living in
  `__TEXT_EXEC`; every target lands inside the same function (§4).
* The three real "call" models in ANE are: **app → kernel** (IOExternalMethod selectors),
  **kernel → firmware** (SNE mailbox commands, procedure call), and **kernel → exclave**
  (EC upcalls, `ANEExclaveProxy`). Only the first is app-driven, and it is a fixed selector
  table, not a call primitive.

The most plausible reading of a "remote call" exploit in this driver is therefore **not**
"app calls an arbitrary kernel function", but **app-supplied program bytecode reaching the
in-kernel Zin interpreter / the firmware procedure-call builder**. That path is the one that
was hardened between 27.2 and 27.3 (§7: a new plane-id range check in
`HandleOperationCommand`). The missing state for an attacker is a *loaded program* plus the
entitlements needed to create/map it (§9).

---

## 1. Binaries, tooling, conventions

* 27.0 RC: `/private/var/.../opencode/ane/24A435/com.apple.driver.AppleH16ANEInterface`
  (`binary_id b951012f…d17d27b`, image base `0xfffffff007445130`, aarch64 Mach-O kext)
* 27.2 RC (24B115) and 27.3 (24C65): sibling copies, `binary_id 68cb3651…` and `12fe62e1…`
* Kernelcache paths for the kernel proper were supplied but are not needed for this kext-level hunt.
* Tooling: zword MCP. All addresses below are **vmaddr** in the 24A435 kext unless stated.
  The kext was copied into the zword import root (outside the repo); no repo file was touched
  except this document.

### Pointer decoding receipt (used for the dispatch tables)

Kext data pointers in `__DATA_CONST` are arm64e-chained: the stored 64-bit value carries PAC
bits in the high half and `VA - 0xfffffff007000000` in the low 32 bits. Verified by decoding
a table entry that resolves to a function zword independently decompiled
(`0x8050bcad01cb8a8c → 0xfffffff008cb8a8c`). Table stride is **40 bytes**
`{func, structIn?, scalarIn?, structOut?, structOut?}` with the four counts stored as 32-bit
fields in 64-bit slots.

---

## 2. The external-method surface (what an app can actually call)

### 2.1 `newUserClient` decides which table you get

`ANEDriver::newUserClient` at `0xfffffff008c1612c` (log string "newUserClient" at
`0xfffffff007446d18`, `ANEDriver::newUserClient type=%u` at `0xfffffff007458728`):

* `type == 6` → `0xe00002c9`
* `type == 1` or `type == 4` → creates class `g_fffffff007fefa60`, calls
  `sub_fffffff008cbbac0` (**H11ANEInDirectPathClient** wrapper, log string at
  `0xfffffff007472fe3`)
* any other type → creates class `g_fffffff007fef3d8`, calls `sub_fffffff008cbb828`
  (**H11ANEInUserClient** wrapper, log string at `0xfffffff007472f7c`)

Both wrappers build a policy struct via `sub_fffffff008cb43b4` (`0xfffffff008cb43b4`), which
reads two entitlements:

* `com.apple.ane.iokit-user-access` (`0xfffffff00744ff94`)
* `com.apple.ane.allow-dataChaining-access` (`0xfffffff00744ffb4`)

and then tail-calls an IOKit import with `(pid, policy_buf, 0x80)`. The flags are stored, not
fatal: the wrapper continues into `externalMethod`. `H11ANEInUserClient` requests both
checks (`sub_fffffff008cb43b4(x1, 2, 1, 1)`), `H11ANEInDirectPathClient` requests
`(x1, 1, 0, 1)` (data-chaining only) — receipt in the two decompiled wrappers at
`0xfffffff008cbb828` / `0xfffffff008cbbac0`.

> This matches the device receipts: opening succeeds unentitled, and individual operations
> are refused later (NotReady / BadArgument / NotPermitted) rather than at open.

### 2.2 Table B — `H11ANEInUserClient`

Dispatch table at `0xfffffff007ff0148`, count `0x10`, referenced by `0xfffffff008cbb994`.

| sel | handler (vmaddr) | input counts (struct/scalar) | observed semantics |
|---|---|---|---|
| 0 | `0xfffffff008cb8a8c` | structIn `0x88` | logs tag `removeCachedMutableWeightsBuffer`, then tail-calls a PAC'd GOT slot (`0xfffffff008009768`) |
| 1 | `0xfffffff008cb8be4` | – | no counts; semantics not examined |
| 2 | `0xfffffff008cb8ccc` | structIn `0x20` | allocates a `0xa630`-byte object via `0xfffffff008d65c60`, populates it through PAC'd vtable calls, then `0xfffffff008cb5c44(...)` + `0xfffffff008d5fb98(...)` — program create/prepare shape |
| 3 | `0xfffffff008cb8e74` | structIn `0x20` | logs and short path |
| 4 | `0xfffffff008cb901c` | structIn `0x38`, structOut `0x38` | calls a PAC'd virtual on `x21`, writes result |
| 5 | `0xfffffff008cb9160` | structIn `0x38` | **`ANE_ProgramOutputSetEnqueue`** (string `0xfffffff007450461`) |
| 6 | `0xfffffff008cb9250` | structIn `0x10` | **`ANE_ProgramInputsReady`** (string `0xfffffff00745047d`) |
| 7 | `0xfffffff008cb9340` | structOut `0x80` | **`ANE_MemoryMapRequest`** (string `0xfffffff007447757`) — the entitlement-gated one (device receipt) |
| 8 | `0xfffffff008cb9430` | structIn `0x20` | **`ANE_MemoryUnMapRequest`** (string `0xfffffff00744791e`) |
| 9 | `0xfffffff008cb95dc` | structIn `0x20` | **`ANE_ProgramChainingSetActiveProcedure_locked`** (string `0xfffffff007450494`) |
| 10 | `0xfffffff008cb9788` | structIn `0x10`, structOut `0x18` | PAC'd tail-call through GOT `0xfffffff0080097d8` |
| 11–15 | `0` | – | null entries (unsupported) |

Semantics for 5/6/7/8/9 come from the `ANE_*` string passed to the log helper inside each
handler's pseudocode, so they are the handler's own function tag, not a guess.

### 2.3 Table A — `H11ANEInDirectPathClient`

Dispatch table at `0xfffffff007ff03c8`, count `0xb`, referenced by `0xfffffff008cbbb98`.

| sel | handler (vmaddr) | counts | observed |
|---|---|---|---|
| 0 | `0xfffffff008cb8a8c` | structIn `0x88` | shared with Table B sel0 |
| 1 | `0xfffffff008cb8be4` | – | shared with Table B sel1 |
| 2 | `0xfffffff008cb9920` | scalarIn 1, structIn `0x400`, scalarOut 1 | **`brk #0xc471`** — deliberate trap stub (see receipt) |
| 3 | `0xfffffff008cb9c04` | structIn `0x28` | `return sub_fffffff008d66460(...) == 0` |
| 4 | `0xfffffff008cb9cf4` | structIn `0xc2` | allocates object, signs a vtable pointer |
| 5 | `0xfffffff008cb9de4` | scalarIn 1, structIn `0x82` | PAC'd tail-call through GOT `0xfffffff008009930` |
| 6 | `0xfffffff008cb9f78` | structIn `0x82` | clears fields, calls `0xfffffff008d66070` |
| 7 | `0xfffffff008cba0f8` | structIn `0x10`, structOut `0x18` | `*(uint64_t*)x0 = x16` |
| 8 | `0xfffffff008cba280` | structIn `0x20` | allocates `0x1a0` with string `H11ANEInUserClient` (`0xfffffff007450256`) |
| 9 | `0xfffffff008cba370` | scalarIn 1, structIn `0x208` | clears fields, signs vtable |
| 10 | `0xfffffff008cba62c` | scalarIn 1 | allocates `0x1a0`, signs another vtable |

Trap receipt (`instructions_at 0xfffffff008cb9920`):

```
0xfffffff008cb9920  208e38d4  brk #0xc471
0xfffffff008cb9924  dbaf0214  b 0xfffffff008d65890
```

**Discrepancy to re-check on device:** the supplied receipts say the *type-1* client's
`sel2` returns NotReady asynchronously. But `newUserClient` maps type 1 to the
DirectPath wrapper, and DirectPath entry 2 is a `brk` trap (a call would panic, not return
NotReady). Either the harness's "sel" numbering is not the raw selector index, or the
receipts were taken on the other client class (the one created for types other than 1/4/6).
This matters before grading any sel2-based claim.

---

## 3. Is there a "handle → kernel routine" interface?

Searched the string space for the classic shapes:

* `FunctionCall` → 0 matches.
* `ProgramFunctionCall` → 0 matches.
* Procedure-call objects are firmware command builders, not kernel entry points (§5).

The only "something with a handle → method" mechanisms are ordinary C++ virtual calls on
kernel objects the driver itself allocated (`__aarch64_pointer_auth_da_authenticate` +
`ia` + indirect call in the decompiled handlers). The targets are vtable slots of driver
objects, never values from `IOExternalMethodArguments`. **Grade: PROVEN (absence) for the
examined handlers; the function index is partial, so "not found" is not "cannot exist".**

---

## 4. The in-kernel opcode interpreter: `ZinRtDeserializeUtil::HandleOperationCommand`

* Function `0xfffffff008cae564` (extent → `0xfffffff008caf898`), name from the demangled
  signature string at `0xfffffff00744f4d8`.
* Single caller: `0xfffffff008cab02c` (call site `0xfffffff008cab1fc`).
* Call chain up: `0xfffffff008cab02c ← 0xfffffff008caa8a8 ← 0xfffffff008caa770 ←
  RtDeserialize 0xfffffff008ca9ea8 ← 0xfffffff008c9e174` (program setup). The last hop into
  the user-client method is **UNMAPPED** (partial reference index), but this is the Zin
  program-deserialisation pipeline.

### 4.1 Command format

Each command is a 64-bit word read by `sub_fffffff008cabe00(it)`:

* low 32 bits = opcode, compared against ranges `0x400…0x624`
* high 32 bits = payload (`v19 >> 0x20`), written into fields of the operation description

### 4.2 Dispatch is a bounded computed-goto

For opcodes `0x440…0x452` the pseudocode is:

```c
uint64_t v20 = (uint32_t)v19 - 0x440;
if ((uint32_t)v19 - 0x440 <= 0x12)
    __jump_indirect((int32_t)*(uint32_t*)((v20 <= 0x12 ? v20 : 0) * 4 - 0xff7350768) - 0xff73516d4);
```

`-0xff7350768` = `0xfffffff008caf898` (table base), `-0xff73516d4` = `0xfffffff008cae92c`
(code base). Decoding the 19 entries from the file:

```
targets: 0xfffffff008cae938 0xfffffff008caf590 0xfffffff008caf540 0xfffffff008caf568
         0xfffffff008caf504 0xfffffff008caf5b8 0xfffffff008caf5e0 0xfffffff008caf57c
         0xfffffff008caf61c 0xfffffff008caf52c 0xfffffff008caf608 0xfffffff008caf4f0
         0xfffffff008caf518 0xfffffff008caf5cc 0xfffffff008caf4dc 0xfffffff008caf554
         0xfffffff008caf4c8 0xfffffff008caf5a4 0xfffffff008caf5f4
```

All 19 targets lie inside `0xfffffff008cae564…0xfffffff008caf898`. The table is read-only
code-relative data; no user value can steer the branch outside the function.
**Grade: PROVEN (bounded).**

### 4.3 Bounded write receipt

For opcodes `≥ 0x480`:

```c
if ((uint32_t)v19 - 0x480 >= v21->field_38) return 2;      // range check
v21->field_40[(opcode - 0x480)] = v19 >> 32;               // 4-byte indexed write
```

`v21` is a kernel-side operation description; the index is user bytecode but checked
against the object's own count. Opcodes `0x400/0x401` write fixed slots `x2[4]`, `x2[5]`;
`0x402` calls `sub_fffffff008cae418(x0, payload, x2+6)`. **Grade: CONFIRMED (checked write).**

### 4.4 Cross-version delta (27.2 → 27.3)

`diff_binaries` on 24B115 vs 24C65, function pair old `0xfffffff008d0713c` /
new `0xfffffff008cd4ed0` (matched by structure, similarity 994):

* `+14` instructions (`1229 → 1243`), one added import call (`fn_3718`), string added:
  `"%s: plane id %u out of range"`.
* In 24C65 that string is at `0xfffffff00747797a`, referenced at
  `0xfffffff008cd61fc` inside `HandleOperationCommand` (`0xfffffff008cd4ed0`).
* The same function in 27.0/27.2 has no such string → the plane-id range check is new in 27.3.

This is the strongest cross-version signal that the operation-command interpreter is where
ANE-related hardening happens. The exact compared bound has not been extracted yet
(**SHAPE** for "what it bounds", **PROVEN** for "the check is new in 27.3").

For contrast, `validateProcedureId` (old `0xfffffff008cc7da4` → new `0xfffffff008c6ff0c`)
diffed as structurally unchanged: 6 changed blocks out of 25, all address/constant
relocations, calls and strings unchanged. Its bounds check survived 27.3 as-is.

---

## 5. The firmware procedure-call path (the real "remote call")

This is the closest thing in the kext to a "call" primitive: a kernel-built SNE mailbox
command that tells the ANE firmware to execute a *procedure* of the loaded program.

### 5.1 Procedure id validation

`validateProcedureId` at `0xfffffff008c231f4` (string `0xfffffff007447a60`), called from
`0xfffffff008c21394` (sites `0xfffffff008c21bd4`, `0xfffffff008c21bf8`). Decompiled:

* takes `procedure_id = x1->field_1c`
* compares it against a count (`*(u32*)(obj+0x1a8)` or `v1->field_1fb4`)
* on out-of-range returns `0xe00002c2` (kIOReturnBadArgument) with a log
* otherwise indexes a table of `0xb40`-byte records (`v2 + 0x1d0 + id*4` / `base + id*0xb40`)

**Grade: CONFIRMED (bounds-checked).** This is the check that keeps a procedure id from
becoming an arbitrary index.

### 5.2 Procedure-call command construction

`buildFirmwareProcedureCallRequest` at `0xfffffff008c4645c` (string
`0xfffffff0074485a8`), caller `0xfffffff008c45720` (site `0xfffffff008c458ac`).
Decompiled highlights:

* command buffers from zero-filled `__DATA` globals `0xfffffff007ffa6f0`,
  `0xfffffff007ffa730`, `0xfffffff007ffa770` (the `site.sCSneCmdProcedureCall*` names at
  `0xfffffff007448621/5f5/5ca` attach to these SNE command objects);
* three size/opcode variants: `0x1a30/0x211`, `0xc60/0x204`, `0xca8/0x20c`
  (opcode stored as a 16-bit at `buf+4`);
* the number of packed operations is counted and **capped at `0x40`**:
  `if (count > 0x40) return 0xe00002bd;`
* each operation is packed by `sub_fffffff008c478b8` into `0x30`-byte entries;
* procedure/op data come from the program object (`x1`), including per-op type bitmask
  dispatch (`1 << op_type`, types `≤ 0xd`).

**Grade: CONFIRMED (bounded firmware RPC).** It is a firmware call, not a kernel call:
the target is the ANE firmware executing the already-validated program, and the sizes and
counts are capped in-kernel before submission.

---

## 6. Exclave / EC upcalls (kernel → exclave)

Strings and functions: `ANEExclaveProxy` (`0xfffffff007451d21`), `aneExclaveUpcallEventHandler`
(`0xfffffff007454d3e`), `ANEDriverECCmdQueryForResult` / `PersistentClientUpcallAck` /
`SaveExclaveState` / `RestoreExclaveState` / `PauseExclaveWork` / `ResumeExclaveWork` /
`StartFirmwareRecoveryProcess` / `EndFirmwareRecoveryProcess` / `PreparePowerOff` /
`ProvideXnuContentFileSize` (`0xfffffff007451e78…0xfffffff007451faf`).

Direction is kernel → exclave via `aneExclaveUpcallEventHandler`; the arguments are
exclave state and firmware recovery state, not app data. No external-method selector in
§2 references these functions. **Grade: UNMAPPED for app reachability; SHAPE that it is
not app-driven.**

---

## 7. Ranked candidates

| # | candidate | receipt | grade | can it give an arbitrary call/write? |
|---|---|---|---|---|
| 1 | Zin opcode interpreter (`HandleOperationCommand`) consuming app-supplied program bytecode | `0xfffffff008cae564`; jump table `0xfffffff008caf898`; bounded write §4.3 | **PROVEN bounded**; missing plane-id check in 27.0/27.2, added 27.3 | No arbitrary call. A bounded, program-object-relative write. Value depends on whether the program blob is attacker-supplied and whether the bounds/counts it checks are themselves trustworthy. |
| 2 | Firmware procedure-call builder | `buildFirmwareProcedureCallRequest 0xfffffff008c4645c`; `validateProcedureId 0xfffffff008c231f4`; cap `0x40` | **CONFIRMED bounded** | No kernel call. Executes validated program procedures in firmware. |
| 3 | `ANE_MemoryMapRequest` (Table B sel7) | handler `0xfffffff008cb9340`; `ANE_MemoryMapRequest 0xfffffff008c26148`; structOut `0x80` | **CONFIRMED** surface, **gated** per device receipt | Maps client memory into ANE/DART. Gated by `com.apple.ane.iokit-user-access`. Highest classic-impact if the gate or the map validation is wrong, but it is not a call primitive. |
| 4 | Table A sel2 trap | `0xfffffff008cb9920`: `brk #0xc471` | **PROVEN** | No. Kernel DoS only (panic), and only if reachable. |
| 5 | Exclave EC upcalls | §6 | **UNMAPPED** | Unknown; not app-driven in the examined code. |

### Most plausible "kernel call" path

`app program blob` → `RtDeserialize` (`0xfffffff008ca9ea8`) → `HandleOperationCommand`
(`0xfffffff008cae564`) → operation descriptions → `buildFirmwareProcedureCallRequest`
(`0xfffffff008c4645c`) → SNE mailbox → ANE firmware. Every link is a fixed interpreter or
a capped command builder; the callable target is always firmware, never an app-chosen
kernel address.

### What state is missing

1. **A loaded program.** The Zin interpreter and the procedure-call builder only run on
   program objects. Per the device receipts, sel2 without a program returns NotReady, and
   program creation/mapping goes through the entitlement-checked operations.
2. **The entitlements** (`com.apple.ane.iokit-user-access`,
   `com.apple.ane.allow-dataChaining-access`) for the memory-map/chaining operations.
3. **The selector-numbering ground truth.** The type-1 client maps to the table whose
   sel2 is a trap (§2.3), which contradicts the NotReady receipt. Pinning the harness's
   selector numbers to raw indices is required before any sel2 claim can be graded PROVEN.
4. **Program-blob provenance.** Which user client operation accepts the program bytes, and
   whether the Zin `field_38`/`field_1fb4` counts are derived from the same blob they bound
   (self-referential bounds are not real bounds). Not yet traced end to end.

---

## 8. Receipts index

| claim | receipt |
|---|---|
| newUserClient type routing | `0xfffffff008c1612c`, decompiled; type checks `1/4/6` |
| Table B base/count | `&0xfffffff007ff0148`, count `0x10`, wrapper `0xfffffff008cbb994` |
| Table A base/count | `&0xfffffff007ff03c8`, count `0xb`, wrapper `0xfffffff008cbbb98` |
| arm64e pointer decode | `0x8050bcad01cb8a8c → 0xfffffff008cb8a8c` (matches independently decompiled function) |
| Table A sel2 trap | `instructions_at 0xfffffff008cb9920` → `brk #0xc471` |
| Table B sel5/6/7/8/9 names | handler pseudocode log tags → `0xfffffff007450461`, `0xfffffff00745047d`, `0xfffffff007447757`, `0xfffffff00744791e`, `0xfffffff007450494` |
| interpreter dispatch | `0xfffffff008cae564`, table `0xfffffff008caf898`, 19 targets all in-function |
| interpreter bounds check | `(op-0x480) < field_38` before `field_40[idx] = payload` |
| interpreter 27.3 delta | 24C65 string `0xfffffff00747797a`, site `0xfffffff008cd61fc`; diff similarity 994, +14 insns, +1 import |
| procedure id check | `0xfffffff008c231f4`, count compare, `0xe00002c2` on OOB |
| firmware call builder | `0xfffffff008c4645c`, cap `0x40`, sizes `0x1a30/0xc60/0xca8`, opcodes `0x211/0x204/0x20c` |
| entitlements | strings `0xfffffff00744ff94`, `0xfffffff00744ffb4`; policy builder `0xfffffff008cb43b4` |

## 9. Limits

* The function index reports `partial` (indirect calls, undecoded gaps). "Not found" means
  not found in the decoded graph, not proof of absence.
* Register provenance in the large handlers is decompiler-inferred (`aapcs64 … inferred`);
  any conclusion that depends on which register held `IOExternalMethodArguments` is SHAPE.
* Device-side reachability grades rely on the supplied IOReturn receipts, not on a run in
  this session.
