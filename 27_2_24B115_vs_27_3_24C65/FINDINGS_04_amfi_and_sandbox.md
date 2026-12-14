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
