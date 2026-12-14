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
