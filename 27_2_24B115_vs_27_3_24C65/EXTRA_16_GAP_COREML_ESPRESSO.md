# GAP_COREML_ESPRESSO.md — ANE-relevant semantic diff of CoreML and Espresso, 27.2 (`24B115`) → 27.3 (`24C65`)

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every claim
> below cites a checkable artifact (image, address, string, pseudocode). Re-verify before
> trusting any of it.
>
> Advisory (iOS 27.3): https://support.apple.com/en-us/150141
> - **CVE-2026-132465**: OOB write, bounds checking; app may cause unexpected system termination.
> - **CVE-2026-113923**: OOB write, bounds checking; app may cause unexpected system termination
>   or **corrupt kernel memory**.
>
> This file fills the two "not covered at all" rows of `16_ane_gap/GAP_DYLIBS.md` §6 (CoreML,
> Espresso). It does **not** re-open the U1..U5 map of `15_ane_userspace/ANE_USERSPACE.md`.

Grades: **MATCHED** = a pre-existing path got a real check · **ADDED** = new feature / new code
whose checks are built in · **PRE-EXISTING** = the same check exists in 27.2 (not a 27.3 fix) ·
**UNMAPPED** = no defensible assignment. CVE fit uses the `15_ane_userspace` convention
(**PROVEN** / **CONFIRMED** / **SHAPE** / **UNMAPPED**).

---

## 1. Inputs and builds

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` (27.2 RC) | `24C65` (27.3) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` (extracted from `iPhone17,5_27.3_24C65_Restore.ipsw` with `ipsw extract --dyld`) |
| work dirs | `<workdir>/272` | `<workdir>/273` |

Images (install paths):
`/System/Library/Frameworks/CoreML.framework/CoreML`,
`/System/Library/PrivateFrameworks/Espresso.framework/Espresso`.

Extracted-image SHA-256 and size (these SHA values match the first-16-hex pins already recorded in
`15_ane_userspace/ANE_USERSPACE.md` §1, so this is the same pair of images):

| image | build | SHA-256 | size |
|---|---|---|---|
| CoreML | 27.2 | `33cbae7bf5f57ea053b2ff696729d6410f02f71f34c340aea061b419293dc305` | 11,164,648 |
| CoreML | 27.3 | `10be4f5e4fd51eaaab0e6a1674fcfff976f96e2fbc2fc58c2be738cc93bd765f` | 11,181,072 |
| Espresso | 27.2 | `d07d2b2f24b9f898abadb11b8b67b3f184fea68f81fbc50ed9626aee00b17cfd` | 22,976,648 |
| Espresso | 27.3 | `d32793bf9172541b39d1a7afab8ab5380f0330b532abc9c09f2a32383e4e9314` | 22,976,648 |

Versions (`strings -a` banners): CoreML `3600.25.2` → `3610.2.3`; Espresso/E5Common
`3605.3.2` → `3610.2.4`. All vmaddrs below are dyld-cache vmaddrs preserved in the extracted
Mach-O.

Tools: `ipsw` 3.1.748 (`dyld extract`), zword 0.2.2 (`diff`, `dyld-cache` strings/resolve/callees,
`decompile`), `nm -a`, `strings -a -n 5`.

---

## 2. Method

1. Carve both images from both caches; pin by SHA-256.
2. `nm -a` symbol sets, joined by name with `.cold.N` and trailing numeric suffixes folded →
   added / removed symbols.
3. `strings -a -n 5` set difference, then filtered to ANE vocabulary
   (`ANE|Ane|ane_|ANEC|ANEF|ANES|E5RT`) crossed with bound vocabulary
   (`bound|limit|exceed|too large|out of range|invalid size|overflow|clamp|max`).
4. `zword diff <old> <new>` → `summary`, `changed`, `added`, `removed` views. Every changed pair
   is classified by its `changes` set (`strings` only, `instructions` only, `constants`,
   `call_targets`, `size`).
5. For each ANE-named changed pair: page the `pair` view and diff the **normalised pseudocode**
   (zword maps strings to their text, matched functions to their names, addresses to `L<n>`).
   Two automated filters then discard churn and keep only:
   - **signal lines** — added lines carrying a quoted string or a call to a *named* function that
     has no normalized counterpart among the removed lines (`signal_scan.py`);
   - **new numeric comparisons** — added comparison lines with numeric immediates that do not
     cancel against the old side (`cmp_scan.py`).
6. Every surviving line is resolved by hand: `zword dyld-cache <cache> resolve --address <stub>`
   names the import behind a shifted stub, and `… callees --image <image> --function <addr>`
   compares the resolved callee sets of a pair.

---

## 3. Structural result

### 3.1 Symbols

After folding numeric suffixes the symbol sets are **identical** except:

| image | 27.3 only | 27.2 only |
|---|---|---|
| CoreML | `_swift_release_x9` (a Swift runtime thunk) | — |
| Espresso | one `___block_literal_global.N` | — |

No named function, class, selector, export or import was added or removed. The 118/119
(CoreML) and 488/488 (Espresso) raw name differences are all local-symbol renumbering
(`___block_literal_global.N`, `onceToken`, `_ZL…Name11MLModelType.N`, …).

### 3.2 Whole-image function diff (`zword diff --view summary`)

| metric | CoreML | Espresso |
|---|---|---|
| matched | 16,384 | 33,027 |
| identical | 15,975 | 32,100 |
| changed | 409 | 927 |
| added | 403 | 1,609 |
| removed | 411 | 1,609 |
| unmatched new / old | 210 / 202 | 8 / 8 |
| ambiguous groups | 71 | 4 |
| function index | partial (both sides) | partial (both sides) |

All added/removed rows are **unnamed** (`--view added|removed` returns no name on either side);
combined with §3.1 this means no named API appeared or disappeared. The equal 1,609/1,609 in
Espresso is the unmatched-local-function churn, not 1,609 real additions: the named symbol set is
unchanged.

### 3.3 Strings

| image | 27.2-only | 27.3-only |
|---|---|---|
| CoreML | 143 | 143 |
| Espresso | 232 | 181 |

After removing build paths, SDK paths and version banners, the genuinely new strings are:

- **CoreML 27.3**: `disable_bonded_networks`, `Unable to disable bonded ANE networks: %d`,
  `DisableBondedNetworks=true` (a CFString with no decoded code reference), plus Swift type
  metadata fragments and `@(#)PROGRAM:CoreML PROJECT:CoreML-3610.2.3`.
- **Espresso 27.3**: `disable_bonded_networks`, `DisableBondedNetworks`, plus
  `@(#)PROGRAM:{E5Common,E5DBUtils,E5RTComputeRuntime,Espresso} PROJECT:Espresso-3610.2.4`.

Everything else in the delta is a path string. In particular the **libc++ hardening assertion
texts are not new**: Espresso carries **46** of them in 27.2 and **46** in 27.3 (the texts differ
only by the `iPhoneOS27.2` → `iPhoneOS27.3` SDK path prefix), and CoreML carries 0 in both.
The `27.3.Internal.sdk` prefix in the Espresso delta is build-path churn.

---

## 4. ANE-relevant findings

### CE1. CoreML: `disable_bonded_networks` switch in `_setupContextAndPlan…`  → **ADDED (feature)**

**Where:** `-[MLNeuralNetworkEngine _setupContextAndPlanWithConfiguration:usingCPU:priority:reshapeWithContainer:error:]`
27.2 `0x195b7f5e8` → 27.3 `0x195eb4538` (similarity 972, changes `instructions, call_targets, strings, size`).

Both-side receipt (dyld-cache string query `strings --image CoreML --query bonded`):

| build | string references |
|---|---|
| 27.2 `24B115` | **none** |
| 27.3 `24C65` | two sites, both inside `0x195eb4538`: `0x195eb4a10`, `0x195eb5058` |

27.3 added block (normalized pseudocode):

```c
if (*(uint32_t*)v19 == 0x2717) {                       // gated on a stored 32-bit value
    v23 = objc_retain(…(v1));
    v24 = …(v23);  objc_release(v24);
    if (v24 == 0 && (v25 = option_bool(*(uint64_t*)v2, "disable_bonded_networks", 1), v25 != 0)) {
        v27 = …os_log_subsystem…;
        if (os_log_type_enabled(v27, 2)) {
            log("Unable to disable bonded ANE networks: %d", v25);
        }
        objc_release(v28);
    }
}
```

The 27.2 pseudocode has no such block at this site (the function is otherwise the same pair,
similarity 972; the remaining line churn is address and stub renames). The `0x2717` gate is a
stored 32-bit value in the plan/configuration object; it is not resolved here. The failure path
only logs — it does not return an error.

**Verdict:** a configuration switch that disables ANE bonded execution. **ADDED**, not a fix.
No bound, no copy, no CVE. (It corrects the "CoreML: no semantic change" line of
`ANE_USERSPACE.md` §2, as `GAP_DYLIBS.md` G5 already noted.)

### CE2. Espresso: `disable_bonded_networks` option in `abstract_context::set_generic_option`  → **ADDED (feature)**

**Where:** `Espresso::abstract_context::set_generic_option(char const*, int)` 27.2 `0x194dbfa4c`
→ 27.3 `0x1950f4744` (similarity 939, changes `instructions, call_targets, strings, size`).

Both-side receipt (`strings --image Espresso --query bonded`): 27.2 none; 27.3 one site,
`0x1950f4898`, inside `0x1950f4744`.

27.3 added branch (normalized):

```c
uint32_t v10 = option_lookup(x1, "disable_bonded_networks");
if (!v5 && v10 == 0) {
    x0->field_7a = 1;      // new bool at +0x7a
    return 1;
}
```

27.2 has no such branch. The neighbouring `in_memory_model` branch moved from `field_7b` to
`field_7c`, `fast_reshape` from `field_7e` to `field_7f`, and the field at `+0x80` to `+0x88`
(CE3). Verdict: **ADDED (feature)**, no CVE.

### CE3. ANE context/kernel-object layout drift  → **refactor (supports CE1/CE2), not a fix**

The `abstract_context` object gained one byte and grew by 8 bytes of alignment:

| field (as used by `set_generic_option`) | 27.2 | 27.3 |
|---|---|---|
| new bonded flag | — | `+0x7a` (bool) |
| `in_memory_model` | `+0x7b` | `+0x7c` |
| `fast_reshape` | `+0x7e` | `+0x7f` |
| `compute_unit_mask` | `+0x80` | `+0x88` |

The same +8 growth is visible in other ANE consumers, e.g. `ANERuntimeEngine::compiler::build_segment`
(27.2 `0x194c6f14c` → 27.3 `0x194fa414c`) reads `*(uint8_t*)(x0[0xd] + 0x8b)` in 27.2 and
`+0x93` in 27.3, and `ANERuntimeEngine::compiler::get_qos` (`0x194d5cf7c` → `0x195091fac`) the same
`0x8b` → `0x93`. `should_do_ane_blob_aliasing` (`0x194d5bbc0` → `0x195090bf0`) keeps the identical
expression `return *(uint32_t*)(x0->field_68 + OFFSET) > 1;` with `0x90` → `0x98`.

These are field-offset shifts, not new checks: the comparison operators and constants are
unchanged. Verdict: **refactor**, no CVE.

### CE4. E5RT `AneInferenceOperationImplUsingDriverAPIs`: per-port descriptor grew 0x18 → 0x20  → **refactor**

**Where:** `…::EncodeOperation` 27.2 `0x1950d2814` → 27.3 `0x195407528` (similarity 979).

| aspect | 27.2 | 27.3 |
|---|---|---|
| element stride | `idx * 0x18` | `idx << 5` (= `idx * 0x20`) |
| input array 1 | `field_c0 + 8 + idx*0x18` | `field_c0 + 8 + idx*0x20` |
| input array 2 | `field_e0 + idx*0x18` | `field_e0 + idx*0x20` |
| output array base | `field_c0 + 0x17f8` | `field_c0 + 0x1ff0` |

`PrepareOpForEncode` (`0x1950d0840` → `0x19540556c`) writes to the same arrays with the same
32-byte stride in 27.3 (`field_e0 + (idx << 5)`, `| 0x10`, `| 8`). The constructor
(`0x1950d01bc` → `0x195404ee0`) still allocates `0x18` for one object on both sides, so not every
0x18 in the code is a descriptor element and I do not claim the stride changed there. The loops
remain driven by the input/output port linked lists, exactly as in 27.2: **no count check was
added**. The existing `if (<port count accessor> >= 2)` branch in `PrepareOpForEncode` is present on
both sides (27.2 stub `0x198010f80`, 27.3 stub `0x198011010`) — same check, new address.
Verdict: **refactor**, not a bounds fix; no CVE.

### CE5. CoreML: `neuralEngineCompilerOptions` condition widened  → **UNMAPPED (behavior tweak)**

`-[MLModelConfiguration(MLE5Utils) neuralEngineCompilerOptions]` 27.2 `0x195bb6f18`
→ 27.3 `0x195eebe78`:

```c
27.2:  if (v4 == 1) [options addObject:…];
27.3:  if (v4 == 1 || v4 == 0) [options addObject:…];
```

`v4` is a value derived from an object reached from the receiver; the call was resolved with
`dyld-cache resolve` to `libobjcMsgSend2.dylib!_objc_msgSend$addObject:` on **both** sides, and the
resolved callee sets of the two builds are otherwise identical (same selectors
`e5rtCustomANECompilerOptions`, `optimizationHints`, `specializationStrategy`, `array`,
`addObject:` ×2, `componentsJoinedByString:`). It changes which compiler options are appended for
one more value of `v4`. Not a bounds check. Verdict: **UNMAPPED**, no CVE.

### CE6. Build/toolchain churn  → **not a finding**

Present in both images and not ANE-specific: pointer-authentication sign/authenticate sequences
in the 27.3 codegen (`__aarch64_pointer_auth_{da,ia,ib}_…`), Swift type metadata and the
`_swift_release_x9` thunk in CoreML, and the SDK-path change in the libc++ assertion strings
(§3.3). None of it changes a comparison, a length or a call.

---

## 5. CVE and `kANEMaxBuffers` check

Explicit checks requested by the task:

| check | CoreML 27.2 / 27.3 | Espresso 27.2 / 27.3 |
|---|---|---|
| `kANEMaxBuffers` / `maxBuffers` in strings | 0 / 0 | 0 / 0 |
| `maxBuffer` in symbol table (`nm -a`) | 0 / 0 | 0 / 0 |
| ANE-vocabulary strings containing bound vocabulary | 2 / 2 (identical set) | 69 / 69 (identical set) |
| new ANE validation message | none | none |
| named function added/removed | none | none |
| new import | none | none |

The 69 shared Espresso strings include `Input blob dimensions exceed ANE limit.`,
`Output blob dimensions exceed ANE limit.`, `Input tensor extents exceed ANE limits.`,
`Kernel size exceed ANE limit.`, `Detected ANE Inference overflow.` and the NMS-on-ANE limit
messages. They are byte-identical between builds, so no ANE limit message was added, removed or
reworded.

**Does any new validation match CVE-2026-132465 or CVE-2026-113923?** No. In these two images there
is no new bounds/validation code in an ANE path that the CVEs could name:

| CVE | evidence in CoreML/Espresso | grade |
|---|---|---|
| CVE-2026-132465 (OOB write → termination) | none; the only new ANE branch is the bonded-networks feature (CE1/CE2) | **UNMAPPED** |
| CVE-2026-113923 (OOB write → corrupt kernel memory) | none; no wrapped size/length arithmetic was found in the ANE paths examined (the Zin deserializer family lives in ANEServices/ANECompiler, not here) | **UNMAPPED** |

This does not change the project-level grades in `ANE_USERSPACE.md` §11.5
(132465 SHAPE, 113923 SHAPE) — it only removes CoreML and Espresso from the candidate list. The
`kANEMaxBuffers` refusal found in 27.3 `aned` (`GAP_DYLIBS.md` G1) has no counterpart here; these
images neither implement nor consume that bound.

---

## 6. Negatives (checked surface)

| surface | count | filter | result |
|---|---|---|---|
| CoreML changed function pairs, all | 409 | `zword diff --view changed` | 259 strings-only (+9 strings+size); 150 with instruction/size change |
| CoreML ANE-named changed pairs deep-checked | 40 | name matches `MLNeuralNetwork\|NeuralNetwork\|MLE5\|ANE\|MLMultiFunction` | 31 had signal lines, 7 had new numeric comparisons; all inspected → CE1, CE5, plus layout/codegen churn |
| Espresso changed pairs, all | 927 | `zword diff --view changed` | 524 instruction-only, 326 strings-only, 77 with constants/call_targets |
| Espresso ANE-named changed pairs deep-checked | 174 | name matches `ANE\|Ane\|ane_\|E5Common.*ANE\|GetANEF` | 95 had signal lines, 36 had new numeric comparisons; all inspected → CE2, layout/codegen churn |
| ANE-vocabulary bound strings | 2 + 69 | ANE ∧ bound vocabulary, set-diffed | identical sets both builds |
| `kANEMaxBuffers` | 0 | strings + nm, both images, both builds | absent |
| named symbols | all | `nm -a` with suffix folding | identical (+ 1 Swift thunk, + 1 block literal) |

Specific expressions that looked like new checks and were refuted (same expression, shifted offset
or shifted stub):

- `MLE5StaticShapeExecutionStreamOperationPool init`: `if (v1 == 0) raise:format:` /
  `if (v2 == 0) raise:format:` exist on **both** sides (27.2 stub `0x198025ba0` = 27.3 stub
  `0x198025d20` = `_objc_msgSend$raise:format:`).
- `ANERuntimeEngine::compiler::build_segment`: the `all_blob_names_from_ANEF_model_description`
  calls appear as removed **and** added lines (stack slots moved), i.e. unchanged.
- `AneInferenceOperationImplUsingDriverAPIs::PrepareOpForEncode`: `>= 2` port-count branch on
  both sides.
- `should_do_ane_blob_aliasing`: `> 1` on both sides.
- `compiler_options_dict` (similarity 752, the lowest ANE pair): the added condition is the
  decompiler's rendering of a `std::string` SSO size check; no string or call changed.

---

## 7. Limitations

- The function index is **partial** on both sides (`old_function_index_partial`,
  `new_function_index_partial`): functions that discovery did not decode are in neither list, so
  "identical" excludes them. 403/411 (CoreML) and 1,609/1,609 (Espresso) unnamed rows are
  unmatched.
- zword normalizes addresses and names, but not stack slots, struct field offsets or stub
  addresses; the automated filters therefore over-report, and every surviving line was resolved
  by hand against the import it points to. Import-stub addresses are not resolved in bulk, only
  where a line was inspected.
- Deep pair analysis was restricted to the **ANE-named** function set. A change in an unnamed
  function would only have been caught through the global string diff (which finds only the
  bonded-network strings) or by chance. This is the residual risk of the audit.
- No runtime testing was done; nothing here is tested against the owner's device.

---

## 8. Reproduction

```bash
W=<workdir>; mkdir -p $W/272 $W/273
C272="<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e"
C273="<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e"
for p in /System/Library/Frameworks/CoreML.framework/CoreML \
         /System/Library/PrivateFrameworks/Espresso.framework/Espresso; do
  ipsw dyld extract "$C272" "$p" -o $W/272
  ipsw dyld extract "$C273" "$p" -o $W/273
done
shasum -a 256 $W/{272,273}/{CoreML,Espresso}
nm -a $W/272/CoreML | wc -l            # symbol churn: compare with $W/273/CoreML
zword diff --store $W/store $W/272/Espresso $W/273/Espresso --view summary
zword dyld-cache "$C273" strings --image Espresso --query bonded     # only 0x1950f4744
zword dyld-cache "$C272" strings --image Espresso --query bonded     # none
zword diff --store $W/store $W/272/Espresso $W/273/Espresso --view pair --function 0x194dbfa4c
zword diff --store $W/store $W/272/CoreML $W/273/CoreML --view pair --function 0x195b7f5e8
zword dyld-cache "$C273" resolve --address 0x198025d20                 # _objc_msgSend$raise:format:
zword dyld-cache "$C272" resolve --address 0x198025ba0                 # _objc_msgSend$raise:format:
```
