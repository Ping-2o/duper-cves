# PAC_BYPASS_113926.md — hunting CVE-2026-113926 in the kernel, 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by autonomous AI agents; expect slop and
> re-verify. Authorized research on the owner's devices and Apple's publicly-shipped firmware,
> aimed at coordinated disclosure. No PoC artifact is included. Every claim below cites a
> checkable artifact (binary, function vmaddr, instruction or string) or an explicit limit.

**Advisory line** (<https://support.apple.com/en-us/150141>):
CVE-2026-113926, **Kernel** — “An app with arbitrary kernel read and write capability may be able
to bypass Pointer Authentication”, addressed with **improved memory handling**. Credited to
Team PAC (BoB 15th), Adrien Sacco, xia0o0o0o of Nebula Security and others.

**Result: UNMAPPED.** No function was localized to this CVE with a both-side semantic receipt.
The checked surface and the negative evidence are recorded below; that is the deliverable for
this pass. Re-checked a second time through the zword MCP (`diff_binaries`,
`search_instructions`, `function_at`) with the same outcome.

---

## 1. Assets and method

| Item | Value |
|---|---|
| 27.2 kernel | `.../24B115__iPhone17,5/kernelcache.release.v59.decompressed` → `com.apple.kernel`, 12,536,896 B |
| 27.3 kernel | `.../ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` → `com.apple.kernel`, 12,586,160 B |
| Tool | zword 0.2.2 (`~/.local/bin`), own store `zw_113926` |
| Extraction | `ipsw kernel extract <kc> com.apple.kernel -o <dir>` (ipsw 3.1.748) |

`zword diff` of the two `com.apple.kernel` images:

```
matched 20411   changed 2966   added 87   removed 20
identical 17445  ambiguous_groups 578
unmatched_new 1426  unmatched_old 1426
basis: exact_code 15312, structure 5099
```

Both images were swept in full (`sweep-run --all`: **21,587** published functions for 27.2,
**21,654** for 27.3), and reference indexes were built (4,088,316 and 4,089,315 references).

---

## 2. Ptrauth-specific checks performed

1. **String census** over both kernels for
   `ptrauth|pointer auth|pacib|pacia|autib|autia|xpaci|xpacd|discriminator`:
   **7 strings in each build, zero added, zero removed.** The set is
   `_ptrauth_utils_auth_blob_generic`, `_ptrauth_utils_sign_blob_generic`,
   `Break 0x%04X instruction exception from kernel. Ptrauth failure with %s key resulted in
   0x%016llx`, `ptrauth_disabled=1`, `ptrauth_enabled`, `ptrauth_utils.c`,
   `ptrauth_utils_auth_blob_generic: ptr must not be NULL @%s:%d`.
2. **The ptrauth blob helpers themselves.** The `ptr must not be NULL` string xrefs four
   functions at `0xfffffff00b306470`, `0xfffffff00b3064b4`, `0xfffffff00b3064f8`,
   `0xfffffff00b30653c` (27.2). Their pairs in 27.3 are `0xfffffff00b351c40`,
   `0xfffffff00b351c84`, `0xfffffff00b351cc8`, `0xfffffff00b351d0c`, each **similarity 1000**
   (instruction-identical; only the embedded return addresses and one global slot differ).
   **The fix is not in the auth/sign blob helpers.**
3. **Rare-mnemonic census** (`search-insns`, non-prologue mnemonics):
   `autia 9, xpaci 4, xpacd 6` unique instructions in **both** builds (the reported
   `xpacd 6→10` is overlapping-graph duplication, not new instructions); `pacib/pacdb/autib/autdb/
   autiza/autizb = 0` in both; `pacia 270, pacda 348, pacga 127` in both. The hit *sets* are the same
   code shifted by ~0x4a000 (`0xabc...→0xac0...`, `0xabdf...→0xac1f...`), i.e. no ptrauth
   instruction was added or removed by the fix.
4. **`pacibsp` is ubiquitous** (6,367 hits in 27.2), so raw PAC-instruction presence cannot
   discriminate a fix; only key/discriminator/check changes could, and none were found.
5. **High-similarity changed pairs** (smallest diffs, where a one-line PAC fix would hide):
   pair-diffed the tail of the changed list (`0xb33a74c→0xb385eb0`, `0xb35a008→0xb3a576c`,
   `0xb38d3b0→0xb3d8b48`, `0xb3ebacc→0xb437348`, `0xb41e770→0xb469fc4`, `0xb31eba0→0xb36a320`,
   `0xb33604c→0xb3817b0`, `0xb40d110→0xb458964`, …). Every `-/+` ptrauth line was an address
   shift of a global slot or return address (`g_fffffff00b7e9910` → `g_fffffff00b831c50`, etc.),
   **not** a changed key, discriminator, or new authentication check.

---

## 2b. Second pass through the zword MCP (2026-12-16)

`diff_binaries` on the two kernels returned the same content-addressed result as the CLI run:
`diff_id 9485220af1d3643f4638ee4b99da8b57c03e7c756fe488bdea8b94895ffac3c1`, counts
20,411 matched / 2,966 changed / 87 added / 20 removed / 1,426 unmatched per side.

Authenticated branch/return families (`search_instructions`, linear): `retaa 3/3`,
`braaz 2/2`, `blraaz 6/6`, `retab`, `braa`, `blraa` capped at 256 hits on both sides;
`brab`, `blrab`, `eretaa`, `eretab` = 0 on both. No family gained or lost members.

Pair-view classification of every function carrying `autia`/`xpaci`/`xpacd`/`pacga` or the
ptrauth blob helpers (27.2 → 27.3 vmaddr, grade):

| 27.2 vmaddr | 27.3 vmaddr | Pair result | Grade |
|---|---|---|---|
| `0xfffffff00abb5844` | `0xfffffff00abf5844` | changed, sim 997, only return-address shifts | UNMAPPED |
| `0xfffffff00abd414c` | `0xfffffff00ac140cc` | changed, sim 993, constants = line number 0x9ac→0x9b3 + table bases; no PAC key/discriminator change | UNMAPPED |
| `0xfffffff00abe9668` | `0xfffffff00ac295dc` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abe27cc` | `0xfffffff00ac22740` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abc45c0` | `0xfffffff00ac045ac` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abdfbd8` | `0xfffffff00ac1fb4c` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abdfe3c` | `0xfffffff00ac1fdb0` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abea574` | `0xfffffff00ac2a4e8` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00abeaccc` | `0xfffffff00ac2ac40` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00aba8d08` | `0xfffffff00abe8d08` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00b306470` | `0xfffffff00b351c40` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00b3064b4` | `0xfffffff00b351c84` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00b3064f8` | `0xfffffff00b351cc8` | identical, sim 1000 | UNMAPPED |
| `0xfffffff00b30653c` | `0xfffffff00b351d0c` | identical, sim 1000 | UNMAPPED |

The four ptrauth-heavy added functions (`0xac3e450`, `0xae498b0`, `0xb2decf8`, `0xb453434`)
have no old-side pair, so they stay SHAPE leads only. `caller_args` on the blob helpers was
not reached because no candidate survived pairing.

---

## 3. Candidate list

| Candidate | 27.2 vmaddr | 27.3 vmaddr | Grade | Why |
|---|---|---|---|---|
| (none with a semantic ptrauth receipt) | — | — | **UNMAPPED** | all diffed ptrauth lines are address churn |

**Shape leads for a follow-up pass (not CVE assignments):** among the 87 added functions, several
combine signing *and* authentication on pointers, which is where a memory-handling hardening
would live: `0xfffffff00ac3e450` (`da_sign` + `ia_sign`), `0xfffffff00ae498b0`
(`da_sign` + `da_authenticate`), `0xfffffff00b2decf8` (`ia_sign` + `ia_authenticate`),
`0xfffffff00b453434` (`ia_sign`, `da_sign`, `da_authenticate`, `ia_authenticate`). These are
**SHAPE-only**: added-function classification across a layout-shifted kernel is not proof that
any of them is the CVE-113926 fix.

---

## 4. Reachability and what 27.2 allows (advisory premise)

The advisory already grants the attacker **arbitrary kernel read/write**; it asks whether PAC can
then be bypassed. The generic 27.2 exposure is that any authenticated pointer stored in writable
kernel memory can be transplanted if the same key+discriminator is reused by the reader. No single
such reader was localized, so no per-function reach statement (app-reachable vs privileged,
user-client method, sysctl, etc.) can be made for this CVE in this pass.

---

## 5. Honest negatives / limits

- `com.apple.kernel` is stripped: `functions --name-contains ptrauth|auth|pac|sign` returns 0 in
  both builds, so name-based filtering is impossible.
- `search-insns` pagination repeats pages (cursor does not advance monotonically), so global
  instruction counts are lower bounds, not exact totals; only one-page sets and unique-address
  sets were trusted here.
- Of 2,966 changed pairs and 2,852 unmatched functions (1,426 per side), only a bounded sample was
  pair-diffed. A fix sitting in an unmatched or unsampled function remains possible.
- No KDK/XNU source for 27.2/27.3 was available to name the functions.
- The ptrauth string set and the `ptrauth_utils` blob helpers are provably unchanged; everything
  beyond that is unproven, not disproven.
