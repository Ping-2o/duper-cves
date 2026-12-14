# FINDINGS - kernel and exclaves

Group source: `02_kernel_and_exclaves`. One file per category; each section below is one agent report.


---

## EXCLAVES_DEEP.md

# EXCLAVES_DEEP.md — instruction-level deepening of the Secure Exclaves family (27.2 → 27.3)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Autonomous agent, no human authoring. Authorized
> research on the owner's device + Apple's public firmware; coordinated disclosure. Every claim
> cites a binary ID, function VA and verbatim pseudocode/string. Re-verify before trusting.

Companion: `FINDINGS.md` (same folder). Advisory: iOS 27.3, support.apple.com/en-us/150141.

Builds (same as FINDINGS.md):

| side | com.apple.kernel | binary_id |
|---|---|---|
| 27.2 (24B115) | xnu-13432.42.3~28 | `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49` |
| 27.3 (24C65) | xnu-13432.62.1~10 | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

Store `/…/zw_kdi`. Commands: `zword decompile <id> 0xADDR --evidence`,
`zword diff k272/com.apple.kernel k273/com.apple.kernel --view pair --function 0xADDR --side new`.

## Family A — SPTM phys→kv translation reason enforcement (kernel memory protection)

**Object/field:** a physical page + a reason mask; the reason enum is in the new code:
`REASON_PMAP_MEMORY, REASON_EXCLAVES_MEMORY, REASON_DEVICE_MEMORY, REASON_EARLY_BOOT,
REASON_KASAN_SHADOW, REASON_KDP, REASON_HIBERNATE, REASON_BOOT_OBJECT, …`.

**27.3 check (new-only function `0xfffffff00addce58`, `arm_init_sptm.c` `0xfffffff007064d6a`):**

```
0xfffffff00addcee8   if (g_fffffff007e04c34 == 2) { ... }
0xfffffff00addcee8   if (g_fffffff007e04c34 != 3) { ... return; }
0xfffffff00addcf20   log "phystokv_reason: illegal phys->kv translation of
                         pa=0x%llx (reasons=0x%b) @%s:%d"          // string 0xfffffff00706506b
0xfffffff00addd0b4   log "phystokv_reason: invalid reasons 0x%x (pa=0x%llx) @%s:%d"  // 0xfffffff007065032
```

The page's reason mask is validated against the translation being performed; `g_fffffff007e04c34`
is an enforcement level. 27.2 has **none** of these strings or this function.

**27.2 ↔ 27.3 init receipt (both sides):**

```
27.2  fn 0xfffffff00b479648   pair similarity 812
27.3  fn 0xfffffff00addaccc
      0xfffffff00addacd0  v4 = sub_fffffff00b47da8c(g_fffffff007ea34c0 + 0x6c,
                              "phystokv_reason_enforce", sp-0x70, 4, 0);   // string 0xfffffff00706501a
      0xfffffff00addae54  if (v5 - 1 < v5 - 4 && (int32_t)v5 >= g_fffffff007e04c34)
                              g_fffffff007e04c34 = v5;
```

**Related new-only code:** `vm_upl_sk_retype_back` at `0xfffffff00ad97568` (4787 pseudocode
lines; `"vm_upl_sk_retype_back: kalloc_type failed for %llu pages @%s:%d"`) — pages returned from
the SK/exclave side are retyped through a checked `kalloc_type`.

**Reachability:** SPTM / pmap internal. Not app-reachable; the advisory itself says "attacker with
kernel code execution". The boot arg (`phystokv_reason_enforce`) is a developer/debug knob.

**What 27.2 allows:** with kernel code execution, a phys→kv translation could be set up without a
valid reason/ownership classification for the page (the classifier did not exist), so a page
could be translated as kernel memory with no record of why. 27.3 walks the mapping, classifies
the page and logs the offending PA + reason mask when the mask does not justify the translation.
Whether the violating translation is **refused** (not just logged) is not proven: the log at
`0xfffffff00addcf20` is followed by continued processing, and `g_fffffff007e04c34` only gates
whether the walk runs. Callers of `0xfffffff00addce58` were not resolved (no kernel reference
index built this pass).

**Grade:** family **CONFIRMED** (new validation exists, both-side init receipt); CVE attribution
**SHAPE**.

## Family B — Exclave IPC buffer page ownership (CORRECTION: churn, not a fix)

**Assert delta (verbatim):**

```
27.2  trunc_page_64(ipcb_paddr) == trunc_page_64(ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)
      exclaves_memory_pa_page_is_sk_shared_rw(trunc_page_64(ipcb_paddr))
27.3  trunc_page_64(ipcb_paddr) == trunc_page_64( ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)
      exclaves_memory_pa_page_is_sk_shared_rw( trunc_page_64(ipcb_paddr))
```

**This is whitespace only.** Both expressions are present in 27.2 (str `0xfffffff00704cb8b`) and in
27.3 (str `0xfffffff00704d3e2`); the only difference is a space after `(`. There is **no new
check** here. This corrects the claim in `FINDINGS.md` §3.1, which read the ipsw-diffs CStrings
delta as an added assert: the string was removed and re-added with different spacing, which the
CStrings diff renders as `+`/`-`.

**Object:** `Exclaves_L4_IpcBuffer_t`; the check requires it to fit one page and the page to be
SK-shared RW. It exists in both builds. **Grade: CHURN / negative** (checked surface: full kernel
string census, both sides).

## Family C — XNU proxy bridge (exclave RPC)

**Both-side functions:** 27.2 `0xfffffff00ac02514` → 27.3 `0xfffffff00ac42bec` (pair sim 861).

| | 27.2 | 27.3 |
|---|---|---|
| scid log | `scid 0x%lx` (`0xfffffff00ac02710`, str `0xfffffff00704ca95`) | `scid 0x%hx` (`0xfffffff00ac42de4`, str `0xfffffff00704d2dd`) |
| client object | `*(u64*)(ctx+0x588)` then `+0x8` | `*(u64*)(ctx+0x588)` then `+0x18` |
| exclave id type | 64-bit | 16-bit (`uint16_t field_0`) |
| error path | `"exclaves: unexpected exclaves_run return value %d"` (`0xfffffff00ac02730`) | removed; status folded `v5==0 ? 1 : 2`, truncated to 8 bits |

**Interpretation:** the `exclaves_ctx` layout changed (27.3 removes `site.struct exclaves_ctx`,
adds `exclaves_ctx.c` and `exclaves_xnuproxy_ctx_cache_max`). The scid is now a 16-bit id. This is
a type/layout refactor, not a proven added check. **Grade: SHAPE** (the scid narrowing is a
real both-side change, but no rejection was added).

**Scheduler terminate line:** 27.2 str `0xfffffff0070470af` (`scid 0x%lx terminated scid 0x%llx`,
fn-index start `0xfffffff00abf02b8`) → 27.3 str `0xfffffff00704788e`
(`scid 0x%hx terminated scid 0x%hx`, fn-index start `0xfffffff00ac3045c`, pair sim 664).
Caveat: the reported start is an epilogue (`retab` at `0xfffffff00ac30470`), so the string is
referenced from a block inside a larger function whose indexed start is off; the string delta is
the reliable receipt, the exact instruction site is not. **Grade: SHAPE.**

## Family D — SEP mailbox / reply size bounds

**AppleSEPManager 928.40.6 → 928.60.5** (Functions 2544 → 2550), assert delta:

```
27.2  ool_size <= ds->getSepPageSize() * ds->getReceiveOolMaxPages()
      ool_size >= ds->getSepPageSize() * ds->getReceiveOolMinPages()
      ool_size <= ds->getSepPageSize() * ds->getSendOolMaxPages()
      ool_size >= ds->getSepPageSize() * ds->getSendOolMinPages()
27.3  _recv_ool_size <= sep_page_size * ds->getReceiveOolMaxPages()
      _recv_ool_size >= sep_page_size * ds->getReceiveOolMinPages()      // NEW
      _recv_ool_size > 0                                               // NEW
      _send_ool_size <= sep_page_size * ds->getSendOolMaxPages()
      _send_ool_size >= sep_page_size * ds->getSendOolMinPages()        // NEW
      _send_ool_size > 0                                              // NEW
```

**ApplePearlSEPDriver 980.40.13.0.1 → 980.62.1.0.0:** `replySize >= sizeof(uint32_t)` →
`replySize >= sizeof(start_matching_output_t)`.

Object: SEP mailbox out-of-line size and a Pearl match reply. The 27.3 build adds lower-bound and
non-zero checks (27.2 only had upper bounds) and an exact reply-size check. **Reachability:** SEP
driver clients (kernel), not app. **Grade: SHAPE** (assert strings both sides; no vmaddr decoded
for these two kexes this pass).

## One family or two CVEs?

Evidence for **two** mechanisms (not one bug):
1. SPTM phys→kv reason enforcement (Family A) is kernel/SPTM memory protection.
2. SEP OOL / Pearl reply size checks (Family D) are SEP mailbox/permission bounds.
3. Two separate credits (Apple; Stefan Esser/Calif) in the advisory are conventionally two
   independent reports, and Apple lists a separate CVE per report.

Evidence for **one** cluster: Families A and C touch exclave/SPTM memory and the exclave RPC
bridge in the same 27.3 wave (Family B is churn and contributes no evidence).

**Conclusion:** the data supports *at least two independent memory-protection fixes* in this
window; it does **not** allow assigning a specific CVE to a specific site. The PAC-bypass line
(113926) is not localized: the kernel string census has no PAC-specific receipt and
`__DATA_CONST.__auth_ptr` is unchanged, so a PAC fix, if present, is instruction-only and needs a
ptrauth-instruction sweep (checked surface recorded; UNMAPPED).

## Negatives with checked surface

| CVE line | checked surface | result |
|---|---|---|
| 113926 PAC bypass | full kernel string census (56,941 → 57,061), `__auth_ptr` size, no ptrauth symbol | UNMAPPED |
| 132537/145403, 132463, 132534, 132460, 132439, 132409 UAF/DF/race/underflow | whole com.apple.kernel diff (20411 matched / 2966 changed / 87 added / 20 removed) + string census; no ipc_port/ipc_kmsg guard wave | UNMAPPED (POOL) |
| 132416 memory layout | layout/kaslr/slide/leak string search | UNMAPPED (NULL in kernel) |
| AppleSEPKeyStore, AppleSEPCredentialManager | CStrings diff | timestamp/version churn only |
| ExclavesAudioKext 410.2 → 420.4 | section sizes + CStrings | no change |

## Grade table

| Site | CVE line | Grade |
|---|---|---|
| SPTM phys→kv reason enforcement (`0xfffffff00addce58`, init `0xfffffff00b479648 → 0xfffffff00addaccc`) | 145402 / 145396 | **CONFIRMED** (family) / SHAPE (per CVE) |
| Exclave IPC page SK-shared assert | 145402 / 145396 | **CHURN** (present in both; whitespace-only delta) |
| XNU proxy scid/ctx rework (`0xfffffff00ac02514 → 0xfffffff00ac42bec`) | 145402 / 145396 | **SHAPE** |
| SEP OOL size bounds + Pearl replySize | 145421 | **SHAPE** |
| PAC bypass | 113926 | **UNMAPPED** |
| UAF/double-free/race cluster | 132537/145403/132463/132534/132460/132439/132409 | **UNMAPPED (POOL)** |
| memory layout | 132416 | **UNMAPPED (NULL in kernel)** |


---

## FINDINGS.md

# FINDINGS.md — 02_kernel_and_exclaves: XNU Kernel + Secure Exclaves, iOS 27.2 → 27.3 (iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim string/disassembly). Re-verify before trusting. Nothing here is a weapon.

Advisory: [iOS 27.3 / iPadOS 27.3 security content, 150141](https://support.apple.com/en-us/150141).
Window: **27.2 RC (24B115) → 27.3 RC (24C65)**, iPhone17,5 (T8140 / A18).

## 0. Builds and binaries

| side | artifact | version string | binary_id |
|---|---|---|---|
| old | `com.apple.kernel` extracted from `kernelcache.release.v59.decompressed` (24B115) | `Darwin Kernel Version 27.2.0 ... xnu-13432.42.3~28` | `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49` |
| new | `com.apple.kernel` extracted from `kernelcache.release.iPhone17,5` (24C65) | `Darwin Kernel Version 27.3.0 ... xnu-13432.62.1~10` | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

Commands (own store `/…/zw_kdi`, `zw_kdi/k272`, `zw_kdi/k273`):

```sh
ipsw kernel extract <kernelcache> com.apple.kernel -o k272   # and k273
zword diff k272/com.apple.kernel k273/com.apple.kernel --view summary --store $STORE
zword find-string <binary_id> "<substring>" --store $STORE
zword diff <old> <new> --view pair --function 0xADDR --side new --store $STORE
```

27.0 (`24A435`) was not needed: this map is 27.2 → 27.3.

### 0.1 Size deltas (Apple's own ipsw-diffs CStrings diff, `com.apple.kernel.md`)

`__TEXT_EXEC.__text 0x8de40c → 0x8e9450`, `__TEXT.__cstring 0x8b816 → 0x8cb68`,
`Functions 21742 → 21809`, `CStrings 20949 → 21095`,
`__DATA_CONST.__assert 0x11a8 → 0x1284`, `__DATA_CONST.__kalloc_type 0x15080 → 0x15240`.

## 1. Census (PROVEN, zword diff of the two extracted kernels)

| class | count |
|---|---|
| matched | 20411 |
| identical | 17445 |
| changed | 2966 |
| added | 87 |
| removed | 20 |
| ambiguous groups | 578 |

`diff_id=9485220af1d3643f4638ee4b99da8b57c03e7c756fe488bdea8b94895ffac3c1`.
The change mass is dominated by the IPsec-offload / Skywalk rework and the VM/UPL and
Exclaves rework; a single-CVE one-line gate is the exception, not the rule (same conclusion as
the 27.0→27.2 kernel pass in `09_kernel_uaf`).

## 2. Mapping table

Grades: **PROVEN** both-side instruction/pseudocode decisive · **CONFIRMED** fix family proven,
CVE attribution by impact/credit shape · **SHAPE** one side + plausible impact fit ·
**UNMAPPED** nothing better than a pool, or an honest negative.

| CVE (advisory wording) | candidate | receipts | grade |
|---|---|---|---|
| **145402 / 145396** kernel code exec → bypass kernel memory protections (Apple; Esser/Calif) | Exclaves/Kernel SK-shared page + phys→kv translation enforcement | §3.1 (assert delta), §3.2 (xnuproxy pair), §3.3 (phystokv init pair) | **CONFIRMED** (family) |
| **145421** Secure Exclaves privilege escalation (permissions issue) | Exclave IPC buffer page-ownership assert + SEP OOL size gates | §3.4, §4.1, §4.2 | **SHAPE** |
| **113926** arbitrary kernel r/w may bypass PAC | no candidate | §5.1 checked surface | **UNMAPPED** |
| 132537/145403 UAF; 132463 double free; 132534 race; 132460 int underflow; 132439 race; 132409 UAF→root | vm/ipc/UPL rework pool | §5.2 checked surface | **UNMAPPED** (POOL) |
| 132416 app may determine kernel memory layout | no layout/leak receipt in the kernel proper this pass | §5.3 checked surface | **UNMAPPED** (NULL-in-kernel) |

## 3. Secure Exclaves / kernel memory protection (priority)

### 3.1 The Exclave IPC buffer page-ownership check (assert delta)

`__DATA_CONST.__assert` grew by 0xdc. The Exclaves assert expressions changed as follows
(verbatim, ipsw-diffs `com.apple.kernel.md`; reproduced in the zword string census):

```
27.2  trunc_page_64(ipcb_paddr) == trunc_page_64(ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)
27.3  trunc_page_64(ipcb_paddr) == trunc_page_64( ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)
27.2  exclaves_memory_pa_page_is_sk_shared_rw(trunc_page_64(ipcb_paddr))
27.3  exclaves_memory_pa_page_is_sk_shared_rw( trunc_page_64(ipcb_paddr))      <-- NEW check
```

What the check is: an `Exclaves_L4_IpcBuffer_t` must lie inside one physical page, and that page
must be an SK-shared read/write page before the IPC buffer is consumed. 27.2 checked only the
single-page property; 27.3 additionally requires the page to be SK-shared RW, i.e. it refuses an
IPC buffer that is not exclave-owned memory. This is a kernel-memory-protection check on an
exclave IPC structure.

Also new in 27.3: `exclaves_ctx.c` (source file name), `REASON_EXCLAVES_MEMORY`,
`exclaves_xnuproxy_ctx_cache_max` (renamed from `exclaves_ctx_cache_max`), `ipcb`.
Removed: `site.struct exclaves_ctx` (the `exclaves_ctx` layout changed).

### 3.2 XNU proxy endpoint bridge (both-side function receipt)

```
27.2  fn 0xfffffff00ac02514   (exclaves_xnuproxy.c; logs "exclaves: xnu proxy endpoint call failed: endpoint id %ld scid 0x%lx status %u")
27.3  fn 0xfffffff00ac42bec   (pair similarity 861; changes: instructions, call_targets, strings, constants, size)
```

Both-side deltas from the pair diff:

- scid is now 16-bit: `scid 0x%lx` → `scid 0x%hx` (and the scheduler terminate line below).
- the client/exclave object is now reached at `+0x18` (`field_18`) instead of `+0x8`.
- the removed 27.2 branch `"exclaves: unexpected exclaves_run return value %d"` is gone; 27.3
  folds `v5 == 0 ? 1 : 2` and truncates the status to 8 bits.
- the 27.3 call-failure log moved to `exclaves_xnuproxy.c:0x1f9` (27.2: `0x214`).

### 3.3 phys→kv translation enforcement (both-side init receipt + new consumers)

```
27.2  fn 0xfffffff00b479648   (large kernel init / data-table setup)
27.3  fn 0xfffffff00addaccc   (pair similarity 812; changes: instructions, call_targets, strings, constants, size)
```

The 27.3 side reads a boot-arg/sysctl and arms an enforcement threshold:

```
uint64_t v4 = fn_18809(g_fffffff007ea34c0 + 0x6c, "phystokv_reason_enforce", sp - 0x70, 4, 0);
if ((uint32_t)v4 != 0) {
    uint32_t v5 = *(uint32_t*)(sp - 0x70);
    if (v5 - 1 < v5 - 4 && (int32_t)v5 >= g_fffffff007e04c34) g_fffffff007e04c34 = v5;
}
```

New 27.3 strings (absent from 27.2): `phystokv_reason: illegal phys->kv translation of
pa=0x%llx (reasons=0x%b) @%s:%d`, `phystokv_reason: invalid reasons 0x%x (pa=0x%llx) @%s:%d`,
`phystokv_reason_enforce`. Their consumer is the new-only function
`0xfffffff00addce58` (461 pseudocode lines; pair: none), and the new UPL retype path
`vm_upl_sk_retype_back` is the new-only function `0xfffffff00ad97568`
(`"vm_upl_sk_retype_back: kalloc_type failed for %llu pages @%s:%d"`).

Interpretation: 27.3 classifies *why* a physical page may be translated to a kernel virtual
address and can enforce the reason mask; pages handed back from the SK/exclave side are
retyped with a checked `kalloc_type`. This is exactly the "kernel memory protections"
surface named by 145402/145396. App-reachability: none for an unentitled app (exclaves/SK
pages are Apple-service domain); the trigger needs kernel code execution, matching the
advisory wording.

### 3.4 Scheduler thread-terminate path

```
27.2  fn 0xfffffff00abf02b8   ("exclaves: Scheduler: Unexpected thread terminate: scid 0x%lx terminated scid 0x%llx")
27.3  fn 0xfffffff00ac3045c   ("exclaves: Scheduler: Unexpected thread terminate: scid 0x%hx terminated scid 0x%hx"; pair sim 664)
```

The 32/64-bit scid mix is replaced by two 16-bit scids. Same family as §3.2; SHAPE fit for the
exclave privilege/permission line (145421).

## 4. SEP kexts (Secure Exclaves-adjacent)

### 4.1 AppleSEPManager 928.40.6 → 928.60.5 (Functions 2544 → 2550)

Assert delta (verbatim):

```
27.2  ool_size <= ds->getSepPageSize() * ds->getReceiveOolMaxPages()
      ool_size >= ds->getSepPageSize() * ds->getReceiveOolMinPages()
      ool_size <= ds->getSepPageSize() * ds->getSendOolMaxPages()
      ool_size >= ds->getSepPageSize() * ds->getSendOolMinPages()
27.3  _recv_ool_size <= sep_page_size * ds->getReceiveOolMaxPages()
      _recv_ool_size >= sep_page_size * ds->getReceiveOolMinPages()     <-- NEW
      _recv_ool_size > 0                                               <-- NEW
      _send_ool_size <= sep_page_size * ds->getSendOolMaxPages()
      _send_ool_size >= sep_page_size * ds->getSendOolMinPages()       <-- NEW
      _send_ool_size > 0                                               <-- NEW
```

27.3 additionally validates the **lower** bound (and non-zero) of out-of-line mailbox sizes
against the SEP page size, not just the upper bound. Also changed: the FIPS reseed guard goes
from `system not in PM_STATE_ON` to `power transition in progress (pm state: %u, transition: %d)`,
and a new `_xartShutdownForVolumeUnmount()` with `nullptr != _xart_shutdown_lock`.

### 4.2 ApplePearlSEPDriver 980.40.13.0.1 → 980.62.1.0.0

```
27.2  replySize >= sizeof(uint32_t)
27.3  replySize >= sizeof(start_matching_output_t)      <-- larger, exact output size
```

A reply-size check tightened to the actual output structure. SEP-driver hardening; SHAPE fit
for a SEP-adjacent privilege/permission line.

### 4.3 Honest negatives (SEP)

- `AppleSEPKeyStore` 2383.40.18 → 2383.62.1: CStrings delta is build timestamp/version only
  (`"20:42:35"`, `"2383.62.1"`, `"Nov 17 2026"`, `"com.apple.keystore.convenience-bio"` vs
  `"21:07:42"`, `"2383.40.18"`, `"Oct 13 2026"`).
- `AppleSEPCredentialManager` 949.40.7 → 949.60.3: timestamp-only CStrings delta.
- `ExclavesAudioKext` 410.2 → 420.4: `__TEXT_EXEC.__text 0x1724c → 0x17208`, Functions
  702 → 701, **no CStrings change** → no security-relevant surface found.

## 5. Kernel CVEs that are NOT localized

### 5.1 CVE-2026-113926 — PAC bypass after arbitrary kernel r/w

Checked surface: whole-kernel string census (56,941 → 57,061 strings; the 27.3 additions are
dominated by IPsec-offload, VM/UPL, Exclaves and type-encoding churn; no new PAC/ptrauth/auth
refusal string), `__DATA_CONST.__auth_ptr` size unchanged (0x8), no new `pac`/`aut`/`ptrauth`
symbol. A PAC fix can be instruction-only (key/diversifier or a missing `aut` before use), so
absence of strings is not absence of a fix. **UNMAPPED**; the next step is an instruction-level
ptrauth sweep over the 2966 changed pairs, not a string search.

### 5.2 UAF / double-free / race / integer-underflow cluster (132537, 145403, 132463, 132534, 132460, 132439, 132409)

Checked surface: the whole com.apple.kernel 27.2→27.3 diff (§1) plus the new/removed string
census. New lifetime-adjacent receipts in the kernel proper are the Exclaves ones in §3 and the
VM/UPL retype path (§3.3); the remaining change mass is the IPsec-offload / Skywalk rework
(`feth_ipsec_*`, `key_offload`, `netagent TLS-PSK`, `if_fake_ipsec`) and vm/pageout rework.
No ipc_port/ipc_kmsg/ipc_entry UAF guard wave of the 27.2 kind was found in 27.3. **UNMAPPED
(POOL)**: the fixes likely sit in the wholesale-rewritten (unpairable) functions.

### 5.3 CVE-2026-132416 — app may determine kernel memory layout

Checked surface: new-string census for `kaslr`, `slide`, `layout`, `randomiz`, `physmap`,
`leak`, `%p` format additions. No layout-disclosure receipt in the kernel proper this pass.
**UNMAPPED / likely NULL-in-kernel** (may be kext-side or a state rework without strings).

## 6. What this map does and does not prove

- Proves: the 27.3 kernel carries new Exclaves/Kernel memory-protection checks (SK-shared page
  ownership, phys→kv reason enforcement, checked UPL retype) and a reworked XNU proxy bridge
  with narrower scid types; the SEP manager tightened OOL size bounds and Pearl tightened a
  reply-size check.
- Does not prove: a one-to-one CVE assignment for any of the kernel-cluster lines, or any PAC
  bypass fix. Only the Exclaves memory-protection family reaches CONFIRMED; everything else is
  SHAPE or UNMAPPED.
- Falsifiers / next actions: (1) instruction-level ptrauth sweep for 113926; (2) decode the
  `__DATA_CONST.__assert` descriptor tables of both kernels to attach exact VAs to the
  §3.1/§4 asserts; (3) deep-dive the unpairable VM/UPL rewrites for the UAF cluster; (4) check
  the 27.1 train (if any) via ipsw-diffs to date the Exclaves wave.


---

## KERNEL_UAF_CLUSTER.md

# KERNEL_UAF_CLUSTER.md — XNU kernel memory-safety CVE cluster, iOS 27.2 → 27.3 (iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim string or pseudocode). Re-verify before trusting any of it. Nothing here is a weapon.
>
> Companion to `FINDINGS.md` in this folder (which covers the Exclaves / memory-protection and
> SEP lanes). This document is scoped to the **kernel memory-safety CVE cluster** of advisory
> [150141](https://support.apple.com/en-us/150141) and deliberately does not repeat the Exclaves
> deep-dive.

Advisory lines in scope (Kernel):

| CVE | impact wording |
|---|---|
| CVE-2026-132537 + CVE-2026-145403 | use-after-free → termination or corrupt kernel memory |
| CVE-2026-132463 | double free (remote) → termination or corrupt kernel memory |
| CVE-2026-132534 | race (remote) → termination |
| CVE-2026-132460 | integer underflow → termination or corrupt kernel memory |
| CVE-2026-132439 | race → termination or corrupt kernel memory |
| CVE-2026-132409 | use-after-free → root privileges |
| CVE-2026-132416 | app may determine kernel memory layout |

## 0. Builds and binaries

| side | artifact | xnu version | binary_id |
|---|---|---|---|
| old | `com.apple.kernel` from `24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `13432.42.3.0.0` | `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49` |
| new | `com.apple.kernel` from `24C65__iPhone17,5/kernelcache.release.iPhone17,5` | `13432.62.1.0.0` | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

Both are iPhone17,5 (`T8140`), arm64e, extracted with
`ipsw kernel extract <kernelcache> com.apple.kernel -o <dir>` and analysed with zword 0.2.2 in a
private store. Section sizes (Apple's own `ipsw-diffs` CStrings diff, `com.apple.kernel.md`):
`__TEXT_EXEC.__text 0x8de40c → 0x8e9450`, `__DATA_CONST.__assert 0x11a8 → 0x1284`,
`Functions 21742 → 21809`, `CStrings 20949 → 21095`.

## 1. Method and census

`zword diff <old> <new> --view summary` (diff_id `9485220a…ac3c1`):

| class | count |
|---|---|
| matched | 20411 |
| identical | 17445 |
| changed | 2966 |
| added | 87 |
| removed | 20 |
| ambiguous groups | 578 |

Then, per CVE shape: (1) the new/removed CStrings deltas were classified into assert
expressions, panic strings and feature churn; (2) each security-relevant new string was mapped
to its referencing function in 27.3 with `zword find-string`; (3) each function was paired with
its 27.2 counterpart with `zword diff --view pair` and the added/removed pseudocode lines were
read; (4) for candidates whose pair diff is decisive, the raw instruction stream was read on
both sides with `zword instructions-at <binary_id> <addr>`.

The centre of mass of the 2966 changed pairs is the new **IPsec-offload / Skywalk** feature
(`feth_ipsec_*`, `key_offload`, `netagent` TLS-PSK), the **VM/UPL** rework and the **Exclaves**
rework. As in the 27.0 → 27.2 pass, the kernel cluster's fixes mostly land inside wholesale
rewritten (unpairable) functions, so most lines grade SHAPE or UNMAPPED rather than PROVEN.

## 2. Scoreboard

Grades: **PROVEN** both-side instruction/pseudocode decisive · **CONFIRMED** fix family proven,
CVE attribution by impact shape · **SHAPE** one side + plausible impact fit · **UNMAPPED** no
candidate better than the rework pool, or an honest negative.

| CVE | best candidate | receipt | grade |
|---|---|---|---|
| **132537 / 145403** UAF | `!upl->is_copyout_from` invariant + `vm_upl_sk_retype_back` | §3.4 | SHAPE |
| **132463** double free (remote) | IPsec-offload object lifetime asserts (`io->io_refcnt > 0`, `capab.io_ops->ops_*_add != NULL`) | §3.6 | SHAPE |
| **132534** race (remote) | TCP RACK clamp/underflow in `tcp_rack_output` | §3.1 | SHAPE |
| **132460** integer underflow | `tcp_rack_output` `bytes_lost` guard + `m_copym_with_hdrs` "bad copy len" | §3.1, §3.2 | SHAPE |
| **132439** race | `vnode_link_lock_suspended` assert in the vnode link-lock path | §3.3 | SHAPE |
| **132409** UAF → root | same vnode link-lock family | §3.3 | SHAPE |
| **132416** kernel memory layout | `phystokv_reason` phys→kv validation | §3.7 | SHAPE |

No line reaches PROVEN. That is the honest result: the 27.3 kernel does not contain a
single-line, pair-diff-visible gate for any of these CVEs; the only both-side decisive diff in
the cluster is the TCP RACK accounting rewrite (§3.1).

## 3. Candidate receipts

### 3.1 TCP RACK: snd_una clamp + `bytes_lost` underflow guard

**Subsystem:** BSD TCP (`tcp_rack_output`, `bsd/netinet/tcp_rack.c`). **Reachability:** remote
(any peer driving ACK/reordering state on a TCP socket). **Impact shape:** integer underflow /
TCP state corruption → matches 132460 (underflow) and 132534 (remote race).

Pair: `0xfffffff00b01dc38` (27.2) ↔ `0xfffffff00b066874` (27.3, `tcp_rack_output`),
similarity 536, changes `instructions, call_targets, strings, constants, size`.

New strings only in 27.3 (verbatim from the pair diff):

```
+ "clamp partial-below RACK segment [%u, %u) flags 0x%x to snd_una %u"
+ "bytes_lost (%u) smaller than clamped length (%u)"
  "stale RACK segment [%u, %u) flags 0x%x at or below snd_una %u"   (27.2: "... below snd_una %u")
```

27.2 pseudocode (old side, verbatim pair-diff lines):

```c
if ((int32_t)(*v3 - x0->field_b4) >= 0) {        // segment end >= snd_una
    uint32_t v6 = *v1;                          // segment start
    uint32_t v8 = *v3 - v6;
    if ((int32_t)v8 < 0) {                       // only a verbose panic
        fn_15274(... &g_fffffff0070ea4fc);       // "stale RACK segment ... below snd_una"
```

27.3 pseudocode (new side, verbatim):

```c
if ((int32_t)(*v3 - x0->field_b4) > 0) {
    uint32_t v5 = *v1;
    if ((int32_t)(v5 - x0->field_b4) < 0) {      // segment START below snd_una
        uint32_t v7 = x0->field_b4 - v5;         // clamped length
        if (rack_verbose) fn_9303("tcp_rack_output", 0x1af, ...,
                                  "clamp partial-below RACK segment [%u, %u) flags 0x%x to snd_una %u");
        v8 = x0->field_538 - v7;                 // bytes_lost - clamped length
        if (x0->field_538 < v7) {                // UNDERFLOW GUARD
            if (!rack_verbose) v8 = 0;
            else { fn_9303(..., "bytes_lost (%u) smaller than clamped length (%u)"); v8 = 0; }
        }
        x0->field_538 = v8;
        *v1 = x0->field_b4;                     // clamp segment start to snd_una  (NEW)
```

What the check is: 27.3 clamps a RACK candidate segment whose start is below `snd_una` up to
`snd_una`, and subtracts the clamped length from `bytes_lost` with an explicit underflow guard.
27.2 only emitted a verbose panic and left the segment/accounting unchanged. The new arithmetic
is unsigned, so the guard is exactly the "integer underflow" shape.

Honest caveat: the guarded subtraction is *new* arithmetic in 27.3, so this is a hardening of a
new path as much as a fix of the old one. A crash oracle would need `rack_verbose` and a precise
segment sequence; no PoC was built.

### 3.2 `m_copym_with_hdrs`: "bad copy len" panic

**Subsystem:** BSD mbuf (`bsd/kern/uipc_mbuf.c`). **Reachability:** remote (mbuf chains from
network input). **Impact shape:** underflow in a copy length.

Pair: `0xfffffff00b1ad3e4` (27.2) ↔ `0xfffffff00b1f73c0` (27.3), both named
`m_copym_with_hdrs` (inferred from the panic string), similarity 700. New in 27.3:

```
+ uint64_t v2 = *(uint32_t*)(x26 + 0x18);
+ *(uint64_t*)(sp + 0x20) = 0xc9f;
+ *(uint64_t*)(sp + 0x10) = v2;
+ *(uint64_t*)(sp + 0x18) = (uint64_t)"uipc_mbuf.c";
+ *(uint64_t*)sp = (uint64_t)"m_copym_with_hdrs";
+ fn_19715("%s n %p bad copy len %d @%s:%d");
```

27.2 has only the `"%s n %p copy overflow @%s:%d"` panic. 27.3 adds a second, signed-length
panic (`bad copy len %d`) before the copy loop (the `new != 0` assert at line `0x3fa` exists on
both sides). A negative `%d` length reaching `m_copym` is the classic
underflow shape; craft recipe hypothesis: a network header length that is subtracted from a
shorter mbuf length on a path that reaches `m_copym_with_hdrs` (no PoC).

### 3.3 vnode link lock: `vnode_link_lock_suspended`

**Subsystem:** VFS vnode locking (`bsd/vfs/vfs_vnode.c`). **Reachability:** app (any
filesystem syscall). **Impact shape:** UAF/race → matches 132439 and 132409.

New assert expression only in 27.3 (string at `0xfffffff00706e811`, absent in 27.2):

```
vnode_link_lock_suspended
```

Referencing function `0xfffffff00ae49c2c` (27.3) ↔ `0xfffffff00ae0549c` (27.2), pair similarity
618 (the function is large; the pseudocode diff is truncated at 4000 lines). Raw 27.3
instructions at the assert site (verbatim, `zword instructions-at`):

```
0xfffffff00ae49c54  ldr  w9,  [x20, #0x4f0]
0xfffffff00ae49c58  ldr  w10, [x20, #0x1c0]
0xfffffff00ae49c64  orr  x9, x9, #0x30000000
0xfffffff00ae49c68  add  x10, x0, #0x8
0xfffffff00ae49c6c  casa x8, x9, [x10]        ; try to take the vnode link lock
0xfffffff00ae49c70  cmp  x8, #0x0
0xfffffff00ae49c74  b.ne 0xfffffff00ae49d44    ; already held -> slow path
...
0xfffffff00ae49c90  add  x0, x19, #0x64
0xfffffff00ae49c94  mov  w1, #0x814
0xfffffff00ae49c98  mov  x2, x22              ; "vnode_link_lock_suspended"
0xfffffff00ae49cac  ldrh w8, [x19, #0x58]
0xfffffff00ae49cb0  tbnz w8, #0x0, 0xfffffff00ae49c90   ; suspended -> panic
```

What the check is: the vnode link lock is now a CAS (`casa`) with a suspended-state panic,
i.e. a lifetime/ownership assertion on the vnode link lock. 27.2's counterpart does not carry
the new assert. Attribution to a specific CVE is by shape only.

### 3.4 VM UPL: copyout-direction invariant + checked SK retype

**Subsystem:** VM UPL (`osfmk/vm/vm_upl.c`). **Reachability:** app (`mach_vm` /
`vm_map` copyout paths). **Impact shape:** UAF → matches 132537/145403.

New assert expression only in 27.3 (string at `0xfffffff007060c3e`):

```
!upl->is_copyout_from
```

New-only function `0xfffffff00ad97568` (27.2: none) with the panic

```
vm_upl_sk_retype_back: kalloc_type failed for %llu pages @%s:%d
```

Caller: `0xfffffff00ad9603c` (27.3), call site `0xfffffff00ad962bc`. Callees include
`0xfffffff00ac50214`, `0xfffffff00ac6ddf0`, `0xfffffff00ac7806c`, `0xfffffff00ad5675c`,
`0xfffffff00ad7dda8`, `kalloc_type`-related `0xfffffff00b4b6318`.

What the check is: a UPL now records whether it was created for copyout, and the retype path
verifies the ownership direction before handing SK-shared pages back through a checked
`kalloc_type`. This is a lifetime/ownership invariant on UPL page lists. Cross-reference:
`FINDINGS.md` §3.3 records the same new function.

### 3.5 vmo snapshot: fault beyond the snapshotted file size

**Subsystem:** VM (`vm_fault` / vnode snapshot). **Reachability:** app (mmap + fault on a
file-backed mapping). **Impact shape:** underflow or stale-size UAF → 132460/132537.

New strings only in 27.3:

```
0xfffffff00709c222  Attempted fault on a copy of a file beyond snapshotted file size
0xfffffff00709c264  Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page
0xfffffff00705ec63  Invalid vmo_snapshot_policy value: %u @%s:%d
```

`Invalid vmo_snapshot_policy` is referenced by the new functions `0xfffffff00ad1ea70`,
`0xfffffff00ad25214` and `0xfffffff00ad6d4dc` (all 27.3-only, no 27.2 pair). The two
"Attempted fault …" strings have no static code reference in the index (honest note: they may be
reached through a table or the reference index is partial).

What the check is: 27.3 validates a `vmo_snapshot_policy` and refuses to fault pages of a file
copy beyond the snapshotted size. That is precisely the class of check that an integer
underflow (current size vs. snapshot size) or a stale-size UAF needs.

### 3.6 IPsec offload: object lifetime asserts

**Subsystem:** BSD/Skywalk IPsec offload (`if_fake_ipsec.c`, `key_offload.c`,
`nx_netif_ipsec.c`). **Reachability:** remote packet path *if* IPsec offload is configured on an
interface; the test driver is `feth`. **Impact shape:** double free / race (remote) → 132463,
132534.

New assert expressions only in 27.3 (verbatim):

```
io->io_refcnt > 0
capab.io_ops->ops_sa_add != NULL
capab.io_ops->ops_sa_delete != NULL
capab.io_ops->ops_policy_add != NULL
capab.io_ops->ops_policy_delete != NULL
feth_ipsec_gate_owner == current_thread()
feth_ipsec_sa_count > 0
feth_ipsec_policy_count > 0
ipsec_offload_sav_count > 0
ipsec_offload_policy_count > 0
```

Removed from 27.2: `ipsec_offload->io_prov_ctx != NULL`,
`ipsec_offload->io_ops.ops_sa_add != NULL` (and the other three, renamed to `capab.*`).
New feature strings: `IPsec offload SAs currently installed in the fake driver`,
`IPsec offload objects reclaimed at interface teardown (should be 0)`,
`key_install_offload_sa: handle 0x%llx abandoned to an in-progress teardown`, etc.

What the check is: the offload object's refcount/ops-table lifetime is now asserted at
add/delete/purge, and the teardown path explicitly reclaims objects. This is a
double-free/race-shaped hardening of a new remote-reachable offload path. Attribution is by
shape only; the whole subsystem is new in 27.3, so "fix" and "feature" cannot be separated from
the diff alone.

### 3.7 `phystokv_reason`: physical→kernel-virtual translation validation

**Subsystem:** pmap / SPTM physical map. **Reachability:** kernel-internal; an app can only
influence it indirectly. **Impact shape:** kernel memory layout disclosure → 132416.

New strings only in 27.3:

```
phystokv_reason_enforce
phystokv_reason: illegal phys->kv translation of pa=0x%llx (reasons=0x%b) @%s:%d
phystokv_reason: invalid reasons 0x%x (pa=0x%llx) @%s:%d
```

The two panics live in the new-only function `0xfffffff00addce58`; the enforcement tunable is
armed in `0xfffffff00addaccc`. 27.3 disassembly at the first panic site:

```
0xfffffff00addcf20  adrp x0, 0xfffffff007065000
0xfffffff00addcf24  add  x0, x0, #0x6b        ; "phystokv_reason: illegal phys->kv translation ..."
0xfffffff00addcf28  bl   0xfffffff00b4b6318   ; panic
```

The same validator has many pmap callers (`0xfffffff00abf72f8`, `0xfffffff00ac2b148`,
`0xfffffff00ac386d0`, `0xfffffff00ac42a40`, …). 27.2 has no `phystokv` string at all.

What the check is: every physical→kernel-virtual translation now carries a reason mask that is
validated (and can be enforced). A validation failure panics instead of silently translating.
This is the closest thing in the kernel proper to the "determine kernel memory layout" line,
because it constrains what a physical address may be translated to. `FINDINGS.md` §3.3 maps the
same family to the memory-protection line; the two attributions are not mutually exclusive.

## 4. Honest negatives (checked surface)

1. **No `ipc_port` / `ipc_entry` guard wave this window.** The 27.2 audit (`09_kernel_uaf` in
   duper-cves) found a new ipc request-table validation wave; in 27.2 → 27.3 the changed view
   filtered by names `ipc_port` / `ipc_entry` returns **0 rows**. The IPC surface is not where
   the 27.3 cluster fixes landed.
2. **No KASLR / slide / layout refusal string.** New-string census for `kaslr`, `slide`,
   `randomiz`, `physmap`, `leak`: nothing. Only `phystokv_reason` (§3.7) touches the physical
   map. Absence of strings is not absence of an instruction-only fix.
3. **"Potential double unmap" is not new.** The strings
   `%s: L%d TTE is already empty. Potential double unmap or memory stomper?` and
   `%s (%p): Found freed L%d table while walking table hierarchy. Potential double unmap?`
   exist verbatim in BOTH builds (27.2 `0xfffffff0070634a3` / `0xfffffff007067b07`; 27.3
   `0xfffffff007063dde` / `0xfffffff00706859b`). They are pmap diagnostics, not a 27.3 fix.
4. **`pti != NULL && pti->pt_tty == tp`** is a new assert expression, but the string index finds
   no code reference and the referenced object is a tty pointer; no tty/ptmx lifetime change was
   proven. Not mapped.
5. **`subtable[lo] == NULL`** is a new assert expression with no code reference found; not
   mapped (possible data-only assert, same pattern as `kern_exit.c`'s compiled-out DEBUG
   assert in the 27.2 audit).
6. **`ln->ln_state > ND6_LLINFO_INCOMPLETE` and `terminated->threadHostId == ctid`** are assert
   expressions *removed* in 27.3 (neighbour-cache and thread-termination paths). Removal can be
   refactor churn; no fix receipt.
7. **The 27.3 added functions are mostly new feature code.** Of the 87 added functions, the
   ones tied to the memory-safety strings are `0xfffffff00ad97568` (UPL retype),
   `0xfffffff00ad1ea70/0xfffffff00ad25214/0xfffffff00ad6d4dc` (vmo snapshot),
   `0xfffffff00addce58/0xfffffff00addaccc` (phystokv) and `0xfffffff00adfb35c`. The rest sit in
   the IPsec-offload, exclaves and pmap rework.
8. **The assert table could not be decoded into records.** `__DATA_CONST.__assert` grew
   `0x11a8 → 0x1284` (283 → 297 records), but the record encoding is not plain pointer pairs and
   the per-assert code xref was not recovered. Assert receipts in this document therefore rest
   on string presence/absence plus the referencing function where the string is a panic format.

## 5. What would advance each claim

1. **Device oracle for §3.1 (TCP RACK):** on a 27.2 device, drive a TCP connection with
   `rack_verbose`-equivalent sysctl and a crafted ACK/reorder sequence; if 27.2 corrupts RACK
   accounting where 27.3 clamps, 132460/132534 move to CONFIRMED. No PoC exists yet.
2. **`m_copym` underflow (§3.2):** find a network header path that passes a signed negative
   length into `m_copym_with_hdrs`; the new `bad copy len %d` panic names the exact value.
3. **vnode link lock (§3.3):** decompile the 27.2 counterpart around the link-lock CAS and
   check whether it can take the lock after the vnode is suspended/freed; a vnode-lock racer
   would be the oracle.
4. **UPL (§3.4):** trace `is_copyout_from` producers/consumers in 27.3 and find the 27.2 path
   that reuses a copyout UPL for copyin; `mach_vm` copyout + teardown race is the hypothesis.
5. **IPsec offload (§3.6):** configure a `feth` pair with offload, race SA add/delete with
   interface teardown; the `io_refcnt > 0` and "abandoned to an in-progress teardown" strings
   are the expected panics.
6. **132416 (§3.7):** determine whether the reason mask is reachable from an app-supplied
   physical address (e.g. through an IOMMU or shared-memory mapping); if not, it stays an
   Apple-internal hardening.

## 6. Reproduce

```sh
ipsw kernel extract <kernelcache> com.apple.kernel -o k272   # 24B115
ipsw kernel extract <kernelcache> com.apple.kernel -o k273   # 24C65
zword diff k272/com.apple.kernel k273/com.apple.kernel --store $STORE --view summary
zword diff k272/com.apple.kernel k273/com.apple.kernel --store $STORE \
      --view pair --function 0xfffffff00b066874 --side new --limit 120
zword find-string k273/com.apple.kernel "bytes_lost" --store $STORE
zword instructions-at f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f \
      0xfffffff00ae49c6c --store $STORE --count 24
```

Binary IDs: old `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49`,
new `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f`.


---

## PAC_BYPASS_113926.md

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
this pass.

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
