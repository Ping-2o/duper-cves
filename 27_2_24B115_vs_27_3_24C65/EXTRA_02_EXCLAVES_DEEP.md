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
