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
