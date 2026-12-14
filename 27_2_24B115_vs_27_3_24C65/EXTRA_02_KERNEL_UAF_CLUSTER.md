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
