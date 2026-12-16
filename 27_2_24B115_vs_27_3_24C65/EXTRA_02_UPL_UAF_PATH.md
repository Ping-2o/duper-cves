# UPL_UAF_PATH.md — the UPL copyout/retype family in XNU, iOS 27.2 → 27.3 (iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA,
> verbatim instruction). Re-verify before trusting. Nothing here is a weapon; the PoC is a
> crash oracle.

Advisory: [iOS 27.3 security content, 150141](https://support.apple.com/en-us/150141) —
CVE-2026-132537 / CVE-2026-145403: *"An app may be able to cause unexpected system termination
or corrupt kernel memory"* (use-after-free, improved memory management).

Companion: `KERNEL_UAF_CLUSTER.md` in this folder (§3.4 is the same family).

## 0. Builds and binaries

| side | artifact | binary_id |
|---|---|---|
| 27.0 | `com.apple.kernel` from `24A435__iPhone17,5/kernelcache.release.iPhone17,5` | `734f83f472d4bdeacdd805677e82f6b55b5eb7c48c46766014db7dc0a103d253` |
| 27.2 | `com.apple.kernel` from `24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `570921dc0d437ac0781d84053d56cc109eccb8932d33034174b6c1b7ae7e4e49` |
| 27.3 | `com.apple.kernel` from `24C65__iPhone17,5/kernelcache.release.iPhone17,5` | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

Extraction: `ipsw kernel extract <kernelcache> com.apple.kernel -o <dir>`. Tool: zword 0.2.2,
own store.

## 1. Fix receipt (instruction level)

The UPL page-list object carries a flags word. The driver function is the big `vm_upl.c`
commit/abort routine:

| side | function (caller of the retype helper) |
|---|---|
| 27.0 | `0xfffffff00ad0b96c` |
| 27.2 | `0xfffffff00ad52aa0` |
| 27.3 | `0xfffffff00ad9603c` |

Pair similarities from `zword diff --view pair`: 27.0↔27.3 = 653, 27.2↔27.3 = 766 (matched by
structure + signature; the function is wholesale-reworked).

### 1a. 27.0 (`0xfffffff00ad0b96c`, around `0xad0bb8c`)

```
0xfffffff00ad0bb8c  ldr  w8, [x28, #0x18]      ; upl flags word
0xfffffff00ad0bb94  tbz  w8, #0x18, 0xad0bb6c  ; test bit 24
0xfffffff00ad0bb98  mov  x0, x21
0xfffffff00ad0bb9c  mov  x1, x28
0xfffffff00ad0bba0  mov  x2, x20
0xfffffff00ad0bba4  bl   0xfffffff00ad0cee4    ; ★ UPL teardown helper
```

Its callee `0xfffffff00ad0cee4` (decompiled, verbatim lines):

```c
x1->field_18 = x1->field_18 & 0xfeffffff;   // ★ CLEARS bit 24 (0x01000000)
x1->field_88 = 0;
...                                        // pmap/protect loops over the page range
```

### 1b. 27.2 (`0xfffffff00ad52aa0`, around `0xad52ce4`) — same shape

```
0xfffffff00ad52ce4  ldr  w8, [x28, #0x18]
0xfffffff00ad52cec  tbz  w8, #0x18, 0xad52cc0  ; test bit 24
...
0xfffffff00ad52d28  and  w8, w8, #0xfeffffff  ; ★ CLEARS bit 24
0xfffffff00ad52d2c  str  w8, [x28, #0x18]
0xfffffff00ad52d40  bl   0xfffffff00ad4bbb4  ; the 27.2 helper
```

### 1c. 27.3 (`0xfffffff00ad9603c`, around `0xad962a8`)

```
0xfffffff00ad96248  tst  w8, #0xc00000        ; bits 22-23 = a 2-bit field
0xfffffff00ad96250  b.eq ...
0xfffffff00ad96254  tbz  w8, #0x16, 0xad962a8  ; bit 22
...
0xfffffff00ad962a8  ldr  w8, [x28, #0x18]
0xfffffff00ad962ac  tbz  w8, #0x17, 0xad962c4  ; ★ test bit 23 (not 24)
0xfffffff00ad962b0  ldur x0, [x29, #-0x90]
0xfffffff00ad962b4  mov  x1, x28
0xfffffff00ad962b8  mov  x2, x20
0xfffffff00ad962bc  bl   vm_upl_sk_retype_back (0xfffffff00ad97568)
```

Inside `vm_upl_sk_retype_back` (`0xfffffff00ad97568`, verbatim):

```
0xfffffff00ad97594  ldr  x8, [x1, #0x20]       ; upl page offset
0xfffffff00ad97598  ldr  x9, [x0, #0x68]       ; pmap base
0xfffffff00ad975a0  and  x23, x8, #0xffffffffffffc000
...
0xfffffff00ad97628  and  w8, w8, #0xff7fffff  ; ★ CLEARS bit 23 (0x00800000)
0xfffffff00ad9762c  str  w8, [x19, #0x18]
```

and the decompiled body allocates a fresh page-info array with `kalloc_type`:

```c
uint64_t v4 = (v3 >> 0xe) << 2;                        // page_count * 4 bytes
uint64_t v5 = sub_fffffff00ac6ddf0(&g_fffffff007ebcbd1, v4, 0, 0);
if (v5 == 0)
    panic("vm_upl_sk_retype_back: kalloc_type failed for %llu pages @%s:%d");
...
sub_fffffff00ac50214(&g_fffffff00b837d58, ...);        // pmap/page operation
x1->field_18 = x1->field_18 & 0xff7fffff;
```

### 1d. New in 27.3 only

- assert expression `!upl->is_copyout_from` (string `0xfffffff007060c3e`; count
  `strings -a | grep -c` = 0 in 24A435, 0 in 24B115, 1 in 24C65).
- panic `vm_upl_sk_retype_back: kalloc_type failed for %llu pages @%s:%d`
  (`0xfffffff007060bfe`).

### 1e. What is PROVEN vs inferred

PROVEN: 27.0 and 27.2 both gate on **bit 24** and clear it in the teardown helper; 27.3 gates
on **bit 23**, calls a new helper that re-allocates the page-info array and clears bit 23, and
27.3 carries the `!is_copyout_from` assert.

INFERRED (not proven, because the `__assert` record table could not be decoded): bit 24 is the
copyout-from marker the assert names, and bit 23 marks pages that need the SK-shared retype.
The most coherent reading is that 27.2 tore down a **copyout-from** UPL (clearing bit 24 and
releasing its pages) while the UPL's page array could still be referenced by an in-flight
copyout, and 27.3 separates the two: SK-shared pages are re-typed into a fresh array, and the
new assert forbids doing that on a copyout-from UPL.

## 2. Userspace entry

`0xfffffff00ad9603c` is the shared `vm_upl.c` commit/abort routine; `zword callers` lists 14+
callers across the VM, IPC and network ranges of the kernel (e.g. `0xad1bd50`, `0xad90b38`,
`0xad926e8`, `0xad94e2c`, `0xadc2038`, `0xae2ad20`, `0xae2d048`, `0xae2e0a4`, `0xb1ea670`,
`0xb1ea6d8`, `0xb23c42c`, `0xb24a1d4`, `0xb3d5300`). That fan-in is the signature of the UPL
layer used by every subsystem that moves pages between user and kernel:

- **Mach VM**: `mach_vm_read` / `mach_vm_read_overwrite` / `mach_vm_write` (copyout/copyin
  UPLs), `vm_copy`, `vm_map` operations.
- **Mach IPC**: OOL message descriptors (`mach_msg` send/receive), port descriptor copyout.
- **UBC / vnode I/O**: file read/write, mmap page-in of file-backed mappings.
- **Network**: socket send/receive and sendfile (the `0xb1e…/0xb23…` callers).
- **IOKit**: memory descriptors handed to drivers.

An unentitled app reaches these through the ordinary BSD/Mach APIs used by the PoC:
`vm_read_overwrite`, `vm_copy`, and OOL `mach_msg`.

## 3. Object lifetime

- The object is a **UPL** (`vm_upl.c`): a page-offset, page count and a `kalloc_type`-allocated
  array of per-page info (`page_count * 4` bytes, from `(v3 >> 0xe) << 2`).
- The 27.3 path **re-types** SK-shared pages: it allocates a *new* array with `kalloc_type`,
  repopulates it from the current pmap state, runs the pmap operation, and clears bit 23.
- What an app controls: **when** the UPL is committed/torn down (the lifetime race) and the
  **size** of the UPL (how much memory it maps/copies). It does not directly control the
  page-info array's contents (the kernel fills them from the pmap), but it can influence the
  allocation size and therefore the kalloc bucket, and it can spray same-size kernel objects.
- The retype path is gated on SK-shared pages. Whether an unentitled app can obtain an
  SK-shared UPL is the open question; if not, the bug is only reachable by an Apple-services /
  exclaves-adjacent client. That is exactly what the oracle is meant to answer.

## 4. PoC

`amskiy/poc_upl_uaf.m` (drop-in for `amskiy/run.sh`, bundle id unchanged
`com.example.calk1`):

- phase A: `vm_read_overwrite` into a destination region that a churn thread is concurrently
  `vm_deallocate`-ing and re-`vm_allocate`-ing (the copyout UPL is torn down mid-flight).
- phase B: Mach IPC OOL send/receive into the churned buffer (kernel copyout of the OOL
  payload).
- phase C: `vm_copy` (kernel-to-kernel, UPL-backed) racing the same churn.
- Every replacement mapping is filled with the recognizable pattern
  `0x4141414141414141`; a verification pass logs `[VERIFY] replacement page changed WITHOUT
  our write` with address and found value if a stale UPL wrote into the replacement object.
- Every return code is logged to `Documents/kread_upl_uaf.log` (the `kread_*.log` name
  `run.sh` retrieves), flushed and `fsync`ed before the next risky call.

Reading the result:
- a panic whose backtrace names `vm_upl*` (or a fault at a pattern-controlled value) =
  **positive**;
- `anomalies > 0` = a stale write into the replacement mapping;
- a clean run with only `KERN_INVALID_ADDRESS` errors = **honest negative** (the app cannot
  create the SK-shared copyout UPL, or the race window was not hit).

Compile check (passed):

```
xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
  -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_upl_uaf.m
# exit 0, no diagnostics
```

Run:

```
cp amskiy/poc_upl_uaf.m amskiy/poc.m && cd amskiy && \
  TEAM_ID=3X5K7V8H2L ./run.sh ios 00008140-00055CCA0A78801C
```

## 5. Grade

**Fix: PROVEN** (both-side instructions, §1). **CVE attribution: SHAPE** for
CVE-2026-132537 / CVE-2026-145403 (the UAF and the memory-management fix wording fit, but the
concrete freed/referenced object and the app-reachable SK path are not proven).

**Falsifier:** a device run of the oracle on 27.2 that panics in `vm_upl*` with the retype
path live (proves app reachability and the UAF), or a clean run plus a static proof that
SK-shared UPLs require an Apple-internal entitlement (demotes the app-reachability claim).
The `!is_copyout_from` bit assignment is falsified if the decoded `__assert` record names a
different flag bit.

## 6. Honest negatives / checked surface

- The `__assert` record table could not be decoded (16-byte records with a non-plain-pointer
  encoding), so `is_copyout_from` is not pinned to a numeric flag bit by a direct receipt.
- The 27.3 retype path's final consumers are firmware-facing ANE/VM operations; no
  kernel-memory dereference of the retyped array was proven in this pass.
- The pair diffs of the three build functions are all `partial` (>2000 pseudocode lines), so
  the fix receipts rest on targeted instruction windows, not whole-function diffs.
- 27.0 and 27.2 agree on bit 24; only 27.3 moves to bit 23, which is consistent with either a
  flag renumbering or a new flag. Both readings leave the both-side instruction facts intact.

## 7. Reproduce

```sh
ipsw kernel extract <kernelcache> com.apple.kernel -o k270   # and k272 / k273
zword diff k270/com.apple.kernel k273/com.apple.kernel --store $STORE \
      --view pair --function 0xfffffff00ad9603c --side new --limit 200
zword instructions-at 734f83f472d4bdeacdd805677e82f6b55b5eb7c48c46766014db7dc0a103d253 \
      0xfffffff00ad0bb8c --store $STORE --count 16
zword decompile k273/com.apple.kernel 0xfffffff00ad97568 --store $STORE --text
zword search-insns k273/com.apple.kernel "bl ->0xfffffff00ad97568" --store $STORE
```
