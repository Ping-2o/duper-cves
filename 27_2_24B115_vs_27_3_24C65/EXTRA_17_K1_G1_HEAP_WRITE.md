# K1_G1_HEAP_WRITE.md — G1 (`ANE_MemoryMapRequest`) heap-write audit, ANE 27.0 → 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent (SubQ), no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary ID, function VA, verbatim
> instruction bytes, source line). Re-verify before trusting. Nothing here is a weapon.
>
> Scope: static only. Prove or refute a **kernel heap OOB write** in the G1 gap of
> `com.apple.driver.AppleH16ANEInterface`, and pin down the copy the 27.3 gate protects.
>
> Companion to `<repo>/analysis/fixdiff_27_2_vs_27_3/16_ane_gap/GAP_KEXTS.md` §4.1 and the
> session-local deep dive `<workdir>/ane/g1_deep.md`.

---

## 0. Verdict

| # | Claim | Grade |
|---|---|---|
| 1 | 27.3 `ANE_MemoryMapRequest` copies **0xc28 bytes** from `args->structureInput` (+0x30) to `args->structureOutput` (+0x58), and only when `args->structureOutputSize` (+0x60) is `> 0xc27` | **PROVEN** (both-side instructions below) |
| 2 | 27.2 `ANE_MemoryMapRequest` performs **no such copy**; it hands `structureInput` to the worker, which uses it as a 0x828-byte working buffer (`str x21,[x20,#0x800]`, `ldr w8,[x1,#0x810]`, `ldr x8,[x21,#0x818]`) | **PROVEN** |
| 3 | "If the app can pass `structureOutputSize < 0xc28` in 27.2, the 0xc28 copy overflows the kernel allocation" | **REFUTED** — the copy does not exist in 27.2; in 27.3 it is gated, and the G1-sized dispatch selectors pin the output size to exactly 0xc28 (or to 0, which the gate rejects) |
| 4 | The G1 parameter block is 0x828 bytes in 27.0/27.2 and 0xc28 in 27.3, and the matching dispatch entries were updated in lockstep (0x828/0 → 0xc28/0xc28 for selector 5) | **PROVEN** for the table bytes; **CONFIRMED** that these are G1's selectors (size fingerprint + lockstep change; G1 has no static call edge, so the selector mapping is not directly proven) |
| 5 | A **controlled** heap OOB write exists in the G1 family | **NO** — the only size-blind write stores a kernel object pointer (not attacker bytes); its reachability with an undersized buffer is **SHAPE**, not proven |
| 6 | 27.0 | Same code as 27.2 (exact-code pair) and same 0x828/0 table entry: **same conclusion as 27.2** |

Bottom line: the G1 gap is a real hardening change (the worker's fixed-offset working buffer
moved from user-sized `structureInput` to dispatch-sized `structureOutput` with a 0xc28 gate),
but it is **not** a proven heap OOB write. The specific overflow the task hypothesized is
refuted on both sides. The residual is a size-blind worker whose callers' declared sizes we can
read, and those declared sizes exactly cover everything it touches.

---

## 1. Sources, binaries, tools

Binaries (Mach-O kexts carved from the kernelcaches; all decompressed):

| side | path | binary_id |
|---|---|---|
| 27.0 | `<workdir>/ane/24A435/com.apple.driver.AppleH16ANEInterface` | `b951012f…d17d27b` |
| 27.2 | `<workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface` | `68cb365196c92fd52060e06a889518b6a913ef4cb4c62a9f6eabb8fdf83e072f` |
| 27.3 | `<workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface` | `12fe62e1ecdf6dad9bbfacf62e4acedd25e424b1ff02199932eff9f43330cfed` |

- Tool: zword MCP (`decompile`, `instructions_at`, `find_string`, `xrefs`, `search_instructions`)
  in this session. No device calls.
- Source receipts: `<repo>/xnu/iokit/Kernel/IOUserClient.cpp`, `<repo>/xnu/osfmk/ipc/ipc_kmsg.c`,
  `<repo>/xnu/osfmk/kern/kalloc.c`, SDK header
  `/Library/Developer/CommandLineTools/SDKs/MacOSX27.0.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/IOKit/IOUserClient.h`.

Key VAs (all three builds):

| object | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| G1 `ANE_MemoryMapRequest` | `0xfffffff008cbdde4` | `0xfffffff008cb127c` | `0xfffffff008d251c0` |
| G1 worker (`memoryMapRequest`) | `0xfffffff008cb9318`* | `0xfffffff008cac794` | `0xfffffff008d206f4` |
| G1 worker validate (`validateMemoryMapParams`) | — | `0xfffffff008ccb144` | `0xfffffff008c732e4` |
| G1 worker create (`createMapRequestFromParams`) | — | `0xfffffff008ccb284` | `0xfffffff008c73424` |
| table A (40-byte `IOExternalMethodDispatch2022` array) | `0xfffffff007ff03c8` | `0xfffffff007ffe5b8` | `0xfffffff008017ac8` |
| table B | `0xfffffff007ff0148` | `0xfffffff007ffe338` | `0xfffffff008017848` |
| functor referencing table B | `0xfffffff008cbb994` | `0xfffffff008caee2c` | `0xfffffff008d22d70` |

\* the 27.0 worker address is the one recorded in `ANE_TRIGGER_PATH.md`; 27.0 was not re-decompiled
here beyond the G1 exact-code pair (see §7).

---

## 2. The exact copy (27.3) and its absence (27.2)

`x19 = x2` in both prologues (`0xfffffff008d251dc` / `0xfffffff008cb1298`), so `x19` is
`IOExternalMethodArguments *`.

**27.3, `0xfffffff008d25284`–`0xfffffff008d252e0`** (bytes from `instructions_at`):

```
0xfffffff008d25284  611a40f9  ldr  x1, [x19, #0x30]     ; structureInput
0xfffffff008d25288  010300b4  cbz  x1, $+0x60           ; null -> error path
0xfffffff008d2528c  686240b9  ldr  w8, [x19, #0x60]     ; structureOutputSize
0xfffffff008d25290  1f9d3071  cmp  w8, #0xc27
0xfffffff008d25294  89040054  b.ls $+0x90              ; size <= 0xc27 -> error path
0xfffffff008d25298  602e40f9  ldr  x0, [x19, #0x58]     ; structureOutput  (dst)
0xfffffff008d2529c  02858152  mov  w2, #0xc28           ; len
0xfffffff008d252a0  0fc70294  bl   $+0xb1c3c           ; copy(dst=x0, src=x1, len=w2)
0xfffffff008d252a4  752e40f9  ldr  x21, [x19, #0x58]    ; structureOutput
...
0xfffffff008d252d8  a80e46f9  ldr  x8, [x21, #0xc18]
0xfffffff008d252dc  692640f9  ldr  x9, [x19, #0x48]     ; scalarOutput
0xfffffff008d252e0  280100f9  str  x8, [x9]
```

The copy target `0xfffffff008dd6edc` is a PAC tail-call to an imported routine
(`g_fffffff00802d638`, auth key IA) — the decompiler cannot name it, but the `(x0, x1, w2)` =
`(dst, src, len)` use and the constant length are unambiguous.

**27.2, the same site** (`0xfffffff008cb1340`–`0xfffffff008cb137c`):

```
0xfffffff008cb1340  751a40f9  ldr  x21, [x19, #0x30]    ; structureInput
0xfffffff008cb1344  150200b4  cbz  x21, $+0x40
0xfffffff008cb1348  681240f9  ldr  x8,  [x19, #0x20]    ; scalarInput
0xfffffff008cb134c  160140f9  ldr  x22, [x8]
0xfffffff008cb1350  df0200f1  cmp  x22, #0x0
0xfffffff008cb1354  e2079f1a  cset w2, ne
0xfffffff008cb1358  e00314aa  mov  x0, x20
0xfffffff008cb135c  e10315aa  mov  x1, x21
0xfffffff008cb1360  0dedff97  bl   $-0x4bcc          ; worker(v1, structureInput, flag)
0xfffffff008cb1364  df0200f1  cmp  x22, #0x0
0xfffffff008cb1368  0018407a  ccmp w0, #0x0, #0x0, ne
0xfffffff008cb136c  81040054  b.ne $+0x90
0xfffffff008cb1370  00008052  mov  w0, #0x0
0xfffffff008cb1374  a80e44f9  ldr  x8, [x21, #0x818]    ; read out of structureInput
0xfffffff008cb1378  692640f9  ldr  x9, [x19, #0x48]     ; scalarOutput
0xfffffff008cb137c  280100f9  str  x8, [x9]
```

There is **no load of `[x19,#0x60]`, no compare, no copy** on the 27.2 side. The 27.2 code reads
and writes fields of `structureInput` itself and stores the read value into the scalar-output
buffer.

---

## 3. Where the buffers come from, and how big they are

### 3.1 The kernel side of the IOConnectCallMethod path

`is_io_connect_method` (`<repo>/xnu/iokit/Kernel/IOUserClient.cpp:5240-5346`) builds
`IOExternalMethodArguments` from the MIG message:

- `args.structureInput = inband_input; args.structureInputSize = inband_inputCnt;` (:5287-5288)
- `args.structureOutput = inband_output; args.structureOutputSize = *inband_outputCnt;` (:5313-5314)
- an OOL input descriptor is an alternative at :5302-5308, but it is rejected unless
  `ool_input_size > sizeof(io_struct_inband_t)` (:5290), i.e. > 4096.

`inband_input` is the in-band array inside the **request kmsg**, `inband_output` the in-band
array inside the **reply kmsg**. The app's MIG counts (`inband_inputCnt`, `*inband_outputCnt`)
are what the driver sees as `structureInputSize` / `structureOutputSize`; the arrays really occupy
that many bytes in their messages.

Allocation class (`ipc_kmsg_alloc`, `<repo>/xnu/osfmk/ipc/ipc_kmsg.c:723-886`):

- message content `<= IKM_BIG_MSG_SIZE (192) + trailer` → `IKM_TYPE_ALL_INLINED`, inside the
  256-byte `IPC_KMSG` zone object (`struct ipc_kmsg` is `IKM_ALLOC_SIZE 256`,
  `ipc_kmsg.h:134,192`).
- larger → `kalloc_data(max_udata_size)` (:839) in the normal kalloc size classes
  (`<repo>/xnu/osfmk/kern/kalloc.c:120-149`: …, 2048, 4096, 6144, …).
  - `structureInputSize = 0x828` (2088 + header/trailer) → **4096 class**.
  - `structureOutputSize = 0xc28` (3112 + header/trailer) → **4096 class**.
  - a zero-length in-band input message → **IPC_KMSG 256-byte zone**.

### 3.2 The app cannot freely choose these sizes: the dispatch tables pin them

The ANE tables are 40-byte `IOExternalMethodDispatch2022` arrays
(`{function, checkScalarInputCount, checkStructureInputSize, checkScalarOutputCount,
checkStructureOutputSize, allowAsync, pad, checkEntitlement}`), consumed by
`IOUserClient2022::dispatchExternalMethod`. The size check is **equality** unless the field is
`kIOUCVariableStructureSize` (0xffffffff) (`IOUserClient.cpp:6623-6646`); **0 means exactly 0**,
it does not mean "variable".

Read verbatim from `__DATA_CONST.__const` in all three binaries:

| entry | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| table A sel 5 | scIn 1, **structIn 0x828**, scOut 1, **structOut 0x0** | same | scIn 1, **structIn 0xc28**, scOut 1, **structOut 0xc28** |
| table A sel 6 | scIn 0, **structIn 0x828**, scOut 0, **structOut 0x0** | same | scIn 0, **structIn 0xc28**, scOut 0, **structOut 0x0** |
| table B sel 7 | scIn 0, **structIn 0x0**, scOut 0, **structOut 0x80** | same | same |

Table A sel 5/6 are the entries whose declared sizes match the G1 parameter block **exactly** in
each era (0x828 → 0xc28), and they are the only entries that changed. That is the fingerprint
linking them to G1; G1 has no static call edge (it is reached indirectly), so the link is
CONFIRMED by size/shape, not PROVEN by a call.

---

## 4. The hypothesized overflow: REFUTED

The premise was: in 27.2, `structureOutputSize < 0xc28` lets the 0xc28 copy overflow the
`structureOutput` allocation.

1. **27.2 has no 0xc28 copy.** §2: the G1 body has no size load and no copy; the worker operates
   on `structureInput`. `structureOutputSize` is pinned to 0 by table A sel 5/6 and 0x80 by
   table B sel 7, and 27.2 never touches `structureOutput` in this family.
2. **27.3 is gated before the copy.** `cmp w8,#0xc27; b.ls error` at `0xfffffff008d25290/94`
   runs before `bl copy` at `0xfffffff008d252a0`.
3. **27.3's G1 selector pins the output size to exactly 0xc28** (table A sel 5), so the copy
   length equals the declared capacity exactly; sel 6 declares 0 and the gate rejects it
   (`0xfffffff008d2528c` reads the in-band size, not the descriptor length, so an OOL output
   descriptor cannot bypass the gate either).

Overflow amount: **0 bytes** on the reachable paths. Allocator: `structureOutput` would be an
in-band array in the reply kmsg (kalloc_data, 4096 class for 0xc28; IPC_KMSG zone for tiny
messages) — but no OOB access to it exists.

The 27.3 gate is therefore belt-and-braces: it duplicates the dispatch pin. It is not redundant
for every entry (sel 6 pins output 0), but no entry lets a too-small output buffer reach the copy.

---

## 5. Content of what is written

- **27.3 copy:** bytes from `args->structureInput` (in-band data supplied by the app) into
  `args->structureOutput`. For the first `structureInputSize` bytes this is fully
  attacker-controlled; past it, it would be adjacent heap (not reachable: the G1 entries pin
  the input size to exactly 0xc28 or reject).
- **27.2 worker store `str x21,[x20,#0x800]`** (`0xfffffff008cac84c`, bytes `950204f9`):
  `x20 = x1 = structureInput` when entered from G1 (`mov x20,x1` at `0xfffffff008cac7b4`),
  `x21 = x0 =` the ANE target object pointer (`mov x21,x0` at `0xfffffff008cac7b8`). The 8 bytes
  written are a **kernel object pointer**, not attacker bytes.
- **27.2 read `ldr x8,[x21,#0x818]` → `str x8,[x9]`** with `x9 = scalarOutput` (+0x48): the value
  stored to the scalar-output array is attacker-controlled *when in bounds*, because it comes
  from `structureInput+0x818`. `scalarOutput` is the MIG server's 0x80-byte stack array
  (`<repo>/hunt/method/iokit_method.md` §3), so this store is not a heap write.

---

## 6. The residual size-blind accesses (27.0/27.2 worker)

The worker touches its buffer at fixed offsets with no size knowledge:

| access | 27.2 instruction | offset needed |
|---|---|---|
| write target ptr | `0xfffffff008cac84c  str x21,[x20,#0x800]` | ≥ 0x808 |
| read count | `0xfffffff008ccb160  ldr w8,[x1,#0x810]` (validate) | ≥ 0x814 |
| copy count*16 | `sub_fffffff008ccb284`: `copy(v3+0xa0, x1, (u64)x1[0x102] << 4)` | count ≤ 0x80 → 0x800 |
| read u64 | `0xfffffff008cb1374  ldr x8,[x21,#0x818]` | ≥ 0x820 |

So the buffer must be ≥ 0x820 bytes. The G1-sized dispatch entries declare **exactly 0x828**.
No OOB on those paths.

The only entry that declares a smaller structure input is table B sel 7 (`structIn = 0`). Its
target is a mid-function block of the same worker (`0xfffffff008cac7d8` in 27.2,
`0xfffffff008d2071c` in 27.3) that uses `x20`/`x21`/`x19` as live-ins. Under the
`IOExternalMethodDispatch2022` ABI the handler is called as `function(target, reference, args)`,
so at that entry `x20 = reference` and `x21 = target`. The ANE functor passes
`(…, &table, 0x10, x0->field_198, 0)` (`sub_fffffff008caee2c` → `sub_fffffff008da1524`), i.e.
target = `x0->field_198`, reference = 0, so that block would store the target pointer at
`0x800` (a null-page write / panic), **not** at `structureInput+0x800`. That is a DoS shape, not a
heap OOB. If the wrapper's last two argument slots are ordered the other way, it would be an
object-relative write at `field_198+0x800` whose bound depends on that object's size
(unrecovered). Either way this is not the controlled heap overflow the task asked about, and the
zero-size in-band pointer question (MIG passes a pointer into the message even for a zero-length
array) only matters for the first interpretation.

Grade for "heap OOB write via the size-blind worker": **SHAPE** — the instructions are proven,
the undersized-buffer reachability is not.

---

## 7. 27.0

- G1 `0xfffffff008cbdde4` is an **exact-code** pair of 27.2 `0xfffffff008cb127c` (similarity
  1000, basis `exact_code`, per `g1_deep.md`), so 27.0 has the same no-copy, size-blind
  structureInput worker.
- Table A sel 5/6 in 27.0: `structIn 0x828`, `structOut 0` (identical to 27.2). Table B sel 7:
  `structIn 0`, `structOut 0x80`.
- `structureOutputSize` and `ANEMemoryMapParams` strings are absent in 27.0 (`find_string`), so
  the 27.3 gate/copy is new. Conclusion for 27.0 = conclusion for 27.2.

---

## 8. What would change the verdict

- A dispatch entry (or a vtable/indirect call path) that reaches G1/worker with `structureInput`
  smaller than 0x820 in 27.0/27.2, or smaller than 0xc28 in 27.3 for the copy source. The tables
  we can read pin 0x828 / 0xc28; the indirect call edge into G1 was not recovered
  (`callers` = 0, no `bl`/`b` to G1, no data pointer to G1 in any segment, in all three builds).
- Decoding the wrapper's real target symbol and argument order (`g_fffffff008017b30` /
  `g_fffffff00802d1b0`, PAC-authenticated imports) would settle whether table B sel 7 passes
  `reference = 0` or `field_198`.
- On-device: a sel-7 call on the entitled debug client would show the panic address.

## 9. Reproduce

```
# G1 both sides
zword decompile <workdir>/ane/24B115/com.apple.driver.AppleH16ANEInterface 0xfffffff008cb127c
zword decompile <workdir>/ane/24C65/com.apple.driver.AppleH16ANEInterface 0xfffffff008d251c0

# the copy / gate instructions
zword instructions_at <27.3 kext> 0xfffffff008d25280 --count 28
zword instructions_at <27.2 kext> 0xfffffff008cb1338 --count 22

# workers
zword decompile <27.2 kext> 0xfffffff008cac794
zword decompile <27.3 kext> 0xfffffff008d206f4
zword decompile <27.3 kext> 0xfffffff008c73424

# dispatch tables (read __DATA_CONST.__const at file offsets from `ipsw macho info`)
# 27.0 A 0xfffffff007ff03c8  B 0xfffffff007ff0148
# 27.2 A 0xfffffff007ffe5b8  B 0xfffffff007ffe338
# 27.3 A 0xfffffff008017ac8  B 0xfffffff008017848
```
