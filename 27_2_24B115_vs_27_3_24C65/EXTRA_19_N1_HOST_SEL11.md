# 19_n1_ace / N1_HOST_SEL11

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> public firmware and the project owner's devices; coordinated disclosure. Every claim below
> cites a checkable artifact (image, address, instruction, table bytes). Re-verify before
> trusting any of it.
>
> Question: N1 (`-[_ANEVirtualClient validateNetworkCreate:…]`) sends
> `IOConnectCallMethod(conn, 0x11, 0, 0, sp-0x870, 0x7f8, …)`. AppleH16ANEInterface rejects
> selector 0x11 (tables of 0x10 and 0xb entries, see `18_ane_113923/USERSPACE_BEYOND_ZIN.md`
> §12.1). **Who dispatches selector 0x11 with a 0x7f8-byte struct on macOS, what does that
> handler trust, and is a kernel OOB reachable?**
>
> Answer (short): **nobody.** The loaded Mac ANE kext (AppleH11ANEInterface 10.14.2) has four
> `externalMethod` implementations and three dispatch tables; the largest has 0x10 entries and
> the largest `structureInputSize` is 0xc50. There is no selector 0x11 and no 0x7f8 entry, so no
> field of the 0x7f8 struct is read, and no kernel OOB is reachable through this driver.

Grades (project convention): **PROVEN** = instruction/table-level receipt on both the defect and
the consequence · **CONFIRMED** = fix/behaviour proven, impact matches · **SHAPE** = by shape only
· **UNMAPPED** = no defensible assignment.

---

## 1. Inputs

| | value |
|---|---|
| host | MacBook Air, macOS 27.0 (`26A5368g`), Darwin 27.0.0, arm64 (T8103 / M1) |
| ANE kext | `com.apple.driver.AppleH11ANEInterface` **10.14.2**, UUID `95AC5C09-1663-3C62-961B-E214AF89FD1A`, loaded at `0xfffffe000747b5c0` (runtime) |
| kernel collection | boot KC extracted from `/System/Volumes/Preboot/<UUID>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache` (IMG4, lzfse, 121,520,128 B uncompressed; SHA-256 `551cbfbd343f5862d67f83926301444c3a01547a45c16fa526cc00873eb06182`) |
| unwrapped KC | `kmutil emit-macho -B <kernelcache> -M -z` → `/tmp/KMUtilProducts/BootKernelCollection.kc` (read-only) |
| tool | zword CLI (`zword … --store <workdir>/store`), `kmutil`, `ioreg`, `kmutil showloaded` |

The H11 kext is embedded in the collection as fileset ordinal **76**, collection binary id
`e3bf3e9672b5722f0ca7dda1dec2caa0d0dc849c2f89068a1b768150c2a33bcf`, fileset-view binary id
`4865cb22a30444ab2023f3d3608e87fe871ad583cf821c34fb7e9b2b5f70d463`. Only one ANE kext is in
the BootKC (`kmutil inspect -B … --show-extension-info | grep -i ANE` → only H11), and only H11 is
loaded (`kmutil showloaded`), so this is the whole ANE kernel surface on the machine.

## 2. Method

1. `kmutil showloaded` / `ioreg` to census the ANE services and classes.
2. Find every `externalMethod` implementation in the kext:
   `zword find-function <KC> externalMethod --kext com.apple.driver.AppleH11ANEInterface --contains`.
3. Decompile each one; read off the dispatch-table address and entry count.
4. Read the dispatch tables with `zword fileset-bytes` (segment index + offset, mapped from the
   table VA through `zword fileset-image`'s segment list).
5. Decode the `IOExternalMethodDispatch` records. The function-pointer field is a PAC'd
   kernel-cache pointer; its address bits were cracked against ground truth (§3.1).
6. Scan every file-backed data segment of the kext for `0x7f8`/`0x7f0` as u64/u32.
7. Cross-check the iOS side (24A435/24B115 kernelcaches on the firmware drive) for the same
   handler-family strings.

## 3. The ANE user-client census (Mac, H11 10.14.2)

`externalMethod` implementations (symbols from the kext's own symbol table):

| class | externalMethod | dispatch |
|---|---|---|
| `ANEClientInterface` | `0xfffffe00094559a8` | **none** — returns `0xe00002c7` (`kIOReturnUnsupported`) |
| `H11ANEInUserClient` | `0xfffffe00094560ac` | table `0xfffffe00080b48e8`, count **0x10** (call at `0xfffffe00094560f0`) |
| `H11ANEInDirectPathClient` | `0xfffffe00094562a8` | table `0xfffffe00080b4b68`, count **0xb** (call at `0xfffffe00094562ec`) |
| `ANEDriverDebugClient` | `0xfffffe000950209c` | table `0xfffffe00080be2b8`, count **4** (tail jump at `0xfffffe00095020b4`) |

`ANEClientHintsUserClient` and `ANEPrivilegedVMAccessUserClient` have no `externalMethod`
override. `H11ANEInUserClient::externalMethod` (vmethod_306) is exactly:

```c
if (x0->field_d8 != 2) return 0xe00002e2;
uint64_t v1 = IOUserClient2022::dispatchExternalMethod(x0, selector, args,
                        &table_0x80b48e8, 0x10, x0->field_198, 0);
… log …
return v1;
```

No mask, no switch, no fallback: selector 0x11 (=17) is handed to
`IOUserClient2022::dispatchExternalMethod` with a count of 16.

`zword xrefs 0xfffffe000953e388 --kext …` (the kernel's `IOUserClient2022::dispatchExternalMethod`)
returns exactly three references in the whole kext: the three call sites above. No other code path
in H11 can consume a dispatch table.

### 3.1 Decoding the table pointers (why the records are trustworthy)

The first u64 of each record is a PAC-signed kernel-cache pointer. Its low 32 bits are the
address minus a constant; the constant was solved, not guessed: every `pacibsp` instruction in
H11 `__TEXT_EXEC` was enumerated (2932 of them), and for each one the implied base
`base = pacibsp_addr - raw_low32[sel0]` was scored against the other 10 entries.

| base | entries landing on a `pacibsp` function start |
|---|---|
| **`0xfffffe0007004000`** | **11 / 11** |
| `0xfffffe00070e97c8` | 4 / 11 |
| next candidates | ≤ 3 / 11 |

So `target = 0xfffffe0007004000 + (raw & 0xffffffff)`. All 11 decoded addresses are exact
function starts, and every one has a meaningful ANE symbol (§3.2) — the decode is correct.

### 3.2 H11ANEInUserClient table (0xfffffe00080b48e8, 16 records × 0x28)

| sel | handler | structIn | structOut |
|---|---|---|---|
| 0x0 | `ANE_DeviceOpen` | 0x78 | 0x78 |
| 0x1 | `ANE_DeviceClose` | 0 | 0 |
| 0x2 | `ANE_DoProgramCreate` | 0x20 | 0 |
| 0x3 | `ANE_PopulateProgramOutput` | 0x20 | 0 |
| 0x4 | `ANE_ProgramPrepare` | 0x38 | 0x38 |
| 0x5 | `ANE_ProgramUnprepare` | 0x38 | 0 |
| 0x6 | `ANE_ProgramDestroy` | 0x10 | 0 |
| 0x7 | `ANE_GetStatus` | 0 | 0x80 |
| 0x8 | `ANE_GetProgramOutput` | 0x20 | 0 |
| 0x9 | `ANE_DoProgramCreateInstance` | 0x20 | 0 |
| 0xa | `ANE_ProgramChainingPrepare` | 0x10 | 0x18 |
| 0xb–0xf | **zeroed records** | 0 | 0 |

### 3.3 H11ANEInDirectPathClient table (0xfffffe00080b4b68, 11 records)

| sel | handler | structIn | structOut |
|---|---|---|---|
| 0x0 | `ANE_DeviceOpen` | 0x78 | 0x78 |
| 0x1 | `ANE_DeviceClose` | 0 | 0 |
| 0x2 | `ANE_ProgramSendRequest` | **0xc50** | 0x40 |
| 0x3 | `ANE_ProgramOutputSetEnqueue` | 0x28 | 0 |
| 0x4 | `ANE_ProgramInputsReady` | 0xc20 | 0 |
| 0x5 | `ANE_MemoryMapRequest` | 0x828 | 0 |
| 0x6 | `ANE_MemoryUnMapRequest` | 0x828 | 0 |
| 0x7 | `ANE_SessionHintRequest` | 0x10 | 0x18 |
| 0x8 | `ANE_ProgramChainingSetActiveProcedure` | 0x20 | 0 |
| 0x9 | `ANE_MapMutableWeightsBuffer` | 0x208 | 0 |
| 0xa | `ANE_UnmapMutableWeightsBuffer` | 0 | 0 |

### 3.4 ANEDriverDebugClient table (0xfffffe00080be2b8, 4 records)

`_ANE_GetNumANEs`, `_ANE_GetProcessCount` (scalar out), `_ANE_GetDriverProperty` (scalar in/out),
`_ANE_SetDriverProperty` (3 scalar in); **no structure input at all**.

### 3.5 The ABI is not the virtual-client ABI

Every selector on this Mac is a device/program/request method. There is no network-create, no
validation, and no 0x7f8-sized message. The largest structure input is 0xc50
(`ANE_ProgramSendRequest`), and `IOUserClient2022::dispatchExternalMethod` requires the supplied
size to match the table entry exactly, so even a hypothetical in-range selector would reject
0x7f8 unless its entry said 0x7f8.

## 4. Byte-level search for a 0x7f8 table entry

Every file-backed data segment of H11 was read (`zword fileset-bytes`) and scanned for
u64/u32 `0x7f8` / `0x7f0`:

| segment | u64 hits | u32 hits |
|---|---|---|
| `__TEXT` (0x4a664 B) | 0 | 0 |
| `__DATA` (0x57f0 B) | 0 | 1: `0xfffffe000c95d738` |
| `__DATA_CONST` (0x279f8 B) | 0 | 2: `0xfffffe00080c4b94`, `0xfffffe00080c4c14` |

No u64 hit exists, so no dispatch record's `structureInputSize` (a u64 at record+0x10) is 0x7f8
anywhere in the kext. The three u32 hits are not dispatch entries:

- `0xfffffe000c95d738`: inside the `ANE_DPE_ENERGY` perf-counter descriptor table
  (`… 0x738, 0x73c, 0x1ff, 0x1ff … 0x7f8, 0x7fc, 0x1ff, 0x1ff …` — register ranges, followed by
  the string `ANE_NE_NOMINAL_CYCLES`).
- `0xfffffe00080c4b94` / `0xfffffe00080c4c14`: u32 `0x7f8` in repeated 0x40-byte property
  records (neighbours are small integers such as `0x60`, `0x6c`, `0x40`, no function pointers).

## 5. Trusted fields and kernel OOB

Because selector 0x11 ≥ 0x10, `IOUserClient2022::dispatchExternalMethod` returns
`kIOReturnBadArgument` before any table record is read (the bound check is the first thing in the
function, XNU `iokit/Kernel/IOUserClient.cpp`). Consequences:

| claim | grade |
|---|---|
| the 0x7f8 bytes are copied into a kernel buffer by `IOConnectCallMethod` | **PROVEN** (generic IOKit copy; it is freed after the call) |
| any H11 handler reads a field of the 0x7f8 struct | **REFUTED** — no selector 0x11, no 0x7f8 entry, no manual switch |
| a field of the 0x7f8 struct is used as a size/count/offset/pointer for kalloc/memcpy/mapping/index | **REFUTED** — no handler is reachable |
| kernel OOB from the N1 0x7f8 send through H11 | **not reachable** |
| CVE-2026-113923 via N1 | stays **SHAPE** (userspace OOB write proven; kernel link unproven) |

The only 0x7f8 consumer on this path is IOKit's own bounded copy-in and free. The struct never
reaches ANE code.

## 6. iOS side

- Same handler family: the iOS 24A435 and 24B115 kernelcaches contain the strings
  `H11ANEInUserClient` (4×), `ANE_DeviceOpen` (1×), `ANE_ProgramSendRequest` (3×) — the same
  class/function family as the Mac tables above. (`H16ANEInUserClient` is not a string; H16 builds
  reuse the H11 class names, as `18_ane_113923` §12.1 already recorded.)
- No 0x7f8 dispatch entry on iOS either: `18_ane_113923/USERSPACE_BEYOND_ZIN.md` §12.1 decoded the
  H16 user-client tables (0x10 entries for `H11ANEInUserClient`, 0xb for
  `H11ANEInDirectPathClient`) with no `structureInputSize = 0x7f8`; selector 0x11 is out of range
  there as well. The iOS release kernelcache is symbol-stripped, so `zword find-function … --kext
  com.apple.driver.AppleH16ANEInterface externalMethod` returns nothing (an inconclusive index,
  not a negative); the existing decoded counts are the stronger receipt.
- The 27.3 fix changed only the userspace copies in `validateNetworkCreate`, not the send
  (`18_ane_113923` §11.5), so the kernel-side picture is the same on all builds.

## 7. What would change the verdict

- A loaded ANE-related kext/service other than H11 with a dispatch table containing
  0x7f8 at selector 0x11. None exists on this Mac: the BootKC has only H11, and the four
  `externalMethod` implementations cover every H11 user client.
- Evidence that the `conn` used for the 0x11 send is not one of these four user clients (e.g., a
  virtual/host ANE passthrough interface in a VM configuration, hinted at by the
  `ANEInVMAllocator`/`ANEPrivilegedVMAccess` classes). Those classes expose no `externalMethod`
  table in this build, so even that path returns `kIOReturnUnsupported` rather than reading the
  struct.
- A future macOS build whose table maps selector 0x11 to an entry with `structureInputSize =
  0x7f8`. Then §5 must be redone on that table; today it does not exist.

## 8. Reproduction

```bash
KC="<kernelcache>"           # the boot KC under /System/Volumes/Preboot/<UUID>/boot/<hash>/…
W="<workdir>"; mkdir -p "$W/store"
kmutil emit-macho -B "$KC" -M -z          # → /tmp/KMUtilProducts/BootKernelCollection.kc
K=com.apple.driver.AppleH11ANEInterface

# census
zword find-function /tmp/KMUtilProducts/BootKernelCollection.kc externalMethod \
    --kext $K --contains --store $W/store
zword decompile /tmp/KMUtilProducts/BootKernelCollection.kc 0xfffffe00094560ac \
    --kext $K --store $W/store --text
zword xrefs /tmp/KMUtilProducts/BootKernelCollection.kc 0xfffffe000953e388 \
    --kext $K --store $W/store        # IOUserClient2022::dispatchExternalMethod

# table bytes (H11 __DATA_CONST, segment index 3, table VA - segment VA)
zword fileset-image e3bf3e9672b5722f0ca7dda1dec2caa0d0dc849c2f89068a1b768150c2a33bcf 76 --store $W/store
zword fileset-bytes e3bf3e9672b5722f0ca7dda1dec2caa0d0dc849c2f89068a1b768150c2a33bcf 76 3 \
    --offset 34288 --limit 640 --store $W/store      # 0x85f0 = 0x80b48e8 - 0x80ac2f8, 16*0x28
```
