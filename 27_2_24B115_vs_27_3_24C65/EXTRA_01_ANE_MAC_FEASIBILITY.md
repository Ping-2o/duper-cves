# ANE_MAC_FEASIBILITY.md — ANE (H11) feasibility check on this Mac

> AI-generated security research (same notice as AGENTS.md). Read-only / static checks plus an
> open-only IOKit probe (no selector ever called) on the owner's own machine. Re-verify before
> trusting.

**Verdict:** the Mac has a real ANE (`com.apple.driver.AppleH11ANEInterface` 10.14.2), but an
**unprivileged (uid 501) process cannot open a user client**, so the Mac is **not a usable runtime
oracle** for the ANE tile/plane bug. It is still usable for **static** comparison. Its kext has
neither tile-region error string — the same pre-fix string inventory as the H16 27.0/27.2 binaries
(but H11 is a different ANE generation, so this is suggestive, not proof).

---

## 1. ANE kext identity

`kmutil showloaded | grep -i ane`:

```
 52  0  0xfffffe000747b5c0  0x4a664  0x4a664  com.apple.driver.AppleH11ANEInterface (10.14.2)
                                             95AC5C09-1663-3C62-961B-E214AF89FD1A <51 41 37 ...>
```

The bundle on disk is only a stub (`Contents/Info.plist`, `version.plist`, `_CodeSignature`); the
executable lives in the boot kernel collection. Extracted from the KC decoded earlier
(`/private/var/folders/bf/.../T/opencode/amfi_132369/kc_dec/kernelcache.decompressed`):

```
ipsw kernel extract kc_dec/kernelcache.decompressed com.apple.driver.AppleH11ANEInterface -o ane_mac
```

| Item | Value |
|---|---|
| Bundle id | `com.apple.driver.AppleH11ANEInterface` |
| CFBundleVersion / ShortVersion / `LC_SOURCE_VERSION` | **10.14.2** |
| `LC_UUID` | `95AC5C09-1663-3C62-961B-E214AF89FD1A` (matches the loaded kext) |
| Loaded at | `0xfffffe000747b5c0` |
| IOKit service | `H11ANE`, class `H11ANEIn`, matched on `ane,t8020` (`AppleARMIODevice`) |
| ANE device properties | `ANEDevicePropertyANEVersion=64`, `MinorVersion=17`, `NumANECores=16`, `ArchitectureTypeStr="h13g"` |
| Also | `H1xANELoadBalancer` (`ANEDriverRoot`), `H11ANEInUserClient`, `H11ANEInDirectPathClient` |

This Mac is an M1 (`T8103`, `MacBookAir10,1`), so the ANE is **H11/h13g**, not the H16 the iOS bug
was found on.

## 2. Tile/plane strings (fixed vs vulnerable)

`strings -a <binary> | grep -E 'Tile regions (outside plane|exceed surface)'`:

| Binary | outside plane | exceed surface | reading |
|---|---|---|---|
| **Mac H11 `10.14.2`** | **0** | **0** | not-fixed shape |
| H16 24A435 (27.0) | 0 | 0 | vulnerable |
| H16 24B115 (27.2) | 0 | 0 | vulnerable |
| H16 24C65 (27.3) | 1 | 1 | fixed |

The error strings were **added by the fix**, so their absence is the vulnerable-side signature.
The Mac kext matches the vulnerable side. Related shared strings also match the pre-fix H16
inventory exactly: `planeIdx` 2, `surfaceID` 30, `planeSize` 1, `surfaceSize` 3,
`metaOffset`/`dataOffset` 0 (H16 24C65 has 4/45/2/4/1/2 because the new messages add them).

Caveat (honest limit): H11 is a different generation from H16. Absence of the strings means the
kext is *not fixed*, not that it contains the *same* buggy function. Confirming the latter needs
a symbol-level function comparison (H11 has symbols; H16 does not).

## 3. Safe open probe

`ane_probe.c` (single clang invocation):

```
xcrun -sdk macosx clang -framework IOKit -framework CoreFoundation ane_probe.c -o ane_probe
./ane_probe
```

It does `IOServiceMatching("H11ANEIn")` → `IOServiceGetMatchingService` →
`IOServiceOpen(type)` for type 0..3 → `IOServiceClose` if it ever succeeded. **No external method
or selector is called.** Output:

```
matched service: class=H11ANEIn (io_service_t=0x1d0b)
IOServiceOpen(type=0) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=1) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=2) -> 0xe00002c7 ((iokit/common) unsupported function)
IOServiceOpen(type=3) -> 0xe00002c7 ((iokit/common) unsupported function)
```

**No type opens** (`0xe00002c7` = `kIOReturnUnsupported`). Static confirmation of why:
`ANEHWDevice::newUserClient` and `H11ANEInUserClient::init` are entitlement-gated (the kext
references `com.apple.private.ane.allow-set-client-hints`, `…allow-share-coalition-hints`,
`…mappingMutableWeightsBuffer.allow`, `ANEClientInfo::create(task,…)`), the debug
`externalMethod` is additionally gated on a global debug byte (`0xfffffe000c961c31` bit 2), and
`ioreg` shows one `H11ANEInUserClient` instance already owned by a privileged process.

## 4. Dispatch table / selector notes

The kext does not open, so a live selector comparison is not possible. Best-effort static view:

- `H11ANEInUserClient::externalMethod` (`0xfffffe00094560ac`, 72 insns) dispatches a 4-entry
  debug table (index from a global, clamped to 3) and is disabled unless the debug byte above is
  set. `H11ANEInDirectPathClient::externalMethod` (`0xfffffe00094562a8`) has the same shape.
- H11 exposes ~167 named `ANE_*` handler symbols (`ANE_DeviceOpen`, `ANE_ProgramSendRequest`,
  `ANE_MemoryMapRequest`, `ANE_DoProgramCreate`, `ANE_GetProgramOutput`, …).
- H16 24C65 is fully stripped (`nm`: no symbols), but references the same handler names as
  strings (`ANE_DeviceOpen` 1, `ANE_ProgramSendRequest` 3, `ANE_MemoryMapRequest` 3,
  `ANE_DoProgramCreate` 4), so the handler family is shared. An exact selector count for H16
  cannot be read without opening the client.

## 5. Conclusion and safest next experiment

- **Oracle usable?** **No** for runtime. An unprivileged process cannot open the ANE user client
  (all types 0..3 → `kIOReturnUnsupported`); the interface is entitlement-gated and debug-gated.
  Trying to force it (entitlements, root, boot-args) would be invasive on the owner's working Mac
  and is **not recommended**.
- **Static oracle usable?** **Yes.** The extracted H11 kext has full symbols, so the tile/plane
  validation function can be located and compared against the H16 24A435/24C65 function by
  normalized disassembly, entirely read-only.
- **Safest next experiment:** a read-only static comparison of the H11 surface/plane validation
  code against H16 24A435 (vulnerable) and 24C65 (fixed) to see whether H11 contains the same
  unchecked tile-region arithmetic. No ANE selector should be called on this machine.

## 6. Artifacts (session-local, not in the repo)

Under `<workdir>/ane_mac/`:
`com.apple.driver.AppleH11ANEInterface` (extracted kext), `h11.asm` (llvm-objdump),
`ane_probe.c` / `ane_probe` (open-only probe).
