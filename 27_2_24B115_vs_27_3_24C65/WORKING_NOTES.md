# ANE / Terminus working notes

Short state of the KRW hunt. Everything here is local working material, not a published finding.

## Target

- Third-party exploit "Terminus": iOS kernel read/write, ANE, works on 27.1-27.2.1, fixed in 27.3.
- iOS 27.3 advisory (support.apple.com/en-us/150141) lists two ANE OOB-write lines:
  - CVE-2026-132465 - unexpected system termination.
  - CVE-2026-113923 - unexpected system termination or **corrupt kernel memory** (best guess for Terminus, not proven).
- Credits in the advisory do not include the Terminus team, so the mapping is a probability, not a fact.

## Firmware available

On the ADATA drive (`<firmware>/`):

```
iPhone17,5_27.0_24A435_Restore.ipsw      <- our device build (27.0.0, xnu-13432.2.10~2)
iPhone17,5_27.2_24B115_Restore.ipsw      <- 27.2.0 (xnu-13432.42.3~28)
iPhone17,5_27.3_24C65_Restore.ipsw       <- 27.3.0 (xnu-13432.62.1~10), the fix build
24A435__iPhone17,5/                     <- extracted: dyld cache, kernelcache, kexts, plugins
24B115__iPhone17,5/                     <- kernelcache.release.v59.decompressed, dyld cache
```

Extracted locally for this hunt (temp, regenerate with `ipsw kernel extract`):

- 27.3 kernelcache: `$TMPDIR/opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`
- ANE kext (AppleH16ANEInterface): `$TMPDIR/opencode/ane/{24A435,24B115,24C65}/com.apple.driver.AppleH16ANEInterface`

## Tools

- **zword** v0.2.2 installed in `~/.local/bin` (`zword`, `zword-mcp`), Apache-2.0, from
  github.com/sai2fast/zword. Fast whole-binary decompile + diff:
  `zword diff <old> <new> --view pair --function 0xADDR --side new`.
  Use a separate `--store` per task/agent. Docs in the release tarball `docs/`.
- Also available: `ipsw` (/opt/homebrew/bin), zword, Binary Ninja via MCP, Ghidra via MCP.

## What is established

- The `Invalid offset ... bufferSize ... Out of bounds message` endpoint check already exists
  in 27.2.0, so it is NOT the Terminus fix.
- ANE fix candidates (all proven new in 27.3): tile/plane/surface bounds at 27.3
  `0xfffffff008d614b0` (27.2 `0xfffffff008d26fd8`, 27.0 `0xfffffff008c2cf00`); plane-id range at
  `0xfffffff008cd4ed0`; liveInParam overflow helpers.
- IOSurfaceAccelerator on iOS is `AppleM2ScalerCSCDriver`; 27.3 fixes an inverted tiled-write
  extent compare in `validateCompressedTileBuffers` and a FW write-pointer range check.
- Secure Exclaves: SPTM phys->kv reason enforcement is a confirmed new family.

## Device receipts (iPhone 16e, 27.0)

- `ANEDriver` opens with type 1; selector 0 (client open) succeeds.
- selector 2 must be called async; it then returns NotReady (needs a loaded program).
- selector 5/6 return NotReady/BadArgument without an attached program.
- CoreML runs a conv model in-process in ~1.2 ms, but its program handle is not
  discoverable from our client: 1M-handle brute force (range 1..0x100000, count=0 oracle,
  while predictions run) produced 0 hits.

## Next

- Only a real program context or a public Terminus writeup would unblock the dynamic path.
- Static work continues in `analysis/fixdiff_27_2_vs_27_3/` (CVE maps published in duper-cves).
