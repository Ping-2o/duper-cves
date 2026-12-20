# SMB reachability and 27.3 fix search
## CVE-2026-145387 (UAF) · CVE-2026-132557 (integer overflow)

Agent 3 of 3 (swarm_4x) · 2026-12-20 · static analysis only, no device access.

Builds compared: 27.0 RC `24A435`, 27.2 RC `24B115`, 27.3 `24C65`.
Everything below is read-only analysis of Apple's shipped firmware and the owner's files.

> **NOTICE - AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop.
> Every claim cites a checkable artifact (binary, offset, tool output). Re-verify before trusting.

---

## 0. Bottom line

| Question | Answer | Grade |
|---|---|---|
| Can the 27.3 SystemOS still be read? | **Yes.** `ipsw fw aea -k` returns a per-file base64 key and `ipsw fw aea -b <key>` decrypts it. The 27.3 SystemOS and SystemCryptex were decrypted and mounted this pass. | **PROVEN** (mounted volumes, hashes) |
| Is there any SMB code in the iOS kernel? | **No.** No `smbfs` kext; no SMB2/NTLM parser strings in `com.apple.kernel`. The `smbfs` string is a data/table hit. | **PROVEN (negative)** |
| Did any SMB binary change between 27.0, 27.2 and 27.3? | **No.** All six SMB binaries: `__text` byte-identical (rootfs) or semantically identical (dyld cache, relocation-only). | **PROVEN** |
| Is `smbclientd` reachable from an ordinary app? | **No.** The only XPC clients that hold a `mach-lookup` for `com.apple.filesystems.smbclientd` are three Apple-signed, mobile-sandboxed binaries. | **PROVEN** (entitlements) |
| Can an app reach the SMB2 parser at all? | **Yes, in its own process**: `SMBClientEngine` is in the shared cache, exports the full SMB2 API + md/mbuf helpers (statically linked), and performs no entitlement check. Corruption stays in the app. | **CONFIRMED** (exports, decompilation) |
| Which code carries the 27.3 fix for 145387 / 132557? | **Not in SMB.** No SMB-adjacent userspace code changed; the only remaining kernel-side surface is generic LiveFS/FSKit VFS, which is not SMB-specific. | **UNMAPPED** |

The two SMB CVE numbers cannot be attached to the iOS SMB stack: between 27.0 and 27.3
**not one instruction of SMB-specific code changed**, while both CVEs are listed as fixed in
27.3. Either the advisory lines belong to a product where SMB runs in the kernel (macOS
`smbfs`/`smbd`), or the fix lives in a shared, non-SMB component (FSKit/LiveFS/FileProvider or
the kernel's generic LiveFS VFS relinquishing the SMB trigger), or the SMB client on iOS was
never the affected code. What is ruled out is the naive reading: a UAF or integer overflow in
the iOS SMB2 parser being fixed in 27.3.

---

## 1. Breakthrough: the 27.3 SystemOS is decryptable after all

The previous pass (`60_smb_cves.md` §3.4) concluded that the 27.3 rootfs was AEA-encrypted
with no key available. That is not the case. `ipsw` (v3.1.763) can derive the archive key for
these non-personalized restore images:

```bash
# key (base64), per .aea file
ipsw fw aea -k 141-81107-096.dmg.aea
base64:5l1FhzHMPeyykV/tqsi4CfTBbWilcWYL9yhfhaB1zsE=

# decrypt to a folder
ipsw fw aea -b 5l1FhzHMPeyykV/tqsi4CfTBbWilcWYL9yhfhaB1zsE= -o out/ 141-81107-096.dmg.aea
```

The same works for the other `.aea` members of the 27.3 restore IPSW:

| IPSW member | plain size | decrypted as | mounted at |
|---|---:|---|---|
| `141-81107-096.dmg.aea` | 8.99 GB | 10.36 GB DMG | `/Volumes/RaveC24C65.V59OS` (SystemOS) |
| `141-81943-104.dmg.aea` | 2.48 GB | 6.50 GB DMG | `/Volumes/RaveC24C65.V59SystemCryptex` (holds the 27.3 dyld shared cache) |
| `141-81962-106.dmg.aea` | 247 MB | 245 MB DMG | `/Volumes/RaveC24C65.V59RecoveryOS` |
| `141-82161-106.dmg` | 247 MB | IM4P(`rdsk`) | ramdisk |
| `141-82350-106.dmg` | 18 MB | APFS | AppCryptex (no SMB file) |

Working artifacts (outside the repo, on the <firmware-drive> drive):
`<firmware-drive>/tmp/aea_systemos/`, `.../tmp/aea_dyld/`, `.../tmp/aea_test/`.
The 27.3 restore IPSW was already local on the <firmware-drive> drive, so no remote fetch was needed
(network was unavailable in this environment anyway); `ipsw dyld extract` was run against the
mounted SystemCryptex cache rather than a URL.
The 27.3 dyld cache extracted from the mounted SystemCryptex matches the previously used
`273_dsc` copies byte for byte (e.g. `SMBClientEngine` sha256 prefix `c849f479bb938a36`),
so the earlier cache work stands; only the rootfs was previously missing.

This pass does not modify `60_smb_cves.md`; §3.4 of that document is simply superseded here.

---

## 2. The complete SMB surface in 27.3

`find /Volumes/RaveC24C65.V59OS -iname '*smb*'` (minus Mail PNGs) plus the dyld-cache dylib
list, and `ipsw dyld imports` for the reverse dependency edges:

| Binary | Location | Runs as | Imports |
|---|---|---|---|
| `smbclientd` | `SMBClientProvider.framework/smbclientd` | **mobile** (launchd `UserName: mobile`) | `SMBClientEngine` |
| `smbclientTool` | `SMBClientProvider.framework/smbclientTool` | on demand (CLI) | `SMBClientProvider` |
| `com.apple.SMBClientProvider.FileProvider` (appex) | `SMBClientProvider.framework/PlugIns/...appex` | mobile, app-sandbox | `SMBClientProvider` |
| `ServerAuthUIExtension` | `FileProviderUI.framework/PlugIns/...appex` | mobile, app-sandbox | `SMBClientProvider` |
| `SMBClientEngine` | dyld shared cache | in-process library | - (imports `Network`, Heimdal, mbuf is static) |
| `SMBClientProvider` / `SMBSearch` | dyld shared cache | in-process library | - |

There is **no `smbd`, no SMB server and no SMB kernel extension** anywhere in the 27.3
SystemOS (0 hits for `-name smbd`), same as 27.0/27.2.

---

## 3. Diffs 27.0 → 27.2 → 27.3

### 3.1 Rootfs executables: `__text` is byte-identical

For each binary the `__text` section was cut from each build and compared with `cmp`:

| Binary | `__text` off/size | 27.0 vs 27.2 | 27.2 vs 27.3 | 27.0 vs 27.3 |
|---|---|---|---|---|
| `smbclientd` | `4328 / 0x59b6c` | **IDENTICAL** | **IDENTICAL** | **IDENTICAL** |
| `smbclientTool` | `3392 / 0x491c` | **IDENTICAL** | **IDENTICAL** | **IDENTICAL** |
| FileProvider appex | `3360 / 0x78c` | **IDENTICAL** | **IDENTICAL** | **IDENTICAL** |

`cmp -l` over the whole file reports differences only outside `__text` (load commands /
`LC_UUID`, version strings, code signature), e.g. `smbclientd` 27.2 vs 27.3: 3853 differing
bytes, first at offset 1177, last at 597665, none inside `__text`. zword `diff_binaries`
agrees: `smbclientd` 27.2 vs 27.3 = 3040 matched, **3040 identical, 0 changed**, 45 unmatched
each side (17 ambiguous duplicate-code groups - the matcher's duplicate pairing noise, same
addresses on both sides).

Entitlements (`codesign -d --entitlements`) are identical for all three binaries across
27.0/27.2/27.3, and `com.apple.filesystems.smbclientd.plist` is identical too. The only
Info.plist differences are `DTPlatformVersion` / `DTSDKBuild` / `MinimumOSVersion` SDK
metadata.

### 3.2 Dyld-cache dylibs: semantically identical

zword `diff_binaries` (brief), every pair:

| Library | 27.0→27.2 | 27.2→27.3 | 27.0→27.3 |
|---|---|---|---|
| `SMBClientEngine` | 1284 matched, 1 changed | 1284 matched, 1 changed | 1284 matched, 1 changed |
| `SMBClientProvider` | 45 matched, 0 changed | 45 matched, 0 changed | 45 matched, 0 changed |
| `SMBSearch` | 1410 matched, 2 changed | 1410 matched, 2 changed | 1410 matched, 2 changed |

The single changed engine function is `_smb2fs_smb_copyfile_stream` (sim 998 in every
pair). Pair-level evidence for 27.2 vs 27.3: its one changed basic block is 3 instructions
on each side, the added/removed "calls" are the same 74 call sites relocated, and the
constants and strings deltas are **empty**. The pseudocode diff consists only of relocated
global addresses and renumbered `sub_*` calls. It is relocation churn, not a fix.
`SMBSearch`'s two changed functions (`makePrimaryCnodeRestriction`,
`makeSecondaryCnodeRestriction`) are the same shape.

### 3.3 What this means

Across 27.0, 27.2 and 27.3, **every SMB binary on iOS is instruction-identical** (rootfs) or
semantically identical (cache). No UAF fix (retain/release, lock, null-after-free) and no
integer-overflow fix (widened multiply, bounds clamp) exists anywhere in the SMB stack. The
27.3 builds differ from 27.2 only by rebuild metadata.

---

## 4. Reachability

### 4.1 Reverse dependency graph (from each build's dyld cache)

`ipsw dyld imports <dsc> <lib>`:

- `SMBClientEngine` is imported by **`smbclientd` only** (27.0, 27.2, 27.3).
- `SMBClientProvider` is imported by **`smbclientTool`**, the **SMB FileProvider appex** and
  **`ServerAuthUIExtension`** (27.0, 27.2, 27.3). The appex does *not* link the wire parser.

So the SMB2 parser runs in exactly one process: `smbclientd`, a launchd daemon with
`UserName: mobile`, `MachServices: com.apple.filesystems.smbclientd`, and the FSKit module
entitlement `com.apple.developer.fskit.fsmodule`.

### 4.2 XPC clients of `smbclientd`

Only three binaries hold `com.apple.filesystems.smbclientd` in
`com.apple.security.exception.mach-lookup.global-name`:

1. `com.apple.SMBClientProvider.FileProvider` appex,
2. `smbclientTool`,
3. `ServerAuthUIExtension`.

All are Apple-signed and sandboxed as mobile. A third-party app has no entitlement or sandbox
exception for that service, so it cannot talk to the daemon directly. A mount is user-driven
(Files / document picker), and the party that feeds the parser is then the **SMB server**, not
the app.

### 4.3 In-process use of `SMBClientEngine` by an app: yes

The engine is a shared-cache dylib with no sandbox/entitlement/audit imports
(`nm -u` shows none). It exports the full client surface - `piston_negotiate`,
`piston_session_setup`, `piston_tree_connect`, `smb2_rq_parse_header`,
`smb2_smb_parse_query_dir/read_one/write_one/create/ioctl/lease_break/query_info`, and the
`md_*` buffer helpers. The md/mbuf layer is **statically linked into the engine**
(`_mbuf_gethdr`, `_mbuf_copydata`, `_md_init`, ... are defined `T` symbols), so an app does
not even need kernel mbufs: `md_init` builds a chain from scratch.

`smb2_rq_parse_header` decompiled: `md_get_uint32le(*x1, ...)`, `md_get_uint16le(*x1, ...)`,
`md_get_mem(*x1, &local_58, 0x10, 0)` - the second argument (`x1`) is a pointer to an md-chain
pointer, i.e. fully attacker-constructible by the caller. An app that dlopens the engine can
feed arbitrary SMB2 packets to these parsers.

**Consequence:** this is an app-process memory-corruption surface. It is valuable only if it
escapes the app sandbox, and the engine runs in the app's own address space with the app's
privileges - a UAF or overflow there yields an app compromise, not a kernel one.

### 4.4 Is there a privileged SMB parser? No.

- Kernel: no `smbfs` kext (only APFS/LIFS/TMPFS), and the kernel's SMB-related strings are
  SMBus hardware (`RTBuddySmbDecoder`, `SMBC/SMBD/SMBG/SMBS` SMC errors) plus the sandbox
  profile's `com.apple.smbclientd` service name - no SMB2/NTLM parser strings. The "smbfs"
  string resolves to a data/table hit, not a function.
- `fskitd` / `livefileproviderd`: the kernel-facing FSKit hosts. They do not link
  `SMBClientEngine` (the import graph above is exhaustive for the cache), and the SMB module
  itself runs in `smbclientd` as mobile.
- The FileProvider auth UI and appex are mobile-sandboxed UI/domain helpers.

The only kernel code an SMB mount crosses is the generic LiveFS/FSKit VFS support inside
`com.apple.kernel`, which is not SMB-specific.

---

## 5. Where the fix is NOT, and residual leads

Ruled out for both CVEs: `smbclientd`, `smbclientTool`, the SMB FileProvider appex,
`SMBClientEngine`, `SMBClientProvider`, `SMBSearch`, and the iOS kernel as an SMB parser.

Residual, unproven leads (documented so the next pass can start here):

| Lead | 27.2 → 27.3 | Why it is only a lead |
|---|---|---|
| `FSKit` | 73 changed, 5 added, 2 removed | Generic FSKit; changed broadly (volume setters, FH cache, `FSVolumeConnector`). Nothing SMB-named or refusal-string shaped. |
| `LiveFS` | 1 changed (`addSearchResult:...`, relocation-only) | No semantic change isolated. |
| `Heimdal` | 2 changed (one with a string change) | The SMB engine statically links its own Heimdal copy, which is unchanged. |
| `FileProvider` / appex auth UI | updated; `ServerAuthUIExtension.__text` differs 27.0→27.3 | Auth UI / domain plumbing, not SMB2 parsing. |
| `com.apple.kernel` | 13432.42.3 → 13432.62.1 | Generic LiveFS/VFS is the only kernel-side SMB-adjacent code; assigning either CVE to it needs a PoC or the advisory's real component name. |

An advisory-impact reading is also possible: "corrupt kernel memory" / "read kernel memory"
is boilerplate for kernel components, while SMB on iOS is userspace. If the SMB lines come
from a product where SMB runs in the kernel (macOS `smbfs`/`smbd`), the iOS binaries would
legitimately never carry the fix - which is exactly what we observe.

---

## 6. Grades

| Claim | Grade |
|---|---|
| 27.3 SystemOS/SystemCryptex decryptable and mounted (imgs 141-81107-096, 141-81943-104) | **PROVEN** |
| All six 27.3 SMB binaries obtained; cache copies hash-match `273_dsc` | **PROVEN** |
| `smbclientd`/`smbclientTool`/appex `__text` byte-identical 27.0 = 27.2 = 27.3 | **PROVEN** |
| `SMBClientEngine`/`Provider`/`Search` semantically identical across all three builds (relocation-only deltas) | **PROVEN** |
| Entitlements and launchd plist unchanged | **PROVEN** |
| `SMBClientEngine` imported only by `smbclientd`; `SMBClientProvider` by appex/tool/auth UI | **PROVEN** |
| No SMB parser in the kernel | **PROVEN (negative)** |
| App can drive SMB2 parsers in-process via the shared-cache engine | **CONFIRMED** (exports + decompilation; not exploited) |
| CVE-2026-145387 / CVE-2026-132557 mapped to a fixed site | **UNMAPPED** |

---

## 7. What remains unattainable

1. The CVE numbers cannot be mapped to a binary without the advisory's exact component
   attribution or a PoC. The SMB stack is fully enumerated and provably unchanged, so any
   future mapping has to come from outside it.
2. Whether the appex/daemon parser is actually exploitable (UAF/overflow) cannot be shown
   statically - the code is unchanged and the two CVEs cannot be located in it. A crash
   oracle would need a device and a malicious SMB server.
3. The kernel's generic LiveFS VFS diff was not reconstructed function by function; it is
   the only remaining iOS-side possibility for "kernel memory" wording, and it is not SMB.

---

## 8. Reproduction

```bash
A="<firmware-drive>"

# 1. decrypt 27.3 SystemOS + SystemCryptex (keys are per file, printed by ipsw)
K=$(ipsw fw aea -k "$A/tmp/141-81107-096.dmg.aea" | sed 's/base64://')
ipsw fw aea -b "$K" -o "$A/tmp/aea_systemos" "$A/tmp/141-81107-096.dmg.aea"
hdiutil attach -readonly -nobrowse "$A/tmp/aea_systemos/141-81107-096.dmg"

# 2. dyld-cache reverse dependencies (engine -> smbclientd only)
ipsw dyld imports <dsc> /System/Library/PrivateFrameworks/SMBClientEngine.framework/SMBClientEngine

# 3. section-level identity of a rootfs executable
off=$(otool -l smbclientd | awk '/sectname __text/{f=1} f&&/offset/{print $2; exit}')
sz=$(otool -l smbclientd | awk '/sectname __text/{f=1} f&&/size/{print $2; exit}')
dd if=smbclientd_273 bs=1 skip=$((off)) count=$((sz)) of=a.bin
dd if=smbclientd_270 bs=1 skip=$((off)) count=$((sz)) of=b.bin && cmp a.bin b.bin

# 4. zword semantic diff (via the MCP import root)
#    diff_binaries old_path=.../smb3/272/SMBClientEngine new_path=.../smb3/273/SMBClientEngine
```

Working copies: `<samples>/iosacc_mac_swarm4/smb3/{270,272,273,270rootfs,
272rootfs,273rootfs,deps272,deps273}` plus the mounted 27.0/27.2/27.3 volumes.
