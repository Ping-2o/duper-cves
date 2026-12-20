# SMB CVEs on iPhone17,5 / iOS 27.0 RC (24A435)
## CVE-2026-145387 (UAF) · CVE-2026-132557 (integer overflow)

Agent 4 of 4 (swarm_4x) · 2026-12-20 · static analysis only, no device access.

Builds compared: 27.0 RC 24A435 (our device), 27.2 RC 24B115, 27.3 24C65.
Artifacts: kernelcaches and dyld caches from the <firmware-drive> drive; the 27.0 and 27.2
SystemOS DMGs were mounted read-only from the `*_Restore` folders (they are plain,
decompressed UDRW images); the 27.3 SystemOS is AEA-encrypted and no key was available.

---

## 0. Bottom line

| Question | Answer | Grade |
|---|---|---|
| Is there SMB parser code in the iOS kernel? | **No.** 300 fileset members in each of 27.0/27.2/27.3; filesystem kexts are only APFS, LIFS, TMPFS; no `com.apple.filesystems.smbfs`, no FSKit kext. | **PROVEN (negative)** |
| Where is SMB? | Userspace: `smbclientd` (LiveFS/FSKit module) + `SMBClientEngine` (protocol parser) + `SMBClientProvider` / `SMBSearch` + a FileProvider appex. | **PROVEN** |
| Is `smbclientd` reachable by an ordinary sandboxed app? | Not directly. Its Mach service is only looked up by the FileProvider appex (entitlement-gated). Mounting is user-driven (Files / document picker). | **PROVEN (entitlement surface)** |
| Can an app reach SMB parsing code directly? | Yes, `SMBClientEngine` is a dyld-cache dylib that exports the SMB2 parsers and has no sandbox/entitlement imports. Impact is then app-process memory corruption, not kernel. | **CONFIRMED (linkable surface)** |
| Which code carries the 27.3 fixes for 145387 / 132557? | **Not recoverable.** Every SMB dylib is semantically unchanged 27.0→27.3; the only SMB executables changed in 27.3 live in the encrypted rootfs. | **UNMAPPED** |

The "corrupt kernel memory / read kernel memory" advisory wording **cannot** be
attributed to SMB protocol parsing on iOS: there is no SMB code in the kernel.
The only kernel path an SMB mount crosses is the generic LiveFS/FSKit VFS
support built into `com.apple.kernel` (strings `vfs_setfskit`, `ALUC:init`,
`com.apple.filesystems.fskitd.*`), which is not SMB-specific and was not
localisable (the kernel function index is partial and mostly unnamed).

---

## 1. Kernel side: no SMB implementation (receipts)

`ipsw`/zword fileset member census (`inspect_artifact` on each kernelcache):

| Build | kernelcache | fileset members | filesystem-family members |
|---|---|---:|---|
| 27.0 | `24A435__iPhone17,5/kernelcache.release.iPhone17,5` | 300 | `com.apple.filesystems.apfs`, `com.apple.filesystems.lifs`, `com.apple.filesystems.tmpfs` |
| 27.2 | `24B115__iPhone17,5/kernelcache.release.v59.decompressed` | 300 | same three |
| 27.3 | `k273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` | 300 | same three |

The `smbfs` string that `strings` finds in the kernelcache does **not** denote a
kext. `find_string` resolves it to `0xfffffff00706d9d9` in `com.apple.kernel`
with exactly one attributed reference, `0xfffffff00adbc328` (confidence
`runtime_table`). `function_at` on that address returns **match: gap** inside
`com.apple.filesystems.tmpfs` (preceding function `0xfffffff00ab5ee70`, end
`0xfffffff00ab5ee80`) - i.e. a data/table hit, not SMB code. It is a name-table
leftover, not an implementation.

Generic FSKit/LiveFS kernel support does exist in `com.apple.kernel`
(`find_string` hits: `vfs_setfskit`, `fskitd`, `com.apple.filesystems.fskitd.livefs`,
`com.apple.private.fskit.moduleBundleID`, `com.apple.developer.fskit.fsmodule`,
`ALUC:clientDied(...)`). It is the mount plumbing the SMB module talks to, not an
SMB parser.

---

## 2. Userspace SMB stack (27.0 rootfs, mounted read-only)

Mounted from `iPhone17,5_27.0_24A435_Restore/043-69214-654.dmg`
(9.99 GB plain UDRW) as `/Volumes/Rave24A435.V59OS`. Inventory:

```
/System/Library/LaunchDaemons/com.apple.filesystems.smbclientd.plist
/System/Library/PrivateFrameworks/SMBClientEngine.framework/SMBClientEngine
/System/Library/PrivateFrameworks/SMBClientProvider.framework/smbclientd
/System/Library/PrivateFrameworks/SMBClientProvider.framework/smbclientTool
/System/Library/PrivateFrameworks/SMBClientProvider.framework/PlugIns/
    com.apple.SMBClientProvider.FileProvider.appex/com.apple.SMBClientProvider.FileProvider
/System/Library/PrivateFrameworks/SMBSearch.framework/SMBSearch
```

There is no `smbd` (no SMB server) anywhere on the volume.

LaunchDaemon (`com.apple.filesystems.smbclientd.plist`):

| key | value |
|---|---|
| ProgramArguments | `/System/Library/PrivateFrameworks/SMBClientProvider.framework/smbclientd` |
| MachServices | `com.apple.filesystems.smbclientd` |
| UserName | **mobile** |
| POSIXSpawnType | Adaptive |
| EnableTransactions / EnablePressuredExit | true |

`smbclientd` entitlements (`codesign -d --entitlements`):

- `com.apple.developer.fskit.fsmodule` = true (it is an FSKit module)
- `com.apple.private.LiveFS.connection` = true
- `com.apple.private.sandbox.profile:embedded` = `temporary-sandbox`
- `com.apple.security.app-sandbox` = true, app group `group.com.apple.filesystems`
- mach-lookup: `com.apple.filesystems.livefileproviderd`, `com.apple.filesystems.fskitd`, `com.apple.FileProvider`
- network client, plus home-relative read/write exceptions under
  `~/Library/Application Support/smbclientd/` and
  `~/Library/LiveFiles/com.apple.filesystems.smbclientd`

`com.apple.SMBClientProvider.FileProvider.appex` (the only binary we found that is
allowed to look up the daemon):

- `com.apple.security.exception.mach-lookup.global-name` contains
  `com.apple.filesystems.smbclientd` and `com.apple.filesystems.livefiles`
- `com.apple.private.LiveFS.connection`, `com.apple.fileprovider.provider-directories...`
- app-sandbox, group `group.com.apple.filesystems`

`smbclientd` is an Objective-C LiveFS volume provider. Its classes include
`SMBClientService : LiveFSVolumeManager`, `smbMount : LiveFSVolume` (212 methods),
`smbNode`, `dirEnumerator`, `pipeChannel`, `smbSearchContext`, `smbcdServiceDelegate`,
`smbcdMountServiceDelegate`, `SMBMounterClientHelper`. The protocol parsing itself is in
`SMBClientEngine` (`cmpdParse*`, `smb2_smb_parse_*`).

### Version table (dyld cache)

| Binary | 27.0 | 27.2 | 27.3 |
|---|---|---|---|
| SMBClientEngine | 155.0.0.0.0 | 155.0.0.0.0 | 155.0.0.0.0 |
| SMBClientProvider | 247.0.0.0.0 | 249.0.0.0.0 | 249.0.0.0.0 |
| SMBSearch | 247.0.0.0.0 | 249.0.0.0.0 | 249.0.0.0.0 |

---

## 3. Diffs 27.0 → 27.2 → 27.3

### 3.1 `smbclientd` (rootfs executable) - 27.0 vs 27.2: no code change

zword `diff_binaries` (`smbclientd_270` vs `smbclientd_272`):
`3040 matched, 3040 identical, **0 changed**, 0 added, 0 removed`, 45 unmatched
each side / 17 ambiguous groups whose old and new rows sit at the *same*
addresses (`0x100014408`, `0x100014610`, ...) - duplicate-code pairing noise.

Byte level (`cmp -l`): only **139 differing bytes** in a 619,168-byte file, all in
`LC_UUID` (offset ~3129), the code signature (offset ~597k) and version strings
(`24A413/27.0` → `24B104/27.2`, `27A200c` → `27A225b`). The executable code is
identical.

### 3.2 SMB dylibs - 27.0 vs 27.3: semantically unchanged

| Binary | zword diff | Result |
|---|---|---|
| SMBClientEngine | 1284 matched, **1 changed** | only `_smb2fs_smb_copyfile_stream` `0x29ff57830 → 0x2af1b8830` (sim 998), relocation-only: same instruction sequence, relocated globals/call targets |
| SMBClientProvider | 45 matched, **45 identical**, 0 changed | no code change despite the 247→249 version bump |
| SMBSearch | (prior pass, 27.2→27.3) 1410 matched, 2 changed | both relocation churn (`wspQueryIn make*CnodeRestriction`) |

So no SMB parser code visible in the dyld cache changed between 27.0 and 27.3.

### 3.3 What did change in 27.3: trustcache membership

TrustCache v2 dumps (`ipsw fw tc`) of each build's SystemOS:

| TrustCache | UUID | entries |
|---|---|---:|
| 27.0 `043-69214-654.dmg.aea.trustcache` | <UUID> | 3805 |
| 27.2 `141-10228-212.dmg.aea.trustcache` | <UUID> | 3863 |
| 27.3 `141-81107-096.dmg.aea.trustcache` | <UUID> | 3903 |

CDHashes (`codesign -d --verbose=4`) and membership:

| Binary | CDHash | in 27.2 TC | in 27.3 TC |
|---|---|---|---|
| smbclientd 27.0 | `d7c9e1dd192120c1118c98630ef224100240d437` | no | no |
| smbclientd 27.2 | `e320b9e33b944c885dd9313d79e46ae025c07978` | yes | **no** |
| smbclientTool 27.2 | `2800e35a528ee8d79f06a80d74b17a7e91ba70e3` | yes | **no** |
| FileProvider appex 27.2 | `06c5c148cb3331dfe81f391a423e09e609876b1b` | yes | **no** |

Interpretation: every SMB executable was rebuilt for 27.3. **This is consistent
with a 27.3 SMB fix but is not proof of one** - executables commonly get new
build IDs every release. It does prove that no 27.2 SMB executable is byte-identical
in 27.3, so the fix cannot be ruled out of any of them.

### 3.4 27.3 rootfs remains inaccessible

- 27.3 `SystemOS` is `141-81107-096.dmg.aea` (8.99 GB, AEA-encrypted); the
  `141-81131-106.dmg` / `141-82161-106.dmg` / `141-82350-106.dmg` plain images are a
  ramdisk, a filesystem image and the AppCryptex. The 27.3 AppCryptex (18 MB) was
  extracted and mounted: no SMB file inside.
- The 27.3 APFS **mtree** was decoded without the key (it is an IM4P/PBZE stream of
  LZFSE chunks; see §6). It confirms the file exists:
  `smbclientd  xattrsdigest=authapfs.1152921500312289229 inode=1152921500312289228 nxattr=2`
  (line 1867561), but an `authapfs` mtree records **no file size**, so no size delta
  can be read from it.

---

## 4. Attack surface and reachability

Flow: Files app / document picker → FileProvider domain → `com.apple.SMBClientProvider.FileProvider.appex`
(mach-lookup `smbclientd`) → `smbclientd` (LiveFSVolume, FSKit module) ↔ `fskitd`/kernel LiveFS
(`vfs_setfskit`) → VFS. The SMB wire parser (`SMBClientEngine`) runs in the daemon and in the
appex.

Reachability grades:

1. **Direct XPC to `smbclientd` from a third-party app: NOT REACHABLE.**
   The service is only in the appex's `mach-lookup` entitlements; no sandbox profile or
   plist in the 27.0 rootfs outside `SMBClientProvider.framework` references
   `com.apple.filesystems.smbclientd`, and the daemon requires FSKit/LiveFS clients.
2. **SMB mount from an app: INDIRECT, user-driven.** An app can present a document picker /
   Files UI; the user chooses an SMB share. A malicious SMB **server** is then the party
   feeding the parser - not the app.
3. **`SMBClientEngine` called directly by an app: REACHABLE.** It is a dylib in the shared
   cache; `nm -u` shows no sandbox/entitlement/audit imports, and it exports the parsers:
   `smb2_rq_parse_header`, `smb2_smb_parse_close/create/ioctl/lease_break/query_dir/
   query_info/read_one/write_one`, `smb2fs_smb_*`. A sandboxed app can link/`dlopen` it and
   pass crafted buffers. Consequence: corruption in the app's own process, not the kernel.
4. **Kernel memory impact: NOT ATTRIBUTABLE to SMB on iOS.** With no SMB kext, the only
   kernel code crossed is generic LiveFS/FSKit VFS. If the advisory wording is exact, the
   bug would be there or in a component with kernel privileges, and the "SMB" label would
   only describe the trigger path. We cannot decide this without the 27.3 rootfs or a PoC.

---

## 5. Candidate code shapes (checked, not proven to be the CVE)

- `smb2_smb_parse_query_dir` (`0x29ff44e1c`, 27.0) already clamps the declared output
  length to the mbuf capacity before copying:
  `v5 = min(declared_len, sub_2a0001760(v1)); md_get_mem(x0, dst, v5, 0)`.
  This is the shape of an *already-hardened* length check, not an overflow.
- `md_get_mem` (`0x29ff4ad74`, 27.0) walks the mbuf chain with 64-bit lengths,
  per-segment `min(segment_remaining, requested_remaining)` and an exhaustion check
  returning `0x48`; no wrap-prone 32-bit multiply was observed in it.
- No UAF could be isolated by inspection: `-[dirEnumerator resetAfterReconnect]`
  (`0x100002248`) only closes the enumeration and resets its state; the diff shows it is
  identical in 27.0 and 27.2.

These are negatives on the *unfixed* code - they do not locate the two bugs.

---

## 6. Reproduction

```bash
# kernel fileset census (per build)
# zword: inspect_artifact({path:"<kernelcache>"}) pages entries; fs members = apfs/lifs/tmpfs

# mount the plain SystemOS DMG read-only (27.0/27.2 only)
hdiutil attach -readonly -nobrowse -noverify 043-69214-654.dmg   # 27.0
hdiutil attach -readonly -nobrowse -noverify 141-10228-212.dmg   # 27.2

# dyld cache inventories
ipsw dyld info <dsc> --dylibs | grep -i smb
ipsw dyld extract <dsc> /System/Library/PrivateFrameworks/SMBClientEngine.framework/SMBClientEngine -o <dir>

# trustcache membership
ipsw fw tc <trustcache.im4p> > tc.txt
codesign -d --verbose=4 smbclientd_272 | grep CDHash

# 27.3 mtree decode without the AEA key
unzip -p <27.3.ipsw> Firmware/141-81107-096.dmg.aea.mtree > mtree.im4p
python3 ds_lzfse_chunks.py        # split at 'bvx$' end markers, lzfse -decode each chunk
grep -a smbclientd mtree.full
```

Working copies used for this pass (outside the repo):
`<samples>/iosacc_mac_swarm4/smb/` -
`smbclientd_270`, `smbclientd_272`, `smbclientTool_270/272`, `dsc270/SMBClientEngine`,
`dsc270/SMBClientProvider`, `dsc273/SMBClientEngine`, `dsc273/SMBClientProvider`, and `kc270/kc272/kc273`.
The 27.3 `smbclientd` is **not** among them and cannot be obtained without the AEA key.

---

## 7. What would close these two CVEs

1. A decrypted 27.3 SystemOS (AEA key) → extract `smbclientd`, `smbclientTool`, appex, then
   zword `diff_binaries` against the saved 27.2 binaries and decompile the changed pairs.
2. Or a working PoC: an app calling an exported `SMBClientEngine` parser, or a malicious SMB
   server driven through a mounted share, under the existing crash harness.
3. Until then the honest grade is **UNMAPPED** for both CVE numbers, with the SMB surface
   fully enumerated above and the kernel ruled out as the SMB parser location.
