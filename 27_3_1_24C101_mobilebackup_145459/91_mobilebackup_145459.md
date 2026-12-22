# 91 — MobileBackup CVE-2026-145459 (iOS 27.3.1): the backupd/BackupAgent2 SQLite-folder restriction

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, a string, an instruction, a hash or a named symbol; nothing here is a weapon.
> Swarm agent, **static only**: zword MCP over binaries extracted from the public 27.3/27.3.1 IPSWs
> (remote byte-range `ipsw extract --remote --files --ranged`) + the 24A435/24C65 DSCs on the <firmware-drive> drive,
> read-only Mac, no device, no kext loading, no sudo, no DART/MSR. No existing doc was modified.

Inputs (all in `<workdir>/mb145459/`; staged copies in
`<samples>/mb145459/`):

| binary | source | sha256 |
|---|---|---|
| `backupd_24C69` (pre-fix) | iPhone17,5 27.3 (24C69) `/System/Library/PrivateFrameworks/MobileBackup.framework/backupd` | `2d09bf6f16e09198a1583a3cf9163881327f7613cd7d534143ade2453d0b8fdc` |
| `backupd_24C101` (fix) | iPhone17,5 27.3.1 (24C101), same path | `52333716b5041d453a8e2bd636e9d8c354bb4ba4d3e7d596511106bdd375fe2c` |
| `BackupAgent2_24C69` / `_24C101` | `/usr/libexec/BackupAgent2` | `c861df7f…` / `de2bcf30…` |
| `MobileBackup_24C65` | 24C65 DSC `/System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup` (27.3 line) | `951881decc0b79809996bd7da2a0296bdfb204f3442fe796d922712478665c00` |
| `sqlite273/libsqlite3.dylib` | 24C65 DSC, version 3.54.0 | `17306ad04624440823cc652b1e64bf57c5affa10fadc9a105f84e0d82db473e5` |

Advisory: support.apple.com/en-us/150281 (iOS 27.3.1 / iPadOS 27.3.1, released 2026-12-21) — **MobileBackup**:
"Processing a maliciously crafted SQLite database may lead to arbitrary code execution. Apple is aware of a report
that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals
on versions of iOS before iOS 27.3." Description: "The issue was addressed by restricting folders where SQLite
databases are processed during backup." CVE-2026-145459 (Maddie Stone / OpenAI, Bill Marczak / Citizen Lab).

Grades (project convention): **PROVEN** both-side instruction/data receipts for the exact claim;
**CONFIRMED** one-side receipt + a named string/symbol/config agreeing; **SHAPE** the shape fits but a
link cannot be proven from the artifacts; **REFUTED** the premise fails.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | What changed in 27.3.1? | Only `backupd` and `BackupAgent2` get a new predicate + 5 folder strings + a feature-flag gate (version 3039.60.5.0.0 → 3039.62.1.0.0). All other MobileBackup binaries only bump `__TEXT.__const`. No kernel/KEXT change. No `libsqlite3.dylib` or `MobileBackup.framework` dylib in the updated-DSC list. | **PROVEN** (ipsw-diffs + binary diff) |
| 2 | What does the fix do? | New function `sub_1001677f4` (`backupd_24C101` `0x1001677f4`) returns **0 (skip SQLite processing)** iff domain ∈ {`HomeDomain`, `MediaDomain`} and relativePath is (case-insensitively) at/under one of 5 Messages folders; otherwise 1 (allow). A feature flag `os_feature_enabled_impl("MobileBackup","CompactMediaAttachments")` short-circuits to allow. | **PROVEN** |
| 3 | Which folders? | `HomeDomain`: `Library/MessagesMetaData`; `MediaDomain`: `Library/SMS/Attachments`, `Library/SMS/Parts`, `Library/SMS/StickerCache`, `Library/SMS/Recents`. Per `Domains.plist` (27.3.1) these are `/var/mobile/Library/MessagesMetaData` and `/var/mobile/Library/SMS/{Attachments,Parts,StickerCache,Recents}` — the **Messages attachment / metadata folders**. | **PROVEN** |
| 4 | Where is the check applied? | 4 call sites in `backupd`: `-[MBCKFile isSQLiteFile]`, `-[MBFileScanner _foundFile:snapshotPath:context:stats:]`, `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]`, `_uploadModifiedAssetsForDomain_block_invoke` (MBUploadAssets). 2 in `BackupAgent2`: `MBDriveBackupEngine fileHandleWithPath:` and `MBFileScanner _foundFile:`. When the predicate returns 0 the file is logged as `=scanning= Backing up file directly: %@` and backed up as a raw file. | **PROVEN** |
| 5 | What is "SQLite processing during backup"? | `MBSQLiteFileHandle` (in `backupd`/`BackupAgent2`) opens the DB **read-only** (`sqlite3_open_v2(...,1,0)`), runs `PRAGMA page_count` / `PRAGMA freelist_count`, and compacts/copies it with Apple-private SQLite APIs: `_sqlite3_db_copy_compact(dst,db,0)`, `sqlite3_file_control(dst,"main",SQLITE_REPLACE_DATABASE=0x66,src)`, `sqlite3_wal_checkpoint_v2`, plus `_sqlite3_apple_archive/_unarchive` for upload compression. Trigger = any backed-up regular file whose first 16 bytes are `"SQLite format 3\0"` (magic compare `0x66206574694c5153` / `0x332074616d726f`), or a `-wal/-shm/-journal` file next to one. | **PROVEN** |
| 6 | Is the underlying SQLite/processing bug patched in 27.3.1? | **No.** The 27.3.1 diff changes only the two backup binaries; `libsqlite3.dylib` (3.54.0) and the MobileBackup framework dylib are not in the updated DSC list. The fix is a reachability restriction (skip those 5 folders), not a parser fix. | **CONFIRMED** (diff lists) |
| 7 | Reachability from an app on 27.0? | The 5 folders are Messages-owned (a 3rd-party app cannot write them). The **remote vector** is a message attachment that lands in `Library/SMS/Attachments`/`Parts` (or a `*-wal` file) → next backup (automatic iCloud backup via `MBCKFile`/`MBUploadAssets`, or local Finder/iTunes backup or device transfer via `MBDriveBackupEngine`, or `BackupAgent2` restore) → `backupd` opens it as SQLite. An app's **own container** (`AppDomain-*`) is *not* in the dictionary, so the same SQLite processing still runs on 27.3.1. | **CONFIRMED** (code) / **SHAPE** (same trigger reachable from app container) |
| 8 | Does `backupd`/`BackupAgent2` hold `aocp-client`? | **No.** `codesign -d --entitlements` shows 0 occurrences of `aocp-client`; only IOKit user-client class is `IOAESAcceleratorUserClient`. No AppleAVE2 pivot from these daemons. | **PROVEN** (negative over entitlements) |

**One sentence:** 27.3.1 does not fix a SQLite bug — it adds a 5-path denylist to `backupd`/`BackupAgent2`
(`HomeDomain/Library/MessagesMetaData`, `MediaDomain/Library/SMS/{Attachments,Parts,StickerCache,Recents}`) so that
files in the Messages attachment folders are backed up as raw bytes instead of being opened/compacted by SQLite,
closing the message-attachment → backup → `backupd` (root) SQLite-processing path while leaving the same
processing reachable from every other backed-up folder (including app containers).

---

## 1. The 27.3 → 27.3.1 diff (ipsw-diffs README + local binary check)

`diffs/27_3_24C69_vs_27_3_1_24C101/README.md` (inputs iPhone18,1 24C69 vs 24C101):
Kernel `13432.62.1~10` unchanged ("KEXT diff skipped"). Filesystem Mach-O updated (13): `RestorePostProcess`,
`MusicEngagementExtension`, the MobileBackup family (`MobileBackupCacheDeleteService`, `MBDiagnosticExtension`,
`MBFollowUpExtension`, `MBPrebuddyFollowUpExtension`, `MBHelperService`, **`backupd`**), `MobileBackupUEA`,
Music app + `MusicApplication`, **`BackupAgent2`**, `FinishRestoreFromBackup`. AppOS: `guidedbrowsingd`.
DSC Dylibs updated (6): WebKit, Anvil, SafariShared, WebCore, libboringssl, libswiftPrespecialized — **not**
`libsqlite3.dylib`, **not** `MobileBackup.framework/MobileBackup`.

Only two files carry functional change:

### 1.1 `backupd` (24C69 → 24C101)

- `3039.60.5.0.0` → `3039.62.1.0.0`; `__TEXT.__text` `0x24899c` → `0x248e04` (+0x468);
  `__TEXT.__cstring` `0x68afb` → `0x68bab`; `__objc_arraydata/arrayobj/dictobj` grow; Functions **8933 → 8936**.
- New CStrings (8): `=scanning= Backing up file directly: %@`, `CompactMediaAttachments`,
  `Library/MessagesMetaData`, `Library/SMS/Attachments`, `Library/SMS/Parts`, `Library/SMS/Recents`,
  `Library/SMS/StickerCache`, `rangeOfString:options:`.
- Local check: all 3 marker strings are **0 occurrences** in `backupd_24C69` and present in `backupd_24C101`
  (`CompactMediaAttachments` 1×, `Library/SMS/Attachments` 1×, `Backing up file directly` 2×).
- New functions: `sub_1001677f4` (the predicate, `0x1001677f4..0x1001679b4`), `sub_1001679b4` (once-init block
  that sets `g_1003e6ee8 = &g_1003a5490`), and a small date-comparator block `sub_10016724c` (not security logic).
- New constant data: `__NSConstantDictionary` @ `0x1003a5490` (keys array `0x1003a5168`, values array `0x1003a5178`).

### 1.2 `BackupAgent2` (24C69 → 24C101)

Same version bump, `__TEXT.__text` `0x9151c` → `0x918c8` (+0x3ac), Functions **2459 → 2462**, the same 8 new
CStrings and new array/dict constants. Predicate `sub_100075a9c`, once-init `sub_100092910`; only **2** call
sites (no CloudKit code in this binary): `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` (call at
`0x10001daac`) and `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` (call at `0x10007fc0c`).

### 1.3 Everything else

`MobileBackupCacheDeleteService`, `MBDiagnosticExtension`, `MBFollowUpExtension`, `MBPrebuddyFollowUpExtension`,
`MBHelperService`, `MobileBackupUEA`, `RestorePostProcess`, `FinishRestoreFromBackup`: only `__TEXT.__const`
changed (version string). `Music`/`MusicEngagementExtension`/`guidedbrowsingd` are unrelated to this CVE.
Framework `Info.plist` `CFBundleVersion` `3039.60.5` → `3039.62.1` (24C69 vs 24C101); no functional MobileBackup
dylib diff is listed in the 27.3.1 DSC diff.

---

## 2. The fix in code: `sub_1001677f4(domainName, relativePath)`

Decompiled from `backupd_24C101` (binary_id `52333716…`); addresses are image-relative (base `0x100000000`).

```
uint64_t sub_1001677f4(x0 = domainName, x1 = relativePath) {
    if (g_1003e6ef0 != -1) dispatch_once(&g_1003e6ef0, &g_1003877b0);
    v4 = [g_1003e6ee8 objectForKeyedSubscript:domainName];          // dict = {HomeDomain, MediaDomain}
    if (v4 == 0 || os_feature_enabled_impl("MobileBackup","CompactMediaAttachments")) return 1;  // ALLOW
    for (NSString *s in v4) {
        NSRange r = [relativePath rangeOfString:s options:0x9];    // NSAnchoredSearch|NSCaseInsensitiveSearch
        if (r.location == 0) {
            if ([relativePath length] == r.length) return 0;        // exact folder           -> SKIP SQLite
            if ([relativePath characterAtIndex:r.length] == '/') return 0;  // inside folder  -> SKIP SQLite
        }
    }
    return 1;                                                        // ALLOW
}
```

Evidence:
- `0x100167850 ldr x0,[g_1003e6ee8]`; `0x100167854 mov x2,x19; bl objc_msgSend` (objectForKeyedSubscript:);
  `0x100167868..0x100167878`: `x0 = 0x1002d4a4c "MobileBackup"`, `x1 = 0x100316977 "CompactMediaAttachments"`,
  `bl os_feature_enabled_impl`; `tbz w0,#0` → on true return 1 (`mov w23,#1`).
- `0x1001678d8..0x1001678e8`: `x0 = relativePath`, `x2 = element`, `mov w3,#0x9`, `bl objc_msgSend`
  (rangeOfString:options:); `0x1001678ec cbnz x0` skips non-zero location; `0x1001678fc cmp x0,x24` (length
  equality) and `0x100167910 cmp w0,#0x2f` (`'/'`) both branch to `mov w23,#0` (return 0).
- Dictionary @ `0x1003a5490`: keys = {`0x10038a408 "HomeDomain"`, `0x100387fc8 "MediaDomain"`};
  values = {array `0x1003a5958` count 1 → `0x100399b88` = `"Library/MessagesMetaData"`;
  array `0x1003a5940` count 4 → `0x100399b08/…b28/…b48/…b68` = `"Library/SMS/Attachments"`,
  `"Library/SMS/Parts"`, `"Library/SMS/StickerCache"`, `"Library/SMS/Recents"`}.
  Strings in `__TEXT.__cstring`: `0x100316907`, `0x10031691f`, `0x100316931`, `0x10031694a`, `0x10031695e`.

Return-value semantics at every call site: **1 = do the SQLite processing; 0 = treat the file as an ordinary file
and back it up directly.** The feature flag `CompactMediaAttachments` (absent from the 27.3.1
`/System/Library/FeatureFlags/Domain/MobileBackup.plist`; 12 other flags are listed, none is this one) therefore
defaults to **off**, so the restriction is active on 27.3.1. If the flag is ever enabled, the predicate returns 1
immediately and SQLite processing resumes for those folders.

### 2.1 The four `backupd` call sites

| # | Function | Call addr | Behaviour when predicate returns 0 | Behaviour when 1 |
|---|---|---|---|---|
| 1 | `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` `0x100152c10` | `0x100152d8c` | log `=scanning= Backing up file directly: %@` (os_log `0x10035b520` / `_MBLog` `0x10031332d`), `v6=0`, skip journal handling → normal delegate backup | journal suffix (-wal/-shm/-journal) handled as SQLite journal: strip suffix, `isSQLiteFileAtPath` on base DB, `lastModifiedForSQLiteFileAtPath`, WAL last-modified map, "Backing up SQLite file" |
| 2 | `-[MBCKFile isSQLiteFile]` `0x1000910c0` | `0x100091128` | returns 0 (cached in the file object) → `prepareForUploadWithEngine:` takes the non-SQLite branch; no compact/copy/scrub | calls `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` → if SQLite, `prepareForUploadWithEngine:` → `_createTemporarySQLiteCopyWithEngine:` → `_scrubSQLiteDatabaseWithEngine:` → `compactSQLiteDatabaseAtPath:` |
| 3 | `_uploadModifiedAssetsForDomain_block_invoke` (`MBUploadAssets.m`) `0x1000fe90c` | `0x1000fed4c` | v42=1 ("ordinary file") → upload original | `isSQLiteFileAtPath`; if SQLite v42=3 → temp dir, `MBCKFile _compactSQLiteDatabaseAtPath:` (freelist ratio via `PRAGMA page_count`/`PRAGMA freelist_count`, compact/copy) → "Uploading processed SQLite database at %@ instead of the original database at %@" |
| 4 | `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` `0x1001ce44c` | `0x1001ce660` | wrap the raw handle (`initWithEngine:fileHandle:file:`) and return; no compaction | unless final retry or `sub_100170c14(path)` (lstat flag bit), calls `isSQLiteFileHandle:result:error:` on the open fd; if SQLite → `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]` → `compactSQLiteDatabaseAtPath:` (fallback `copySQLiteFileAtPath:`) |

Pre-fix (24C69) receipts: `-[MBCKFile isSQLiteFile]` goes straight to `isSQLiteFileAtPath:` on `absolutePath`
(no predicate, decompiled at `0x1000910c0` in `2d09bf6f…`); `_foundFile:` has no predicate; the new strings and
both new functions are absent. So the diff is exactly "add predicate, gate the 4 sites".

### 2.2 What is still gated only transitively

- `_sqlite3_apple_archive` / `_sqlite3_apple_unarchive` are called from `-[MBFileEncodingTask _archive]` /
  `_unarchive` (`0x1001fd98c` / `0x1001fe680`, via block `sub_1001fbfe8`). Those tasks run on files already
  classified by `MBCKFile isSQLiteFile` / `MBUploadAssets`, so the predicate reaches them transitively.
- `copySQLiteFileAtPath:toPath:timeout:error:` also has a restore-side caller
  `-[MBiTunesStorePlugin endingRestoreWithPolicy:engine:]` (`0x1001b6b24`) — not part of the backup scan and not
  guarded by the new predicate (it acts on the restore plugin's own DB list, not scanned attachments).
- `BackupAgent2` has the same predicate for the drive/backup-engine and scanner paths; it does not have the
  CloudKit (`MBCKFile`/`MBUploadAssets`) code.

---

## 3. What "SQLite processing" actually does (`MBSQLiteFileHandle`, in `backupd`)

All addresses in `backupd_24C101`:

| Function | Addr | Key content |
|---|---|---|
| `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` | `0x1001672bc` | path-length guard `len > 0x400-(len("/private")+len("-journal"))`; `sub_100170c14(path)` lstat-flag check; `basicFileHandleWithPath:` then `isSQLiteFileHandle:result:error:` |
| `+[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]` | `0x100167428` | `fgetattrlist` regular-file check; `pread(fd,buf,0x10,0)`; `*buf == 0x66206574694c5153` ("SQLite f") && `*(buf+8) == 0x332074616d726f` ("ormat 3") → SQLite (no extension check) |
| `+[MBSQLiteFileHandle calculateFreeListRatioForDatabase:outRatio:error:]` | `0x1001679cc` | `sqlite3_open_v2(path,&db,1 /*READONLY*/,0)`; `PRAGMA page_count` (`0x1003169d3`); `PRAGMA freelist_count` (`0x1003169e5`); ratio = freelist/pages |
| `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` | `0x100167dfc` | `sqlite3_open_v2(src,&db,1,0)`; `removeAllSQLiteFilesAtPath:dst`; **`_sqlite3_db_copy_compact(dst, db, 0)`**; lchown/lchmod/setAttributes; log `Compacting SQLite database at %@ to %@ (%lld bytes)` |
| `+[MBSQLiteFileHandle copySQLiteFileAtPath:toPath:timeout:error:]` | `0x100168874` | `sqlite3_open_v2(src,&db1,1,0)`; `sqlite3_open_v2(dst,&db2, sqliteOpenFlagForProtectionClass\|6, 0)`; **`sqlite3_file_control(db2,0,0x66,db1)`** (`SQLITE_REPLACE_DATABASE`); **`sqlite3_wal_checkpoint_v2`** (`0x10016920c`); log `Checkpointed copied SQLite file from %@ to %@` |
| `+[MBSQLiteFileHandle removeAllSQLiteFilesAtPath:]` | `0x10016a138` | removes DB + journals at destination |
| `+[MBSQLiteFileHandle lastModifiedForSQLiteFileAtPath:time:error:]` | `0x1001694e0` | `stat` of `path+"-wal"` then `path` (timestamps only) |
| `sub_10016a4c0` (scrub/compact decision) | `0x10016a4c0` | `calculateFreeListRatioForDatabase` + `shouldForceVacuumForSQLiteBackup`; threshold `0x3fd3333333333333` ≈ 0.3; "Not vacuuming db at %@ with freelist ratio of %.2f" |

`MBCKFile _compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:` (`0x1000911f0`) first calls
`calculateFreeListRatioForDatabase` (so the DB is opened and two PRAGMAs executed even before compaction), then
compacts/copies; `_copySQLiteDatabaseAtPath:` (`0x1000914a0`) calls `copySQLiteFileAtPath:toPath:error:`;
`MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:` (`0x1001ce21c`) calls
`compactSQLiteDatabaseAtPath:toPath:error:` with fallback `copySQLiteFileAtPath:toPath:error:`.

Imports in `backupd_24C101`: `_sqlite3_db_copy_compact`, `_sqlite3_apple_archive`, `_sqlite3_apple_unarchive`,
`_sqlite3_file_control`, `_sqlite3_wal_checkpoint_v2`, `_sqlite3_open_v2`, `_sqlite3_exec`,
`_sqlite3_prepare_v2`, `_sqlite3_step`, …; `otool -L` links `/usr/lib/libsqlite3.dylib` current version 408.0.0
(SQLite 3.54.0 per `strings sqlite273/libsqlite3.dylib`). `libsqlite3.dylib` exports `__sqlite3_apple_archive`,
`__sqlite3_apple_archive_type`, `__sqlite3_apple_unarchive`, `__sqlite3_db_copy_compact` (all present in 27.0 and
27.3 extracts). `MBSQLiteJournalSuffixes` / `MBSQLitePathExtensions` are exported by MobileBackup.framework
(`0x2309e5e28` / `0x2309f44cc` in the 24C65 DSC extract); the framework cstrings are `-journal`, `-wal`, `-shm`
(file offsets `0x3677b`, `0x36784`, `0x36789`) and `sqlite`, `sqlitedb`.

**Where the vulnerable parse happens:** the exact memory-safety bug is *not* in the 27.3.1 diff — neither
`libsqlite3.dylib` nor the MobileBackup framework dylib is listed as updated, and the only changed logic is the
folder gate. The candidate SQLite entry points reachable from an attacker-controlled DB file are
`sqlite3_open_v2(READONLY)` + the two PRAGMAs, `_sqlite3_db_copy_compact`, the `SQLITE_REPLACE_DATABASE` pager
copy, `sqlite3_wal_checkpoint_v2`, and `_sqlite3_apple_archive/_unarchive`. Which of these is the corrupted
parser is **SHAPE** from this diff alone (the CVE is attributed to MobileBackup; the advisory describes the
mitigation, not the parser).

---

## 4. The vulnerable path reconstructed

1. **File placement (attacker-controlled).** The restricted paths are exactly the Messages attachment/metadata
   folders. `Domains.plist` (27.3.1, extracted from the IPSW) gives `HomeDomain.RootPath = /var/mobile` and
   `MediaDomain.RootPath = /var/mobile` with `MediaDomain.RelativePathsToBackupAndRestore` =
   `['Library/SMS/Attachments', 'Library/SMS/Parts', 'Library/SMS/StickerCache', 'Library/SMS/Recents', …]`
   and `HomeDomain.RelativePathsToBackupAndRestore` containing `Library/MessagesMetaData` (plus `Library/SMS/sms.db`,
   `Library/Messages`, `Library/SMS/Drafts`). `HomeDomain` also lists `RelativePathsToIgnoreExclusionsForDrive =
   ['Library/SMS']` (and `MediaDomain` likewise) — SMS data is always backed up even to Drive.
   Incoming iMessage/SMS/MMS attachments and parts are written by Messages (`imagent`/`IMDPersistenceAgent`) into
   `/var/mobile/Library/SMS/Attachments` and `/var/mobile/Library/SMS/Parts` (and StickerCache/Recents), with
   arbitrary file content and names chosen by the remote sender. On 27.0–27.3 these folders had no SQLite
   exclusion.
2. **Trigger.** Any backup pass: automatic iCloud backup (asset upload → `MBUploadAssets` → `MBCKFile isSQLiteFile`
   → compact/copy/scrub/archive), local Finder/iTunes backup or device-to-device transfer (`MBDriveBackupEngine
   fileHandleWithPath:` → `isSQLiteFileHandle` → compact/copy), or `BackupAgent2` (lockdown `--oneshot`, driven by
   `com.apple.mobilebackup2.plist` / `com.apple.lockdown.mobilebackup2`). `backupd` is started as a LaunchDaemon
   (`com.apple.backupd.plist`, no `UserName`/`GroupName` → runs as **root**) and `BackupAgent2` similarly
   (`com.apple.mobilebackup2.plist`).
3. **Detection.** A regular file whose first 16 bytes are `"SQLite format 3\0"` is classified as SQLite regardless
   of extension (`isSQLiteFileHandle:result:error:`). Separately, `MBFileScanner _foundFile:` treats any file whose
   relative path ends in a SQLite journal suffix (`-wal`, `-shm`, `-journal`) as a potential SQLite journal when
   the base DB is a SQLite file. So either a crafted DB file (any name) or a crafted `*-wal`/`*-journal` attachment
   is picked up.
4. **Processing.** On the vulnerable builds (24C69 and earlier, including 27.0 24A435) the DB is opened read-only
   with SQLite and compacted/copied (and for iCloud uploads scrubbed/archived), i.e. its pages are parsed by
   `libsqlite3` 3.54.0 / Apple's private `sqlite3_db_copy_compact` / `SQLITE_REPLACE_DATABASE` / WAL-checkpoint /
   archive paths — in the **root `backupd`** process. A memory-corruption bug in any of those parsers turns the
   attacker's SQLite file into code execution in `backupd`.
5. **Privilege of the victim process (`backupd_24C101` entitlements, `codesign -d --entitlements`).**
   `com.apple.private.sandbox.profile = MobileBackup`; `com.apple.security.temporary-exception.files.absolute-path.read-write = /var/`;
   `com.apple.private.security.storage.MessagesMetaData`; `com.apple.private.imcore.imdpersistence.database-access`;
   `com.apple.private.vfs.snapshot`, `…vfs.open-by-id`, `…vfs.dataless-manipulation`;
   `com.apple.private.security.datavault.controller`; `com.apple.private.MobileContainerManager.allowed` /
   `otherIdLookup`; `com.apple.private.keychain-backup-client`, `com.apple.keystore.devicebackup`/`keybag.create`/
   `keybag.load`/`stash.access`; `com.apple.rootless.install`; `com.apple.private.InstallCoordination.allowed`;
   `com.apple.private.mobileinstall.allowedSPI` (Install/Uninstall/ProcessRestoredContainer/…);
   `com.apple.private.cloudkit.systemService`; `aps-environment=production`. `BackupAgent2` holds a similar set
   (also `allow-obliterate-device`, `backupd-connection-initiate`, `restore-keychain`).
   **No `aocp-client`** in either entitlement blob (0 matches); the only IOKit user-client class in `backupd` is
   `IOAESAcceleratorUserClient`. `backupd`/`BackupAgent2` cannot open the AppleAVE2 user client, so this CVE is
   not a direct route to the AVE/UCInfo work.
6. **Why these 5 folders and not others.** They are the only places where *untrusted remote content* is written
   into a backed-up domain without an app or user choosing to store it: message attachments. Restricting exactly
   them removes the message-delivered vector (the "specific targeted individuals" 0-click-style path).

---

## 5. Reachability from an app on 27.0 (and what remains on 27.3.1)

- **The 5 restricted folders are not app-writable.** They live under `/var/mobile/Library/SMS/…` and
  `/var/mobile/Library/MessagesMetaData`, owned by the Messages data store; third-party apps are sandboxed out
  and `backupd` itself needs `com.apple.private.security.storage.MessagesMetaData` +
  `com.apple.private.imcore.imdpersistence.database-access` to touch them. So an app cannot directly plant the DB
  there; the remote sender via Messages can.
- **App containers are still SQLite-processed on 27.3.1.** The predicate's dictionary only has `HomeDomain` and
  `MediaDomain` keys. For `AppDomain-<bundleid>` (and every other domain, or Home/Media paths outside the 5
  prefixes) `objectForKeyedSubscript:` returns nil → predicate returns **1** → `isSQLiteFileHandle` →
  `_compactSQLiteDatabaseAtPath:` runs exactly as before. An app can write a file starting with
  `"SQLite format 3\0"` into its own container (e.g. `Documents/x.db`) and wait for a backup (automatic iCloud
  backup, Finder/iTunes backup, or device transfer). The processing code is identical to the Messages path, so
  if the bug is content-triggered (not path-dependent) this remains a live vector on 27.3.1 — **CONFIRMED** that
  the code path is unchanged for app domains; **SHAPE** that the specific trigger is reachable that way (we cannot
  prove from the diff that the bug does not depend on a Messages-specific property such as WAL/journal pairing).
- **On 27.0 (24A435) the Messages folders were processed** (the predicate does not exist there; the 27.3
  `backupd` 24C69 is pre-fix too, so 27.3 is also exposed, consistent with the advisory's "before iOS 27.3"
  wording being approximate). On 27.3.1 the Messages-folder path is closed by default; the
  `CompactMediaAttachments` feature flag would re-open it if enabled (it is absent from the 27.3.1
  FeatureFlags domain plist → off).

---

## 6. Grades and limits

| Claim | Grade | Receipt |
|---|---|---|
| 27.3.1 changes only `backupd` + `BackupAgent2` functionally; other MobileBackup bins bump `__const` | PROVEN | ipsw-diffs README + per-file md; local strings 0 vs 1 |
| Predicate logic, 5 folder strings, dict/arrays, flag gate, options 0x9, `'/'` boundary | PROVEN | decompile `sub_1001677f4`, disasm `0x100167850..0x100167914`, dict @ `0x1003a5490` |
| 4 `backupd` call sites and 2 `BackupAgent2` call sites; return 0 = "Back up file directly" | PROVEN | decompile of the 4 functions; `xrefs` counts |
| Feature flag `CompactMediaAttachments` off by default on 27.3.1 | CONFIRMED | absent from `/System/Library/FeatureFlags/Domain/MobileBackup.plist` |
| SQLite processing = open READONLY + PRAGMAs + `_sqlite3_db_copy_compact` / `SQLITE_REPLACE_DATABASE` / `wal_checkpoint_v2` / `apple_archive` | PROVEN | decompile `0x1001672bc..0x1001694e0`; imports; `callers(sqlite3_wal_checkpoint_v2)` |
| SQLite magic check (16 bytes, no extension requirement) | PROVEN | `pread(…,0x10,0)` + `0x66206574694c5153` / `0x332074616d726f` at `0x100167428` |
| The 5 paths are the Messages attachment/metadata folders under `/var/mobile` | PROVEN | `Domains.plist` (27.3.1 IPSW) `RootPath`, `RelativePathsToBackupAndRestore` |
| Underlying SQLite/processing bug not patched in 27.3.1 | CONFIRMED | updated-DSC list has no `libsqlite3.dylib`; no MobileBackup framework dylib diff; only folder gate |
| Exact memory-corruption primitive in the SQLite processing | SHAPE | not in the diff; libsqlite3 3.54.0 unchanged; candidates listed in §3 |
| Remote message-attachment → backup → root `backupd` vector | CONFIRMED (code path) / SHAPE (exploit) | folders = Messages attachments; `backupd` root launchd plist; entitlements |
| App-container path still SQLite-processed on 27.3.1 | CONFIRMED (code) / SHAPE (exploit) | predicate nil-domain → return 1; `MBDriveBackupEngine fileHandleWithPath` |
| `backupd`/`BackupAgent2` have no `aocp-client` | PROVEN | `codesign -d --entitlements` 0 matches; IOKit class only `IOAESAcceleratorUserClient` |

**Limits.** (1) The exact vulnerable instruction is not visible in this update — only the reachability fix is; the
SQLite-side bug is inferred from the advisory and the unchanged `libsqlite3`/framework. (2) The MobileBackup
framework binary for 24C101 was not extracted (it lives in the DSC; only the 24C65 and 24A435 extracts were
available) — the claim that its code is unchanged rests on the ipsw-diffs updated-DSC list and the Info.plist
version bump. (3) `MBSQLiteJournalSuffixes` / `MBSQLitePathExtensions` cold initialisers are unresolved shared-cache
stubs; the suffix/extension contents are read from the framework's cstrings, not from the initialiser. (4) No
device run; whether an actual attachment lands with a chosen name/content in a given folder is a Messages
behaviour we did not test.

**Reproduce (static):**
```sh
ipsw extract --remote --files --ranged --device iPhone17,5 \
  --pattern '^/System/Library/PrivateFrameworks/MobileBackup.framework/backupd$' -o ./2731 <27.3.1 URL>
ipsw extract --remote --files --ranged --device iPhone17,5 \
  --pattern '^/System/Library/PrivateFrameworks/MobileBackup.framework/backupd$' -o ./273  <27.3 URL>
ipsw extract --remote --files --ranged --device iPhone17,5 \
  --pattern '^/System/Library/PrivateFrameworks/MobileBackup.framework/Domains.plist$' -o ./res <27.3.1 URL>
codesign -d --entitlements - --xml ./2731/.../backupd | grep -c aocp-client      # 0
# zword: find_string "CompactMediaAttachments" in backupd_24C101 -> fn 0x1001677f4; decompile it;
#        xrefs 0x1001677f4 -> 4 callers; decompile MBFileScanner/MBDriveBackupEngine/MBCKFile/MBUploadAssets.
```
