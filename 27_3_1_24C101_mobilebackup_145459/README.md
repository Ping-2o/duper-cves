# MobileBackup — CVE-2026-145459 (iOS 27.3.1)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by autonomous agents; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware, for coordinated
> disclosure. Every claim cites an address, a string, an instruction, a hash or a named symbol;
> nothing here is a weapon. Paths, account identifiers and device identifiers are redacted.

## Advisory

[iOS 27.3.1 / iPadOS 27.3.1 — 150281](https://support.apple.com/en-us/150281), released 2026-12-21:

> **MobileBackup** — Processing a maliciously crafted SQLite database may lead to arbitrary code
> execution. Apple is aware of a report that this issue may have been exploited in an extremely
> sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3.
> The issue was addressed by restricting folders where SQLite databases are processed during backup.
> **CVE-2026-145459**: Maddie Stone of OpenAI and Bill Marczak of The Citizen Lab at The University
> of Toronto's Munk School.

## Files

| File | Content |
|---|---|
| [`91_mobilebackup_145459.md`](91_mobilebackup_145459.md) | 27.3 (24C69) → 27.3.1 (24C101) diff of `backupd` / `BackupAgent2`: the 5-path Messages-folder denylist, the SQLite-processing call path, reachability |
| [`92_mobilebackup_sqlite_bug.md`](92_mobilebackup_sqlite_bug.md) | the SQLite bug behind the denylist: VACUUM corrupt-schema SQL injection → R-Tree UAF in Apple's `libsqlite3` 3.54.0; local crash oracle |
| [`93_mobilebackup_device_run.md`](93_mobilebackup_device_run.md) | device run on iOS 27.0 RC: in-app `libsqlite3` crash proven; `BackupAgent2` backup path and iMessage delivery attempted |

## What the research found

- **27.3 → 27.3.1 changes only `backupd` and `BackupAgent2`** (3039.60.5 → 3039.62.1). The fix is a
  new predicate (`sub_1001677f4` in `backupd`, `sub_100075a9c` in `BackupAgent2`) that makes the
  backup engine treat files under `HomeDomain:Library/MessagesMetaData` and
  `MediaDomain:Library/SMS/{Attachments,Parts,StickerCache,Recents}` as raw bytes instead of opening
  them with SQLite (unless the `MobileBackup/CompactMediaAttachments` feature flag is on, which it
  is not in 27.3.1). `AppDomain-*` (app containers) are **not** denylisted.
- **The SQLite library is unchanged** between 27.3 and 27.3.1: `libsqlite3.dylib` is byte-identical
  (`7d0cfeb4…`, 1,937,408 B), both 3.54.0, source id `8fa8248e…aapl` — older than the upstream
  SQLite fixes of 2026-12-18/19. The fix is a path restriction, not a SQLite fix.
- **The bug**: SQLite VACUUM corrupt-schema SQL injection → R-Tree UAF. A crafted `sqlite_schema`
  row (`type='index'`, `sql='CREATE TRIGGER …'`, with a virtual-table row whose `rootpage != 0`
  and shadow rows removed) is executed by `sqlite3RunVacuum`'s `execSql`, because Apple's binary
  still only checks the first three bytes (`"CRE"`/`"INS"`, `sub_19e854714`), and the
  `sqlite3VtabRollback(db)` end-of-vacuum fix is also missing. CISA-ADP assigned **CWE-89**.
- **Trigger**: any backed-up file whose first 16 bytes are `SQLite format 3\0` (no extension
  needed) or a `-wal`/`-shm`/`-journal` sibling. `MBSQLiteFileHandle` opens it `READONLY`, runs
  `PRAGMA page_count`/`freelist_count`, then `_sqlite3_db_copy_compact` (`VACUUM "main" INTO`) or
  `sqlite3_file_control(SQLITE_REPLACE_DATABASE=0x66)` + `wal_checkpoint_v2`; iCloud also runs
  `_sqlite3_apple_archive` op 2 (copy + `VACUUM`) / op 1 (SQL dump).
- **Device (iOS 27.0 RC 24A435)**: the crafted DB crashes the device's own `libsqlite3` 3.54.0
  inside the app (self-test calling `_sqlite3_db_copy_compact` → `EXC_BAD_ACCESS` at `0x28` in
  `rtreeRollback → sqlite3_finalize → … → sqlite3VdbeFreeCursorNN`). The `BackupAgent2`/`backupd`
  crash was not captured (per-session passcode prompt / link switch); iMessage delivery was sent
  from the Mac but not observed on the device.
- **Not reached**: code execution — the fault is a fixed `0x28` address; heap grooming was not
  demonstrated (SHAPE).

## Status

Mechanism and crash oracle: proven statically and reproduced locally and on-device (in-app).
`backupd` path: reachable on paper (AppDomain containers are still SQLite-processed on 27.3.1);
device crash receipt pending the backup step.
