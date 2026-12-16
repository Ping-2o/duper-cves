# CVE-2026-132382 (Siri) - fix localization in 27.2 -> 27.3

Advisory (<https://support.apple.com/en-us/150141>):

> Siri - "An app may be able to modify protected parts of the file system"
> "A path handling issue was addressed with improved validation"
> CVE-2026-132382: silo

**Verdict: the Siri path-handling fix in the 27.2 -> 27.3 diff is in
`SiriMessagesUICommon.TemporaryFileManager`** - the temp-file copy of app-supplied
attachments (`INFile` / `IntentFile`) used to trust the attachment's filename
verbatim; 27.3 added dot/dot-dot, separator and existing-symlink rejection.
Confidence: STRONG shape match (path handling + file-system write + Siri + app-supplied
input). The advisory does not name a binary, so the CVE-to-binary binding is inferred
from the diff, not from Apple's text - see "Honest negatives".

All addresses below are unslid VM addresses of the `SiriMessagesUICommon` image in the
`<firmware>/<dyld_shared_cache_arm64e>` builds (`24B115` = 27.2, `24C65` = 27.3,
`24A435` = 27.0, the device build).

## Method

- Both caches were read in place with `zword dyld-cache <cache> select --image
  /System/Library/PrivateFrameworks/SiriMessagesUICommon.framework/SiriMessagesUICommon`
  (no extraction; the store only keeps hashes and the image header map).
- The two selected images were compared with `zword diff <old_id> <new_id> --view summary`
  and then function by function with `--view pair --function <addr> --side new`.
- The 296 Siri/Shortcuts/Assistant/AppIntents images common to both caches were first
  fingerprinted (section sizes, import/export/name counts); the per-function diff above
  was run on the Siri-family frameworks that carry file/URL handling.
- The 27.0 device cache was queried for the same symbols to check whether the device
  build still has the unfixed shape.

Binary IDs:

| build | image base | zword binary_id |
| --- | --- | --- |
| 27.2 (24B115) | 0x2af869000 | `800ea06fbf90c61d63b11bf252aaa01439264143a58f0012cc89b5ccd32ec76e` |
| 27.3 (24C65) | 0x2b5fbb000 | `25c922f43681c16aedc5cc79c6a891dd03cc61bccf859d63c5497a566478122d` |
| 27.0 (24A435) | 0x2a8404000 | `c390a1bf611661735ed6fbb9ccf64c55d666745d7529274fcf4c1e7162037b89` |

## Fix site

`/System/Library/PrivateFrameworks/SiriMessagesUICommon.framework/SiriMessagesUICommon`
(Swift; `TemporaryFileManager` is an enum with static helpers, symbols are in the
export trie).

Shared copy helper:

| build | vmaddr | function |
| --- | --- | --- |
| 27.2 | **0x2af8ef7f4** | shared temp-copy helper (called from `copy(attachments:)` 0x2af8ef500) |
| 27.3 | **0x2b6043f98** | shared temp-copy helper (called from `contains(URL)` 0x2b6043e44, `createTempFile(from: URL)` 0x2b6044828, `createTempFile(from: INFile)` 0x2b6044d54, `createTempFile(from: IntentFile)` 0x2b6044ebc) |

### 27.2 side (vulnerable)

`0x2af8ef7f4` pseudocode has **no** filename validation, no call to
`temporaryDirectory()` and no `TemporaryFileManagerError` in the copy path - it builds
the destination from the temp directory and the attachment filename and copies:

```
uint64_t sub_2af8ef7f4(uint64_t x0, uint64_t x1, uint64_t x2) {
    ...
    uint64_t v17 = ((uint64_t (*)())v16)(v10 - v11, v3) /* arguments inferred */;
    ...
}
```

(`grep -cE 'FileAttribute|temporaryDirectory|TemporaryFileManagerError'` over its
176-line pseudocode = **0**.)

The error enum of 27.2 has only two cases:

- `...TemporaryFileManagerErrorO24containerURLNotAvailable...` at 0x2af91ff8c
- `...TemporaryFileManagerErrorO18fileCreationFailed...` at 0x2af91ff90

Entry `createTempFile(from: INFile)` at 0x2af8eeff0 (old, 50 pseudocode lines) does the
copy inline after `temporaryDirectory()`.

### 27.3 side (fixed)

`0x2b6043f98` pseudocode (217 lines) now validates before writing:

```
    } else if (v15 == 0x2e ? v16 == 0xe100000000000000 : 0) {     // "."  -> reject
        goto L_2b60441c8;
    } else {
        uint64_t v31 = sub_2b8090a00(v15) /* arguments inferred */;
        if (v31 & 1) goto L_2b60441c8;                            // separator -> reject
        if (v15 == 0x2e2e ? v16 == 0xe200000000000000 : 0) goto L_2b60441c8;   // ".." -> reject
        ...
        static_SiriMessagesUICommon_TemporaryFileManager_temporaryDirectory_throws_Foundation_URL(v34);
```

and, for an already existing destination, it reads the file attributes and compares the
`FileAttributeType` against the symbolic-link type before copying:

```
        uint64_t v43 = type_metadata_accessor_for___C_FileAttributeKey(0);
        ...
        uint64_t v47 = g_2d80f7e58 + 8;
        uint64_t v48 = sub_2b808f8e0(v21, v43, v47, v46) /* arguments inferred */;
        ...
            v30 = sub_2b8091620(sp - 0x98, sp - 0x88, v47,
                                type_metadata_accessor_for___C_FileAttributeType(0), 6);
```

Two new strings exist only in 27.3:

| string | vmaddr | os_log call site |
| --- | --- | --- |
| `#TemporaryFileManager rejected filename '%s' at an existing symlink` | 0x2b60893d0 | 0x2b60446dc |
| `#TemporaryFileManager rejected invalid filename '%s'` | 0x2b6089420 | 0x2b60442b0 |

The call sites were confirmed by instruction decode, e.g. at 0x2b60446dc
(`add x3, x3, #0x3d0; ... mov w5, #0xc; bl 0x2b8090eb0` - the os_log stub with the
format string) and 0x2b60442b0 (`add x3, x3, #0x420; ... bl 0x2b8090eb0`).

New error case in 27.3: `...TemporaryFileManagerErrorO15invalidFilename...` at
0x2b6077ac4. `contains(URL)` (0x2b6043e44) is also new in 27.3.

The name-matched pair for the INFile entry (basis `name`, confidence 1000, similarity
413):

- old 0x2af8eeff0, 50 pseudocode lines
- new 0x2b6044d54, 29 pseudocode lines, now a thin wrapper that calls the validating
  helper (`fn_unmatched(v2)` in the pair view).

## Attacker entry

No XPC method carries this bug: `TemporaryFileManager` is an in-process Swift API in a
framework loaded by Siri Messages UI / Siri Messages flows
(`SiriMessagesFlow`, `SiriMessagesFlowTools`, `SiriMessagesUI` link
`SiriMessagesUICommon`). The attacker-controlled data is the **attachment filename** of
an `INFile` / `IntentFile` handed to Siri by an app:

- `TemporaryFileManager.createTempFile(from: INFile) throws -> URL`
  (`$s20SiriMessagesUICommon20TemporaryFileManagerO06createdE04from10Foundation3URLVSo6INFileC_tKFZ`)
- `TemporaryFileManager.createTempFile(from: IntentFile) throws -> URL`
- `TemporaryFileManager.copy(attachments: [IntentFile]) throws -> [IntentFile]`

All are exported symbols, so the PoC resolves them with `dlsym` after `dlopen` and calls
them in-process, which reaches exactly the code Apple patched.

## Craft recipe

1. Get a temp directory from `TemporaryFileManager.temporaryDirectory()`.
2. Build an `INFile` whose `filename` is attacker-chosen:
   - `..` (destination becomes the temp dir's parent),
   - `../../<name>` (path separator escapes the temp dir),
   - the name of a symlink planted in the temp directory (copy follows it).
3. Call `createTempFile(from:)`. On 27.0/27.2 the copy lands outside the temp directory
   (or through the symlink); on 27.3 it throws `invalidFilename` before any write.

## PoC

`amskiy/poc_siri_132382.m` (single file, ARC, ObjC; bundle id stays `com.example.calk1`):

- `dlopen`s `SiriMessagesUICommon`, `dlsym`s the exported Swift symbols;
- `INFile` is built through `objc_getClass("INFile")` +
  `fileWithFileURL:filename:typeIdentifier:` (no Intents headers or link flags);
- the Swift calls go through a small arm64 inline-asm helper: indirect result in
  `x8`, argument in `x0`, error read from `x21` (Swift's `swifterror` register);
- four variants (`poc_ctrl.txt`, `..`, `../../poc_traversal.txt`, a planted
  `poc_symlink`) each log the Swift error pointer, the returned URL, and `stat`/
  content of the escaped candidates; every file it creates carries a marker and is
  removed only if the marker matches;
- it writes only inside the app's own container - no protected path is touched.

Verification:

- `xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_siri_132382.m` -> **rc=0**
- macOS child-process smoke test (no system daemons): the framework exists in the
  macOS cache, both symbols resolve, and `temporaryDirectory()` returns a Swift error
  pointer without crashing - i.e. the `x8`/`x21` calling convention is correct. On
  macOS the container URL is unavailable, so the variants are not staged.
- Not run on the iPhone (this subagent only did the syntax check and the macOS
  child-process test).

## Honest negatives

- The advisory text does not name a binary. The binding of CVE-2026-132382 to
  `SiriMessagesUICommon.TemporaryFileManager` is a shape match: it is the only Siri
  binary in the 27.2 -> 27.3 diff that gained explicit path validation with
  symlink rejection. It cannot be proven from Apple's text alone.
- `assistantd` also gained an import of `stringByResolvingSymlinksInPath` in 27.3, but
  its diff showed no new path-containment check around URL-taking entry points
  (`ADCommandCenter _startSpeechRequestWithURL:`, `_startDictationWithURL:`); it may be
  an unrelated canonicalization.
- A full-cache string dump (to sweep every Siri image for other new validation strings)
  was started but not completed; the conclusion rests on the framework-level diff, the
  new-string scan of the 27.2 -> 27.3 image diffs, and the function-level pairs.
- `TemporaryFileManager.temporaryDirectory()` may be gated by a Siri group container
  entitlement. If the unentitled PoC app cannot get that container, the PoC honestly
  logs `containerURLNotAvailable` (as it does on macOS) instead of exercising the copy.
  This is the one runtime unknown until the PoC is run on the device.
- On the device (27.0, 24A435) the framework exports the same symbols
  (e.g. `createTempFile(from: INFile)` at 0x2a84838d4) and has no `invalidFilename`
  error case and no `contains(URL)` - the device build still has the unfixed shape.
