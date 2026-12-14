# FINDINGS - retry unmapped

Group source: `14_retry_unmapped`. One file per category; each section below is one agent report.


---

## RETRY_UNMAPPED.md

# RETRY_UNMAPPED.md — second pass on the 27.2 → 27.3 lines left unmapped

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop and
> re-verify every claim before trusting it. Authorized research on the project owner's devices and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim cites a checkable
> artifact (image, version, vmaddr, both-build instruction/pseudocode pair). Nothing here is a
> weapon; no seed or PoC is included.

**Window:** iOS 27.2 RC (24B115) → iOS 27.3 (24C65), iPhone17,5.
**Advisory:** <https://support.apple.com/en-us/150141> (iOS 27.3 security content).
**Task:** retry the CVE lines an earlier pass left UNMAPPED. The earlier pass was either
time-limited or looked at the obvious framework only. This pass checks the *carriers* named in
the retry brief plus their neighbours, and records every negative with its checked surface.

**Tooling:** `ipsw` 3.1.748 (`dyld info/extract`, `kernel kexts/extract`), `zword` 0.2.2
(`diff`, `decompile`, `instructions-at`, `find-string`, `kernel`, own `--store`).

**Grades:** **PROVEN** = both-side instruction-level receipt of the missing check and the fix;
**CONFIRMED** = the fix is receipted but the exact CVE/impact direction is inferred;
**SHAPE** = fix family/impact match only, site not pinned; **UNMAPPED** = no attributable site,
with the checked surface recorded.

---

## 0. Assets

| Item | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|
| kernelcache | `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed` | `<workdir>/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` |
| CStrings diffs | `Ping-2o/ipsw-diffs`, `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5/` | same |

Version oracle (from `ipsw dyld info --dylibs` / `ipsw kernel kexts`):

| Component | Binary | 27.2 | 27.3 |
|---|---|---|---|
| AppleJPEG | `AppleJPEG.framework/AppleJPEG` | 246.0.0.0.0 | 247.60.1.0.0 |
| AppleJPEG (kernel) | `com.apple.driver.AppleJPEGDriver` | 8.1.7 | 8.1.8 |
| AppleJPEG (hw codec) | `JPEGH1.videodecoder` | 3385.14.1.2 | 3395.8.1.1.1 |
| SMB | `SMBClientEngine` / `SMBClientProvider` / `SMBSearch` | 155 / 249 / 249 | 155 / 249 / 249 (no bump) |
| Model I/O | `ModelIO.framework/ModelIO` | 270.1.3 | 270.3.2 |
| Model I/O (USD) | `/usr/lib/usd/libusd_ms.dylib` | 24.1.32 | 24.3.3 |
| CoreMedia | `CoreMedia.framework/CoreMedia` | 3385.14.1.2 | 3395.8.1.1.1 |
| CoreMedia Playback | `MediaToolbox.framework/MediaToolbox` | 3385.14.1.2 | 3395.8.1.1.1 |
| CoreMedia IO | `CoreMediaIO.framework/CoreMediaIO` | 5634.41.3.0.1 | 5634.62.2.0.0 |
| Logging | `libsystem_trace.dylib` / `LoggingSupport` | 1966.40.15.0.2 | 1966.60.8 |
| Logging | `liblog_location.dylib` | 3186.0.22.0.0 | 3188.0.11.0.2 |

---

## 1. Method

The retry does not re-use the earlier pass's symbol-only comparison. For each target both
binaries are structurally diffed with `zword diff` (function starts and extents from each
build's own function index; matching by exact code then structure; PC-relative immediates,
relocated call targets and globals are reported as `constants`/`call_targets` changes rather
than being treated as logic). Every pair that changed anything other than pure address churn
is decompiled on both sides and read. Where a carrier is not in the dyld cache (a daemon or a
rootfs plugin), that is recorded instead of guessed.

---

## 2. Per-target results

### 2.1 AppleJPEG — CVE-2026-132424, CVE-2026-132426, CVE-2026-132427 → **UNMAPPED**

Advisory classes: integer overflow / input validation (132424), OOB read / bounds checking
(132426, Mateusz Jurczyk), buffer overflow / bounds checking (132427).

**Checked surface (all of it, not just the framework):**

1. **`AppleJPEG.framework/AppleJPEG`** (246 → 247.60.1), full structural diff:
   `635 matched, 10 changed, 6 added, 18 removed` (657 → 645 functions). The 10 changed pairs
   are:
   - `_mmap_multiscan` `0x258f29c64 → 0x25de24a90`, `_copy_imagesession`
     `0x258f2689c → 0x25de216c8`, `_aj_decode_row_init` `0x258f294fc → 0x25de24328`,
     `_decode_open` `0x258ef0b80 → 0x25ddf1c0c`, `_do_recode_plugin`
     `0x258f18a8c → 0x25de26fac`, `_recode_all` `0x258f17be0 → 0x25de26100`,
     `_applejpeg_decode_set_ra_table` `0x258f27108 → 0x25de21f34`,
     `_applejpeg_encode_image_all` `0x258ef9dac → 0x25ddfae34`:
     every pseudocode hunk is a *renamed callee* (`aj_log_error` → `_aj_log_error`, …) or a
     relocated global/immediate (e.g. `_mmap_multiscan`: 167 → 167 instructions, allocator
     call `0x20d67d9c` became `0x72afdeaa`). No added compare, no added capacity check.
   - `_applejpeg_decode_create` `0x258ef0a48 → 0x25ddf1aa0` (292 → 344 B): the only new
     refusal is `"AppleJPEG disallowed by ASR policy"` (ASRKit sandbox gate).
   - `_applejpeg_get_framework_version`: string churn.
   - The 6 added functions are `__trap` stubs (`0x25de00ef0`, `0x25de00f5c`), two
     `return 0` bodies (`0x25de022f4`, `0x25de03154`), `_applejpeg_get_api_number` and
     `_applejpeg_reduce_dump_contexts`. None contains a validation.
   - The 18 removed entries are local helpers (`_aj_write_dht`, `_aj_write_exif`,
     `_write_ifd_field`, `_aj_rotate_ip`, `_aj_istream_peek_byte`, `_arithmetic_decode_close`,
     `_aj_icol_row_*_12bit`, `_aj_extract_info_struct`, …). The 27.3 build is local-symbol
     stripped (the ipsw-diffs md shows Symbols 778 → 225 and no private symbols), so the
     structural pairing cannot separate inlining from deletion; nothing in the added/changed
     set is a new bound.
   - CStrings: `+ "AppleJPEG disallowed by ASR policy"`, `+ "CustomBuild"`,
     `+ "com.apple.applejpeg.applejpeg"`, `- "EmbeddedAppleJPEG-246"`,
     `- "Requesting retain count for a pointer that is not in the list\n"`.

2. **`AppleJPEGDriver` kext** (8.1.7 → 8.1.8), full diff: `1701 matched, 4 changed, 0 added,
   0 removed`. Three 27.2/27.3 pairs are register-allocation or relocated-constant churn; the
   only semantic delta is in `AppleJPEGDriver::assign_codec_gated` (27.3
   `0xfffffff009089140`, 27.2 `0xfffffff009053d5c`): the `x0[0x10c] < 2` path now stores
   `x1[0x11b] = v6` (27.2 fell through leaving `x1[0x11b]` stale before it is logged). That is
   a state-initialisation fix, not an integer overflow, OOB read or buffer overflow.
   `ajpeg_drv_set_image_boundary` (27.3 `0xfffffff0090807c4`, 27.2 `0xfffffff00904b394`) is
   line-for-line the same logic on both sides, including the pre-existing clamps
   (`v16 > 0x3000000 ? v16 : 0x3000000`, `v17 < 0x7ed6b400 ? v17 : 0x7ed6b400`) and the
   `v14 <= field_118` refusal.

3. **`JPEGH1.videodecoder`** (hardware JPEG codec, 3385 → 3395): full diff, `41 matched,
   41 identical, 0 changed, 0 added, 0 removed` — byte-identical code.

4. **ImageIO JPEG surface** (the AppleJPEG consumer): ImageIO full diff `22156 matched,
   1339 changed, 150 added, 124 removed`. Of the 92 JPEG-named changed pairs, every hunk read is
   address churn or the ASR-id constructor refactor (`IIO_ReaderHandler::lookupReader`,
   `_kIIOPluginAsrId`, `IIOAsrAllowsParser`); e.g. `_CGImagePluginInitJPEGAtOffset`
   `0x187a33404 → 0x187b5f930` only relocates calls, and
   `_CGImagePluginInitThumbJPEGAtOffsetWithOptions` `0x187a32c30 → 0x187b5f164` only changes
   relocated format-string addresses. The bundled libjpeg symbols (`__cg_jpeg_*`, `_jpeg_*`)
   are not in the changed set at all (zword treats them as identical modulo relocation).

**Verdict:** UNMAPPED. Three JPEG memory-safety CVEs are not attributable to any instruction-level
change in AppleJPEG.framework, AppleJPEGDriver, JPEGH1 or ImageIO's JPEG plugins. The only
AppleJPEG.framework logic change is the ASR gate; the only driver logic change is a state init.
This is a negative, not a claim that Apple did not fix the bugs: the framework lost its local
symbols and 12 functions' worth of net code, so a rewrite/inlining could hide a fix, and the
AppleJPEG hardware path also crosses `mediaserverd` (rootfs, not analysed).

---

### 2.2 SMB — CVE-2026-145387, CVE-2026-132557 → **UNMAPPED**

Advisory classes: UAF → termination or corrupt kernel memory (145387); integer overflow →
termination or read kernel memory (132557).

**Checked surface:**

- **No smbfs kext** in either kernelcache. `ipsw kernel kexts` on 27.2 and 27.3 lists only
  `com.apple.filesystems.apfs`, `lifs`, `tmpfs` as filesystem kexts; no SMB-family bundle in
  either build.
- **All three SMB dylibs in the dyld cache**, full diff:
  - `SMBClientEngine` 155 → 155: `1284 matched, 1 changed, 0 added, 0 removed`.
    `_smb2fs_smb_copyfile_stream` `0x2a7f50830 → 0x2af1b8830` (sim 998): every hunk is a
    relocated global or call target (`g_2d8097448 → g_2d80f8c30`, …); same instruction sequence.
  - `SMBClientProvider` 249 → 249: `45 matched, 45 identical, 0 changed`.
  - `SMBSearch` 249 → 249: `1410 matched, 2 changed`. `-[wspQueryIn makePrimaryCnodeRestriction]`
    and `-[wspQueryIn makeSecondaryCnodeRestriction]` are relocation churn only.
- **`smbclientd`** (the SMB daemon) is not in the dyld shared cache. Rootfs extraction was
  attempted from the 27.3 IPSW (`ipsw extract --files --pattern '.*smbclientd.*'`) and failed:
  the SystemOS DMG is AEA-encrypted and no FCS key is available in this session, and the host
  has only ~5.2 GB free. The SANDBOX profile diff for `smbclientd` exists in the local
  ipsw-diffs tree, which confirms the daemon is the relevant carrier but is a sandbox profile,
  not code.

**Verdict:** UNMAPPED. Every SMB binary reachable in these builds is semantically unchanged
(same versions, relocation-only diffs), there is no smbfs kext, and the daemon that would carry
the parser is in the encrypted rootfs outside the analysable surface.

---

### 2.3 Model I/O — CVE-2026-145430 (OOB read, Daniele Castronovo) → **CONFIRMED (fix); CVE assignment SHAPE-STRONG**

The earlier pass did not classify this line. The ModelIO structural diff (`4704 matched,
27 changed, 0 added, 4 removed`) contains a fix cluster that the earlier symbol/size census
missed because the functions are unnamed:

**Fix A — image dimension / buffer-size validation, `fn_4579`** (ModelIO 270.1.3 → 270.3.2):
27.3 `0x253ddbf5c`, 27.2 `0x24ed8de10`, similarity 656.

27.2 (`0x24ed8de94` onward) stores width/height and immediately builds a 32-bit row size:

```
0x24ed8de94  fmov  s0, w21              ; width
0x24ed8de98  mov   v0.s[1], w0          ; height
0x24ed8de9c  str   d0, [x19, #0x118]    ; no range check
...
0x24ed8ded4  ldr   w8, [x19, #0x118]
0x24ed8ded8  ldr   w9, [x19, #0x11c]
0x24ed8dedc  mul   w8, w9, w8           ; 32-bit width*height -> wraps
0x24ed8dee0  lsl   w8, w8, #2
0x24ed8dee4  sxtw  x2, w8               ; wrapped size passed to allocator
0x24ed8dee8  bl    $+0x12826d8
```

27.3 inserts, before the store:

```
0x253ddbfe4  lsr   x8, x21, #0x1f       ; width >> 31
0x253ddbfe8  cbnz  x8, <reject>
0x253ddbfec  lsr   x8, x0, #0x1f        ; height >> 31
0x253ddbff0  cbnz  x8, <reject>
0x253ddbff4  cbz   x21, <reject>        ; width == 0
0x253ddbff8  cbz   x0, <reject>         ; height == 0
0x253ddbffc  lsl   x22, x21, #2         ; 64-bit row bytes
0x253ddc000  mul   x23, x0, x22         ; 64-bit total
0x253ddc004  mov   x8, #0x1
0x253ddc008  movk  x8, #0x4, lsl #32    ; 0x400000001
0x253ddc00c  cmp   x23, x8
0x253ddc010  b.hs  <reject>
```

The reject path frees the object and jumps to the error tail. The old 32-bit multiply and
`sxtw` are exactly the undersized-allocation → OOB-read shape; the new code bounds the product
in 64 bits and rejects zero / negative / ≥ 0x400000001.

**Fix B — element-count multiply check, `fn_4515`** (27.3 `0x253dd6dc8`,
27.2 `0x24ed88ce4`, similarity 601): 27.3 computes
`if (__multiply_high_64(v1 * (v2>>3) * max(v8,1), max(v9,1)) != 0) reject;` where 27.2 used the
wrapped 32-bit product directly.

**Why 145430:** the advisory's Model I/O section has twelve lines. Eleven were mapped by the
earlier pass (USD/OpenEXR/Ptex/PLY/glTF/USDZ/blend-shape/ModelIO authored-array fixes).
CVE-2026-145430 is the only OOB-read line left, and Fix A/B are the only remaining OOB-read
shaped fixes in ModelIO itself (`libusd_ms` 24.1.32 → 24.3.3 was swept separately for its own
mapped lines). The fix is instruction-proven; the CVE number is assigned by elimination and
shape, which is not authoritative.

---

### 2.4 CoreMedia / CoreMedia Playback — CVE-2026-132418, CVE-2026-132531 → **UNMAPPED**

Advisory classes: OOB read → process memory disclosure (132418); uninitialised memory (132531).

**Checked surface:**

- **`CoreMedia.framework/CoreMedia`** 3385.14.1.2 → 3395.8.1.1.1, full diff:
  `13967 matched, 538 changed, 20 added, 13 removed` (14973 → 14993 functions). The 27.3
  changes in the non-cold, size-changed set are overwhelmingly the new Swift stdlib inlining
  wave. Example `0x18efb62d8 → 0x18f239840`: 27.3 adds
  `if (__multiply_high_64(v1, 0x18) != 0 || v2 + 0x20 < v2) __trap();` around
  `__swift_instantiateConcreteTypeFromMangledNameV2` — a Swift array-allocation overflow trap,
  not a CoreMedia parser bound. The same pattern repeats across ~30 pairs
  (`0x18f254bc8`, `0x18f25fcc0`, `0x18f239908`, `0x18f254ce0`, …). The only non-Swift
  size-changed functions are the XPC endpoint feature work
  (`_FigEndpointManagerRemoteXPC_CreateEndpoint/DestroyEndpoint/CopyProperty/GetSupportedFeatures`,
  `_HandleEndpointManagerRemoteMessage`) and `_parseCameraSystemLensIntrinsicMatrixAtom`
  (+8 B = two register spills, no new compare). Only 13 non-cold pairs changed their call set,
  all endpoint/XPC/Swift.
  CStrings diff: `SMPTE_ST_2094_50Data`, `loudnessInfo`, `prefersAudioVideoVariants`,
  `B238`, `B520`, `BidirectionalAudio`, … — feature keys, no new refusal string.
- **`CoreMediaIO`** 5634.41.3 → 5634.62.2, full diff: `1368 matched, 347 changed, 1 added`.
  All changed pairs are name-matched Swift churn (`CMIOExtensionProvider`,
  `cmio_clientIsRunningInXCTestWithSecTask`, `OUTLINED_FUNCTION_*`); no C-shaped parser bound.
- **`MediaToolbox`** (CoreMedia Playback) 3385.14.1.2 → 3395.8.1.1.1, full diff:
  `43525 matched, 5557 changed, 240 added, 162 removed`. This is the loudness /
  BufferedAirPlay / network / XPC feature wave; the new symbols are `*LoudnessInfo*`,
  `FigBufferedAirPlay*`, `FigAssetRemote*`, `frs_*`, `segPump*`. Spot-checks of the parser
  entries (`_ParseCompressedMovieDataAtom` `0x197493274 → 0x1977d1b90`, sim 879) show only
  relocated call targets and constants, no added bound. The changed set is far too large to
  attribute a CVE from shape alone, and no single security-shaped hunk stood out.

**Verdict:** UNMAPPED. The CoreMedia framework has no attributable security fix in this window
(its 538 changes are Swift-runtime/ASR/endpoint churn), CoreMediaIO is Swift churn, and
MediaToolbox's massive feature wave was not reducible to one CVE-attributable hunk. No line was
assigned by guesswork.

---

### 2.5 Logging — CVE-2026-132508 (Stefan Esser / Calif) → **UNMAPPED**

Advisory class: race condition, improved state handling; unexpected system termination or
**read kernel memory**.

**Checked surface:**

- **`libsystem_trace.dylib`** 1966.40.15.0.2 → 1966.60.8, full diff: `385 matched, 8 changed,
  0 added, 0 removed`. The eight pairs (`__os_log_impl_flatten_and_send`,
  `_os_state_request_for_self`, `____os_state_request_for_self_block_invoke`, `_os_log_type_enabled`,
  `_os_trace_info_enabled`, `_os_signpost_id_make_with_pointer`,
  `__os_log_preferences_load_base_sysprefs_file`, `-[OS__os_metric dealloc]`) differ only by
  relocated globals and call targets; no added lock, atomic, retry loop or bounds compare.
- **`LoggingSupport`** 1966.40.15.0.2 → 1966.60.8, full diff: `1821 matched, 112 changed,
  0 added, 0 removed`. The substantive changes are the uuidpath/header cache refactor:
  `_uuidpath_resolve_fd` `0x1c30c3c98 → 0x1c42cccb8` (sim 736),
  `__resolve_uuid_slow_single` `0x1c30cb8dc → 0x1c42d48fc` (sim 864),
  `_uuidpath_map_header_fd` `0x1c30be458 → 0x1c42c7458` (sim 937). 27.3 moves
  `_uuidpath_pathcache_add` into the normal path and adds a `fd == -1` branch that calls
  `uuidpath_map_header(0, …)`; the header magic/version/bounds checks
  (`v3 < 0x10 || magic != 0x66778899 || version != 2 || (count << 3) + 0x10 > v3`) are present on
  both sides. This is a log-archive path/header caching restructure, not a kernel-memory race
  fix.
- **Kernel logging path:** `com.apple.kernel` 13432.42.3.0.0 → 13432.62.1.0.0, full diff
  (`20411 matched, 2966 changed, 87 added, 20 removed`). The functions that reference the
  `oslog` strings were isolated by `find-string` (`com.apple.xnu.oslog` refs
  `0xfffffff00abf6a14/0xabf6ccc/0xabf6f9c` in 27.2 → `0xfffffff00ac36d6c/0xac37024/0xac372f4`
  in 27.3, the `OSLogDarwin.RedactedLogData` decode asserts `0xac02b98/0xac03294` →
  `0xac431f8/0xac438f4`, and `__os_log`). Pair check: `__os_log` is **identical**; the two
  TB_ASSERT decode functions changed only by source line numbers (`0x80a` → `0x825`) and
  relocated globals; the `com.apple.xnu.oslog` function changed only by relocated globals
  and the same line-number constants. `liblog_location.dylib` 3186 → 3188: `83 matched,
  3 changed`, formatter churn.
- The new kernel metadata strings (`oslog_metadata_version`,
  `site.struct os_log_metadata_entry`) describe a log-metadata format addition, not a
  state-handling fix.

**Verdict:** UNMAPPED. Every Logging binary bumped, but the race-condition/state-handling check
was not isolated with a both-side receipt. The kernel's OSLog code is semantically unchanged at
the functions that carry OSLog names; the userspace restructure is the log-archive cache path,
not kernel memory.

---

## 3. Mapping table

| CVE | Component | Candidate site(s) | Grade |
|---|---|---|---|
| CVE-2026-132424 | AppleJPEG | none: AppleJPEG.framework changes are ASR gate + symbol churn; driver only state init | **UNMAPPED** |
| CVE-2026-132426 | AppleJPEG | none (same checked surface; JPEGH1 identical) | **UNMAPPED** |
| CVE-2026-132427 | AppleJPEG | none (same checked surface) | **UNMAPPED** |
| CVE-2026-145387 | SMB | none: all SMB dylibs relocation-only, no smbfs kext, `smbclientd` outside cache | **UNMAPPED** |
| CVE-2026-132557 | SMB | none (same checked surface) | **UNMAPPED** |
| CVE-2026-145430 | Model I/O | ModelIO `fn_4579` `0x253ddbf5c` (dimension/64-bit size gate) and `fn_4515` `0x253dd6dc8` (multiply-overflow check) | **CONFIRMED** (fix); CVE assignment SHAPE-STRONG |
| CVE-2026-132418 | CoreMedia | none: 538 changed pairs are Swift/ASR/XPC churn; CoreMediaIO Swift churn | **UNMAPPED** |
| CVE-2026-132531 | CoreMedia Playback | none: MediaToolbox feature wave, no attributable hunk | **UNMAPPED** |
| CVE-2026-132508 | Logging | none: libsystem_trace relocation churn; LoggingSupport cache refactor; kernel OSLog functions unchanged | **UNMAPPED** |

## 4. What this retry adds over the earlier pass

- AppleJPEG: the framework was diffed structurally on both sides (the earlier pass could not
  name-match the stripped 27.3 build), and the driver, JPEGH1 codec and ImageIO JPEG plugins
  were checked. The single driver logic change (state init) is now named and quoted.
- SMB: the three dylibs were independently re-diffed (all relocation-only), and the smbfs-kext
  absence is verified in *both* kernelcaches. The `smbclientd` extraction attempt and its
  failure mode (AEA-encrypted SystemOS, no key, ~5.2 GB free) are recorded.
- Model I/O: CVE-2026-145430 now has a both-side instruction receipt (32-bit `mul`+`sxtw` vs
  64-bit `mul`+`cmp`+`b.hs`) in ModelIO `fn_4579`, plus a second multiply check in `fn_4515`.
- CoreMedia: CoreMediaIO and MediaToolbox were swept, not just CoreMedia; the Swift-stdlib
  explanation for the 538 CoreMedia changes is receipted.
- Logging: the kernel OSLog functions were located by string reference and pair-checked;
  `__os_log` is identical and the others differ only in line-number constants.

## 5. Reproduction (paths abbreviated)

```bash
# structural diffs (zword builds its own store; repeat the call while it says preparing)
zword diff --store S d272/AppleJPEG d273/AppleJPEG --view changed
zword diff --store S jpeg272/com.apple.driver.AppleJPEGDriver jpeg273/... --view summary
zword diff --store S d272/SMBClientEngine d273/SMBClientEngine --view pair --function <addr> --side new
zword diff --store S d272/CoreMedia d273/CoreMedia --view summary
zword diff --store S k272/com.apple.kernel k273/com.apple.kernel --view pair --function <addr> --side new
# the Model I/O receipt
zword instructions-at <ModelIO 27.3 binary id> 0x253ddbf5c --count 64 --store S
zword instructions-at <ModelIO 27.2 binary id> 0x24ed8de10 --count 64 --store S
```
