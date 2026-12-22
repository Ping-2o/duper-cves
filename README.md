# iOS Fix-Diff Maps — CVE localization from Apple's own patches (iPhone17,5)

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** This repository was produced 100% by autonomous
> AI agents (no human authoring — expect slop; re-verify before trusting anything). It exists
> solely for authorized security research and coordinated disclosure, on hardware the project
> owner owns. Every claim cites a checkable artifact (function, vmaddr, both-build disassembly
> receipt, refusal string); nothing here is a weapon. PoC artifacts are deliberately **not**
> committed.

## What this is

When Apple ships a security release, the *diff itself* is a map of admitted bugs: every check
Apple ADDED between the vulnerable and fixed build marks a bug that was LIVE in the vulnerable
build. This repository applies that principle to the iPhone17,5 build line across two windows:

- **iOS 27.0 RC -> 27.2 RC** (24A435 -> 24B115), advisory
  [149230](https://support.apple.com/en-us/149230), released 2026-10-26. Twelve parallel agent
  sweeps across three waves (file parsers, kernel/ACE hunts, XNU UAF / video codec kexts /
  kext OOB / app userspace). Each group folder's `FINDINGS.md` carries the fix-site
  localization: what the check is, where it landed (vmaddr), what the vulnerable build did
  instead (both-side disassembly), and how the missing check is tripped (craft recipe).
  **Headline score: 82 of ~161 advisory CVE lines receipted**, about 45 PROVEN/CONFIRMED at
  instruction level; WebKit-scoped and privacy/logic lines were excluded by campaign policy.
- **iOS 27.2 RC -> 27.3** (24B115 -> 24C65), advisory
  [150141](https://support.apple.com/en-us/150141), released 2026-12-14. Fourteen agent groups
  plus follow-up passes, one flat `FINDINGS_<NN>_<category>.md` per category with the original
  reports kept as `EXTRA_<NN>_*.md`. Covers ANE, kernel and Secure Exclaves, AMFI and TCC, the
  video/surface kexts, ImageIO, Model I/O, audio, sandbox/network and the remaining parsers.
  **Coverage: 86 of 137 advisory CVE lines touched**, about 67 with a located site or a shape
  match and 19 explicitly unmapped.

All of these bugs are live on any device still running a build older than the fix.
## The board

| Group                                          | CVEs covered                                                 | Result                                                       |
| ---------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------ |
| [`01_imageio/`](27_0_24A435_vs_27_2_24B115/01_imageio/)                   | CVE-2026-112633, CVE-2026-112614, CVE-2026-112634, CVE-2026-112629, CVE-2026-112561, CVE-2026-112627, CVE-2026-112632, CVE-2026-112630, CVE-2026-112571, CVE-2026-112488, CVE-2026-112625 (11) | All 11 mapped to 9 fix families. PROVEN: TIFF planar/tile scatter OOB write (no capacity compare vs destination row); libTIFF dir-entry 32-bit truncated alloc (`lsl w0,count,#k`) → heap smash; PDF rasterize width×bpp gate; JPEG markerLength warn→abort; `_APPx::writeToStream` unclamped (offset,length) → leak bytes land in the emitted JPEG; GPS-IFD rewrite bounds; DDS/BC/KTX/ASTC texture gates; APNG fcTL unchecked short read; TIFF zero-fill / ReadUserComment uninit-output trio |
| [`02_image_libarchive/`](27_0_24A435_vs_27_2_24B115/02_image_libarchive/) | CVE-2026-112522, CVE-2026-112621, CVE-2026-86971, CVE-2026-86988 (4) | 3 PROVEN: libarchive ISO9660-Joliet pathname OOB write past a 1024B heap buffer (+ CAB-LZX history bug; **the Joliet OOB was additionally fired live on the macOS 27.0 twin under lldb** — receipt in FINDINGS.md); LinkPresentation `encodeNextFrame` frame-dimension gate (Messages link-preview re-encoder); vImage Deepmap2 `w*h*6+h` unchecked alloc + indexed-colorspace table bounds. **CVE-2026-86988 honestly NOT localized**: ColorSync's ICC parse path is byte-identical between builds; the fix lives in the ImageIO/CoreGraphics ICC pipeline |
| [`03_audio/`](27_0_24A435_vs_27_2_24B115/03_audio/)                       | CVE-2026-112546, CVE-2026-113912, CVE-2026-113907, CVE-2026-86972, CVE-2026-86969 (5) | 4 localized: `ImmersiveRendererDataMarshaller::Deserialize` wire-controlled count/size with no destination bound (CoreAudio buffer overflow; craftable blobs — no seed file needed); HOA decoder `mNumHOAcoeffs` up to 121 vs a 37-entry array (OOB read; Apple's own 24B115 error string names the bound); MPEG-D DRC downmix-matrix coefficient-count gate; AVHaptic XPC ASBD/frame-count gate. **CVE-2026-86969 ("corrupt kernel memory") honestly NOT localized**: audio kexts diffed clean across builds |
| [`04_font_model3d/`](27_0_24A435_vs_27_2_24B115/04_font_model3d/)         | CVE-2026-112683, CVE-2026-86970, CVE-2026-112642, CVE-2026-112656, CVE-2026-112565, CVE-2026-112449, CVE-2026-112413, CVE-2026-112485, CVE-2026-112461, CVE-2026-112486, CVE-2026-112425, CVE-2026-112423, CVE-2026-112464, CVE-2026-86991 (14) | All 14 mapped. PROVEN: FontParser scan-scratch 32-bit mul + sign-extended pointer (OOB write) + charstring Push/Pop stack guards; CoreText GDEF caret offset-chase clamp; **Model I/O's fix carrier is libusd_ms 24.1.30→24.1.32** (64-bit checked image allocs, Ptex log2/page guards, USDA nesting cap, SdfZipFile size checks) — ModelIO.dylib itself carries no fix; SceneKit fixed-size plist type-inits shared one 4-float stack slot (vec3/vec4 literally the same address) + primitive-range sign checks |
| [`05_coremedia_112688/`](27_0_24A435_vs_27_2_24B115/05_coremedia_112688/) | CVE-2026-112688 (1) — **the advisory's only "arbitrary code execution" line** | PROVEN: Dolby Vision RP 2086 RPU ext-metadata-block parser (`hevcbridgeParseVdrDmDataPayloadExMetadataBlocks`): three OOB writes past fixed-capacity arrays in a 0x73b4 RPU struct — 27.0's count check skipped only the increment, the write ran anyway with the unchecked count. `CMGetDMVersionLevelFromRPU` stack-allocates the struct; one 28B overflow crosses into saved x22/x21/x20 with attacker-chosen 16-bit values (the ACE carrier). Reach: DOVI MP4/MOV/HLS-fMP4 parse; entry path live-validated on the macOS 27.0 twin. CVE-line mapping (vs 86992) shape-matched |
| [`06_iohidfamily_112515/`](27_0_24A435_vs_27_2_24B115/06_iohidfamily_112515/) | CVE-2026-112515 (1) | PROVEN: HID preparsed-data caps-table lookup — attacker-controlled signed int32 index into `table + idx*0x14 + 8` with only a multiply-overflow trap, no idx-vs-count check (negative index reads below the table, overshoot reads adjacent kernel heap; the leaked u32 lands in element/event data = kernel disclosure). 27.2 adds `cmp idx,count; b.ge` + NULL guard + 64-bit index math — the only bounds-check family in the entire 2815-function kext diff. Reach: kernel-side serialized "hid " descriptor container (peripheral lane; app-side reachability open) |
| [`07_usb_112479/`](27_0_24A435_vs_27_2_24B115/07_usb_112479/)             | CVE-2026-112479 (1) | PROVEN (fix), impact shape-matched: CDC-NCM 1.1 `GET_NTB_PARAMETERS` alignment fields cached unvalidated → 27.2 adds power-of-2∧≥4 gates + OUT-NTB builder `udiv` zero-guards. Trigger: a CDC-NCM 1.1 gadget answering `0xA1/0x80/wLength 0x1C` with poisoned alignment (wire offsets 22/12). Negative census: 41 USB kexts instruction-counted, only these two carry fixes |
| [`08_compression_113910/`](27_0_24A435_vs_27_2_24B115/08_compression_113910/) | CVE-2026-113910 (1) | PROVEN: kernel-side AppleFSCompressionTypeZlib (`ChunkCompression.cpp`, 182.0.0→182.40.4) — a chunk decompression under-produce left kernel page-buffer tails **unwritten = stale kernel heap handed to the reading app**; 27.2 adds the single produced-vs-expected gate. Reach: read()/mmap of a decmpfs chunked-compressed file. Userspace Compression framework / kec.Compression / libcompression = churn (honest negatives) |
| [`09_kernel_uaf/`](27_0_24A435_vs_27_2_24B115/09_kernel_uaf/) | CVE-2026-112507, 112606, 65350, 112679, 112517, 112516, 112514, 84495, 112474, 112698, 112476, 112665, 112624 (13) | **NEW fix family both prior kernel passes missed: the ipc_port request-table validation wave** (12 new 27.2 asserts; `ipr != ((void*)0)` marker 0→1). Three pre-fix defect shapes PROVEN both sides: free-path OOB write whose csel bounds result is DISCARDED (strongest shape match for 112507's "write kernel memory"), mark-path OOB read+write with no bounds (send-path), type-query unchecked read (112476). 112665/112624 NULL re-confirmed with fresh string diffs; the exclaves framebank demoted (non-app-reachable). Ready device oracle `k_ipc1_racer.c` (27.0 data-abort vs 27.2's own brk naming ipc_port.c:34/38/40/41) |
| [`10_video_codec_kexts/`](27_0_24A435_vs_27_2_24B115/10_video_codec_kexts/) | CVE-2026-112416, 112415, 112454, 112705, 112689, 112470, 112469, 112468, 112466 (9) | Per-CVE assignment over the codec gate wave. **CVE-2026-112705 CONFIRMED** (Calif.io credit + 8 on-device panic receipts; plugin bound `iNumberOfTemporalLayers >= 1` → `0 < x <= 7` string-delta). **AVD trio: fix carrier is the in-process `AVD.videodecoder` plugin, NOT the kext** — 112416 = AVC slice cap ("too many slices!"; NAL-verified seeds 32→900 slices = the cleanest single-cell A/B), 112415 = MVHEVC layer-ID validation, 112454 = histogram IOSurface pointer→random cookie. AVE: 112470/112469/112468/112466 assigned over the gate wave (112466 = the kernel-read/extcal channel). Unmapped fixes (alias check, MB/CTU clamp, PPS asserts) = candidate unlisted fixes |
| [`11_kext_oob/`](27_0_24A435_vs_27_2_24B115/11_kext_oob/) | CVE-2026-112554, 112456, 112696, 84494, 112477, 65385, 112459 (7) | 112554 PROVEN (GPT partition-name scan bound 0x48→0x24 = 72B kernel-heap OOB read; seed built). **112456: no HFS kext exists in the iPhone17,5 kernelcache — carrier is userspace `livefiles_hfs.dylib`** (B-tree swapper on-disk keyLength trust; iOS app-reach closed, macOS twin open). ANE 112696/84494 PROVEN wave in AppleH16ANEInterface (unchecked program symbolIndex → kernel tables with storeback = "write kernel memory"). **112477 PROVEN — prior null overturned** by a layout-churn-robust shape differ: uc pending-list teardown race → closing flag under lock. **65385: carrier is IOKit.framework** (IOHIDEventAppendEvent fixed-offset OR-write on short heap events). 112459 scope-NULL receipt-backed (DCP-firmware side) |
| [`12_app_userspace/`](27_0_24A435_vs_27_2_24B115/12_app_userspace/) | CVE-2026-112638, 112619, 112646, 112491, 112547, 112691, 112682 (7) | **112638 PROVEN — the "radio range" line resolved: LC3, the Bluetooth LE-Audio codec** (`ACLC3Decoder::AppendInputData` memcpy with no capacity check → (begin,end)+reject gate; entitlement-gated → system process = "system termination"). 112619 Calendar SHAPE (fix PROVEN but NOT in .ics — the event-attachment archive unzip containment in CalendarFoundation). 112646 SpringBoard SHAPE (new stash-layout-name validation on the app-reachable XPC). 112491 RealityKit SHAPE-STRONG (carrier = libusd_ms again — covers two advisory sections). 112547/112691/112682 honest NOT-LOCALIZED (replayd/SwiftUI-churn/imagent daemons outside the dyld cache) |

Per-group detail — including every vmaddr, both-side disassembly, trigger APIs, expected
crash-vs-refusal A/B behavior, and the craft recipes — is in each group's `FINDINGS.md`.

## iOS 27.3 additions (27_2_24B115_vs_27_3_24C65)

Window 2 of this repo: **iOS 27.2 RC (24B115) -> 27.3 (24C65)**, iPhone17,5, against the
[iOS 27.3 advisory 150141](https://support.apple.com/en-us/150141). Eleven agent groups, one
flat `FINDINGS_<NN>_<category>.md` per category, same evidence discipline as window 1
(both-side receipts, explicit negatives, no PoC artifacts).

| File | Category | Advisory CVE lines | Strongest result |
| --- | --- | --- | --- |
| [`FINDINGS_01_apple_neural_engine.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_01_apple_neural_engine.md) | Apple Neural Engine | CVE-2026-113923, CVE-2026-132465 | both ANE fixes proven new; 113923 shape-ranked to tile/surface + liveInParam bounds |
| [`FINDINGS_02_kernel_and_exclaves.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_02_kernel_and_exclaves.md) | Kernel, Secure Exclaves | Kernel: CVE-2026-113926, CVE-2026-132409, CVE-2026-132416, CVE-2026-132439, CVE-2026-132460, CVE-2026-132463, CVE-2026-132534, CVE-2026-132537, CVE-2026-145403; Secure Exclaves: CVE-2026-145396, CVE-2026-145402, CVE-2026-145421 | SPTM phys->kv reason enforcement CONFIRMED; PAC bypass (113926) UNMAPPED |
| [`FINDINGS_03_surface_and_video_codecs.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_03_surface_and_video_codecs.md) | AVEVideoEncoder, AppleAVD, IOSurfaceAccelerator | AVEVideoEncoder: CVE-2026-132485, CVE-2026-132490, CVE-2026-145426; AppleAVD: CVE-2026-145441; IOSurfaceAccelerator: CVE-2026-132377, CVE-2026-145423 | AVE DPB/MCTF overflow CONFIRMED (132485); AVD bounds site CONFIRMED |
| [`FINDINGS_04_amfi_and_sandbox.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_04_amfi_and_sandbox.md) | AMFI, TCC | AMFI: CVE-2026-132369; TCC: CVE-2026-132413 | AMFI launch-type gate PROVEN and CVE CONFIRMED; TCC cache-key/generation family CONFIRMED |
| [`FINDINGS_05_misc_kernel_adjacent.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_05_misc_kernel_adjacent.md) | Pro Res, CoreAccessories, IOHIDFamily, IOThunderbolt, SMB, Logging | Pro Res: CVE-2026-132434; CoreAccessories: CVE-2026-132467; IOHIDFamily: CVE-2026-113927; IOThunderboltFamily: CVE-2026-132555; SMB: CVE-2026-132557, CVE-2026-145387; Logging: CVE-2026-132508 | Pro Res slice-extent fix PROVEN (132434) |
| [`FINDINGS_06_iosurface_accelerator.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_06_iosurface_accelerator.md) | IOSurfaceAccelerator | CVE-2026-132377, CVE-2026-145423 | inverted tiled-write extent check PROVEN in AppleM2ScalerCSCDriver; CVE split UNMAPPED |
| [`FINDINGS_07_image_stack.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_07_image_stack.md) | ImageIO, AppleJPEG | ImageIO: CVE-2026-113882, CVE-2026-132442, CVE-2026-132530, CVE-2026-132546; AppleJPEG: CVE-2026-132424, CVE-2026-132426, CVE-2026-132427 | ImageIO 113882 PROVEN (composite-times bounds, twiddled-data overflow) |
| [`FINDINGS_08_model_io.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_08_model_io.md) | Model I/O | CVE-2026-113893, CVE-2026-113959, CVE-2026-113999, CVE-2026-132313, CVE-2026-132314, CVE-2026-132323, CVE-2026-132330, CVE-2026-132436, CVE-2026-132551, CVE-2026-132552, CVE-2026-132553, CVE-2026-145430 | glTF accessor overflow (132313) and authored-array index (132314) PROVEN; Ptex overflow under 132436 |
| [`FINDINGS_09_sandbox_and_network.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_09_sandbox_and_network.md) | FaceTime, Wi-Fi, Bluetooth, mDNSResponder | FaceTime: CVE-2026-132466, CVE-2026-132510; Wi-Fi: CVE-2026-132526; Bluetooth: CVE-2026-113925; mDNSResponder: CVE-2026-113931 | all four CONFIRMED; FaceTime sandbox-escape fix site PROVEN |
| [`FINDINGS_10_media_and_graphics.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_10_media_and_graphics.md) | Compression, ColorSync, CoreGraphics, Compute Graph, CoreMedia, CoreAudio | Compression: CVE-2026-112411, CVE-2026-132470; ColorSync: CVE-2026-132459; CoreGraphics: CVE-2026-114001, CVE-2026-145398; Compute Graph: CVE-2026-132483; CoreMedia: CVE-2026-132418, CVE-2026-145400; CoreMedia Playback: CVE-2026-132531; CoreAudio: CVE-2026-113920, CVE-2026-132423, CVE-2026-132438 | Compression 132470 PROVEN; ColorSync 132459 PROVEN |
| [`FINDINGS_11_remaining_parsers.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_11_remaining_parsers.md) | SceneKit, RealityKit, CoreUI, BOM | SceneKit: CVE-2026-113973, CVE-2026-113975, CVE-2026-113977, CVE-2026-132386; RealityKit: CVE-2026-113962, CVE-2026-132305; CoreUI: CVE-2026-132400, CVE-2026-132401, CVE-2026-132403, CVE-2026-132511; BOM: CVE-2026-132524, CVE-2026-132549 | SceneKit mesh-element overflow PROVEN; CoreUI CSI bounds CONFIRMED; BOM storage bound PROVEN |
| [`FINDINGS_12_audio.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_12_audio.md) | Audio, CoreAudio | Audio: CVE-2026-132349, CVE-2026-132350, CVE-2026-145427; CoreAudio: CVE-2026-113920, CVE-2026-132423 | AudioQueue enqueue capacity gate CONFIRMED (132350); shared-memory partition bounds CONFIRMED (132423) |
| [`FINDINGS_13_tails.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_13_tails.md) | Always-On Processor, APFS, CoreIO, WebRTC, libxslt | AOP: CVE-2026-132547, CVE-2026-145399; APFS: CVE-2026-113928; CoreIO: CVE-2026-132539; WebRTC: CVE-2026-132513; libxslt: CVE-2026-125350 | APFS index underflow, USB descriptor length, H264 id bounds and xslt cache re-read all CONFIRMED; AOP UNMAPPED (encrypted firmware only) |
| [`FINDINGS_14_retry_unmapped.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_14_retry_unmapped.md) | Model I/O retry + honest negatives | CVE-2026-145430 CONFIRMED; retried unmapped: CVE-2026-132424, CVE-2026-132426, CVE-2026-132427, CVE-2026-132557, CVE-2026-145387, CVE-2026-132418, CVE-2026-132531, CVE-2026-132508 | ModelIO 32-bit size calc -> 64-bit checked bounds (145430) |
| [`FINDINGS_15_ane_userspace.md`](27_2_24B115_vs_27_3_24C65/FINDINGS_15_ane_userspace.md) | ANEServices, AppleNeuralEngine, ANECompiler, ParavirtualizedANE | CVE-2026-113923, CVE-2026-132465 | Zin deserializer arithmetic checked in userspace AND kext (U1, best 113923 candidate); ANEVirtualClient dataLength vs IOSurface alloc size (U2); plane id range (U3) |

The advisory lists 137 unique CVE lines. The groups above touch about 86 of them, roughly 67
with a located site or a shape match and 19 explicitly unmapped; WebKit and privacy/logic
components were left out of scope. CVE attribution from binary shape is not authoritative:
Apple does not publish which function belongs to which CVE line, so every assignment carries
its grade and its falsifier in the report.

### Original agent reports

Each category keeps its original reports next to the consolidated file:

- **01**: [ANE_FINAL_VERDICT](27_2_24B115_vs_27_3_24C65/EXTRA_01_ANE_FINAL_VERDICT.md), [ANE_FIRMWARE](27_2_24B115_vs_27_3_24C65/EXTRA_01_ANE_FIRMWARE.md), [ANE_FIRMWARE_COMMANDS](27_2_24B115_vs_27_3_24C65/EXTRA_01_ANE_FIRMWARE_COMMANDS.md), [ANE_MAC_FEASIBILITY](27_2_24B115_vs_27_3_24C65/EXTRA_01_ANE_MAC_FEASIBILITY.md), [ANE_TRIGGER_PATH](27_2_24B115_vs_27_3_24C65/EXTRA_01_ANE_TRIGGER_PATH.md), [CVE_RESOLUTION](27_2_24B115_vs_27_3_24C65/EXTRA_01_CVE_RESOLUTION.md), [DART_ADJACENCY](27_2_24B115_vs_27_3_24C65/EXTRA_01_DART_ADJACENCY.md), [GROUP_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_01_GROUP_FINDINGS.md), [H11_H16_STATIC](27_2_24B115_vs_27_3_24C65/EXTRA_01_H11_H16_STATIC.md), [LIVEINPARAM_FAMILY](27_2_24B115_vs_27_3_24C65/EXTRA_01_LIVEINPARAM_FAMILY.md), [PLANE_ID_FAMILY](27_2_24B115_vs_27_3_24C65/EXTRA_01_PLANE_ID_FAMILY.md), [TILE_FAMILY_PROOF](27_2_24B115_vs_27_3_24C65/EXTRA_01_TILE_FAMILY_PROOF.md)
- **02**: [EXCLAVES_DEEP](27_2_24B115_vs_27_3_24C65/EXTRA_02_EXCLAVES_DEEP.md), [GROUP_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_02_GROUP_FINDINGS.md), [KERNEL_UAF_CLUSTER](27_2_24B115_vs_27_3_24C65/EXTRA_02_KERNEL_UAF_CLUSTER.md), [PAC_BYPASS_113926](27_2_24B115_vs_27_3_24C65/EXTRA_02_PAC_BYPASS_113926.md), [RACK_IPSEC_PATH](27_2_24B115_vs_27_3_24C65/EXTRA_02_RACK_IPSEC_PATH.md), [UPL_UAF_PATH](27_2_24B115_vs_27_3_24C65/EXTRA_02_UPL_UAF_PATH.md), [VNODE_UAF_PATH](27_2_24B115_vs_27_3_24C65/EXTRA_02_VNODE_UAF_PATH.md)
- **03**: [GROUP_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_03_GROUP_FINDINGS.md), [M2S_VALIDATOR_CONDITIONS](27_2_24B115_vs_27_3_24C65/EXTRA_03_M2S_VALIDATOR_CONDITIONS.md)
- **04**: [AMFI_132369](27_2_24B115_vs_27_3_24C65/EXTRA_04_AMFI_132369.md), [AMFI_132369_FULL](27_2_24B115_vs_27_3_24C65/EXTRA_04_AMFI_132369_FULL.md), [AMFI_132369_MAC_VERIFY](27_2_24B115_vs_27_3_24C65/EXTRA_04_AMFI_132369_MAC_VERIFY.md), [AMFI_132369_REACH](27_2_24B115_vs_27_3_24C65/EXTRA_04_AMFI_132369_REACH.md), [TCC_132413](27_2_24B115_vs_27_3_24C65/EXTRA_04_TCC_132413.md)
- **05**: [MISC_KERNEL](27_2_24B115_vs_27_3_24C65/EXTRA_05_MISC_KERNEL.md)
- **06**: [IOSURFACE_ACCEL](27_2_24B115_vs_27_3_24C65/EXTRA_06_IOSURFACE_ACCEL.md)
- **07**: [IMAGE_STACK](27_2_24B115_vs_27_3_24C65/EXTRA_07_IMAGE_STACK.md)
- **08**: [MODEL_IO](27_2_24B115_vs_27_3_24C65/EXTRA_08_MODEL_IO.md)
- **09**: [SANDBOX_NETWORK](27_2_24B115_vs_27_3_24C65/EXTRA_09_SANDBOX_NETWORK.md)
- **10**: [MEDIA_GRAPHICS](27_2_24B115_vs_27_3_24C65/EXTRA_10_MEDIA_GRAPHICS.md)
- **11**: [REMAINING_PARSERS](27_2_24B115_vs_27_3_24C65/EXTRA_11_REMAINING_PARSERS.md)
- **12**: [AUDIO](27_2_24B115_vs_27_3_24C65/EXTRA_12_AUDIO.md)
- **13**: [MISC_TAILS](27_2_24B115_vs_27_3_24C65/EXTRA_13_MISC_TAILS.md)
- **14**: [RETRY_UNMAPPED](27_2_24B115_vs_27_3_24C65/EXTRA_14_RETRY_UNMAPPED.md)
- **15**: [ANE_PROGRAM_CONTEXT](27_2_24B115_vs_27_3_24C65/EXTRA_15_ANE_PROGRAM_CONTEXT.md), [ANE_USERSPACE](27_2_24B115_vs_27_3_24C65/EXTRA_15_ANE_USERSPACE.md), [ANE_USERSPACE_HEADERS](27_2_24B115_vs_27_3_24C65/EXTRA_15_ANE_USERSPACE_HEADERS.md), [ANE_USERSPACE_TRACE](27_2_24B115_vs_27_3_24C65/EXTRA_15_ANE_USERSPACE_TRACE.md), [U1_EMULATION](27_2_24B115_vs_27_3_24C65/EXTRA_15_U1_EMULATION.md), [ZIN_ALL_OPS](27_2_24B115_vs_27_3_24C65/EXTRA_15_ZIN_ALL_OPS.md)
- **16**: [ANE_KERNEL_CALL](27_2_24B115_vs_27_3_24C65/EXTRA_16_ANE_KERNEL_CALL.md), [GAP_COREML_ESPRESSO](27_2_24B115_vs_27_3_24C65/EXTRA_16_GAP_COREML_ESPRESSO.md), [GAP_DYLIBS](27_2_24B115_vs_27_3_24C65/EXTRA_16_GAP_DYLIBS.md), [GAP_FIRMWARE](27_2_24B115_vs_27_3_24C65/EXTRA_16_GAP_FIRMWARE.md), [GAP_KEXTS](27_2_24B115_vs_27_3_24C65/EXTRA_16_GAP_KEXTS.md), [GAP_MISC](27_2_24B115_vs_27_3_24C65/EXTRA_16_GAP_MISC.md), [H11_NAME_MAP](27_2_24B115_vs_27_3_24C65/EXTRA_16_H11_NAME_MAP.md)
- **17**: [K1_G1_HEAP_WRITE](27_2_24B115_vs_27_3_24C65/EXTRA_17_K1_G1_HEAP_WRITE.md), [K2_U1_CONSUMER](27_2_24B115_vs_27_3_24C65/EXTRA_17_K2_U1_CONSUMER.md), [K3_FIXED_COPY_SWEEP](27_2_24B115_vs_27_3_24C65/EXTRA_17_K3_FIXED_COPY_SWEEP.md), [K4_COMMAND_RING](27_2_24B115_vs_27_3_24C65/EXTRA_17_K4_COMMAND_RING.md)
- **18**: [FIRMWARE_EMULATION](27_2_24B115_vs_27_3_24C65/EXTRA_18_FIRMWARE_EMULATION.md), [FIRMWARE_SEMANTIC_DIFF](27_2_24B115_vs_27_3_24C65/EXTRA_18_FIRMWARE_SEMANTIC_DIFF.md), [H11_DEEP_UNCLASSIFIED](27_2_24B115_vs_27_3_24C65/EXTRA_18_H11_DEEP_UNCLASSIFIED.md), [NEW_FUNCTIONS_TRIAGE](27_2_24B115_vs_27_3_24C65/EXTRA_18_NEW_FUNCTIONS_TRIAGE.md), [USERSPACE_BEYOND_ZIN](27_2_24B115_vs_27_3_24C65/EXTRA_18_USERSPACE_BEYOND_ZIN.md), [WINDOW_27_2_1](27_2_24B115_vs_27_3_24C65/EXTRA_18_WINDOW_27_2_1.md)
- **19**: [N1_ALL_SITES](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_ALL_SITES.md), [N1_CANARY](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_CANARY.md), [N1_DEADCODE](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_DEADCODE.md), [N1_FILL_LOOP](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_FILL_LOOP.md), [N1_HOST_SEL11](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_HOST_SEL11.md), [N1_MILTEXT](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_MILTEXT.md), [N1_OBJECT_POINTERS](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_OBJECT_POINTERS.md), [N1_REACH](27_2_24B115_vs_27_3_24C65/EXTRA_19_N1_REACH.md)
- **20**: [01_siri_132382_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_20_01_siri_132382_FINDINGS.md), [02_tcc_132413_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_20_02_tcc_132413_FINDINGS.md), [03_facetime_132466_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_20_03_facetime_132466_FINDINGS.md), [04_amfi_132369_FINDINGS](27_2_24B115_vs_27_3_24C65/EXTRA_20_04_amfi_132369_FINDINGS.md)
- **21**: [STATS_BUFFER_WRITE](27_2_24B115_vs_27_3_24C65/EXTRA_21_STATS_BUFFER_WRITE.md)
- **22**: [R1_STATS_LEAK](27_2_24B115_vs_27_3_24C65/EXTRA_22_R1_STATS_LEAK.md), [R2_ANE_OOB_READ](27_2_24B115_vs_27_3_24C65/EXTRA_22_R2_ANE_OOB_READ.md), [R3_ADVISORY_LEAKS](27_2_24B115_vs_27_3_24C65/EXTRA_22_R3_ADVISORY_LEAKS.md)
## What is deliberately NOT in this repo

This repo ships **analysis only**: this README and the group `FINDINGS` documents.
The underlying research tree additionally contains — and does NOT publish:

- **PoC artifacts (`seeds/` in each group).** The actual crafted crash-trigger files. The
  craft recipes to regenerate each one live in `FINDINGS.md` — nothing committed is a
  ready-to-fire exploit input.
- **Raw disassembly receipt files and `receipts/` folders** — both-build instruction dumps
  derived from Apple's binaries (the decisive excerpts are quoted inline in `FINDINGS.md`).
- **Tooling scripts, symbol dumps, compiled test oracles, and on-device probe-row specs
  (`HARNESS_ROW.md`)** — research-internal.
- **Apple firmware binaries (`extracted/`)** — too large and not ours to redistribute.

## Repo layout

```
README.md                        this file
27_0_24A435_vs_27_2_24B115/            window 1: iPhone17,5, 27.0 RC -> 27.2 RC (advisory 149230)
  01_imageio/FINDINGS.md              11 CVE lines — ImageIO fix families + craft recipes + census
  02_image_libarchive/FINDINGS.md     112522 / 112621 / 86971 PROVEN, 86988 honest negative
  03_audio/FINDINGS.md                5 CVE lines — audio stack + the honest 86969 negative
  04_font_model3d/FINDINGS.md        14 CVE lines — fonts, CoreText, libusd_ms, SceneKit
  05_coremedia_112688/FINDINGS.md     the "arbitrary code execution" line — Dolby Vision RPU parser
  06_iohidfamily_112515/FINDINGS.md  kernel OOB read — HID caps-table index
  07_usb_112479/FINDINGS.md           CDC-NCM NTB parameter validation wave
  08_compression_113910/FINDINGS.md   kernel disclosure — decmpfs under-produce (ChunkCompression.cpp)
  09_kernel_uaf/FINDINGS.md           XNU UAF/race cluster — the ipc request-table wave + racer oracle
  10_video_codec_kexts/FINDINGS.md    per-CVE assignment: AVD plugin + AVE gate wave (112705 CONFIRMED)
  11_kext_oob/FINDINGS.md             GPT scan / livefiles_hfs / ANE / IOSurface / IOKit carriers
  12_app_userspace/FINDINGS.md        LC3 (LE-Audio), Calendar attachments, SpringBoard stash, RealityKit
27_2_24B115_vs_27_3_24C65/             window 2: iPhone17,5, 27.2 RC -> 27.3 (advisory 150141)
  FINDINGS_01_apple_neural_engine.md    ANE - two OOB-write CVE lines, tile/surface + liveInParam families
  FINDINGS_02_kernel_and_exclaves.md    Kernel + Secure Exclaves - SPTM phys->kv family CONFIRMED, PAC bypass UNMAPPED
  FINDINGS_03_surface_and_video_codecs.md  AVEVideoEncoder / AppleAVD / IOSurfaceAccelerator
  FINDINGS_04_amfi_and_sandbox.md       AMFI launch-type gate PROVEN, TCC cache-key family CONFIRMED
  FINDINGS_05_misc_kernel_adjacent.md   Pro Res (PROVEN), CoreAccessories, IOHID, Thunderbolt, SMB, Logging
  FINDINGS_06_iosurface_accelerator.md  AppleM2ScalerCSCDriver - inverted tiled-write extent check PROVEN
  FINDINGS_07_image_stack.md            ImageIO + AppleJPEG
  FINDINGS_08_model_io.md               Model I/O - glTF / authored-array / Ptex
  FINDINGS_09_sandbox_and_network.md    FaceTime sandbox escape, Wi-Fi, Bluetooth, mDNS - all four CONFIRMED
  FINDINGS_10_media_and_graphics.md     Compression, ColorSync, CoreGraphics, Compute Graph, CoreMedia, CoreAudio
  FINDINGS_11_remaining_parsers.md      SceneKit, RealityKit, CoreUI, BOM
```

## Swarm analysis additions (December 2026)

`SWARM_ANALYSIS/` adds a later agent-swarm pass over the same iPhone17,5 line (27.0 RC / 27.2 RC / 27.3), archived from the working tree with paths, team IDs and UUIDs redacted. It covers the M2Scaler compressed-plane path, AppleAVE2 CBP0, SPTM UAT/GMMU, Logging, SMB, IOSurfaceAccelerator, and cross-checks against advisory [150141](https://support.apple.com/en-us/150141), plus native macOS probes and remote `ipsw` extraction notes.

**Everything in this folder is proven at the grade stated in each file.** The grades are deliberately not uniform (PROVEN / CONFIRMED / SHAPE / REFUTED) and every file keeps its own table and receipts.

**There is no entry.** No app-reachable entry point to a kernel-memory primitive was established anywhere in it:

- **M2Scaler / IOSurfaceAccelerator** - an app-controlled ordinary plane pitch is accepted while the allocation is not recomputed, the scaler programs that pitch and walks tile rows at `base + k*pitch`, and a controlled-content OOB write AND a verbatim OOB read across the DART guard into neighbouring surface mappings were proven on device. But mapper 0 carries only surface DMA mappings: no kernel memory is reachable.
- **AppleAVE2 CBP0** - the overflow geometry is fully proven (32-bit `count*size`, 8-byte linear read-modify-write, source OOB at `P>=0x123`, accumulator overflow at `P>=0x481`), but the `size` half of the pair is never written by any app-reachable input, and the UCInfo surface cannot be reached cross-process.
- **SPTM UAT/GMMU** - the race window is app-reachable (IOGPU/Metal, no entitlement), but stale-translation survival after a completed invalidation was NOT observed on device; the evidence leans to deferred teardown.
- **Logging / SMB** - the 27.3 fixes do not map to the kernel logging core or to the iOS SMB stack.
- **The one device-proven kernel bug** is the AppleAVE2 temporal-layer count panic (the CVE-2026-112705 family, also reproduced by an independent public PoC).

Advisory entries that match this work: IOSurfaceAccelerator OOB write (CVE-2026-132377 / CVE-2026-145423) and AVEVideoEncoder OOB writes (CVE-2026-132490 / CVE-2026-145426).

## MobileBackup — CVE-2026-145459 (iOS 27.3.1, advisory 150281)

`27_3_1_24C101_mobilebackup_145459/` covers the in-the-wild MobileBackup bug fixed in iOS 27.3.1
("Processing a maliciously crafted SQLite database may lead to arbitrary code execution"):

- 27.3 → 27.3.1 changes only `backupd`/`BackupAgent2`: a 5-path Messages-folder denylist
  (`Library/MessagesMetaData`, `Library/SMS/{Attachments,Parts,StickerCache,Recents}`), leaving
  app containers (`AppDomain-*`) SQLite-processed;
- the SQLite library is unchanged (3.54.0, byte-identical, lacks the upstream 2026-12-18/19
  VACUUM fixes): corrupt-schema SQL injection → R-Tree UAF in `sqlite3RunVacuum`'s `execSql`;
- a crafted SQLite database crashes the device's own `libsqlite3` in an in-app self-test
  (`EXC_BAD_ACCESS` at `0x28` in `rtreeRollback → sqlite3_finalize`); `backupd` reachability and
  ACE are not yet demonstrated.

## Method (so you can verify any claim)

1. Obtain the iPhone17,5 builds you want to diff: iOS 27.0 RC (24A435), 27.2 RC (24B115) and
   27.3 (24C65) for the two windows in this repository.
2. The vulnerable-side dylibs/kexts are in each device's dyld shared cache; both are
   extractable with [ipsw](https://github.com/blacktop/ipsw):
   ```
   ipsw dyld info  <dsc> --dylibs | grep -i <component>     # locate + version oracle
   ipsw dyld extract <dsc> <FULL install path> -o out/       # extract per build
   ipsw macho disass <dylib> --vaddr <vm> --count N          # targeted disassembly
   ```
3. For any fix site claimed in a FINDINGS.md: disassemble both builds at the given vmaddr
   (vulnerable = the unchecked op sequence, fixed = the added gate + refusal string), or
   simply string-grep the fixed dylib for the named refusal message (present in 24B115,
   absent in 24A435 — every headline receipt in this repo was spot-checked that way).
4. Tripping the missing check on a vulnerable device produces the crash; the fixed build
   refuses with the new error string. That pair — not a crash alone — is a proven live bug.

## Ethics

- Research targets: the project owner's devices and Apple's publicly-shipped firmware.
- Purpose: coordinated disclosure. Findings go to Apple Product Security before anything else.
- PoCs are crash-oracles only — inputs that trip a missing bounds check and crash the parser;
  never weaponization.

## Attribution context

The CVEs covered here are credited by Apple to their original researchers (advisory 149230
lists every credit — among them Mateusz Jurczyk of Google Project Zero, Nik Tsytsarkin,
Hcamael, Ivan Fratric, and others). This repo claims no CVE credit; its contribution is the
on-record fix-site localization, the verification methodology, the craft recipes, and the
unfixed-sibling census.
