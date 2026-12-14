# FINDINGS - audio

Group source: `12_audio`. One file per category; each section below is one agent report.


---

## AUDIO.md

# Audio / CoreAudio fix-diff localization — iOS 27.2 RC (24B115) → 27.3 (24C65), iPhone17,5

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent (expect slop).
> For authorized security research and coordinated disclosure only, on hardware the project
> owner owns. Every claim below cites a checkable artifact (function, vmaddr, both-side
> pseudocode/disassembly). CVE-line assignment from binary shape is **not authoritative**:
> Apple does not publish which function belongs to which CVE line. Each assignment carries its
> grade and its falsifier. No PoC artifacts are included.

Advisory: [Apple security content of iOS 27.3](https://support.apple.com/en-us/150141) (150141).

## Builds and components

| | vulnerable | fixed |
|---|---|---|
| OS | iOS 27.2 RC (24B115) | iOS 27.3 (24C65) |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` |
| AudioToolboxCore | 1638.215.0.0.0 | 1638.308.1.0.0 |
| AudioCodecs | 818.205.0.0.0 | 818.302.0.0.0 |
| AudioToolbox | 1638.215.0.0.0 | 1638.308.1.0.0 |
| CoreAudio | 482.208.0.0.0 | 482.303.0.0.0 |
| AVFAudio | 794.210.0.0.0 | 794.305.1.0.0 |

Extracted with `ipsw dyld extract <dsc> <path> -o <dir>`; analysis with `zword 0.2.2`
(`find-string`, `find-function`, `decompile`) and `ipsw macho disass`.

## Method

1. String diff per binary (`strings -a -n 8 | sort -u` both sides) → new refusal/log strings.
2. `zword find-string <fixed> <text>` gives the referencing function; `zword find-function
   <vulnerable> <mangled>` gives the 27.2 twin (same symbol, different vmaddr).
3. `zword decompile` both sides, and `ipsw macho disass` at the check site, to show the new
   comparison and what 27.2 did instead.
4. Grade: **PROVEN** (check tripped on device / A-B receipt), **CONFIRMED** (fix localized
   instruction-level both sides, CVE line shape-matched), **SHAPE** (changed function + new
   guard, site not pinned to the CVE), **UNMAPPED** (searched, nothing attributable).

## CVE → candidate table

| CVE | Advisory line | Candidate fix site | Grade |
|---|---|---|---|
| CVE-2026-132350 | Audio, OOB read, bounds checking; app may disclose process memory (Meta Red Team X) | `AudioQueueXPC_Server::EnqueueBuffer` — new `mAudioDataByteSize` vs `mAudioDataBytesCapacity` gate | **CONFIRMED** |
| CVE-2026-132349 | Audio, OOB read, bounds checking; crafted audio file may disclose restricted memory (Hcamael/章鱼哥@aipy, r3pwnx, ret2happy) | APAC `metadata_bsfmt::RendererData::Deserialize` + `MetadataConfig::Deserialize` duplicate-id validation | **SHAPE** |
| CVE-2026-145427 | Audio, OOB write, bounds checking; crafted audio file → memory corruption (Ashish Kunwar, ret2happy, Meta Red Team X) | no distinct site isolated (shares the APAC validation family) | **UNMAPPED** |
| CVE-2026-113920 | CoreAudio, memory handling issue (Surej Sekhar) | `ACRendererSharedMemory::partitionMemory` header validation; `AudioConverterRenderServer::serverThread` layout rejection | **SHAPE** |
| CVE-2026-132423 | CoreAudio, integer overflow, input validation (Meta Red Team X) | `ACRendererSharedMemory::partitionMemory` overflow-checked size math; `AudioConverterRenderServer::converterCallback` shared-buffer range checks | **CONFIRMED** |

---

## 1. CVE-2026-132350 — AudioQueue enqueue capacity gate : CONFIRMED

New string (AudioToolbox 27.3 only):

```
%25s:%-5d %.*s@%p %s: AudioQueueEnqueueBuffer: buffer %d mAudioDataByteSize 0x%x exceeds capacity 0x%x
```

Function: `AudioQueueXPC_Server::EnqueueBuffer(...)` (the XPC server side of AudioQueue).

- 27.2 vmaddr `0x1b2486268`
- 27.3 vmaddr `0x1b2c8a77c` (string site `0x1b2c8ad04`)

**27.3 (fixed)** at `0x1b2c8ac48`:

```
ldr  w26, [x22, #0x10]      ; buffer->mAudioDataByteSize
cbz  w26, loc_1b2c8adf0
ldr  w25, [x22]             ; buffer->mAudioDataBytesCapacity
cmp  w26, w25
b.ls loc_1b2c8adfc          ; size <= capacity -> proceed
mov  w24, #0xfb81          ; else OSStatus 0xfffefb81
movk w24, #0xfffe, lsl #16  ; + the "exceeds capacity" log
```

**27.2 (vulnerable)** at `0x1b248672c`: the identical load of `mAudioDataByteSize` is
followed only by the zero test; there is **no compare against the buffer capacity** before the
value is used:

```
ldr  w8, [x22, #0x10]
cbz  w8, loc_1b24869f4
...                        ; proceeds straight into the enqueue path
```

An enqueue request carrying `mAudioDataByteSize > mAudioDataBytesCapacity` is thus consumed
unvalidated in 27.2. The app-facing XPC call is `AudioQueueEnqueueBuffer`; the server then
reads/copies that many bytes from the client region. Shape = OOB read of server-side memory
("may disclose process memory", matching 132350) and potentially OOB write
(it also matches 145427's "memory corruption" shape — see §3 ambiguity note).

Falsifier: an on-device A/B (27.2 accepts a crafted enqueue, 27.3 refuses with
`exceeds capacity`) would raise this to PROVEN.

## 2. CVE-2026-132349 — APAC metadata duplicate-id validation : SHAPE

New strings (AudioCodecs 27.3 only):

```
%25s:%-5d  duplicate global parameter id in GlobalConfig
%25s:%-5d  duplicate parameter id in RendererData
%25s:%-5d  ParametricRadiationPattern -- data precision not implemented (only 8/16-bit precision)
%25s:%-5d  ParametricRadiationPattern -- only 8/16-bit precision supported
```

These are APAC (Apple Positional Audio Codec) metadata-format parsers, i.e. **crafted audio
file** input.

### 2a. `metadata_bsfmt::RendererData::Deserialize`

- 27.2 `0x1bd2bb74c`
- 27.3 `0x1bde7c67c` (string site `0x1bde7feb4`)

**27.2 (vulnerable)** stores the attacker's parameter id into the id array, then dispatches
through a jump table with only a clamp on the table index:

```
*(uint16_t*)(v8 + v6 * 2) = v11;
...
if ((v11 & 0xffff) <= 0x18) {
    v20 = v11 & 0xffff;
    __jump_indirect(g_1bd181fec[v20 <= 0x18 ? v20 : 0] + 0x1bd2bb8cc);
}
```

**27.3 (fixed)** builds a 25-bit "seen" mask and rejects a repeated id before dispatch:

```
v15[v16] = v21 & 0xffff;
if ((v21 & 0xffff) < 0x19) {
    uint64_t v105 = __shift_left64(1, (v21 & 0x1f) & 0x3f);
    if ((v105 & v18) != 0) {            // id already seen
        ... "duplicate parameter id in RendererData"
        return 0xffffffff;
    }
    v18 = v105 | v18;
}
```

### 2b. `MetadataConfig::Deserialize`

- 27.2 `0x1bd147060`
- 27.3 `0x1bdd07f30` (string site `0x1bdd0a430`)

27.2 (no bitmask in the parameter loop): the id is written `*(uint16_t*)((v18+0x3a)+v55*2)=v56`
and dispatched; 27.3 adds `if (__shift_right64(v58, v79 & 0x3f) & 1) { ...duplicate...; return
0xffffffff; }` plus a `bitset test argument out of range` throw when the stored id is ≥ 0x10.

**Why SHAPE, not CONFIRMED:** the check is a semantic validation (duplicate ids) rather than a
classic length-vs-capacity bound; the fixed-capacity array write at `v15+v16` is still guarded
only by a libc++ hardening assert on *both* builds (`if (v16 > 0x7f)`, with the write after the
assert call). It plausibly defeats a repeated-id path that the decoder later indexes, but the
exact OOB read is not pinned. The precision strings (8/16-bit only) are a second, weaker
validation in `ParametricRadiationPattern`.

## 3. CVE-2026-145427 (OOB write) : UNMAPPED

Searched the same surfaces for a new write-side bound: AudioCodecs `Deserialize`/`Parse`/
`Decode` functions (size census), AudioToolboxCore file parsers, AudioToolbox. The only
write-adjacent new gates are the APAC duplicate checks (§2, which return before further
parsing) and the AudioQueue capacity gate (§1, which is a read/copy capacity check). No
distinct new store-bound was localized. Honest negative.

**Ambiguity note:** §1's missing capacity check equally supports an OOB write ("memory
corruption") reading as 145427. One site is assigned once; §1 is assigned to 132350 as the
primary shape (programmatic API, process memory) and 145427 is left UNMAPPED rather than
double-booked.

## 4. CVE-2026-132423 / CVE-2026-113920 — CoreAudio render shared memory

CoreAudio framework proper (482.208 → 482.303) shows no security-shaped string or new bound in
this window (full string diff: only `[ahal_dsp] Primary stream enabled but otherwise invalid;
skipping ADM %s.` and ADS_Device.cpp churn). The CoreAudio-line fixes localize in
**AudioToolboxCore** (CoreAudio's user-space library, the AudioConverter service).

### 4a. `ACRendererSharedMemory::partitionMemory(bool)` → CVE-2026-132423 : CONFIRMED

- 27.2 `0x19eeafad0` (748 B source span in the symbol census)
- 27.3 `0x19f25f134` (1720 B) — the largest single growth in AudioToolboxCore

**27.2** partitions the client's shared-memory header with only aggregate checks
(`v3 <= v1 ? (v3 & 0xf) != 0 : 1`, `v3 == *x0 + field_98`, …).

**27.3** adds an upfront header-validation loop over the 4 audio buffer descriptors, each with
explicit bounds and overflow-checked arithmetic:

```
if (*(uint32_t*)v7 > 0x400) reject;          // count bound
if (*(uint32_t*)v7 - 1 >= 0x400) reject;
if (v4 - 1 > 0x3ff) reject;                  // frames
if (*(uint32_t*)(...+v28) >= 2) reject;      // channel count
if (*(uint32_t*)v29 == 0xffffffff) reject;   // byte size sentinel
if (*(uint64_t*)(...+v30) > x0[1]) reject;   // vs mapping size
if (__aarch64_divide_bits64(v4, size) < 0x10) reject;
...
uint64_t v35 = ((uint32_t)v7 << 4) * (uint64_t)v31;
caulk::numeric::exceptional_add<uint64_t>(...); // trap on overflow
if ((... & 0xfffffffffffffff0) > v1) reject;
```

The `exceptional_add` overflow traps plus `count/frames/channels/size` bounds on
client-controlled fields is the "integer overflow, input validation" shape. CONFIRMED as the
fix; the CVE line is matched by shape.

### 4b. `AudioConverterRenderServer::converterCallback` → CVE-2026-132423 (second site) : SHAPE

- 27.2 `0x19eeadf90`
- 27.3 `0x19f25d168` (sites `0x19f25d214`, `0x19f25d350`, `0x19f25d4cc`)

27.2 has no shared-input-buffer validation at all. 27.3 adds:

```
if (v23 + v20 > div(byteCapacity, bytesPerPacket)) reject "input packets %u + %u of %u bytes do not fit shared input buffer (%u bytes)";
if (v30 + v53 > v50) reject "input range (offset %lld, size %u) does not fit shared input buffer (%u bytes)";
if (v29 + v18 > nDescriptors) reject "input packets %u + %u do not fit the %u packet descriptors in the shared memory";
```

The `offset + size > capacity` family is the classic integer-overflow/wrap validation.

### 4c. `AudioConverterRenderServer::serverThread` → CVE-2026-113920 : SHAPE

- 27.2 `0x19eeae9f4`
- 27.3 `0x19f25ddc4` (string site `0x19f25df28`)

The descriptor walk over client shared memory exists identically in both builds, including the
near-null fallback `(*v30 - v31 > 0x2b ? v31 : 0) + 0x2c` (a "memory handling" shape: if the
descriptor table is ≤ 0x2b bytes the base becomes 0 and the walk reads at 0x2c+0x14). 27.3 adds
a rejection branch logging `AudioConverterService -> %p: the shared memory layout is invalid
(%d); rejecting render.` where 27.2 had none. That is memory-handling validation, matching
113920's terse "memory handling issue", but the exact invalid-layout predicate is not pinned
above SHAPE.

## Additional unassigned fixes (no CVE line claimed)

- `ACBaseAudioSpan::addToSizes` / `setPacketCount` are **new classes** in 27.3:
  `addToSizes: %u + %u packets / %u + %u bytes exceeds capacity %u / %u`,
  `setPacketCount: packetCount %u exceeds capacity %u`,
  `setPacketCount: byteCount %u exceeds byteCapacity %u`.
  Overflow-checked capacity arithmetic; a plausible 132423 sibling or an unlisted fix.
- `CodecConverter::CheckInitialize`: `Codec declared malformed input/output format: %s`,
  `SetIOStreamDescription rejecting malformed %s PCM format '%s': %s` (format validation).
- `AudioQueueXPC_Server::EnqueueBuffer` capacity gate (§1) is the only new bound in
  AudioToolbox proper.

## Negatives (with checked surface)

| Component | Searched | Result |
|---|---|---|
| CoreAudio (482.208→482.303) | full new/removed string diff; symbol census 36363→36365 | no security-shaped new string or bound; ADS/AHAL feature churn only |
| AudioCodecs | new strings; `Deserialize`/`Parse`/`Decode` size census | no new length/capacity gate in CAF/ALAC/MP3/AMR/ADTS parsers — the prior gates (`too much raw data for ADTS frame`, `ADIFHeader::Deserialize: count of PCEs exceeds our capacity`, …) are present unchanged in both builds |
| AudioToolboxCore | new strings | all file-parser gates other than the converter-service ones are unchanged (`The metadata chunk size exceeds capacity`, `channel layout's reported size is larger than file chunk size` present both sides) |
| AudioToolbox | new strings; AudioQueue function both sides | only the §1 capacity gate + session/haptic/Loudness churn |
| AVFAudio (794.210→794.305.1) | string diff; symbol census 8730→8734 | no security-shaped string; 18 changed symbols, feature churn |
| Kernel audio kexts (AVE2/AVD) | not re-swept in this run | audio kexts previously diffed clean; no audio kext line exists in this advisory window's audio section |

libc++ hardening assertion strings (`__n < size()`, `span::subspan`, …) appear as "new" in every
binary because of the SDK/toolchain bump and are explicitly excluded from all lists above.

## Grade summary

- **CONFIRMED (2):** CVE-2026-132350 (§1, AudioQueue capacity gate); CVE-2026-132423 (§4a, ACRendererSharedMemory overflow-checked partition).
- **SHAPE (2):** CVE-2026-132349 (§2, APAC duplicate/precision validation); CVE-2026-113920 (§4c, render-server layout rejection).
- **UNMAPPED (1):** CVE-2026-145427 (§3, no distinct OOB-write site isolated; ambiguity with §1 stated).
- **PROVEN (0):** no on-device A/B was run in this pass.
