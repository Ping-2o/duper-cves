# FINDINGS - sandbox and network

Group source: `09_sandbox_and_network`. One file per category; each section below is one agent report.


---

## SANDBOX_NETWORK.md

# SANDBOX_NETWORK.md — FaceTime / Wi-Fi / Bluetooth / mDNSResponder, 27.2 (24B115) vs 27.3 (24C65)

> **AI-generated security research** (same notice as AGENTS.md). Authorized research on the
> owner's device + Apple's publicly-shipped firmware, coordinated disclosure, crash-oracle PoCs
> only. Every claim cites a checkable artifact (vmaddr + both-side disassembly/pseudocode).
> Re-verify before trusting. Produced by a subagent in one session.
>
> Advisory source: <https://support.apple.com/en-us/150141> (iOS 27.3). CVE numbers and the
> one-line descriptions are Apple's; the binary mapping below is this session's inference.

---

## 0. Verdict summary

| CVE | Component (advisory) | Advisory shape | Candidate binary | Function | Fix site | CVE map |
|---|---|---|---|---|---|---|
| **CVE-2026-132466** | FaceTime | OOB write, bounds checking; *"A malicious app may be able to break out of its sandbox"* | `facetimemessagestored` (FaceTimeMessageStore 1626.200.91.2.3 → 1626.300.62.2.1) | `sub_100002674` @ `0x100002674` (both) | **PROVEN** | **CONFIRMED** |
| **CVE-2026-132526** | Wi-Fi | OOB write, bounds checking; physical proximity | `com.apple.DriverKit-AppleBCMWLAN` (1582.9.0.0.0 → 1585.2.0.0.0) | `AppleBCMWLANNANInterface::getNAN_ADVERTISERS` (old `0x100057e00` → new `0x100057fc0`) | **PROVEN** | **CONFIRMED** |
| **CVE-2026-113925** | Bluetooth | type confusion, improved checks; local attacker → app termination | `bluetoothd` (2701.7.1.0.0 → 2702.6.0.0.0) | AAP SDP Protocol-Descriptor-List parser (old `0x1002a24f8` → new `0x1002a336c`) | **PROVEN** | **CONFIRMED** |
| **CVE-2026-113931** | mDNSResponder | OOB read, bounds checking; crafted network packet → process memory disclosure | `mDNSResponder` (3111.40.45.0.0 → 3111.60.12.0.0) | `putRData` (old `0x1000330b8` → new `0x100032f48`); sibling checks in `SetRData` (old `0x10009958c` → new `0x1000998a4`) | **PROVEN** | **CONFIRMED** |

Grade key: **PROVEN** = both-side instruction/pseudocode receipts for the exact check;
**CONFIRMED** = CVE mapping by component + advisory nature + (for three of four) the change is
the only security-shaped change in that component; no CVE string exists in any Apple binary.
Reach of the app-facing entry point is graded separately in each section.

---

## 1. FaceTime — CVE-2026-132466 (sandbox escape, OOB write)

**Advisory:** FaceTime; "An out-of-bounds write was addressed with improved bounds checking";
*"A malicious app may be able to break out of its sandbox."* Highest priority line.

**Target:** `facetimemessagestored`, the FaceTime message-store daemon
(`/System/Library/PrivateFrameworks/FaceTimeMessageStore.framework/facetimemessagestored`,
FaceTimeMessageStore **1626.200.91.2.3 → 1626.300.62.2.1**). Extracted from the 27.2 mounted
filesystem and from the 27.3 IPSW (`ipsw extract --files --pattern`).

### Verdict

| Item | Verdict |
|---|---|
| Fix site | **PROVEN** — one 112 → 124-byte function, both-side disassembly below |
| Bug shape | Integer overflow in `max(a,b) + 0x20` used as an allocation size, then an OOB store into the undersized allocation |
| Grade of CVE mapping | **CONFIRMED** — this is the **only changed function in the whole daemon** (`zword diff`: 117 matched, `changed: 1`, `added: 0`, `removed: 0`) and the only FaceTime advisory line |
| Reach | The daemon is a system service reachable over XPC from apps → the sandbox-escape framing; the exact client entry point is **SHAPE** (not traced here) |

### The fix (both sides, same vmaddr `0x100002674`)

`zword diff` reports exactly one changed function: old `0x100002674` (112 B) ↔ new
`0x100002674` (124 B), similarity 847, `instructions`+`size`.

**27.2 (vulnerable):**

```
0x100002674: pacibsp
0x100002678: stp x20, x19, [sp, #-0x20]!
0x10000267c: stp x29, x30, [sp, #0x10]
0x100002680: add x29, sp, #0x10
0x100002684: cmp x1, x0
0x100002688: csel x20, x1, x0, gt      ; x20 = max(x0, x1)
0x10000268c: cbz x20, $+0x40
0x100002690: mov x19, x0
0x100002694: adrp x0, ...
0x100002698: add x0, x0, #0x28
0x10000269c: adrp x1, ...
0x1000026a0: add x1, x1, #0xb30
0x1000026a4: bl ...
0x1000026a8: add x1, x20, #0x20       ; <<< no overflow check
0x1000026ac: mov w2, #0x7
0x1000026b0: bl ...
0x1000026b4: mov x20, x0
0x1000026b8: bl ...
0x1000026bc: lsl x8, x0, #0x1
0x1000026c0: sub x8, x8, #0x40
0x1000026c4: stp x19, x8, [x20, #0x10] ; <<< OOB store if the allocation wrapped
```

**27.3 (fixed):**

```
0x100002674: pacibsp
0x100002678: stp x20, x19, [sp, #-0x20]!
0x10000267c: stp x29, x30, [sp, #0x10]
0x100002680: add x29, sp, #0x10
0x100002684: cmp x1, x0
0x100002688: csel x8, x1, x0, gt       ; x8 = max(x0, x1)
0x10000268c: cbz x8, $+0x48
0x100002690: adds x20, x8, #0x20       ; <<< THE FIX: flags on max+0x20
0x100002694: b.hs $+0x58              ; <<< unsigned overflow -> trap
...
0x1000026b0: mov x1, x20
0x1000026b4: mov w2, #0x7
0x1000026b8: bl ...
...
0x1000026ec: brk #0x1                 ; overflow trap target
```

Pseudocode:

```
27.2:  n = max(x0, x1);  if (n) { p = alloc(n + 0x20, 7); ...; p[0x10] = ...; }
27.3:  n = max(x0, x1);  if (n) { m = n + 0x20; if (overflow(m)) trap; p = alloc(m, 7); ... }
```

`b.hs` is taken when the 64-bit `adds` carries, i.e. `n > 2^64 - 0x21`. The allocation then gets
a wrapped (tiny) size while the subsequent stores (e.g. `stp x19, x8, [x20, #0x10]`) write at
the intended large offsets → heap OOB write. This is exactly "out-of-bounds write … improved
bounds checking".

### Reach

`facetimemessagestored` is a launchd service in the FaceTime message stack; apps talk to it
through XPC. The sandbox-escape phrasing fits a daemon that runs with a wider sandbox than the
calling app. The specific XPC method and the attacker-controlled `x0/x1` lengths are **SHAPE**
(not traced this session; the function is a stripped `sub_`).

### Negatives (checked surface, FaceTime)

- `AVConference` (`/System/Library/PrivateFrameworks/AVConference.framework/AVConference`,
  2260.15.1 → 2265.5.2): 35 929 matched functions, **2 572 changed**, 100 with size changes.
  After normalizing the build-path prefix out of `__FILE__` strings, **no new bounds-check
  message** appears; added blocks in the packet-assembly functions
  (`__VCVideoPacketBuffer_AssembleFrame`, `__VideoReceiver_AssembleAndEnqueueFrame`,
  `__VideoReceiver_ProcessVideoRTPInternal`) are feature code, not a single new length gate.
- `FaceTime.imservice` (1491.200.101.2.5 → 1491.300.74.2.6): 4 changed functions, one
  1808 → 1812-byte function whose only delta is one added `bl` to
  `IMSharedUtilities!_IMIDSAccountControllingForController` (account plumbing, not a bounds check).
- `FaceTimeNotificationCore` / `FaceTimeFeatureControl`: the 116 → 128-byte pattern shared with
  many unrelated frameworks (common thunk), not CVE-shaped.
- `FaceTime.app` (Swift UI) and `avconferenced` (`__TEXT.__text` unchanged) show no bounds-check
  shape.

---

## 2. Wi-Fi — CVE-2026-132526 (OOB write, physical proximity)

**Advisory:** Wi-Fi; "An out-of-bounds write was addressed with improved bounds checking";
attacker in physical proximity may corrupt process memory.

**Target:** `com.apple.DriverKit-AppleBCMWLAN` DriverKit extension
(`/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext`,
**1582.9.0.0.0 → 1585.2.0.0.0**).

### Verdict

| Item | Verdict |
|---|---|
| Fix site | **PROVEN** — `getNAN_ADVERTISERS`, old `0x100057e00` → new `0x100057fc0` |
| Bug shape | Firmware-supplied element count used unbounded as a copy-loop trip count into a fixed-stride destination array |
| Grade of CVE mapping | **CONFIRMED** — the new error strings name the NAN (Wi-Fi Aware) proximity interface and the count/max; advisory is the only Wi-Fi line |
| Reach | NAN get-ioctl path into the driver; the count comes from the firmware response (over-the-air). Exact remote trigger is **SHAPE** |

### The fix

`zword diff` on the two dexts: `getNAN_ADVERTISERS` 101 → 135 instructions (6 added blocks).
The new strings (found in `…getNAN_ADVERTISERS.cold.2`, site `0x1002037b0`):

```
[dk] %s@%d:ERROR: Invalid advertisers count:%u, max count: %u
```

**27.3 (fixed), `0x100057fc0`:**

```
0x100057ffc: bl issueGetIOVAR(0x205, buf, 0x5dc)
0x100058000: cbz w0, $+0x84
...
0x100058084: ldrb w8, [x19]        ; count read from the firmware buffer
0x100058088: cmp w8, #0x20         ; <<< THE FIX: count must be < 32
0x10005808c: b.lo $+0x6c           ; below max -> copy path ; else -> error+cold.2 log, return 0xe
```

Pseudocode (new):

```c
if (issueGetIOVAR(..., v1, 0x5dc) != 0) { ... }
else if (*v1 >= 0x20) {                       // NEW
    ... log "Invalid advertisers count:%u, max count:%u" ...
    v2 = 0xe;                                // error
} else {
    *(uint16_t*)x1 = *v1;
    for (i = 0; i < *v1; i++) {
        dst = x1 + 8 + (i << 6);              // 64-byte destination element
        src = (v1 + 4) + ((i + (i << 1)) << 4); // 48-byte source element
        ... ~0x38 bytes of stores into dst ...
    }
    v2 = 0;
}
```

**27.2 (vulnerable), `0x100057e00`:** identical copy loop with **no count check**:

```c
*(uint16_t*)x1 = *v1;
if (*v1 != 0) {
    for (i = 0; i < *v1; i++) {               // unbounded firmware count
        dst = x1 + 8 + (i << 6);
        ... stores ...
    }
}
```

The destination is the caller's `apple80211_nan_advertisers` array; a count ≥ 0x20 overruns it
by `(count - 32) * 0x40` bytes. `count` is a single byte read from the driver/firmware data
buffer.

### Reach

`getNAN_ADVERTISERS` is an ioctl get-handler (`issueGetIOVAR(x0, 0x205, ...)`) in the NAN
interface of the Wi-Fi driver. The count byte is produced by the firmware from NAN discovery
data received over the air (proximity). An app must first be able to issue the ioctl
(entitlement-gated) → the OOB write then happens in the driver/kernel context. The exact
entitlement and the on-air frame that sets the count are **SHAPE**.

### Negatives (checked surface, Wi-Fi)

- `wifid` (2029.9 → 2031.5): 197 changed. New strings are CSI/sensing and MeshNodeLeech
  feature messages ("CSI shared memory mapped successfully", …); no new bounds-check message.
- `WiFiAware` (887.9 → 889.6), `WiFiPeerToPeer` (887.9 → 889.6), `WiFiInfrastructure`
  (1032.9 → 1045.3), `MobileWiFi` (2029.9 → 2031.5): text deltas are a few tens of bytes and
  dominated by the shared 116 → 128-byte thunk pattern; `MobileWiFi` adds the cstring
  `"configd"` only.
- `CoreWiFi` (1032.9 → 1045.3): new localized strings are UI/collection messages ("Collection
  exceeds maximum (%d APs)", "Invalid parameters at index %lu") with no driver-side check.
- `wifip2pd` (355 changed) and `IO80211` (1582.13 → 1589.5): version churn; no bounds-check
  message surfaced.

---

## 3. Bluetooth — CVE-2026-113925 (type confusion)

**Advisory:** Bluetooth; "A type confusion issue was addressed with improved checks"; local
attacker → app termination.

**Target:** `bluetoothd` (`/usr/sbin/bluetoothd`, **2701.7.1.0.0 → 2702.6.0.0.0**).

### Verdict

| Item | Verdict |
|---|---|
| Fix site | **PROVEN** — the AAP SDP Protocol-Descriptor-List parser, old `0x1002a24f8` → new `0x1002a336c` (224 → 295 instructions) |
| Bug shape | SDP element type/size taken from the packet is used to reinterpret the element as a sequence of structs without validating the element type (or that the sequence is non-empty/large enough) |
| Grade of CVE mapping | **CONFIRMED** — new validation strings literally name `ElemType`; "type confusion … improved checks" is the advisory wording; the only Bluetooth line |
| Reach | SDP response parsing on the Bluetooth stack (local proximity / paired accessory path). Exact on-air trigger is **SHAPE** |

### The fix

New strings in 27.3 (referenced from `0x1002a336c`):

```
0x1002a35c8 : "Rejected malformed AAP SDP Protocol Descriptor List -- seq type/size validation failed, ElemType:%d Size:%d"
0x1002a37dc : "Rejected malformed AAP SDP Protocol Descriptor List -- l2capSeq element type validation failed, ElemSeq[1].ElemType:%d"
```

**27.2 (vulnerable), around `L_1002a26a0`:**

```c
uint64_t v13 = v9->field_8;                  // element payload from the SDP response
bool v14 = *(uint16_t*)(v13 + 8) != 4;       // only ONE type comparison
if (v14) {
    ...
    while (true) {
        ... v13 + (v15 << 4) ...             // 16-byte stride assumed, unvalidated
    }
}
```

**27.3 (fixed), around `L_1002a3528`:**

```c
uint8_t *v20 = v13 + (v16 << 4);
if (*v20 != 6 || *(uint16_t*)(v20 + 2) == 0) {          // NEW: element must be a non-empty sequence
    ... log "seq type/size validation failed, ElemType:%d Size:%d" ...
    v1[9] = 0;
} else {
    v22 = *(uint64_t*)(v20 + 8);
    if (v22->field_0 != 6 || v22->field_2 <= 1) {        // NEW: nested l2cap seq type + min size
        ... log "l2capSeq element type validation failed, ElemType:%d" ...
        v1[9] = 0;
    } else {
        v24 = v22->field_8;                              // now safe to interpret
        ...
    }
}
```

The old code trusted the element header and indexed it as a fixed 16-byte-stride sequence; the
new code validates the element type (`6` = sequence) and size before the reinterpretation.
That is a textbook type-confusion guard.

### Reach

The parser handles AAP (Accessory Protocol) SDP responses on the Bluetooth stack
(`/usr/sbin/bluetoothd`, the system Bluetooth daemon). A nearby/paired device or accessory can
supply the SDP record. The exact PDU and the path from the radio to this function are **SHAPE**.

### Negatives (checked surface, Bluetooth)

- `bluetoothuserd` (2701.7.1 → 2702.6.0): 33 changed functions (Swift); includes the shared
  116 → 128 thunk pattern. No single type-check-shaped delta identified.
- Other new `bluetoothd` validation strings ("Proximity service item length %zu runs past the
  end of the payload", "claims a length with no room for the length field",
  "Rejecting HID GET_REPORT response - exceeded %d fragments") are sibling hardening in the
  same release; the SDP element-type strings are the ones that match "type confusion".
- `CoreBluetooth` (2701.7.1 → 2702.6.0) was extracted on both sides but not localized; it is
  the app-facing framework, not the SDP parser.

---

## 4. mDNSResponder — CVE-2026-113931 (OOB read, crafted network packet)

**Advisory:** mDNSResponder; "An out-of-bounds read was addressed with improved bounds
checking"; a crafted network packet may lead to process memory disclosure.

**Target:** `mDNSResponder` (`/usr/sbin/mDNSResponder`, **3111.40.45.0.0 → 3111.60.12.0.0**).

### Verdict

| Item | Verdict |
|---|---|
| Fix site | **PROVEN** — `putRData` NSEC bitmap path (old `0x1000330b8` → new `0x100032f48`), plus new rdlength checks in `SetRData` (old `0x10009958c` → new `0x1000998a4`) |
| Bug shape | Record-data length (`rdlength - name_len`) is used to index the NSEC bitmap before checking that ≥ 2 bytes remain and that the window length fits |
| Grade of CVE mapping | **CONFIRMED** — the new strings are explicit length checks ("invalid NSEC length", "invalid NSEC window length … avail"), matching "OOB read … bounds checking"; only mDNSResponder line |
| Reach | `putRData` serializes records (including cached records learned from the network) and `SetRData` parses received records → a crafted packet reaches both. Exact packet is **SHAPE** |

### The fix

New strings in 27.3 (all absent in 27.2):

```
putRData: invalid NSEC length %d                       (0x10011b6d5, site 0x1000335dc)
putRData: invalid NSEC window length %d, avail %d       (0x10011b6f6, site 0x100033604)
SetRData: Malformed NAPTR rdlength ...                  (site 0x10009a320)
SetRData: Malformed TSIG/TKEY rdlength ...              (site 0x10009a5e0)
```

**27.2 (vulnerable), pseudocode of `putRData` after the `RRAssertsExistence(x3, 0x2f)` branch:**

```c
// v13 = rdlength - name_len
uint8_t v19 = v10[1];              // <<< read without checking v13 >= 2
v20 = v19;
uint8_t *v21 = v10 + 2;
if (v19 != 0) {
    while (true) {
        ... v23 + v22 ...         // advances by the window length, unvalidated
    }
}
```

**27.3 (fixed):**

```c
if ((int32_t)v13 <= 1) {                                   // NEW
    log("putRData: invalid NSEC length %d", v14);
    return 0;
}
uint8_t v21 = v10[1];
if (v13 - 2 < v21) {                                       // NEW
    log("putRData: invalid NSEC window length %d, avail %d", v21, v13 - 2);
    return 0;
}
uint8_t *v23 = v10 + 2;
...
```

Instruction receipts (27.3 `putRData`): `0x1000335c4: cmp w8,#0x1 ; b.gt` (NSEC length) and
`0x1000335e4: ldrb w24,[x25,#0x1] ; sub w8,w8,#0x2 ; cmp w8,w24 ; b.hs` (window fits). In 27.2
the corresponding block at `0x1000336a4` went straight into the window walk.

`SetRData` got the same class of rdlength validation for NAPTR and TSIG/TKEY (old
`0x10009958c` → new `0x1000998a4`; 9 changed blocks, same instruction count).

### Reach

`mDNSResponder` is the multicast-DNS daemon listening on UDP 5353 (and unicast DNS). `SetRData`
parses received records; `putRData` re-serializes records (including cached data learned from
the network). A crafted record with a short NSEC rdata / mismatched window length triggers the
old unbounded read. Exact packet bytes are **SHAPE**.

### Negatives (checked surface, mDNS)

- `libmdns.dylib` (3111.40.45 → 3111.60.12): 876 matched, only **6 changed functions**, all
  `__mdns_url_session_*` / querier functions; instruction diffs are struct-offset churn
  (`[x23,#0xa30]` → `[x23,#0xd30]`) and relocated `adrp` pages — no new check.
- `mDNSCoreReceiveUpdate` (957 similarity): every changed block is a `+8` struct-offset shift
  or an unrelated call-target move; no new length gate.
- `GetPktLease` (803): byte-for-byte identical modulo the same `+8` offsets.
- `SanityCheckBitMap` (750): signature refactor from `(ptr,end,rdlen)` to `(ptr,end)`; the
  label-walk loop and its `cmp x0,x1; b.lo` bound are unchanged.

---

## 5. Method and artifacts

- Old build: 27.2 RC (24B115). Userspace from the mounted 27.2 filesystem DMG
  (`141-10228-212.dmg`) and `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e*`.
- New build: 27.3 (24C65), `iPhone17,5_27.3_24C65_Restore.ipsw`; dyld cache at
  `<firmware>/273_dsc/24C65__iPhone17,5/`; filesystem files
  with `TMPDIR=<ADATA> ipsw extract --files --pattern '…' -o <dir> <ipsw>`.
- Cache images: `ipsw dyld extract <dsc> <path> -o <dir>`.
- Diff/decompile/string-xref: `zword` v0.2.2 (`diff`, `decompile`, `find-string`, `instructions-at`,
  `dyld-cache callees`), own store.
- CStrings/locate aid: `Ping-2o/ipsw-diffs` tree for
  `iOS/iPhone17_5/27_2_24B115_vs_27_3_24C65_iPhone17,5` (sparse clone).
- Working files (session-local, not in the repo):
  `<workdir>/sn_work/` (`272/`, `273/`,
  `fs272/`, `fs273/`, `zstore/`, `scan_added.py`, `*_changed.json`, `*_pair.json`,
  `pd_{old,new}.txt`, `sdp_{old,new}.txt`, `nan_{old,new}.txt`).

No device or on-device oracle was used in this session; all grades are static.
