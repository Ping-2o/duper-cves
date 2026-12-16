# 03_facetime_132466 - CVE-2026-132466 (FaceTime) deep dive

Placeholders used below: `<repo>` = this DirtySlide repository root, `<firmware>` = the
extracted iOS firmware tree on the external research volume, `<workdir>` = a scratch
directory (any writable path).

Target: iPhone 16e (iPhone17,5), owner's device, iOS 27.0 (24A435).
Advisory line investigated (support.apple.com, iOS 27.3 notes): FaceTime - "A malicious app
may be able to break out of its sandbox"; "An out-of-bounds write issue was addressed with
improved bounds checking"; CVE-2026-132466, credited to Hcamael and 章鱼哥@aipy, Narendra
Singh (@_3P1C).

---

## 0. Summary and verdict

| Question | Status |
|---|---|
| Is the 27.2 -> 27.3 change in `facetimemessagestored` real? | **PROVEN.** One function changed (`sub_100002674`), an integer-overflow guard before `swift_allocObject`. |
| Is the arithmetic an OOB-write primitive? | **PROVEN in the abstract.** With `x20 = signed_max(x0,x1)` in `[2^64-0x20, 2^64-1]` the allocation wraps small and a 16-byte `stp` lands at `+0x10`. |
| Is it reachable from attacker input in `facetimemessagestored`? | **NOT PROVEN / evidence says no in this executable.** Its only call chain is startup `String.withCString` on a constant and on the user-data directory path, with `x1 = 0`; `signed_max(x, 0) >= 0` cannot set the unsigned carry. |
| Is the guard specific to FaceTime? | **NO evidence for that.** The same guarded codegen appears at 26 sites in `FaceTimeMessageStore` (27.3) versus 0 in 27.2, i.e. it is a Swift-stdlib-wide rebuild change, not a one-site fix. |
| Is CVE-2026-132466 attributed to this function? | **UNPROVEN.** The advisory's "OOB write / bounds checking" phrasing fits, but the daemon-side entry that carries an attacker length into it was not found. The real entry is most likely in `FaceTimeMessageStore.framework`, whose 27.3 build changed too much to isolate without a matching intermediate build. |

The PoC in `<repo>/amskiy/poc_facetime_132466.m` is therefore an honest **crash-oracle
harness**: it exercises the daemon's XPC MachServices with the exact extreme length values
that satisfy the carry condition and logs every send/reply/error. It is not claimed to crash
the daemon until an on-device run shows a new panic/trap.

---

## 1. Inputs and extraction

Both daemon binaries were carved from the filesystem DMG of the matching IPSW with `ipsw`:

```sh
cd <firmware>/ios-critical-bounty
TMPDIR=<firmware>/tmp ipsw extract --files --pattern '.*facetimemessagestored$' \
    -o <workdir>/ft272 iPhone17,5_27.2_24B115_Restore.ipsw
TMPDIR=<firmware>/tmp ipsw extract --files --pattern '.*facetimemessagestored$' \
    -o <workdir>/ft273 iPhone17,5_27.3_24C65_Restore.ipsw
```

Resulting path in both:
`System/Library/PrivateFrameworks/FaceTimeMessageStore.framework/facetimemessagestored`

| Build | Size | SHA-256 |
|---|---|---|
| 27.2 (24B115) | 110112 | `83b96f446b0c637a92fe30784ef31adeed5b138179f4605ef8d928adc1e9a51b` |
| 27.3 (24C65) | 110112 | `5b1b5cca37dad177cb28fbf93febd28accd2e2f6d273984e49619bad12ed4167` |

Both are arm64e Mach-O executables, `__TEXT` base `0x100000000`, `__text` at `0x100001208`.
The 27.0 device build was not re-carved (the external volume lacked free space for the 8 GB
AEA DMG during this session); 27.2 is already unguarded and the guard first appears in 27.3,
so the 27.0 device is vulnerable by construction, but that last extraction is unverified.

## 2. The receipt: exactly one function changed

`otool -tV` of both binaries, diffed, shows only address-shift noise (the import stubs after
`__text` move by 12 bytes) plus one real change at `sub_100002674`. The function sits at the
**same address** in both builds.

### 27.2 (24B115) - unguarded

```
0000000100002674  pacibsp
0000000100002678  stp  x20, x19, [sp, #-0x20]!
000000010000267c  stp  x29, x30, [sp, #0x10]
0000000100002680  add  x29, sp, #0x10
0000000100002684  cmp  x1, x0
0000000100002688  csel x20, x1, x0, gt        ; x20 = signed max(x0, x1)
000000010000268c  cbz  x20, 0x1000026cc
0000000100002690  mov  x19, x0
0000000100002694  adrp x0, ...               ; array-storage type metadata
0000000100002698  add  x0, x0, #0x28
000000010000269c  adrp x1, ...
00000001000026a0  add  x1, x1, #0xb30
00000001000026a4  bl   0x100002838           ; lazy type-metadata lookup
00000001000026a8  add  x1, x20, #0x20        ; <-- WRAPS, no guard
00000001000026ac  mov  w2, #0x7               ; align mask
00000001000026b0  bl   _swift_allocObject
00000001000026b4  mov  x20, x0
00000001000026b8  bl   0x10000291c           ; thunk -> malloc_size
00000001000026bc  lsl  x8, x0, #1
00000001000026c0  sub  x8, x8, #0x40
00000001000026c4  stp  x19, x8, [x20, #0x10]  ; <-- 16-byte header write
00000001000026c8  b    0x1000026d4
00000001000026cc  ... empty-array path ...
00000001000026d4  mov  x0, x20
00000001000026d8  ldp  x29, x30, [sp, #0x10]
00000001000026dc  ldp  x20, x19, [sp], #0x20
00000001000026e0  retab
```

### 27.3 (24C65) - guarded

```
0000000100002674  pacibsp
0000000100002678  stp  x20, x19, [sp, #-0x20]!
000000010000267c  stp  x29, x30, [sp, #0x10]
0000000100002680  add  x29, sp, #0x10
0000000100002684  cmp  x1, x0
0000000100002688  csel x8, x1, x0, gt         ; x8 = signed max(x0, x1)
000000010000268c  cbz  x8, 0x1000026d4
0000000100002690  adds x20, x8, #0x20         ; <-- sets carry on wrap
0000000100002694  b.hs 0x1000026ec            ; <-- guard
0000000100002698  mov  x19, x0
...
00000001000026b0  mov  x1, x20
00000001000026b4  mov  w2, #0x7
00000001000026b8  bl   _swift_allocObject
...
00000001000026cc  stp  x19, x8, [x20, #0x10]
...
00000001000026ec  brk  #0x1                  ; guard target: trap, no OOB
```

The guard is the only semantic change. `b.hs` is an **unsigned** carry test on
`x8 + 0x20`.

## 3. What `sub_100002674` is

It is the inlined Swift stdlib "allocate uninitialized contiguous array storage" helper
(`_ContiguousArrayStorage.allocate(capacity:)` style), specialised for byte-sized elements:

* `x0`, `x1` are two counts/capacities; the larger (signed) drives the allocation.
* The storage header is 0x20 bytes: `+0x10` = count, `+0x18` = capacity, elements at `+0x20`.
  The count is written from `x0`; the capacity is derived from `malloc_size(obj)`:
  `capacity = 2 * malloc_size - 0x40`.
* Its only caller in this binary is `sub_100002468`, the String -> contiguous UTF-8 bytes
  conversion (`String.utf8`/`withCString` style): it computes the UTF-8 count, calls
  `sub_100002674(count, 0)`, then `memcpy(dst + 0x20, src, count)`.

Call chain (zword function analysis, 27.2):

```
main (0x100001e60)  ->  sub_100002240   String.withCString
sub_100002240 (0x100002280) -> sub_100002314
sub_100002314 (0x100002378) -> sub_10000241c
sub_10000241c (0x100002430) -> sub_100002468
sub_100002468 (0x1000024ac) -> sub_100002674(count, 0)
```

`sub_100002674` has exactly one call site in the whole binary
(`0x1000024ac`), and `sub_100002468` exactly one (`0x100002430`). No adrp/add
materialisation of either address exists in `__text` (checked by grep), so neither is
reachable indirectly through a closure or witness table.

## 4. The arithmetic

Let `a = x0`, `b = x1` as signed 64-bit, `m = signed_max(a, b)`, and let `s = m + 0x20`
(mod 2^64).

* The allocation size is `s`; the object header is 0x10 bytes (heap metadata) and the code
  writes 16 bytes at object `+0x10`.
* The write is in bounds only if `s >= 0x20`.
* `s < 0x20` exactly when the addition wrapped, i.e. carry set, i.e.
  `m >= 2^64 - 0x20` (unsigned), i.e. `m` in `[0xFFFFFFFFFFFFFFE0, 0xFFFFFFFFFFFFFFFF]`.
* Since `m` is the **signed** max, both `a` and `b` must be negative for `m` to be in that
  range.

| a | b | m = max | s = m+0x20 | allocation | stp [0x10,0x20) |
|---|---|---|---|---|---|
| 0 | 0 | 0 | 0x20 | 0x20 | in bounds (last 16 bytes) |
| 0x10 | 0 | 0x10 | 0x30 | 0x30 | in bounds |
| 0x7FFF...FFFF | 0 | 0x7FFF...FFFF | 0x8000...001F | absurd (OOM) | no wrap |
| -0x1 | 0 | 0 | 0x20 | 0x20 | in bounds |
| -0x1 | -0x1 | -0x1 | 0x1F | 0x20 | in bounds (ends exactly at 0x20) |
| **-0x10** | **-0x10** | **-0x10** | **0x10** | **0x10** | **fully OOB** |
| -0x20 | -0x20 | -0x20 | 0x00 | 0x00 | fully OOB (empty object) |

Strongest primitive: `a = b = 0xFFFFFFFFFFFFFFF0` -> a 0x10-byte object and a 16-byte write at
`+0x10`, i.e. the whole write is past the allocation. The two stored words are the count
(`a`) and `2*malloc_size - 0x40`.

## 5. Reachability in `facetimemessagestored`

Every use of the chain is a direct, startup-time call:

* `main` at `0x100001e60` converts a `Foundation.URL.path` (the FaceTime user-data store
  directory from `getUserDataStoreDirectoryURL()`) for an `os_log` format string.
* `sub_100002d00` calls `_set_user_dir_suffix` with a 31-byte constant whose bytes are
  `com.apple.facetimemessagestored` (literal visible at `__TEXT,__const+0x50`; the Swift
  String header in the call is `(0xd00000000000001f, 0x8000000100003b30)`).
* Error-path logging converts `NSTemporaryDirectory()` strings.

In the only call, `x1 = 0`. `signed_max(x, 0)` is never negative, so the carry can never be
set: **the guard is dead code in this executable**. A `String`'s UTF-8 count is also capped
at 2^48-1 for native strings (mask `x0 & 0xFFFFFFFFFFFF`) and 0..15 for small strings, far
from 2^64.

Conclusion: this change cannot be reached with an attacker-controlled length through the
daemon executable itself.

## 6. Is the guard FaceTime-specific? No

`FaceTimeMessageStore` (the framework dylib that implements the daemon's services) was also
carved from both dyld caches and disassembled:

| Pattern | 27.2 (24B115) | 27.3 (24C65) |
|---|---|---|
| `add x1, xN, #0x20` (unguarded) | 85 | 95 |
| `adds xN, xN, #0x20` (guarded) | 0 | 26 |

The same overflow check appears at 26 independent allocation sites in 27.3 and nowhere in
27.2. This is a Swift stdlib codegen change applied across the framework, not a targeted
one-site FaceTime fix. The daemon executable simply contains one such inlined site.

Note: between 27.2 (24B115) and the final 27.3 (24C65) the framework grew by 28 function
starts and 0x1268 bytes of `__text`, so a binary-only attribution of a single CVE fix inside
it is not reliable without the exact intermediate build that fixed the CVE.

## 7. The daemon's real attack surface

From `com.apple.facetimemessagestored.plist` (`<firmware>` rootfs) and the framework strings:

launchd MachServices:

* `com.apple.facetimemessagestored.service`
* `com.apple.facetimemessagestored.videomessaging`
* `com.apple.facetimemessagestored.fileCacheSave`
* `com.apple.private.alloy.facetime.messaging-idswake` (IDS)
* `com.apple.aps.facetimemessagestored` (APS push)

XPC protocols present in `FaceTimeMessageStore`:

* `FaceTimeMessageStoreControllerXPCHostProtocol`
* `FaceTimeMessageStoreControllerXPCClientProtocol`
* `VideoMessagingXPCServerInterface`
* `VideoMessagingXPCClientInterface`
* `VideoMessagingClientProtocol`

The daemon binary itself only starts the services
(`FaceTimeMessageStoreService.start()`, `VideoMessagingService.start()`) and creates
directories; all message parsing lives in the framework dylib.

## 8. App-side entry

What is established:

* A client reaches the daemon through `NSXPCConnection`/`xpc_connection_create` on the
  Mach service names above; the video-messaging interface is the app-facing one.
* The daemon's sandbox profile in 27.3 additionally denies `system-mac-syscall` wholesale
  (previously two narrower rules) - a separate hardening, not an OOB fix.

What is **not** established: which XPC method or serialized field carries a length that
reaches a byte-array allocation. The framework's Swift protocol requirement names are not
recoverable as readable strings from the cache image, and the final 27.3 build changed too
many functions to isolate one by diff. No claim beyond the above is made.

## 9. PoC design

File: `<repo>/amskiy/poc_facetime_132466.m` (Objective-C, ARC, iOS app; bundle id stays
`com.example.calk1`; no project edits).

It is a crash oracle, not an exploit:

* Connects to each daemon MachService with `xpc_connection_create`.
* Sends a matrix of messages: `{"data": 0x40 bytes, "type": "videoMessage",
  <lengthKey>: <value>}` and two-key variants where both length fields are negative
  (`0xFFFFFFFFFFFFFFF0`/`0xFFFFFFFFFFFFFFF1`), i.e. exactly the inputs that make
  `signed_max` land in the carry range.
* Length keys are guesses documented as such: `length`, `size`, `count`, `messageLength`,
  `dataLength`, `payloadSize`, `fileSize`, `offset`, `capacity`, `minimumCapacity`.
* Values: `-0x10` (alloc 0x10, fully OOB), `-0x1` (alloc 0x20, last 16 bytes), `-0x20`
  (alloc 0), `INT64_MAX` (no carry but absurd allocation), `0x10` (control).
* One 4 MiB legal blob to exercise size handling without overflow.
* Every send, reply, timeout and connection event is logged to
  `Documents/kread_facetime_132466.log` (the name `run.sh` retrieves) and to stderr.

Positive signal: a new panic/trap (SIGTRAP from `brk #1` on a guarded build, or a
heap-corruption crash on an unguarded one) after a specific `[send]` line. Negative result:
"Connection invalid", or a clean reply, for every message.

On-device run:

```sh
cp amskiy/poc_facetime_132466.m amskiy/poc.m && cd amskiy && \
  TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 45
```

## 10. Verification performed

1. **iOS syntax check** (iphoneos SDK 27.2):
   `xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_facetime_132466.m`
   -> passes with only two UIKit deprecation warnings (`UIScreen.mainScreen`,
   `UIWindow initWithFrame:`).
2. **Mac self-test** (same file compiled for macOS; no system daemon touched):
   the message matrix is sent through an anonymous `xpc_endpoint` to a child listener in
   the same process. Result: all 50 crafted messages decoded (30 with two extreme length
   keys, 20 with one), `0 bad round-trips`, then a negative-control connection to
   `com.apple.facetimemessagestored.service` returned `Connection invalid` for every send
   (the daemon does not exist on the Mac) with no crash.

## 11. What would settle the attribution

* The exact 27.2.x/27.3 beta build where the CVE was fixed, to diff `FaceTimeMessageStore`
  against one known-good neighbour (the framework, not the daemon).
* A symbolicated XPC protocol dump (`VideoMessagingXPCServerInterface` requirement
  descriptors) from a build with full Swift metadata.
* The 27.3 GM advisory credit line mapped to a specific binary (Apple's full advisory, when
  published), or Calif's promised disclosure.
* An on-device run of the PoC producing a panic whose thread backtrace names
  `FaceTimeMessageStore`.

## 12. Artifacts

* Daemon binaries: `<firmware>/.../ft272/24B115__iPhone17,5/.../facetimemessagestored`,
  `<firmware>/.../ft273/24C65__iPhone17,5/.../facetimemessagestored`
* Framework dylibs: `<firmware>/.../ftdylib272/FaceTimeMessageStore`,
  `<firmware>/.../ftdylib273/FaceTimeMessageStore`
* PoC: `<repo>/amskiy/poc_facetime_132466.m`
* Helper scripts used for the function-level diff: `<workdir>/ft_func_diff.py`,
  `<workdir>/ft_size_diff.py` (scratch only, not part of the repo).
