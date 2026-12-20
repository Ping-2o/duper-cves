# CACHE_SLIDE.md — is the dyld shared cache slide per-process or per-boot?

Status: SETTLED. Author: subagent session, 2026-12-19. Scope: iPhone 16e
(iPhone17,5) on iOS 27.0 24A435, plus the owner's MacBookAir10,1 on macOS 27.0.
All work is on hardware the owner owns; nothing was run against a third party.

## TL;DR

**The dyld shared-cache slide is chosen once per boot and shared by every
process on the device.** It is *not* per-process.

- Within a boot: identical for the app, for system daemons, and for `dyld`
  itself. Proven on device (crash reports of `Poc` and `videocodecd`) and on
  this Mac (five independent processes + the long-lived Finder process).
- Across boots: re-drawn by the kernel with `read_random()` on the first
  system-wide mapping. The range is `maxSlide` = `0x20000000` (512 MB),
  16 KB-aligned on arm64e ⇒ **2^15 = 32768 possible slides (15 bits)**.
- The **15-bit entropy figure is correct**. What is wrong in the earlier
  claim is "per-process": 15 bits describes the *boot-wide* slide, not a
  per-process one. Per-process ASLR on iOS applies to the main executable
  and non-cache dylibs (see §6).

Confidence: **HIGH** for "shared across processes within a boot" (kernel
source + on-device reports + Mac experiment). **HIGH** for "re-drawn per
boot" from the kernel source (`read_random` on every shared-region
creation); our saved logs contain only one boot of the 27.0 device, so the
re-randomization itself is not directly observed in *our* iOS logs (see §7).

## 1. Mac experiment (independent processes vs long-lived process)

Tiny program in the session temp dir (`slide.c`, outside the repo):

```c
#include <stdio.h>
#include <string.h>
#include <mach-o/dyld.h>
#include <unistd.h>

int main(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strstr(name, "dyld") || strstr(name, "libsystem_c")) {
            printf("%-8s base=%p slide=%#lx\n", name,
                   (void*)_dyld_get_image_header(i),
                   (unsigned long)_dyld_get_image_vmaddr_slide(i));
        }
    }
    return 0;
}
```

Five independent runs (five separate PIDs), all identical:

```
dyld       base=0x18bf17000 slide=0xbab8000
libsystem_c.dylib base=0x18c1cd000 slide=0xbab8000
... (all 5 runs: slide=0xbab8000)
```

Cross-check against a **long-lived** process (Finder, pid 674, started at
login) with `vmmap 674`:

```
__TEXT  18bf17000-18bf3e000  ... /usr/lib/system/libdyld.dylib
__TEXT  18bf3e000-18bffd000  ... /usr/lib/dyld
__TEXT  1968fb000-196d61000  ... /System/Library/Frameworks/QuartzCore.framework/QuartzCore
```

The freshly-launched processes and Finder map the cache at exactly the same
addresses. On this Mac the current-boot slide is `0xbab8000`
(cache base `0x180000000 + 0xbab8000 = 0x18bab8000`).

Same machine, **different boot**: saved crash report from 2026-11-08
(`poc/wkjs2wasm_ic/evidence/com.apple.WebKit.WebContent-2026-11-08-101849.ips`,
model `MacBookAir10,1`, boot `EF455643-…`) records
`sharedCache.base = 0x1990bc000` ⇒ slide `0x190bc000`, i.e. a different
slide on another boot of the same machine.

Host cache header (`ipsw dyld info /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e`):

```
Platform = macOS, OS Version 27
Max Slide = 0x20000000 (ASLR entropy: 15-bits, 512MB)
Shared Region: 6GB, address: 0x180000000 -> 0x337E34000
```

macOS therefore behaves exactly like iOS: one boot-wide slide, same for all
processes, re-drawn each boot.

## 2. iPhone 27.0 cache header (24A435)

`ipsw dyld info /Volumes/<firmware-drive>\ ELITE\ SE880/ios-critical-bounty/24A435__iPhone17,5/dyld_shared_cache_arm64e`
(ipsw 3.1.748):

```
Magic          = "dyld_v1  arm64e"
Platform       = iOS
OS Version     = 27
Max Slide      = 0x20000000 (ASLR entropy: 15-bits, 512MB)
Num Images     = 4692
Num SubCaches  = 77
Shared Region:                 5GB, address: 0x180000000 -> 0x2FD4C4000
dyld MachO:    address: 0x180482000
Cache UUID: <UUID>
```

The header describes **one** shared region for the whole cache and **one**
slide bound for it. `0x20000000 / 0x4000 (16 KB) = 0x8000 = 32768 = 2^15`.

Unslid image addresses (parsed from the cache `imagesText` array; UUIDs used
below to confirm the device log came from this exact cache):

| image | static (unslid) address | UUID |
|---|---|---|
| QuartzCore | `0x1843E7000` | <UUID> |
| UIKitCore | `0x18485A000` | <UUID> |
| CoreVideo | `0x1AFCAC000` | <UUID> |
| IOSurface | `0x1C2843000` | <UUID> |
| dyld | `0x180482000` | (printed by ipsw above) |

## 3. Saved device logs

### 3a. Crash reports (`amskiy/out/*.ips`, 60 copies incl. poc_r5th5/out)

Every 27.0 report carries `bootSessionUUID`, `sharedCache.base` and the
per-image runtime bases. Aggregated over all reports in the repo:

```
iPhone17,5 | iPhone OS 27.0 | boot=<UUID>
           | sharedCache.base=0x19C408000 | n=60 reports
           | captures 2026-12-11 00:11:24 .. 2026-12-12 18:33:33 (+0500)
iPhone17,5 | iPhone OS 26.6 | boot=<UUID>
           | sharedCache.base=0x1965D4000 | n=1 (Telegram, 2026-09-10)
MacBookAir10,1 | macOS 27.0 | boot=EF455643-… | sharedCache.base=0x1990BC000
```

The 42-hour 27.0 window is a **single boot** (one `bootSessionUUID`), and the
base is identical in both the sandboxed app `Poc` and the system daemon
`videocodecd` (30 distinct reports; the same values repeat in the
`poc_r5th5/out` copies). Slide = `0x19C408000 − 0x180000000 = 0x1C408000`.

Arithmetic check inside a report (`ace2_run11_Poc-2026-12-11-204912.ips`):

```
dyld runtime base 0x19C88A000 − static 0x180482000 = 0x1C408000  ✔
libsystem_kernel.dylib base 0x2542FF000  (identical in Poc and videocodecd)
```

### 3b. backboardd run log (`amskiy/out/console.log`, 2026-12-18 19:44 UTC)

The BB-RPU probe logged `dladdr()` bases for cache images. Each one minus the
static address in §2 gives the *same* slide `0x1C408000`:

```
QuartzCore  0x1A07EF000 − 0x1843E7000 = 0x1C408000  ✔  uuid 76CE2A6E… (matches 24A435)
UIKitCore   0x1A0C62000 − 0x18485A000 = 0x1C408000  ✔  uuid AAC84A00… (matches 24A435)
CoreVideo   0x1CC0B4000 − 0x1AFCAC000 = 0x1C408000  ✔  uuid D444941E… (matches 24A435)
IOSurface   0x1DEC4B000 − 0x1C2843000 = 0x1C408000  ✔  uuid 5933A7C7… (matches 24A435)
```

Note this is the **app's** own view (dladdr runs in the Poc process), not
backboardd's. There is no backboardd `.ips` in the saved corpus
(`find . -iname '*backboardd*'` finds only probe sources and 27.x diff notes),
so backboardd's own base is not directly logged. It must still be the same
region value: the mapping is kernel-wide (see §4), and `videocodecd` already
demonstrates a system daemon agreeing with the app.

### 3c. Not evidence (traps)

- `DS-BB fw UIKit=0x3648F1B48 QuartzCore=0x36B7B1AC8 …` — all of these are
  **above** the cache's maximum end (`0x2FD4C4000` on 27.0) and cannot be
  shared-cache addresses; they are stale/garbage firmware-ish pointers. Do
  not use them.
- `DS-BB readoffs: … QuartzCore 27.0 tonemap 0x1845ED340` — this is an
  **unslid/static** address inside QuartzCore's `__TEXT`, not a runtime
  address (in the same run QuartzCore runs at `0x1A07EF000`). Do not treat it
  as a live pointer.

## 4. Open-source behavior (XNU + dyld)

The kernel picks the slide and enforces one slide per shared region.

`bsd/vm/vm_unix.c` (`shared_region_map_and_slide_2_np`, XNU main):

```c
uint32_t max_slide = shared_files[0].sf_slide;
uint32_t random_val;
uint32_t slide_amount;

if (max_slide != 0) {
    read_random(&random_val, sizeof random_val);
    slide_amount = ((random_val % max_slide) & SLIDE_AMOUNT_MASK);
} else {
    slide_amount = 0;
}
...
for (f = 0; f < files_count; ++f) {
    shared_files[f].sf_slide = slide_amount;
    ...
```

with `SLIDE_AMOUNT_MASK = ~SIXTEENK_PAGE_MASK` on 16 KB arm64e
(`~FOURK_PAGE_MASK` on 4 KB configs) at `bsd/vm/vm_unix.c:1803-1805`.

`osfmk/vm/vm_shared_region.c:1629-1643` allows exactly one non-zero slide in a
shared region:

```c
if (shared_region->sr_slide == 0 && srfmp->slide != 0) {
    shared_region->sr_slide = srfmp->slide;
} else if (shared_region->sr_slide != 0 && srfmp->slide != 0 &&
           shared_region->sr_slide != srfmp->slide) {
    ... "more than 1 non-zero slide value amount" ...
    kr = KERN_INVALID_ARGUMENT;
```

`dyld/SharedCacheRuntime.cpp` (dyld main) passes the cache's `maxSlide` down
and then defers to the kernel:

```c
// The first cache file has the maxSlide for all subCaches.
files[i].sf_slide = (i == 0) ? (uint32_t)infoArray[0].maxSlide : 0;
...
int ret = __shared_region_map_and_slide_2_np(numFiles + 1, files, totalMappings + 1, mappings);
...
// We don't know our own slide any more as the kernel owns it, so ask for it again now
if ( reuseExistingCache(options, results) ) { return true; }
```

and every later process takes the `reuseExistingCache()` path
(`__shared_region_check_np` → `results->slide = (long)existingCache->slide()`).
A private per-process mapping path exists (`mapSplitCachePrivate`, with a
`// TODO: implement real ASLR. For now just use 0` slide), but it is not what
iOS/macOS use when the system-wide cache is present — our observed non-zero
slide confirms the system-wide path.

The Cupertino doc index has no page that states the slide policy (searched
`dyld shared cache ASLR slide`; only unrelated sample/package hits), so the
XNU/dyld source above is the documentation.

## 5. Reconciling the two claims

| claim | verdict |
|---|---|
| "one slide per boot" | **Correct** for shared-cache images (dyld cache, frameworks, daemons, apps). Also correct on macOS. |
| "per-process with 15-bit entropy" | **Half correct.** The 15-bit entropy is right (`maxSlide 0x20000000`, 16 KB granule). "Per-process" is wrong for cache images. It is right for the main executable / non-cache dylibs: `Poc`'s own Mach-O base changed on every launch (`0x1004DC000`, `0x10439C000`, `0x1046C4000`) while the cache base stayed `0x19C408000`. |

## 6. What this means for address-based attacks

- A cache-image leak obtained in **any** process (e.g. backboardd) is valid in
  **every** process of the same boot, including our app. Cache addresses are
  transferable within a boot; no per-process guessing is needed.
- The reverse is also true: a leak in the app tells you daemon cache addresses.
- Boot-wide entropy is only 15 bits (32768 slides), so a cache base is
  brute-forceable in principle; app-specific images keep full per-process
  ASLR and are not transferable.
- Across a reboot the slide (almost certainly) changes; any hard-coded cache
  address in a harness must be re-derived per boot.

## 7. Limitations / honesty

- Our iOS corpus contains **one boot** of the 27.0 device
  (`D6E8BC83-…`), so "changes across boots" is derived from the kernel
  source (`read_random`), not observed on iOS in our logs.
- The 2026-12-18 run's slide equals the 2026-12-11/12 boot's slide exactly.
  Either the device was not rebooted in between (most likely; iPhones often
  stay up for many days and the corpus already spans 42 h in one boot), or
  it hit a 1-in-32768 collision. It does not indicate per-process behavior.
- The 26.6 Telegram report (`base 0x1965D4000`, different cache UUID) is a
  different build and boot; it shows the base is not a universal constant
  but cannot by itself isolate boot randomness from build differences.

## 8. Reproduce

```bash
# Mac, per-process sharing
clang -O0 -o slide slide.c && for i in 1 2 3 4 5; do ./slide; done
vmmap $(pgrep -x Finder) | grep -E 'dyld|QuartzCore'

# iPhone cache header
ipsw dyld info "<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"

# Device reports: boot UUID + shared cache base
python3 - <<'PY'
import glob,json
for p in glob.glob('amskiy/out/*.ips'):
    s=open(p,errors='ignore').read(); i=s.find('\n')
    try: b=json.loads(s[i+1:])
    except Exception: continue
    if isinstance(b,dict) and b.get('sharedCache'):
        print(b.get('bootSessionUUID'), hex(b['sharedCache']['base']), b.get('procName'), p)
PY

# Kernel source
curl -sL https://codeload.github.com/apple-oss-distributions/xnu/tar.gz/refs/heads/main | tar xz
grep -n 'sf_slide\|SLIDE_AMOUNT_MASK' xnu-main/bsd/vm/vm_unix.c
```
