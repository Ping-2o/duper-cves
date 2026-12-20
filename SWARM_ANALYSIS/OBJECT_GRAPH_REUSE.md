# OBJECT_GRAPH_REUSE - data-only object / callback reuse in the backboardd HDR path

AI-generated security research (same notice as AGENTS.md). Authorized research on the project
owner's devices and Apple's publicly shipped firmware, coordinated disclosure. Every claim is
tagged VERIFIED (receipt in this note), INHERITED (existing repo doc, receipt cited) or UNKNOWN.
Re-verify before trusting.

**v2 reassessment (same day):** the slide premise was corrected by `CACHE_SLIDE.md` - the dyld
cache slide is **per boot**, shared by every process, not per process. That changes the
addressability conclusion: cache-object addresses **are** computable from our app. Sections 5-7
are rewritten accordingly; sections 1-4 keep the verified write-footprint and reference graph.

Scope: CVE-2026-112688 (Dolby Vision RPU ext-metadata-block overruns in CoreMedia) consumed by
`CA::HDRProcessorInternal::tonemap_surface_internal` in backboardd.
Binaries: QuartzCore 27.0 (24A435)
`<workdir>/qc_ext/QuartzCore`
(`__TEXT` 0x1843e7000-0x1847e38a8); CoreMedia 27.0
`cve_groups/05_coremedia_112688/extracted/24A435/CoreMedia`; IOSurface 27.0
`<firmware>/24A435__iPhone17,5/IOSurface`;
dyld cache `.../24A435__iPhone17,5/dyld_shared_cache_arm64e*`.
Tools: zword MCP (own store), `ipsw dyld` 3.1.748, Cupertino MCP (Apple docs mirror).

---

## 0. Verdict (v2)

| question | answer |
|---|---|
| OBJECT-REUSE ACE | **no** - no reachable swap yields a capability |
| TYPE-CONFUSION-READ (cache address as x22) | **yes** - reachable and controlled, but it is a read/fault primitive, not a capability |
| References actually controlled by the overflow | **x22** (fully, 16-bit granularity) and **x21** (fully, but dead on arrival) |
| `[sp+0x98]` / `[sp+0x38]` controlled? | **no** - only reachable at array-A index 8 / 11, which this overflow cannot produce (section 1.3) |
| dyld-cache slide | **per boot**, shared by all processes; 15-bit entropy (`CACHE_SLIDE.md`). Cache addresses are computable from our app; app-private heap/stack is still per-launch |
| Best cache target found | `A=0x1e8ffa730 -> p=0x1845fec40 -> T=0x25503237f` - faults in `copySniffKeyFromStruct` (`[T+0x78]` invalid). No non-faulting target in the bounded search |
| Observable consequence | backboardd crash (deterministic for a bad target) / possible hang (lock word) / silent transient lock write. Nothing is returned to the app |
| CAPABILITY | **no** (no memory disclosure to the app, no code execution, no task port) |

The blocker is no longer the slide. It is that every consumer treats x22 as an object argument of
a C API (`IOSurfaceCopyValue`, `IOSurfaceGetID`, the accelerator), never as an isa/vtable, and
the type-confused fields are either internal or fault before anything useful happens.

---

## 1. The overflow's write footprint (VERIFIED, corrects two premises)

Function: `CA::HDRProcessorInternal::tonemap_surface_internal`, QuartzCore 27.0
`0x1845ed340`-`0x1845eef3c` (zword `function_at`). It calls `CMGetDMVersionLevelFromRPU`
indirectly at `0x1845ed888` (`blraaz x20`, x0 = RPU CFData x27), through
`__ZZL38getCMGetDMVersionLevelFromRPUSymbolLocvE3ptr_0` (`0x1e3fd8268`).

CoreMedia callee (24A435 `0x18efbf940`) frame (zword `instructions_at`):

```
0x18efbf944  stp x22, x21, [sp, #-0x30]!   ; x22=E-0x30, x21=E-0x28   (E = tonemap's sp at the call)
0x18efbf948  stp x20, x19, [sp, #0x10]     ; x20=E-0x20, x19=E-0x18
0x18efbf94c  stp x29, x30, [sp, #0x20]     ; x29=E-0x10, x30=E-0x8
0x18efbf968  sub sp, sp, #0x7, lsl #12
0x18efbf96c  sub sp, sp, #0x3c0            ; C = E-0x73f0
0x18efbf974  add x21, sp, #0xc             ; struct base SB = C+0xc = E-0x73e4
0x18efbf97c  mov w1, #0x73b4
0x18efbf980  bl   __platform_bzero        ; struct size 0x73b4 -> SB+0x73b4 = E-0x30 = saved x22
```

So the metadata struct ends exactly at saved x22: `x22 = SB+0x73b4`, `x21 = SB+0x73bc`,
`x20 = SB+0x73c4`, `x19 = SB+0x73cc`, `x29 = SB+0x73d4`, `x30 = SB+0x73dc`.

### 1.1 Array A (block-id 1) write sites (INHERITED bug A + VERIFIED instruction span)

`count_A = [SB+0x7334]`, stride 28, cap 4, increment skipped when `count > 3`
(`0x18eed3624 cmp w8,#3; 0x18eed3628 b.hi`) - the 5th block keeps index 4 forever.

Site 1 (`0x18eed3650`): `x11 = SB+0x7338+(count*28+4)`; writes 7 B at `x11..x11+6`.
Site 2 (`0x18eed416c`-`0x18eed4194`): 8 halfwords at `x10+8..x10+0x17`,
`x10 = SB+0x7338+(count*28+4)`.

At count = 4: site 1 writes `SB+0x73ac..0x73b2`; site 2 writes `SB+0x73b4..0x73c3` =
**saved x22 (0x73b4-0x73bb) and saved x21 (0x73bc-0x73c3), all 16 bytes, as 8 parsed u16
fields** (`SPullAlways` results living at parser `[sp+0x10..0x2f]`). x20/x19/x29/x30 are
untouched. The halfwords are attacker-influenced; the exact grammar constraints on each u16 are
the RPU grammar's (INHERITED, `DV_RPU_GRAMMAR.md`).

### 1.2 Premise correction A - "saved x21/x22"

Both are overwritten. But x21 is dead after the return: the first read of x21 in tonemap is
`0x1845ee068 ldp x20,x21,[sp,#0x68]`, which overwrites it. x22 has no write until the epilogue
(`0x1845ee560`) and is consumed live. `x20` is not touched (the index-4 span ends at 0x73c3).

### 1.3 Premise correction B - `[sp+0x98]` / `[sp+0x38]` are NOT reachable

Any parser write is at `SB+0x71dc` (B), `SB+0x726c` (C) or `SB+0x7338` (A) plus a non-negative
index offset; the lowest address is `SB+0x71dc = E-0x208`, still below E. The tonemap slots are at
`E+0x38` and `E+0x98` (above E), i.e. above every possible write.

With array A at index i, site 1 writes 7 B at `E + (i*28 - 0xa8)` and site 2 writes 16 B at
`E + (i*28 - 0xa0)`:

| index | spans | hits |
|---|---|---|
| 4 | site2 E-0x30..E-0x21 | saved x22, x21 (the actual bug) |
| 5 | site2 E-0x14..E-0x05 | saved x29, low half of LR (PAC failure at `retab`) |
| 8 | site1 E+0x38..E+0x3e; site2 E+0x40..E+0x4f | `[sp+0x38]` (site 1) |
| 11 | site2 E+0x94..E+0xa3 | `[sp+0x98]` (bytes 0x98..0x9f) |

Index 8/11 requires controlling `count_A`. The only corruption of `count_A` found is array C
element 5 (count_C pinned at 5): `0x18eed3ca0` writes `SB+0x7320..0x7341`, so
`[SB+0x7334..0x7337]` = `08 08 80 80` = **0x80800808**, not 8 or 11. The next array-A block then
computes `x11 = E + 0xE0E00E038` (canonical, unmapped) -> deterministic crash, not control.
Array B is pinned at index 8 and cannot reach `count_A` either.

> The `[sp+0x98]`/`[sp+0x38]` primitives of `18_coremedia_ace/QUARTZCORE_CONSUMER.md` §5/§10 are
> real code sequences but **not reachable** through this overflow: SHAPE-UNREACHABLE.

---

## 2. Object references consumed after the return (VERIFIED consumer sites)

| ref | slot | object | post-call operations | resolved API |
|---|---|---|---|---|
| x22 | register (restored from CM save) | `__IOSurface*` #2 | `0x1845edc18 x0=x22`; `0x1845edf40 x0=x22`; `0x1845ee120 x3=x22`; `0x1845ee480 x1=x22` | `IOSurfaceCopyValue`, `IOSurfaceGetID`, unresolved stub, `IOSurfaceAcceleratorTransformSurface` |
| x21 | register (restored from CM save) | `SP+0xb0` stack HDR-config buffer at call time | none (first read `0x1845ee068` overwrites) | - |
| C | `[sp+0x98]` | `this` = `CA::HDRProcessorInternal*` | `+0x14` lock/unlock; `0x1845ee444 ldr x8,[x28,0x58]`; `0x1845ee450 ldaddal`; `0x1845ee470 ldr x0,[x8,0x10]`; `0x1845ee4cc blraaz` | `os_unfair_lock_lock/unlock`; `CA::IOSAManager` refcount; `CA::release_hdr_iosa_param` |
| A | `[sp+0x38]` | `CA::Render::Update*` | `0x1845ee178 +0x244++`; `0x1845ee4ac +0x240++`; `0x1845ee5a0` bit-54 set at `+0x5d8` | plain data fields |
| `[sp+0x68]` / `[sp+0x70]` | stack | `CA::CASharedEvent*` #1 / #2 | `0x1845ee160` / `0x1845ee148` x2 -> `0x1846ccc64`; `[+0x20]`, get_wait_value / inc_signal_value | `CA::L::shared_event_submit` |
| `[sp+0x78]` | stack | `CFDictionaryRef` (IOSurfaceCopyAllValues) | `CFRelease` `0x1845ee528` | `_CFRelease` |
| `[sp+0xa0]` | stack | `CFMutableDictionaryRef` (`objc_alloc_init`) | `setObject:forKeyedSubscript:`; `objc_release` `0x1845ee5b0` | ObjC msgSend stub / `objc_release` |
| `[sp+0x88]` | stack | `HDRConfigurationParameters&` | `0x1845ed910 str s1,[x8,0xc]`; `0x1845eda0c ldr w2,[x8,0xc]` | plain struct |
| `[sp+0x90]` | stack | `int*` out | `0x1845ee1d0 str w19,[x8]` | plain |
| `[sp+0x60]` | stack | autorelease pool | `0x1845ee534 _objc_autoreleasePoolPop` | - |
| x26 | register | `float*` out | `0x1845ed918 str s0,[x26]` | plain |
| RPU CFData | x0 at call | `CFDataRef` from IOSurface attachment | `CFDataGetLength` (`0x1900caa50`), `CFDataGetBytePtr` (`0x1900caa40`), `FigHEVCBridge_GetRPUMetadata` (`0x18efdfa0c`) | no type check - section 4.1 |

Dispatch audit: none of these is dispatched through its isa/vtable. They are direct `bl` to
stubs, plain field accesses, or the single `blraaz` whose target is
`paciza(CA::release_hdr_iosa_param)` produced at `0x1845ee45c` **after** the overflow, so it is
neither corruptible nor forgeable.

The callers do not rescue the saved registers: in `tonemap_surface` (`0x1846cd0d8` /
`0x1846cd130`) `x21` is overwritten by `0x1846cd134 mov x21,x0` and `x22` is reloaded at
`0x1846cd1c8` before any use; in `create_surface_with_forward_dm` (`0x1845f0300`) x22 is
reloaded at `0x1845f036c` before `0x1845f06a0 ldrb w8,[x22,0x51]`.

---

## 3. The one live controlled reference: x22

x22 is fully rewritten (4 halfwords) from parsed RPU fields. It is then used only as an object
argument:

1. `IOSurfaceCopyValue(x22, key@0x1e901a580)` -> CFType -> `_CA_CFFloatValue` (`0x1845115cc`) ->
   `CFRelease`.
2. `IOSurfaceGetID(x22)`.
3. `x3` to `0x18801a160` (unresolved stub - accelerator helper; INHERITED).
4. `IOSurfaceAcceleratorTransformSurface(accel, x22, x24, ...)` at `0x1845ee49c`.

No store through x22, no `ldr xN,[x22+off]; blraaz xN`, no ObjC message to x22. The halfwords
are full 64-bit expressible (four independent u16 fields), so this is not a partial overwrite:
the attacker chooses the whole address.

---

## 4. Reuse pairs and what swapping changes

Legend: [R] reachable, [U] unreachable via this overflow.

### 4.1 [R] CFData (intended) vs any other CFType under `kHDRProcessingDolbyVisionRPUDataKey`

The RPU value is an IOSurface attachment. `CFDictionaryGetValue` returns it (tonemap
`0x1845ed49c`), it is only null-checked (`0x1845ed7cc cbz x27`), and CM does
`CFDataGetLength(x0)` then `CFDataGetBytePtr(x0)` with no `CFGetTypeID` check (VERIFIED). CFData
reads its length at `+0x10` and its byte pointer at `+0x18`; a CFString keeps different things
there (constant vs heap strings differ again - to be measured, not asserted). Any non-CFData
object hands the parser a foreign (length, pointer) pair, with **no overflow and no address
knowledge** needed to choose the object type.

- Capability delta: CF class/callbacks and layout change; the parser consumes foreign memory as
  a bitstream.
- Consequence: controlled-pointer OOB read feeding the parsed counts that drive the A/B/C
  writes; ACE potential UNKNOWN.
- Addressability: the object choice needs no address; validity of the resulting pointer in
  backboardd still needs a leak (or a cache target, section 5).

### 4.2 [R] IOSurface #2 (x22) vs IOSurface #1 (x24) or another client's IOSurface

Same class, different instance. Swap changes which surface is read (`CopyValue`, `GetID`) and
which surface is the source/destination of `TransformSurface`. Capability: cross-client surface
data access at most - no isa change, no method upgrade. The address of a cache-resident object is
computable (section 5); another client's IOSurface is a heap object and is not.

### 4.3 [R] IOSurface (x22) vs any cache object

`IOSurfaceCopyValue` reads `impl = *(void**)(*(void**)(x22+8))` (section 6). A cache address can
be chosen exactly (section 5), so the type confusion is reachable; what it yields depends on the
cache bytes at `impl`. Bounded search result: section 6.1.

### 4.4 [R] CASharedEvent #1 vs #2 (`[sp+0x68]` vs `[sp+0x70]`)

Different event objects signalled at `0x1846ccc64`. No capability change; not corruptible anyway
(the slots are at E+0x68 / E+0x70, above every write the parser can make without count_A control).

### 4.5 [U] `this` (CA::HDRProcessorInternal) vs another CA object with `CA::IOSAManager*` at `+0x58`

At `0x1845ee444`: `D = [this+0x58]`, `ldaddal [+0x18]`, then `D` is handed to
`release_hdr_iosa_param` (unref + `objc_release`). A shared singleton IOSAManager (high refcount)
vs a per-client one (refcount 1) changes the outcome: the singleton swap is harmless, the
per-client swap can over-release on the destroy path. Unreachable - `[sp+0x98]` needs index 11.

### 4.6 [U] `CA::Render::Update` (A) vs another Update/object with `+0x240/+0x244/+0x5d8`

A shared Update vs a per-client Update changes whose refcount and flags are twiddled.
Unreachable - `[sp+0x38]` needs index 8.

### 4.7 [U] CF singletons vs per-client CF objects on the CFRelease path

The `kHDRProcessing*Key` CFStrings are constant (immortal) singletons - CFRelease is a no-op -
while the attachment dictionary and RPU data are per-client heap objects with a real CFRelease.
Swapping `[sp+0x78]` for a singleton makes cleanup a no-op; swapping it for another client's
object is an over-release -> UAF. Unreachable - `[sp+0x78]` needs index 10.

---

## 5. The slide question (REASSESSED - per boot, not per process)

`CACHE_SLIDE.md` (HIGH confidence, same directory) settles this: the kernel picks the shared
region slide once per boot (`read_random() % maxSlide`, `SLIDE_AMOUNT_MASK` = 16 KB granule on
arm64e) and every process reuses it (`__shared_region_check_np`). On-device evidence: 60 reports
from one 42-hour boot (`bootSessionUUID D6E8BC83-...`) all show `sharedCache.base = 0x19C408000`
for both the sandboxed app `Poc` and the daemon `videocodecd`; the backboardd probe run logged
the same slide `0x1C408000` for QuartzCore/UIKitCore/CoreVideo/IOSurface. Max slide is
`0x20000000` = 2^15 possible boot slides. Per-launch ASLR applies to the app's own Mach-O, not to
cache images.

Consequences:

- **Cache addresses are computable from our app.** `app_cache_addr = unslid_vmaddr + slide`,
  with the slide readable in-process from any cache image (e.g. `dladdr()`), and identical in
  backboardd on the same boot. Example: QuartzCore 27.0 `tonemap_surface_internal` is
  `0x1845ed340 + 0x1C408000 = 0x1A09F5340` on that boot.
- **App-private addresses (heap, stack) are still unknown** without a leak, because those
  images are randomized per launch.
- PAC keys remain per process, so signed pointers cannot be transplanted between processes even
  with a known address. x22 is a plain data pointer, so that limit does not apply to it.

So the answer to "can we address cache objects at all without a leak?" is **yes** for cache
objects (the slide is a boot-wide constant we can read), and **no** for backboardd's heap/stack.

---

## 6. IOSurface field map and the controlled target

### 6.1 Fields read (VERIFIED, IOSurface 27.0)

`_OBJC_IVAR_$_IOSurface._impl` = **8** (`__DATA.__objc_ivar` at cache `0x1e5d2f714`; the
`otool -s __DATA __objc_ivar` words at `0x1e5d2f710` are `00000070 00000008`). `_impl` is a
pointer, so the access is double-indirect.

`IOSurfaceCopyValue` (`0x1c2846524`):
```
0x1c2846528  adrp x8, 0x1e5d2f000
0x1c284652c  add  x8, x8, #0x714            ; &_OBJC_IVAR_$_IOSurface._impl
0x1c2846530  ldrsw x8, [x8]                 ; = 8
0x1c2846534  add  x8, x0, x8
0x1c2846538  ldr  x0, [x8]                  ; impl = *(void**)(x22+8)
0x1c284653c  b    IOSurfaceClientCopyValue
```

`IOSurfaceClientCopyValue` (`0x1c2846544`), with `impl` in x0 and the CFString key in x1:
```
0x1c2846578  ldr  x8, [x0, #0x78]          ; field 0x78
0x1c284657c  add  x1, x8, #0x34            ; sniff table at 0x78+0x34
0x1c2846588  bl   _copySniffKeyFromStruct  ; reads *(x1 ...) - first dereference of 0x78
0x1c2846598  add  x0, x19, #0x28
0x1c284659c  bl   <lock>                   ; os_unfair_lock_lock(impl+0x28)
0x1c28465a4  bl   IOSurfaceClientUpdateNonBulkValueCache
0x1c28465a8  ldr  x0, [x19, #0x10]         ; CFDictionary at impl+0x10
0x1c28465ac  cbz  x0, ...                  ; if 0: unlock, return 0
0x1c28465b4  bl   _CFDictionaryGetValue    ; (impl+0x10, key)
0x1c28465b8  ...
             (retain the returned CFType, unlock, return it)
```

`IOSurfaceGetID` (`0x1c2844360`) -> `IOSurfaceClientGetID` (`0x1c28446d0`):
```
0x1c28446d4  ldr w0, [x0, #0x88]           ; 32-bit ID at impl+0x88
```

So pointing x22 at a chosen cache address A consumes, in order:
`p = [A+8]`, `impl = [p]`, `[impl+0x78]` (dereferenced at +0x34), `[impl+0x28]` (lock),
`[impl+0x10]` (CFDictionary), `[impl+0x88]` (ID).

### 6.2 Concrete target search (bounded)

Method: a forward scan over every 8-aligned A in the writable segments of QuartzCore and
IOSurface, decoding cache chained fixups for both hops (bind entries skipped because their
runtime value is not static), then classifying T = [p] by `[T+0x78]`, `[T+0x10]`, `[T+0x28]` and
the protection of `T+0x28`. Script: session temp `scan_reuse.py` / `scan2.py` (reproduce section).

- 73,708 A positions scanned, 10,062 decode to a valid (p, T) chain.
- **All 10,062 fault at the sniff step**: `[T+0x78]` is not a readable pointer (often 0 or code
  bytes), so `copySniffKeyFromStruct` dereferences an unmapped address before the lock or the
  dictionary lookup is reached.
- Concrete chain: `A=0x1e8ffa730 -> p=0x1845fec40 -> T=0x25503237f`,
  `[T+0x78]=0x600dce6f00e400f2` (invalid), `[T+0x10]=0x690c09ea28013fd2` (invalid),
  `[T+0x28]=0xefff081e` (non-zero, and the page is r-x), `[T+0x88]=0x9f07f9f1`.
  At runtime A = 0x1e8ffa730 + slide; outcome: fault in `copySniffKeyFromStruct`
  (backboardd crash / DoS).
- No target with a valid `[T+0x78]` and `[T+0x28]==0` (the non-faulting class) was found in this
  bounded region. The search is not exhaustive: binds were skipped and T was only reachable
  through A in two images' data.

### 6.3 Consequence and capability

For a chosen A the observable outcomes are:

| target class | consequence |
|---|---|
| `[T+0x78]` invalid (all found) | fault in `copySniffKeyFromStruct` -> backboardd crash (DoS) |
| `[T+0x78]` valid, `[T+0x28]` non-zero and writable | `os_unfair_lock_lock` spins/waits on a garbage owner -> hang (DoS) |
| `[T+0x78]` valid, `[T+0x28]` zero and writable, `[T+0x10]==0` | silent lock/unlock (tid then 0) on a cache word - transient, no lasting change |
| `[T+0x78]` valid, `[T+0x10]` a real CFDictionary | `CFDictionaryGetValue` + retain/release of a legitimate cache object; the value only feeds internal HDR float fields |

None of these returns data to the app: the ID from `GetID` is used internally (logging /
comparison), the copied CFType becomes a float in the HDR configuration, and output pixels go to
the destination surface through the accelerator. The crash/hang is the only externally visible
effect, i.e. a denial of service, not a capability.

---

## 7. Grade and falsifiers

**OBJECT-REUSE ACE: no.**
**TYPE-CONFUSION-READ: yes** (x22 is fully controlled and cache addresses are computable), but
**CAPABILITY: no** - the reachable effects are fault/hang/silent-transient, with no memory
disclosure to the app and no code execution.

- The controlled reference x22 is consumed by IOSurface C APIs, not by isa/vtable dispatch.
- The only indirect call is PAC-signed after the overflow.
- `[sp+0x98]` / `[sp+0x38]` reuse primitives are unreachable (index 8/11 not attainable).

Falsifiers that would change the grade:
1. A cache target T with a valid `[T+0x78]`, a CFDictionary at `[T+0x10]` that contains the
   fixed key `0x1e901a580`, and a value whose class gives a capability on retain/release - not
   found; a full-cache (not two-image) search is the next step.
2. Any path that returns the confused value to the app (log read, surface content) - none found.
3. A downstream use of the accelerator call (`0x1881506c0`) where the confused x22 yields a
   write to attacker-chosen memory - not analyzed yet.
4. Proof that `count_A` can be set to 8/11 - not found (section 1.3).

Next experiments (own-process Mac receipts): attach a CFString/CFArray instead of CFData to the
RPU key and run the macOS 27.0 CoreMedia twin under lldb (`rpuprobe` harness from
`cve_groups/05_coremedia_112688/scripts/`), recording `CFDataGetLength`/`CFDataGetBytePtr`
results; and extend the target scan to the whole cache with a bind-resolving decode.

---

## 8. Receipts

zword (QuartzCore_27_0):
- `function_at 0x1845ed340` -> extent 0x1845eef3c.
- `instructions_at` prologue 0x1845ed340..0x1845ed3cc; `0x1845ed888` (the `blraaz x20` RPU call);
  `0x1845edc18`, `0x1845edf40`, `0x1845ee120`, `0x1845ee480`, `0x1845ee4cc`,
  `0x1845ee550..0x1845ee578` (epilogue + retab).
- `callers 0x1845ed340` -> 0x1845ef74c, 0x1846ccf0c.
- `instructions_at 0x1846cd0a0..0x1846cd184`, 0x1845f0300.. for caller liveness.

zword (CoreMedia_27_0):
- `instructions_at 0x18efbf940..0x18efbf9dc` (frame, struct base/size, epilogue).
- `function_at 0x18efdfa0c` -> `_FigHEVCBridge_GetRPUMetadata`.

zword (IOSurface_27_0):
- `find_function` -> `IOSurfaceCopyValue` 0x1c2846524, `IOSurfaceClientCopyValue` 0x1c2846544,
  `IOSurfaceGetID` 0x1c2844360, `IOSurfaceClientGetID` 0x1c28446d0,
  `IOSurfaceAcceleratorTransformSurface` 0x1c2850f30.
- `instructions_at` on each; `decompile 0x1c2846524`, `0x1c2846544`.

ipsw dyld (27.0 cache):
- `info` -> Shared Region 0x180000000, Max Slide 0x20000000 (15-bit entropy).
- `a2s 0x1e5d2f714` -> `_OBJC_IVAR_$_IOSurface._impl` (`__DATA.__objc_ivar`).
- `disass --vaddr` stub names: 0x18813b710 `_os_unfair_lock_lock`, 0x188138580
  `_os_unfair_lock_unlock`, 0x18813b6b0 `_os_log_type_enabled`, 0x188138010
  `__Block_object_dispose`, 0x188139910 `_objc_alloc_init`, 0x188150700 `_IOSurfaceCopyAllValues`,
  0x188140e70 `_CFDictionaryGetValue`, 0x188141450 `_CFRelease`, 0x188139930
  `_objc_autoreleasePoolPush`, 0x188139920 `j__objc_autoreleasePoolPop`, 0x188150770
  `_IOSurfaceGetBulkAttachments`, 0x18814ccf0 `_IOSurfaceGetPixelFormat`, 0x18813b460
  `_objc_release_x8`, 0x1881506c0 `_IOSurfaceAcceleratorTransformSurface`, 0x18814ccb0
  `_IOSurfaceCopyValue`, 0x1881507f0 `_IOSurfaceGetID`, 0x18813a550 `__os_log_error_impl`,
  0x188150cb0 `__ZdlPv`, 0x188141550 `_CFRunLoopRemoveSource`.
- `disass --vaddr 0x1900caa50` -> `_CFDataGetLength`, `0x1900caa40` -> `_CFDataGetBytePtr`,
  `0x1900cc250` -> `__platform_bzero`.

Cupertino (Apple docs mirror):
- `apple-docs://kernel/dyld-shared-cache-loadinfo` and `-v2` (fields `sharedCacheSlide`,
  `sharedCacheSlidFirstMapping`, `sharedCacheUnreliableSlidBaseAddress`).
- `apple-docs://kernel/dyld-chained-ptr-arm64e-shared-cache-rebase` (`runtimeOffset`).

Repo docs: `CACHE_SLIDE.md` (per-boot slide, HIGH confidence), `cve_groups/05_coremedia_112688/
FINDINGS.md` (array A/B/C geometry, struct size, saved-register escape),
`18_coremedia_ace/QUARTZCORE_CONSUMER.md` (consumer sites, leak grade, process),
`DV_RPU_GRAMMAR.md`.

Reproduce the target scan: session temp `scan_reuse.py` (pure Python, two-image forward scan)
and `scan2.py` (numpy variant) with `/opt/homebrew/bin/python3.14`; they parse the subcache
headers for vaddr ranges and decode arm64e chained fixups.
