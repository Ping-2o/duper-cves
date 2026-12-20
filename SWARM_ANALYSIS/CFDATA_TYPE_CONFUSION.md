# CFDATA_TYPE_CONFUSION - is the DV RPU attachment consumed as CFData without a type check?

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> project owner's Mac, in our own process only (a `dlopen` of the already-loaded system
> CoreMedia in a foreground test binary; no daemon, media service or shared service receives
> anything). Analysis / crash-oracle only. Every claim is tagged VERIFIED (receipt below),
> INHERITED (repo doc cited) or UNKNOWN; re-verify before trusting.

**Subject:** the RPU attachment consumed by `CA::HDRProcessorInternal::tonemap_surface_internal`
(QuartzCore, inside backboardd on iOS) - `IOSurfaceCopyValue(surface, kHDRProcessingDolbyVisionRPUDataKey)`
- and handed to CoreMedia as if it were a `CFDataRef`.
**Host:** this Mac, macOS 27.0 (26A5368g), arm64. CoreMedia is the macOS 27.0 twin of the
device's 27.0 CoreMedia (INHERITED: `DATA_ONLY_STATE.md` §1).
**Test sources** (not in the repo): `<workdir>/cf_tc/`
- `cftypes.m` - per-CFType `CFDataGetLength`/`CFDataGetBytePtr` probe, one forked child per case.
- `parser_probe.m` - feeds each CFType to the live `CMGetDMVersionLevelFromRPU` (valid 244-byte
  RPU payload from `amskiy/poc_coremedia_consumer.m`).
- `bp.py` - lldb breakpoint script capturing the argument and return value of each accessor
  call made by the parser.
- `mismatch_shape.m` - the hypothetical length/backing mismatch (a lying `NSData` subclass).
- `iosurface_types.m` - which CFType survives an `IOSurfaceSetValue`/`IOSurfaceCopyValue` round-trip.

---

## 0. Verdict

| question | answer | grade |
|---|---|---|
| Is there a CFGetTypeID / isKindOfClass check before the CFData use? | **No.** `CMGetDMVersionLevelFromRPU` is 165 bytes: one `cbz x19` null check, then `CFDataGetLength`, `CFDataGetBytePtr`, `FigHEVCBridge_GetRPUMetadata` | VERIFIED |
| TYPE-CONFUSION at the API boundary? | **Yes** - any CFType object is accepted and the two CFData accessors are called on it | VERIFIED |
| Mismatched (length, pointer) pair from a standard CFType? | **No.** Only the NSData family implements both selectors, and there the pair is consistent by construction | VERIFIED |
| Best case with a standard CFType | `CFString` gives an attacker-chosen **length** (`0x8fff`) and then throws on `-bytes` -> uncaught `NSInvalidArgumentException` -> **abort** | VERIFIED |
| `CFMutableData` with capacity > length | capacity is not exposed by any accessor; the pair is (length, buffer) and the buffer has >= capacity >= length bytes. No primitive | VERIFIED |
| Primitive from reachable types | **DoS only** (uncaught ObjC exception in the parsing process). No OOB read, no write, no length/pointer mismatch | VERIFIED |
| If a CFData-bridged object with `-length` > backing were reachable | OOB **read** of an attacker-chosen length at an object-chosen pointer (characterised, §6) - but the mismatch is normalised away at the IOSurface boundary (measured, §5) | shape only |

**TYPE-CONFUSION: yes.** **Resulting primitive: none beyond a crash** for every type that can
reach the RPU key today.

---

## 1. The consumer: no type check (VERIFIED)

`CMGetDMVersionLevelFromRPU` on this Mac, whole function (lldb `disassemble -n
CMGetDMVersionLevelFromRPU`; the run is in `cf_tc/cm_dis.txt`):

```
0x1992ef22c <+0>:   pacibsp
0x1992ef230 <+4>:   stp    x22, x21, [sp, #-0x30]!
...
0x1992ef25c <+48>:  mov    x19, x0                 ; the RPU argument
0x1992ef260 <+52>:  add    x21, sp, #0xc
0x1992ef264 <+56>:  add    x0, sp, #0xc
0x1992ef268 <+60>:  mov    w1, #0x73b4
0x1992ef26c <+64>:  bl     <platform_memset>      ; zero the 0x73b4 metadata struct
0x1992ef270 <+68>:  cbz    x19, 0x1992ef2b8        ; <-- the ONLY check: NULL
0x1992ef274 <+72>:  mov    x0, x19
0x1992ef278 <+76>:  bl     CFDataGetLength        ; stub 0x19bb258f0
0x1992ef27c <+80>:  mov    x20, x0                ; length
0x1992ef280 <+84>:  mov    x0, x19
0x1992ef284 <+88>:  bl     CFDataGetBytePtr       ; stub 0x19bb258e0
0x1992ef288 <+92>:  add    x2, sp, #0xc
0x1992ef28c <+96>:  mov    x1, x20                ; length
0x1992ef290 <+100>: bl     FigHEVCBridge_GetRPUMetadata   ; (ptr=x0, len=x1, out=x2)
```

There is no `CFGetTypeID`, no `CFDataGetTypeID` comparison, no `isKindOfClass:` anywhere in
the function. The RPU object is used as data purely on the strength of being non-NULL. This
matches the INHERITED consumer sites in `OBJECT_GRAPH_REUSE.md` §2/§4.1.

---

## 2. How the CFData accessors resolve on 27.x (premise correction)

`OBJECT_GRAPH_REUSE.md` §4.1 assumed "CFData reads its length at `+0x10` and its byte pointer at
`+0x18`". That is only the **non-ObjC** fallback path. The shipped implementation first asks
whether the object is ObjC and, if so, sends it a selector.

iOS 27.0 (24A435) dyld cache, CoreFoundation (VERIFIED, `ipsw dyld disass`):

```
_CFDataGetLength   0x18061ff28:
   tbnz x0,#0x3f, ...          ; tagged pointer -> objc path
   mov  w0, #0x14              ; CFData type ID
   bl   ___CF_IS_OBJC
   cbz  w0, loc_18061ff70      ; NOT ObjC -> ldr x0,[x19,#0x10] (raw length field)
   ... b 0x1880010d0
0x1880010d0: adrp x1, ... ; add x1, #0x7b8 ; length ; b _objc_msgSend

_CFDataGetBytePtr  0x18061ff80:  same shape
   ... b 0x188002390
0x188002390: adrp x1, ... ; add x1, #0x4b8 ; bytes  ; b _objc_msgSend
```

The macOS 27.0 build is structurally identical (lldb disassembly at the parser's call sites).
Every CF object tested here is ObjC-bridged, so `__CF_IS_OBJC` is true and neither `+0x10` nor
`+0x18` is ever read directly: the "length" is `-[obj length]` and the "pointer" is
`-[obj bytes]`. **Consequence:** the §4.1 idea that a foreign object's `+0x18` field (inline
attacker data) becomes the parser's byte pointer does not hold - there is no raw field read for
these objects.

---

## 3. Measured: each CFType through the parser (VERIFIED)

lldb breakpoints on `CFDataGetLength` / `CFDataGetBytePtr`, filtered to calls whose caller is
`CMGetDMVersionLevelFromRPU` (`cf_tc/bp.py`). "throws" = `NSInvalidArgumentException` from
`objc_msgSend` forwarding; the parser has no `@try`, so the process terminates with SIGABRT.

| value passed as the RPU | CF class | `-length` seen by parser | `-bytes` seen by parser | parser outcome |
|---|---|---|---|---|
| `CFData` (244-byte valid RPU) | `__NSCFData` | `0xf4` (244) | `obj+0x30` (valid) | proceeds, `FigHEVCBridge_GetRPUMetadata`, rc=0 |
| `CFString` ASCII `"RPU-ASCII"` | `NSTaggedPointerString` | `9` | **throws** | abort at CM+0x5c |
| `CFString` UTF-16 inline (10 chars) | `__NSCFString` | `0xa` | **throws** | abort at CM+0x5c |
| `CFString` long (0x8fff chars) | `__NSCFString` | `0x8fff` | **throws** | abort at CM+0x5c |
| `CFArray` (3) | `__NSArrayI` | **throws** | (not reached) | abort at CM+0x50 |
| `CFDictionary` (2) | `__NSDictionaryI` | **throws** | (not reached) | abort at CM+0x50 |
| `CFNumber` (0x4141) | `__NSCFNumber` | **throws** | (not reached) | abort at CM+0x50 |
| `CFMutableData` len RPU, cap 2x | CFData type 20 | `0xf4` | valid | proceeds, rc=0 |
| `CFMutableData` len 8, cap 0x1000 | CFData type 20 | `8` | valid (`obj+0x30`) | proceeds, rc=0 |
| `CFMutableData` len 0, cap 0x1000 | CFData type 20 | `0` | valid (`obj+0x30`) | proceeds, rc=0 |
| `CFBoolean` true | `__NSCFBoolean` | **throws** | (not reached) | abort at CM+0x50 |
| `CFNull` | `NSNull` | **throws** | (not reached) | abort at CM+0x50 |

Exact lldb lines for the three interesting rows:

```
case 0  [bp] CFDataGetLength(x0=0x1005a7dc0) called from CMGetDMVersionLevelFromRPU, returns to 0x1992ef27c
        [bp] CFDataGetLength -> x0=0xf4 (244)
        [bp] CFDataGetBytePtr(x0=0x1005a7dc0) ... returns to 0x1992ef288
        [bp] CFDataGetBytePtr -> x0=0x1005a7df0
case 3  [bp] CFDataGetLength(x0=0x769340c000) ... returns to 0x1992ef27c
        [bp] CFDataGetLength -> x0=0x8fff (36863)
        [bp] CFDataGetBytePtr(x0=0x769340c000) ... returns to 0x1992ef288
        *** Terminating app due to uncaught exception ... '-[__NSCFString bytes]: unrecognized selector'
case 8  [bp] CFDataGetLength(x0=0x100670210) ... -> x0=0x8 (8)
        [bp] CFDataGetBytePtr(x0=0x100670210) ... -> x0=0x100670240
```

Reading of the string rows: `-length` succeeds and returns the **character count** - for the
long string that is `0x8fff`, which passes any plausible minimum-length gate - but `-bytes` is
not implemented by NSString, so the parser never gets a pointer and never reads a byte of the
string. There is no path where a length is used as a read bound while the pointer is still
missing, so a string cannot produce an OOB read here.

---

## 4. The `capacity > length` case (VERIFIED, negative)

`__NSCFData`'s fields on this Mac are `+0x10` length, `+0x18` capacity, inline bytes at `+0x30`
(word dump: immutable `[.., len, len, 0, 0]`, mutable `[.., len, cap, 0, 0]`). Neither
`CFDataGetLength` nor `CFDataGetBytePtr` exposes `+0x18`: length returns `+0x10`, bytes returns
`+0x30`. With length 8 and capacity 0x1000 the parser sees `(8, obj+0x30)` and returns rc=0.
Capacity is strictly larger than length, i.e. the backing is larger than what the parser is
told - the safe direction. Additionally, IOSurface normalises mutable data to an immutable
`CFData` of exactly its length (§5), so capacity cannot even reach the consumer.

---

## 5. Reachability: what survives the IOSurface attachment boundary (VERIFIED)

`IOSurfaceSetValue(s, key, v)` then `IOSurfaceCopyValue(s, key)` on a scratch surface in our
own process (`cf_tc/iosurface_types.m`):

| set | read back |
|---|---|
| `CFData` | `CFData` (same length, bytes re-backed) |
| `CFString` | `CFString` (same content) |
| `CFArray` | `CFArray` |
| `CFDictionary` | `CFDictionary` |
| `CFNumber` | `CFNumber` |
| `CFBoolean` | `CFBoolean` |
| `CFMutableData` len 16 cap 0x1000 | plain `CFData`, len 16 (capacity lost) |
| lying `NSData` subclass, reported len 0x100000 | plain `CFData`, len 0x100000, **all 0x100000 bytes readable** |

Consequences:

1. The non-Data CF types **are** preserved as their real classes, so if an app can put one under
   the RPU key of a surface that backboardd tonemaps, the abort of §3 is reachable in
   backboardd. Whether an app can set that key on such a surface is not re-proven here (the HDR
   path's own existence implies the key is app-influenced; UNKNOWN).
2. A mismatched object is **re-backed** on the round trip: the length lie is kept but a buffer
   of that length is materialised, so the consumer sees a consistent pair. The consumer-side
   mismatch is therefore not reachable through this boundary.

---

## 6. Characterising the mismatch shape (hypothetical, NOT reachable)

A custom `NSMutableData` subclass overriding `-length` (0x100000) and `-bytes` (a 244-byte
buffer) is still a CFData by CF's own rules - `CFGetTypeID` returns 20 - and the parser accepts
it. Measured under lldb (`cf_tc/mismatch_shape.m 0x100000 nofork`):

```
LyingData: CFGetTypeID=20  CFDataGetLength=1048576  CFDataGetBytePtr=0x100008150 (real buf 244 bytes)
stop reason = EXC_BAD_ACCESS (code=1, address=0x100024000)
frame #0: libsystem_platform.dylib`_platform_memmove + 96   ; ldnp q0,q1,[x1]
```

That is an **OOB read of N at P**, read-only: N is fully attacker-chosen (`-length`), P is
whatever `-bytes` returns (also choosable by such a subclass), and the read happens inside
`FigHEVCBridge_GetRPUMetadata`'s copy of the RPU. No write is involved. But §5 shows such an
object does not survive the attachment boundary as a mismatch, so this is a shape
characterisation, not a reachable primitive.

---

## 7. Grade

- **TYPE-CONFUSION: yes** - the RPU is consumed as CFData with no type check (VERIFIED in the
  consumer's disassembly), and any CFType reaching the key is handed to `-length`/`-bytes`.
- **Primitive from reachable types: DoS only.** Every standard non-NSData CFType throws an
  uncaught `NSInvalidArgumentException` inside the parser - abort at CM+0x50 (`length`) or
  CM+0x5c (`bytes`). No mismatched (length, pointer) pair, no OOB read, no write.
- **The only mismatch shape** (length > backing) requires a lying NSData subclass; it yields a
  read-only OOB of a chosen length, and it is normalised away by IOSurface serialisation.
- This does **not** upgrade the `OBJECT_GRAPH_REUSE.md` §4.1 "CFType swap" beyond a crash: the
  swap changes the CF runtime class, but the accessors are ObjC selectors whose only dual
  implementation (NSData) keeps length and pointer consistent.

---

## 8. Receipts

- Consumer disassembly (this Mac): `cf_tc/cm_dis.txt`, `CMGetDMVersionLevelFromRPU` =
  `0x1992ef22c`, extent `+0..+164`, no `CFGetTypeID`; `CFDataGetLength` stub at `+76`,
  `CFDataGetBytePtr` stub at `+88`, `FigHEVCBridge_GetRPUMetadata` at `+100`.
- lldb accessor capture: `cf_tc/bp.py`, breakpoints `CFDataGetLength` (CoreFoundation
  `0x18c3a19a0` at runtime) and `CFDataGetBytePtr` (`0x18c3a1b64`); per-case output quoted in
  §3. Cases are selected with `parser_probe <index>` (forked sweep: `./parser_probe`).
- CF accessor probe: `cf_tc/cftypes.m` (word dumps: CFData `+0x10` length, `+0x18` capacity,
  bytes at `+0x30`).
- iOS 27.0 CoreFoundation: `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e`,
  `ipsw dyld disass --vaddr 0x18061ff28` (`_CFDataGetLength`), `--vaddr 0x18061ff80`
  (`_CFDataGetBytePtr`), `--vaddr 0x1880010d0` / `0x188002390` (`length` / `bytes` selectors
  into `_objc_msgSend`). The CoreMedia stub at `0x1900caa50` branches to
  `_CFDataGetLength` (`0x18061ff28`), matching `OBJECT_GRAPH_REUSE.md` §8.
- IOSurface round-trip: `cf_tc/iosurface_types.m`.
- Mismatch shape: `cf_tc/mismatch_shape.m`.
- INHERITED: `OBJECT_GRAPH_REUSE.md` §2/§4.1 (consumer sites, RPU from IOSurface attachment),
  `DATA_ONLY_STATE.md` §1 (Mac twin), `DV_RPU_GRAMMAR.md` (RPU envelope; the 244-byte control
  payload is from `amskiy/poc_coremedia_consumer.m`).
