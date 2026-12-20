# ALL_LIB_UNSIGNED_CALLS — plain `blr`/`br` across every library on the backboardd HDR path

> AI-generated security research (same notice as `AGENTS.md`). Authorized research on the
> project owner's hardware and Apple's publicly-shipped firmware, coordinated disclosure.
> Static analysis only. Addresses are **unslid VM addresses** from the 27.0 RC dyld cache
> (24A435); every claim is tied to an instruction address and should be re-verified.

**Question.** After the DV RPU overflow we control saved `x21`/`x22` (plain data pointers)
and some stack slots. Is there a **non-PAC indirect call** (`blr xN` / `br xN`, not
`blraa*`/`braa*`/`brab*`) in any library on the HDR path that this corruption could redirect?

**Short answer.** **No.** Across the ten images scanned there is **not a single plain `blr`**.
Every plain `br` (189 sites) is the same compiler switch-dispatch idiom:

```
ldrsw  x16, [x17, x16, lsl #2]   ; 32-bit signed offset from a table
adr    x17, <here>              ; table entry is relative to this address
add    x16, x17, x16
br     x16
```

The table base is built with `adrp/add` into `__TEXT` (`r-x`, initprot 5) and the index is
clamped by `cmp` + `b.hi` + `csel x16, x16, xzr, ls`. The branch target is therefore
`adr_base + sign_extended(table[clamped_index])` — a set of addresses inside the function's
own text. No `br` register is ever loaded from a writable object field, a dispatch object,
a CF callback table, a vtable or a GOT slot.

**Grade: `UNSIGNED-CALL-REACHABLE: NO`** (for a redirectable non-PAC indirect call).

---

## 1. Inputs and method

Cache: `<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e`
(+ subcaches), image set extracted with `ipsw dyld extract`.

| Image | Plain `blr` | Plain `br` | Authenticated indirect (`blraa*`/`braa*`) | Key-B (`brab*`) |
|---|---|---|---|---|
| IOSurfaceAccelerator.framework | 0 | 0 | 1 | 0 |
| IOSurface.framework | 0 | 1 | 32 | 0 |
| CoreFoundation | 0 | 50 | 2194 | 0 |
| Metal | 0 | 56 | 1360 | 0 |
| MetalTools | 0 | 7 | 220 | 0 |
| IOKit | 0 | 61 | 329 | 0 |
| libdispatch.dylib | 0 | 4 | 212 | 0 |
| libsystem_kernel.dylib | 0 | 5 | 193 | 0 |
| libsystem_pthread.dylib | 0 | 0 | 29 | 0 |
| libsystem_malloc.dylib | 0 | 5 | 821 | 0 |

Method:

1. `zword search-insns <image> "blr"` and `"br"` on each extracted Mach-O (dyld-cache views
   are not supported by that tool, so images were extracted first). Counts cross-checked
   against `llvm-objdump -d`.
2. For every `br`, a backwards def-use walk in the disassembly found the instruction that
   last wrote the branch register, then the `adrp/add` that builds the table base.
3. Every table base was checked against the image's segment map from `otool -l`
   (executable + not writable). Result: **0 of 189** table bases fall outside an
   executable segment.
4. Every branch register resolved to `ldrsw` (no `ldr` of a function pointer, no `mov`
   from an argument, no `ldp` from a stack slot). Result: **189/189** are table loads.

## 2. The sites, ranked by reachability from the HDR path

Reachability is judged from the HDR path
(`CA::HDRProcessorInternal::tonemap_surface_internal` → `IOSurfaceAcceleratorTransformSurface`
→ AppleM2ScalerCSCDriver, plus CoreMedia RPU parsing).

**Rank 1 (closest, still not redirectable) — IOSurface, `_createTransferFunctionFromStruct`, `0x1c284b7e0`.**

```
1c284b7b0:  ldrb   w8, [x0, #0x3c]        ; transfer-function enum from the surface struct
1c284b7b4:  cmp    w8, #0x12
1c284b7b8:  b.hi   ...                     ; out of range -> other block
1c284b7c4:  cmp    x16, #0x12
1c284b7c8:  csel   x16, x16, xzr, ls       ; clamp to 0..0x12
1c284b7cc:  adrp   x17, 0x1c284b000       ; __TEXT
1c284b7d0:  add    x17, x17, #0x8dc
1c284b7d4:  ldrsw  x16, [x17, x16, lsl #2]
1c284b7d8:  adr    x17, 0x1c284b7d8
1c284b7dc:  add    x16, x17, x16
1c284b7e0:  br     x16                    ; 19 bounded switch targets
```

This is the transfer-function/tone-mapping switch, the closest thing to the HDR path in the
whole set. Caller: `__insertAllKeysFromStruct` (`0x1c284addc`, call site `0x1c284af28`).
Even with `[x0+0x3c]` fully attacker-controlled the index is clamped to 0..18, so the target
stays inside the case set. The function returns with `retab` (PAC-authenticated return),
not a plain `ret`.

**Rank 2 — CoreFoundation switch tables** (50 sites; e.g. `0x180602910` in
`__CFStringAppendFormatCore`, `0x18061d4e4` in `__CFBinaryPlistCreateObjectFiltered`,
`0x18065028c` in `__NSGetSizeAndAlignment`). CF objects are reachable from the HDR/RPU
parsing paths, but every one of these is a character/format/plist switch, not a callback
dispatch. CF callbacks (runloop, dictionary, message port) go through authenticated
`braa*` forms.

**Rank 3 — libdispatch** (4 sites: `0x1aeb277b4` `_dispatch_queue_debug_attr`,
`0x1aeb2928c` `_dispatch_apply_with_attr_f.cold.3`, `0x1aeb294cc`/`0x1aeb29680`
`_dispatch_apply_attr_query.cold.*`). Queue/apply internals; the actual block invocation
is authenticated (`braaz`), not these switches.

**Rank 4 — Metal** (56 sites) and **MetalTools** (7 sites). These are GPU-API validation,
serialization and pixel-format switches. The HDR scaling path goes through
IOSurfaceAccelerator/M2Scaler, not through Metal's userspace dispatch; Metal is not in the
backboardd HDR processing path in any direct way.

**Rank 5 — IOKit** (61 sites, all in `IOHIDEvent*ValueWithOptions` accessors,
`IOCFUnserialize`, `IODPVideoLink*`), **libsystem_kernel** (5: `fcntl`,
`os_channel_attr_get/set`, `os_nexus_attr_set`), **libsystem_malloc** (5: xzone chunk
management). Generic infrastructure; switch tables over type/selector codes.

## 3. The one indirect call in the framework that actually does the HDR transform

IOSurfaceAccelerator has exactly one indirect branch, and it is authenticated:

```
286c32458:  adrp  x20, 0x2ce578000
286c3245c:  ldr   x8, [x20, #0x4e0]     ; callback count (global)
286c32464:  mov   x21, #0x0
286c32468:  adrp  x22, 0x2ce578000
286c3246c:  add   x22, x22, #0x4e8
286c32470:  ldr   x8, [x22, x21, lsl #3] ; callback pointer table[i]
286c32480:  blraaz x8                    ; PAC-authenticated, key A, zero modifier
286c32484:  add   x21, x21, #0x1
286c3248c:  cmp   x21, x8
286c32490:  b.lo  0x286c32470
```

Function `_log_msg` (`0x286c323cc`). `x21` is a loop counter bounded by the global count,
so the target is one of the registered signed log callbacks. It is a PAC-reuse question
(can a corrupted data pointer select a different *already-signed* function pointer?), not an
unsigned-call question, and is covered by the PAC-reuse material in `18_coremedia_ace/`.

## 4. What this means for the ACE-in-backboardd question

- Corrupting saved `x21`/`x22` or stack slots cannot reach an unsigned indirect call in these
  libraries, because there is none: no plain `blr`, and every plain `br` reads a 32-bit
  offset from a read-only text jump table with a clamped index.
- The only memory-indirect branches are `blraa*`/`braa*` (key A). All of them require a
  PAC-valid function pointer. A data-only write cannot forge one; it can at most attempt
  reuse of an existing signed pointer (separate line of work).
- The separate unsigned-transfer class is the plain-`ret` / saved-`x30` path
  (`UNSIGNED_LR.md`, `UNSIGNED_RET` §8), not a `blr`/`br` site. Most of these libraries end
  functions with `retab`, as seen in `_createTransferFunctionFromStruct`.

## 5. Caveats

- Counts are from the 27.0 RC (24A435) cache; the 27.2 build was not scanned here. The
  conclusion is a code-generation property (arm64e compilers emit authenticated indirect
  calls), so it is not expected to change, but it is not re-measured on 27.2.
- `blraa` counts include `__auth_stubs` thunks.
- The dyld-cache image views are unslid; functions were attributed from the Mach-O symbol
  table of each extracted image.
