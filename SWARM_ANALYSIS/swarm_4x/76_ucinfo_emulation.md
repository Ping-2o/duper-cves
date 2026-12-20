# 76 — UCInfo IOSurface: exact creation dictionary, ID flow and block pool

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Written by an autonomous agent; expect slop, re-verify.
> Authorized research on the owner's device and Apple's publicly-shipped firmware; coordinated-disclosure
> aim. Every claim cites an address, an instruction, a decompiled construct or an emulator receipt.
> Swarm agent 3/4: **static analysis + in-process emulation** (zword MCP `emulate_function`, read-only
> Mac, no device, no kernel calls, no kext loading, no sudo).
> Read-only inputs: `70_ucinfo_surface.md`, `66_submission_path.md`, `AGENTS.md`.
> **No existing document was modified.**

Binaries: `plug270` = `/System/Library/VideoCodecs/ave.videoencoder` 913.43 (24A435, our device build),
from `<samples>/dirtyslide/`; identical carve also at
`<repo>/amskiy/out/dsc_ace3/ave.videoencoder`.
VAs are the image's own `__TEXT` VAs.

Grades (project convention): **PROVEN** both-side instruction receipts for the exact claim;
**CONFIRMED** one-side instruction receipt + a named string/assert/symbol agreeing; **SHAPE** the shape
fits but a data-flow link cannot be proven from the artifacts; **REFUTED** the premise fails.

Unicorn is not installed on this Mac (`python3 -c "import unicorn"` → `ModuleNotFoundError`); the
emulation receipts below are from zword's built-in emulator (`emulate_function`), which runs the
plugin's own AArch64 code against a bounded in-process heap/stack. Nothing was executed against the
kernel.

---

## 0. Verdict up front

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Exact `IOSurfaceCreate` dictionary | A **mutable CF dictionary** with exactly **four SInt32 entries**, added in this order: `keyA = 0`, `keyB = 2`, `keyC = 0`, `keyD = round_up(N*0x11d68, 0x4000)` (= `0x1C0000` for N=0x19, `0x36C000` for N=0x31). `keyD` is **`kIOSurfaceAllocSize`** (proven by a shared GOT slot with `AVE_PixelBuf_CreateSurfacePool`'s alloc-size append). No `kIOSurfaceIsGlobal`, no purgeable, no plane info, no cache mode, no name in the dict. | **PROVEN** (structure, order, values, keyD); keyA–C names **SHAPE** |
| 2 | How is the surface named? | Not in the dict. After `IOSurfaceCreate`, the second `AVE_USurface::Create` overload calls an `IOSurfaceSetValue`-shaped KPI with a CFString built from the cfg name (`"UCInfo"`) — the surface carries the label but is not global. | **CONFIRMED** (CFString from name + SetValue-shaped call); KPI/key names **SHAPE** |
| 3 | Surface ID flow | `IOSurfaceGetID` → stored **only** into the `S_AVE_UCInParam_Start` struct at `+0x28` → handed to the kext by `AVE_UC_Start` → **zeroed at +0x28 on success**. No log, no XPC, no VT session attachment, no mach port. | **PROVEN** |
| 4 | Is the ID or memory app-visible? | The ID: **no** cross-process route (not global, no mach-port export, no XPC in the plugin). The memory: only if the plugin runs **in the app's task**; that is a runtime fact. | **PROVEN** (negative cross-process) / **SHAPE** (in-process premise) |
| 5 | Can the app choose a block index? | **No.** `AVE_DAL::Alloc` always asks for `0x11d68` bytes and `AVE_BlkBuf_Alloc` pops the head of a FIFO free list; the index is derived from the returned address by `Addr2Idx`. | **PROVEN** |
| 6 | Is block content copied back to app memory? | No new content: the block already **is** the plugin's mapping of the surface; the kext copies external→internal and writes only the **internal** block (`+0`, `+0xcb4`, `+0x998`). | **PROVEN** (code) / **SHAPE** (firmware) |
| 7 | What would an app need to write `UCInfo+0x12c4`? | Same-task as the plugin, obtain the surface (interpose `IOSurfaceCreate` or enumerate IDs), write all blocks' `+0x12c4`, and win a race against the plugin's per-frame fill. Every link is unproven. | **SHAPE** |

**One sentence:** the UCInfo surface is a plain, non-global, four-property IOSurface (`kIOSurfaceAllocSize`
is the only key we could name with proof) whose ID exists only inside the start parameter handed to the
kext, so an app can only reach its bytes through the unproven assumption that the codec plugin runs in the
app's own process.

---

## 1. Creation chain (instruction receipts)

### 1.1 `AVE_USL_Drv_Start` → `SetUpIPC`

`AVE_USL_Drv_Start` @ `0x2bd62e980`:

```
0x2bd62fcb0  bl   AVE_Enc_DecideInputQueueMaxCnt      ; returns 0x18 or 0x30
0x2bd62fcb4  mov  x9, x0
0x2bd62fc0  add  w1, w9, #0x1                         ; num  = queueMax + 1  (0x19 or 0x31)
0x2bd62fcc4  mov  w2, #0x1d68
0x2bd62fcc8  movk w2, #0x1, lsl #16                   ; size = 0x11d68
0x2bd62fccc  bl   AVE_DAL::SetUpIPC                    ; (dal, num, size)
```

`AVE_Enc_DecideInputQueueMaxCnt` @ `0x2bd64af78` (decompiled) returns `0x18` unless
`x2 == 1 && x3 == 1`, in which case it is `x4 > 0 ? 0x30 : 0x18` (and a `+0x18` variant for one branch);
`x1 == 2` forces `0x18`. So `N` is `0x19` or `0x31` blocks, exactly as 70 §1.1 recorded.

### 1.2 `AVE_DAL::CreatePool`

`AVE_DAL::SetUpIPC` @ `0x2bd6243b8` validates `num > 0 && size > 0` and calls `AVE_DAL::CreatePool`
@ `0x2bd64aa80`. Decompiled core:

```c
cfg   = AVE_GetSurfaceCfg(3);                              // gs_saAVE_SurfaceCfg[3]
ret   = AVE_CreateUSurface(dal->field_0, 0, num*size, cfg->field_8, &surf, x5, x6);
base  = AVE_USurface::GetAddr(surf, 0);                    // CPU VA of the surface
len   = AVE_USurface::GetSize(surf);
pool  = AVE_BlkPool::CreateWithMem(pool, 1, base, len, num, size, 0);
dal->field_10 = num; dal->field_14 = size;
dal->field_18 = surf; dal->field_20 = pool;                // m_pcUCInfoPool
```

### 1.3 `AVE_CreateUSurface` → `AVE_USurface::Create` → `CreateIOSurface`

`AVE_CreateUSurface` @ `0x2bd64a698` (instructions at the only `Create` call):

```
0x2bd64a710  mov  w2, #0x0          ; -> Create x2
0x2bd64a714  mov  w3, #0x2          ; -> Create x3
0x2bd64a718  mov  w4, #0x0          ; -> Create x4
0x2bd64a71c  mov  x5, x25           ; size = num*0x11d68
0x2bd64a720  mov  x6, x23           ; cfg->field_8
0x2bd64a724  mov  x7, x24           ; cfg->field_0  (name)
0x2bd64a728  bl   AVE_USurface::Create   ; 0x2bd64a344
```

`AVE_USurface::Create` @ `0x2bd64a344`:

```
0x2bd64a398  adrp x8, ...; ldr x8,[x8,#0x28]   ; vm_page_size pointer
0x2bd64a3a4  cmp  x8, #0x4, lsl #12
0x2bd64a3a8  mov  w9, #0x4000
0x2bd64a3ac  csel x8, x8, x9, hi                ; stride = max(page, 0x4000)
0x2bd64a3b0..bc  add/sub/neg/and                ; rounded = (size + stride-1) & -stride
0x2bd64a3c4  mov  x0, x22           ; width  = 0
0x2bd64a3c8  mov  x1, x23           ; height = 2
0x2bd64a3cc  mov  x2, x24           ; format = 0
0x2bd64a3d0  mov  x3, x27           ; alloc size = rounded
0x2bd64a3d4  bl   AVE_USurface::CreateIOSurface
```

`AVE_USurface::CreateIOSurface` @ `0x2bd649f6c` → `AVE_USurface::CreateDict` @ `0x2bd649c60`, then
calls the `IOSurfaceCreate`-shaped KPI (`sub_2c0105570`, in IOSurface.framework's cache range next to
`IOSurfaceGetID` @ `0x2c0102cd0`).

### 1.4 `CreateDict` (the dictionary)

Instructions:

```
0x2bd649c9c..cb4  CFDictionaryCreateMutable(0, 0, *g_2c8068268, *g_2c8068278)
                  ; 4-arg form: allocator, capacity, key callbacks, value callbacks
0x2bd649cc0..d4  keyA = *g_2c80737e0 ; AVE_CFDict_AddSInt32(keyA, x0 /*width*/, dict)
0x2bd649cdc..f0  keyB = *g_2c8073870 ; AVE_CFDict_AddSInt32(keyB, x1 /*height*/, dict)
0x2bd649cf8..d0c keyC = *g_2c8073898 ; AVE_CFDict_AddSInt32(keyC, x2 /*format*/, dict)
0x2bd649d10..d50 keyD = *g_2c80737c0 ; AVE_CFDict_AddSInt32(keyD, round_up(x3), dict)
```

`AVE_CFDict_AddSInt32` @ `0x2bd62378c` wraps the int in a CFNumber (`CFNumberCreate(..., 3
/*kCFNumberSInt32Type*/, &value)`, seen in the emulator) and adds it to the dictionary. There is **no
other** `AVE_CFDict_AddSInt32` call in `CreateDict` and no other property added anywhere on this path.

**Exact dictionary:**

| slot | key VA (GOT) | value passed | value at the UCInfo call | identity |
|---|---|---|---|---|
| A | `0x2c80737e0` | `x0` of CreateDict | `0` | dimension key, **unresolved** |
| B | `0x2c8073870` | `x1` | `2` | dimension key, **unresolved** |
| C | `0x2c8073898` | `x2` | `0` | format-shaped, **unresolved** |
| D | `0x2c80737c0` | `round_up(x3, max(page,0x4000))` | `0x1C0000` / `0x36C000` | **`kIOSurfaceAllocSize` (PROVEN)** |

Surface allocation sizes: `N=0x19` → `0x19*0x11d68 = 0x1BDF28` → `0x1C0000`;
`N=0x31` → `0x36A0E8` → `0x36C000`.

---

## 2. Emulation receipts (zword `emulate_function`)

The GOT page that holds the four keys (`0x2c8073000`) is **not covered by the carved Mach-O segments**
(`otool -l` on `plug270`: `__DATA_CONST` vmaddr `0x2c97da7f8`, `__AUTH_CONST` `0x2d28dd838`, `__DATA`
`0x2cdefa218`), so the key *pointers* cannot be read statically. The emulator was therefore fed the real
code with the GOT slots patched to distinct marker values (`0x2c80737e0→0x1001`, `0x2c8073870→0x1002`,
`0x2c8073898→0x1003`, `0x2c80737c0→0x1004`, each through a scratch cell because the code double-dereferences).
The **slot addresses are the real `adrp`+`ldr` operands**; only the pointed-to markers are synthetic.

Runs (`unknown_calls: stop`, `max_depth: 0`, `CFDictionaryCreateMutable` stubbed to return a fake dict):

| run | start | stop | x0 (key marker) | x1 (value) |
|---|---|---|---|---|
| 1 | `0x2bd649c60` (entry), args `(0x100,0x100,0x20,0x1000,&buf)` | `0x2bd649cd4` | `0x1001` = slot `0x37e0` | `0x100` (width arg) |
| 2 | `0x2bd649cdc`, `x22=0x100, x19=dict` | `0x2bd649cf0` | `0x1002` = slot `0x3870` | `0x100` (height arg) |
| 3 | `0x2bd649cf8`, `x23=0x20, x19=dict` | `0x2bd649d0c` | `0x1003` = slot `0x3898` | `0x20` (format arg) |
| 4 | `0x2bd649d10`, `x20=0x1000, x19=dict` | `0x2bd649d50` | `0x1004` = slot `0x37c0` | `0x4000` = `round_up(0x1000)` |

Run 1 was also executed from the function entry with the real prologue and gave the same first call
(`0x1001`, `0x100`, dict). The runs are deterministic and repeatable.

---

## 3. Which key is which (what can and cannot be proven)

**`keyD = kIOSurfaceAllocSize` (PROVEN).** `search_instructions "ldr x, mem:disp=0x7c0"` finds exactly two
users: `CreateDict` `0x2bd649d40` and `AVE_PixelBuf_CreateSurfacePool` `0x2bd6779ac`. At the latter:

```
0x2bd6779a8  adrp x8, ...; 0x2bd6779ac  ldr x8,[x8,#0x7c0]     ; same GOT slot
0x2bd6779b0  ldr x0,[x8]
0x2bd6779b4  mov x1, x23
0x2bd6779bc  bl  AVE_CFDict_AddSInt32
...
0x2bd7d6e61  "fail to append IOSurface allocation size %d, %d %d %p %d"
```

Same GOT slot ⇒ same CFString ⇒ the key is the one the error string calls the IOSurface allocation size.

**`keyC` (format-shaped, SHAPE).** `kIOSurfacePixelFormat` is imported by the plugin and `CreateDict`'s
log uses `0x%x` for this argument (`"failed to add keys %d %d 0x%x %d %p"`, `0x2bd7d4614`). No other
format-shaped key import exists. The slot itself is used only in `CreateDict` (search by displacement
`0x898`: 1 hit), so no cross-check is possible. Value is `0` for UCInfo.

**`keyA`/`keyB` (dimension keys, SHAPE).** They receive `0` and `2`. Neither `kIOSurfaceWidth` nor
`kIOSurfaceHeight` is imported by this plugin (`nm -m`: absent), and no `"IOSurfaceWidth"`-style literal
exists in `__cstring`. The only width/height CFString imports are CoreVideo's
`kCVPixelBufferWidthKey` / `kCVPixelBufferHeightKey`. Whether the plugin passes CoreVideo keys to
`IOSurfaceCreate` (which would simply ignore them) or uses some other CFStrings could not be decided from
the carved artifacts. Slots `0x7e0` and `0x870` are each used only in `CreateDict`.

**No other dictionary entries (PROVEN for this path).** `kIOSurfaceIsGlobal` is neither imported nor
present as a string; `kIOSurfaceName` is imported, but the SetValue call in `AVE_USurface::Create` uses
slot `0x2c8073880` (identity unresolved) and none of `CreateDict`'s four slots is `0x2c8073880`. No plane,
purgeable or cache mode key is added here.

---

## 4. Surface naming

`AVE_USurface::Create` @ `0x2bd65551c` (the overload that receives the created `IOSurfaceRef`) does:

```
sub_2c00ef900(0, sp-0xb0, 0)                     ; CFStringCreate… from the name
sub_2c0102d70(x2 /*IOSurface*/, *g_2c8073880, cfstr)   ; IOSurfaceSetValue-shaped
sub_2c00e5ba0(cfstr)                             ; CFRelease
```

with the `"pNameStr != __null"` assert (`0x2bd7d495c`) and the failure string
`"failed to create CFString %s"` (`0x2bd7d491f`). The name comes from `gs_saAVE_SurfaceCfg[3].field_0`:
the raw data word at `0x2c97db098` is `0x3000013d7d4363`; with the dyld-cache pointer encoding
(`(value & 0xFFFFFFFFF) + 0x180000000`) that decodes to `0x2bd7d4363`, the `"UCInfo"` string. So the
surface is labelled `UCInfo`, but labelling does not make it global (see §5).

`gs_saAVE_SurfaceCfg` entry 3 = `{name="UCInfo", field_8=0xd18, field_10=0}` (stride 0x18;
`AVE_GetSurfaceCfg` returns `index*0x18 + 0x2c97db050`).

---

## 5. ID flow

`AVE_USurface::GetID` @ `0x2bd656b10` either returns a cached field or tail-jumps to `IOSurfaceGetID`
(`0x2c0102cd0`). Its callers are exactly two (zword `callers`): `AVE_DAL::UCStart` (`0x2bd658460`) and
`AVE_RetrieveDataUSurfaces` (`0x2bd65b090`, the data-surface ID set). In `UCStart`:

```
0x2bd658578  ldr  x0, [x19, #0x18]      ; the UCInfo AVE_USurface
0x2bd65857c  bl   AVE_USurface::GetID
0x2bd658580  str  w0, [x20, #0x28]      ; <-- ID into S_AVE_UCInParam_Start+0x28
0x2bd658584  ldr  x0, [x19, #0x28]      ; the kext connection
0x2bd658590  bl   AVE_UC_Start
```

and on success `*(uint32_t*)(x1 + 0x28) = 0` (decompiled). Consequences:

- **Not logged**: `UCStart`'s Enter/Exit logs print pointers (`%p %lld %p %p %p`), never `[+0x28]`.
- **Not app-visible**: `S_AVE_UCInParam_Start` is plugin stack memory passed down from `AVE_USL_Drv_Start`;
  the app never supplies or receives it.
- **Not attached to the VT session**: the only consumer is `AVE_UC_Start` → the kext. The plugin keeps the
  surface itself in `AVE_DAL+0x18`; the `AVE_USurface` object holds an IOSurface-derived value at `+0x50`
  (likely the ID) and `GetID` consults `+0x48` before tail-jumping to `IOSurfaceGetID`.
- **Not global**: no `kIOSurfaceIsGlobal` import or string. A non-global IOSurface is owned by the creating
  task; `IOSurfaceLookup(id)` from another process fails.
- **Never a mach port**: the plugin does not import `IOSurfaceCreateMachPort`/`IOSurfaceCopyMachPort`
  (`nm -m`), so the surface cannot be handed across an XPC boundary even by the VT/daemon machinery.
- **No XPC in the plugin**: `nm -m plug270 | grep -i xpc` → nothing; it talks to the kext through IOKit.

---

## 6. Is the memory app-visible? (the process question)

The surface's bytes are mapped in the plugin's process (`AVE_USurface::GetAddr` → `IOSurfaceGetBaseAddress`).
Whether that process is the app's is a runtime fact:

- Local `VideoToolbox` (repo copy `amskiy/out/dsc_ace3/VideoToolbox`) references `/System/Library/VideoCodecs/ave.videoencoder`
  and the XPC service names `com.apple.coremedia.videocodecd.compressionsession` /
  `...decompressionsession`, and imports `_xpc_connection_*`.
- The project's own `amskiy/out/ace10_videocodecd_survey.md` shows `/usr/libexec/videocodecd` is a thin
  VT server host (it imports `_VTCompressionSessionServerStart`,
  `_VTVideoCodecService_ShouldUseSeparateCodecProcessForEncode`), not codec logic.

So the encoder (and the plugin) runs either in the calling app or in `videocodecd`, decided at runtime by
`VTVideoCodecService_ShouldUseSeparateCodecProcessForEncode`. If daemon-hosted, the app has no route to
the surface at all (§5). If in-process, the surface is in the app's own address space and an app could
reach it by interposing `IOSurfaceCreate` (it is the caller's own task) or by enumerating IDs with
`IOSurfaceLookup` (IDs are a small counter). This is the same crux as 70 §4, unresolved.

---

## 7. Block pool

- `AVE_BlkPool::CreateWithMem` builds a block buffer over the surface's CPU mapping:
  `AVE_BlkBuf_CreateWithMem(base, len, blockSize, count, align, &buf)`; blocks are `0x11d68`, count `N`.
- `AVE_DAL::Alloc(dal, size, &addr)` @ `0x2bd6588e4` guards `0 < size <= dal->field_14` and calls
  `AVE_BlkPool::Alloc(pool, &addr, &sizeStruct)`. `caller_args` shows **every** call site (Start,
  Process, Complete, Stop, Reset) passes the constant `0x11d68` and a stack address: there is no
  app-supplied size or index.
- `AVE_BlkPool::Alloc` → `SearchAllocBuf` / `AVE_BlkBuf_Create` / `AVE_BlkBuf_Alloc` @ `0x2bd65b240`:

```c
node = AVE_DLList_Front(free_list);        // FIFO
AVE_DLList_PopFront(free_list);
AVE_DLList_PushBack(used_list, node);
addr = base + ((node - nodeBase) / 0x18) * blockSize;   // magic 0xaaaaaaab = /3 after >>3
```

So the block handed out is the oldest free block, fixed by pool history, not by the app. `AVE_DAL::Addr2Idx`
then converts that address back to an index (`AVE_BlkPool::Addr2Idx`) for submission to the kext.
- **Read-back:** `AVE_USL_Drv_Complete` (`0x2bd628d80`) does `Alloc(0x11d68) → Addr2Idx → memset(block+8,
  0x11d60)` and fills the block itself before submitting. The kext copies the external block into a
  kernel-private block (`CopyUCInfoFromEx`, doc 70 §2.2) and writes only the internal block's
  `+0x0/+0xcb4/+0x998`. No path copies a block's content from kernel memory back into the external
  surface, so the kext adds no new content exposure.

---

## 8. What an app would need to write `UCInfo+0x12c4`, graded

1. **Same task as the plugin** (in-process VT session). Premise unproven, runtime-decided: **SHAPE**.
2. **Obtain the surface.** Interpose `IOSurfaceCreate`/`AVE_USurface::CreateIOSurface` in-process, or
   brute-force `IOSurfaceLookup` over the small ID counter. Only possible if (1) holds. **SHAPE**.
3. **Know which block.** Blocks rotate FIFO each frame; the app would have to write `+0x12c4` in every
   block of the surface (all `N` blocks are contiguous in the one mapping). **SHAPE**.
4. **Win the race**: the plugin memsets `block+8..0x11d68` and fills it in `AVE_USL_Drv_Process`, then the
   kext copies it in `CopyUCInfoFromEx`. A write must land after the fill and before the copy. **SHAPE**.
5. **Alternative routes are REFUTED**: a per-frame property/attachment cannot set `+0x12c4` because
   `AVE_ISP_RetrieveMetadata` zeroes `S_AVE_ISP_Metadata+0x64` and writes only `+0x60` as an SInt32
   (`66_submission_path.md` §2.4); the block index is not app-controlled (§7).

Overall grade for "an app can write `UCInfo+0x12c4`": **SHAPE** (conditional on the in-process premise);
"an app can reach the surface across processes": **REFUTED** (not global, no mach port, no XPC).

---

## 9. Method and limits

- Emulation was done with zword's `emulate_function` on `plug270`, with the GOT page patched because the
  carved file does not contain it. The patch changes only pointed-to marker values, never the slot
  addresses or the executed code; the value/argument bindings in §2 are therefore real, but the marker
  values are not the real CFString pointers.
- The exact CFString identities of keyA–C are not recoverable from this carve: their GOT entries live at
  `0x2c80737e0/0x870/0x898`, outside every segment of the extracted file. A full dyld-cache copy of the
  plugin (or any image with the same GOT) would settle them by reading the slot or the indirect symbol
  table.
- `IOSurfaceCreate`'s KPI name at `sub_2c0105570` is inferred from its address range (IOSurface.framework)
  and its one-dictionary argument; the neighbouring `0x2c0102cd0` is `IOSurfaceGetID`.
- Whether the codec plugin runs in the app or in `videocodecd` is a runtime fact; it decides §6 and is the
  first thing a device experiment should measure (interpose `IOSurfaceCreate`, encode one frame).
- zword's function index is partial on this image; "no other user of this slot" claims are per exact
  displacement searched (`0x7c0`, `0x7e0`, `0x870`, `0x898`) plus the string/symbol set.
