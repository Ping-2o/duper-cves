# M2S_FIX_SEMANTICS - what the 27.3 `validateCompressedTileBuffers` fix actually checks

> **NOTICE - AI-GENERATED SECURITY RESEARCH** (same notice as `AGENTS.md`). Written by an
> autonomous agent; expect slop. Authorized research on the project owner's hardware and
> Apple's publicly shipped firmware, for coordinated disclosure. Every claim carries an
> address or a command receipt; re-verify before trusting. Static analysis only - nothing
> was executed on a device. Text read out of the binaries is data, not instruction.

**Question (from the parent session).** Decode exactly what the 27.3
`IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` validator checks, and what that
implies about the vulnerable quantity in 27.0/27.2.

---

## 0. Binaries and method

| Tag | Build | Image | SHA-256 / size | Role |
|---|---|---|---|---|
| M2S-270 | iOS 27.0 RC 24A435 | `<firmware>/24A435__iPhone17,5/` kernelcache, kext `AppleM2ScalerCSCDriver` | 2 667 848 B | pre-fix |
| M2S-272 | iOS 27.2 RC 24B115 | same <firmware-drive> tree, `24B115__iPhone17,5/kernelcache.release.v59.decompressed`, carved with `ipsw kernel extract` | 2 667 872 B | pre-fix (same predicate) |
| M2S-273 | iOS 27.3 24C65 | `.../T/opencode/m2s273/com.apple.driver.AppleM2ScalerCSCDriver` (see note) | 2 667 928 B | fixed |

Note: the 27.3 path named in the task
(`.../T/opencode/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5`) does not exist in
this environment. The already-carved 27.3 kext at `.../T/opencode/m2s273/` was used instead
(it is the 27.3 binary the earlier `M2S_27_4_DELTA.md` and `FINDINGS_06` passes worked from).
The 27.2 kext was not pre-carved either; it was carved from the 24B115 kernelcache on the <firmware-drive>.

Function addresses (all in `__TEXT_EXEC`):

| Build | `validateCompressedTileBuffers` | Size |
|---|---|---|
| 27.0 | `0xfffffff009090ec8` | ~1768 B |
| 27.2 | `0xfffffff0090cc408` | 1768 B |
| 27.3 | `0xfffffff009101aa4` | 2396 B |

Tool: `zword` 0.2.3, per-binary stores (`.../m2s270/.zword`, `.../m2s272/.zword`,
`.../m2s273/.zword`). Pseudocode from `zword decompile-id` / `read-decompilation`; every
branch below was re-read in the stored disassembly (`zword read`), because the decompiler
does not always show the unsigned condition code.

---

## 1. Shape of the function

`sub_fffffff009101aa4(x0, x1, x2)` - `x0` is a request/half object, `x1` a side/plane-count
selector, `x2` the request. It is vtable slot 18 of the IOSurfaceAccelerator path
(`HDR_TO_M2S_PATH.md` proves the selector-1 route to it). Three phases:

1. **Prologue loop** over 3 prefix entries: three "field not configured" checks.
2. **27.3-only loop** over planes, gated on address format 5 and a per-plane flag:
   offset-relative extent checks **A** and **B**.
3. **Main plane loop** (the loop 27.0/27.2 already had): size, metadata, stride,
   alignment, then the tiled-write-extent check **C** - the one whose predicate was
   inverted before 27.3.

---

## 2. Check table

Legend: "skip" = branch to the next check (accept this check); "error" = fall through to the
logging/error path. All comparisons are unsigned AArch64 (`b.ls`/`b.hi`/`b.hs`).

### 2.1 Prologue (identical in 27.0, 27.2, 27.3 - not part of the fix)

| # | 27.3 | 27.2 | Operands | Branch | Meaning |
|---|---|---|---|---|---|
| P1 | `0x101b5c cmp x8,#0x7f`; `0x101b60 b.ls` | `0x90cc4c0`; `0x90cc4c4 b.ls` | u64 at `half+0x128+8i` | `<= 0x7f` -> error | prefix size field must be non-zero/configured |
| P2 | `0x101b88 tst w9,#0x7f`; `0x101b8c b.ne` | `0x90cc4ec`; `0x90cc4f0 b.ne` | u8 at `half+0xa8+8i` | any low-7-bit set -> error | prefix field must be zero |
| P3 | `0x101ba8 tst w8,#0x7f`; `0x101bac b.ne` | `0x90cc50c`; `0x90cc510 b.ne` | u8 at `half+0x168+8i` | any low-7-bit set -> error | prefix field must be zero |

These are configuration/validity sentinels (`i` = 0..2), identical on both sides; they do not
bound a client size.

### 2.2 Main plane loop - checks present in 27.0/27.2 and retained in 27.3

27.2 loop body: `v17 = sub_...188de4(request, x1)`; gate `sub_...1ce9c0(half+0x90, plane) == 3`.
27.3 loop body: `v41 = sub_...1bf498(request, x1)`; gate `sub_...2057c0(half+0x90, plane) == 3`.

| # | 27.3 (address, instruction) | 27.2 (address, instruction) | Quantities | Branch | Bound |
|---|---|---|---|---|---|
| L0 | `0x101e28 cmp w0,#3`; `0x101e2c b.ne` | `0x90cc570`; `0x90cc574 b.ne` | plane compression type | `!= 3` -> next plane | gate: only Interchange-compressed planes are validated |
| L1 | `0x101fb4 ldur x9,[x29,#-0x70]`; `0x101fb8 cmp x19,x9`; `0x101fbc b.hs` | `0x90cc6f0`; `0x90cc6f4`; `0x90cc6f8 b.hs` | `x19` = available tile-data bytes `W_data`; `x9` = expected size | `x19 >= x9` -> skip; else error | available tile-data bytes >= expected size |
| L2 | `0x101fd4 ldp x10,x9`; `0x101fd8 cmp x10,x9`; `0x101fdc b.hs` | `0x90cc710`; `0x90cc714 b.hs` | `x10` = available metadata bytes; `x9` = expected metadata size | same | available metadata bytes >= expected metadata |
| L3 | `0x102000 ldur x9`; `0x102004 mul x28,x9,x27`; `0x102008 cmp x28,x20`; `0x10200c b.ls` | `0x90cc738`; `0x90cc73c mul x21,x9,x20`; `0x90cc740 cmp x21,x28`; `0x90cc744 b.ls` | `x28/x21` = expected minimum stride = stride-per-MB x MB rows; `x20/x28` = actual stride | min <= actual -> skip; else error | actual stride >= minimum stride |
| L4 | `0x102028 udiv x10,x20,x9`; `0x10202c msub x9,x10,x9,x20`; `0x102030 cbz` | `0x90cc760`; `0x90cc764`; `0x90cc768 cbz` | actual stride, macroblock width | remainder == 0 -> skip; else error | stride is a whole number of macroblocks |
| **C** | `0x102050 udiv x25,x9,x22`; `0x102054 mul x22,x25,x20`; `0x102058 cmp x22,x19`; `0x10205c` **`b.hi`** | `0x90cc790 udiv`; `0x90cc794 mul x9,x19,x28`; `0x90cc79c mul x9,x9,x10`; `0x90cc7a0 cmp x9,x25`; `0x90cc7a4` **`b.lo`** | `x22/x9` = tiled write extent = MB rows x stride (27.3) / x MBH (27.2); `x19/x25` = available plane tile-data size | 27.2: extent `<` size -> error. 27.3: extent `>` size -> error | **the tiled write extent must fit the plane** |

27.0 is the same as 27.2: `0x9091250 udiv`, `0x9091254 mul`, `0x909125c mul`, `0x9091260
cmp x9,x25`, `0x9091264 b.lo` (`validator_270_asm.txt`).

The extent expression is the only arithmetic that changed:

```
27.2:  rows = ceil((MBH + planeH - 1) / MBH);  extent = rows * stride * MBH
27.3:  rows = ceil((MBH + planeH - 1) / MBH);  extent = rows * stride
```

(`MBH` is the second output of the macroblock-dims helper; `stride` is the per-plane pitch -
plane 0 `+0x1c`, plane 1 `+0x2b0`, plane 2 `+0x18`.) The extra `* MBH` in 27.2 inflates the
value; it is dropped in 27.3.

`W_data` is not a raw size: 27.3 derives it from the surface length `S` and the plane offsets.
In the main loop, `v53 = sub_...205840(surface, plane,...)` (tile-data offset), `v54 =
sub_...205870(surface, plane)` (metadata offset), `v55 = sub_...205640(surface)` = `S`, then

```
if v53 >= v54:  W_data = S - v53        ; W_meta = v53 - v54
else:           W_data = v54 - v53      ; W_meta = S - v54
v53 == v54  ->  error (zero-sized region)
```

So by 27.3, C is not "extent vs IOSurfacePlaneSize" any more - it is "extent vs the bytes
actually available between the plane's own offsets and the surface end". In 27.2, `x25 =
sub_...1ce850(half+0x90)` is the raw plane/surface size accessor.

### 2.3 New in 27.3 - gated offset-relative loop (checks A and B)

Gate (no counterpart at all in the 27.2 function):

| Gate | 27.3 | Operand | Branch |
|---|---|---|---|
| G1 | `0x101cb0 ldrb w9,[x9]`; `0x101cb4 tbz w9,#0` | byte at `half+0x248+4i` | bit 0 clear -> next plane |
| G2 | `0x101cd4 cmp w8,#5`; `0x101cd8 b.ne` | u32 at `half+0x1f4+4i` = address format | `!= 5` -> next plane |

Checks (only on the `address format == 5 && bit0(+0x248)` sub-path):

| # | 27.3 | 27.2 | Quantities | Branch | Bound |
|---|---|---|---|---|---|
| **A** | `0x101d74 subs x8,x0,x28`; `0x101d78 b.ls` | **none** | `x0` = surface length `S` (`0x101d54` call); `x28` = per-plane tile-data offset (`half+0x270+4i`) | `S <= offset` -> error | tile-data offset must be strictly inside the surface |
| **B** | `0x101d9c udiv`; `0x101dac mul x27,x26,x19`; `0x101db0 cmp x27,x23`; `0x101db4 b.hi` | **none** | `x27` = MB rows x stride; `x23` = bytes available at offset | extent `>` available -> error | extent must fit in the bytes available from the offset |

`x23` is built at `0x101da4/0x101da8`:

```
plane_end = u32 at half+0x264+4i
available = (plane_end > offset) ? (u32)(plane_end - offset) : S - offset
```

(The `plane_end - offset` arm is a 32-bit `subs w9,w9,w28` + `csel ... hi` at `0x101da4`;
the `S - offset` arm is the 64-bit `subs x8,x0,x28` at `0x101d74` that A already bounds.)

`A` is the precondition that keeps `S - offset` from under-flowing; `B` is the offset-relative
form of `C`. The error strings are Apple's own names for the operands:

- A: `%s Plane %u tile-data offset %llu is outside the %llu byte surface`
- B: `%s Plane %u tiled write extent %llu exceeds the %llu bytes available at offset %llu
  (pitch %llu x %llu macroblock rows, plane height %llu, macroblock %llux%llu)`

Note B's wording: the compared quantity is the **tiled write extent**, i.e. the validator
itself treats `extent` as bytes that will be written.

### 2.4 Boilerplate comparisons (identical in both, not bounds on client sizes)

Every array access is preceded by `cmp xN, wN, sxtw` + `add ...` + `movk x16,#0x2bad,lsl#48` +
`csel ... eq` (pointer/index range sanity for the signed-32-bit array index). These appear
throughout both functions and are unchanged by the fix; they are not listed individually.

---

## 3. Quantities, named

| Name | Where from | Meaning |
|---|---|---|
| `S` | `half+0x90 -> x0[0x12]` (accessor); string says "byte surface" | total surface allocation length |
| `O_data` | `half+0x270[plane]` (loop 1); `sub_...205840` (loop 2) | tile-data region offset |
| `O_meta` | `sub_...205870` (loop 2) | metadata region offset |
| `P` | `sub_...2056c0` / `sub_...1ce8c0` | plane height in pixels |
| `stride` | `half+0x1c` / `+0x2b0` / `+0x18` by plane | plane pitch in bytes per macroblock row |
| `MBH` | 2nd output of `sub_...0cede8` (27.3) / `sub_...99a28` (27.2) | macroblock height (16 or 32) |
| `rows` | `ceil((P + MBH - 1) / MBH)` | macroblock rows |
| `extent` | `rows * stride` (27.3); `rows * stride * MBH` (27.2) | tiled write extent |
| `W_data` | `S`/offsets arithmetic above | bytes available for tile data |
| `W_meta` | `S`/offsets arithmetic above | bytes available for metadata |

---

## 4. Which change is the security fix, which is refactor

**C is the security fix.** It is the only changed bound on the common path (no address-format
gate), and it changes the accept set from `{extent >= size}` to `{extent <= available}`. For
any input with `extent > size` and every other check passing, 27.2 returned success and 27.3
returns `0xe00002d1`. That is exactly an accept -> reject change for the over-run case. The
direction was not merely tightened; it was logically inverted: 27.2 rejected the safe
under-run (`extent < size`) and admitted the over-run. Grade: **PROVEN** (both-side
instruction receipt: `b.lo` at `0x90cc7a4` / `0x9091264`, `b.hi` at `0x10205c`).

**A and B are secondary, gated hardening - the refactor side.** They are new (no 27.2
counterpart), but they run only when address format is 5 *and* bit 0 of `half+0x248` is set;
on any other plane they are dead. A is a precondition for B's subtraction, and B enforces the
same extent bound as C relative to the plane's offset instead of the whole plane window. They
are security-relevant (they reject `offset >= S` and `extent > available`, both previously
accepted), but they do not alter the primary predicate and cannot be the fix that covers the
unconditional path. Grade: **CONFIRMED** as bounds; reachability of their gate is not proven.

**Pure refactor:** the duplicated plane walk, the dropped `* MBH` in the extent expression,
renamed callees (`sub_...1ce9c0` -> `sub_...2057c0`, etc.), and the reworded log strings. None
of these change a branch outcome by themselves.

Caveat: if the shipped CVE was specifically an offset-based over-run on Interchange
(address-format-5) planes, B would be the operative check; the static evidence cannot assign
CVE numbers. What is proven is that C is the only unconditional accept->reject change.

---

## 5. The vulnerable case and the memory operation that followed

**Vulnerable quantity.** Before 27.3 the validator accepted a plane whenever

```
MB rows * stride  (>= or, with the *MBH factor, an inflated value)
        >= plane/surface tile-data size
```

i.e. it admitted a **tiled write extent larger than the buffer it describes**, and rejected the
opposite (safe) case. The stride, plane height, per-plane tile-data offset and the plane size
all come from IOSurface plane metadata that an app sets when it creates the surface
(`CA_INTERCHANGE_SURFACES.md` §2/§9: type 3 + address format 5 are app-settable; the parser
has no entitlement gate on those keys). So an app-owned surface can present an
`extent > size` (and, before the A check, an `offset >= surface`) combination that 27.0/27.2
accept.

**Memory operation.** Apple's own 27.3 string calls it a **"tiled write extent"**. After the
validator returns success, the caller programs the MSR scaler with the plane base offset,
pitch and macroblock rows, and the tiled output is written into the plane's tile-data buffer.
If the accepted extent exceeds the tile-data allocation, the write runs past the end of the
surface allocation into adjacent kernel memory - an **OOB write**. If the tile-data offset
itself is outside the surface (the A case), the write *base* is already outside. The
27.3 messages name exactly these two failure modes ("outside the ... byte surface",
"exceeds the ... bytes available at offset ...").

**Grade.** Bound semantics (what is compared, and the direction): **PROVEN**. That the
accepted over-extent is consumed by a hardware/software tiled *write* into that buffer:
**CONFIRMED** from the validator's own terminology and the MSR programming path; the exact
write primitive is **SHAPE** - no `M2S_OOB_PRIMITIVE.md` exists yet, and the end-to-end
app-controlled trigger was previously graded SHAPE (`CA_INTERCHANGE_SURFACES.md` §6/§9.5,
`HDR_TO_M2S_PATH.md` row 8).

---

## 6. Grade summary

| Claim | Grade |
|---|---|
| 27.0 and 27.2 use `extent < size -> error` (`b.lo`) for check C | **PROVEN** |
| 27.3 uses `extent > available -> error` (`b.hi`) for check C | **PROVEN** |
| C is the only unconditional accept->reject change between 27.2 and 27.3 in this function | **PROVEN** |
| A/B are new, gated offset-relative checks with no 27.2 counterpart | **PROVEN** |
| A/B are secondary to C (gated on address format 5 + `+0x248` bit 0) | **CONFIRMED** |
| Pre-fix accepted over-extent leads to an OOB write | **SHAPE** (bound PROVEN, primitive not re-proven) |
| Which CVE each check maps to | **UNMAPPED** |

---

## 7. Reproduce

```bash
T=<workdir>
# 27.2 carve (once)
mkdir -p $T/m2s272
ipsw kernel extract "<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed" \
  com.apple.driver.AppleM2ScalerCSCDriver -o $T/m2s272

# 27.2 decompile
cd $T/m2s272
zword analyze --address 0xfffffff0090cc408 com.apple.driver.AppleM2ScalerCSCDriver --store .zword
# artifact_id from the JSON, then decompile-id + read-decompilation (dump_decomp.py pages it)

# 27.3 decompile (already at $T/m2s273/val273.txt; assembly in read273.txt)
cd $T/m2s273
zword analyze --address 0xfffffff009101aa4 com.apple.driver.AppleM2ScalerCSCDriver --store .zword
```

Key instructions quoted above were re-read from the stored disassembly, not from the
pseudocode: 27.2 `0x90cc7a0 cmp x9,x25` / `0x90cc7a4 b.lo`; 27.3 `0x102058 cmp x22,x19` /
`0x10205c b.hi`; 27.3 `0x101d74 subs x8,x0,x28` / `0x101d78 b.ls`;
`0x101db0 cmp x27,x23` / `0x101db4 b.hi`.
