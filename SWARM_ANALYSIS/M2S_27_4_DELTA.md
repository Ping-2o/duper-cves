# AppleM2ScalerCSCDriver 27.3 (24C65) → 27.4 beta (24D5036h) — CString delta

Static diff analysis only (ipsw-diffs, Ping-2o/ipsw-diffs, `iOS/iPhone17_5/27_3_24C65_vs_27_4_24D5036h_iPhone17,5/KEXTS/com.apple.driver.AppleM2ScalerCSCDriver.md`).
Device: iPhone17,5 (t8140). No binaries were executed; no on-device claim is made here.

## Version / size delta

| item | 27.3 (24C65) | 27.4 b1 (24D5036h) |
|---|---|---|
| kext version | 200.75.0.0.0 | **200.80.0.0.0** |
| `__TEXT.__cstring` | 0x2595b | 0x259f3 (+0x98 = 152 B) |
| `__TEXT_EXEC.__text` | 0x142870 | 0x142cc8 (+0x458) |
| `__DATA_CONST.__const` | 0x2ad60 | 0x2ae30 (+0xd0) |
| Functions | 10311 | 10338 (+27) |
| CStrings | 3739 | 3742 (+3) |

## 1. Complete added/removed CString list

**Added (3):**

```
+ "%s %s DMA stride %llu exceeds %u\n"
+ "%s pitch exceeds the %u byte DMA stride register: luma=%u chroma=%u alpha=%u\n"
+ "Pix Format %s not supported for tiling\n"
```

**Removed:** none. No CString was deleted or reworded in this release.

## 2. Validation/refusal filter

All three added strings match the validation filter (stride, exceeds, tiling/pix format). There are
no added or removed strings containing tile extent, compression, plane offset, "invalid" or
"too large" in this release.

## 3. Function-level delta

```
~ __ZN23AppleM2ScalerCSCHalMSR824validateAddressingFormatEP18M2ScalerCSCRequest   2124 -> 2668
~ __ZNK19AppleM2ScalerCSCHal18validateDimensionsE19DestinationOrSourceP18M2ScalerCSCRequest  936 -> 1124
+ __ZN23AppleM2ScalerCSCHalMSR824validateAddressingFormatEP18M2ScalerCSCRequest.cold.1
+ sub_fffffff009174d48  ... + sub_fffffff009276a74   (26 new unnamed subroutines)
```

`IosaTiledCompressedMemMSR8::validateCompressedTileBuffers` is **not** in the 27.4 delta list, and
its two 27.3 log strings (`... tiled write extent ... exceeds plane tile-data size ...`,
`... tiled write extent ... exceeds the ... bytes available at offset ...`) are unchanged.

## 4. Comparison with the 27.3 validator fix

The 27.3 fix was in `IosaTiledCompressedMemMSR8::validateCompressedTileBuffers`
(27.3 `0xfffffff009101aa4`): the plane tiled-write extent compare was inverted (`b.lo` → `b.hi`,
`cmp x22, x19; b.hi` at `0xfffffff009102058/50c`), plus two new checks (tile-data offset < surface
length; extent ≤ bytes available from that offset). See `27_2_24B115_vs_27_3_24C65/FINDINGS_06_iosurface_accelerator.md` §4.2.

27.4 does **not** add checks to that function, does not reword it, and does not remove anything.
Instead it hardens a different layer:

* `AppleM2ScalerCSCHalMSR8::validateAddressingFormat` (the MSR address/stride programming path)
  grows by 544 B and gains the DMA-stride string plus a `cold.1` error path.
* `AppleM2ScalerCSCHal::validateDimensions` grows by 188 B and gains the pitch-vs-stride-register
  string and the tiling pixel-format rejection.

So this is the *next* validation layer (pitch/stride register consistency + tiled pixel-format
whitelist), not a second pass over the 27.3 tile-extent predicate.

## 5. What the new checks bound (what was still unguarded in 27.3)

* **`%s pitch exceeds the %u byte DMA stride register: luma=%u chroma=%u alpha=%u`** —
  each plane pitch (luma/chroma/alpha) must fit the DMA stride register the hardware will be
  programmed with. In 27.3 the tile write extent (`pitch × macroblock rows`) was bounded against
  the plane allocation, but the pitch itself was not bounded against the stride register width.
  If pitch > register value, the programmed stride is smaller than the row the firmware writes →
  row overlap / write past the intended row window even though the total extent check passes.
* **`%s %s DMA stride %llu exceeds %u`** — the 64-bit computed DMA stride must not exceed the
  register field (%u). This is the truncation bound: a >32-bit stride would otherwise be
  programmed truncated, desynchronising the hardware address walk from the validated extent.
* **`Pix Format %s not supported for tiling`** — a tiled path now rejects pixel formats it cannot
  compute a valid bytes-per-pixel/pitch for, instead of deriving stride/extent from an
  unsupported format.

## 6. Honest verdict

27.4 changed nothing in `validateCompressedTileBuffers` itself. It added three CStrings and two
expanded validators in the addressing/dimension path, i.e. the pitch-vs-stride-register and
tiled-format checks that the 27.3 extent check structurally could not cover (an extent can fit
the allocation while the stride is truncated or the format is unsupported).

Caveat: ipsw-diffs lists symbol-level changes, so a same-size internal change in
`validateCompressedTileBuffers` would not appear in this diff. The absence of any new
tile/plane/extent string in 27.4 makes such a change unlikely, but this is a string/size-level
inference, not an instruction-level comparison. These findings do not by themselves prove the
27.3 fix was incomplete; they show Apple continued hardening the adjacent stride/format layer one
release later.
