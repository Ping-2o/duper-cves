# U1_EMULATION — executing the ANE evaluator lambdas: 27.2 wraps, 27.3 rejects

> AI-generated security research (same notice as the project AGENTS.md). Authorized research on
> the owner's device and Apple's publicly shipped firmware; coordinated disclosure. Every number
> below is reproduced by the command in §5. Re-verify before trusting.
>
> Parent: `ANE_USERSPACE.md` U1 (§4) and `ANE_USERSPACE_HEADERS.md` §4.4. This file adds the
> **execution receipt**: the four arithmetic evaluators of `ZinRtDeserializeUtil` were run in
> zword's emulator with controlled operands, on both builds.

## 1. What was executed, and what was not

- **Executed:** the `std::function` evaluator lambdas of ANEServices (a 6-instruction function in
  27.2, ~20 instructions in 27.3), inside zword's emulator, which runs its own lifted IR in a
  sandbox and **never the host processor**.
- **Not executed, not touched:** no kernel, no kext, no ANE device, no `IOConnectCallMethod`, no
  hardware selector, nothing that can affect this machine. The images are ordinary userspace
  Mach-O files extracted from Apple's shipped dyld cache.
- **What the numbers are:** the emulator's result, and each row also matches a hand trace of the
  disassembly quoted in §3 (the 27.2 bodies are 6 instructions and fully determined). Two
  independent readings agree.

## 2. Inputs

| | 27.2 | 27.3 |
|---|---|---|
| build | `24B115` | `24C65` |
| dyld cache | `<firmware>/24B115__iPhone17,5/dyld_shared_cache_arm64e` | `<firmware>/273_dsc/24C65__iPhone17,5/dyld_shared_cache_arm64e` |
| extracted image | `<workdir>/272/ANEServices` | `<workdir>/273/ANEServices` |
| SHA-256 (first 16) | `4c0fdd7d45472bbc` | `e99133f0e571e71a` |

Extraction (same for ANECompiler):

```bash
ipsw dyld extract "<firmware>/<build>__iPhone17,5/dyld_shared_cache_arm64e" \
    /System/Library/PrivateFrameworks/ANEServices.framework/ANEServices -o <workdir>/<272|273>
```

The 27.2 hashes match the ones recorded in `ANE_USERSPACE.md` §1, so these are the same images
that analysis used.

## 3. The functions

`std::function<ZinComputeProgramStatus(uint64_t, uint64_t, uint64_t&)>::operator()`:
`x0` = the `std::function` object (unused by Multiply/Add), `x1` = `&a`, `x2` = `&b`,
`x3` = `&out`. The return value (`w0`) is `ZinComputeProgramStatus`.

`RtExpressionType` 4 = Multiply, 2 = Add (`ANE_USERSPACE_HEADERS.md` §4.4).

**Multiply, ANEServices 27.2 `@0x253c99414`** — the whole body:

```
ldr x8, [x1]      ; a
ldr x9, [x2]      ; b
mul x8, x9, x8    ; wraps silently, 64-bit
str x8, [x3]      ; *out = wrapped product
mov w0, #0
ret               ; status 0 = success
```

**Multiply, ANEServices 27.3 `@0x257f416c0`** (abridged to the decision):

```
ldr x19, [x1] ; ldr x20, [x2]
umulh x8, x19, x20      ; high 64 bits of the 128-bit product
mul   x9, x19, x20
str   x9, [x3]         ; the wrapped value is STILL written
cbz   x8, ok           ; high half == 0 -> success
... logger check (call stubbed, see §4) ...
mov w0, #0x3           ; status 3 = reject
ok: mov w0, #0x0
```

**Add, 27.2 `@0x253c98fec`:** `ldr x8,[x1]; ldr x9,[x2]; add x8,x9,x8; str x8,[x3]; mov w0,#0; ret`
**Add, 27.3 `@0x257f41208`:** `adds x8, x19, x20; str x8,[x3]; b.lo ok ... mov w0,#3`

The ANECompiler duplicate behaves identically: Multiply 27.2 `@0x1abcf2e68` → 27.3 `@0x1ac458784`
(same run, §7).

## 4. How the emulation was driven

- `x1`, `x2`, `x3` point at three 8-byte slots inside the emulator's stack region
  (`0x7fefffffe000`, `…e010`, `…e020`) so both operands and the output are readable afterwards.
- The operands are written there with `--patch` as **little-endian** hex bytes (the emulator writes
  the bytes literally; e.g. `8` is `0800000000000000`).
- In 27.3 the overflow path loads a logger global (`0x2681f7228`) which lives in another image's
  slice of the shared cache and is therefore unmapped in the isolated image. That slot is patched
  with 0 and the subsequent log call is stubbed with `--unknown-calls return:0`, i.e. the model is
  "logger disabled". The reported status is then the guard's own return value.

## 5. Command

`<workdir>/u1_run.py` (kept with this run, minimal):

```python
#!/usr/bin/env python3
# Run the ANE evaluator lambdas in zword's emulator (lifted IR, never the host CPU).
import json, subprocess
W = "<workdir>"
A, B, OUT = "0x7fefffffe000", "0x7fefffffe010", "0x7fefffffe020"   # operand/out slots in the emulator stack
LOGGER = "0x2681f7228"   # logger global, unmapped in the isolated image -> patched to 0
FUNCS = {("Multiply","272"):"0x253c99414", ("Multiply","273"):"0x257f416c0",
         ("Add","272"):"0x253c98fec",      ("Add","273"):"0x257f41208"}
CASES = [("a",0xFFFFFFFFFFFFFFFF,0x8), ("b",0x100000000,0x100000000), ("c",0x7FFFFFFFFFFFFFFF,0x2)]
le = lambda v: v.to_bytes(8,"little").hex()
def run(op, build, addr, a, b):
    cmd = ["zword","emulate",f"{W}/{build}/ANEServices",addr,"--store",f"{W}/.zword",
           "--reg",f"x1={A}","--reg",f"x2={B}","--reg",f"x3={OUT}",
           "--patch",f"{A}={le(a)}","--patch",f"{B}={le(b)}","--patch",f"{LOGGER}=0000000000000000",
           "--unknown-calls","return:0","--include-stack","--detail","full"]
    r = json.loads(subprocess.run(cmd,capture_output=True,text=True,check=True).stdout)
    w = [x for x in r["memory_written"]["ranges"] if x["address"].lower() == OUT]
    out = int.from_bytes(bytes.fromhex(w[0]["bytes"]),"little") if w else None
    return out, int(r["return"]["x0"],16), r["status"]
for (op,build),addr in FUNCS.items():
    for cid,a,b in CASES:
        out,ret,st = run(op,build,addr,a,b)
        print(f"{op:9} {build:5} {cid:4} {hex(a):>18} {hex(b):>18} {hex(out) if out is not None else '?':>18} {ret:>6} ({st})")
```

One call on its own:

```bash
zword emulate <workdir>/272/ANEServices 0x253c99414 --store <workdir>/.zword \
  --reg x1=0x7fefffffe000 --reg x2=0x7fefffffe010 --reg x3=0x7fefffffe020 \
  --patch 0x7fefffffe000=ffffffffffffffff --patch 0x7fefffffe010=0800000000000000 \
  --include-stack --detail full
```

## 6. Input/output table (emulated)

`out` = what the function wrote through `x3`; `status` = `w0` (`ZinComputeProgramStatus`).
The 27.2 columns are identical in the ANECompiler copy.

### Multiply (`RtExpressionType` 4)

| a | b | true product (128-bit) | 27.2 out | 27.2 status | 27.3 out | 27.3 status |
|---|---|---|---|---|---|---|
| `0xffffffffffffffff` | `0x8` | `0x7ffffffffffffff8` | `0xfffffffffffffff8` | **0** | `0xfffffffffffffff8` | **3** |
| `0x100000000` | `0x100000000` | `0x10000000000000000` | `0x0` | **0** | `0x0` | **3** |
| `0x7fffffffffffffff` | `0x2` | `0xfffffffffffffffe` | `0xfffffffffffffffe` | 0 | `0xfffffffffffffffe` | 0 |

### Add (`RtExpressionType` 2)

| a | b | true sum | 27.2 out | 27.2 status | 27.3 out | 27.3 status |
|---|---|---|---|---|---|---|
| `0xffffffffffffffff` | `0x8` | `0x10000000000000007` | `0x7` | **0** | `0x7` | **3** |
| `0x100000000` | `0x100000000` | `0x200000000` | `0x200000000` | 0 | `0x200000000` | 0 |
| `0x7fffffffffffffff` | `0x2` | `0x8000000000000001` | `0x8000000000000001` | 0 | `0x8000000000000001` | 0 |

## 7. Interpretation

**The wrap is confirmed by execution.** In 27.2 both evaluators return status 0 (success) for
results that do not fit in 64 bits, and hand the truncated value to the caller:
`0xffffffffffffffff * 8` → `0xfffffffffffffff8`, `2^32 * 2^32` → **exactly 0**,
`0xffffffffffffffff + 8` → **7**. In 27.3 the same inputs return status **3**; case (c) shows the
guard is selective, not blanket rejection.

**Two nuances the execution shows:**

1. 27.3 still stores the wrapped value through `x3` *before* testing the overflow (`str` precedes
   the branch in both bodies). The fix is entirely the **status**; a consumer that ignores it
   still gets the wrapped value. `VisitBinaryExpressionOp` consumes the result only when
   `operator()` returns 0 (`ANE_USERSPACE.md` §10.1), so the guard is the contract.
2. The Add guard is an **unsigned-carry** check (`adds` + `b.lo`). `0x7fffffffffffffff + 2`
   overflows signed 64-bit but does not carry, so 27.3 accepts it (`0x8000000000000001`).
   Multiply is exact for unsigned 64×64 (`umulh`).

**What the wrapped value means to a consumer, purely arithmetically** (a buffer of `0x1000`
bytes, `offset`/`size` taken from the evaluator output):

| case | out | as unsigned offset into `0x1000` | as signed offset | as size |
|---|---|---|---|---|
| Mul (a) | `0xfffffffffffffff8` | out of range (≈2^64) | −8, out of range | ≈2^64 |
| Mul (b) | `0x0` | **in range** | 0 | 0 |
| Add (a) | `0x7` | **in range** | 7 | 7 |
| Add (c) | `0x8000000000000001` | out of range | negative, out of range | huge |

The two harmful directions:

- **out-of-range → in-range** (Add (a), Mul (b)): the true value is ≈2^64 or 2^64, the wrapped one
  is 7 or 0. Any check of the form `offset + size <= bufferSize` performed on the wrapped value
  passes. 27.3's own `ZinAccessWithinResource(offset, size, resourceSize)` =
  `offset >= 0 && offset <= resourceSize && size <= resourceSize - offset` would accept
  offset 7 (or 0) with size 7, and reject `0xfffffffffffffff8` only because it is negative as
  signed (or > `0x1000` as unsigned).
- **plausible → huge** (Mul (a)): a value that is accepted as an offset is 2^64−8 as a size.

**What this does not prove:** that the wrapped value reaches a kernel size/count/offset. That
consumer (`RtContext+0x20`) stays unresolved, so the CVE grade stays **SHAPE** as in
`ANE_USERSPACE.md` §10–13. This file only moves "27.2 wraps, 27.3 rejects" from *instruction-level
reading* to *executed*, on both the userspace image and (by identical instruction shape) the
documented kernel copy.

**Corroboration in ANECompiler** (same run, `Multiply`, `0xffffffffffffffff * 8`):

| build | address | out | status |
|---|---|---|---|
| 27.2 | `0x1abcf2e68` | `0xfffffffffffffff8` | 0 |
| 27.3 | `0x1ac458784` | `0xfffffffffffffff8` | 3 |

## 8. Scope caveats

- **Subtract** (type 3) was run with the same inputs: `0xffffffffffffffff - 8` does not borrow, so
  both builds return `0xfffffffffffffff7` with status 0 (27.3 checks `b.hs`). Included only to
  show the 27.3 guard does not reject unconditionally.
- **AddImmediate** (type `0x10`) was exercised but is **not reported**: the emulated status for
  `value=0xffffffffffffffff, imm=1` (3) could not be reconciled with a hand trace of the
  disassembly at `0x257f4109c`, so it is excluded until that is explained. The two evaluators
  above are the ones with a fully determined, doubly-checked result.
- The emulator runs zword's lifted model; `assumptions`/`inferred` in its output say so. For the
  functions in §6 the model and the literal instruction sequence agree, which is why they are
  claimed.

## 9. Malformed model matrix (Mac, pre-fix 27.0)

> Run on macOS 27.0 (`26A5368g`, H11 ANE, CoreML 9.0 / coremltools 9.0), i.e. a pre-fix stack.
> Every test is a child process with a timeout, wrapped by a `log stream` capture
> (`aned`, `ANECompiler`, `ANEServices`, `Zin`); no kernel call, no device access.
> Workdir: `<workdir>/u1_malformed`
> (`scripts/`, `models/`, `compiled/`, `logs/`, `results.json`, `matrix.tsv`,
> `device_run_manifest.json`). The workdir is temporary; the scripts regenerate everything.

**How the shapes were made.** Valid seeds (`test_small`, `concat_64/256`, `chain_256/1024`,
`chan_1m`, `trans_512`, `pad_huge`) come from coremltools; the extreme variants rewrite every
MIL `TensorType` dimension and every description `ArrayFeatureType` dimension of a seed with
a pattern (rank preserved, no validation), so the declared shape and the stored data disagree.
Patterns: `i31` = `2^31-1`, `i32max` = `2^32-1`, `p64`/`p64b`/`mix16x4` = exactly `2^64`,
`p64m` = just under `2^64`, `p32` = ~`2^63`, `w16` = `2^64 + 2^16` (wraps to 65536),
`w24` = ~`2^80` (wraps to `2^56+2^24`), `near62`/`big3`/`pmax` = `2^124`…`2^128`.

| family (dims / true product) | seed | compile (`coremlc`) | load | predict |
|---|---|---|---|---|
| real shapes: concat 64/256 branches, chain 256/1024, 1M channels, 512² transpose, 8192 pad | valid | ok | ok | **ok**; `concat_256` runs on **ANE** (`"computeUnit":"ANE"`, 158 `aned` log lines) |
| any pattern (inconsistent metadata) | `tpl_c4` (concat) | **REJECT**: `Tensor storage and type have different number of elements` | — | — |
| `sq32` (`2^32-1` MIL / `2^32` description) | `tpl_a4_f16` | **REJECT**: `Model input 'x' has a different shape than its corresponding parameter to main` | — | — |
| `i31`, `i32max` (`2^31-1`, `2^32-1`) | `tpl_a4_f16` | ok | `Negative strides not supported yet. @ TensorDescriptorImpl` → **LOAD fail** | — |
| `near62`, `big3`, `pmax` (~`2^124`…`2^128`) | `tpl_a4_f16` | ok | same negative-stride message → **LOAD fail** | — |
| `mix31_31_2`, `mix31_20` (~`2^63`) | `tpl_a4_f16` | ok | negative-stride message, but **LOAD ok** | not run |
| `p64`, `p64b`, `mix16x4` (exactly `2^64` → 0) | `tpl_a4_f16` | ok | **LOAD ok** | `MLMultiArray` allocation **REJECT**: `integer overflow in multiplication` |
| `w16` (`2^64+2^16` → 65536) | `tpl_a4_f16` | ok | **LOAD ok** | allocation **REJECT**: `integer overflow in multiplication` |
| `w24` (~`2^80` → `2^56+2^24`) | `tpl_a4_f16` | ok | **LOAD ok** | product > guard, skipped |
| `p64m`, `p32` (~`2^64`, `2^63`) | `tpl_a4_f16` | ok | **LOAD ok** (p64m 22–26 s) | product > guard, skipped |

**What this shows on the pre-fix Mac.**

1. **The CoreML validator is the first arithmetic gate.** Metadata that does not agree with
   stored data is rejected at parse. Shapes that are *exactly* consistent (including the
   exactly-`2^64` factorisations, where both sides wrap identically) pass and load.
2. **Strides are computed in 32 bits** in E5RT `TensorDescriptorImpl`: `2^31-1` dims produce
   `Negative strides not supported yet` (a real wrap receipt, but in E5RT, not Zin).
3. **`MLMultiArray` refuses every wrapped shape** (`integer overflow in multiplication`) before
   any ANE program is built. So on this Mac a malformed CoreML model never reaches
   `ZinRtDeserializeUtil`: the U1 evaluator is not executed by this route.
4. Valid models do reach ANE and complete (the 921600-element `concat_256` runs on ANE), so the
   path is live; only the wrapped metadata is stopped upstream. No U1 overflow / status-3 and no
   abnormal Zin status was observed in any run.

**Device-run candidates (prepared, not run on the iPhone).** Listed with priorities in
`device_run_manifest.json`: `w16` first (only case with a small *non-zero* wrapped allocation,
256 KiB, carrying a `2^64` logical size), then `p64`/`p64b`/`mix16x4` (wrap to 0), then
`p64m`/`p32` (long load), then the negative-stride family (`i31`, `near62`, `big3`, `pmax`).
Each should run in a fresh app process with `ds_ave_guard` around the prediction; the
orchestrator owns that run. On iOS 27.0 the CoreML allocation guard may differ from macOS, and
the ANE path is real there, which is exactly what the device run tests.

## 10. Image-input bypass attempt (Mac, pre-fix 27.0)

> Same machine and rules as §9 (macOS 27.0 `26A5368g`, H11 ANE, CoreML 9.0 / coremltools 9.0;
> every test a child process with a timeout under `log stream`; no kernel call, no device).
> Workdir: `<workdir>/u1_image_bypass`
> (`scripts/`, `models/`, `compiled/`, `logs/`, `results.json`, `device_run_manifest.json`).

**Idea.** §9's stop is `MLMultiArray` refusing a wrapped element count. If the model input is an
*image* (`ct.ImageType`, 32BGRA), the caller never builds an MLMultiArray for it: the runtime
allocates the input from the model spec (`ImageType`) and hands a pixel buffer down. Internal
tensors are ordinary MIL `TensorType`s, so the question is what happens when they carry the
extreme dims instead of the input.

**How the models were made.** Image-input seeds come from coremltools (`scripts/gen_image_seeds.py`:
transpose, add, concat, pad). Extreme internal shapes were introduced two ways:
`scripts/mutate2.py` rewrites every internal MIL `TensorType` (function input/output and the
image's scale/bias preprocessing are left alone, so the program still validates as
`image -> internal ops -> small output`); `scripts/pad_surgery.py` edits the protobuf of a valid
pad seed directly, so the pad output can be set to `[65536,65536,65536,65536]` = exactly `2^64`
elements. The coremltools converter itself is killed (SIGKILL) if asked to build that pad, so the
`2^64` model exists only via protobuf surgery. `scripts/u2_runner.m` feeds a real 32BGRA
`CVPixelBuffer` (`MLFeatureValue featureValueWithPixelBuffer:`); `scripts/run_matrix2.py` is the
compile/run/log-capture driver.

**Results (all image input, no MLMultiArray built for the input).**

| internal tensor (true elements) | model | load | predict / next gate | ANE log lines |
|---|---|---|---|---|
| valid seeds (t4/a4/c4/pad) | `img_*` | ok | **PRED ok** | 2 |
| tile 65536x, `[1,196608,32,32]` (~2^37.5) | `ext_tile_16` | ok | **PRED ok** | 104 |
| tile 2^31-1x, `[1,6442450941,32,32]` | `ext_tile_31` | ok | **ANECCompile FAILED**, then SIGSEGV | 85 |
| pad to `[65536]^4` = **exactly 2^64** fp16 | `pad_2p64` | ok | **ANECCompile FAILED**, then SIGSEGV in BNNS | 2 |
| pad to `[65536,65536,16384,16384]` = 2^60 | `pad_2p60` | ok | **ANECCompile FAILED** (batch pad), SIGSEGV | 84 |
| pad to `[1,65536,16384,16384]` = 2^56 | `pad_2p56` | ok | **ANECCompile FAILED**, SIGSEGV | 76 |
| pad permuted `[1,16384,65536,16384]` = 2^56 | `pad_2p56b` | ok | **ANECCompile FAILED**, SIGSEGV | 76 |
| 12 mutated patterns (i31 … pmax, w16, w24) | `mut_t4_*` | ok | **executes**; i31/near62/p32/big3 PRED ok, others BNNS errors | 2 |

**Log evidence.** The ANE-line counts vary between runs (the `log stream` window races the
child); the quoted messages are stable.

- The image input is confirmed: `INPUT name=x kind=image w=32 h=32` in every run, and no
  `MLMultiArray` error appears anywhere in this matrix.
- `ext_tile_31` reaches the ANE validator with the extreme dim spelled out:
  `ANEValidateNetworkCreate ... errorMsg = "Tensor dimensions N1D1C6442450941H32W32 are not within
  supported range, N[1-65536]D[1-16384]C[1-65536]H[1-16384]W[1-16384]."` followed by
  `ANECompilerService ... ANECCompile() FAILED` and
  `Function call to BuildLayerGraph() failed in .../ZinCompilerCoreClassic.cpp:483`.
- `pad_2p64` (exactly 2^64) reaches the same validator:
  `"Tensor dimensions N65536D1C65536H65536W65536 are not within supported range ..."`, then
  `ANECCompile() FAILED`. Its CPU fallback dies in `libBNNS`:
  `BNNSGraphContextExecute_v2` → `_platform_memmove` at `0xfffffffd04087fc0` (a wrapped address).
- `pad_2p60` is rejected first for `"Error: padding on the batch dimension is not supported yet."`,
  yet still reaches `ANECCompile` and `ZinCompilerCoreClassic.cpp:483`.
- `ext_tile_31`'s SIGSEGV backtrace is `Espresso fill_blob_with_images_batch_safe_v2` →
  `_platform_memmove` with a NULL destination (the image copy, after the ANE program failed).

**What this shows.**

1. **The MLMultiArray gate is bypassed by an image input.** Every extreme internal shape above
   loads and starts executing; the `integer overflow in multiplication` / `Negative strides`
   rejections of §9 never appear. The failure (if any) moves downstream, to BNNS or to the ANE
   program build.
2. **The ANE program build is reached.** `MILCompilerForANE` → `ANEValidateNetworkCreate` →
   `ANECCompile` (in `ANECompilerService`) → `ZinCompilerCoreClassic::BuildLayerGraph` all run
   with the extreme dims present, including the exactly-`2^64` tensor. The ANE validator then
   rejects on per-dimension limits, so the program is not built.
3. **The wrapped sizes do propagate into an execution plan.** The `pad_2p64` crash address
   (`0xfffffffd04087fc0`) is a 64-bit wrap, not a null deref, and `mut_t4_*` shows BNNS
   `contiguous access is out of bounds` / `null pointer not expected` for wrapped shapes that
   §9 rejected at allocation.

**What this does not show.** That the U1 evaluator (`ZinRtDeserializeUtil`) executed with the
wrapped operands, or that a wrapped value reached a kernel size/count. The Zin compiler core is
reached, but no Zin status/overflow line is logged, and the ANE validator stops the program build
before any ANE execution. The CVE grade stays **SHAPE**, as in §7 and `ANE_USERSPACE.md` §10–13.

**Device-run candidates (prepared, not run on the iPhone).** `device_run_manifest.json` lists
them, `pad_2p64` first (exactly `2^64` elements, byte size `2^65` → 0), then `ext_tile_31`
(C = 6442450941), then `pad_2p60`/`pad_2p56`/`pad_2p56b`, then the `mut_t4_*` family. They are
saved in `models/` and `compiled/` of the workdir; the scripts regenerate them.
