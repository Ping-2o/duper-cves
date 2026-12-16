# RACK_IPSEC_PATH.md — TCP RACK clamp/underflow (and the IPsec-offload lifetime asserts), iOS 27.2 → 27.3

> **NOTICE — AI-GENERATED SECURITY RESEARCH.** Produced by an autonomous agent, no human
> authoring. Authorized research on the owner's device and Apple's publicly-shipped firmware;
> coordinated disclosure. Every claim cites a checkable artifact (binary hash, function VA,
> verbatim instruction or pseudocode). Re-verify before trusting any of it. Nothing here is a
> weapon; the PoC is a crash oracle.

> Companion to `KERNEL_UAF_CLUSTER.md` in this folder (the full 27.2 → 27.3 kernel census).
> This document narrows to the TCP RACK candidate it flagged as the only both-side decisive
> diff, adds the 27.0 side, assigns CVE lines, and delivers a triggerable PoC.

## 0. Builds and binaries

| side | artifact | sha256 (zword binary_id) |
|---|---|---|
| 27.0 | `kdiff_272/kernel24A435/com.apple.kernel` (from 24A435) | `3a5725c96ed6372ab002d8c320dca71a1a5c42413ec8ed11c5755042f8805be1` |
| 27.2 | `kdiff_272/kernel24B115/com.apple.kernel` (from 24B115) | `568fb3c821a8eb72cf333ee6dff5ab2a5d22161160dc72e5281734ee8b002fd2` |
| 27.3 | `…/ios273/24C65__iPhone17,5/kernelcache.release.iPhone17,5` → `com.apple.kernel` | `f69b4899c28d6c47064e21a1c0860193961d4977b4cdc52b90b926b19c46fe6f` |

All iPhone17,5 (T8140), arm64e, `com.apple.kernel`, zword 0.2.2, private store.

Provenance note: the 27.3 hash equals the "new binary_id" in `KERNEL_UAF_CLUSTER.md`. The 27.2
hash here differs from that document's old ID (`570921dc…`) because this pass paired the
`kdiff_272` extraction rather than the `.v59.decompressed` one; the content still pairs to the
same function addresses the earlier pass cited, so the analysis is of the same code.

## 1. TCP RACK: `tcp_rack_output`

`zword` pairs the function across builds:

| pair | old | new | basis | similarity |
|---|---|---|---|---|
| 27.0 ↔ 27.2 | `0xfffffff00afd4b8c` | `0xfffffff00b01dc38` | `exact_code`, class identical | 1000 (98 ↔ 98 instructions) |
| 27.2 ↔ 27.3 | `0xfffffff00b01dc38` | `0xfffffff00b066874` | structure, class changed | 536 (changes: instructions, call_targets, strings, constants, size) |

**The 27.0 and 27.2 functions are byte-identical.** Everything below is therefore
27.2 (== 27.0) vs 27.3.

### 1.1 Pre-fix instruction stream (27.2, `0xfffffff00b01dc38`, verbatim)

```
0xfffffff00b01dc80  ldr  w8, [x0, #0x4]      ; sendmap entry .end
0xfffffff00b01dc84  ldr  w9, [x19, #0xb4]    ; tp->snd_una
0xfffffff00b01dc88  cmp  w8, w9
0xfffffff00b01dc8c  b.pl <continue>          ; SIGNED end >= snd_una  (accept partial-below)
…
0xfffffff00b01dcb8  ldrb w8, [x0, #0xc]      ; entry flags
0xfffffff00b01dcbc  ldp  w9, w10, [x0]       ; start, end
0xfffffff00b01dccc  mov  x0, x20             ; verbose-gated log only
0xfffffff00b01dcdc  bl   <os_log>            ; "stale RACK segment … below snd_una"
```

The whole function never reads `tp->t_bytes_lost` (`[x, #0x538]`).

### 1.2 Fixed instruction stream (27.3, `0xfffffff00b066874`, verbatim)

```
0xfffffff00b0668c8  sub  w10, w9, w11        ; end - snd_una
0xfffffff00b0668cc  cmp  w10, #0
0xfffffff00b0668d0  b.gt <continue>          ; STRICTLY end > snd_una
…
0xfffffff00b066948  ldr  w10, [x0]           ; entry .start
0xfffffff00b06694c  cmp  w10, w11            ; start vs snd_una
0xfffffff00b066950  b.mi <clamp block>       ; start < snd_una
…
0xfffffff00b066a28  sub  w23, w11, w10       ; clamped = snd_una - start
0xfffffff00b066a70  ldr  w9, [x19, #0x538]   ; tp->t_bytes_lost
0xfffffff00b066a74  subs w9, w9, w23
0xfffffff00b066a78  b.lo <guard>             ; UNDERFLOW GUARD
0xfffffff00b066a88  str  w9, [x8, #0x538]    ; t_bytes_lost -= clamped
0xfffffff00b066a8c  ldr  w10, [x8, #0xb4]    ; snd_una
0xfffffff00b066a90  str  w10, [x0]           ; entry .start = snd_una   (CLAMP)
```

### 1.3 Pseudocode delta (verbatim zword pair hunk lines)

```c
- if ((int32_t)(*v3 - x0->field_b4) >= 0) {          // 27.2: end >= snd_una
+ if ((int32_t)(*v3 - x0->field_b4) > 0) {           // 27.3: end >  snd_una
…
+     if ((int32_t)(v5 - x0->field_b4) < 0) {        // start < snd_una
+         uint32_t v7 = x0->field_b4 - v5;           // clamped length
+         …log "clamp partial-below RACK segment [%u, %u) flags 0x%x to snd_una %u"
+         v8 = x0->field_538 - v7;                   // bytes_lost - clamped
+         if (x0->field_538 < v7) {                  // guard
+             …log "bytes_lost (%u) smaller than clamped length (%u)"
+             v8 = 0;
+         }
+         x0->field_538 = v8;
+         *v1 = x0->field_b4;                       // clamp entry
+     }
…
- fn_15274(…, "stale RACK segment [%u, %u) flags 0x%x below snd_una %u")
+ fn_15274(…, "stale RACK segment [%u, %u) flags 0x%x at or below snd_una %u")
```

New strings only in 27.3 (both referenced by `0xfffffff00b066874`):
`0xfffffff00708e0b6 "bytes_lost (%u) smaller than clamped length (%u)"` and
`"clamp partial-below RACK segment [%u, %u) flags 0x%x to snd_una %u"`.

### 1.4 What the check is

`tcp_output` (`0xfffffff00afadd94` in 27.0; the sole caller of `tcp_rack_output`) asks RACK for a
retransmit segment and a length. `t_rack` sendmap entries track every sent segment as
`{u32 start; u32 end; …; u8 flags@0xc; entry *next@0x10}`. When an entry straddles `snd_una`
(partially acknowledged), 27.2 computed `len = end - start`, which overstates the
unacknowledged bytes by `snd_una - start`, and the caller then credited that entire length
against `t_bytes_lost`. 27.3 clamps the entry to `snd_una` first and refuses to subtract more
than `t_bytes_lost` holds. The underflow is unsigned (`subs` + `b.lo`), exactly the
"integer underflow" impact shape.

Corroboration that `t_bytes_lost` inconsistency is a real panic surface in this family: 27.0 and
27.2 already contain
`"bytes_lost (%u) can't be smaller than already lost segment length"`
(27.0 `0xfffffff00afb9308`, `0xfffffff00afb9bc0`; 27.2 `0xfffffff00b0023b4`, `0xfffffff00b002c6c`)
and `"bytes_lost (%u) and/or bytes_retransmitted (%u) can't be smaller …"`. An underflow produced
by `tcp_rack_output` can trip those asserts elsewhere in the RACK logic.

## 2. Two sibling fixes in the same window

| fix | 27.0 | 27.2 | 27.3 | receipt |
|---|---|---|---|---|
| `m_copym_with_hdrs` signed-length panic | absent | absent | present, `0xfffffff00b1f73c0` / `0xfffffff00b1f674c`, string `0xfffffff0070a7432 "%s n %p bad copy len %d @%s:%d"` | `zword find-string` on all three |
| IPsec-offload lifetime asserts | `feth_ipsec` exists (5 strings), no lifetime asserts | same | 8 `feth_ipsec` strings incl. `io->io_refcnt > 0`, `feth_ipsec_gate_owner == current_thread()`, `key_install_offload_sa: handle 0x%llx abandoned to an in-progress teardown` | `zword find-string` on all three; `0xfffffff00b2df010` (the `io_refcnt > 0` site) has **no 27.2 pair** (`zword diff --view pair` → `status: not_found`) = new function |

`tcp_output` itself changed between 27.2 and 27.3 (pair `0xfffffff00afadd94`, 1648 ↔ 1648
pseudocode lines, 74 added / 74 removed) and it builds the retransmit mbuf with the length RACK
returns, which is why the RACK and `m_copym` fixes plausibly form one chain. That linkage is
**not** proven: the specific `tcp_output → m_copym_with_hdrs(len)` edge was not traced to a
single call site.

## 3. CVE assignment

Advisory lines in scope (iOS 27.3): CVE-2026-132534 (race → remote termination),
CVE-2026-132460 (integer underflow → termination or corrupt kernel memory),
CVE-2026-132463 (double free, remote → termination or corrupt kernel memory).

Grades: **PROVEN** = both-side instruction/pseudocode decisive · **SHAPE** = impact fits, no
advisory-level proof. Per `docs/NUANCES.md` §7, a same-window fix is consistent with, not proof
of, membership in an advisory line.

| CVE line | best candidate | fix receipt grade | CVE attribution grade | reasoning |
|---|---|---|---|---|
| **132460** integer underflow | `tcp_rack_output` clamp + `bytes_lost` guard | **PROVEN** (§1) | **SHAPE** (primary) | explicit unsigned `subs`/`b.lo` underflow guard; impact wording "termination or corrupt kernel memory" matches a wrapped `t_bytes_lost` |
| 132460 (same line) | `m_copym_with_hdrs` `bad copy len %d` | SHAPE (new panic, one side) | SHAPE | a signed negative copy length is an underflow; no path to it proven |
| **132534** race → remote termination | `tcp_rack_output` | PROVEN fix | SHAPE (secondary) | RACK is timer/ACK-driven and remote-reachable; but the fix is arithmetic, not a lock |
| **132463** double free (remote) | IPsec-offload refcount/teardown asserts | SHAPE (new asserts, new function) | SHAPE | refcount-before-free and "abandoned teardown" are double-free/race shapes; the whole subsystem is reworked in 27.3 so fix vs feature is inseparable |

Primary assignment: **CVE-2026-132460**, TCP RACK (`tcp_rack_output`), attribution SHAPE with
the fix itself PROVEN. Secondary: 132534 (race wording), with the IPsec asserts as the 132463
shape candidate. No line is CONFIRMED: that needs the 27.3 advisory credits or a device receipt.

## 4. Trigger recipe (TCP RACK)

### 4.1 What drives it

`tcp_output` on the app's own TCP socket → `tcp_rack_output` walks `t_rack` sendmap entries.
The precondition for the fixed code path is a sendmap entry with `start < snd_una <= end`, i.e.
a **partially acknowledged segment**, and enough SACK/reordering churn that RACK selects it for
retransmission while `t_bytes_lost` is nonzero.

- **App-side:** open a TCP socket (plain BSD sockets are allowed by the app sandbox). An app
  without entitlements can do *only* this for this bug: it can shape its own socket.
- **SACK holes** (`snd_holes`) come from SACK blocks in the peer's ACKs, which requires a peer
  that reorders/loses. Loopback never reorders, so the app alone cannot create the
  deterministic condition; the app must connect to a peer the researcher controls (or the peer
  connects to the app's listener). IPsec is *not* needed.
- **IPsec path:** not app-reachable without a `NEPacketTunnelProvider`/network-extension
  entitlement, so it is documented but not the PoC target.

### 4.2 Deterministic peer setup (the oracle)

On a Linux peer on the same LAN (reordering + loss is what fills SACK holes):

```sh
# shape the link to the phone
sudo tc qdisc add dev eth0 root netem delay 20ms 10ms loss 5% reorder 25% 50%
# a slowly draining receiver keeps the send window tight
python3 - <<'PY'
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)
s.bind(("0.0.0.0", 9000)); s.listen(1)
c, a = s.accept(); print("peer connected", a)
while True:
    d = c.recv(256)
    if not d: break
    time.sleep(0.002)          # hold the window shut; SACK blocks report the gaps
PY
# remove afterwards: sudo tc qdisc del dev eth0 root
```

Then run the app with `-peer <peer-ip> 9000`.

### 4.3 Can the app control timing and heap?

Partially, and the PoC does what it can:

| knob | controlled by the app | effect |
|---|---|---|
| MSS (`TCP_MAXSEG`) | yes | small segments → partial ACKs land mid-sendmap more often |
| `SO_SNDBUF` / `SO_RCVBUF` | yes | sizes the socket buffers and the mbuf pools (heap shape) |
| write chunk size + pacing | yes | keeps `tcp_output` running with a partially filled send buffer |
| `TCP_NOPUSH` flush / `MSG_OOB` | yes | odd segment boundaries and urgent-data paths |
| `TCP_RXT_CONNDROPTIME` | yes (public option) | retransmit-driven connection drop |
| RST timing (`SO_LINGER {1,0}`) | yes | tears down while sendmap entries are live |
| parallel connections | yes | more sendmap/socket zones to groom |
| **exact ACK/SACK sequence** | **no** | peer only |
| **RACK timer expiry** | **no** | kernel |

The heap is the kernel's socket/sendmap zones; the app can flood them with many connections and
chosen buffer sizes, but there is no app-side read of where an object lands.

### 4.4 Loopback mode (baseline, no peer)

The PoC's default mode creates an in-process TCP pair with a starved receiver window,
throttled reads, small MSS and an RST close, then rapid connect/write/RST churn. Loopback
produces partial ACKs but no SACK holes, so treat it as a regression/stress baseline: it shows
whether RACK engages (`tcpinfo` reordering flag, retransmit counters) and can still exercise the
`start < snd_una` clamp path through window-limited partial reads.

## 5. PoC

`amskiy/poc_rack_uaf.m` — Objective-C, ARC, iOS; a single `main()`, no XPC dependency, so it is
a drop-in for `amskiy/poc.m` in the `run.sh` project (bundle id `com.example.calk1` unchanged).

- fsynced receipts: `Documents/kread_rack_receipt.log` (every line fsynced) and
  `Documents/kread_rack_uaf.log`.
- logs the RACK sysctls (read-only) and `TCP_CONNECTION_INFO` counters (SACK bit, reordering
  flag, txretransmitpackets, rxoutoforderbytes) before, during and after each round.
- modes: default loopback rounds + churn; `-peer HOST PORT`; `-seconds N`; `-rounds N`.
- panic-watch: the header and the final receipt line explain that a panic shows up as a reboot
  plus a `.ips` (which `run.sh` collects automatically), and that the last fsynced receipt names
  the round that was running.

Run:

```sh
cp amskiy/poc_rack_uaf.m amskiy/poc.m && cd amskiy && \
TEAM_ID=3X5K7V8H2L BUNDLE_ID=com.example.calk1 \
  ./run.sh ios 00008140-00055CCA0A78801C -seconds 120
```

## 6. Verification

```sh
xcrun --sdk iphoneos clang -fsyntax-only -fobjc-arc \
  -isysroot $(xcrun --sdk iphoneos --show-sdk-path) amskiy/poc_rack_uaf.m
```

Result: **SYNTAX OK** (no diagnostics). Not built into an IPA and not run on the device in this
session.

## 7. Honest negatives and caveats

1. The 27.3 RACK code is partly *new arithmetic* (the clamp block is new control flow), so it is
   a hardening of the old path as much as a fix of it. The behavior change on the old side is
   real: 27.2 returns an over-long length for a partial-below entry and never touches
   `t_bytes_lost`; 27.3 clamps and guards.
2. The pre-fix verbose log path (`b.pl` branch) is gated by `rack_verbose`-style state; on a
   non-verbose build the old bug is silent accounting corruption, not a guaranteed panic. The
   crash oracle relies on the downstream `bytes_lost` asserts or the `m_copym` underflow.
3. No device receipt exists yet. Nothing here is CONFIRMED against an advisory credit.
4. The `tcp_output → m_copym_with_hdrs` chain is plausible, not traced.
5. The IPsec-offload asserts are in a 27.3-reworked subsystem; the fix cannot be separated from
   feature work by diff alone, and the path needs entitlements an ordinary app lacks.

## 8. Reproduce

```sh
S=$TMPDIR/rack_zword; mkdir -p "$S" && chmod 700 "$S"
zword diff <27.0 kernel> <27.2 kernel> --store "$S" --view pair \
      --function 0xfffffff00b01dc38 --side new --budget-ms 60000      # identical, 98 insns
zword diff <27.2 kernel> <27.3 kernel> --store "$S" --view pair \
      --function 0xfffffff00b01dc38 --side old --limit 200            # clamp + guard hunks
zword instructions-at 568fb3c8… 0xfffffff00b01dc8c --store "$S"       # b.pl  (pre-fix)
zword instructions-at f69b4899… 0xfffffff00b066a70 --store "$S"       # subs/b.lo (guard)
zword find-string <each kernel> "bad copy len" --store "$S"
zword find-string <each kernel> "io_refcnt > 0" --store "$S"
```
