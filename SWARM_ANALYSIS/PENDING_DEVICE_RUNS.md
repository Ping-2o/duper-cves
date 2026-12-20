# Pending on-device verification queue

Prepared 2026-12-19. Device: iPhone 16e (iPhone17,5), iOS 27.0 RC 24A435,
UDID **<UDID>**, team <TEAMID>, bundle `com.example.calk1`.

The canonical UDID is the one `xcrun devicectl list devices` prints and the one in
every PoC header; a variant with an extra `0` in the second group
(`00008140-000055...`) appears only in the task note and is a typo.

Run everything with:

```sh
sh amskiy/run_pending.sh            # 6 pending runs, ordered by value
sh amskiy/run_pending.sh --uaf      # + the 3 UAF reruns (only for a NEW variant)
sh amskiy/run_pending.sh --only m2s_tile,cm_consumer
sh amskiy/run_pending.sh --dry-run  # print the commands, touch nothing
```

The script copies each PoC to `amskiy/poc.m`, runs
`TEAM_ID=<TEAMID> BUNDLE_ID=com.example.calk1 ./run.sh ios <UDID> -seconds N`,
then pulls the app's Documents log(s) and new crash reports to
`amskiy/out/pending/<name>/`. It backs the previous `poc.m` up to
`amskiy/out/pending/poc.m.bak`.

## Queue (in run order)

Every row runs after `cp amskiy/<PoC> amskiy/poc.m`; the command column is the
rest of the recipe (env is set by the script).

| # | PoC | run command | expected receipt | log file | value |
|---|-----|-------------|-------------------|----------|-------|
| 1 | `poc_backboardd_rpu.m` | `./run.sh ios $UDID -seconds 60` | backboardd `.ips`: `EXC_ARM_PAC_FAIL` / `PAC_EXCEPTION` at QuartzCore `retabsppc` on `com.apple.coreanimation.display`, `LR=0x4141414141414141`; or the app log's hand-off result + backboardd pid respawn. (Earlier run trapped in UIKit's no-scene-lifecycle assertion; this file suppresses it and falls back to a UIKit-free CAContext path.) | `Documents/kread_backboardd_rpu.log` + backboardd `.ips` | **highest** - the only run that delivers the RPU through the shipped WindowServer path (the ACE goal) |
| 2 | `poc_inproc_hdr.m` | `./run.sh ios $UDID -seconds 60` | probe line saying whether QuartzCore's `CMGetDMVersionLevelFromRPU` cache slot resolved in-process after `CARenderer` beginFrame/render; if the parse overruns, this app's `.ips` with pc/lr near `tonemap_surface_internal`. The forked control parse says whether the payload is effective on this build. | `Documents/inproc_hdr.log` (not `kread_*` - plain `run.sh` would not pull it) | **high** - proves in-process reachability without backboardd |
| 3 | `poc_m2s_tile.m` | `./run.sh ios $UDID -seconds 30` | UNDER-run mirror: `kIOReturnBadMedia` (0xe00002d1) + kernel line `... Plane %u Size %llu cannot support a stride ...`; OVER-run cell: panic/reboot means the accepted over-run reached the DMA. | `Documents/kread_m2s_tile.log`, `Documents/kread_m2s_receipt.log` | **high** - kernel-side validator; 27.3 has the fixed predicate |
| 4 | `poc_coremedia_ace.m` | `./run.sh ios $UDID -seconds 30` | Cell A control: `countA=4 expected`, clean return. Cell B trigger: `EXC_BAD_ACCESS` at `0x4141414141414141` with the `x21`/`x22` asm receipt. | `Documents/kread_coremedia_ace.log` | **medium** - register receipt (no PC control; LR is PAC-protected) |
| 5 | `poc_coremedia_ace_arm64e.m` | `./run.sh ios $UDID -seconds 40` | arm64 device build: marker longjmp (`rc=2`) through the saved LR, or the caught fault (`-lrkind fault`); log prints `x21=... x22=... (asm receipt)`. arm64e path (PAC enum / `blraaz`) only on an arm64e build. | `Documents/kread_cm_ace.log` | **medium** - unsigned-LR path receipt, one fire per process |
| 6 | `poc_coremedia_consumer.m` | `./run.sh ios $UDID -seconds 30` | `after call x21=... x22=...` receipts for cells A-E; cell D/E non-crashing PC control (`[fn] MARKER() executed`); cell C fault dump with fault address and x21/x22/x9. Mac-verified; the device run shows the arm64 cells. | `Documents/kread_coremedia_consumer.log` | **medium-high among receipts** - the only controlled write / PC-control primitive, but our own consumer |

### Optional UAF reruns (`--uaf`)

Already run clean (vnode v1/v2: 120 s / 240 s, no OVERLAP or LEAKED SUSPEND).
Only rerun when the report says a new `vN` is warranted.

| PoC | run command | expected receipt | log file | value |
|-----|-------------|-------------------|----------|-------|
| `poc_upl_uaf.m` | `./run.sh ios $UDID -seconds 120` | panic whose backtrace names a UPL copyout path, or a clean run (honest negative: no app-reachable SK copyout). | `Documents/kread_upl_uaf.log` | low unless new variant |
| `poc_vnode_uaf.m` | `./run.sh ios $UDID -seconds 180` | `OVERLAP` / `LEAKED SUSPEND` / `PROBE TIMEOUT` receipt, else the periodic SUMMARY. Also `kread_vnode_last.txt` fixed-size last-before slots. | `Documents/kread_vnode_uaf.log` | low unless new variant |
| `poc_rack_uaf.m` | `./run.sh ios $UDID -seconds 120` (peer mode: `-peer HOST PORT`) | panic in `tcp_output` / `m_copym_with_hdrs` (the `.ips` is the receipt), or the fsynced round receipts. | `Documents/kread_rack_uaf.log`, `Documents/kread_rack_receipt.log` | low unless new variant |

## What the script collects per run

`amskiy/out/pending/<name>/`:

- `run.log` - everything `run.sh` printed (build, launch, kread copy, panic diff).
- `console.log` / `kread.log` - the app console and the `kread_*.log` that
  `run.sh` copies itself.
- `documents/<file>` - every file in the app's Documents, with
  `collected.tsv` marking each as `new`, `changed` or `unchanged` (the logs are
  cumulative across runs; only `new`/`changed` belong to this run).
- `crash/<file>` - every new `systemCrashLogs` entry: app `.ips`, backboardd /
  SpringBoard `.ips`, `panic-*.ips`.
- `STATUS` - seconds, `run.sh` exit code, expected-log state
  (`fresh`/`unchanged`/`missing`), app-fault flag, new-crash count, panic flag,
  device-lost flag.

`run.sh` alone only pulls the newest `Documents/kread_*.log` and only
`panic-*.ips`, so without this script `inproc_hdr.log` and the backboardd
`.ips` (the actual receipt of run 1) would be missed.

## Robustness

- `set -u` only; a failed build/install/launch or a crashing PoC never aborts
  the queue.
- Each run is timestamped; the summary at the end reports runs, fresh/stale/
  missing logs, app faults, panics and device losses.
- After each run the script checks `devicectl list devices` for the UDID; if the
  phone vanished (panic reboot) it waits up to `RECONNECT_WAIT` (default 180 s),
  then continues, or stops gracefully with a note and still prints the summary.
- The UDID/team/bundle can be overridden with `UDID=`, `TEAM_ID=`, `BUNDLE_ID=`.

## Verification

- `sh -n amskiy/run_pending.sh` - clean (exit 0).
- `sh amskiy/run_pending.sh --dry-run` - prints the six commands in the order
  above and exits 0; nothing on the device is touched.
