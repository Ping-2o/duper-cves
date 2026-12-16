# CVE-2026-132413 (TCC) - deep fix map, app path and PoC

Authorized security research on the owner's iPhone 16e (iPhone17,5, iOS 27.0)
and publicly shipped firmware. Advisory line:
<https://support.apple.com/en-us/150141> - "TCC: An app may be able to break
out of its sandbox. A race condition was addressed with additional validation."
Credit includes Taj C (forcequitOS), Johnny Franks, Huy Nguyen (34306) of
Calif.io.

> Note: the task pointed at `analysis/fixdiff_27_2_vs_27_3/04_amfi_and_sandbox/TCC_132413.md`
> as prior work, but that file (and the `04_amfi_and_sandbox` folder) does not
> exist in this checkout. Everything below was rebuilt from the shipped
> binaries and the already-extracted `ipsw-diffs-27rc` trees.

## 0. Inputs and exact builds

| Component | 27.2 (pre-fix) | 27.3 (fix) |
|---|---|---|
| TCC.framework (dyld cache) | 921.0.2.0.0, from `24B115__iPhone17,5` | 925.0.12.0.2, from `24C65__iPhone17,5` |
| `tccd` (rootfs) | `24B115__iPhone17,5/.../TCC.framework/Support/tccd` | `24C65__iPhone17,5/.../TCC.framework/Support/tccd` |

`tccd` is not in the dyld shared cache; it was pulled from each IPSW with
`ipsw extract --files --pattern '.*/tccd$' <IPSW>` (the 27.3 root DMG needs a
`TMPDIR` with several GB free).

Reproduction (all paths are placeholders):

```sh
# TCC.framework out of the dyld cache
ipsw dyld extract <firmware>/<dsc> /System/Library/PrivateFrameworks/TCC.framework/TCC -o <workdir>/tcc272
ipsw dyld extract <firmware>/<dsc> /System/Library/PrivateFrameworks/TCC.framework/TCC -o <workdir>/tcc273

# tccd out of the root filesystem
TMPDIR=<workdir>/tmp ipsw extract --files --pattern '.*/tccd$' <firmware>/iPhone17,5_27.2_24B115_Restore.ipsw -o <workdir>/tccd272
TMPDIR=<workdir>/tmp ipsw extract --files --pattern '.*/tccd$' <firmware>/iPhone17,5_27.3_24C65_Restore.ipsw -o <workdir>/tccd273
```

All pseudocode below is from the zword MCP decompiler over those four binaries.

## 1. The fix family (TCC.framework)

### 1.1 The changed entry point

`_tcc_server_send_request_authorization`:

| | 27.2 | 27.3 |
|---|---|---|
| address | `0x1bb845138` | `0x1bc381184` |
| size | 984 B (end `0x1bb845510`) | 1260 B (end `0x1bc381670`) |

The 27.3 version takes one more argument (`x6`, the reply block / connection
context) and forks the cache path on whether the request carried an indirect
object with a target-app audit token.

### 1.2 27.2: the cache key is only (service, subject credential)

Lookup, 27.2 (call site `0x1bb8452d0`):

```
v10 = tcc_authorization_cache_copy_authorization(cache->field_40, service, subject_credential);
if (v10 == 0) goto send_request;                    // miss -> normal path
right = tcc_authorization_record_get_authorization_right(v10);
if ((right != 6 && right != 1) || audit_token_cache_max_size != 0) {
    // cached record is an "allow" (right 1 or 6) and the cache is enabled:
    // log it, then answer the caller straight from the cache and return
    if (reply_handler_policy == 1) { reply(v10); return tcc_release(v10); }
    return send_reply_to_connection(v10);
}
tcc_release(v10);
goto send_request;                                // deny / cache disabled -> re-send
```

Insert, 27.2 (`0x1bb845ea4`, inside
`___tcc_server_send_request_authorization_block_invoke_3` at `0x1bb845974`;
guarded by the `do_not_cache` flag and the block fields at +0x48/+0x4c/+0x54):

```
tcc_authorization_cache_set_authorization(cache->field_40, service, subject_credential, record);
```

`_tcc_authorization_cache_copy_authorization` (`0x1bb844f04`) is a two-level
dictionary walk, quoted from its pseudocode:

```
lock(cache + 8);
v1 = dict_get(cache[9], service);
if (v1 != 0) { v2 = dict_get(v1, subject_credential); if (v2) tcc_retain(v2); }
...
log "GET: (%s, %@) -> %@"   // service, subject credential, record
unlock(cache + 8);
```

There is no target token anywhere in the key, and no generation value.

### 1.3 27.3: the key is (subject AT || target AT), plus a generation check

Lookup path, 27.3 (instructions `0x1bc3812f0`-`0x1bc3813bc`):

```
if (cache_policy != 0) skip_cache;                       // 0x1bc38130c
...
if (indirect_object != 0 && indirect_auth_cache_max_size >= 1) {
    if (tcc_credential_get_audit_token(subject_credential, &subjectAT) != 0)   // 0x1bc381388
        have_target = tcc_indirect_object_get_target_app_audit_token(indirect_object, &targetAT); // 0x1bc381398
}
if (have_target) {
    generation = tcc_authorization_cache_indirect_auth_get_generation(cache->field_40); // 0x1bc381330
    record = tcc_authorization_cache_indirect_auth_copy(cache->field_40, service,
                                                        subjectAT, targetAT);          // 0x1bc381358
} else {
    record = tcc_authorization_cache_copy_authorization(cache->field_40, service,
                                                        subject_credential);           // 0x1bc3813ac
}
```

Insert path, 27.3 (`0x1bc382064`, inside
`____tcc_server_send_request_authorization_block_invoke_3` at `0x1bc381ad8`):

```
x0 = cache->field_40;  x1 = service;
x5 = block->field_48;                 // generation snapshot, see 1.4
x2 = &subjectAT;  x3 = &targetAT;  x4 = record;
tcc_authorization_cache_indirect_auth_set(x0, x1, x2, x3, x4, x5);
```

### 1.4 Where the generation comes from and how it is enforced

* Getter `_tcc_authorization_cache_indirect_auth_get_generation` `0x1bc38f398`:
  `lock(cache+0x50); g = cache[0xc]; unlock; return g;` (cache[0xc] is offset 0x60).
* It is read while the request is prepared (`0x1bc381330`, result in `x28`) and
  stored into the reply block literal with `stp x22, x28, [sp, #0xa0]`
  (`0x1bc381490`); the block base is `sp+0x60`, so `x28` lands at block+0x48 -
  the value later loaded as `x5` at `0x1bc38203c`.
* Setter `_tcc_authorization_cache_indirect_auth_set` `0x1bc38f3d0` starts with:

```
hash = CFHashBytes(g_1e00d1b70, {subjectAT, targetAT}, 0x40);   // 64-byte key
...
lock(cache + 0x50);
if (cache[0xc] != generation_snapshot) {                        // offset 0x60
    log "SET: dropped for <service>, generation moved";
    unlock; release(hash); return;
}
... insert hash -> record into per-service dict ...
```

* Bumping `_tcc_authorization_cache_indirect_auth_clear` `0x1bc38efe8`:

```
lock(cache + 0x50);
cache[0xc] = cache[0xc] + 1;          // generation++
drop the per-service dict;
log "CLEAR: <service>";
unlock;
```

It is called from `_tcc_authorization_cache_handle_authorization_changed_for_service`
(call site `0x1bc38eca8`) and
`_tcc_authorization_cache_handle_authorization_changed_for_service_clear`
(`0x1bc38f0e4`), i.e. from the change monitor when the stored policy for a
service changes.

* Copy `_tcc_authorization_cache_indirect_auth_copy` `0x1bc38f1a8`:

```
key = CFHashBytes(g_1e00d1b70, {subjectAT, targetAT}, 0x40);
lock(cache + 0x50);
serviceDict = dict_get(cache[0xb], service);
entry = serviceDict ? dict_get(serviceDict, key) : 0;
if (entry) { record = entry->field_18; tcc_retain(record); }
log "GET: (%s, subject pid %d, target pid %d) -> hit|miss";
unlock;
```

The key is literally the 64 bytes `subject audit token || target audit token`;
the per-service dictionary is `cache[0xb]`, the entry holds the record at +0x18.

### 1.5 Exact attacker-observable consequence in 27.2

For a fixed (client, service), the first authorization record computed is served
to every later request regardless of `target_token`, and a late reply for one
target can overwrite the entry used by another. Because the served record can
be an **allow** (right `1` or `6` in the check above), a client can receive an
allow that was decided for a different target app without a new prompt - the
sandbox boundary the target app is supposed to impose is bypassed from the
client's point of view. In 27.3 the target AT is part of the key, so the entry
is no longer shared across targets, and the generation check drops a reply that
was computed before a policy change (the "race condition ... additional
validation" wording of the advisory).

## 2. The app-side path

### 2.1 TCC.framework entry points

* `TCCAccessRequest(service, options, reply)` - exported at `0x1bc37f868`
  (27.3). `reply` has the signature `(BOOL granted, BOOL restricted)`
  (`___TCCAccessRequest_block_invoke_8` at `0x1bc380260` calls the app block
  with `result` and `restricted` read from the reply XPC dictionary).
* `TCCAccessCheckAuditToken(service, auditTokenData, options)` - exported at
  `0x1bc382930` (27.3). It is the shortest app-reachable wrapper that takes a
  caller-supplied audit token: its pseudocode builds a 4-key options dictionary
  whose values are `x1` (the token), a preflight flag, a sync-callback flag and
  the purpose string, then calls `TCCAccessRequest`.
* `TCCAccessPreflightWithAuditToken` - exported at `0x1bc3842ac`.

The option keys are CFString constants in TCC.framework:

```
_kTCCAccessRequestOptionTargetToken    // 0x1bc397591, value: 32-byte CFData
_kTCCAccessRequestOptionPreflight      // 0x1bc39756f, value: CFBoolean
_kTCCAccessRequestOptionSyncCallback   // 0x1bc3975b5, value: CFBoolean
kTCCAccessCheckOptionPurposeRequired   // exported data, 0x1ec904520
```

`CFDictionary` matches keys by value, so `CFSTR("_kTCCAccessRequestOptionTargetToken")`
is accepted even though the framework constant is not exported.

### 2.2 Transport fields

`_tccd_send_message` (`0x1bc37e0f8`, 27.3) puts the request on the wire. The
message dictionary carries:

| Field | Meaning |
|---|---|
| `TCCD_MSG_ID` | request UUID / message id |
| `TCCD_MSG_SPI_VERSION` | `2` (`_tcc_server_message_request_authorization_with_indirect_object` sets it) |
| `TCCD_MSG_REQUEST_TYPE_KEY` | `0` |
| `target_token` | 32-byte audit token data from `_kTCCAccessRequestOptionTargetToken`; `_tccd_send_message` checks it is a data value and converts pid/pidversion for logging |
| `TCC_MSG_REQUEST_AUTHORIZATION_SUBJECT_CREDENTIAL_DICTIONARY_KEY` | encoded subject credential |
| `TCC_MSG_REQUEST_AUTHORIZATION_INDIRECT_OBJECT_CREDENTIAL_DICTIONARY_KEY` | encoded indirect object |

Subject-credential dictionary keys (from the message encoder):
`TCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY`,
`TCCD_MSG_CREDENTIAL_AUTHENTICATOR_TYPE_KEY`,
`TCCD_MSG_CREDENTIAL_AUTHENTICATOR_DATA_KEY`,
`TCCD_MSG_CREDENTIAL_ASSUMED_IDENTITY`, `TCCD_MSG_IDENTITY_ID_KEY`,
`TCCD_MSG_IDENTITY_TYPE_KEY`, `TCCD_MSG_IDENTITY_VERIFIER_TYPE_KEY`,
`TCCD_MSG_IDENTITY_VERIFIER_CODE_REQUIREMENT_KEY`.

Indirect-object dictionary keys (encoder/decoder in TCC.framework):

| Field | Source in 27.3 |
|---|---|
| `fine_grained_object_identifier` | `tcc_indirect_object_encode_to_dictionary` |
| `fine_grained_object_identifier_type` | same |
| `indirect_object_audit_token` | 32 bytes copied from object+0x48, written only when object+0x68 == 1 |
| `indirect_object_bundle_path` | reply-side object construction |
| `indirect_object_target_app_attribution_method` | reply-side object construction |
| `TCCD_MSG_IDENTITY_TYPE_KEY` / `TCCD_MSG_IDENTITY_ID_KEY` | identity metadata |

`_tcc_indirect_object_create_with_target_app_audit_token` (`0x1bc387264`)
initializes the object as: identity type `0x68` at +0x40, 32-byte token at
+0x48, `has_audit_token = 1` at +0x68. `_tcc_indirect_object_get_target_app_audit_token`
(`0x1bc387304`) returns those 32 bytes only when `+0x40 == 0x68 && +0x68 == 1`.

### 2.3 tccd side

`-[TCCDServer targetAuditToken:fromMessage:error:]` is byte-for-byte the same
logic in both builds (27.2 `0x1000509e4`, 27.3 `0x1000511d8`):

```
data = xpc_dictionary_get_data(message, "target_token", &len);
if (data == 0 || len != 0x20) { [self makeError:...]; return NO; }
*tokenOut = data[0..32];
return YES;
```

So the target token is accepted purely as 32 bytes; there is no entitlement
check in this method. In 27.3 the token is then resolved by the **new**
`+[TCCDAccessGeneralizedIndirectObject targetAppForAuditToken:requestingProcess:service:error:]`
(`0x10006733c`; the method does not exist in the 27.2 `tccd`) into an app
identity, which is what reaches the indirect object consumed by
`_tcc_server_send_request_authorization`. In 27.2 the same token was consumed by
`-[TCCDAttributionChain initWithMessage:...]` / `-[TCCDAccessIdentity initWithMessage:]`
for the access decision, but it never reached the TCC.framework authorization
cache key.

### 2.4 Can it be raced from a sandboxed app?

Yes in shape: `TCCAccessRequest` is a normal app-facing API, the reply is
asynchronous by default, and `target_token` is caller data. The two racing calls
are "same service + same subject, different target token". What is *not*
provable from the shipped TCC.framework alone is whether tccd accepts an
arbitrary (forged) target token for a service the caller is allowed to ask
about; that is decided in `tccd`, and the resolution path above shows it is at
least parsed and turned into an access identity.

## 3. PoC

File: `amskiy/poc_tcc_132413.m` (Objective-C, ARC, iOS; no project edits;
bundle id unchanged, `com.example.calk1`).

Header: TEAM_ID `3X5K7V8H2L`, device `00008140-00055CCA0A78801C`, plus the
drop-in run command.

What it does:

1. `dlopen` TCC.framework and `dlsym` `TCCAccessRequest` and
   `TCCAccessCheckAuditToken` (no link flags, no private headers).
2. Reads its own 32-byte audit token with
   `task_info(mach_task_self(), TASK_AUDIT_TOKEN, ...)`.
3. Builds target B as the same token with `val[5]` (pid) and `val[7]`
   (pidversion) incremented; `TCC_POC_TARGET_TOKEN=<64 hex>` substitutes a real
   second target.
4. Sends `TCCAccessRequest` with `_kTCCAccessRequestOptionTargetToken`,
   `_kTCCAccessRequestOptionPreflight = true`, `_kTCCAccessRequestOptionSyncCallback = false`,
   and records `granted`, `restricted` and round-trip milliseconds:
   warm A, measure A (hit baseline), measure B after A, warm B, measure B, then
   race A and B concurrently.
5. Prints a verdict: `REUSE-SUSPECT` when B returns A's answer at cache-hit
   latency while a real B lookup was slower (27.2 behavior), `NO REUSE
   OBSERVED` when B is answered on its own target (27.3 behavior), otherwise
   `INCONCLUSIVE` and tells the tester to compare with the
   `subsystem == "com.apple.TCC"` log lines (27.3 logs
   `GET: (<service>, subject pid N, target pid M) -> hit|miss`; 27.2 logs
   `GET: (<service>, <credential>) -> <record>` with no target).
6. Also calls the synchronous `TCCAccessCheckAuditToken` with both tokens.

Verification:

```
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
clang -fsyntax-only -x objective-c -fobjc-arc -fblocks -isysroot "$SDK" \
  -target arm64-apple-ios17.0 -Wall -Wextra amskiy/poc_tcc_132413.m
# SYNTAX_OK
```

Run: build the app as usual, call `poc_tcc_132413_run()` from a probe row, then

```
xcrun devicectl device process launch --device 00008140-00055CCA0A78801C com.example.calk1 -- -autorun 0
```

### PoC status

The PoC is complete as a buildable logic oracle. It cannot *by itself* prove
cache reuse on a given device because:

* a cached record must exist for (service, subject) first; if no policy record
  is cached, both targets miss and the answers are equal for a legitimate
  reason. The tester should grant the service once (or run on a service with a
  stable stored decision) and repeat;
* whether a sandboxed client may pass a target token that tccd accepts is a
  tccd policy question. The methods above show the token is parsed as 32 bytes
  and resolved to an identity, but an entitlement or policy gate elsewhere in
  `tccd` was not audited here;
* the app needs a usage description for the chosen service; the default
  `kTCCServiceCamera` can be changed with `TCC_POC_SERVICE`.

Even when reuse is not observed, the `GET: ... -> hit|miss` log lines give a
direct, per-target answer of whether the cache key included the target.

## 4. Receipts summary

```
TCC.framework 27.2 921.0.2.0.0      TCC.framework 27.3 925.0.12.0.2
  __tcc_server_send_request_authorization  0x1bb845138   0x1bc381184
  authorization_cache_copy_authorization  0x1bb844f04   0x1bc380f50
  authorization_cache_set_authorization   0x1bb847ebc   (plain cache kept)
  indirect_auth_get_generation            -             0x1bc38f398
  indirect_auth_copy                     -             0x1bc38f1a8
  indirect_auth_set                       -             0x1bc38f3d0
  indirect_auth_clear                     -             0x1bc38efe8
  lookup call site                       0x1bb8452d0   0x1bc381358 (indirect) / 0x1bc3813ac (plain)
  set call site                          0x1bb845ea4   0x1bc382064

tccd 27.2                             tccd 27.3
  -[TCCDServer targetAuditToken:fromMessage:error:]  0x1000509e4   0x1000511d8
  +[TCCDAccessGeneralizedIndirectObject targetAppForAuditToken:requestingProcess:service:error:]  -   0x10006733c
```

## 5. Limits

* `tccd`'s full authorization pipeline (entitlement checks, prompt policy) was
  not fully mapped; only the target-token parsing and the 27.3 target-app
  resolution were compared.
* `TCCAuthorizationService.framework` was not analyzed in this pass.
* No on-device run was performed here; the PoC was verified with
  `clang -fsyntax-only` only.
