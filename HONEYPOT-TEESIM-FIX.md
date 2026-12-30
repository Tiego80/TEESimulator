# Honeypot Detector A1 / A7 / A10 — TEESimulator fix record

Port of the TrickyStoreOSS record in `HONEYPOT-A7-A10.md` (rounds 1–3, SM-A055F / Android 14,
KeyMint TEE, no StrongBox) to this interceptor. Every probe is the same Honeypot v2.6.1 check; the
mechanisms are the ones TEESimulator has — an in-process KeyMint TA (`kmr-ta` + BoringSSL) behind a
keystore2 binder router, with a per-profile keybox and a `patch` / `generation` mode.

Status: **built, not yet re-run on a device.** Round 1–3 code was flashed and produced the first
on-device report (M2007J3SG, 2026-12-30, Domain A 2/2 detected) where A1/H1/H1b/H4a were already
clean and the two remaining hits were `att_vts_char_wrap_diff` H3a (wrapped-key import `-33`) and
`att_sentinel_immutability` (leaf re-signed between runs). Round 4 (§7) answers both; it is built
as canary-86 (`TEESimulator-v4.0-86-f49f5ea-{Release,Debug}.zip`, commit `f49f5ea`) and has not yet
been run on the device.

| Probe | What TEESimulator did before | What it does now |
| --- | --- | --- |
| A1 `att_attest_key_split` | Attest key already minted in the TA (`cA:TRUE`, `keyCertSign`), child signed by it, same patched RoT on both leaves. `resign` could in principle re-root a leaf whose issuer is not the keybox batch subject. | Unchanged for fresh keys; `patch_attestation` now detects "already ours" leaves by issuer and returns them byte-identical (§4). |
| A7 `att_sentinel_immutability` | Patch-mode leaf re-signed with BoringSSL's **random** ECDSA nonce; `ReAttest` re-signs any stored key whose chain is not rooted in a configured keybox, so a re-attest after a config push/keybox change mutates the leaf and its signature. | RFC 6979 deterministic ECDSA (HMAC-DRBG over the P-256 order), plus an idempotent no-op for an already-patched leaf (§1); round 4 adds PKCS#8 tolerance, a by-value already-patched test and a no-op write skip (§7). |
| A10 H1 / H1b `att_char_wrap_diff` | Patch mode patched the leaf's attestation extension (705/706/718/719) but returned the real HAL's authorizations unchanged, so keystore2 stored — and `getKeyEntry` reported — the device's own levels against a certificate carrying the profile's; a symmetric key, which has no certificate, kept the device's levels next to the profile's on every EC key. | The same four tags are rewritten to the profile's in the returned `KeyCharacteristics` (patch mode: `PatchAttest`, and the `getKeyCharacteristics` read path) and on the symmetric forward paths (`generateKey`, `importKey`, `importWrappedKey`) (§2). |
| A10 H3a `wrapped-key import` | Always forwarded to the real HAL, even when the wrapping key is one this TA minted (attested by the app's own attest key) — the real TEE holds no half of it and answered `INVALID_KEY_BLOB` (-33), the exact differential the probe flags. | A wrapping key with our blob marker is unwrapped in our TA (`teesim_km_import_wrapped_key`, §7); a real TEE wrapping key still forwards. |
| A10 H4a `maxUsageCount` | 405 never lands in TEE-enforced (kmr-ta gates `UsageCountLimit` on `SecureStorage::Available`; this TA has no secure storage). | **Left alone on purpose** (§5). |

---

## 1. A7 — a re-attested leaf must be byte-identical

### What the probe watches

`hb_sentinel_v2` is an EC P-256 SIGN/SHA-256 key of a target app. The probe anchors
`{leafSha256, interSha256, pubSha256, chainLen, sentinelSignOk}` at run #1, reboots, and at run #2
fails on `certMutated` (70), `keyReplaced` (65) or `!sentinelSignOk` (70). Anything that re-signs the
leaf — with a fresh nonce, or after reading its own output as input — moves the anchor.

### Where TEESimulator could mutate it

`patch_attestation` (`rust/teesim-km/src/resign.rs`) is the only place that writes a leaf after the
fact. Two paths lead there:

* **fresh patch** — `generateKey` with no `attestationKey` in patch mode → `PatchAttest` →
  `teesim_km_patch_attestation`;
* **re-attest** — `ReAttest.run` (`app/.../ReAttest.kt`) on every config push, which re-signs every
  stored target key whose chain is not rooted in a configured keybox (`KeystoreDb.attestedKeys`
  already skips TA-minted keys by blob marker and keybox-rooted ones by chain match, so a *stable*
  sentinel is skipped — but a keybox rotation, a profile whose keybox changed, or a chain that
  embeds no keybox at all is re-signed).

BoringSSL's ECDSA (`BoringEc::begin_sign`) draws a fresh nonce per call, so both paths produced a
different leaf DER on every run; `ReAttest`'s docstring calls the operation "idempotent", which it
was not.

### What changed

**Deterministic ECDSA** — `rust/teesim-km/src/rfc6979.rs`, wired into `resign::sign_tbs` for P-256
keybox keys:

* RFC 6979 §3.2 with HMAC-SHA-256: `K = 0x00…`, `V = 0x01…`, the two seedings
  (`V‖0x00‖int2octets(d)‖bits2octets(h1)` then `V‖0x01‖…`), then `k` from the DRBG, rejected when
  `0 < k < n` fails or when `r` or `s` is 0; `r = (k·G).x mod n`, `s = k⁻¹(h1 + r·d) mod n`,
  low-S normalised, DER `SEQUENCE { r, s }`.
* `h1 = SHA-256(tbs)` reduced mod `n` (`bits2octets`), which for P-256 + SHA-256 is the digest
  itself; `qlen = hlen = 256`, so one HMAC block is a whole candidate `k`.
* The private scalar comes from the SEC1 `ECPrivateKey` the kmr-ta key wraps (`NistKey(Vec<u8>)` is
  SEC1 DER, not raw octets — `normalize_scalar` strips a leading zero and a possible `0x04` point
  prefix).
* Scalar arithmetic and the point multiplication run on BoringSSL through `openssl-sys` — the same
  FFI the crypto backend is built against — with the P-256 domain parameters hard-coded (SEC 2
  §2.4.2), so nothing depends on a NID constant the bindgen build might not surface.
* RSA PKCS#1 v1.5 signing was already deterministic.
* Non-P-256 / opaque keys keep BoringSSL's random nonce and log a warning: still a correct
  signature, just not a reproducible one. If the deterministic path itself fails, `sign_tbs` falls
  back to the same random signing rather than failing the patch.

`sec1` was added to `rust/teesim-km/Cargo.toml` at the exact version the vendored `kmr-common`
already uses (`0.7.3`), so the workspace resolves the one crate it already builds.

A unit test in `rfc6979.rs` runs the RFC 6979 A.2.5 vector (P-256, SHA-256, private key
`C9AFA9D8…6721`, message `"sample"`) and compares `r` and `s` up to the low-S flip.

**Idempotent re-sign** — `patch_attestation` now checks whether the leaf is already ours before
touching it, on two state-free conditions: the leaf's issuer is the keybox batch subject (the real
hardware never issues under it), **and** the rewrite is a no-op — `patch_key_description` over the
existing KeyDescription reproduces it byte for byte, i.e. the root of trust and the four level tags
are already the profile's. A leaf that passes both is returned **byte-for-byte**, over the same
`[leaf, keybox chain]` the first patch stored, with
`patch_attestation: leaf is already ours (issuer is the keybox batch subject and the key
description is already the profile's); returning it unchanged with N-cert chain` at debug. A real
device leaf whose issuer happened to match would fail the second condition and be patched as
usual; a keybox rotation fails the first and is re-signed under the new keybox. This is what makes
`ReAttest` re-runs, keybox re-parses and repeated config pushes converge on the same bytes — and
with the deterministic signature above it is a belt-and-braces check rather than the only
guarantee.

A child leaf attested by an attest key (`setAttestKeyAlias`) has the *attest key's* subject as its
issuer, not the keybox batch subject, so it is never mistaken for a patched normal leaf (§4).

## 2. A10 — one set of level numbers for certificate and authorizations

### What the probe compares

* **H1** — the leaf's attestation extension (TEE-enforced tags 705/706/718/719) against the TEE
  authorizations the app reads from `getKeyEntry` / `getKeyCharacteristics`.
* **H1b** — an EC key's TEE authorizations against an AES key's (symmetric keys have no certificate
  to read, so the authorizations are their only face).

In patch mode the certificate is rewritten to the profile's OS version and patch levels
(`PatchOverrides` in `resign.rs`), but `KeyCreationResult.keyCharacteristics` was copied verbatim
from the real HAL — the device's own, usually stale, values. keystore2 stores exactly what
`generateKey` returned and reports it back through `getKeyEntry`, so the two disagreed (H1), and a
symmetric key, which never has a certificate, kept the device's numbers while its EC siblings
reported the profile's (H1b).

### What changed — `keymint/keymint_router.cpp`

* `ProfileLevels { os_version, os_patchlevel, vendor_patchlevel, boot_patchlevel }` — the four
  values a profile attests, copied out of the profile under `g_cfg_mu` in `TargetFor` so they
  outlive the config swap, the same way `ta` already does.
* `PatchTeeLevels(lv, &chars)` rewrites those four tags in place at the `TRUSTED_ENVIRONMENT` and
  `STRONGBOX` levels only (the Keystore/Software level never carries them and the certificate's
  `sw_enforced` list does not either), appends any the real HAL omitted, and drops duplicates — the
  same set and ascending tag order `resign.rs` inserts into the KeyDescription.
* Applied at every place a target app's authorizations come back from real hardware:
  `PatchAttest` (both the "nothing to attest" path — symmetric/no-challenge keys — and the
  re-signed path), the symmetric forward paths in `generateKey` and `importKey`, `importWrappedKey`
  (the unwrapped key is symmetric), and the non-ours branch of `getKeyCharacteristics`.
* `teesim_cfg_add_profile` records the four values in the profile.
* TA-minted keys need none of this: `add_keymint_tags` (kmr-ta, `ta/src/lib.rs`) already writes the
  profile's four numbers at the hardware level of every key it mints, so a generation-mode key's
  certificate and authorizations agree by construction.
* Tag 405 (`USAGE_COUNT_LIMIT`) is **not** touched — see §5.

## 3. A1 — attest keys and delegated leaves

### Why TEESimulator was already close

* A `PURPOSE_ATTEST_KEY` key is always minted in the TA (`generateKey` → `IsAttestKeyRequest` →
  `Simulate`), so the profile holds its private half and can sign the leaves it attests.
* A key created with `setAttestKeyAlias(<our attest key>)` takes the `attestationKey && IsOurs`
  branch → `Simulate` with that key; keystore2 appends the attest key's own stored chain, and the
  router emits only the leaf. The child's leaf is therefore signed by the attest key, and
  `childLeaf.verify(attLeaf.publicKey)` holds.
* kmr-ta emits `basicConstraints cA:TRUE` and `keyCertSign` on attest keys (`cert.rs` maps
  `AttestKey → KeyCertSign`, `generate_cert` emits basicConstraints when that bit is set), so
  `oemX509Quirk` does not apply.
* Both leaves take their RootOfTrust from the profile's `BootInfo` (`RootOfTrust::from`), so
  `K_norm` and `K_child` report the same `deviceLocked`, `verifiedBootState`, `verifiedBootKey`,
  `verifiedBootHash` — no RoT split.

### What still had to be closed

`ReAttest.run` re-roots every stored target key whose chain is not rooted in a configured keybox.
For a child leaf attested by an attest key that would mean re-rooting it at the keybox, i.e.
breaking `childLeaf.verify(attLeaf.publicKey)` — the A1 regression the upstream record hit in
round 2.

Three things keep that from happening:

1. **Fresh attest-key children are TA-minted** — the router's `IsOurs` branch, so `attestedKeys`
   skips them by the `TEESIMkm` blob marker (`KeystoreDb.attestedKeys`, `NOT EXISTS … substr(b.blob,1,9)=X'marker'`).
2. **`patch_attestation` only ever sees a leaf with no attest key**: `PatchAttest` calls the real
   HAL with `std::nullopt` as the attest key, and a request that carries one never reaches patch
   mode (ours → `Simulate`, foreign → forwarded whole). A child leaf is not an input to it.
3. **The already-ours test in `patch_attestation`** — a patched leaf's issuer is the keybox
   batch subject and its KeyDescription already carries the profile's root of trust; a child's
   issuer is its attest key's subject and its RoT is the profile's, so the two are never confused
   on the issuer half, and a leaf that does pass is returned untouched rather than signed a second
   time (§1).

### The residual case

An app attest key made *before* this module covered the app (or an RKP-injected one) is foreign:
`generateKey` forwards the request whole, so the child's leaf keeps the real hardware RoT while
`K_norm` carries the profile's — the "RootOfTrust split" of the upstream round-2 record. The
durable fix is the one already in the daemon: `ReAttest.purgeTargetAttestKeys` runs once at daemon
start (deleting target attest keys, restarting keystore2 when a database delete is needed), so the
app's next attestation re-creates the attest key and it is minted in the TA. Nothing in this change
alters that; it is listed so the probe's first run after a flash is read correctly (run the probe
once, reboot, then compare run #2 — the upstream checklist does the same).

## 4. Known limitations (unchanged on purpose)

* **A10 H4a — tag 405 (`USAGE_COUNT_LIMIT`) stays TEE=`-1`, SW=`1`, symmetrically.** kmr-ta only
  puts `UsageCountLimit` in the hardware authorizations when `SecureStorage::Available`
  (`common/src/tag.rs`), and this TA has no secure storage (`Ta::new_ex` leaves `sdd_mgr` empty), so
  the tag lands in `sw_enforced` for every key, direct or attested. The upstream record calls this a
  platform property of the device's KeyMint and refuses to spoof it: forcing 405 into TEE-enforced
  would be a new detectable inconsistency. The same reasoning applies here.
* **Non-P-256 keyboxes** sign with a random nonce (see §1).
* **`resign` does not run on read.** There is no chain cache in TEESimulator — keystore2 stores the
  chain and `ReAttest` rewrites it in place — so the upstream A7 "un-cached read path" (`KEY_ID`
  descriptor falling through to a re-sign) has no counterpart here.

## 5. Verification

Log lines to look for (module log file under `/data/adb/teesim`, tag `teesim`):

* `patch_attestation: leaf is already ours (issuer is the keybox batch subject and the key
  description is already the profile's); returning it unchanged with N-cert chain` — the idempotent
  path; run `ReAttest` twice, or reboot, and the sentinel's leaf hash must not move.
* `PatchAttest: emitted N-cert chain (real key blob kept, leaf re-rooted at keybox) …` — fresh
  patch; two runs over the same leaf now yield the same DER.
* `generateKey: symmetric key; forwarding to the real HAL …` — the symmetric path now returns the
  profile's four level tags in its authorizations (H1b).

Honeypot runs (upstream checklist, adapted): run #1 (generate keys), `logcat -d -s teesim`,
reboot, run #2:

* A7 `att_sentinel_immutability` — CLEAN: `samePubKey=true`, `certMutated=false`,
  `keyReplaced=false`, `sentinelSignOk=true`, `prevLeaf == currLeaf`.
* A10 `att_char_wrap_diff` — CLEAN: `h1Mismatches=""`, `h1bMismatches=""`, `h3aExpOk=true`;
  `H4a` stays `Tee=-1 Sw=1` symmetrically.
* A1 `att_attest_key_split` — CLEAN: `childVerifyOk=true`, `attLeafHasCa=true`,
  `attLeafHasKeyCertSign=true`, `attHasPurpose7=true`, no `RootOfTrust split` / `engine split` /
  `Tag 724` / `Tag 701` issue, `locked=true state=0` on both `K_norm` and `K_child`.

## 6. Build identity

`app/build.gradle.kts` derives `versionCode` from `git rev-list HEAD --count` and
`versionName`/`moduleVer` from `v4.0` plus the short commit; `module/update.json` carries
`version: v4.0, versionCode: 34`. This change was not version-bumped: the identity that identifies
the build is the commit the module was built from (`TEESimulator-v4.0-<count>-<sha>-Release.zip`),
so quote that when filing the on-device result against this record.

Round 4 shipped as **canary-86** (`TEESimulator-v4.0-86-f49f5ea-Release.zip` /
`-Debug.zip`, commit `f49f5ea`, 86 commits on this branch).

Changed files:

* `keymint/keymint_router.cpp` — `ProfileLevels`, `TargetFor`, `PatchTeeLevels`, and its four
  call sites (`PatchAttest`, `getKeyCharacteristics`, `importWrappedKey`, the symmetric forward
  paths of `generateKey`/`importKey`), `teesim_cfg_add_profile` recording the profile's levels.
* `rust/teesim-km/src/rfc6979.rs` — new: RFC 6979 deterministic ECDSA over P-256/SHA-256 with a
  unit test on the RFC 6979 A.2.5 vector.
* `rust/teesim-km/src/resign.rs` — deterministic signing in `sign_tbs`, the idempotent
  already-patched leaf path in `patch_attestation`.
* `rust/teesim-km/src/lib.rs` — `mod rfc6979;`.
* `rust/teesim-km/Cargo.toml` — `sec1 = 0.7.3` (the version the vendored `kmr-common` already uses).
---

## 7. Round 4 — A10 H3a (wrapped-key import) and A7 hardening

The first on-device run (M2007J3SG / apollo, Android 14, TEE KeyMint, no StrongBox, 2026-12-30) came
back with Domain A at 2/2 detected and everything else clean:

* `att_char_wrap_diff` H3a — `ctrl=true exp=false`: the control wrapped import (wrapping key minted
  by the real TEE) succeeded and the experiment one failed with
  `KeyStoreException(Failed to import wrapped key) ← KeyStoreException(Invalid key blob …
  security_level.rs:895: In import_wr)` → `-33` from the HAL. H1 (`mis=0`), H1b (`mis=0`) and H4a
  (`dir=-1/1 ak=-1/1`, symmetric) were already clean.
* `att_sentinel_immutability` — `samePubKey=true`, `sentinelSignOk=true`, `certMutated=true`:
  `leaf 3c6bcd6a23bf… → 1ce099737f12…` with the intermediate unchanged. The sentinel keypair did not
  change, so something re-signed the stored leaf between the anchor run and the reading run.

### 7.1 Why H3a failed

The probe's experiment wrapping key (`hb_a10_wrap_exp`) is a `PURPOSE_WRAP_KEY` RSA key created with
`setAttestKeyAlias("hb_a10_ak")` — the app's own attest key, which this module mints in the TA
(`generateKey` → `IsAttestKeyRequest` → `Simulate`). So the router minted the wrapping key: its blob
carries the `TEESIMkm` marker. `keystore2`'s `importWrappedKey` then handed that blob to the HAL as
`wrapping_key_blob`, and the router forwarded the whole call to the real TEE (`importWrappedKey` was
"always forwarded"), which holds no half of that key and answered `INVALID_KEY_BLOB` (-33). The
control wrapping key is a real TEE key, which is why only the experiment leg failed — exactly the
differential the probe reports as a hard issue.

### 7.2 What changed

* **`rust/teesim-km/src/ops.rs`** — `Ta::import_wrapped_key`: builds
  `ImportWrappedKeyRequest { wrapped_key_data, wrapping_key_blob (marker stripped), masking_key,
  unwrapping_params, password_sid, biometric_sid }` and runs it through the TA like every other
  method (`Ta::perform` → `KeyMintTa::process` → `DeviceImportWrappedKey` → `import_wrapped_key`).
  The unwrapped key is symmetric, so no certificate comes back; its blob is marked like every key
  the TA mints.
* **`rust/teesim-km/src/capi.rs` / `include/teesim_km.h`** — `teesim_km_import_wrapped_key`, the
  flat C ABI for it (null byte pointers accepted with length 0, as keystore2 sends no masking key
  and the TA falls back to its own check on the transport key length).
* **`keymint/keymint_router.cpp`** — `importWrappedKey` now branches on `IsOurs(wrappingKeyBlob)`:
  ours → unwrap in the TA (`t.ta`, else `WaitForDefaultTa(level_)`), `PatchTeeLevels` on the returned
  authorizations, result marked; a real TEE wrapping key → forward to the real HAL as before (and
  still level-patched). The comment above the method said the case was "not worth the surface"; it
  now says why the two cases differ.
* The TA's own `import_wrapped_key` validates the wrapping key's characteristics against the
  `unwrapping_params` keystore2 sends (`check_rsa_wrapping_key_params`: purpose `WrapKey`, padding
  OAEP, digest SHA-256) and takes the imported key's authorizations from the `KeyDescription` inside
  the `SecureKeyWrapper` — the AOSP CTS layout the probe builds.

### 7.3 A7 — why the leaf still moved, and what makes it stable now

With deterministic ECDSA in place the leaf can only move if the signing itself was not
deterministic, or if something re-wrote the stored chain. Three things are closed:

* **The key parse now reads PKCS#8 as well as SEC1.** `rfc6979::private_scalar_bytes` tries SEC1
  `EcPrivateKey`, then a PKCS#8 `PrivateKeyInfo` wrapper (the `privateKey` OCTET STRING is the SEC1
  key), then a bare 32-byte scalar. A keybox whose EC key is wrapped in PKCS#8 — which the WebUI's
  inspector already flags — used to fail the SEC1 parse and fall back to BoringSSL's random nonce,
  which is exactly a per-run signature. The keybox inspector's warning says the TA reads SEC1 only;
  the patch-mode signer now reads both, while the kmr-ta generation path is unchanged.
* **The already-ours test compares values, not only bytes.** `resign::key_description_is_current`
  reads the stored KeyDescription the same way `patch_key_description` does and checks that the five
  elements the rewrite would write (root of trust + the four level tags) are already present with
  the profile's values. Byte comparison is still the fast path; a leaf patched by an older build or
  encoded with a detail the rewrite does not touch is now recognised as ours and returned
  byte-for-byte instead of being signed a second time.
* **`ReAttest` skips the write when the leaf is unchanged.** `ReAttest.run` compares the re-signed
  leaf with the one it read (`leaf.contentEquals(key.leaf)`) and counts it as done without touching
  keystore2's database — a stable key's chain is never rewritten, and no keystore2 owner-call is
  made for a no-op.

With all three, a re-attest over an already-patched leaf is a pure function of the leaf and the
profile: same bytes in, same bytes out.

### 7.4 Log lines to look for

* `importWrappedKey: unwrapped in the TA (wrapping key ours, 0 cert(s)) …` — the H3a experiment leg
  served by the TA instead of forwarded.
* `patch_attestation: leaf is already ours …; returning it unchanged with N-cert chain` — the
  idempotent path.
* `ReAttest: key id=… already carries the profile's leaf; no write` — the no-op skip.
* `sign_tbs: deterministic ECDSA failed (…); signing with a random nonce` — a warning that must not
  appear; if it does, the keybox's EC key is in a shape the signer cannot parse (report the keybox
  format).

### 7.5 Changed files (round 4)

* `keymint/keymint_router.cpp` — `importWrappedKey` ours-branch.
* `rust/teesim-km/src/ops.rs` — `Ta::import_wrapped_key`.
* `rust/teesim-km/src/capi.rs`, `rust/teesim-km/include/teesim_km.h` — `teesim_km_import_wrapped_key`.
* `rust/teesim-km/src/rfc6979.rs` — SEC1 / PKCS#8 / raw-scalar key parsing.
* `rust/teesim-km/src/resign.rs` — `key_description_is_current`, wired into the already-ours test.
* `app/src/main/java/org/matrix/teesim/ReAttest.kt` — skip the write for an unchanged leaf.
