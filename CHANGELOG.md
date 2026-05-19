# Changelog

All notable changes to `goodnet-security-pkcs11` are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/) and
the project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] — 2026-05-19

### Added

- Dual-expose `gn.identity.pkcs11` for kernel
  `gn_core_install_identity_from_provider`. The same `.so` now
  registers both the legacy `gn.security.pkcs11` transport extension
  and the new identity-signer extension, backed by the same
  `Pkcs11Session` machinery — `C_FindObjects` by `CKA_LABEL`,
  `C_Sign` with `CKM_EDDSA`. Phase 3 of the kernel-side identity
  refactor (Phases 1+2 landed in kernel commits `a7013095` +
  `72e2185`).
- `tests/test_pkcs11_identity.cpp` — three live-gated tests
  (`PublicKeyMatchesPkcs11Slot`, `SignRoundTrip`,
  `UnknownLabelReturnsNotFound`). `SignRoundTrip` verifies the
  64-byte signature externally with libsodium against the on-token
  public key. Gated on `GOODNET_PKCS11_LIVE_TEST=1`.
- `Pkcs11Session::bound_label()` accessor so identity-side thunks
  can mismatch-check the incoming `key_label` against the label the
  long-lived session was constructed against.

### Changed

- `gn_plugin_register` now performs two registrations: security
  provider first, identity extension second. A failure on the
  identity-side rolls back the security registration so the kernel
  never observes a half-registered plugin.
- `gn_plugin_unregister` tears down identity extension first, then
  security provider.
- Plugin descriptor version bumped to `"0.2.0"`.
- README: rewrote the "Identity-side direction" subsection from
  forward-looking to landed-as-of-v0.2; documented the
  `gn_core_install_identity_from_provider` operator entry.

## [0.1.0] — 2026-05-13

### Added

- Initial security-provider MVP. `Pkcs11Module` + `Pkcs11Session`
  wrap `C_Initialize`/`C_OpenSession`/`C_Login`/`C_FindObjects`/
  `C_Sign` against any PKCS#11 v3.0 vendor module loaded via
  `dlopen`. Tested against SoftHSM2 in CI; YubiKey 5 via `libykcs11`
  smoke-tested manually.
- `gn.security.pkcs11` extension surface. Handshake +
  encrypt/decrypt pass through; trust mask restricts the provider to
  `Loopback` + `IntraNode` for the v0.1 contract.
- Env-var configuration: `GOODNET_PKCS11_MODULE`, `GOODNET_PKCS11_PIN`,
  `GOODNET_PKCS11_LABEL`, `GOODNET_PKCS11_SLOT`.
