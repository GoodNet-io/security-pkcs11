# goodnet-security-pkcs11

Hardware key store security provider for GoodNet — PKCS#11 backend.
The Ed25519 identity-signing key lives on a token (YubiKey, SoftHSM,
or any enterprise HSM that exposes a PKCS#11 v3.0 module); the kernel
asks for signatures over the C_Sign entry, the private half never
materialises in process memory.

**Kind**: security provider · **Extension id**: `gn.security.pkcs11`
· **Provider id**: `pkcs11` · **Artefact**: dynamic plugin (`.so` via
dlopen) · **License**: MIT (see `LICENSE`)

## Scope of v0.1

v0.1 is a **security-provider MVP** registered under extension id
`gn.security.pkcs11` (transport-side). The signing side is
hardware-backed: `C_Sign` against a CKM_EDDSA mechanism with the
on-token Ed25519 private key. The handshake + transport-phase
encrypt/decrypt path is pass-through in v0.1 — the provider
declares only the `Loopback` and `IntraNode` trust classes in
`allowed_trust_mask`, mirroring the null provider's constraint.
Operators who want a hardware-backed handshake on public-network
trust classes (UNTRUSTED / PEER) layer this provider in front of
the Noise XX path; that wiring lands in v0.2 once the kernel
surfaces an explicit "identity sign via security provider" entry.

What this means in practice for v0.1:

- The plugin is most useful on loopback peers + intra-node IPC where
  the signing identity needs to be hardware-backed but the wire is
  inherently confidential.
- For public peers, keep the `noise` provider in the manifest and add
  `pkcs11` as a sibling once v0.2 lands.

### Identity-side direction (Phase 3 of the kernel refactor)

The real target — `gn.identity.pkcs11` for **identity-side**
signing (attestation, rotation proofs, sub-key invocations) —
comes in **Phase 3 of the kernel-side Identity refactor**. The
ordering is dictated by the kernel:

1. **Phase 1 (in flight, kernel-side `core/identity/IdentitySigner`)** —
   the kernel grows an `IdentitySigner` abstraction with a
   `LibsodiumSigner` default. Today's libsodium-file signing path
   is unchanged from the outside.
2. **Phase 2 (pending, kernel-side `sdk/extensions/identity.h`)** —
   the kernel publishes `gn_core_install_identity_from_provider()`
   so a plugin can hand the kernel an external `IdentitySigner`
   before the first attestation runs.
3. **Phase 3 (pending, this plugin)** — this `.so` dual-exposes
   `gn.identity.pkcs11` alongside the existing
   `gn.security.pkcs11`. Same backing token, same `C_Sign` calls
   — but on the identity slot the operator-recommended use is
   the new identity-side extension, and the transport-side
   security registration becomes a legacy compatibility shim.
4. **Phases 4-5** — operator UX (`goodnetd identity import-hsm`,
   doctor checks, quickstart HSM option) and the SDK-side
   `Identity::from_hsm()` factory in `gn::sdk::Core`. These are
   kernel + operator-binary work, not changes to this plugin.

See the kernel's `docs/contracts/identity.en.md` §12 for the
authoritative 5-phase plan and the forward-looking operator
workflow at `docs/operator/identity-hsm-setup.en.md`. This sub-
repo tracks Phase 3 against its own roadmap; v0.1 = MVP today,
v0.2 = transport-side handshake integration, v0.3 = identity-side
extension once Phase 2 lands in the kernel.

## Backend choices

PKCS#11 is the portability layer; the actual token is loaded at
runtime via `dlopen` of the vendor module .so. Tested backends:

| Backend            | Module .so path                                | Notes                                            |
| ------------------ | ---------------------------------------------- | ------------------------------------------------ |
| SoftHSM2 (dev/CI)  | `${softhsm}/lib/softhsm/libsofthsm2.so`        | CI fixture; pure-software emulation of a token   |
| YubiKey 5          | `/usr/lib/x86_64-linux-gnu/libykcs11.so`       | Ed25519 via the FIDO2/PIV applet                 |
| AWS CloudHSM       | `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so`      | Unverified in v0.1; same PKCS#11 contract        |
| Thales Luna / DPoD | `/usr/safenet/lunaclient/lib/libCryptoki2_64.so` | Unverified in v0.1; same PKCS#11 contract        |

Set `GOODNET_PKCS11_MODULE` to override the default lookup path.

## Configuration (env vars)

| Variable                 | Purpose                                                                     |
| ------------------------ | --------------------------------------------------------------------------- |
| `GOODNET_PKCS11_MODULE`  | Absolute path to the vendor PKCS#11 module `.so` (e.g. SoftHSM2's libsofthsm2.so). |
| `GOODNET_PKCS11_PIN`     | User PIN passed to `C_Login(CKU_USER, ...)`. Leave unset to skip login.     |
| `GOODNET_PKCS11_LABEL`   | `CKA_LABEL` of the Ed25519 private key on the token. Defaults to `goodnet`. |
| `GOODNET_PKCS11_SLOT`    | Decimal or `0x...` slot id. Defaults to the first slot that reports a token present. |
| `GOODNET_PKCS11_LIVE_TEST` | When set, enables the optional live-token test path (`SignsMessage`, `WrongPinFails`). CI does not set this. |

The PIN is **never** baked into source, tests, or documentation. The
env var is the canonical hook; a `systemd` service file can pull the
value from a credential file via `LoadCredential=`.

## Provisioning an Ed25519 key in SoftHSM2 (development)

```sh
# 1. Initialise a SoftHSM2 token in slot 0.
softhsm2-util --init-token --slot 0 \
    --label goodnet-dev --pin 1234 --so-pin 1234

# 2. Generate an Ed25519 keypair on the token with CKA_LABEL=goodnet.
pkcs11-tool --module ${softhsm}/lib/softhsm/libsofthsm2.so \
    --login --pin 1234 \
    --keypairgen --key-type "EC:edwards25519" --label goodnet

# 3. Point the plugin at the freshly-provisioned token.
export GOODNET_PKCS11_MODULE=${softhsm}/lib/softhsm/libsofthsm2.so
export GOODNET_PKCS11_PIN=1234
export GOODNET_PKCS11_LABEL=goodnet
```

A YubiKey 5 with the FIDO2/PIV applet exposes Ed25519 the same way;
substitute `libykcs11.so` for the module path and use the YubiKey's
configured PIN.

## Build

This plugin lives in its own git with a flake that pulls the kernel
SDK as a Nix input (p11-kit on the build path; SoftHSM + OpenSC for
the test fixture). From this checkout:

```sh
nix run .#build          # release build of libgoodnet_security_pkcs11.so
nix run .#test           # vanilla ctest (LoadsModule + FindsKeyByLabel)
nix run .#test-asan      # AddressSanitizer + UBSan
GOODNET_PKCS11_LIVE_TEST=1 nix run .#test  # adds Sign + WrongPin tests
```

The kernel monorepo also builds this plugin in-tree through its own
`nix run .#build -- release` — operator install consumes every
bundled `.so` from there.

## Load

Manifest entry pins the SHA-256 digest; `gn_plugin_init` registers
the `pkcs11` provider under extension id `gn.security.pkcs11`. See
`docs/install.en.md` and `docs/contracts/plugin-manifest.en.md` in
the kernel tree for the manifest schema.

## Contract

- Extension id: `gn.security.pkcs11` (declared in `ext_provides[]`).
- Provider id: `pkcs11` (returned by `provider_id()` thunk).
- Trust mask: `(1 << GN_TRUST_LOOPBACK) | (1 << GN_TRUST_INTRA_NODE)` —
  see "Scope of v0.1" above for the reasoning.
- Kernel-side trust-class policy: `docs/contracts/security-trust.en.md`
  in the kernel monorepo.
