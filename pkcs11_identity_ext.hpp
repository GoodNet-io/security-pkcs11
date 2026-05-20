// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_identity_ext.hpp
/// @brief  Identity-signer extension surface (`gn.identity.pkcs11`).
///
/// Identity-side companion to the existing security-side
/// `gn.security.pkcs11`. The kernel exposes
/// `gn_core_install_identity_from_provider(core, ext_id, key_label)`;
/// when it queries the extension under @ref kIdentityExtensionId the
/// vtable below routes `get_pubkey` + `sign` back through the same
/// `Pkcs11Session` machinery that the security-side already drives —
/// `C_FindObjects` by `CKA_LABEL` + `C_Sign` with `CKM_EDDSA`. The
/// 32-byte Ed25519 private half never leaves the token.
///
/// The kernel's contract (see `sdk/extensions/identity.h`) is that the
/// `ctx` argument handed to every thunk is the vtable pointer itself.
/// We embed the vtable as the first member of `IdentitySignerCtx` so
/// the cast back recovers the wrapper struct without an extra round
/// of registration plumbing — identical to the stub shape in the
/// kernel-side `tests/unit/identity/test_identity_provider.cpp`.

#ifndef GOODNET_PLUGINS_SECURITY_PKCS11_IDENTITY_EXT_HPP
#define GOODNET_PLUGINS_SECURITY_PKCS11_IDENTITY_EXT_HPP

#include "pkcs11_provider.hpp"

#include <sdk/extensions/identity.h>

namespace gn::pkcs11 {

/// Stable extension id for the identity-side registration. Mirrors
/// the `gn.identity.*` family convention from
/// `sdk/extensions/identity.h`.
inline constexpr const char* kIdentityExtensionId = "gn.identity.pkcs11";

/// Wrapper struct: vtable first (so the kernel's `ctx = &vt`
/// convention lets thunks recover us with a single cast), provider
/// pointer second so the thunks can reach the long-lived
/// `Pkcs11Session`. The struct is owned by `Pkcs11Provider` and lives
/// for the plugin's whole lifetime.
struct IdentitySignerCtx {
    gn_identity_signer_vtable_t vt;
    Pkcs11Provider*             provider;
};

/// Populate @p out with the identity-side vtable thunks. Separated
/// from the wrapper struct so the plugin entry can build a static
/// `IdentitySignerCtx` at namespace scope without having to call the
/// initialiser from a constructor.
void init_identity_vtable(IdentitySignerCtx& out, Pkcs11Provider* provider);

} // namespace gn::pkcs11

#endif // GOODNET_PLUGINS_SECURITY_PKCS11_IDENTITY_EXT_HPP
