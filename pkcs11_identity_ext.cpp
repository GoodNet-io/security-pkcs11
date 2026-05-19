// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_identity_ext.cpp
/// @brief  `gn.identity.pkcs11` extension thunks.
///
/// Two slots, both routed through the existing `Pkcs11Session`:
///
///   - `get_pubkey` opens the matching public-key object by
///     `CKA_LABEL`, normalises `CKA_EC_POINT` to a raw 32-byte
///     Ed25519 point (`Pkcs11Session::find_public_key` already does
///     this).
///   - `sign` calls `C_Sign` with `CKM_EDDSA` over the long-lived
///     login session — `Pkcs11Session::sign` returns the canonical
///     64-byte R‖S form per RFC 8032.
///
/// The kernel may invoke a different `key_label` than the one the
/// provider was constructed with — when the operator wires this
/// plugin through `gn_core_install_identity_from_provider(core,
/// "gn.identity.pkcs11", "<label>")` the kernel passes that label
/// straight through to every thunk call. v0.2 holds a single
/// long-lived session bound at provider-construction time
/// (`GOODNET_PKCS11_LABEL` env var); requests against a different
/// label surface as `GN_ERR_NOT_FOUND` so the operator's mismatch
/// fires up front instead of producing a wrong-key signature.

#include "pkcs11_identity_ext.hpp"

#include "pkcs11_session.hpp"

#include <sdk/types.h>

#include <cstring>

namespace gn::pkcs11 {

namespace {

extern "C" gn_result_t identity_get_pubkey(void*       ctx,
                                            const char* key_label,
                                            std::uint8_t* out) {
    if (ctx == nullptr || key_label == nullptr || out == nullptr) {
        return GN_ERR_NULL_ARG;
    }
    /// The kernel hands us back `&vt`; because `vt` is the first
    /// member of `IdentitySignerCtx`, the cast is well-defined per
    /// the wrapper-struct convention in `sdk/extensions/identity.h`.
    auto* self = static_cast<IdentitySignerCtx*>(ctx);
    if (self->provider == nullptr || !self->provider->ready()) {
        return GN_ERR_INVALID_STATE;
    }
    auto* session = self->provider->session();
    if (session == nullptr || !session->valid()) {
        return GN_ERR_INVALID_STATE;
    }

    /// The provider currently holds a single session pinned to one
    /// label at construction time (`GOODNET_PKCS11_LABEL`). A
    /// request for a different label is a configuration mismatch —
    /// signal it explicitly instead of silently signing under the
    /// wrong identity.
    if (std::strcmp(key_label, session->bound_label().c_str()) != 0) {
        return GN_ERR_NOT_FOUND;
    }

    auto pk = session->find_public_key();
    if (!pk.has_value()) {
        /// `find_public_key` returns nullopt both when the public
        /// half is missing and when CKA_EC_POINT comes back in an
        /// unrecognised shape — both map to NOT_FOUND from the
        /// kernel's perspective (no usable pubkey to install).
        return GN_ERR_NOT_FOUND;
    }
    std::memcpy(out, pk->data(), kEd25519PublicKeyBytes);
    return GN_OK;
}

extern "C" gn_result_t identity_sign(void*               ctx,
                                      const char*         key_label,
                                      const std::uint8_t* message,
                                      std::size_t         message_len,
                                      std::uint8_t*       out_sig) {
    if (ctx == nullptr || key_label == nullptr || out_sig == nullptr) {
        return GN_ERR_NULL_ARG;
    }
    if (message == nullptr && message_len != 0) {
        return GN_ERR_NULL_ARG;
    }
    auto* self = static_cast<IdentitySignerCtx*>(ctx);
    if (self->provider == nullptr || !self->provider->ready()) {
        return GN_ERR_INVALID_STATE;
    }
    auto* session = self->provider->session();
    if (session == nullptr || !session->valid()) {
        return GN_ERR_INVALID_STATE;
    }

    if (std::strcmp(key_label, session->bound_label().c_str()) != 0) {
        return GN_ERR_NOT_FOUND;
    }

    auto result = session->sign(
        std::span<const std::uint8_t>(message, message_len));
    if (result.status != CKR_OK) {
        /// PKCS#11 surfaces a wide error space; collapse to the two
        /// kernel-facing values the identity contract documents.
        /// PIN failures cannot happen here (the session is already
        /// logged in), so the residual is INVALID_STATE.
        return GN_ERR_INVALID_STATE;
    }
    std::memcpy(out_sig, result.signature.data(),
                kEd25519SignatureBytes);
    return GN_OK;
}

} // namespace

void init_identity_vtable(IdentitySignerCtx& out, Pkcs11Provider* provider) {
    std::memset(&out.vt, 0, sizeof(out.vt));
    out.vt.api_size   = sizeof(gn_identity_signer_vtable_t);
    out.vt.get_pubkey = &identity_get_pubkey;
    out.vt.sign       = &identity_sign;
    out.provider      = provider;
}

} // namespace gn::pkcs11
