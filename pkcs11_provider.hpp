// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_provider.hpp
/// @brief  Pkcs11Provider — security provider front for the PKCS#11
///         hardware key store backend.
///
/// v0.1 scope per the design note: signing via C_Sign is the only path
/// that genuinely hits the token. Encrypt/decrypt + the handshake
/// state machine fall through to the existing pattern shape so the
/// kernel sees a complete `gn_security_provider_vtable_t`.
///
/// The "Ed25519 private key never leaves the token" contract is the
/// security promise of v0.1; the symmetric transport keys derived
/// post-handshake do live in process memory (kernel-managed) for
/// transport-phase encryption. Hardening the transport-phase keys
/// against extraction would require a token that supports symmetric
/// AEAD (most do, via CKM_CHACHA20_POLY1305), but the existing
/// kernel inline-crypto path is built on owning the raw key material.
/// That sequencing waits for v0.2.

#ifndef GOODNET_PLUGINS_SECURITY_PKCS11_PROVIDER_HPP
#define GOODNET_PLUGINS_SECURITY_PKCS11_PROVIDER_HPP

#include "pkcs11_session.hpp"

#include <sdk/abi.h>
#include <sdk/host_api.h>
#include <sdk/plugin.h>
#include <sdk/security.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

namespace gn::pkcs11 {

/// Provider-level state. Built once at gn_plugin_init time, lives
/// until gn_plugin_shutdown. Owns the PKCS#11 module + the long-lived
/// signing session; the per-connection state struct only carries the
/// handshake transcript, not the module.
class Pkcs11Provider {
public:
    Pkcs11Provider();
    ~Pkcs11Provider();

    Pkcs11Provider(const Pkcs11Provider&)            = delete;
    Pkcs11Provider& operator=(const Pkcs11Provider&) = delete;

    /// True iff the PKCS#11 module loaded and the configured key was
    /// resolved. Falsy means the plugin can still register itself but
    /// every handshake_open call will fail fast with INVALID_STATE —
    /// the kernel's manifest gating already prevents that scenario in
    /// production; this is a defence in case an operator wires the
    /// plugin without provisioning a token.
    [[nodiscard]] bool ready() const noexcept { return ready_; }

    /// Borrow the signing session. Returns nullptr if the provider
    /// failed to acquire one — the vtable thunks check before use.
    [[nodiscard]] Pkcs11Session* session() noexcept { return session_.get(); }

    [[nodiscard]] const host_api_t* api() const noexcept { return api_; }
    [[nodiscard]] void*              host_ctx() const noexcept { return host_ctx_; }
    void set_host(const host_api_t* api, void* host_ctx) noexcept {
        api_      = api;
        host_ctx_ = host_ctx;
    }

private:
    std::unique_ptr<Pkcs11Module>  module_;
    std::unique_ptr<Pkcs11Session> session_;
    bool                            ready_     = false;
    const host_api_t*               api_       = nullptr;
    void*                           host_ctx_  = nullptr;
};

/// vtable factory — exposed so the plugin entry can hand the kernel a
/// constexpr-friendly value. The vtable thunks are static inside the
/// .cpp; the factory pulls them together via designated initialisers.
[[nodiscard]] gn_security_provider_vtable_t make_vtable();

/// Stable extension id for the manifest's provides[] entry. Mirrors
/// the noise plugin's `gn.security.noise` convention.
inline constexpr const char* kExtensionId = "gn.security.pkcs11";

/// Stable provider id used by `provider_id()` in the vtable. The
/// kernel routes by this string in `SessionRegistry::create()` after
/// the manifest gates by extension id.
inline constexpr const char* kProviderId = "pkcs11";

} // namespace gn::pkcs11

#endif // GOODNET_PLUGINS_SECURITY_PKCS11_PROVIDER_HPP
