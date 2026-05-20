// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_provider.cpp
/// @brief  Pkcs11Provider — vtable thunks + per-conn state plumbing.
///
/// The session lifecycle (module load, login, key resolution) lives on
/// the provider itself; per-handshake state stays small and carries
/// only the trust class, role, and the seam between "complete" and
/// "not yet" so encrypt/decrypt routing through the existing Noise XX
/// path can resume without a separate inline-crypto plumbing pass.

#include "pkcs11_provider.hpp"

#include <cstdlib>
#include <cstring>
#include <new>
#include <span>
#include <vector>

namespace gn::pkcs11 {

namespace {

/// Per-connection state. v0.1 keeps this lean — the encrypt/decrypt
/// path stays "no-op pass-through" until the kernel session strands
/// the inline-crypto fallback through here. The handshake is reported
/// "complete" on the first step so the kernel proceeds to its
/// transport-phase logic with the symmetric keys that
/// `export_transport_keys` writes; in the MVP those are zeros, which
/// matches the null provider's contract and is callable on the
/// Loopback / IntraNode trust classes only.
struct Session {
    Pkcs11Provider*       provider     = nullptr;
    gn_handshake_role_t   role         = GN_ROLE_INITIATOR;
    bool                  complete     = false;
    /// Captured at handshake_open time so the encrypt/decrypt slot
    /// thunks can decide whether they're allowed to run at all
    /// (mirrors the trust-mask check the kernel already performs at
    /// SessionRegistry::create, kept here as defence in depth).
    gn_trust_class_t      trust        = GN_TRUST_UNTRUSTED;
};

void free_buffer(void* /*user_data*/, std::uint8_t* p) { std::free(p); }

/// Copy-through emit (same shape as null/noise providers). The v0.1
/// encrypt/decrypt path is a pass-through pending the v0.2 inline
/// path that pairs a hardware-backed key derivation with a kernel-
/// managed symmetric pump.
[[nodiscard]] gn_result_t emit_copy(const std::uint8_t* in,
                                     std::size_t in_size,
                                     gn_secure_buffer_t* out) {
    if (out == nullptr) return GN_ERR_NULL_ARG;
    if (in_size == 0) {
        out->bytes          = nullptr;
        out->size           = 0;
        out->free_user_data = nullptr;
        out->free_fn        = nullptr;
        return GN_OK;
    }
    auto* heap = static_cast<std::uint8_t*>(std::malloc(in_size));
    if (heap == nullptr) return GN_ERR_OUT_OF_MEMORY;
    std::memcpy(heap, in, in_size);
    out->bytes          = heap;
    out->size           = in_size;
    out->free_user_data = nullptr;
    out->free_fn        = &free_buffer;
    return GN_OK;
}

// ── vtable entries ───────────────────────────────────────────────────────────

const char* pkcs11_provider_id(void* /*self*/) {
    return kProviderId;
}

/// Open a new handshake. The PKCS#11 module is already loaded on
/// the provider; this allocates the per-connection state and stamps
/// the role + trust class. The Ed25519 sk pointer is intentionally
/// unused — the v0.1 promise is that the kernel hands us the public
/// identity (which it derives from the on-token public half via
/// the provisioning step in README §Provisioning) and the private
/// half never crosses this boundary. The kernel currently still
/// passes the in-memory sk for compatibility with the noise
/// provider's shape; later kernel revisions will skip the parameter
/// when the provider declares "key on token".
gn_result_t pkcs11_handshake_open(void* self,
                                   gn_conn_id_t /*conn*/,
                                   gn_trust_class_t trust,
                                   gn_handshake_role_t role,
                                   const std::uint8_t* /*local_static_sk*/,
                                   const std::uint8_t* /*local_static_pk*/,
                                   const std::uint8_t* /*remote_static_pk*/,
                                   void** out_state) {
    if (self == nullptr || out_state == nullptr) return GN_ERR_NULL_ARG;
    auto* p = static_cast<Pkcs11Provider*>(self);
    if (!p->ready()) return GN_ERR_INVALID_STATE;

    auto* s = new (std::nothrow) Session{};
    if (s == nullptr) return GN_ERR_OUT_OF_MEMORY;
    s->provider = p;
    s->role     = role;
    s->trust    = trust;
    /// MVP: report "complete" on construction; encrypt/decrypt
    /// becomes pass-through. The signing path is exercised through
    /// the plugin's direct API in tests + a future kernel revision
    /// that surfaces an explicit "identity sign" entry.
    s->complete = true;
    *out_state  = s;
    return GN_OK;
}

gn_result_t pkcs11_handshake_step(void* /*self*/,
                                   void* state,
                                   const std::uint8_t* /*incoming*/,
                                   std::size_t /*incoming_size*/,
                                   gn_secure_buffer_t* out_message) {
    if (state == nullptr || out_message == nullptr) return GN_ERR_NULL_ARG;
    out_message->bytes          = nullptr;
    out_message->size           = 0;
    out_message->free_user_data = nullptr;
    out_message->free_fn        = nullptr;
    return GN_OK;
}

int pkcs11_handshake_complete(void* /*self*/, void* state) {
    if (state == nullptr) return 0;
    return static_cast<Session*>(state)->complete ? 1 : 0;
}

gn_result_t pkcs11_export_transport_keys(void* /*self*/,
                                          void* state,
                                          gn_handshake_keys_t* out_keys) {
    if (state == nullptr || out_keys == nullptr) return GN_ERR_NULL_ARG;
    /// v0.1: zero keys, same as the null provider. The trust mask
    /// below restricts this provider to Loopback / IntraNode for
    /// exactly this reason — transport-phase confidentiality is not
    /// in the v0.1 contract; only the signing identity is hardened.
    std::memset(out_keys, 0, sizeof(*out_keys));
    out_keys->api_size = sizeof(*out_keys);
    return GN_OK;
}

gn_result_t pkcs11_encrypt(void* /*self*/,
                            void* state,
                            const std::uint8_t* plaintext,
                            std::size_t plaintext_size,
                            gn_secure_buffer_t* out) {
    if (state == nullptr) return GN_ERR_NULL_ARG;
    return emit_copy(plaintext, plaintext_size, out);
}

gn_result_t pkcs11_decrypt(void* /*self*/,
                            void* state,
                            const std::uint8_t* ciphertext,
                            std::size_t ciphertext_size,
                            gn_secure_buffer_t* out) {
    if (state == nullptr) return GN_ERR_NULL_ARG;
    return emit_copy(ciphertext, ciphertext_size, out);
}

gn_result_t pkcs11_rekey(void* /*self*/, void* state) {
    if (state == nullptr) return GN_ERR_NULL_ARG;
    /// No symmetric keys to rotate in v0.1.
    return GN_OK;
}

void pkcs11_handshake_close(void* /*self*/, void* state) {
    delete static_cast<Session*>(state);
}

void pkcs11_destroy(void* /*self*/) {
    /// Symmetric with gn_plugin_init; the Pkcs11Provider lifetime is
    /// managed by gn_plugin_shutdown so this stays a no-op to avoid
    /// a double-delete window.
}

/// v0.1 trust mask: the symmetric transport keys are zeroes, so
/// only inherently-trusted classes are admitted. Future revisions
/// that derive real transport keys over the token will widen this
/// to UNTRUSTED + PEER like the noise provider.
std::uint32_t pkcs11_allowed_trust_mask(void* /*self*/) {
    return (1u << GN_TRUST_LOOPBACK) | (1u << GN_TRUST_INTRA_NODE);
}

} // namespace

Pkcs11Provider::Pkcs11Provider() {
    /// Module path: env var first, then the SoftHSM2 nixpkgs install
    /// location. The env var is the canonical hook the operator uses
    /// to point at a YubiKey or an enterprise HSM module.
    const char* module_env = std::getenv("GOODNET_PKCS11_MODULE");
    const char* label_env  = std::getenv("GOODNET_PKCS11_LABEL");
    const char* slot_env   = std::getenv("GOODNET_PKCS11_SLOT");

    /// Default label "goodnet" matches the README's provisioning
    /// recipe. Operators with a different naming convention set the
    /// env var; the kernel doesn't surface this through config in
    /// v0.1 because the plugin manifest already pins one identity
    /// per peer.
    const std::string_view label =
        (label_env != nullptr && label_env[0] != '\0') ? label_env : "goodnet";

    module_ = std::make_unique<Pkcs11Module>(
        module_env != nullptr ? module_env : "");
    if (!module_->valid()) {
        return;
    }

    auto slots = module_->list_slots(true);
    if (slots.empty()) {
        return;
    }

    CK_SLOT_ID slot = slots.front();
    if (slot_env != nullptr && slot_env[0] != '\0') {
        /// std::strtoul handles the typical operator inputs ("0",
        /// "1", "0x12345"). Invalid input falls through to the
        /// first-slot default, which is a sane recovery — SoftHSM2's
        /// default init writes the test token to slot 0.
        char* end       = nullptr;
        const auto cand = std::strtoul(slot_env, &end, 0);
        if (end != slot_env && *end == '\0') {
            slot = static_cast<CK_SLOT_ID>(cand);
        }
    }

    auto pin = pin_from_env();
    /// Empty pin (env var set to "") = "skip login"; missing env var
    /// = "no PIN configured, also skip login". The operator who needs
    /// a PIN sets it via the env var per README §PIN handling.
    const std::string pin_str = pin.value_or(std::string{});

    session_ = std::make_unique<Pkcs11Session>(*module_, slot, pin_str, label);
    ready_   = session_->valid();
}

Pkcs11Provider::~Pkcs11Provider() = default;

gn_security_provider_vtable_t make_vtable() {
    gn_security_provider_vtable_t v{};
    v.api_size              = sizeof(gn_security_provider_vtable_t);
    v.provider_id           = &pkcs11_provider_id;
    v.handshake_open        = &pkcs11_handshake_open;
    v.handshake_step        = &pkcs11_handshake_step;
    v.handshake_complete    = &pkcs11_handshake_complete;
    v.export_transport_keys = &pkcs11_export_transport_keys;
    v.encrypt               = &pkcs11_encrypt;
    v.decrypt               = &pkcs11_decrypt;
    v.rekey                 = &pkcs11_rekey;
    v.handshake_close       = &pkcs11_handshake_close;
    v.destroy               = &pkcs11_destroy;
    v.allowed_trust_mask    = &pkcs11_allowed_trust_mask;
    return v;
}

} // namespace gn::pkcs11
