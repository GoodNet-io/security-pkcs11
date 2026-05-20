// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_session.hpp
/// @brief  RAII wrapper around a PKCS#11 module + session + key
///         handle. Owns the `C_Initialize → C_OpenSession → C_Login →
///         C_FindObjects` chain; destructor performs the inverse.
///
/// One Pkcs11Session covers a single signing identity: the module .so
/// path, the slot id, the user PIN, and the CKA_LABEL of the Ed25519
/// private key. After construction `sign(digest, signature_out)` can
/// be called any number of times — the session and login state stay
/// alive for the wrapper's lifetime.

#ifndef GOODNET_PLUGINS_SECURITY_PKCS11_SESSION_HPP
#define GOODNET_PLUGINS_SECURITY_PKCS11_SESSION_HPP

#include <p11-kit/pkcs11.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace gn::pkcs11 {

/// Standard Ed25519 raw signature length per RFC 8032 §5.1.6.
/// PKCS#11 v3.0 exposes CKM_EDDSA which returns the same 64-byte
/// concatenation of R || S; some module vendors prepend a DER
/// wrapper — Pkcs11Session normalises to the raw form.
constexpr std::size_t kEd25519SignatureBytes = 64;
constexpr std::size_t kEd25519PublicKeyBytes = 32;

/// Sized result type: signature bytes plus a status indicator. The
/// kernel surface speaks `gn_result_t`; the session keeps PKCS#11 CK_RV
/// values internally so callers can diagnose without re-mapping the
/// whole error space.
struct SignResult {
    std::array<std::uint8_t, kEd25519SignatureBytes> signature{};
    /// PKCS#11 status: CKR_OK on success, or the underlying CK_RV
    /// otherwise. The provider maps CKR_PIN_INVALID /
    /// CKR_PIN_INCORRECT to GN_ERR_PERMISSION_DENIED, the rest to
    /// GN_ERR_INVALID_STATE.
    unsigned long status = 0;
};

/// Owns the dlopen()'d PKCS#11 module + its C_GetFunctionList output.
/// Splits from Pkcs11Session so a future multi-session refactor (e.g.
/// one module shared across N signing identities) doesn't break the
/// public API of this v0.1 plugin.
class Pkcs11Module {
public:
    /// Loads the module .so from @p path, calls C_GetFunctionList, runs
    /// C_Initialize. On any failure `valid()` returns false and the
    /// destructor still cleans up whatever partial state was acquired.
    ///
    /// @p path is typically `/usr/lib/softhsm/libsofthsm2.so` for dev
    /// or `/usr/lib/libykcs11.so` for a YubiKey 5; the env var
    /// `GOODNET_PKCS11_MODULE` overrides the default at session open.
    explicit Pkcs11Module(std::string_view path);
    ~Pkcs11Module();

    Pkcs11Module(const Pkcs11Module&)            = delete;
    Pkcs11Module& operator=(const Pkcs11Module&) = delete;
    Pkcs11Module(Pkcs11Module&&)                 = delete;
    Pkcs11Module& operator=(Pkcs11Module&&)      = delete;

    [[nodiscard]] bool valid() const noexcept { return funcs_ != nullptr; }

    /// Underlying CK_FUNCTION_LIST pointer; callers must check
    /// `valid()` first. Stays owned by the Module — sessions hold it
    /// back through a reference but never free the function list.
    [[nodiscard]] CK_FUNCTION_LIST_PTR functions() const noexcept { return funcs_; }

    /// Slot enumeration — used by tests + the `LoadsModule` smoke.
    [[nodiscard]] std::vector<CK_SLOT_ID> list_slots(bool token_present = true) const;

private:
    void* handle_                 = nullptr;
    CK_FUNCTION_LIST_PTR funcs_   = nullptr;
    bool   initialized_           = false;
};

/// A logged-in PKCS#11 session bound to one private key identified by
/// its CKA_LABEL. Construction performs:
///   1. C_OpenSession(slot, CKF_SERIAL_SESSION, ...)
///   2. C_Login(CKU_USER, pin) — skipped if @p pin is empty (some
///      tokens default to no-login on public objects).
///   3. C_FindObjectsInit + C_FindObjects on the CKO_PRIVATE_KEY with
///      the given CKA_LABEL.
/// The session refuses to construct if any step fails; `valid()`
/// reflects the outcome.
class Pkcs11Session {
public:
    Pkcs11Session(const Pkcs11Module& module,
                  CK_SLOT_ID slot,
                  std::string_view pin,
                  std::string_view key_label);
    ~Pkcs11Session();

    Pkcs11Session(const Pkcs11Session&)            = delete;
    Pkcs11Session& operator=(const Pkcs11Session&) = delete;
    Pkcs11Session(Pkcs11Session&&)                 = delete;
    Pkcs11Session& operator=(Pkcs11Session&&)      = delete;

    [[nodiscard]] bool valid() const noexcept { return key_handle_ != CK_INVALID_HANDLE; }

    /// Status code from the last failed step — read this when
    /// `valid()` returns false to decide between
    /// GN_ERR_PERMISSION_DENIED (PIN failures) and
    /// GN_ERR_INVALID_STATE (anything else, e.g. label not found).
    [[nodiscard]] CK_RV last_error() const noexcept { return last_error_; }

    /// Sign @p digest with CKM_EDDSA; returns the 64-byte raw
    /// signature + the CK_RV status. The digest length is not checked
    /// against any specific input length — pure Ed25519 ingests the
    /// whole message; pre-hashed callers pass 32 bytes.
    [[nodiscard]] SignResult sign(std::span<const std::uint8_t> digest);

    /// Extract the matching public key (CKO_PUBLIC_KEY with the same
    /// CKA_LABEL). Returns nullopt if the public counterpart is not
    /// found on the token — the v0.1 contract is that the operator
    /// provisions both halves together (see README §Provisioning).
    [[nodiscard]] std::optional<std::array<std::uint8_t, kEd25519PublicKeyBytes>>
        find_public_key() const;

    /// CKA_LABEL the session was constructed against. Identity-side
    /// thunks compare incoming `key_label` arguments against this
    /// value so a configuration mismatch surfaces as `GN_ERR_NOT_FOUND`
    /// instead of silently signing under the wrong identity.
    [[nodiscard]] const std::string& bound_label() const noexcept {
        return key_label_;
    }

private:
    const Pkcs11Module&     module_;
    CK_SESSION_HANDLE       session_     = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE        key_handle_  = CK_INVALID_HANDLE;
    std::string             key_label_;
    bool                    logged_in_   = false;
    CK_RV                   last_error_  = CKR_OK;
};

/// Helper: read the PIN from the env var `GOODNET_PKCS11_PIN`. Returns
/// nullopt if the env var is unset; the caller decides whether to
/// prompt interactively (only meaningful on a TTY — see noise plugin's
/// equivalent input-handling discussion) or to fall through with no
/// login. Empty PIN ("") is a deliberate "no login" signal and is
/// reported as an empty string, not nullopt.
std::optional<std::string> pin_from_env();

} // namespace gn::pkcs11

#endif // GOODNET_PLUGINS_SECURITY_PKCS11_SESSION_HPP
