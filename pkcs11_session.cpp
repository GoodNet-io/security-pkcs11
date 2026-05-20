// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/pkcs11_session.cpp
/// @brief  PKCS#11 module/session/key wrapper implementation.
///
/// Uses dlopen to load the vendor module .so at runtime instead of
/// linking against `libopensc-pkcs11.so` at build time. PKCS#11 is
/// explicitly a runtime-pluggable C ABI — every vendor (SoftHSM,
/// OpenSC, YubiKey, AWS CloudHSM, ...) ships its own module .so and
/// the standard entry is `C_GetFunctionList`. Build-time linking
/// against one vendor's library would defeat the abstraction.

#include "pkcs11_session.hpp"

#include <dlfcn.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace gn::pkcs11 {

namespace {

constexpr CK_ULONG kMaxSlotsScan = 64;

/// Default module path order: env var first, then the SoftHSM2 nixpkgs
/// install location (covers the CI fixture), then the OpenSC fallback.
/// Returned as a `std::string` so callers can hand it straight to
/// dlopen without juggling lifetimes.
std::string resolve_module_path(std::string_view explicit_path) {
    if (!explicit_path.empty()) {
        return std::string(explicit_path);
    }
    if (const char* env = std::getenv("GOODNET_PKCS11_MODULE"); env != nullptr) {
        return std::string(env);
    }
    /// SoftHSM2 ships its module at this path on nixpkgs and most
    /// distros. The test fixture writes `GOODNET_PKCS11_MODULE`
    /// explicitly; the fallback exists so a manual operator run
    /// without env-var setup still has a working default.
    return "/usr/lib/softhsm/libsofthsm2.so";
}

} // namespace

Pkcs11Module::Pkcs11Module(std::string_view path) {
    const std::string resolved = resolve_module_path(path);
    handle_ = ::dlopen(resolved.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle_ == nullptr) {
        return;
    }

    /// `C_GetFunctionList` is the only symbol the PKCS#11 standard
    /// guarantees by name; everything else routes through the
    /// returned function-list pointer. See PKCS#11 v3.0 §5.4.
    using GetFnList = CK_RV (*)(CK_FUNCTION_LIST_PTR_PTR);
    auto* get_fn_list = reinterpret_cast<GetFnList>(
        ::dlsym(handle_, "C_GetFunctionList"));
    if (get_fn_list == nullptr) {
        ::dlclose(handle_);
        handle_ = nullptr;
        return;
    }

    if (get_fn_list(&funcs_) != CKR_OK || funcs_ == nullptr) {
        ::dlclose(handle_);
        handle_ = nullptr;
        funcs_  = nullptr;
        return;
    }

    /// CKF_OS_LOCKING_OK left unset — the kernel serialises through
    /// its security-session strand. Multi-threaded calling into the
    /// same Pkcs11Session is not supported in v0.1 and would race
    /// the session handle even with the PKCS#11 module's own locks.
    CK_C_INITIALIZE_ARGS args{};
    args.flags = 0;
    const CK_RV init_rv = funcs_->C_Initialize(&args);
    /// CKR_CRYPTOKI_ALREADY_INITIALIZED is benign — happens when the
    /// test fixture loads the same module twice in the same process
    /// (one in a previous TEST_F, then again in the next). Treat as
    /// success; the funclist is still valid.
    if (init_rv != CKR_OK && init_rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        ::dlclose(handle_);
        handle_ = nullptr;
        funcs_  = nullptr;
        return;
    }
    initialized_ = (init_rv == CKR_OK);
}

Pkcs11Module::~Pkcs11Module() {
    if (funcs_ != nullptr && initialized_) {
        funcs_->C_Finalize(nullptr);
    }
    if (handle_ != nullptr) {
        ::dlclose(handle_);
    }
}

std::vector<CK_SLOT_ID> Pkcs11Module::list_slots(bool token_present) const {
    std::vector<CK_SLOT_ID> result;
    if (funcs_ == nullptr) return result;

    CK_ULONG count = 0;
    /// Two-call pattern per PKCS#11 v3.0 §5.5 — first call with a
    /// null buffer to learn the slot count, second to fill.
    if (funcs_->C_GetSlotList(token_present ? CK_TRUE : CK_FALSE,
                              nullptr, &count) != CKR_OK) {
        return result;
    }
    if (count == 0 || count > kMaxSlotsScan) {
        return result;
    }
    result.resize(count);
    if (funcs_->C_GetSlotList(token_present ? CK_TRUE : CK_FALSE,
                              result.data(), &count) != CKR_OK) {
        result.clear();
        return result;
    }
    result.resize(count);
    return result;
}

Pkcs11Session::Pkcs11Session(const Pkcs11Module& module,
                             CK_SLOT_ID slot,
                             std::string_view pin,
                             std::string_view key_label)
    : module_(module)
    , key_label_(key_label)
{
    if (!module_.valid()) {
        last_error_ = CKR_CRYPTOKI_NOT_INITIALIZED;
        return;
    }
    auto* f = module_.functions();

    /// CKF_SERIAL_SESSION is mandatory per the standard. R/W vs R/O
    /// doesn't matter for signing alone, but R/W lets future revisions
    /// of this plugin generate keys on the token without re-opening
    /// — v0.1 does not exercise that path.
    last_error_ = f->C_OpenSession(slot,
                                   CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                   nullptr, nullptr,
                                   &session_);
    if (last_error_ != CKR_OK) {
        session_ = CK_INVALID_HANDLE;
        return;
    }

    if (!pin.empty()) {
        /// PKCS#11 takes the PIN as `CK_UTF8CHAR*` + length — not
        /// NUL-terminated. Cast through `const_cast` is the standard
        /// idiom; the function signature predates `const`.
        last_error_ = f->C_Login(session_,
                                 CKU_USER,
                                 reinterpret_cast<CK_UTF8CHAR_PTR>(
                                     const_cast<char*>(pin.data())),
                                 static_cast<CK_ULONG>(pin.size()));
        /// CKR_USER_ALREADY_LOGGED_IN is benign for a freshly-opened
        /// session — happens when SoftHSM2 caches the login across
        /// sessions in the same process. Don't tear down on it.
        if (last_error_ != CKR_OK &&
            last_error_ != CKR_USER_ALREADY_LOGGED_IN) {
            f->C_CloseSession(session_);
            session_ = CK_INVALID_HANDLE;
            return;
        }
        logged_in_  = true;
        last_error_ = CKR_OK;
    }

    /// FindObjects pattern: build a template selecting CKO_PRIVATE_KEY
    /// with the given CKA_LABEL. CKK_EC_EDWARDS would tighten the
    /// match further, but vendors disagree on the constant
    /// (CKK_EC_EDWARDS vs CKK_EDDSA pre-v3.0) — leaving the key-type
    /// constraint off keeps the matcher portable while the label
    /// still uniquely identifies the key.
    CK_OBJECT_CLASS klass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE templ[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_LABEL,
          const_cast<char*>(key_label_.data()),
          static_cast<CK_ULONG>(key_label_.size()) },
    };

    last_error_ = f->C_FindObjectsInit(session_, templ,
                                       sizeof(templ) / sizeof(templ[0]));
    if (last_error_ != CKR_OK) {
        if (logged_in_) f->C_Logout(session_);
        f->C_CloseSession(session_);
        session_ = CK_INVALID_HANDLE;
        return;
    }

    CK_OBJECT_HANDLE found = CK_INVALID_HANDLE;
    CK_ULONG         got   = 0;
    last_error_ = f->C_FindObjects(session_, &found, 1, &got);
    f->C_FindObjectsFinal(session_);

    if (last_error_ != CKR_OK || got == 0) {
        /// `got==0` is "label not on token" — distinct from a
        /// PKCS#11 error. Surface it as CKR_KEY_HANDLE_INVALID so
        /// the provider maps to GN_ERR_INVALID_STATE.
        if (got == 0) last_error_ = CKR_KEY_HANDLE_INVALID;
        if (logged_in_) f->C_Logout(session_);
        f->C_CloseSession(session_);
        session_ = CK_INVALID_HANDLE;
        return;
    }

    key_handle_ = found;
}

Pkcs11Session::~Pkcs11Session() {
    if (!module_.valid() || session_ == CK_INVALID_HANDLE) return;
    auto* f = module_.functions();
    if (logged_in_) {
        /// CKR_USER_NOT_LOGGED_IN here is fine — token may have
        /// auto-logged out on session timeout. Don't surface.
        f->C_Logout(session_);
    }
    f->C_CloseSession(session_);
}

SignResult Pkcs11Session::sign(std::span<const std::uint8_t> digest) {
    SignResult out{};
    if (!valid()) {
        out.status = CKR_KEY_HANDLE_INVALID;
        return out;
    }
    auto* f = module_.functions();

    /// CKM_EDDSA is the PKCS#11 v3.0 mechanism for Ed25519/Ed448.
    /// SoftHSM 2.6+ supports it natively; older vendors may need
    /// CKM_ECDSA on the Edwards curve — the v0.1 contract is v3.0
    /// modules only.
    CK_MECHANISM mech{};
    mech.mechanism      = CKM_EDDSA;
    mech.pParameter     = nullptr;
    mech.ulParameterLen = 0;

    out.status = f->C_SignInit(session_, &mech, key_handle_);
    if (out.status != CKR_OK) {
        last_error_ = out.status;
        return out;
    }

    CK_ULONG sig_len = static_cast<CK_ULONG>(out.signature.size());
    out.status = f->C_Sign(session_,
                           const_cast<CK_BYTE_PTR>(digest.data()),
                           static_cast<CK_ULONG>(digest.size()),
                           out.signature.data(),
                           &sig_len);
    if (out.status != CKR_OK) {
        last_error_ = out.status;
        return out;
    }

    /// Defence: some modules return more than 64 bytes (DER-wrapped
    /// or future Ed448 64-byte half-keys). v0.1 only handles raw
    /// Ed25519; flag any other length as an internal error so the
    /// caller doesn't ship a garbage signature.
    if (sig_len != kEd25519SignatureBytes) {
        out.status  = CKR_GENERAL_ERROR;
        last_error_ = out.status;
        std::fill(out.signature.begin(), out.signature.end(),
                  static_cast<std::uint8_t>(0));
        return out;
    }

    return out;
}

std::optional<std::array<std::uint8_t, kEd25519PublicKeyBytes>>
Pkcs11Session::find_public_key() const {
    if (!module_.valid() || session_ == CK_INVALID_HANDLE) {
        return std::nullopt;
    }
    auto* f = module_.functions();

    CK_OBJECT_CLASS klass = CKO_PUBLIC_KEY;
    CK_ATTRIBUTE templ[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_LABEL,
          const_cast<char*>(key_label_.data()),
          static_cast<CK_ULONG>(key_label_.size()) },
    };
    if (f->C_FindObjectsInit(session_, templ,
                             sizeof(templ) / sizeof(templ[0])) != CKR_OK) {
        return std::nullopt;
    }

    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_ULONG got = 0;
    const CK_RV find_rv = f->C_FindObjects(session_, &pub, 1, &got);
    f->C_FindObjectsFinal(session_);
    if (find_rv != CKR_OK || got == 0) {
        return std::nullopt;
    }

    /// CKA_EC_POINT for Ed25519 returns a DER OCTET-STRING wrapping
    /// the 32-byte raw point. PKCS#11 v3.0 §6.3.5 leaves the exact
    /// encoding implementation-defined; SoftHSM 2.6 + OpenSC both
    /// emit `04 20 <32 raw bytes>` (DER TAG + length). Strip the
    /// two-byte prefix when present, return the raw 32 bytes either
    /// way. A bare 32-byte payload is also accepted in case some
    /// vendor opts to skip the wrapper.
    std::array<std::uint8_t, kEd25519PublicKeyBytes + 2> raw{};
    CK_ATTRIBUTE point_attr{ CKA_EC_POINT, raw.data(),
                             static_cast<CK_ULONG>(raw.size()) };
    if (f->C_GetAttributeValue(session_, pub, &point_attr, 1) != CKR_OK) {
        return std::nullopt;
    }

    std::array<std::uint8_t, kEd25519PublicKeyBytes> out{};
    if (point_attr.ulValueLen == kEd25519PublicKeyBytes) {
        std::memcpy(out.data(), raw.data(), kEd25519PublicKeyBytes);
    } else if (point_attr.ulValueLen == kEd25519PublicKeyBytes + 2 &&
               raw[0] == 0x04 && raw[1] == kEd25519PublicKeyBytes) {
        std::memcpy(out.data(), raw.data() + 2, kEd25519PublicKeyBytes);
    } else {
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> pin_from_env() {
    if (const char* env = std::getenv("GOODNET_PKCS11_PIN"); env != nullptr) {
        return std::string(env);
    }
    return std::nullopt;
}

} // namespace gn::pkcs11
