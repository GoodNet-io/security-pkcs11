// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/tests/test_pkcs11_identity.cpp
/// @brief  Identity-side extension (`gn.identity.pkcs11`) tests.
///
/// Exercises the v0.2 surface directly through the
/// `IdentitySignerCtx` wrapper — no kernel `gn_core_t` involved.
/// Plugging into the kernel is covered end-to-end by the kernel's
/// own `tests/unit/identity/test_identity_provider.cpp`; this suite
/// proves that the plugin's `get_pubkey` + `sign` thunks round-trip
/// against a real SoftHSM2 token and verify externally with
/// libsodium.
///
/// Three tests, all gated on `GOODNET_PKCS11_LIVE_TEST=1` because
/// each one provisions an Ed25519 keypair through the PKCS#11 API.
/// Token + slot bootstrap reuses the same `SoftHsmFixture` shape as
/// `test_pkcs11.cpp`.

#include "pkcs11_identity_ext.hpp"
#include "pkcs11_provider.hpp"
#include "pkcs11_session.hpp"

#include <gtest/gtest.h>

#include <p11-kit/pkcs11.h>
#include <sodium.h>

#include <sdk/extensions/identity.h>
#include <sdk/types.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

#ifndef GOODNET_SOFTHSM_MODULE
#  error "GOODNET_SOFTHSM_MODULE must be defined by the build system"
#endif

namespace {

constexpr const char* kTestPin   = "1234";
constexpr const char* kTestSoPin = "1234";
constexpr const char* kTestLabel = "gn-identity-test";

[[nodiscard]] bool live_tests_enabled() {
    const char* env = std::getenv("GOODNET_PKCS11_LIVE_TEST");
    return env != nullptr && env[0] != '\0' && env[0] != '0';
}

/// Per-test SoftHSM2 isolation directory — same shape as the
/// security-side suite (`test_pkcs11.cpp`).
class SoftHsmIdentityFixture : public ::testing::Test {
protected:
    void SetUp() override {
        if (!live_tests_enabled()) {
            GTEST_SKIP() << "set GOODNET_PKCS11_LIVE_TEST=1 to enable identity-side tests";
        }
        if (!std::filesystem::exists(GOODNET_SOFTHSM_MODULE)) {
            GTEST_SKIP() << "softhsm2 module not available at "
                         << GOODNET_SOFTHSM_MODULE;
        }
        if (::sodium_init() < 0) {
            GTEST_FAIL() << "libsodium init failed";
        }

        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        token_dir_ = std::filesystem::path(::testing::TempDir())
            / (std::string("softhsm-identity-") + info->name());
        std::filesystem::create_directories(token_dir_);

        conf_path_ = token_dir_ / "softhsm2.conf";
        {
            std::ofstream out(conf_path_);
            out << "directories.tokendir = " << token_dir_.string() << "\n";
            out << "objectstore.backend = file\n";
            out << "log.level = ERROR\n";
        }
        ::setenv("SOFTHSM2_CONF",          conf_path_.string().c_str(), 1);
        ::setenv("GOODNET_PKCS11_MODULE",  GOODNET_SOFTHSM_MODULE,      1);
        ::setenv("GOODNET_PKCS11_PIN",     kTestPin,                    1);
        ::setenv("GOODNET_PKCS11_LABEL",   kTestLabel,                  1);
    }

    void TearDown() override {
        ::unsetenv("SOFTHSM2_CONF");
        ::unsetenv("GOODNET_PKCS11_MODULE");
        ::unsetenv("GOODNET_PKCS11_PIN");
        ::unsetenv("GOODNET_PKCS11_LABEL");
        if (!token_dir_.empty() && std::filesystem::exists(token_dir_)) {
            std::error_code ec;
            std::filesystem::remove_all(token_dir_, ec);
        }
    }

    /// Initialise a token, generate an Ed25519 keypair labelled
    /// `kTestLabel`, and return the raw 32-byte public point the
    /// PKCS#11 module emitted. The expected-pubkey shape is the
    /// canonical Ed25519 little-endian compressed point per RFC 8032
    /// §5.1.2 — libsodium's `crypto_sign_verify_detached` expects
    /// exactly this layout.
    [[nodiscard]] std::array<std::uint8_t, 32> provision_token() {
        gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
        EXPECT_TRUE(module.valid());
        if (!module.valid()) return {};

        auto all_slots = module.list_slots(false);
        EXPECT_FALSE(all_slots.empty());
        if (all_slots.empty()) return {};

        const CK_SLOT_ID slot = all_slots.front();
        auto* f = module.functions();

        std::string so_pin(kTestSoPin);
        std::string label(kTestLabel);
        std::array<CK_UTF8CHAR, 32> token_label{};
        std::fill(token_label.begin(), token_label.end(),
                  static_cast<CK_UTF8CHAR>(' '));
        const std::string token_label_str = "gn-identity-token";
        std::memcpy(token_label.data(), token_label_str.data(),
                    std::min(token_label.size(), token_label_str.size()));

        EXPECT_EQ(f->C_InitToken(
                     slot,
                     reinterpret_cast<CK_UTF8CHAR_PTR>(so_pin.data()),
                     static_cast<CK_ULONG>(so_pin.size()),
                     token_label.data()),
                  CKR_OK);

        auto live_slots = module.list_slots(true);
        EXPECT_FALSE(live_slots.empty());
        if (live_slots.empty()) return {};
        const CK_SLOT_ID live_slot = live_slots.front();

        CK_SESSION_HANDLE so_session = CK_INVALID_HANDLE;
        EXPECT_EQ(f->C_OpenSession(live_slot,
                                    CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    nullptr, nullptr, &so_session), CKR_OK);
        EXPECT_EQ(f->C_Login(so_session, CKU_SO,
                              reinterpret_cast<CK_UTF8CHAR_PTR>(so_pin.data()),
                              static_cast<CK_ULONG>(so_pin.size())), CKR_OK);
        std::string user_pin(kTestPin);
        EXPECT_EQ(f->C_InitPIN(so_session,
                                reinterpret_cast<CK_UTF8CHAR_PTR>(user_pin.data()),
                                static_cast<CK_ULONG>(user_pin.size())), CKR_OK);
        f->C_Logout(so_session);
        f->C_CloseSession(so_session);

        CK_SESSION_HANDLE user_session = CK_INVALID_HANDLE;
        EXPECT_EQ(f->C_OpenSession(live_slot,
                                    CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    nullptr, nullptr, &user_session), CKR_OK);
        EXPECT_EQ(f->C_Login(user_session, CKU_USER,
                              reinterpret_cast<CK_UTF8CHAR_PTR>(user_pin.data()),
                              static_cast<CK_ULONG>(user_pin.size())), CKR_OK);

        const std::array<CK_BYTE, 5> ed25519_oid = {
            0x06, 0x03, 0x2B, 0x65, 0x70
        };
        CK_KEY_TYPE key_type = CKK_EC_EDWARDS;
        CK_BBOOL ck_true  = CK_TRUE;
        CK_BBOOL ck_false = CK_FALSE;
        CK_OBJECT_CLASS pub_class  = CKO_PUBLIC_KEY;
        CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;

        CK_ATTRIBUTE pub_templ[] = {
            { CKA_CLASS,     &pub_class,         sizeof(pub_class) },
            { CKA_KEY_TYPE,  &key_type,          sizeof(key_type) },
            { CKA_TOKEN,     &ck_true,           sizeof(ck_true) },
            { CKA_LABEL,     label.data(),
                             static_cast<CK_ULONG>(label.size()) },
            { CKA_EC_PARAMS,
              const_cast<CK_BYTE_PTR>(ed25519_oid.data()),
              static_cast<CK_ULONG>(ed25519_oid.size()) },
            { CKA_VERIFY,    &ck_true,           sizeof(ck_true) },
        };
        CK_ATTRIBUTE priv_templ[] = {
            { CKA_CLASS,     &priv_class,        sizeof(priv_class) },
            { CKA_KEY_TYPE,  &key_type,          sizeof(key_type) },
            { CKA_TOKEN,     &ck_true,           sizeof(ck_true) },
            { CKA_LABEL,     label.data(),
                             static_cast<CK_ULONG>(label.size()) },
            { CKA_PRIVATE,   &ck_true,           sizeof(ck_true) },
            { CKA_SENSITIVE, &ck_true,           sizeof(ck_true) },
            { CKA_EXTRACTABLE, &ck_false,        sizeof(ck_false) },
            { CKA_SIGN,      &ck_true,           sizeof(ck_true) },
        };

        CK_MECHANISM mech{};
        mech.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
        CK_OBJECT_HANDLE pub_h  = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE priv_h = CK_INVALID_HANDLE;
        EXPECT_EQ(f->C_GenerateKeyPair(
                     user_session, &mech,
                     pub_templ,  sizeof(pub_templ) / sizeof(pub_templ[0]),
                     priv_templ, sizeof(priv_templ) / sizeof(priv_templ[0]),
                     &pub_h, &priv_h),
                  CKR_OK);

        /// Read the freshly-generated CKA_EC_POINT back through the
        /// PKCS#11 API directly — same shape `Pkcs11Session::find_public_key`
        /// will surface to the identity thunk, gives the test a
        /// ground-truth comparand independent of the plugin code.
        std::array<std::uint8_t, 34> raw{};
        CK_ATTRIBUTE point_attr{ CKA_EC_POINT, raw.data(),
                                 static_cast<CK_ULONG>(raw.size()) };
        EXPECT_EQ(f->C_GetAttributeValue(user_session, pub_h,
                                          &point_attr, 1), CKR_OK);
        std::array<std::uint8_t, 32> expected_pk{};
        if (point_attr.ulValueLen == 32) {
            std::memcpy(expected_pk.data(), raw.data(), 32);
        } else if (point_attr.ulValueLen == 34 &&
                   raw[0] == 0x04 && raw[1] == 32) {
            std::memcpy(expected_pk.data(), raw.data() + 2, 32);
        } else {
            EXPECT_TRUE(false) << "unexpected CKA_EC_POINT length: "
                                << point_attr.ulValueLen;
        }

        f->C_Logout(user_session);
        f->C_CloseSession(user_session);
        return expected_pk;
    }

    /// Build a `Pkcs11Provider` + `IdentitySignerCtx` against the
    /// fixture's token. Returns the populated ctx through @p out_ctx
    /// because the provider's lifetime must outlive any sign() call.
    [[nodiscard]] std::unique_ptr<gn::pkcs11::Pkcs11Provider>
    make_provider(gn::pkcs11::IdentitySignerCtx& out_ctx) {
        auto provider = std::make_unique<gn::pkcs11::Pkcs11Provider>();
        if (!provider->ready()) return nullptr;
        gn::pkcs11::init_identity_vtable(out_ctx, provider.get());
        return provider;
    }

    std::filesystem::path token_dir_;
    std::filesystem::path conf_path_;
};

// ── Tests ───────────────────────────────────────────────────────────────────

/// `get_pubkey` must surface the same 32 bytes `pkcs11-tool` would
/// report (here: the bytes PKCS#11 emits through CKA_EC_POINT).
TEST_F(SoftHsmIdentityFixture, PublicKeyMatchesPkcs11Slot) {
    const auto expected_pk = provision_token();

    gn::pkcs11::IdentitySignerCtx ctx{};
    auto provider = make_provider(ctx);
    ASSERT_NE(provider, nullptr);
    ASSERT_NE(ctx.vt.get_pubkey, nullptr);

    std::array<std::uint8_t, 32> got{};
    ASSERT_EQ(ctx.vt.get_pubkey(&ctx.vt, kTestLabel, got.data()), GN_OK);
    EXPECT_EQ(std::memcmp(got.data(), expected_pk.data(), 32), 0);
}

/// `sign` over a 32-byte message yields a 64-byte signature that
/// libsodium verifies against the slot pubkey. The private key never
/// crosses the kernel boundary in this path — the test proves the
/// kernel COULD verify a signature without ever holding the secret.
TEST_F(SoftHsmIdentityFixture, SignRoundTrip) {
    const auto expected_pk = provision_token();

    gn::pkcs11::IdentitySignerCtx ctx{};
    auto provider = make_provider(ctx);
    ASSERT_NE(provider, nullptr);
    ASSERT_NE(ctx.vt.sign,       nullptr);
    ASSERT_NE(ctx.vt.get_pubkey, nullptr);

    /// Pull the pubkey back through the plugin too, so the test
    /// asserts the same byte sequence on both sides of the verify.
    std::array<std::uint8_t, 32> plugin_pk{};
    ASSERT_EQ(ctx.vt.get_pubkey(&ctx.vt, kTestLabel, plugin_pk.data()),
              GN_OK);
    ASSERT_EQ(std::memcmp(plugin_pk.data(), expected_pk.data(), 32), 0);

    const std::array<std::uint8_t, 32> message = {
        'i','d','e','n','t','i','t','y','-','s','i','g','n','-','t','e',
        's','t','-','m','e','s','s','a','g','e','-','3','2','-','b','!',
    };
    std::array<std::uint8_t, 64> sig{};
    ASSERT_EQ(ctx.vt.sign(&ctx.vt, kTestLabel,
                           message.data(), message.size(),
                           sig.data()),
              GN_OK);

    /// libsodium verify against the on-token pubkey. A successful
    /// verify proves: (a) the sig bytes are well-formed Ed25519 R‖S,
    /// (b) they're computed against the same private half that
    /// matches the public point CKA_EC_POINT reported.
    EXPECT_EQ(::crypto_sign_verify_detached(
                 sig.data(),
                 message.data(),
                 message.size(),
                 plugin_pk.data()),
              0);
}

/// Labels the operator did not provision must surface as NOT_FOUND.
/// The provider is bound to one label at construction time
/// (`GOODNET_PKCS11_LABEL`); a kernel that installed the identity
/// under a different label sees the mismatch up front instead of
/// quietly signing under the wrong key.
TEST_F(SoftHsmIdentityFixture, UnknownLabelReturnsNotFound) {
    (void)provision_token();

    gn::pkcs11::IdentitySignerCtx ctx{};
    auto provider = make_provider(ctx);
    ASSERT_NE(provider, nullptr);

    std::array<std::uint8_t, 32> got_pk{};
    EXPECT_EQ(ctx.vt.get_pubkey(&ctx.vt, "no-such-label", got_pk.data()),
              GN_ERR_NOT_FOUND);

    const std::array<std::uint8_t, 8> msg = {1, 2, 3, 4, 5, 6, 7, 8};
    std::array<std::uint8_t, 64> sig{};
    EXPECT_EQ(ctx.vt.sign(&ctx.vt, "no-such-label",
                           msg.data(), msg.size(), sig.data()),
              GN_ERR_NOT_FOUND);
}

} // namespace
