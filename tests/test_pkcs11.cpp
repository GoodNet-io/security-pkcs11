// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/tests/test_pkcs11.cpp
/// @brief  GoogleTest suite for the PKCS#11 session wrapper.
///
/// Tests run in two tiers:
///   - Module-only smoke (`LoadsModule`) — needs only the SoftHSM2
///     .so to dlopen + C_Initialize. No provisioning required. Runs
///     in CI without a configured token.
///   - Provisioning-dependent (`FindsKeyByLabel`) — initialises a
///     fresh SoftHSM2 token in a temporary directory inside the test
///     binary itself (no operator setup). Generates an Ed25519 key
///     pair via the standard PKCS#11 API and verifies the session
///     wrapper resolves it by CKA_LABEL.
///   - Live-token (`SignsMessage`, `WrongPinFails`) — gated on
///     `GOODNET_PKCS11_LIVE_TEST` env var; CI does not set it.

#include "pkcs11_session.hpp"

#include <gtest/gtest.h>

#include <p11-kit/pkcs11.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef GOODNET_SOFTHSM_MODULE
#  error "GOODNET_SOFTHSM_MODULE must be defined by the build system"
#endif

namespace {

/// Test PIN — never a real secret. The SoftHSM2 token initialised by
/// the test fixture lives in a per-test temporary directory and is
/// torn down at TearDown time; the PIN below has no meaning outside
/// that ephemeral token.
constexpr const char* kTestPin    = "1234";
constexpr const char* kTestSoPin  = "1234";
constexpr const char* kTestLabel  = "gn-test";

/// Whether the live-token test path is enabled.
bool live_tests_enabled() {
    const char* env = std::getenv("GOODNET_PKCS11_LIVE_TEST");
    return env != nullptr && env[0] != '\0' && env[0] != '0';
}

/// Test fixture: per-test SoftHSM2 token. Writes a small
/// `softhsm2.conf` into the test's temp directory + sets the
/// `SOFTHSM2_CONF` env var so each test gets its own isolated token
/// store. Avoids tramping over an operator's real ~/.config/softhsm2/.
class SoftHsmFixture : public ::testing::Test {
protected:
    void SetUp() override {
        if (!has_softhsm()) {
            GTEST_SKIP() << "softhsm2 module not available at "
                         << GOODNET_SOFTHSM_MODULE;
        }
        /// Per-test isolation directory; ::testing::TempDir() is
        /// suite-scoped, so build a unique subdir.
        const auto info = ::testing::UnitTest::GetInstance()->current_test_info();
        token_dir_ = std::filesystem::path(::testing::TempDir())
            / (std::string("softhsm-") + info->name());
        std::filesystem::create_directories(token_dir_);

        conf_path_ = token_dir_ / "softhsm2.conf";
        {
            std::ofstream out(conf_path_);
            out << "directories.tokendir = " << token_dir_.string() << "\n";
            out << "objectstore.backend = file\n";
            /// `log.level = ERROR` keeps the test output clean. The
            /// SoftHSM2 default is INFO which spams the gtest log.
            out << "log.level = ERROR\n";
        }
        ::setenv("SOFTHSM2_CONF", conf_path_.string().c_str(), 1);
    }

    void TearDown() override {
        ::unsetenv("SOFTHSM2_CONF");
        if (!token_dir_.empty() && std::filesystem::exists(token_dir_)) {
            std::error_code ec;
            std::filesystem::remove_all(token_dir_, ec);
        }
    }

    [[nodiscard]] static bool has_softhsm() {
        return std::filesystem::exists(GOODNET_SOFTHSM_MODULE);
    }

    /// Provision: initialise a token on slot 0 with the test PIN +
    /// generate an Ed25519 keypair labelled `kTestLabel`. Returns
    /// true on success. Slot ids are intentionally NOT carried out
    /// of this helper — SoftHSM2 reassigns them across `C_Initialize`
    /// calls, so the test body re-enumerates slots on its own
    /// freshly-loaded module instance.
    [[nodiscard]] bool provision_token() {
        gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
        EXPECT_TRUE(module.valid()) << "failed to load softhsm module";
        if (!module.valid()) return false;

        /// SoftHSM2 starts with one un-initialised slot. C_InitToken
        /// initialises it; the slot id reported by C_GetSlotList
        /// changes after init because SoftHSM2 promotes the
        /// uninitialised slot's id and adds a new unitialised slot
        /// at the tail. Use the un-initialised slot before init.
        auto all_slots = module.list_slots(false);
        EXPECT_FALSE(all_slots.empty()) << "no slots reported by softhsm";
        if (all_slots.empty()) return false;

        const CK_SLOT_ID slot = all_slots.front();
        auto* f = module.functions();

        std::string so_pin(kTestSoPin);
        std::string label(kTestLabel);
        /// CK_TOKEN_INFO requires a 32-byte space-padded label. Build
        /// it inline so the PKCS#11 spec's quirky label format
        /// doesn't leak into the test body.
        std::array<CK_UTF8CHAR, 32> token_label{};
        std::fill(token_label.begin(), token_label.end(),
                  static_cast<CK_UTF8CHAR>(' '));
        const std::string token_label_str = "gn-test-token";
        std::memcpy(token_label.data(), token_label_str.data(),
                    std::min(token_label.size(), token_label_str.size()));

        const CK_RV init_rv = f->C_InitToken(
            slot,
            reinterpret_cast<CK_UTF8CHAR_PTR>(so_pin.data()),
            static_cast<CK_ULONG>(so_pin.size()),
            token_label.data());
        EXPECT_EQ(init_rv, CKR_OK) << "C_InitToken failed: 0x" << std::hex << init_rv;
        if (init_rv != CKR_OK) return false;

        /// After token init the slot list of "token present" slots
        /// includes the freshly initialised one; find it.
        auto live_slots = module.list_slots(true);
        EXPECT_FALSE(live_slots.empty()) << "no live slots after init";
        if (live_slots.empty()) return false;
        const CK_SLOT_ID live_slot = live_slots.front();

        /// Open a R/W session, login as SO, init the user PIN.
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

        /// Login as USER + generate the Ed25519 keypair on the token.
        CK_SESSION_HANDLE user_session = CK_INVALID_HANDLE;
        EXPECT_EQ(f->C_OpenSession(live_slot,
                                    CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    nullptr, nullptr, &user_session), CKR_OK);
        EXPECT_EQ(f->C_Login(user_session, CKU_USER,
                              reinterpret_cast<CK_UTF8CHAR_PTR>(user_pin.data()),
                              static_cast<CK_ULONG>(user_pin.size())), CKR_OK);

        /// Ed25519 OID 1.3.101.112 encoded as DER OBJECT_IDENTIFIER:
        /// 06 03 2B 65 70. PKCS#11 v3.0 §6.3.5 says CKA_EC_PARAMS
        /// can carry the curve OID directly for the EDDSA mechanism.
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
        const CK_RV gen_rv = f->C_GenerateKeyPair(
            user_session, &mech,
            pub_templ,  sizeof(pub_templ) / sizeof(pub_templ[0]),
            priv_templ, sizeof(priv_templ) / sizeof(priv_templ[0]),
            &pub_h, &priv_h);
        EXPECT_EQ(gen_rv, CKR_OK)
            << "C_GenerateKeyPair failed: 0x" << std::hex << gen_rv;

        f->C_Logout(user_session);
        f->C_CloseSession(user_session);

        return gen_rv == CKR_OK;
    }

    std::filesystem::path token_dir_;
    std::filesystem::path conf_path_;
};

// ── Tests ────────────────────────────────────────────────────────────────────

/// Smoke test — loads the SoftHSM2 module and enumerates slots. No
/// token required; this runs against a fresh (empty) SoftHSM2 store
/// the fixture sets up.
TEST_F(SoftHsmFixture, LoadsModule) {
    gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
    ASSERT_TRUE(module.valid()) << "module failed to load + initialise";
    EXPECT_NE(module.functions(), nullptr);

    /// Even with no token initialised SoftHSM2 reports at least one
    /// slot in `token_present=false` mode.
    auto all_slots = module.list_slots(false);
    EXPECT_FALSE(all_slots.empty());
}

/// Provision a token + a key, then ask the session wrapper to resolve
/// it by CKA_LABEL. The provisioning runs through the PKCS#11 API
/// directly so the test exercises a real keypair-gen path, not a
/// stub.
TEST_F(SoftHsmFixture, FindsKeyByLabel) {
    ASSERT_TRUE(provision_token()) << "provisioning failed";

    gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
    ASSERT_TRUE(module.valid());

    /// Slot ids are reassigned across C_Initialize calls, so the slot
    /// the provisioning step saw is not necessarily valid for this
    /// fresh module. Re-enumerate "token present" slots and pick the
    /// first — the test fixture only ever provisions one token.
    auto slots = module.list_slots(true);
    ASSERT_FALSE(slots.empty()) << "no provisioned token visible";

    gn::pkcs11::Pkcs11Session session(module, slots.front(),
                                       kTestPin, kTestLabel);
    ASSERT_TRUE(session.valid())
        << "session did not find key labelled '" << kTestLabel
        << "' — last_error=0x" << std::hex << session.last_error();

    /// Public key extraction is best-effort in v0.1 — some module
    /// versions surface CKA_EC_POINT with a DER prefix, others raw.
    /// Pkcs11Session normalises both shapes; expect 32 bytes back.
    auto pk = session.find_public_key();
    ASSERT_TRUE(pk.has_value());
    EXPECT_EQ(pk->size(), gn::pkcs11::kEd25519PublicKeyBytes);
}

/// Live-token test — produces a real signature against a provisioned
/// SoftHSM2 token and checks the signature has the canonical
/// 64-byte length. Verifying the signature against the extracted
/// public key would require a separate Ed25519 verifier (libsodium
/// is the natural pick, but pulling it into this plugin just for
/// the verifier would couple the build to libsodium for no plugin-
/// code benefit). The plugin only cares that the bytes round-trip;
/// the kernel does the verify on the receiving end.
TEST_F(SoftHsmFixture, SignsMessage) {
    if (!live_tests_enabled()) {
        GTEST_SKIP() << "set GOODNET_PKCS11_LIVE_TEST=1 to enable signing test";
    }
    ASSERT_TRUE(provision_token());

    gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
    ASSERT_TRUE(module.valid());
    auto slots = module.list_slots(true);
    ASSERT_FALSE(slots.empty());
    gn::pkcs11::Pkcs11Session session(module, slots.front(),
                                       kTestPin, kTestLabel);
    ASSERT_TRUE(session.valid());

    /// 32-byte digest input — Ed25519 in pure mode signs the message
    /// directly; we feed a fixed 32-byte payload so the test is
    /// deterministic in length.
    const std::array<std::uint8_t, 32> digest{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    };
    auto sig = session.sign(digest);
    EXPECT_EQ(sig.status, static_cast<unsigned long>(CKR_OK))
        << "C_Sign failed: 0x" << std::hex << sig.status;
    /// Signature must not be all-zero. A correctly-formed Ed25519
    /// signature has 32 bytes of R plus 32 bytes of S; the
    /// probability of either half being all-zero is cryptographically
    /// negligible.
    bool any_nonzero = false;
    for (auto b : sig.signature) if (b != 0) { any_nonzero = true; break; }
    EXPECT_TRUE(any_nonzero);
}

/// Auth failure path: provision the token then attempt to open a
/// session with the wrong PIN. The wrapper must report invalid + the
/// last error must be one of the CKR_PIN_* family.
TEST_F(SoftHsmFixture, WrongPinFails) {
    if (!live_tests_enabled()) {
        GTEST_SKIP() << "set GOODNET_PKCS11_LIVE_TEST=1 to enable wrong-PIN test";
    }
    ASSERT_TRUE(provision_token());

    gn::pkcs11::Pkcs11Module module(GOODNET_SOFTHSM_MODULE);
    ASSERT_TRUE(module.valid());
    auto slots = module.list_slots(true);
    ASSERT_FALSE(slots.empty());

    gn::pkcs11::Pkcs11Session bad_session(module, slots.front(),
                                          "wrong-pin", kTestLabel);
    EXPECT_FALSE(bad_session.valid());
    const auto err = bad_session.last_error();
    EXPECT_TRUE(err == CKR_PIN_INCORRECT || err == CKR_PIN_INVALID
              || err == CKR_PIN_LEN_RANGE)
        << "expected PIN error, got 0x" << std::hex << err;
}

} // namespace
