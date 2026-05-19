// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/tests/test_pkcs11_plugin.cpp
/// @brief  dlopen the PKCS#11 plugin .so and exercise the
///         registration entry. Mirrors the null/noise plugin
///         harness; the SDK-version + descriptor + register/unregister
///         cycle proves the .so wires through the kernel ABI.

#include <gtest/gtest.h>

#include <sdk/abi.h>
#include <sdk/host_api.h>
#include <sdk/plugin.h>
#include <sdk/security.h>
#include <sdk/types.h>

#include <dlfcn.h>

#include <cstdint>
#include <cstring>
#include <string>

#ifndef GOODNET_PKCS11_PLUGIN_PATH
#  error "GOODNET_PKCS11_PLUGIN_PATH must be defined by the build system"
#endif

namespace {

struct PluginHandle {
    using SdkVersionFn  = void        (*)(std::uint32_t*, std::uint32_t*, std::uint32_t*);
    using InitFn        = gn_result_t (*)(const host_api_t*, void**);
    using RegFn         = gn_result_t (*)(void*);
    using UnregFn       = gn_result_t (*)(void*);
    using ShutFn        = void        (*)(void*);
    using DescFn        = const gn_plugin_descriptor_t* (*)(void);

    void*         handle    = nullptr;
    SdkVersionFn  sdk_ver   = nullptr;
    InitFn        init      = nullptr;
    RegFn         reg       = nullptr;
    UnregFn       unreg     = nullptr;
    ShutFn        shut      = nullptr;
    DescFn        desc      = nullptr;

    PluginHandle() = default;
    PluginHandle(const PluginHandle&)            = delete;
    PluginHandle& operator=(const PluginHandle&) = delete;
    ~PluginHandle() { if (handle != nullptr) ::dlclose(handle); }
};

template <class Fn>
Fn resolve(void* h, const char* name) {
    ::dlerror();
    void* sym = ::dlsym(h, name);
    const char* err = ::dlerror();
    EXPECT_EQ(err, nullptr) << "dlsym(" << name << "): " << (err ? err : "");
    return reinterpret_cast<Fn>(sym);
}

/// Tiny stub host_api capturing the single registered security
/// provider + the identity-side extension that v0.2 dual-exposes.
/// Mirrors the noise plugin's test stub plus the `register_extension`
/// hook for the identity surface.
struct StubHost {
    std::string                          provider_id;
    const gn_security_provider_vtable_t* vtable     = nullptr;
    void*                                self       = nullptr;
    /// Identity-side capture: name + version + vtable pointer the
    /// plugin pushed through `register_extension`. NUL state = no
    /// registration observed.
    std::string                          ext_name;
    std::uint32_t                        ext_version = 0;
    const void*                          ext_vtable  = nullptr;
};

extern "C" {
gn_result_t stub_register_security(void* ctx,
                                    const char* provider_id,
                                    const gn_security_provider_vtable_t* v,
                                    void* self) {
    auto* h = static_cast<StubHost*>(ctx);
    h->provider_id = provider_id != nullptr ? provider_id : "";
    h->vtable      = v;
    h->self        = self;
    return GN_OK;
}
gn_result_t stub_unregister_security(void* /*ctx*/, const char* /*id*/) {
    return GN_OK;
}
gn_result_t stub_register_extension(void* ctx,
                                     const char* name,
                                     std::uint32_t version,
                                     const void* vtable) {
    auto* h = static_cast<StubHost*>(ctx);
    h->ext_name    = name != nullptr ? name : "";
    h->ext_version = version;
    h->ext_vtable  = vtable;
    return GN_OK;
}
gn_result_t stub_unregister_extension(void* /*ctx*/, const char* /*name*/) {
    return GN_OK;
}
} // extern "C"

TEST(Pkcs11PluginHarness, LoadsAndRegisters) {
    PluginHandle h;
    h.handle = ::dlopen(GOODNET_PKCS11_PLUGIN_PATH, RTLD_NOW | RTLD_LOCAL);
    ASSERT_NE(h.handle, nullptr)
        << "dlopen(\"" << GOODNET_PKCS11_PLUGIN_PATH << "\"): " << ::dlerror();

    h.sdk_ver = resolve<PluginHandle::SdkVersionFn>(h.handle, "gn_plugin_sdk_version");
    h.init    = resolve<PluginHandle::InitFn>(h.handle, "gn_plugin_init");
    h.reg     = resolve<PluginHandle::RegFn>(h.handle, "gn_plugin_register");
    h.unreg   = resolve<PluginHandle::UnregFn>(h.handle, "gn_plugin_unregister");
    h.shut    = resolve<PluginHandle::ShutFn>(h.handle, "gn_plugin_shutdown");
    h.desc    = resolve<PluginHandle::DescFn>(h.handle, "gn_plugin_descriptor");

    ASSERT_NE(h.init,  nullptr);
    ASSERT_NE(h.reg,   nullptr);
    ASSERT_NE(h.unreg, nullptr);
    ASSERT_NE(h.shut,  nullptr);
    ASSERT_NE(h.desc,  nullptr);

    std::uint32_t major = 0, minor = 0, patch = 0;
    h.sdk_ver(&major, &minor, &patch);
    EXPECT_EQ(major, GN_SDK_VERSION_MAJOR);

    const auto* d = h.desc();
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->name, "goodnet_security_pkcs11");
    EXPECT_EQ(d->kind, GN_PLUGIN_KIND_SECURITY);
    ASSERT_NE(d->ext_provides, nullptr);
    /// v0.2 dual-expose: the descriptor announces both extension ids
    /// up front so the kernel's manifest gating sees them as a
    /// matched set. The terminator stays NULL.
    EXPECT_STREQ(d->ext_provides[0], "gn.security.pkcs11");
    ASSERT_NE(d->ext_provides[1], nullptr);
    EXPECT_STREQ(d->ext_provides[1], "gn.identity.pkcs11");
    EXPECT_EQ(d->ext_provides[2], nullptr);

    StubHost stub{};
    host_api_t api{};
    api.api_size            = sizeof(api);
    api.host_ctx            = &stub;
    api.register_security   = &stub_register_security;
    api.unregister_security = &stub_unregister_security;
    api.register_extension   = &stub_register_extension;
    api.unregister_extension = &stub_unregister_extension;

    void* self = nullptr;
    ASSERT_EQ(h.init(&api, &self), GN_OK);
    ASSERT_NE(self, nullptr);

    /// Register may succeed regardless of whether the token is
    /// provisioned — the plugin design surfaces "registered but not
    /// ready" so an operator can wire the plugin first and provision
    /// later. The stub captures the vtable either way.
    EXPECT_EQ(h.reg(self), GN_OK);
    EXPECT_EQ(stub.provider_id, "pkcs11");
    ASSERT_NE(stub.vtable, nullptr);
    EXPECT_NE(stub.vtable->handshake_open, nullptr);
    EXPECT_NE(stub.vtable->encrypt,        nullptr);
    EXPECT_NE(stub.vtable->decrypt,        nullptr);

    /// Trust mask v0.1 contract: Loopback + IntraNode only.
    const std::uint32_t expected =
        (1u << GN_TRUST_LOOPBACK) | (1u << GN_TRUST_INTRA_NODE);
    EXPECT_EQ(stub.vtable->allowed_trust_mask(self), expected);

    /// v0.2 dual-expose: the identity-side extension lands on the
    /// stub too. The vtable pointer is opaque here — kernel-side
    /// behaviour is covered by the dedicated identity test.
    EXPECT_EQ(stub.ext_name, "gn.identity.pkcs11");
    EXPECT_NE(stub.ext_vtable, nullptr);
    EXPECT_NE(stub.ext_version, 0u);

    EXPECT_EQ(h.unreg(self), GN_OK);
    h.shut(self);
}

} // namespace
