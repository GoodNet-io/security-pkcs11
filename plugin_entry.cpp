// SPDX-License-Identifier: MIT
/// @file   plugins/security/pkcs11/plugin_entry.cpp
/// @brief  GoodNet plugin entry symbols for the PKCS#11 security
///         provider. Pairs the kernel's dlopen lifecycle with the
///         Pkcs11Provider class.

#include "pkcs11_provider.hpp"

#include <sdk/abi.h>
#include <sdk/host_api.h>
#include <sdk/plugin.h>
#include <sdk/security.h>
#include <sdk/types.h>

#include <cstdint>
#include <new>

namespace {

const gn_security_provider_vtable_t kVtable = gn::pkcs11::make_vtable();

const char* const kProvidesList[] = {
    gn::pkcs11::kExtensionId,
    nullptr,
};

const gn_plugin_descriptor_t kDescriptor = {
    /* name              */ "goodnet_security_pkcs11",
    /* version           */ "0.1.0",
    /* hot_reload_safe   */ 0,  /// PKCS#11 module owns process-global state
    /* ext_requires      */ nullptr,
    /* ext_provides      */ kProvidesList,
    /* kind              */ GN_PLUGIN_KIND_SECURITY,
    /* _reserved         */ {nullptr, nullptr, nullptr, nullptr},
};

} // namespace

extern "C" {

GN_PLUGIN_EXPORT void GN_PLUGIN_SDK_VERSION_NAME(std::uint32_t* major,
                                                  std::uint32_t* minor,
                                                  std::uint32_t* patch) {
    if (major != nullptr) *major = GN_SDK_VERSION_MAJOR;
    if (minor != nullptr) *minor = GN_SDK_VERSION_MINOR;
    if (patch != nullptr) *patch = GN_SDK_VERSION_PATCH;
}

GN_PLUGIN_EXPORT gn_result_t GN_PLUGIN_INIT_NAME(const host_api_t* api,
                                                  void** out_self) {
    if (api == nullptr || out_self == nullptr) return GN_ERR_NULL_ARG;
    auto* p = new (std::nothrow) gn::pkcs11::Pkcs11Provider();
    if (p == nullptr) return GN_ERR_OUT_OF_MEMORY;
    p->set_host(api, api->host_ctx);
    *out_self = p;
    /// `ready()` may be false here — for example when the operator
    /// has not yet provisioned the token. Returning GN_OK lets the
    /// plugin register itself so the kernel surfaces a clear
    /// "provider available but unconfigured" state; the handshake
    /// path returns GN_ERR_INVALID_STATE until provisioning lands.
    return GN_OK;
}

GN_PLUGIN_EXPORT gn_result_t GN_PLUGIN_REGISTER_NAME(void* self) {
    if (self == nullptr) return GN_ERR_NULL_ARG;
    auto* p = static_cast<gn::pkcs11::Pkcs11Provider*>(self);
    if (p->api() == nullptr || p->api()->register_security == nullptr) {
        return GN_ERR_NOT_IMPLEMENTED;
    }
    return p->api()->register_security(p->host_ctx(),
                                        gn::pkcs11::kProviderId,
                                        &kVtable,
                                        p);
}

GN_PLUGIN_EXPORT gn_result_t GN_PLUGIN_UNREGISTER_NAME(void* self) {
    if (self == nullptr) return GN_ERR_NULL_ARG;
    auto* p = static_cast<gn::pkcs11::Pkcs11Provider*>(self);
    if (p->api() == nullptr || p->api()->unregister_security == nullptr) {
        return GN_OK;
    }
    return p->api()->unregister_security(p->host_ctx(),
                                          gn::pkcs11::kProviderId);
}

GN_PLUGIN_EXPORT void GN_PLUGIN_SHUTDOWN_NAME(void* self) {
    delete static_cast<gn::pkcs11::Pkcs11Provider*>(self);
}

GN_PLUGIN_EXPORT const gn_plugin_descriptor_t* GN_PLUGIN_DESCRIPTOR_NAME(void) {
    return &kDescriptor;
}

} // extern "C"
