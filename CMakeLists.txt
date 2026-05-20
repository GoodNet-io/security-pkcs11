cmake_minimum_required(VERSION 3.22)

if(NOT TARGET GoodNet::sdk)
    project(goodnet_security_pkcs11
        VERSION   1.0.0
        LANGUAGES CXX)
    find_package(GoodNet REQUIRED)
    include(CTest)
    if(BUILD_TESTING)
        find_package(GTest      REQUIRED)
        find_package(rapidcheck QUIET)
        # `goodnet_patch_rapidcheck_targets` is exported by
        # `GoodNetConfig.cmake` — same nixpkgs include-path quirk the
        # noise + null plugins work around.
        if(COMMAND goodnet_patch_rapidcheck_targets)
            goodnet_patch_rapidcheck_targets()
        endif()
        set(GOODNET_BUILD_TESTS ON)
    endif()
endif()

# PKCS#11 security provider — MIT. v0.1 scope: hardware-backed
# signing via `C_Sign`. Encrypt/decrypt + handshake fall through to
# the pass-through shape (same as the null provider) because the
# transport-phase keys are not yet hardware-resident; the trust
# mask restricts v0.1 to Loopback / IntraNode for that reason.
#
# Two build artefacts share the same source files:
#   - `goodnet_pkcs11_objects` OBJECT library carrying the session +
#     provider classes, linked into unit tests so they exercise the
#     implementation without going through dlopen.
#   - `goodnet_security_pkcs11` SHARED plugin via `add_plugin()`,
#     exposing the gn_security_provider_vtable through the stable C
#     ABI; loaded by the kernel's plugin manager at runtime.
#
# PKCS#11 headers come from p11-kit (nixpkgs: p11-kit.dev); the
# module .so is resolved at runtime via dlopen so this build does
# NOT link against any specific vendor's PKCS#11 implementation.

find_package(PkgConfig REQUIRED)
pkg_check_modules(P11_KIT REQUIRED IMPORTED_TARGET p11-kit-1)

add_library(goodnet_pkcs11_objects OBJECT
    pkcs11_session.cpp
    pkcs11_provider.cpp
    pkcs11_identity_ext.cpp
)

target_link_libraries(goodnet_pkcs11_objects
    PUBLIC  PkgConfig::P11_KIT
    PRIVATE ${CMAKE_DL_LIBS})

target_compile_features(goodnet_pkcs11_objects PUBLIC cxx_std_23)
target_compile_options(goodnet_pkcs11_objects PRIVATE
    -Wall -Wextra -Wpedantic -Wno-unused-parameter)

target_include_directories(goodnet_pkcs11_objects
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

# The OBJECT library exists for in-tree tests; without GoodNet::sdk
# its TU's wouldn't see <sdk/security.h>. Pull the sdk INTERFACE
# library through PUBLIC so test executables that link the object
# lib inherit the include path.
if(TARGET GoodNet::sdk)
    target_link_libraries(goodnet_pkcs11_objects PUBLIC GoodNet::sdk)
endif()

set_target_properties(goodnet_pkcs11_objects PROPERTIES
    POSITION_INDEPENDENT_CODE ON)

add_plugin(goodnet_security_pkcs11
    plugin_entry.cpp
)
target_link_libraries(goodnet_security_pkcs11
    PRIVATE goodnet_pkcs11_objects PkgConfig::P11_KIT ${CMAKE_DL_LIBS})

if(GOODNET_BUILD_TESTS)
    add_subdirectory(tests)
endif()
