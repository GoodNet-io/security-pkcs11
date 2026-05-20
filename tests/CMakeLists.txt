# PKCS#11 security provider unit tests — MIT.
#
# Two layers:
#   - `test_pkcs11` exercises the Pkcs11Module + Pkcs11Session
#     classes directly against the in-process .so via dlopen. The
#     SoftHSM2 module path is threaded in through a compile-time
#     define so the tests don't hard-code a system path.
#   - The live-test paths (`SignsMessage`, `WrongPinFails`) need a
#     provisioned token and are gated on `GOODNET_PKCS11_LIVE_TEST`
#     at runtime via GTest's filter.
include(GoogleTest)

# Resolve the SoftHSM2 module path at configure time. The env var
# overrides; otherwise probe the standard nixpkgs install location
# (the dev shell + the CI fixture both point here).
if(DEFINED ENV{GOODNET_SOFTHSM_MODULE})
    set(_SOFTHSM_MODULE "$ENV{GOODNET_SOFTHSM_MODULE}")
else()
    find_program(_SOFTHSM2_UTIL softhsm2-util)
    if(_SOFTHSM2_UTIL)
        # softhsm2-util lives at <prefix>/bin/softhsm2-util; the
        # module .so is at <prefix>/lib/softhsm/libsofthsm2.so. Derive
        # the prefix and stitch the module path.
        get_filename_component(_softhsm_bin "${_SOFTHSM2_UTIL}" DIRECTORY)
        get_filename_component(_softhsm_prefix "${_softhsm_bin}" DIRECTORY)
        set(_SOFTHSM_MODULE "${_softhsm_prefix}/lib/softhsm/libsofthsm2.so")
    else()
        # Last resort — the test will skip if the module isn't there.
        set(_SOFTHSM_MODULE "/usr/lib/softhsm/libsofthsm2.so")
    endif()
endif()
message(STATUS "pkcs11 tests: softhsm module = ${_SOFTHSM_MODULE}")

add_executable(test_pkcs11 test_pkcs11.cpp)
target_link_libraries(test_pkcs11 PRIVATE
    GoodNet::sdk
    goodnet_pkcs11_objects
    PkgConfig::P11_KIT
    GTest::gtest
    GTest::gtest_main
    ${CMAKE_DL_LIBS})
target_compile_features(test_pkcs11 PRIVATE cxx_std_23)
target_compile_definitions(test_pkcs11 PRIVATE
    "GOODNET_SOFTHSM_MODULE=\"${_SOFTHSM_MODULE}\"")
if(COMMAND goodnet_apply_pch)
    goodnet_apply_pch(test_pkcs11)
endif()
gtest_discover_tests(test_pkcs11
    DISCOVERY_TIMEOUT 30
    PROPERTIES TIMEOUT 60)

# Identity-side coverage (`gn.identity.pkcs11`). Live-only — all
# three test bodies provision an Ed25519 keypair through the PKCS#11
# C API and verify signatures externally with libsodium. Gated on
# `GOODNET_PKCS11_LIVE_TEST=1` at runtime; CI without that env var
# sees the tests skip with GTEST_SKIP. libsodium ships with the
# kernel SDK (`PkgConfig::SODIUM` via GoodNetConfig.cmake).
find_package(PkgConfig REQUIRED)
if(NOT TARGET PkgConfig::SODIUM)
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
endif()
add_executable(test_pkcs11_identity test_pkcs11_identity.cpp)
target_link_libraries(test_pkcs11_identity PRIVATE
    GoodNet::sdk
    goodnet_pkcs11_objects
    PkgConfig::P11_KIT
    PkgConfig::SODIUM
    GTest::gtest
    GTest::gtest_main
    ${CMAKE_DL_LIBS})
target_compile_features(test_pkcs11_identity PRIVATE cxx_std_23)
target_compile_definitions(test_pkcs11_identity PRIVATE
    "GOODNET_SOFTHSM_MODULE=\"${_SOFTHSM_MODULE}\"")
if(COMMAND goodnet_apply_pch)
    goodnet_apply_pch(test_pkcs11_identity)
endif()
gtest_discover_tests(test_pkcs11_identity
    DISCOVERY_TIMEOUT 30
    PROPERTIES TIMEOUT 60)

# dlopen-driven plugin test — entry symbols resolve at runtime from
# the .so produced by `add_plugin(goodnet_security_pkcs11 ...)`. The
# build dependency forces ninja to ship the .so before linking.
if(TARGET goodnet_security_pkcs11)
    add_executable(test_pkcs11_plugin test_pkcs11_plugin.cpp)
    target_link_libraries(test_pkcs11_plugin PRIVATE
        GoodNet::sdk
        GTest::gtest
        GTest::gtest_main
        ${CMAKE_DL_LIBS})
    target_compile_features(test_pkcs11_plugin PRIVATE cxx_std_23)
    add_dependencies(test_pkcs11_plugin goodnet_security_pkcs11)
    target_compile_definitions(test_pkcs11_plugin PRIVATE
        "GOODNET_PKCS11_PLUGIN_PATH=\"$<TARGET_FILE:goodnet_security_pkcs11>\"")
    if(COMMAND goodnet_apply_pch)
        goodnet_apply_pch(test_pkcs11_plugin)
    endif()
    gtest_discover_tests(test_pkcs11_plugin
        DISCOVERY_TIMEOUT 30
        PROPERTIES TIMEOUT 60)
endif()
