# Standalone Nix derivation for the goodnet-security-pkcs11 plugin.
# Pulls the kernel SDK + AddPlugin.cmake helper through `goodnet-core`'s
# `propagatedBuildInputs`. PKCS#11 headers come from `p11-kit`; the
# runtime module .so (SoftHSM2 / OpenSC / vendor HSM) is resolved at
# session-open time via dlopen, so the build does NOT link against
# any specific vendor library.
{ stdenv
, cmake
, ninja
, pkg-config
, gtest
, rapidcheck
, p11-kit
, softhsm
, opensc
, goodnet-core
, lib
}:

stdenv.mkDerivation {
  pname   = "goodnet-security-pkcs11";
  version = "0.2.0";
  src     = ./.;
  nativeBuildInputs = [ cmake ninja pkg-config ];
  buildInputs       = [ goodnet-core gtest rapidcheck p11-kit ];
  # softhsm + opensc land in buildInputs so the test fixture finds the
  # SoftHSM2 module .so at a stable path and pkcs11-tool is available
  # for provisioning steps invoked from tests.
  propagatedBuildInputs = [ softhsm opensc ];
  cmakeFlags = [
    "-DCMAKE_BUILD_TYPE=Release"
    "-DBUILD_TESTING=OFF"
  ];
  doCheck = false;

  meta = {
    description = "GoodNet plugin: goodnet-security-pkcs11";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };
}
