# Standalone dev / test / build flake for the goodnet-security-pkcs11
# plugin. See `plugins/security/noise/flake.nix` for the canonical
# pattern; this flake is a copy with PKCS#11-specific build inputs.
#
# Build deps:
#   - p11-kit (headers — `<p11-kit/pkcs11.h>` carries the CK_*
#     type/macro set the plugin compiles against). Linked through
#     pkg-config; runtime resolution of the actual vendor module
#     happens via dlopen.
#   - softhsm (CI fixture — the test suite initialises a soft token
#     against the SoftHSM2 .so for the non-live test path).
#   - opensc (operator-side `pkcs11-tool` for provisioning + the
#     OpenSC module .so as the second runtime backend choice).
#
# goodnet-standalone-plugin: pkcs11
{
  description = "GoodNet PKCS#11 security provider — standalone plugin flake.";

  inputs = {
    goodnet.url     = "github:GoodNet-io/goodnet/dev?dir=nix/kernel-only";
    nixpkgs.follows = "goodnet/nixpkgs";
  };

  outputs = { self, nixpkgs, goodnet }:
    let
      forAllSystems = f:
        nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ]
          (system: f system (import nixpkgs { inherit system; }));
      helpers = goodnet.lib.plugin-helpers;
    in
    {
      packages = forAllSystems (system: pkgs:
        let goodnet-core = goodnet.packages.${system}.goodnet-core;
        in {
          default = pkgs.callPackage ./default.nix { inherit goodnet-core; };
        });

      devShells = forAllSystems (system: pkgs: {
        default = helpers.mkPluginDevShell pkgs {
          plugin = self.packages.${system}.default;
          welcomeText = ''
  goodnet-security-pkcs11  —  standalone plugin dev shell
    nix run .#build      — Release build (artefacts → ./build/)
    nix run .#test       — Release build with tests + ctest
    nix run .#test-asan  — ASan + UBSan build + ctest
    nix run .#test-tsan  — TSan build + ctest
    nix run .#debug      — Debug build + gdb on test_pkcs11

  PKCS#11 module + softhsm CLI on PATH for the dev shell:
    pkcs11-tool, softhsm2-util, p11tool
'';
        };
      });

      apps = forAllSystems (system: pkgs:
        helpers.mkPluginApps pkgs {
          pluginName  = "pkcs11";
          debugBinary = "test_pkcs11";
        });
    };
}
