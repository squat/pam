{
  description = "PAM bindings for writing service modules in Golang";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    git-hooks-nix = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { self, ... }@inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        inputs.git-hooks-nix.flakeModule
      ];
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      perSystem =
        {
          pkgs,
          system,
          config,
          ...
        }:
        let
          buildGoPAMModule =
            { pname, ... }@args:
            pkgs.buildGoModule (
              args
              // {
                env.CGO_CFLAGS = "-I${pkgs.pam}/include";

                buildPhase = ''
                  runHook preBuild

                  if [ -z "$enableParallelBuilding" ]; then
                      export NIX_BUILD_CORES=1
                  fi

                  go build '-ldflags=-buildid= -extldflags="-L${pkgs.pam}/lib"' -buildmode=c-shared -o ${pname}.so -p "$NIX_BUILD_CORES" .
                  go build '-ldflags=-buildid= -extldflags="-L${pkgs.pam}/lib"' -o ${pname}-helper -p "$NIX_BUILD_CORES" .
                  chmod +x ${pname}.so
                  runHook postBuild
                '';

                installPhase = ''
                  runHook preInstall

                  mkdir -p $out/lib/security
                  mkdir -p $out/bin
                  cp ${pname}.so $out/lib/security
                  cp ${pname}-helper $out/bin

                  runHook postInstall
                '';
              }
            );
        in
        {
          _module.args.pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [
              (final: prev: {
                pamtester = prev.pamtester.overrideAttrs (_: _: { meta.platform = prev.lib.platforms.unix; });
              })
            ];
            config = { };
          };

          packages = {
            pam_spicedb = buildGoPAMModule {
              pname = "pam_spicedb";
              version = self.rev or self.dirtyRev or "unknown";
              src = ./examples/pam_spicedb;
              vendorHash = null;

              meta = {
                description = "pam_spicedb.so is a PAM module that validates a user's account by checking a permission in SpiceDB.";
                mainProgram = "lib/security/pam_spicedb.so";
                homepage = "https://github.com/squat/pam";
              };
            };

            pam_print = buildGoPAMModule {
              pname = "pam_print";
              version = self.rev or self.dirtyRev or "unknown";
              src = ./examples/pam_print;
              vendorHash = null;

              meta = {
                description = "pam_print.so is a PAM module that prints the user, flags, arguments, and environment variables provided to the module.";
                mainProgram = "lib/security/pam_print.so";
                homepage = "https://github.com/squat/pam";
              };
            };
          };

          checks = {
            pam_spicedb-integration = pkgs.stdenvNoCC.mkDerivation {
              # An explicit name (no version) keeps this check non-cacheable so
              # nix re-imports the current source directory on every evaluation
              # rather than reusing a stale copy from the store.
              name = "pam-spicedb-integration";
              src = ./examples/pam_spicedb;
              nativeBuildInputs = [
                pkgs.go
                pkgs.gcc
              ];
              buildInputs = [
                pkgs.pam
                pkgs.openssh
              ];

              dontBuild = true;
              dontConfigure = true;
              doCheck = true;

              CGO_ENABLED = 1;
              CGO_CFLAGS = "-I${pkgs.pam}/include";
              CGO_LDFLAGS = "-L${pkgs.pam}/lib -lpam";

              # The check produces no real artifact; write a marker so the
              # derivation has a non-empty output and stdenv's installPhase
              # succeeds.
              installPhase = ''
                runHook preInstall
                mkdir -p $out
                echo "pam_spicedb integration check passed" > $out/OK
                runHook postInstall
              '';

              checkPhase = ''
                # The example ships a complete vendor/ directory (including the
                # parent github.com/squat/pam module and the spicedb test-only
                # dependency), so build in vendor mode: fully offline, no module
                # fetch. GOTOOLCHAIN=local uses the installed Go rather than
                # downloading the exact version named in go.mod.
                export GOMODCACHE="$TMPDIR/gomodcache"
                export GOCACHE="$TMPDIR/gocache"
                export GOFLAGS=-mod=vendor
                export GOTOOLCHAIN=local

                go build -buildmode=c-shared -o pam_spicedb.so .
                export PAM_SPICEDB_SO="$PWD/pam_spicedb.so"
                # TestSpiceDBRoundTrip always runs (no PAM needed);
                # TestAccountManagement skips cleanly where Linux-PAM cannot
                # initialize.
                go test -tags=integration -v .
              '';
            };
          };

          pre-commit = {
            check.enable = true;
            settings = {
              src = ./.;
              hooks = {
                actionlint.enable = true;
                nixfmt.enable = true;
                nixfmt.excludes = [
                  "vendor"
                  "examples/pam_.*/vendor"
                ];
                gofmt.enable = true;
                gofmt.excludes = [
                  "vendor"
                  "examples/pam_.*/vendor"
                ];
                govet.enable = true;
                govet.excludes = [
                  "vendor"
                  "examples/pam_.*/vendor"
                ];
                govet.extraPackages = [ pkgs.pam ];
                readme = {
                  enable = true;
                  name = "README.md";
                  entry =
                    let
                      readmeCheck = pkgs.writeShellApplication {
                        name = "readme-check";
                        text = ''
                          for f in "$@"; do
                              if ! grep -q embedmd "$f"; then continue; fi
                              (cd "$(dirname "$f")" && go run ./... --help 2>help.txt)
                              go tool embedmd -d "$f"
                          done
                        '';
                      };
                    in
                    pkgs.lib.getExe readmeCheck;
                  files = "README\\.md$";
                  extraPackages = [ pkgs.go ];
                  excludes = [
                    "vendor"
                    "examples/pam_.*/vendor"
                  ];
                };
                # Runs `go test` in each directory that contains tests. The
                # examples need PAM headers to compile; the ssh package's tests
                # shell out to ssh-keygen, so openssh is on PATH as well.
                # Each example is its own Go module, so the hook entry cd's into
                # the matched directory before testing it (the built-in gotest
                # entry assumes a single root module and would fail with "main
                # module does not contain package").
                gotest = {
                  enable = true;
                  entry =
                    let
                      goTest = pkgs.writeShellApplication {
                        name = "go-test";
                        text = ''
                          for f in "$@"; do
                              dir="$(dirname "$f")"
                              # The examples vendor their dependencies, so test
                              # the example package itself (".") rather than
                              # everything below it ("./..."), which would try
                              # to build the vendored packages too.
                              (cd "$dir" && \
                                GOWORK=off \
                                CGO_CFLAGS="-I${pkgs.pam}/include" \
                                CGO_LDFLAGS="-L${pkgs.pam}/lib -lpam" \
                                CGO_ENABLED=1 go test .)
                          done
                        '';
                      };
                    in
                    pkgs.lib.getExe goTest;
                  files = "(^ssh/|examples/pam_.*)/.*\\.go$";
                  extraPackages = [
                    pkgs.go
                    pkgs.openssh
                    pkgs.pam
                  ];
                  excludes = [
                    "vendor"
                    "examples/pam_.*/vendor"
                  ];
                };
              };
            };
          };

          devShells = {
            default = pkgs.mkShell {
              inherit (config.pre-commit.devShell) shellHook;
              packages =
                with pkgs;
                [
                  go
                  pam
                  pamtester
                ]
                ++ config.pre-commit.settings.enabledPackages;
            };
          };
        };
    };
}
