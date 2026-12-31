{
  description = "OPSEC encrypted key-value store for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;

      package = pkgs.stdenvNoCC.mkDerivation {
        pname = "opsec";
        version = "0.1.0";

        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./src
            ./tests
            ./build.zig
            ./build.zig.zon
            ./LICENSE
          ];
        };

        buildPhase = ''
          export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
          ${pkgs.zig}/bin/zig build --release=safe -Dcpu=baseline -j"$NIX_BUILD_CORES"
        '';

        doCheck = true;
        checkPhase = ''
          # Sandboxed package builds may lack TPM access. Run the full suite on the host.
          ${pkgs.zig}/bin/zig build test --release=safe -Dcpu=baseline -Dallow-missing-tpm=true -j"$NIX_BUILD_CORES"
        '';

        installPhase = ''
          install -Dm755 zig-out/bin/opsec "$out/bin/opsec"
        '';

        meta = {
          mainProgram = "opsec";
          platforms = [ "x86_64-linux" ];
          license = lib.licenses.mit;
        };
      };
    in
    {
      packages.${system}.default = package;
      checks.${system}.package = package;

      devShells.${system}.default = pkgs.mkShell {
        packages = [ pkgs.zig ];
      };

      homeManagerModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.programs.opsec;
        in
        {
          options.programs.opsec = {
            enable = lib.mkEnableOption "OPSEC";

            package = lib.mkOption {
              type = lib.types.package;
              default = package;
            };

            settings = lib.mkOption {
              type = (pkgs.formats.json { }).type;
              default = { };
              description = "Public OPSEC configuration. Never include secrets in the Nix store.";
            };
          };

          config = lib.mkIf cfg.enable {
            home.packages = [ cfg.package ];
            home.file.".config/opsec/config.json".text = builtins.toJSON cfg.settings;
          };
        };
    };
}
