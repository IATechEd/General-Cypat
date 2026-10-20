{
  description = "Development environment for the General-Cypat repository";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      # PSScriptAnalyzer is not packaged in nixpkgs; bundle the PSGallery
      # release (a flat zip of the module) so pwsh can lint .ps1 files.
      psscriptanalyzerFor = system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        pkgs.stdenvNoCC.mkDerivation {
          pname = "PSScriptAnalyzer";
          version = "1.25.0";
          src = pkgs.fetchurl {
            url = "https://github.com/PowerShell/PSScriptAnalyzer/releases/download/1.25.0/PSScriptAnalyzer.1.25.0.nupkg";
            sha256 = "0q2xk6bdjdkpfhm3lrnzrigfsfgij2x1ha8byjwyz67b53439rhl";
          };
          nativeBuildInputs = [ pkgs.unzip ];
          dontUnpack = true;
          installPhase = ''
            mkdir -p "$out/share/PowerShell/Modules/PSScriptAnalyzer/$version"
            unzip -q "$src" -d "$out/share/PowerShell/Modules/PSScriptAnalyzer/$version"
          '';
        };
    in
    {
      packages = forAllSystems (system: {
        psscriptanalyzer = psscriptanalyzerFor system;
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          psscriptanalyzer = psscriptanalyzerFor system;
        in
        {
          default = pkgs.mkShell {
            buildInputs = with pkgs; [
              # Git hooks, lint.sh and the hardening scripts themselves
              bash
              git
              shellcheck
              shfmt

              # Windows (.ps1) scripts
              powershell
              psscriptanalyzer

              # Documentation linting
              markdownlint-cli

              # Repository search / general maintenance
              ripgrep

              # Formatting for this flake itself
              nixpkgs-fmt
            ];

            shellHook = ''
              # Make pwsh aware of the PSScriptAnalyzer module shipped in this flake
              export PSModulePath="${psscriptanalyzer}/share/PowerShell/Modules''${PSModulePath:+:''${PSModulePath}}"
            '';
          };
        });
    };
}
