{
  description = "Read a KeePass database in a browser";
  inputs = {
    nixpkgs.url = "https://flakehub.com/f/NixOS/nixpkgs/0.2611.tar.gz";
    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
  outputs = {
    nixpkgs,
    git-hooks,
    ...
  }: let
    system = "x86_64-linux";
    pkgs = nixpkgs.legacyPackages.${system};
    hooks = git-hooks.lib.${system}.run {
      src = ./.;
      package = pkgs.prek;
      hooks = {
        alejandra.enable = true;
        deadnix.enable = true;
        statix.enable = true;
        gofmt.enable = true;
        prettier = {
          enable = true;
          files = "\\.(jsx?|mjs|css|html)$";
        };
      };
    };
    vault = pkgs.callPackage ./package.nix {};
  in {
    packages.${system}.default = vault;
    checks.${system} = {
      pre-commit = hooks;
      inherit vault;
      browser = vault.overrideAttrs (_: {
        nativeCheckInputs = [pkgs.nodejs pkgs.chromium (pkgs.python3.withPackages (ps: [ps.pykeepass]))];
        FONTCONFIG_FILE = pkgs.makeFontsConf {fontDirectories = [pkgs.dejavu_fonts];};
        PLAYWRIGHT = "${pkgs.playwright-driver}";
        CHROMIUM = "${pkgs.chromium}/bin/chromium";
        preCheck = ''
          export HOME="$TMPDIR"
        '';
      });
    };
    formatter.${system} = pkgs.alejandra;
    devShells.${system}.default = pkgs.mkShell {
      inherit (hooks) shellHook;
      packages = hooks.enabledPackages ++ (with pkgs; [go nodejs esbuild chromium playwright-driver (python3.withPackages (ps: [ps.pykeepass]))]);
    };
  };
}
