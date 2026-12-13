{
  pkgs,
  buildGoModule,
  ...
}: let
  modules = pkgs.importNpmLock.buildNodeModules {
    npmRoot = ./web;
    inherit (pkgs) nodejs;
  };
  assets = pkgs.runCommand "vault-assets" {nativeBuildInputs = [pkgs.esbuild];} ''
    cp -r ${./web} source
    chmod u+w source
    cd source
    ln -s ${modules}/node_modules node_modules
    mkdir "$out"
    cp index.html style.css *.woff2 OFL.txt "$out/"
    esbuild app.jsx reader.js --bundle --platform=browser --conditions=browser \
      --jsx-factory=h --alias:crypto=./crypto.js --outdir="$out"
  '';
in
  buildGoModule {
    pname = "vault.sacha.house";
    version = "0.1.0";
    src = ./.;
    vendorHash = "sha256-uqevVoRe2toMF7iKFfbWVgzFPuIESiqOvlKTBjQQ5Hs=";
    env.CGO_ENABLED = "0";
    preBuild = ''
      cp -r ${assets} public
    '';
  }
