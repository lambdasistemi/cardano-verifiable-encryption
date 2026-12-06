{
  description = "Verifiable encryption of a hash preimage, attested by a Cardano minting policy";

  # The node and its binary cache: the local network of the live test runs the node of this release.
  nixConfig = {
    extra-substituters = [ "https://cache.iog.io" ];
    extra-trusted-public-keys = [ "hydra.iohk.io:f/Ea+s+dFdN+3Y/G+FDgSq+a5NEWhJGzdjvKNGv0/EQ=" ];
  };

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/7f4e8517083e42a1b38907598dadc02c7235b30e";
  inputs.cardano-node.url = "github:IntersectMBO/cardano-node/10.7.0";

  outputs =
    { self, nixpkgs, cardano-node }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      leanSource = pkgs.lib.cleanSourceWith {
        src = ./lean;
        filter = path: _type: builtins.baseNameOf path != ".lake";
      };
      docsSource = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./README.md
          ./mkdocs.yml
          ./docs
          ./tools/check_presentation.py
        ];
      };
      workflowsSource = ./.github/workflows;
      # The site's theme, from its published wheel.
      mkdocsTerminal = pkgs.python3Packages.buildPythonPackage {
        pname = "mkdocs-terminal";
        version = "4.8.0";
        format = "wheel";
        src = pkgs.fetchurl {
          url = "https://files.pythonhosted.org/packages/cd/21/7eb37356eeeaa87be873c806ea84794b3b81285e49a6c7c4a250c66729a6/mkdocs_terminal-4.8.0-py3-none-any.whl";
          sha256 = "86af80cc7152aa61e9058db0a84eefae56e769222e81eb5291ad87e89d3f2922";
        };
        dependencies = with pkgs.python3Packages; [
          jinja2
          markdown
          mkdocs
          pygments
          pymdown-extensions
        ];
      };
      mkdocsEnv = pkgs.python3.withPackages (ps: [
        ps.mkdocs
        ps.pymdown-extensions
        mkdocsTerminal
      ]);
      release = import ./nix/release.nix {
        inherit pkgs self leanSource;
        cardanoCli = cardano-node.packages.${system}.cardano-cli;
      };
      packages = {
        inherit (release) history-index check-mint-tools-live cardano-cli-launcher carried-cardano-cli verifiable-encryption development-setup development-keys example-proof compiled-policy example-policy cost-report lean-example lean-example-burn release;
        # The documentation site. A warning (a broken link, a missing page)
        # fails the build.
        docs = pkgs.runCommand "docs-site" { nativeBuildInputs = [ mkdocsEnv ]; } ''
          cd ${docsSource}
          mkdocs build --strict --site-dir $out
        '';
      };
      verification = import ./nix/checks.nix {
        inherit
          pkgs
          leanSource
          docsSource
          workflowsSource
          release
          ;
        cardanoNode = cardano-node.packages.${system}.cardano-node;
        cardanoCli = cardano-node.packages.${system}.cardano-cli;
        localNetworkGenesis = ./nix/local-network/genesis;
        packageNames = builtins.attrNames packages;
        devShellNames = builtins.attrNames devShells;
      };
      devShells = {
        default = pkgs.mkShell {
          packages = [
            pkgs.lean4
            pkgs.just
            pkgs.bubblewrap
            pkgs.curl
            pkgs.jq
            pkgs.xxd
            pkgs.cargo
            pkgs.rustc
            pkgs.clippy
            pkgs.rustfmt
            pkgs.aiken
            mkdocsEnv
          ];
        };
      };
    in
    {
      packages.${system} = packages;
      devShells.${system} = devShells;
      checks.${system} = verification.checks;
      apps.${system} = verification.apps;
    };
}
