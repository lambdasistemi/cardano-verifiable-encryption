{
  description = "Verifiable encryption of a hash preimage, attested by a Cardano minting policy";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/7f4e8517083e42a1b38907598dadc02c7235b30e";

  outputs =
    { self, nixpkgs }:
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
    in
    {
      packages.${system} = {
        lean = pkgs.lean4;

        # The documentation site. A warning (a broken link, a missing page)
        # fails the build.
        docs = pkgs.runCommand "docs-site" { nativeBuildInputs = [ mkdocsEnv ]; } ''
          cd ${docsSource}
          mkdocs build --strict --site-dir $out
        '';
      };

      checks.${system} = {
        # Elaborates every proof, rejects `sorry`, and requires every main
        # theorem's axioms to be printed without `sorryAx`.
        lean = pkgs.runCommand "lean-model" { nativeBuildInputs = [ pkgs.lean4 pkgs.gnugrep ]; } ''
          export HOME=$TMPDIR
          cp -r ${leanSource} lean
          chmod -R u+w lean
          cd lean
          lake build 2>&1 | tee build.log
          if grep -q "declaration uses 'sorry'" build.log; then
            echo "a declaration uses sorry" >&2
            exit 1
          fi
          lake env lean Axioms.lean | tee axioms.log
          if grep -E "sorryAx|ofReduceBool" axioms.log; then
            echo "a theorem depends on sorry or on native evaluation" >&2
            exit 1
          fi
          printed=$(grep -c -E "depends on axioms|does not depend on any axioms" axioms.log)
          expected=$(grep -c "^#print axioms" Axioms.lean)
          if [ "$printed" -ne "$expected" ]; then
            echo "printed $printed axiom lines, expected $expected" >&2
            exit 1
          fi
          cp axioms.log $out
        '';

        # Presentation gate: a story-first front page, diagrams on design pages,
        # no index labels in reader-facing text.
        docs = pkgs.runCommand "docs-presentation" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          cd ${docsSource}
          python3 tools/check_presentation.py --no-speech --front docs/index.md README.md docs | tee $out
        '';
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.lean4
          pkgs.just
          mkdocsEnv
        ];
      };
    };
}
