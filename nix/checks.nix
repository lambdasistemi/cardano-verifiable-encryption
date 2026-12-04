# Every verification step is one application, exposed twice: as a flake
# check (a runCommand that invokes the application, so `nix build` of the
# check runs it in the sandbox) and as a flake app (so CI runs the same store
# path with `nix run` and its output stays visible).
{
  pkgs,
  leanSource,
  docsSource,
  workflowsSource,
  packageNames,
  devShellNames,
}:
let
  scriptNames = builtins.attrNames scripts;
  declared = {
    checks = scriptNames;
    apps = scriptNames;
    packages = packageNames;
    devShells = devShellNames;
  };
  scripts = {
    # Every proof elaborates, no declaration uses `sorry`, and every main
    # theorem's axioms are printed and belong to Lean's standard three. The
    # mints of the worked example are printed last.
    lean = {
      runtimeInputs = [
        pkgs.lean4
        pkgs.bash
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.gnused
      ];
      text = ''
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        if [ ! -w "''${HOME:-/nonexistent}" ]; then
          export HOME="$work"
        fi
        cp -r ${leanSource} "$work/lean"
        chmod -R u+w "$work/lean"
        cd "$work/lean"
        lake build 2>&1 | tee build.log
        if grep -q "declaration uses 'sorry'" build.log; then
          echo "a declaration uses sorry" >&2
          exit 1
        fi
        lake env lean Axioms.lean | tee axioms.log
        # Allow only Lean's standard axioms: anything else (sorry, native
        # evaluation, an `axiom` declared in the model) fails, and so does a
        # message the script cannot read, however Lean wrapped it. The
        # script first refuses a planted axiom in every wrapping shape.
        bash ${./axioms-allowed.sh} --self-test
        bash ${./axioms-allowed.sh} axioms.log Axioms.lean
        # Every mint of the worked example, as the toy instance evaluates it:
        # exactly four lines, one for each mint, and nothing else.
        lake env lean CheckpointMints.lean | tee mints.log
        mints=$(grep -c "^checkpoint identity" mints.log || true)
        lines=$(grep -c "" mints.log || true)
        if [ "$mints" -ne 4 ] || [ "$lines" -ne 4 ]; then
          echo "the worked example printed $mints mints in $lines lines, expected 4 in 4" >&2
          exit 1
        fi
      '';
    };

    # A story-first front page, diagrams on structural pages, no index labels
    # in reader-facing text.
    docs-presentation = {
      runtimeInputs = [ pkgs.python3 ];
      text = ''
        cd ${docsSource}
        python3 tools/check_presentation.py --no-speech \
          --front README.md --front docs/index.md \
          --structural docs/project --structural docs/tutorial \
          README.md docs
      '';
    };

    # The pages that show the mints of the worked example show exactly the
    # mints the Lean check printed: one row for each, every value equal (see
    # nix/worked-example.py). The script first refuses a set of broken pages.
    worked-example = {
      runtimeInputs = [ pkgs.python3 ];
      text = ''
        cd ${docsSource}
        python3 ${./worked-example.py} --self-test
        python3 ${./worked-example.py} ${checks.lean} \
          docs/project/worked-example.md docs/project/lean-model.md
      '';
    };

    # Every check, app, package and dev shell this flake declares is
    # exercised by a workflow step (see nix/census.py).
    census = {
      runtimeInputs = [ (pkgs.python3.withPackages (ps: [ ps.pyyaml ])) ];
      text = ''
        python3 ${./census.py} ${workflowsSource} ${pkgs.lib.escapeShellArg (builtins.toJSON declared)}
      '';
    };
  };

  mkApp = name: spec: pkgs.writeShellApplication ({ inherit name; } // spec);

  mkCheck =
    name: spec:
    let
      app = mkApp name spec;
    in
    pkgs.runCommand name
      {
        nativeBuildInputs = [ pkgs.glibcLocales ];
        LANG = "C.UTF-8";
        LC_ALL = "C.UTF-8";
      }
      ''
        set -euo pipefail
        ${pkgs.lib.getExe app} | tee $out
      '';

  checks = builtins.mapAttrs mkCheck scripts;
in
{
  inherit checks;
  apps = builtins.mapAttrs (name: spec: {
    type = "app";
    program = pkgs.lib.getExe (mkApp name spec);
  }) scripts;
}
