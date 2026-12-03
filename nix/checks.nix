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
}:
let
  scripts = {
    # Every proof elaborates, no declaration uses `sorry`, and every main
    # theorem's axioms are printed without `sorryAx` or native evaluation.
    lean = {
      runtimeInputs = [
        pkgs.lean4
        pkgs.coreutils
        pkgs.gnugrep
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
      '';
    };

    # A story-first front page, diagrams on structural pages, no index labels
    # in reader-facing text.
    docs-presentation = {
      runtimeInputs = [ pkgs.python3 ];
      text = ''
        cd ${docsSource}
        python3 tools/check_presentation.py --no-speech --front docs/index.md README.md docs
      '';
    };

    # Every check, app and package this flake declares is run or built by a
    # step of some workflow, so nothing declared can silently stop running.
    census = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.gnugrep
      ];
      text = ''
        cd ${workflowsSource}
        missing=0
        for name in ${pkgs.lib.concatStringsSep " " (builtins.attrNames scripts ++ packageNames)}; do
          if grep -h -E "nix (run|build)( |$).*\.#(checks\.x86_64-linux\.)?$name([[:space:]]|$)" ./*.yml >/dev/null; then
            echo "run by a workflow: $name"
          else
            echo "declared but run by no workflow: $name" >&2
            missing=1
          fi
        done
        exit "$missing"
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
in
{
  checks = builtins.mapAttrs mkCheck scripts;
  apps = builtins.mapAttrs (name: spec: {
    type = "app";
    program = pkgs.lib.getExe (mkApp name spec);
  }) scripts;
}
