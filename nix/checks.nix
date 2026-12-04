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
    # theorem's axioms are printed and belong to Lean's standard three.
    lean = {
      runtimeInputs = [
        pkgs.lean4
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
        # evaluation, an `axiom` declared in the model) fails. Lean wraps the
        # message of a theorem with a long name over several lines, so the
        # lines are joined before the lists are read.
        if tr '\n' ' ' < axioms.log | grep -o "depends on axioms: \[[^]]*\]" \
          | sed -e 's/.*\[//' -e 's/\]//' | tr ',' '\n' | tr -d ' ' \
          | grep -v -x -E "propext|Quot.sound|Classical.choice"; then
          echo "a theorem depends on an axiom outside the allowed list" >&2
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
        python3 tools/check_presentation.py --no-speech \
          --front README.md --front docs/index.md \
          --structural docs/project --structural docs/tutorial \
          README.md docs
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
in
{
  checks = builtins.mapAttrs mkCheck scripts;
  apps = builtins.mapAttrs (name: spec: {
    type = "app";
    program = pkgs.lib.getExe (mkApp name spec);
  }) scripts;
}
