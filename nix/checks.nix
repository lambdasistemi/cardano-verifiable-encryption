# Every verification step is one application, exposed twice: as a flake
# check (a runCommand that invokes the application, so `nix build` of the
# check runs it in the sandbox) and as a flake app (so CI runs the same store
# path with `nix run` and its output stays visible).
{
  pkgs,
  leanSource,
  docsSource,
  workflowsSource,
  release,
  cardanoNode,
  cardanoCli,
  localNetworkGenesis,
  packageNames,
  devShellNames,
}:
let
  scriptNames = builtins.attrNames scripts;
  declared = {
    checks = scriptNames;
    apps = scriptNames ++ builtins.attrNames networkApps;
    packages = packageNames;
    devShells = devShellNames;
  };

  # The four crates (the command line, the independent reference, the circuit, the production path) with their tests,
  # the checkout-only vector generator and the vectors.
  rustCheckSource = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../rustfmt.toml
      ../src
      ../reference
      ../circuit
      ../production
      ../onchain-vectors
      ../onchain-evaluation
      ../exercises
      ../chain
      ../history
      ../koios
      ../local-network
      ../protocol-parameters
      ../setup
      ../tests
      ../examples
      ../vectors
      ../docs/project/worked-example.md
      ../docs/project/byte-format.md
    ];
  };

  # Every crate the lock names, vendored from the lock file alone: no check reaches the network.
  cargoVendor = pkgs.rustPlatform.importCargoLock { lockFile = ../Cargo.lock; };

  # The missing-constraint exercise: its directory alone, built with the versions the lock pins.
  exerciseSource = pkgs.lib.fileset.toSource {
    root = ../exercises/missing-constraint;
    fileset = ../exercises/missing-constraint;
  };
  missingConstraintProgram =
    pkgs.runCommand "missing-constraint-exercise-program"
      {
        nativeBuildInputs = [
          pkgs.cargo
          pkgs.rustc
          pkgs.gcc
        ];
      }
      ''
        work=$(mktemp -d)
        cp -r ${exerciseSource}/. "$work"
        cp ${../Cargo.lock} "$work/Cargo.lock"
        chmod -R u+w "$work"
        export CARGO_HOME="$work/.cargo"
        mkdir -p "$CARGO_HOME"
        cat > "$CARGO_HOME/config.toml" <<CONFIG
        [source.crates-io]
        replace-with = "vendored-sources"
        [source.vendored-sources]
        directory = "${cargoVendor}"
        CONFIG
        cd "$work"
        cargo build --release --offline
        install -D target/release/missing-constraint-exercise "$out/bin/missing-constraint-exercise"
      '';

  # A writable copy of the Rust sources and of the Lean sources they pin, with cargo kept
  # inside it.
  rustWorkDirectory = ''
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cp -r ${rustCheckSource}/. "$work"
    cp -r ${leanSource} "$work/lean"
    chmod -R u+w "$work"
    cd "$work"
    export CARGO_HOME="$work/.cargo"
    mkdir -p "$CARGO_HOME"
    cat > "$CARGO_HOME/config.toml" <<CONFIG
    [source.crates-io]
    replace-with = "vendored-sources"
    [source.vendored-sources]
    directory = "${cargoVendor}"
    CONFIG
  '';


  # Runs a compiled script on each case of a directory and compares its outcome with the case.
  evaluateCases = pkgs.writeShellApplication {
    name = "evaluate-cases";
    runtimeInputs = [
      pkgs.aiken
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.gnused
    ];
    text = builtins.readFile ./evaluate-cases.sh;
  };
  # Compares what the policy did in each complete transaction with what each case must do.
  evaluatePolicyCases = pkgs.writeShellApplication {
    name = "evaluate-policy-cases";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.jq
    ];
    text = builtins.readFile ./evaluate-policy-cases.sh;
  };
  # The protocol parameters of the preprod epoch whose cost models the policy is evaluated under:
  # fetched once from a public source and committed, so that no build reads the network.
  protocolParameters = ../protocol-parameters/preprod-epoch-329.json;
  # The one clean-root runner and the one comparison, shared by the release check and the
  # published check.
  cleanRoot = pkgs.writeShellApplication {
    name = "clean-root";
    runtimeInputs = [ pkgs.coreutils ];
    # An empty environment, and a root that holds only what the caller unpacked into it:
    # no store, no checkout, no build tools. Two options, given before the command, add what a
    # command that writes files needs: --scratch DIRECTORY binds a writable directory at
    # /scratch, and --random provides /dev, with the operating system's random source. Each
    # needs its empty mount point in the root, made by the caller.
    text = ''
      root=$1
      shift
      extra=()
      while [ $# -gt 0 ]; do
        case $1 in
          --scratch)
            extra+=(--bind "$2" /scratch)
            shift 2
            ;;
          --random)
            extra+=(--dev /dev)
            shift
            ;;
          *) break ;;
        esac
      done
      exec ${pkgs.coreutils}/bin/env -i ${pkgs.lib.getExe pkgs.bubblewrap} \
        --unshare-all --die-with-parent --clearenv \
        --ro-bind "$root" / "''${extra[@]}" --chdir / "$@"
    '';
  };

  compareExample = pkgs.writeShellApplication {
    name = "compare-example";
    runtimeInputs = [ pkgs.python3 ];
    text = ''
      exec python3 ${./compare-example.py} "$@"
    '';
  };

  # Checks a downloaded archive against its checksum file, unpacks it into an otherwise empty
  # root, and prints what `example` prints there; arguments after the directory follow `example`.
  runArchive = pkgs.writeShellApplication {
    name = "run-archive";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnutar
      pkgs.gzip
    ];
    text = ''
      dir=$1
      shift
      words=("$@")
      work=$(mktemp -d)
      trap 'rm -rf "$work"' EXIT
      (cd "$dir" && sha256sum -c ${release.checksumName}) >&2
      mkdir "$work/root"
      tar -xzf "$dir/${release.archiveName}" -C "$work/root"
      set -- "$work"/root/*
      if [ $# -ne 1 ]; then
        echo "the archive does not hold exactly one top-level directory" >&2
        exit 1
      fi
      top=$(basename "$1")
      ${pkgs.lib.getExe cleanRoot} "$work/root" "/$top/verifiable-encryption" example "''${words[@]}"
    '';
  };

  # The published download, checked against its checksum file first, then against the archive
  # built at the tag's revision. The release check of that revision runs that archive in the clean
  # root and compares it with Lean inside a Nix build, so the public command starts no namespace
  # on the host. The public command reads no environment and takes only a tag. The release check
  # runs a second copy of the same text, built with a local release directory and a local build
  # in place of the release host and the build at the tag, which the copy takes as arguments, and
  # runs the clean root itself, since it is already inside a build; the public command has no way
  # to be switched into that mode.
  publishedCheck =
    local:
    {
      # Only the tools named here are on the path, so a missing one fails the release check.
      inheritPath = false;
      runtimeInputs = [
        pkgs.coreutils
        pkgs.curl
        pkgs.diffutils
      ]
      ++ pkgs.lib.optional (!local) pkgs.nix;
      text = ''
        ${
          if local then
            ''
              if [ $# -ne 3 ]; then
                echo "usage: check-published-local TAG RELEASES-DIRECTORY BUILT-DIRECTORY" >&2
                exit 2
              fi
              base=file://$2
            ''
          else
            ''
              if [ $# -ne 1 ] || ! [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+-pre\.[0-9]+$ ]]; then
                echo "usage: check-published vMAJOR.MINOR.PATCH-pre.N" >&2
                exit 2
              fi
              repository=lambdasistemi/cardano-verifiable-encryption
              base=https://github.com/$repository/releases/download
            ''
        }
        tag=$1
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        mkdir "$work/published"
        for file in ${release.archiveName} ${release.checksumName}; do
          url=$base/$tag/$file
          if ! curl --fail --silent --show-error --location --output "$work/published/$file" "$url"; then
            echo "could not download $url" >&2
            exit 1
          fi
        done
        (cd "$work/published" && sha256sum -c ${release.checksumName}) >&2 \
          || { echo "the published archive does not match its checksum file" >&2; exit 1; }
        listed=$(cat "$work/published/${release.checksumName}")
        digest=$(cd "$work/published" && sha256sum ${release.archiveName})
        if [ "$listed" != "$digest" ]; then
          echo "the checksum file does not name exactly ${release.archiveName} with its digest" >&2
          exit 1
        fi
        ${
          if local then
            ''
              built=$3
            ''
          else
            ''
              built=$(nix build --no-link --print-out-paths "github:$repository/$tag#release")
            ''
        }
        status=0
        cmp --silent "$built/${release.archiveName}" "$work/published/${release.archiveName}" || status=$?
        case $status in
          0) ;;
          1)
            echo "the published archive differs from the archive built at $tag" >&2
            exit 1
            ;;
          *)
            echo "could not compare the published archive with the archive built at $tag" >&2
            exit 1
            ;;
        esac
        ${
          if local then
            ''
              ${pkgs.lib.getExe runArchive} "$work/published" > "$work/output"
              ${pkgs.lib.getExe compareExample} ${release.lean-example} "$work/output"
            ''
          else
            ''
              nix build --no-link "github:$repository/$tag#checks.x86_64-linux.check-release" \
                || { echo "the release check of $tag did not pass" >&2; exit 1; }
            ''
        }
        echo "the download of $tag matches its checksum and the archive built at its revision, which runs in a clean root and equals Lean"
      '';
    };

  # The public command, and what the release check knows of it: the clean-root runner starts
  # namespaces, so the public command must not hold it.
  publicApp = mkApp "check-published" networkApps.check-published;
  publicClosure = pkgs.closureInfo { rootPaths = [ publicApp ]; };
  cleanRootClosure = pkgs.closureInfo { rootPaths = [ cleanRoot ]; };

  # The scripts of the walkthrough runner and the run record, as a directory of their own.
  runTools = pkgs.runCommand "run-tools" { } ''
    mkdir -p $out/nix $out/docs
    install -m 0755 -T ${./walkthrough.py} $out/nix/walkthrough.py
    install -m 0755 -T ${./run-record.py} $out/nix/run-record.py
    install -m 0755 -T ${./koios-recorder.py} $out/nix/koios-recorder.py
    install -m 0644 -T ${./koios-endpoints.txt} $out/nix/koios-endpoints.txt
    install -m 0755 -T ${./run-test-network-release.sh} $out/nix/run-test-network-release.sh
    install -m 0644 -T ${../docs/walkthrough.md} $out/docs/walkthrough.md
  '';

  # Apps that need the network: not flake checks.
  networkApps = {
    check-published = publishedCheck false;
    # A local network of one node whose blocks the test asks for one at a time, the history index
    # following it from genesis, a roll-backward of the node and a stopped index. It starts a node, so
    # it is an application run by a hosted job and not a flake check. Each run works in a directory of
    # its own, and the processes that name it are stopped when the run ends; any that are still
    # running when the test itself has finished fail the run. The first invocation starts a second
    # invocation of this same program at the same time and requires the two to have used different
    # directories and different nodes while both ran, so a root shared between runs fails the job.
    check-mint-tools = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.gnused
        pkgs.procps
        pkgs.gnutar
        pkgs.gzip
      ];
      text = ''
        work=$(mktemp -d /tmp/vemt.XXXXXX)
        own_log=$(mktemp /tmp/vemt-own.XXXXXX)
        peer=""
        peer_log=""
        trap 'pkill -f -- "$work" || true; [ -z "$peer" ] || kill "$peer" 2>/dev/null || true; rm -rf "$work" "$own_log" "$peer_log"' EXIT INT TERM
        if [ -z "''${CHECK_MINT_TOOLS_SECOND:-}" ]; then
          peer_log=$(mktemp /tmp/vemt-second.XXXXXX)
          CHECK_MINT_TOOLS_SECOND=1 "$0" >"$peer_log" 2>&1 &
          peer=$!
        fi
        {
          echo "check-mint-tools: working in $work"
          echo "check-mint-tools: started $(date +%s%N)"
        } >"$own_log"
        mkdir "$work/archive"
        tar -xzf ${release.release}/${release.archiveName} -C "$work/archive" --strip-components=1
        status=0
        ${pkgs.lib.getExe' release.check-mint-tools-live "check-mint-tools-live"} \
          --node ${pkgs.lib.getExe' cardanoNode "cardano-node"} \
          --index ${pkgs.lib.getExe' release.history-index "history-index"} \
          --archive "$work/archive" \
          --genesis ${localNetworkGenesis} \
          --directory "$work" >>"$own_log" 2>&1 || status=$?
        echo "check-mint-tools: ended $(date +%s%N)" >>"$own_log"
        cat "$own_log"
        left=$(pgrep -f -- "$work" || true)
        if [ -n "$left" ]; then
          echo "processes of the test are still running after it ended: $left" >&2
          status=1
        fi
        if [ -n "$peer" ]; then
          peer_status=0
          wait "$peer" || peer_status=$?
          echo "--- the second invocation, started by the first through this same program"
          cat "$peer_log"
          read_value() { sed -n "s/^check-mint-tools: $1 //p" "$2" | head -n 1; }
          read_nodes() { sed -n 's/.*, nodes \([0-9]*\) and \([0-9]*\);.*/\1 \2/p' "$1" | head -n 1; }
          own_dir=$(read_value "working in" "$own_log")
          peer_dir=$(read_value "working in" "$peer_log")
          own_start=$(read_value started "$own_log")
          own_end=$(read_value ended "$own_log")
          peer_start=$(read_value started "$peer_log")
          peer_end=$(read_value ended "$peer_log")
          nodes="$(read_nodes "$own_log") $(read_nodes "$peer_log")"
          distinct_nodes=$(echo "$nodes" | tr " " "\n" | sort -u | wc -l)
          if [ "$peer_status" -ne 0 ]; then
            echo "the second invocation failed with status $peer_status" >&2
            status=1
          elif [ -z "$own_dir" ] || [ -z "$peer_dir" ] || [ "$own_dir" = "$peer_dir" ]; then
            echo "the two invocations did not work in different directories: $own_dir and $peer_dir" >&2
            status=1
          elif [ "$distinct_nodes" -ne 4 ]; then
            echo "the two invocations did not run four different nodes: $nodes" >&2
            status=1
          elif [ "$own_start" -ge "$peer_end" ] || [ "$peer_start" -ge "$own_end" ]; then
            echo "the two invocations did not run at the same time" >&2
            status=1
          else
            echo "two invocations at once: directories $own_dir and $peer_dir, nodes $nodes, overlapping in time"
          fi
        fi
        exit "$status"
      '';
    };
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

    # The exercise where a missing constraint lets a false proof verify: the program makes three
    # runs, each must have its stated outcome, and the tutorial must show the program's own output
    # and name the line whose absence makes the forgery. The check first shows that each of those
    # comparisons can fail, on a mutated copy of what it compares.
    missing-constraint-exercise = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gawk
        pkgs.gnugrep
        pkgs.gnused
      ];
      text = ''
        program=${missingConstraintProgram}/bin/missing-constraint-exercise
        page=${docsSource}/docs/tutorial/zero-knowledge.md
        source=${exerciseSource}/src/main.rs
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT

        status=0
        "$program" > "$work/report" || status=$?
        cat "$work/report"

        # One run of a report, and one labelled line of it.
        block() { awk -v n="$2" '$0 ~ "^run " n ":" { inside = 1; next } /^run [0-9]+:/ { inside = 0 } inside' "$1"; }
        field() { block "$1" "$2" | sed -n "s/^  $3: //p"; }

        # Every expectation of a report: one line for each that fails, naming the run.
        outcomes_fail() {
          report=$1
          expect() {
            got=$(field "$report" "$1" "$2")
            if [ "$got" != "$3" ]; then echo "run $1: $2 is '$got', expected '$3'"; fi
          }
          # Exactly three runs, in order, each with a public input.
          headers=$(grep -E '^run [0-9]+:' "$report" | cut -d: -f1 | tr '\n' ',')
          if [ "$headers" != "run 1,run 2,run 3," ]; then
            echo "the runs of the report are '$headers', expected run 1,run 2,run 3,"
          fi
          for run in 1 2 3; do
            if ! field "$report" "$run" "public input y" | grep -qE '^[0-9]+$'; then
              echo "run $run: no public input"
            fi
          done
          expect 1 circuit complete
          expect 1 proof produced
          expect 1 verification passed
          expect 2 circuit complete
          expect 2 "square root of y" none
          expect 2 "legendre symbol of y" -1
          expect 2 proof produced
          expect 2 verification failed
          expect 3 circuit weakened
          expect 3 "square root of y" none
          expect 3 "legendre symbol of y" -1
          expect 3 proof produced
          expect 3 verification passed
          if [ "$(field "$report" 2 "public input y")" != "$(field "$report" 3 "public input y")" ]; then
            echo "run 3: the public input is not the one of run 2"
          fi
        }

        # The report the page shows: the first text block under the section of the exercise.
        page_report() {
          awk '
            /^### Watch a missing constraint admit a forgery$/ { inside = 1; next }
            inside && /^#+ / { inside = 0 }
            inside && /^```text$/ && !done { shown = 1; next }
            shown && /^```$/ { shown = 0; done = 1 }
            shown
          ' "$1"
        }
        page_differs() { [ -n "$(page_report "$1")" ] || return 0; ! diff <(page_report "$1") "$2" > /dev/null; }

        # The line of the source the page names, and whether it is not the multiplication constraint
        # of the complete circuit: the only constraint of the file, between the two circuits.
        # Every reference of the page to the source file names a line, one number per reference.
        named_lines() {
          grep -oE 'exercises/missing-constraint/src/main\.rs[^0-9]*line [0-9]+' "$1" | sed 's/.* //' || true
        }
        named_line() { named_lines "$1" | head -n 1; }
        line_is_wrong() {
          local n mentions
          # The page carries at least one reference, and no mention of the file without a line.
          mentions=$(grep -oE 'exercises/missing-constraint/src/main\.rs' "$1" | wc -l)
          [ "$mentions" -ge 1 ] && [ "$mentions" -eq "$(named_lines "$1" | wc -l)" ] || return 0
          # Every reference holds the constraint, not the first only.
          while read -r n; do
            if line_n_is_wrong "$n" "$2"; then return 0; fi
          done < <(named_lines "$1")
          return 1
        }
        line_n_is_wrong() {
          local n complete weakened
          n=$1
          # The statement itself, as code: a comment or a string that quotes it does not count.
          sed -n "''${n}p" "$2" | grep -qE '^[[:space:]]*cs\.enforce_constraint\(lc!\(\) \+ x, lc!\(\) \+ x, lc!\(\) \+ y\)\?;[[:space:]]*$' || return 0
          # It is the only such statement of the file, and the file has no block comment to hide one in.
          [ "$(grep -c 'enforce_constraint' "$2")" -eq 1 ] || return 0
          ! grep -qF '/*' "$2" || return 0
          complete=$(grep -n 'for CompleteCircuit' "$2" | head -n 1 | cut -d: -f1)
          weakened=$(grep -n 'for WeakenedCircuit' "$2" | head -n 1 | cut -d: -f1)
          [ -n "$complete" ] && [ -n "$weakened" ] || return 0
          [ "$complete" -lt "$n" ] && [ "$n" -lt "$weakened" ] || return 0
          return 1
        }

        failed=0
        if [ "$status" -ne 0 ]; then
          echo "the program exited with status $status" >&2
          failed=1
        fi
        found=$(outcomes_fail "$work/report")
        if [ -n "$found" ]; then
          echo "$found" >&2
          failed=1
        fi
        if page_differs "$page" "$work/report"; then
          echo "the tutorial does not show the program's output" >&2
          failed=1
        fi
        if line_is_wrong "$page" "$source"; then
          echo "the line the tutorial names does not hold the multiplication constraint of the complete circuit" >&2
          failed=1
        fi

        # Each comparison can fail. A forged copy first shows that it differs from the original, then
        # that the comparison refuses it.
        refuses_report() {
          if cmp -s "$work/report" "$2"; then
            echo "control: $1: the forged report equals the report" >&2
            failed=1
          elif [ -z "$(outcomes_fail "$2")" ]; then
            echo "control: $1 is accepted" >&2
            failed=1
          fi
        }
        refuses_pair() {
          if cmp -s "$page" "$2" && cmp -s "$source" "$3"; then
            echo "control: $1: the forged pair equals the pair" >&2
            failed=1
          elif ! line_is_wrong "$2" "$3"; then
            echo "control: $1 is accepted" >&2
            failed=1
          fi
        }
        # A third run that does not verify is reported as run 3.
        awk '/^run 3:/ { inside = 1 } inside && /^  verification: passed$/ { print "  verification: failed"; inside = 0; next } { print }' \
          "$work/report" > "$work/forged-report"
        refuses_report "a third run that does not verify" "$work/forged-report"
        if ! outcomes_fail "$work/forged-report" | grep -q '^run 3: verification'; then
          echo "control: a third run that does not verify is not reported as run 3" >&2
          failed=1
        fi
        grep -v '^  public input y: ' "$work/report" > "$work/forged-no-inputs"
        refuses_report "a report without the public inputs" "$work/forged-no-inputs"
        { cat "$work/report"; printf 'run 4: extra\n  public input y: 1\n'; } > "$work/forged-extra"
        refuses_report "a report with a fourth run" "$work/forged-extra"
        { cat "$work/report"; awk '/^run 1:/ { inside = 1 } /^run 2:/ { inside = 0 } inside' "$work/report"; } > "$work/forged-repeat"
        refuses_report "a report that repeats run 1" "$work/forged-repeat"
        sed -e 's/^run 2:/run 3:/;t' -e 's/^run 3:/run 2:/' "$work/report" > "$work/forged-order"
        refuses_report "a report whose runs are out of order" "$work/forged-order"

        awk '$0 == "  verification: passed" && !changed { print "  verification: failed"; changed = 1; next } { print }' \
          "$page" > "$work/forged-page"
        if cmp -s "$page" "$work/forged-page" || ! page_differs "$work/forged-page" "$work/report"; then
          echo "control: a page showing another output is accepted" >&2
          failed=1
        fi

        named=$(named_line "$page")
        sed 's/\(main\.rs[^0-9]*line \)[0-9][0-9]*/\1'"$((named + 1))"'/' "$page" > "$work/forged-line"
        refuses_pair "a page naming another line" "$work/forged-line" "$source"
        # The visible reference drifts while an earlier one stays correct; and a mention of the file without a line.
        { printf '<!-- exercises/missing-constraint/src/main.rs, line %s -->\n' "$named"; cat "$work/forged-line"; } > "$work/forged-drift"
        refuses_pair "a page whose visible reference drifts while an earlier one is correct" "$work/forged-drift" "$source"
        { cat "$page"; printf 'See exercises/missing-constraint/src/main.rs for the program.\n'; } > "$work/forged-mention"
        refuses_pair "a page that mentions the source without a line" "$work/forged-mention" "$source"
        sed "''${named}d" "$source" > "$work/forged-source"
        refuses_pair "a source without the constraint" "$page" "$work/forged-source"
        sed "''${named}s|^ *|&// |" "$source" > "$work/forged-comment"
        refuses_pair "a source where the constraint is a comment" "$page" "$work/forged-comment"
        { cat "$source"; sed -n "''${named}p" "$source"; } > "$work/forged-weakened"
        refuses_pair "a source whose weakened circuit has the constraint" "$page" "$work/forged-weakened"

        exit "$failed"
      '';
    };

    rust-test = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
      ];
      text = ''
        ${rustWorkDirectory}
        export VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS=${release.development-keys}
        export VERIFIABLE_ENCRYPTION_COMPILED_POLICY=${release.compiled-policy}
        cargo test --locked --offline --workspace
      '';
    };

    # The reference arithmetic against the answers published by others, before the committed
    # corpus is regenerated and compared with it byte for byte.
    check-vectors = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
        pkgs.coreutils
      ];
      text = ''
        ${rustWorkDirectory}
        cargo run --locked --offline --release --example vectors -- check
      '';
    };

    # The production encryption path against the shared vectors, through the test entry point, an
    # example that is built from the checkout and never packaged: the packed fields, the hash, the
    # points, the pads, the body, the ciphertext, the public inputs, a proof that verifies under the
    # development verification key and the bytes recovered by the production decrypt. Then the
    # program of the archive is searched for the words that only the entry point carries; the entry
    # point itself is searched first, so that the search is shown able to find them.
    check-encryption = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
        pkgs.coreutils
        pkgs.findutils
        pkgs.gnugrep
        pkgs.gnutar
        pkgs.gzip
      ];
      text = ''
        ${rustWorkDirectory}
        archive=$(mktemp -d)
        mkdir "$archive/keys"
        install -m 0644 ${release.development-keys}/keys/proving-key.bin "$archive/keys/"
        install -m 0644 ${release.development-keys}/keys/verification-key.bin "$archive/keys/"
        install -m 0644 ${../setup/manifest.txt} "$archive/manifest.txt"
        cargo build --locked --offline --release --example check-encryption
        entry=target/release/examples/check-encryption
        marker=$($entry 2>/dev/null | head -n 1 || true)
        if [ -z "$marker" ]; then
          echo "the test entry point printed no identifying words" >&2
          exit 1
        fi
        grep -qF -- "$marker" "$entry"
        # The files under a directory that carry the words. grep exits 1 when there is none and 2 when
        # it could not read something: only the first is absence.
        carriers() {
          status=0
          grep -rlF -- "$marker" "$1" || status=$?
          [ "$status" -le 1 ] || { echo "the search of $1 failed" >&2; return 1; }
        }
        mkdir "$work/shipped"
        tar -xzf ${release.release}/verifiable-encryption-x86_64-linux.tar.gz -C "$work/shipped"
        [ "$(find "$work/shipped" -type f | wc -l)" -ge 10 ] || { echo "the archive holds too few files to be the archive" >&2; exit 1; }
        found=$(carriers "$work/shipped")
        if [ -n "$found" ]; then
          echo "the archive carries the test entry point in: $found" >&2
          exit 1
        fi
        # Control: the entry point installed beside the program of a copy of the archive is found,
        # and the search names it.
        cp -r "$work/shipped" "$work/control"
        top=$(find "$work/control" -mindepth 1 -maxdepth 1 -type d)
        install -m 0755 "$entry" "$top/check-encryption"
        found=$(carriers "$work/control")
        case "$found" in
          */check-encryption) ;;
          *) echo "the search did not find the entry point installed in the archive: $found" >&2; exit 1 ;;
        esac
        "$entry" "$archive"
      '';
    };

    rust-clippy = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.clippy
        pkgs.gcc
      ];
      text = ''
        ${rustWorkDirectory}
        cargo clippy --locked --offline --workspace --all-targets -- -D warnings
      '';
    };

    # Each of the three crates that must not meet the reference builds from a copy that holds nothing
    # but its own directory (the production path also holds the circuit it builds on): a `#[path]`
    # module or an `include!` that reaches into another crate, or into the workspace, has no file to
    # find and the build fails. The test of the resolved dependency graph covers the manifests; this
    # covers the files.
    rust-isolation = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
      ];
      text = ''
        ${rustWorkDirectory}
        # The crate and the crates it builds on, each as a copy of its own directory, and the build of the
        # crate alone: its library, or with no flag its library and its programs.
        isolate() {
          crate=$1
          shift
          alone=$(mktemp -d)
          for each in "$crate" "$@"; do
            mkdir -p "$alone/$each"
            cp -r "$work/$each"/. "$alone/$each"
          done
          (cd "$alone/$crate" && cargo build --offline $flags)
          rm -rf "$alone"
        }
        flags=--lib
        isolate reference
        isolate circuit
        isolate production circuit
        flags=
        isolate chain circuit onchain-vectors onchain-evaluation
        isolate history
        isolate koios chain history circuit onchain-vectors onchain-evaluation
        isolate local-network history onchain-vectors onchain-evaluation circuit
        isolate exercises/missing-constraint
      '';
    };

    # The development setup, rebuilt from its committed settings and checked against the committed
    # manifest and transcripts; then the released verifier on the committed vectors. The keys are
    # the output of the development-keys package: phase 1 from the public seed, phase 2 for the
    # released constraint system, reading the phase 1 file the first phase wrote.
    check-circuit = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.gnused
        (pkgs.python3.withPackages (ps: [ ps.pyyaml ]))
      ];
      text = ''
        ${rustWorkDirectory}
        setup=${release.development-setup}/bin/development-setup
        shipped=${release.development-keys}
        keys=$work/rebuilt

        echo "== the released constraint system"
        "$setup" constraints

        echo "== phase 1 and phase 2 run here, from the committed settings and manifest"
        mkdir "$keys"
        "$setup" phase1 setup/settings.txt "$keys"
        "$setup" phase2 setup/settings.txt setup/manifest.txt "$keys/phase1.bin" "$keys"

        echo "== the phase 1 file, the constraint system and both keys equal the manifest"
        "$setup" check setup/manifest.txt "$keys/phase1.bin" "$keys"

        echo "== the transcripts equal the committed transcripts"
        diff setup/transcript-phase1.txt "$keys/transcript-phase1.txt"
        diff setup/transcript-phase2.txt "$keys/transcript-phase2.txt"

        echo "== the keys shipped in the archive are the rebuilt keys, byte for byte"
        cmp "$shipped/phase1.bin" "$keys/phase1.bin"
        cmp "$shipped/keys/proving-key.bin" "$keys/keys/proving-key.bin"
        cmp "$shipped/keys/verification-key.bin" "$keys/keys/verification-key.bin"

        echo "== phase 2 refuses a phase 1 file whose checksum differs from the manifest"
        cp "$keys/phase1.bin" changed-phase1.bin
        chmod u+w changed-phase1.bin
        printf '\377' | dd of=changed-phase1.bin bs=1 seek=100 conv=notrunc status=none
        if "$setup" phase2 setup/settings.txt setup/manifest.txt changed-phase1.bin refused-output \
          2> refusal.txt; then
          echo "phase 2 accepted a changed phase 1 file" >&2
          exit 1
        fi
        cat refusal.txt
        grep -q "refused: the phase 1 file has checksum" refusal.txt
        test ! -e refused-output

        echo "== the check refuses a manifest that names another key checksum"
        sed 's/^verification-key \(.*\) [0-9a-f]\{64\}$/verification-key \1 0000000000000000000000000000000000000000000000000000000000000000/' \
          setup/manifest.txt > wrong-manifest.txt
        if "$setup" check wrong-manifest.txt "$keys/phase1.bin" "$keys" 2> mismatch.txt; then
          echo "the check accepted a manifest with another checksum" >&2
          exit 1
        fi
        cat mismatch.txt
        grep -q "verification key: found" mismatch.txt

        echo "== every command of the setup that loads the keys says the notice"
        "$setup" check setup/manifest.txt "$keys/phase1.bin" "$keys" > check-output.txt
        grep -qxF 'notice: ${release.notice}' check-output.txt

        echo "== packaging the archive without the notice in its instructions fails"
        failure=${release.packaging-without-notice-fails}
        cat "$failure"/testBuildFailure.log
        grep -qF "does not carry the development keys notice" "$failure"/testBuildFailure.log

        echo "== the notes the publish step passes to the release carry the notice; the same notes without it are refused"
        notes_of() { python3 ${./prerelease-notes.py} "$1"; }
        require_notice=${pkgs.lib.getExe release.requireNotice}
        notes_of ${workflowsSource}/prerelease.yml > notes.txt
        cat notes.txt
        "$require_notice" notes.txt
        notice='${release.notice}'
        # A copy whose notes lose the notice but whose file still mentions it in a comment: a search of
        # the whole file stays green, the notes are refused.
        sed "s/$notice/(removed)/" ${workflowsSource}/prerelease.yml > prerelease-without-notice.yml
        if cmp -s prerelease-without-notice.yml ${workflowsSource}/prerelease.yml; then
          echo "the notice was not removed from the copy" >&2
          exit 1
        fi
        echo "# $notice" >> prerelease-without-notice.yml
        grep -qF "$notice" prerelease-without-notice.yml
        "$require_notice" prerelease-without-notice.yml
        notes_of prerelease-without-notice.yml > notes-without-notice.txt
        if "$require_notice" notes-without-notice.txt 2> notes-refusal.txt; then
          echo "notes without the notice were accepted" >&2
          exit 1
        fi
        cat notes-refusal.txt
        grep -q "does not carry the development keys notice" notes-refusal.txt

        echo "== the setup refuses a manifest that carries another notice, rather than printing it"
        sed 's/^notice .*$/notice development keys, any network, nobody could forge anything/' \
          setup/manifest.txt > other-notice-manifest.txt
        if cmp -s other-notice-manifest.txt setup/manifest.txt; then
          echo "the notice was not changed in the copy" >&2
          exit 1
        fi
        if "$setup" check other-notice-manifest.txt "$keys/phase1.bin" "$keys" \
          > other-notice-output.txt 2> other-notice-refusal.txt; then
          echo "the check accepted a manifest with another notice" >&2
          exit 1
        fi
        cat other-notice-refusal.txt
        grep -q 'refused: the notice of other-notice-manifest.txt is "development keys, any network' \
          other-notice-refusal.txt
        if grep -q "any network" other-notice-output.txt; then
          echo "the check printed the notice of the manifest" >&2
          exit 1
        fi

        echo "== the honest proof verifies and the released verifier refuses each row's false public inputs"
        DEVELOPMENT_KEYS_DIR="$keys" cargo test --release --locked --offline \
          -p verifiable-encryption-setup --test released_keys -- --ignored --nocapture 2>&1 | tee proofs.txt
        grep -q "test result: ok. 6 passed; 0 failed" proofs.txt
      '';
    };

    # The constraint count the documentation states is the one the released circuit has: counted
    # here by the program that builds the system, then read where a reader sees it, in the cell of
    # the table row that states it. A page whose table states another number is refused, even when
    # the right number stands in a comment of the same page.
    check-measurements = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.gnused
      ];
      text = ''
        counted=$(${release.development-setup}/bin/development-setup constraints)
        echo "$counted"
        count=$(echo "$counted" | sed -n 's/^constraints \([0-9]*\) .*/\1/p')
        [ -n "$count" ] || { echo "no constraint count" >&2; exit 1; }
        grouped() { printf '%s' "$1" | sed -e :a -e 's/\([0-9]\)\([0-9]\{3\}\)\($\|,\)/\1,\2\3/;ta'; }
        refuse() { echo "$*" >&2; exit 1; }

        # The cell of the circuit page's table that states the count: exactly one such row.
        circuit_cell() {
          rows=$(grep -E '^\| Constraints of the released system \|' "$1" || true)
          [ "$(printf '%s\n' "$rows" | grep -c .)" = 1 ] || refuse "$1: not exactly one table row for the constraints"
          printf '%s' "$rows" | sed 's/^| Constraints of the released system | *\(.*[^ ]\) *|$/\1/'
        }
        # The state cell of the circuit row of the part table: it must say "built: N constraints".
        front_cell() {
          rows=$(grep -E '^\| Circuit \(Rust with arkworks' "$1" || true)
          [ "$(printf '%s\n' "$rows" | grep -c .)" = 1 ] || refuse "$1: not exactly one table row for the circuit"
          printf '%s' "$rows" | sed -n 's/.*built: \([0-9,]*\) constraints.*/\1/p'
        }

        cd ${docsSource}
        [ "$(circuit_cell docs/project/circuit.md)" = "$(grouped "$count")" ] \
          || refuse "docs/project/circuit.md: the table states $(circuit_cell docs/project/circuit.md), the released circuit has $(grouped "$count")"
        for page in README.md docs/index.md; do
          [ "$(front_cell "$page")" = "$(grouped "$count")" ] \
            || refuse "$page: the table states '$(front_cell "$page")', the released circuit has $(grouped "$count")"
        done

        # The controls: a page whose table is stale while a comment holds the right row is refused,
        # although a search of the whole page for the row finds it.
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        stale=$(grouped $((count - 1)))
        right_row="| Constraints of the released system | $(grouped "$count") |"
        sed "s/^| Constraints of the released system | .* |$/| Constraints of the released system | $stale |/" docs/project/circuit.md > "$work/stale.md"
        printf '<!-- %s -->\n' "$right_row" >> "$work/stale.md"
        grep -qF "$right_row" "$work/stale.md" || refuse "the control page does not hold the right row"
        [ "$(circuit_cell "$work/stale.md")" = "$stale" ] || refuse "the control page does not show the stale number"
        [ "$(circuit_cell "$work/stale.md")" != "$(grouped "$count")" ] || refuse "the control was not refused"
        echo "the tables state $(grouped "$count") constraints, the count of the released circuit; a stale table is refused even beside a comment that holds the right row"

        # The report is refused when a figure is above its limit: the same build under parameters whose
        # transaction size limit is one thousand bytes does not build, and says which limit.
        failure=${release.cost-report-above-a-limit-fails}
        cat "$failure"/testBuildFailure.log
        grep -qF "maximum transaction size" "$failure"/testBuildFailure.log \
          || refuse "the report built under a limit of 1000 bytes did not fail for the limit"
        [ ! -e "$failure/cost-report.txt" ] || refuse "a report was made above a limit"

        # What the pages say the publication and the mint cost is what the cost report measured. The
        # report is made by the build from the packaged policy, never typed in: every figure a page
        # states is read from the cell of a table row (or, in the status tables of the front pages,
        # from the cell of the row that states it) and compared with the line of the report.
        report=${release.cost-report}/cost-report.txt
        figure() { sed -n "s/^$1: //p" "$report"; }
        epoch=$(figure protocol-parameters)
        [ -n "$epoch" ] || refuse "the cost report names no protocol parameters"
        # Everything the report must say: the provenance, each script, each figure of the publication and of
        # the mint (the units of the publication are zero, and the report says so) and every limit.
        inventory() {
          for key in protocol-parameters protocol-parameters-file-sha256 plutus-v3-cost-model \
            verification-key-sha256 source-revision reproduce test-key test-key-public-key \
            applied-policy-id applied-policy-size-bytes always-refusing-script-hash \
            always-refusing-script-size-bytes always-refusing-address refused-spend \
            reference-script-deposit-lovelace publication-transaction-size-bytes \
            publication-transaction-fee-lovelace publication-cpu-steps publication-memory-units \
            mint-transaction-size-bytes mint-cpu-steps mint-memory-units mint-transaction-fee-lovelace \
            mint-reference-script-fee-lovelace mint-collateral-lovelace transaction-size-limit-bytes \
            transaction-cpu-steps-limit transaction-memory-limit block-cpu-steps-limit \
            block-memory-limit value-size-limit-bytes reference-script-size-limit-bytes \
            collateral-inputs-limit collateral-percent; do
            [ "$(grep -c "^$key: " "$1" || true)" = 1 ] || refuse "the cost report does not hold exactly one line for $key"
          done
        }
        inventory "$report"
        label_of() {
          case $1 in
            applied-policy-size-bytes) echo "Serialized size of the applied policy" ;;
            always-refusing-script-size-bytes) echo "Serialized size of the always-refusing script" ;;
            reference-script-deposit-lovelace) echo "Deposit of the reference script output" ;;
            publication-transaction-size-bytes) echo "Size of the publication transaction" ;;
            publication-transaction-fee-lovelace) echo "Fee of the publication transaction" ;;
            mint-transaction-size-bytes) echo "Size of a mint that references the script" ;;
            publication-cpu-steps) echo "CPU steps of the publication transaction" ;;
            publication-memory-units) echo "Memory of the publication transaction" ;;
            mint-cpu-steps) echo "CPU steps of a mint" ;;
            mint-memory-units) echo "Memory of a mint" ;;
            mint-transaction-fee-lovelace) echo "Fee of a mint" ;;
            mint-reference-script-fee-lovelace) echo "Reference script part of the fee of a mint" ;;
            mint-collateral-lovelace) echo "Collateral of a mint" ;;
            *) refuse "no label for the figure $1" ;;
          esac
        }
        unit_of() {
          case $1 in
            *-size-bytes) echo bytes ;;
            *-lovelace) echo lovelace ;;
            *-cpu-steps) echo "CPU steps" ;;
            *-memory-units) echo "memory units" ;;
            *) refuse "no unit for the figure $1" ;;
          esac
        }
        # The page states each of these figures in one table row, with the value and the unit the
        # report gives, and says which protocol parameters the figures were measured under.
        check_figures() {
          page=$1
          shift
          for key in "$@"; do
            label=$(label_of "$key")
            value=$(figure "$key")
            [ -n "$value" ] || refuse "the cost report has no figure $key"
            rows=$(grep -F "| $label |" "$page" | grep -c "^| $label |" || true)
            [ "$rows" = 1 ] || refuse "$page: not exactly one table row for '$label'"
            cell=$(sed -n "s/^| $label | *\(.*[^ ]\) *|\$/\1/p" "$page")
            want="$(grouped "$value") $(unit_of "$key")"
            [ "$cell" = "$want" ] || refuse "$page: the table states '$cell' for '$label', the cost report has '$want'"
          done
          grep -qF "$epoch" "$page" || refuse "$page: does not name the protocol parameters '$epoch' the figures were measured under"
          grep -qF "local evaluation" "$page" || refuse "$page: does not say that the figures were measured by local evaluation"
        }
        # The status tables of the front pages: the cost of the proof check is one cell, and the cell is
        # exactly the sentence the report gives, with the figures written as whole numbers with commas.
        # Nothing is searched for inside the cell: a sign, a prefix or suffix, a comment or another
        # sentence around the right figures is another cell, and is refused.
        front_cell_text() {
          echo "measured by local evaluation under the protocol parameters of $epoch: $(grouped "$(figure mint-cpu-steps)") CPU steps and $(grouped "$(figure mint-memory-units)") memory units for a mint, not submitted to a network ([figures]($1#what-publishing-and-minting-cost))"
        }
        check_front_cost() {
          rows=$(grep -c '^| On-chain cost of the proof check |' "$1" || true)
          [ "$rows" = 1 ] || refuse "$1: not exactly one table row for the on-chain cost of the proof check"
          cell=$(sed -n 's/^| On-chain cost of the proof check | *\(.*[^ ]\) *|$/\1/p' "$1")
          want=$(front_cell_text "$2")
          [ "$cell" = "$want" ] || refuse "$1: the cell for the on-chain cost is '$cell', the cost report gives '$want'"
        }
        check_figures docs/project/construction.md applied-policy-size-bytes always-refusing-script-size-bytes \
          reference-script-deposit-lovelace publication-transaction-size-bytes publication-transaction-fee-lovelace publication-cpu-steps publication-memory-units \
          mint-transaction-size-bytes mint-cpu-steps mint-memory-units mint-transaction-fee-lovelace \
          mint-reference-script-fee-lovelace mint-collateral-lovelace
        check_figures docs/project/premises.md mint-cpu-steps mint-memory-units mint-transaction-fee-lovelace
        check_figures docs/project/roadmap.md applied-policy-size-bytes reference-script-deposit-lovelace \
          mint-cpu-steps mint-memory-units mint-transaction-fee-lovelace
        check_figures docs/tutorial/cardano.md applied-policy-size-bytes reference-script-deposit-lovelace \
          mint-transaction-size-bytes mint-cpu-steps mint-memory-units mint-transaction-fee-lovelace
        check_figures docs/tutorial/zero-knowledge.md applied-policy-size-bytes mint-cpu-steps mint-memory-units
        check_front_cost README.md docs/project/construction.md
        check_front_cost docs/index.md project/construction.md

        # The controls. A page whose figure is one lovelace, one byte or one step off is refused for that
        # figure, a page without its row is refused, and a report that lacks a figure is refused.
        steps=$(figure mint-cpu-steps)
        sed "s/^| CPU steps of a mint | .* |\$/| CPU steps of a mint | $(grouped $((steps + 1))) CPU steps |/" docs/project/construction.md > "$work/stale-figure.md"
        if cmp -s docs/project/construction.md "$work/stale-figure.md"; then refuse "the stale figure did not change the page"; fi
        if message=$(check_figures "$work/stale-figure.md" mint-cpu-steps 2>&1); then refuse "a page with a changed figure was accepted"; fi
        case $message in
          *"the table states '$(grouped $((steps + 1))) CPU steps' for 'CPU steps of a mint', the cost report has '$(grouped "$steps") CPU steps'"*) ;;
          *) refuse "the changed figure was not refused for its own reason: $message" ;;
        esac
        grep -v '^| Fee of a mint |' docs/project/construction.md > "$work/missing-row.md"
        if message=$(check_figures "$work/missing-row.md" mint-transaction-fee-lovelace 2>&1); then refuse "a page without its row was accepted"; fi
        case $message in
          *"not exactly one table row for 'Fee of a mint'"*) ;;
          *) refuse "the missing row was not refused for its own reason: $message" ;;
        esac
        # A front page whose cell is another cell is refused for the cell, whatever the change: a stale
        # figure, a prefix, a suffix, a sign, a comment that holds the right figures beside a wrong visible
        # one, text around the right cell, and a duplicated row.
        steps_text=$(grouped "$(figure mint-cpu-steps)")
        memory_text=$(grouped "$(figure mint-memory-units)")
        right_cell=$(front_cell_text docs/project/construction.md)
        refused_front() {
          name=$1
          cell=$2
          grep -v '^| On-chain cost of the proof check |' README.md > "$work/front-$name.md"
          printf '| On-chain cost of the proof check | %s |\n' "$cell" >> "$work/front-$name.md"
          if [ "$cell" = "$right_cell" ]; then refuse "the control $name is the right cell"; fi
          if message=$(check_front_cost "$work/front-$name.md" docs/project/construction.md 2>&1); then
            refuse "a front page with the control $name was accepted"
          fi
          case $message in
            *"the cost report gives"*) ;;
            *) refuse "the control $name was not refused for its own reason: $message" ;;
          esac
        }
        change() { printf '%s' "$right_cell" | sed "s|$1|$2|"; }
        refused_front stale-figures "measured by local evaluation under the protocol parameters of $epoch: 1 CPU steps and 1 memory units for a mint, not submitted to a network"
        refused_front steps-with-a-digit-and-a-comma-before "$(change "$steps_text CPU" "1,$steps_text CPU")"
        refused_front steps-with-a-digit-before "$(change "$steps_text CPU" "1$steps_text CPU")"
        refused_front steps-with-a-digit-after "$(change "$steps_text CPU" "$steps_text""0 CPU")"
        refused_front steps-with-a-sign "$(change "$steps_text CPU" "-$steps_text CPU")"
        refused_front memory-with-a-digit-and-a-comma-before "$(change "$memory_text memory" "9,999,$memory_text memory")"
        refused_front memory-with-a-digit-after "$(change "$memory_text memory" "$memory_text""0 memory")"
        refused_front memory-with-a-sign "$(change "$memory_text memory" "-$memory_text memory")"
        refused_front a-comment-holds-the-right-figures "measured, local evaluation, $epoch: 1 CPU steps, 1 memory units <!-- $right_cell -->"
        refused_front text-around-the-right-cell "see below: $right_cell, and more"
        refused_front a-comment-after-the-right-cell "$right_cell <!-- 1 -->"
        { cat README.md; grep '^| On-chain cost of the proof check |' README.md; } > "$work/front-duplicated.md"
        if message=$(check_front_cost "$work/front-duplicated.md" docs/project/construction.md 2>&1); then refuse "a front page with a duplicated row was accepted"; fi
        case $message in
          *"not exactly one table row"*) ;;
          *) refuse "the duplicated row was not refused for its own reason: $message" ;;
        esac
        grep -v '^publication-cpu-steps: ' "$report" > "$work/report-without-publication-units"
        if message=$(inventory "$work/report-without-publication-units" 2>&1); then refuse "a report without the units of the publication was accepted"; fi
        case $message in
          *"exactly one line for publication-cpu-steps"*) ;;
          *) refuse "the missing line was not refused for its own reason: $message" ;;
        esac
        grep -v '^mint-cpu-steps: ' "$report" > "$work/report-without-steps"
        if message=$(report=$work/report-without-steps check_figures docs/project/construction.md mint-cpu-steps 2>&1); then refuse "a report without a figure was accepted"; fi
        case $message in
          *"the cost report has no figure mint-cpu-steps"*) ;;
          *) refuse "the missing figure was not refused for its own reason: $message" ;;
        esac
        echo "every page states the figures of the cost report ($epoch); a changed figure, a missing row and a missing report figure are each refused"
      '';
    };

    rust-format = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustfmt
      ];
      text = ''
        ${rustWorkDirectory}
        cargo fmt --all --check
      '';
    };

    # The downloadable archive, checked against its checksum file, unpacked into a root that
    # holds nothing else and run there with an empty environment; what it prints equals what
    # Lean evaluates, value by value. Three broken inputs are refused first, each for its
    # own reason.
    check-release = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.findutils
        pkgs.gnugrep
        pkgs.gnused
        pkgs.gnutar
        pkgs.gzip
        pkgs.jq
        pkgs.patchelf
        pkgs.python3
        pkgs.xxd
      ];
      text = ''
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        expected=${release.lean-example}
        expected_burn=${release.lean-example-burn}
        archive=${release.release}
        compare=${pkgs.lib.getExe compareExample}
        clean_root=${pkgs.lib.getExe cleanRoot}
        run_archive=${pkgs.lib.getExe runArchive}
        refuse() { echo "REFUSAL LEG FAILED: $*" >&2; exit 1; }

        echo "== the archive holds the executable, instructions, licence and version file"
        listing=$(tar -tzf "$archive/${release.archiveName}")
        echo "$listing"
        for entry in verifiable-encryption INSTALL.txt LICENSE VERSION tools/cardano-cli; do
          echo "$listing" | grep -q "/$entry$" || refuse "the archive lacks $entry"
        done
        tar -xzOf "$archive/${release.archiveName}" --wildcards '*/VERSION' | tee "$work/version-file"
        grep -qx "version: $(cat ${../version.txt})" "$work/version-file" \
          || refuse "the version file does not carry the repository's version"
        grep -q '^revision: .' "$work/version-file" || refuse "the version file names no revision"

        echo "== the download, checked, unpacked and run in a clean root"
        "$run_archive" "$archive" > "$work/program-output"
        cat "$work/program-output"

        echo "== the burn example, run from the same download in the same clean root"
        "$run_archive" "$archive" burn > "$work/burn-output"
        cat "$work/burn-output"
        "$compare" "$expected_burn" "$work/burn-output"

        echo "== refusal: the burn example's mint history lost the minted name"
        minted=$(sed -n 's/^minted name: //p' "$expected")
        [ -n "$minted" ] || refuse "Lean printed no minted name"
        held=$(sed -n 's/^burn, mint history: //p' "$expected_burn")
        [ "$held" = "[$minted]" ] || refuse "Lean's mint history after the burn is $held, not the minted name $minted alone"
        sed 's/^burn, mint history: .*$/burn, mint history: []/' "$work/burn-output" > "$work/erased-output"
        if cmp -s "$work/burn-output" "$work/erased-output"; then refuse "the erasure did not apply"; fi
        if message=$("$compare" "$expected_burn" "$work/erased-output" 2>&1); then
          refuse "the comparison accepted a burn that erased the mint"
        fi
        echo "$message"
        case "$message" in
          *"first difference, burn, mint history: Lean says $held, the program says []"*) ;;
          *) refuse "the comparison did not name burn, mint history with both sides" ;;
        esac

        echo "== refusal: one expected recovered number changed"
        original=$(sed -n 's/^recovered number 2: //p' "$expected")
        [ -n "$original" ] || refuse "Lean printed no second recovered number"
        changed=$((original + 1))
        sed "s/^recovered number 2: .*$/recovered number 2: $changed/" "$expected" > "$work/changed-expected"
        if cmp -s "$expected" "$work/changed-expected"; then refuse "the change did not apply"; fi
        if message=$("$compare" "$work/changed-expected" "$work/program-output" 2>&1); then
          refuse "the comparison accepted a changed recovered number"
        fi
        echo "$message"
        case "$message" in
          *"first difference, recovered number 2: Lean says $changed, the program says $original"*) ;;
          *) refuse "the comparison did not name recovered number 2 with both sides" ;;
        esac

        echo "== refusal: one byte of the archive changed"
        mkdir "$work/damaged"
        cp "$archive/${release.archiveName}" "$archive/${release.checksumName}" "$work/damaged/"
        chmod u+w "$work"/damaged/*
        offset=$(( $(stat -c %s "$work/damaged/${release.archiveName}") / 2 ))
        byte=$(dd if="$work/damaged/${release.archiveName}" bs=1 skip="$offset" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
        # shellcheck disable=SC2059
        printf "\\$(printf '%03o' $(( (byte + 1) % 256 )))" \
          | dd of="$work/damaged/${release.archiveName}" bs=1 seek="$offset" conv=notrunc 2>/dev/null
        if "$run_archive" "$work/damaged" > "$work/damaged-output" 2> "$work/damaged-message"; then
          refuse "a damaged archive was accepted"
        fi
        cat "$work/damaged-message"
        grep -q "^${release.archiveName}: FAILED" "$work/damaged-message" \
          || refuse "the checksum step did not name the damaged archive"
        [ ! -s "$work/damaged-output" ] || refuse "the program ran from a damaged archive"

        echo "== refusal: a program that needs the Nix store"
        mkdir "$work/store-root"
        cp ${pkgs.hello}/bin/hello "$work/store-root/hello"
        chmod u+w "$work/store-root/hello"
        [ "$("$work/store-root/hello")" = "Hello, world!" ] \
          || refuse "the store-linked program does not run outside the clean root"
        if message=$("$clean_root" "$work/store-root" /hello 2>&1); then
          refuse "a program that needs the Nix store ran in the clean root"
        fi
        echo "$message"
        case "$message" in
          *"No such file or directory"*) ;;
          *) refuse "the clean root did not fail for the missing store" ;;
        esac

        echo "== the archive also holds the specification and the test vectors, byte for byte"
        version=$(cat ${../version.txt})
        top=verifiable-encryption-$version-x86_64-linux
        unpacked=$work/unpacked
        mkdir "$unpacked"
        tar -xzf "$archive/${release.archiveName}" -C "$unpacked"
        [ -d "$unpacked/$top" ] || refuse "the archive lacks the directory $top"
        shipped_files=0
        check_shipped() {
          [ -f "$unpacked/$top/$2" ] || refuse "the archive lacks $2"
          cmp -s "$1" "$unpacked/$top/$2" || refuse "$2 in the archive differs from the repository's file"
          shipped_files=$((shipped_files + 1))
        }
        check_shipped ${../vectors}/corpus.json vectors/corpus.json
        for source in ${../vectors}/independent/*.json; do
          check_shipped "$source" "vectors/independent/$(basename "$source")"
        done
        check_shipped ${../docs/project/byte-format.md} byte-format.md
        check_shipped ${../docs/walkthrough.md} WALKTHROUGH.md
        for source in ${../release-runs}/*/*; do
          check_shipped "$source" "release-runs/$(basename "$(dirname "$source")")/$(basename "$source")"
        done
        [ "$shipped_files" -ge 6 ] || refuse "only $shipped_files specification and vector files were found"
        echo "$shipped_files files shipped, each equal to the repository's"

        # The commands run in a root that holds the unpacked archive, a writable /scratch and, for
        # the legs that draw randomness, /dev with the operating system's source.
        mkdir "$unpacked/dev" "$unpacked/scratch" "$work/scratch"
        program=/$top/verifiable-encryption
        scratch=$work/scratch
        corpus=$unpacked/$top/vectors/corpus.json
        on_root() { "$clean_root" "$unpacked" --scratch "$scratch" --random "$@"; }
        without_random() { "$clean_root" "$unpacked" --scratch "$scratch" "$@"; }
        # A refusal: the command fails, says why in two phrases, and writes no output file.
        expect_refusal() {
          local runner=$1 first=$2 second=$3 output=$4
          shift 4
          if message=$("$runner" "$@" 2>&1); then refuse "accepted: $*"; fi
          echo "$message"
          [[ $message == "verifiable-encryption: "* ]] || refuse "the message of '$*' does not start with the program name"
          [[ $message == *"$first"* ]] || refuse "the message of '$*' lacks '$first'"
          [[ $message == *"$second"* ]] || refuse "the message of '$*' lacks '$second'"
          [ ! -e "$scratch/$output" ] || refuse "an output file was written for '$*'"
        }

        echo "== the pinned cardano-cli of the archive runs in the clean root, from the archive alone"
        tool=/$top/tools/cardano-cli
        pinned_version=$(${pkgs.lib.getExe' cardanoCli "cardano-cli"} --version | head -n 1)
        root_version=$(without_random "$tool" --version | head -n 1)
        [ "$root_version" = "$pinned_version" ] \
          || refuse "the tool of the archive says '$root_version' where the pinned one says '$pinned_version'"
        echo "$root_version"
        # A transaction of the archive, as a file the tool reads: it hashes the body, which needs the
        # libraries the tool carries.
        jq -n --arg cbor "$(tr -d '\n' < "$unpacked/$top/example/cost-report/mint-transaction.txt")" \
          '{type: "Unwitnessed Tx ConwayEra", description: "", cborHex: $cbor}' > "$scratch/mint-envelope"
        identifier=$(without_random "$tool" conway transaction txid --tx-file /scratch/mint-envelope | jq -r .txhash)
        [[ $identifier =~ ^[0-9a-f]{64}$ ]] \
          || refuse "the tool of the archive named no transaction identifier: $identifier"
        echo "transaction identifier of the shipped mint: $identifier"

        echo "== the record the archive carries replays offline from the unpacked archive, in the clean root"
        for record in "$unpacked/$top"/release-runs/*/; do
          name=$(basename "$record")
          without_random "$program" check-run "/$top/release-runs/$name" | tee "$work/replay-$name"
          [ "$(tail -n 1 "$work/replay-$name")" = pass ] || refuse "the replay of $name did not end with pass"
          for line in "body digest" "token name" "policy id" "transaction bytes" "mint entries" "confirmation" "positive lookup: attested" "changed-body lookup: not found"; do
            grep -q "^$line" "$work/replay-$name" || refuse "the replay of $name did not say '$line'"
          done
        done
        echo "== refusal: the record with one byte of its transaction changed"
        altered=$scratch/altered-record
        mkdir -p "$altered"
        for record in "$unpacked/$top"/release-runs/*/; do
          jq '.ledger_evidence.transaction_bytes |= (.[0:40] + (if .[40:41] == "0" then "1" else "0" end) + .[41:])' \
            "$record/record.json" > "$altered/record.json"
          if message=$(without_random "$program" check-run /scratch/altered-record 2>&1); then
            refuse "the replay accepted a record with a changed transaction byte"
          fi
          echo "$message"
          case "$message" in *"transaction bytes"*) ;; *) refuse "the replay did not name the transaction bytes" ;; esac
        done

        echo "== refusal: example followed by a word that is not burn"
        # Succeeds only for a command that fails, prints nothing on standard output and starts its
        # standard error with the usage.
        usage_on_error() {
          local usage="usage: verifiable-encryption example [burn]"
          if "$@" > "$work/usage-output" 2> "$work/usage-error"; then return 1; fi
          [ ! -s "$work/usage-output" ] || return 1
          [[ $(cat "$work/usage-error") == "$usage"* ]]
        }
        usage_on_error without_random "$program" example nothing \
          || refuse "example nothing did not fail with the usage on standard error alone"
        if usage_on_error ${pkgs.bash}/bin/bash -c 'echo "usage: verifiable-encryption example [burn]"; exit 1'; then
          refuse "a usage printed on standard output was taken for one on standard error"
        fi
        if usage_on_error ${pkgs.bash}/bin/bash -c 'echo "usage: verifiable-encryption example [burn]" >&2'; then
          refuse "a usage printed with a zero exit was taken for a refusal"
        fi
        if usage_on_error ${pkgs.bash}/bin/bash -c 'echo "something else" >&2; exit 1'; then
          refuse "a message that is not the usage was taken for it"
        fi
        if usage_on_error ${pkgs.bash}/bin/bash -c 'echo "burn"; echo "usage: verifiable-encryption example [burn]" >&2; exit 1'; then
          refuse "a refusal that also wrote standard output was accepted"
        fi
        echo "refused with the usage on standard error alone, and four controls fail the check"

        echo "== no program of the carried tools names a path outside the archive"
        # What is checked is exactly this: the launcher names no absolute path but the one where the
        # system tells a program its own place and the names of files beside it; the tool and every
        # library it carries name their loader without an absolute path, search only directories that
        # lie inside the archive once $ORIGIN is resolved, and need other files by name only. The
        # built-in default directories of the carried loader and of the C library are not changed by this.
        # shellcheck disable=SC2016
        origin='$ORIGIN'
        outside_paths() {
          local directory=$1 file interpreter entry needed resolved path found=0 root
          root=$(realpath -m "$directory/..")
          while IFS= read -r file; do
            if [ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; then
              interpreter=$(patchelf --print-interpreter "$file" 2>/dev/null || true)
              case $interpreter in
                /*) echo "$file: the loader is named by the absolute path $interpreter"; found=1 ;;
              esac
              while IFS= read -r entry; do
                case $entry in
                  "") ;;
                  "$origin" | "$origin"/*)
                    resolved=$(realpath -m "$(dirname "$file")/''${entry#"$origin"}")
                    case $resolved in
                      "$root" | "$root"/*) ;;
                      *) echo "$file: the search directory $entry leaves the archive, for $resolved"; found=1 ;;
                    esac
                    ;;
                  *) echo "$file: the search directory $entry is outside the archive"; found=1 ;;
                esac
              done < <(patchelf --print-rpath "$file" 2>/dev/null | tr ':' '\n')
              for needed in $(patchelf --print-needed "$file" 2>/dev/null || true); do
                case $needed in
                  */*) echo "$file: needs $needed by a path"; found=1 ;;
                esac
              done
            fi
          done < <(find "$directory" -type f)
          while IFS= read -r path; do
            case $path in
              /proc/self/exe | /cardano-cli-files/*) ;;
              *) echo "$directory/cardano-cli: the launcher names the path $path"; found=1 ;;
            esac
          done < <(grep -aoE '/[A-Za-z0-9._+-]{3,}[A-Za-z0-9._/+-]*' "$directory/cardano-cli" | sort -u)
          return "$found"
        }
        outside_paths "$unpacked/$top/tools" || refuse "a carried program names a path outside the archive"
        echo "the launcher, the tool and its libraries name no path outside the archive"
        # Each way a copy of the archive could name a path outside it is shown to be found.
        tamper() { # NAME, then a command that changes the copy in $copy
          local name=$1
          shift
          copy=$work/tampered-$name
          mkdir "$copy"
          cp -r "$unpacked/$top/tools" "$copy/tools"
          chmod -R u+w "$copy"
          "$@"
          if message=$(outside_paths "$copy/tools"); then
            refuse "a copy whose $name is changed was accepted"
          fi
          echo "$message"
        }
        tamper_launcher() { printf '/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-cardano-cli/bin/cardano-cli' >> "$copy/tools/cardano-cli"; }
        tamper_launcher_elsewhere() { printf '/usr/bin/cardano-cli' >> "$copy/tools/cardano-cli"; }
        tamper_library() { patchelf --set-rpath /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-zlib/lib "$copy/tools/cardano-cli-files/lib/libz.so.1"; }
        tamper_climbing() { patchelf --set-rpath "$origin/../../../.." "$copy/tools/cardano-cli-files/lib/libz.so.1"; }
        tamper_loader() { patchelf --set-interpreter /lib64/ld-linux-x86-64.so.2 "$copy/tools/cardano-cli-files/cardano-cli"; }
        tamper launcher tamper_launcher
        case $message in *"the launcher names the path /nix/store/"*) ;; *) refuse "the launcher change was found for another reason" ;; esac
        tamper launcher-elsewhere tamper_launcher_elsewhere
        case $message in *"the launcher names the path /usr/bin/cardano-cli"*) ;; *) refuse "the second launcher change was found for another reason" ;; esac
        tamper library tamper_library
        case $message in *"libz.so.1: the search directory /nix/store/"*) ;; *) refuse "the library change was found for another reason" ;; esac
        tamper climbing tamper_climbing
        case $message in *"libz.so.1: the search directory $origin/../../../.. leaves the archive"*) ;; *) refuse "the climbing change was found for another reason" ;; esac
        tamper loader tamper_loader
        case $message in *"cardano-cli: the loader is named by the absolute path /lib64/"*) ;; *) refuse "the loader change was found for another reason" ;; esac

        echo "== the test recipient's keys come from the corpus, which labels them test-only"
        jq -r .test_only_inputs.warning "$corpus" | grep "public" >/dev/null \
          || refuse "the corpus does not say that its secrets are public"
        jq -r .honest_example.recipient_public_key.bytes "$corpus" | xxd -r -p > "$scratch/recipient-key"
        jq -r .honest_example.recipient_secret "$corpus" | xxd -r -p > "$scratch/secret-key"
        [ "$(stat -c %s "$scratch/recipient-key")" = 64 ] || refuse "the recipient key is not 64 bytes"
        [ "$(stat -c %s "$scratch/secret-key")" = 32 ] || refuse "the secret key is not 32 bytes"
        install_text=$unpacked/$top/INSTALL.txt
        for key in recipient_secret recipient_public_key.bytes; do
          grep -F "$(jq -r ".honest_example.$key" "$corpus")" "$install_text" > /dev/null \
            || refuse "INSTALL.txt does not show the corpus's $key"
        done

        echo "== files that end in a zero byte come back exactly, twice, with a fresh ciphertext each time"
        printf 'hello\0' > "$scratch/short"
        { head -c 92 /dev/zero | tr '\0' 'a'; printf '\0'; } > "$scratch/full"
        [ "$(stat -c %s "$scratch/full")" = 93 ] || refuse "the longest file is not 93 bytes"
        for name in short full; do
          [ "$(tail -c 1 "$scratch/$name" | od -An -tu1 | tr -d ' ')" = 0 ] \
            || refuse "the file $name does not end in a zero byte"
          for run in first second; do
            on_root "$program" reference encrypt /scratch/recipient-key "/scratch/$name" "/scratch/$name.$run.ciphertext"
            [ "$(stat -c %s "$scratch/$name.$run.ciphertext")" = 224 ] \
              || refuse "a ciphertext of $name is not 224 bytes"
          done
          if cmp -s "$scratch/$name.first.ciphertext" "$scratch/$name.second.ciphertext"; then
            refuse "two encryptions of $name gave one ciphertext"
          fi
          for run in first second; do
            on_root "$program" reference decrypt /scratch/secret-key "/scratch/$name.$run.ciphertext" "/scratch/$name.$run.recovered"
            cmp "$scratch/$name" "$scratch/$name.$run.recovered" \
              || refuse "the $run ciphertext of $name did not open to the file"
          done
          echo "$name: two ciphertexts differ and both open to the file, compared with cmp"
        done

        echo "== refusal: a ciphertext with a field missing"
        head -c 192 "$scratch/short.first.ciphertext" > "$scratch/missing-field.ciphertext"
        expect_refusal on_root "body" "wrong length" missing-field.recovered \
          "$program" reference decrypt /scratch/secret-key /scratch/missing-field.ciphertext /scratch/missing-field.recovered
        grep -F "$message" "$install_text" > /dev/null \
          || refuse "INSTALL.txt does not show the message the program prints for a missing field"

        echo "== refusal: a ciphertext whose ephemeral point is the identity"
        { head -c 63 /dev/zero; printf '\001'; tail -c 160 "$scratch/short.first.ciphertext"; } \
          > "$scratch/identity.ciphertext"
        expect_refusal on_root "ephemeral point" "identity" identity.recovered \
          "$program" reference decrypt /scratch/secret-key /scratch/identity.ciphertext /scratch/identity.recovered

        echo "== refusal: a file of 94 bytes"
        head -c 94 /dev/zero > "$scratch/too-long"
        expect_refusal on_root "length above 93" "more than 93 bytes" too-long.ciphertext \
          "$program" reference encrypt /scratch/recipient-key /scratch/too-long /scratch/too-long.ciphertext

        echo "== refusal: a recipient key of 63 bytes"
        head -c 63 "$scratch/recipient-key" > "$scratch/short-key"
        expect_refusal on_root "recipient key" "wrong length" short-key.ciphertext \
          "$program" reference encrypt /scratch/short-key /scratch/short /scratch/short-key.ciphertext

        echo "== refusal: a root with no random source gives no ciphertext and no fixed value"
        expect_refusal without_random "could not obtain randomness" "/dev/urandom" no-random.ciphertext \
          "$program" reference encrypt /scratch/recipient-key /scratch/short /scratch/no-random.ciphertext

        echo "== format prints the shipped specification and its trailing-zero example"
        on_root "$program" format > "$scratch/printed-format"
        shipped_format=$unpacked/$top/byte-format.md
        diff -u "$shipped_format" "$scratch/printed-format" \
          || refuse "format differs from the shipped specification"
        grep -qF '[7, 2, 0x41 · 256^30, 0, 0]' "$scratch/printed-format" \
          || refuse "format does not print the trailing-zero example"

        echo "== refusal: the shipped example changed in one value"
        sed 's/\[7, 2, 0x41 · 256^30, 0, 0\]/[7, 3, 0x41 · 256^30, 0, 0]/' "$shipped_format" > "$work/changed-format"
        if cmp -s "$shipped_format" "$work/changed-format"; then refuse "the change did not apply"; fi
        if message=$(diff -u "$work/changed-format" "$scratch/printed-format" 2>&1); then
          refuse "the comparison accepted a changed example"
        fi
        echo "$message"
        case "$message" in
          *"-[7, 3, 0x41 · 256^30, 0, 0]"*"+[7, 2, 0x41 · 256^30, 0, 0]"*) ;;
          *) refuse "the comparison did not name the changed value with both sides" ;;
        esac

        echo "== the program holds none of the fixed test inputs, as text or as bytes"
        # No early exit from the pipeline: a closed pipe would end it with a failure under pipefail.
        holds_bytes() { xxd -p "$1" | tr -d '\n' | grep -F "$2" > /dev/null; }
        holds_text() { grep -aF "$2" "$1" > /dev/null; }
        executable=$unpacked/$top/verifiable-encryption
        for input in recipient_secret ephemeral_scalar salt; do
          value=$(jq -r ".test_only_inputs.$input" "$corpus")
          # The text of a 63 or 64 digit number holds these 62 digits.
          text=''${value:2}
          grep -F "$text" "$corpus" > /dev/null || refuse "the control: the corpus does not hold $input"
          printf '%s' "$value" | xxd -r -p > "$work/bytes-of-$input"
          [ "$(stat -c %s "$work/bytes-of-$input")" = 32 ] || refuse "$input is not 32 bytes"
          # The same searches find the inputs in a copy of the program that ends with them.
          { cat "$executable"; cat "$work/bytes-of-$input"; printf '%s' "$text"; } > "$work/planted-$input"
          holds_bytes "$work/planted-$input" "$value" || refuse "the control: the search missed planted bytes of $input"
          holds_text "$work/planted-$input" "$text" || refuse "the control: the search missed planted text of $input"
          if holds_bytes "$executable" "$value"; then refuse "the program holds the bytes of $input"; fi
          if holds_text "$executable" "$text"; then refuse "the program holds the text of $input"; fi
        done
        echo "none of the three fixed inputs is in the program; the same searches find them when planted"

        echo "== the archive holds the keys, the manifest, the setup record and the example proof, each equal to what was built and checked"
        for source in ${../setup}/settings.txt ${../setup}/transcript-phase1.txt ${../setup}/transcript-phase2.txt; do
          check_shipped "$source" "setup/$(basename "$source")"
        done
        check_shipped ${../setup}/manifest.txt manifest.txt
        check_shipped ${release.development-keys}/keys/proving-key.bin keys/proving-key.bin
        check_shipped ${release.development-keys}/keys/verification-key.bin keys/verification-key.bin
        check_shipped ${release.example-proof}/proof.bin example/proof.bin
        check_shipped ${release.example-proof}/public-inputs.bin example/public-inputs.bin
        [ "$(stat -c %s "$unpacked/$top/example/proof.bin")" = 192 ] || refuse "the example proof is not 192 bytes"
        [ "$(stat -c %s "$unpacked/$top/example/public-inputs.bin")" = 192 ] \
          || refuse "the example public inputs are not 192 bytes"
        for key in proving-key verification-key; do
          line=$(grep "^$key " "$unpacked/$top/manifest.txt")
          [ -n "$line" ] || refuse "the manifest does not name the $key"
          path=$(echo "$line" | cut -d' ' -f2)
          sum=$(echo "$line" | cut -d' ' -f3)
          [ "$(sha256sum "$unpacked/$top/$path" | cut -d' ' -f1)" = "$sum" ] \
            || refuse "the $key at $path does not have the checksum its manifest names"
        done
        echo "the manifest names both keys at their paths in the archive, with the checksum each has there"

        echo "== the notice is in every text file of the archive that speaks of the keys"
        ${pkgs.lib.getExe release.requireNotice} \
          "$unpacked/$top/INSTALL.txt" "$unpacked/$top/manifest.txt" "$unpacked/$top"/setup/*.txt
        grep -qF "verifiable-encryption: proof refused: it does not verify for these public inputs" "$install_text" \
          || refuse "INSTALL.txt does not show the message the verifier prints for a refused proof"

        notice='${release.notice}'
        row_file() {
          jq -r --argjson row "$1" '.refutations[$row].claimed_public_inputs
            | [.key.x, .key.y, .ephemeral_point.x, .ephemeral_point.y, .body_digest, .plaintext_hash]
            | join("")' "$corpus" | xxd -r -p > "$scratch/row-$1.public-inputs"
          [ "$(stat -c %s "$scratch/row-$1.public-inputs")" = 192 ] || refuse "row $1 is not 192 bytes"
        }
        jq -r '.honest_example | [.recipient_public_key.x, .recipient_public_key.y, .ephemeral_point.x,
            .ephemeral_point.y, .body_digest, .plaintext_hash] | join("")' "$corpus" \
          | xxd -r -p > "$scratch/honest.public-inputs"
        cmp "$scratch/honest.public-inputs" "$unpacked/$top/example/public-inputs.bin" \
          || refuse "the published public inputs are not the corpus's honest example"

        echo "== verify-proof accepts the published proof, and its output starts with the notice"
        on_root "$program" verify-proof "/$top/example/proof.bin" "/$top/example/public-inputs.bin" > "$work/accepted"
        cat "$work/accepted"
        [ "$(head -n 1 "$work/accepted")" = "$notice" ] || refuse "verify-proof does not begin with the notice"
        grep -q "^proof accepted" "$work/accepted" || refuse "verify-proof did not say the proof was accepted"

        echo "== prove-example makes a fresh proof that verifies, with the same public inputs and other bytes"
        on_root "$program" prove-example /scratch/fresh.proof /scratch/fresh.public-inputs > "$work/proved"
        cat "$work/proved"
        [ "$(head -n 1 "$work/proved")" = "$notice" ] || refuse "prove-example does not begin with the notice"
        cmp "$scratch/fresh.public-inputs" "$unpacked/$top/example/public-inputs.bin" \
          || refuse "the fresh public inputs are not the published ones"
        if cmp -s "$scratch/fresh.proof" "$unpacked/$top/example/proof.bin"; then
          refuse "a proof with fresh randomness equals the published one"
        fi
        on_root "$program" verify-proof /scratch/fresh.proof /scratch/fresh.public-inputs | grep -q "^proof accepted" \
          || refuse "the fresh proof was not accepted"

        echo "== the same randomness gives the published proof again, byte for byte"
        printf '%s' 'verifiable-encryption example proof, public test randomness, protects nothing' \
          | sha256sum | cut -d' ' -f1 | xxd -r -p > "$scratch/randomness"
        on_root "$program" prove-example --randomness-file /scratch/randomness /scratch/again.proof /scratch/again.public-inputs > /dev/null
        cmp "$scratch/again.proof" "$unpacked/$top/example/proof.bin" \
          || refuse "the published proof is not the proof of the published randomness"

        # A refusal: the verifier fails, begins with the notice, says the proof is refused and why.
        expect_proof_refused() {
          if message=$(on_root "$program" verify-proof "$@" 2>&1); then refuse "accepted: $*"; fi
          echo "$message"
          [ "$(echo "$message" | head -n 1)" = "$notice" ] || refuse "the refusal of '$*' does not begin with the notice"
          case "$message" in
            *"verifiable-encryption: proof refused: it does not verify for these public inputs") ;;
            *) refuse "the refusal of '$*' does not say the proof is refused" ;;
          esac
        }
        echo "== refusal: the published proof, presented with each refutation row's false public inputs, one row at a time"
        for row in 0 1 2 3; do
          row_file "$row"
          theorem=$(jq -r ".refutations[$row].lean_theorem" "$corpus")
          if cmp -s "$scratch/row-$row.public-inputs" "$unpacked/$top/example/public-inputs.bin"; then
            refuse "row $row presents the honest public inputs"
          fi
          echo "-- $theorem"
          expect_proof_refused "/$top/example/proof.bin" "/scratch/row-$row.public-inputs"
        done

        echo "== refusal: one byte of the public inputs changed in each of the six words"
        for word in 0 1 2 3 4 5; do
          cp "$unpacked/$top/example/public-inputs.bin" "$scratch/changed.public-inputs"
          chmod u+w "$scratch/changed.public-inputs"
          printf '\001' | dd of="$scratch/changed.public-inputs" bs=1 seek=$((32 * word + 31)) conv=notrunc status=none
          if cmp -s "$scratch/changed.public-inputs" "$unpacked/$top/example/public-inputs.bin"; then
            printf '\002' | dd of="$scratch/changed.public-inputs" bs=1 seek=$((32 * word + 31)) conv=notrunc status=none
          fi
          expect_proof_refused "/$top/example/proof.bin" /scratch/changed.public-inputs
        done

        echo "== refusal: a proof of which one byte changed"
        cp "$unpacked/$top/example/proof.bin" "$scratch/changed.proof"
        chmod u+w "$scratch/changed.proof"
        printf '\377' | dd of="$scratch/changed.proof" bs=1 seek=100 conv=notrunc status=none
        if message=$(on_root "$program" verify-proof /scratch/changed.proof "/$top/example/public-inputs.bin" 2>&1); then
          refuse "a changed proof was accepted"
        fi
        echo "$message"
        [ "$(echo "$message" | head -n 1)" = "$notice" ] || refuse "the refusal of a changed proof does not begin with the notice"

        echo "== refusal: no key beside the program"
        mkdir "$work/keyless"
        cp "$unpacked/$top/verifiable-encryption" "$work/keyless/"
        cp "$unpacked/$top/example/proof.bin" "$work/keyless/proof"
        cp "$unpacked/$top/example/public-inputs.bin" "$work/keyless/public-inputs"
        if message=$("$clean_root" "$work/keyless" /verifiable-encryption verify-proof /proof /public-inputs 2>&1); then
          refuse "verify-proof ran without keys"
        fi
        echo "$message"
        [ "$(echo "$message" | head -n 1)" = "$notice" ] || refuse "the refusal without keys does not begin with the notice"
        case "$message" in
          *"cannot read /keys/verification-key.bin"*) ;;
          *) refuse "the refusal without keys does not name the missing key file" ;;
        esac

        echo "== INSTALL.txt shows the commands that make a key pair, hash a file, encrypt with a proof, verify it and open the file"
        for line in \
          "./verifiable-encryption keygen secret-key public-key" \
          "./verifiable-encryption prepare-hash message salt-record plaintext-hash" \
          "./verifiable-encryption encrypt-prove public-key message salt-record plaintext-hash ciphertext proof public-inputs" \
          "./verifiable-encryption verify-proof proof public-inputs" \
          "./verifiable-encryption decrypt secret-key ciphertext plaintext-hash recovered"; do
          grep -qxF "    $line" "$install_text" || refuse "INSTALL.txt does not show the command: $line"
        done

        echo "== the five commands from the archive, each with fresh randomness: a key pair, a salted hash, an encryption with its proof, the proof checked, the file recovered"
        printed=$work/printed-output
        : > "$printed"
        capture_log=$printed
        hex_of() { xxd -p "$1" | tr -d '\n'; }
        mode_of() { stat -c %a "$1"; }
        listing() { find "$scratch" -mindepth 1 -printf '%f\n' | sort | sha256sum; }
        # A file a step claims to have made exists and has exactly the size the format gives.
        need() {
          [ -f "$1" ] || refuse "the file $1 was not made"
          [ "$(stat -c %s "$1")" = "$2" ] || refuse "$1 is not $2 bytes"
        }
        # Two files are equal, or differ: cmp status 2 means a file could not be read, which is neither.
        same() {
          local status=0
          cmp -s "$1" "$2" || status=$?
          [ "$status" = 0 ] || refuse "$3 (cmp status $status)"
        }
        differ() {
          local status=0
          cmp -s "$1" "$2" || status=$?
          case $status in
            1) ;;
            0) refuse "$3" ;;
            *) refuse "cmp could not read $1 or $2" ;;
          esac
        }
        # The searches: a value as raw bytes (the hexadecimal of both sides is compared), as hexadecimal text
        # and, for a message, as text. A file that cannot be read or searched fails the check, never "not found".
        holds_raw() {
          local haystack needle
          haystack=$(hex_of "$1") || refuse "cannot read $1"
          needle=$(hex_of "$2") || refuse "cannot read $2"
          [[ $haystack == *"$needle"* ]]
        }
        holds_hex_text() {
          local needle status=0
          needle=$(hex_of "$2") || refuse "cannot read $2"
          grep -aiF -- "$needle" "$1" > /dev/null || status=$?
          case $status in 0) return 0 ;; 1) return 1 ;; *) refuse "cannot search $1" ;; esac
        }
        holds_text() {
          local status=0
          grep -aF -- "$2" "$1" > /dev/null || status=$?
          case $status in 0) return 0 ;; 1) return 1 ;; *) refuse "cannot search $1" ;; esac
        }
        # Runs a command with standard output and error in one file, byte for byte, and appends that file to the
        # capture log that the secret search reads. The text in $message serves only the phrase comparisons.
        capture_count=0
        run_captured() {
          capture_count=$((capture_count + 1))
          captured=$work/captured-$capture_count
          status=0
          "$@" > "$captured" 2>&1 || status=$?
          cat "$captured" >> "$capture_log"
          cat "$captured"
          message=$(tr -d '\0' < "$captured")
        }
        # A command of the flow, which must succeed.
        flow() {
          run_captured on_root "$program" "$@"
          [ "$status" = 0 ] || refuse "failed with status $status: $*"
        }
        # A refusal: a failing status, the notice first when the command prints one, the program name before the
        # reason, two phrases of the reason, no output file, and the scratch directory exactly as it was.
        expect_failure() {
          local runner=$1 notice_first=$2 first=$3 second=$4 output=$5 before after
          shift 5
          before=$(listing)
          run_captured "$runner" "$program" "$@"
          after=$(listing)
          [ "$status" != 0 ] || refuse "accepted: $*"
          if [ "$notice_first" = notice ]; then
            [ "''${message%%$'\n'*}" = "$notice" ] || refuse "the refusal of '$*' does not begin with the notice"
          fi
          [[ ''${message##*$'\n'} == "verifiable-encryption: "* ]] || refuse "the reason of '$*' does not start with the program name"
          [[ $message == *"$first"* ]] || refuse "the message of '$*' lacks '$first'"
          [[ $message == *"$second"* ]] || refuse "the message of '$*' lacks '$second'"
          [ ! -e "$scratch/$output" ] || refuse "an output file was written for '$*'"
          [ "$before" = "$after" ] || refuse "'$*' left a file in the scratch directory"
        }

        # The helpers can fail: a file that cannot be read is neither equal, different, found nor absent.
        refused_by_helper() {
          local out
          if out=$("$@" 2>&1); then refuse "the control: $* accepted a missing file"; fi
          [[ $out == *"REFUSAL LEG FAILED"* ]] || refuse "the control: $* failed without refusing: $out"
        }
        printf 'x' > "$work/exists"
        refused_by_helper differ "$work/none-a" "$work/none-b" "both missing"
        refused_by_helper differ "$work/none-a" "$work/exists" "one missing"
        refused_by_helper same "$work/none-a" "$work/exists" "one missing"
        refused_by_helper need "$work/none-a" 1
        refused_by_helper holds_raw "$work/none-a" "$work/exists"
        refused_by_helper holds_raw "$work/exists" "$work/none-a"
        refused_by_helper holds_hex_text "$work/none-a" "$work/exists"
        refused_by_helper holds_text "$work/none-a" x

        need "$scratch/recipient-key" 64
        need "$scratch/short" 6
        need "$scratch/full" 93
        public_files=()
        secret_files=()
        register_secret() { need "$1" 32; secret_files+=("$1"); }
        register_public() { need "$1" "$2"; public_files+=("$1"); }
        # The words of public inputs against what the checker holds: the recipient's key, the ephemeral point of the
        # ciphertext and the published plaintext hash. The body digest word is compared by no command here.
        compare_words() {
          head -c 64 "$1" > "$work/inputs-key-$5"
          same "$work/inputs-key-$5" "$3" "the public inputs do not start with the recipient's key"
          tail -c 32 "$1" > "$work/inputs-hash-$5"
          same "$work/inputs-hash-$5" "$4" "the last public input is not the plaintext hash"
          head -c 128 "$1" | tail -c 64 > "$work/inputs-point-$5"
          head -c 64 "$2" > "$work/ciphertext-point-$5"
          same "$work/inputs-point-$5" "$work/ciphertext-point-$5" "the public inputs do not carry the ciphertext's ephemeral point"
        }
        flow keygen /scratch/first.secret-key /scratch/first.public-key
        flow keygen /scratch/second.secret-key /scratch/second.public-key
        for key in first second; do
          register_secret "$scratch/$key.secret-key"
          register_public "$scratch/$key.public-key" 64
          [ "$(mode_of "$scratch/$key.secret-key")" = 600 ] || refuse "the $key secret key is not readable by its owner only"
        done
        differ "$scratch/first.secret-key" "$scratch/second.secret-key" "two keygen runs gave one secret key"
        differ "$scratch/first.public-key" "$scratch/second.public-key" "two keygen runs gave one public key"
        echo "two key pairs: the secret keys differ, the public keys differ, each secret key is mode 600"

        # The secret of the negated key: the pads take only the y coordinate of the shared point, and negation keeps it.
        python3 - "$scratch/first.secret-key" "$scratch/negated.secret-key" <<'PYTHON'
        import sys
        order = 6554484396890773809930967563523245729705921265872317281365359162392183254199
        secret = int.from_bytes(open(sys.argv[1], "rb").read(), "big")
        open(sys.argv[2], "wb").write((order - secret).to_bytes(32, "big"))
        PYTHON
        register_secret "$scratch/negated.secret-key"

        for name in short full; do
          prefix=flow-$name
          size=$(stat -c %s "$scratch/$name")
          echo "-- the file $name, which ends in a zero byte"
          flow prepare-hash "/scratch/$name" "/scratch/$prefix.record-a" "/scratch/$prefix.hash-a"
          flow prepare-hash "/scratch/$name" "/scratch/$prefix.record-b" "/scratch/$prefix.hash-b"
          for letter in a b; do
            need "$scratch/$prefix.record-$letter" 40
            [ "$(mode_of "$scratch/$prefix.record-$letter")" = 600 ] || refuse "a salt record is not readable by its owner only"
            tail -c 32 "$scratch/$prefix.record-$letter" > "$scratch/$prefix.salt-$letter"
            register_secret "$scratch/$prefix.salt-$letter"
            register_public "$scratch/$prefix.hash-$letter" 32
          done
          differ "$scratch/$prefix.salt-a" "$scratch/$prefix.salt-b" "two prepare-hash runs of $name gave one salt"
          differ "$scratch/$prefix.hash-a" "$scratch/$prefix.hash-b" "two prepare-hash runs of $name gave one hash"

          # Two encryptions under one salt record and one hash file: the same commitment, fresh randomness.
          for run in 1 2; do
            flow encrypt-prove /scratch/first.public-key "/scratch/$name" "/scratch/$prefix.record-a" "/scratch/$prefix.hash-a" \
              "/scratch/$prefix.ciphertext-$run" "/scratch/$prefix.proof-$run" "/scratch/$prefix.public-inputs-$run"
            register_public "$scratch/$prefix.ciphertext-$run" 224
            register_public "$scratch/$prefix.proof-$run" 192
            register_public "$scratch/$prefix.public-inputs-$run" 192
            compare_words "$scratch/$prefix.public-inputs-$run" "$scratch/$prefix.ciphertext-$run" "$scratch/first.public-key" "$scratch/$prefix.hash-a" "$run"
            flow verify-proof "/scratch/$prefix.proof-$run" "/scratch/$prefix.public-inputs-$run"
            grep -q "^proof accepted" <<< "$message" || refuse "verify-proof did not accept the proof of $name, run $run"
            flow decrypt /scratch/first.secret-key "/scratch/$prefix.ciphertext-$run" "/scratch/$prefix.hash-a" "/scratch/$prefix.recovered-$run"
            need "$scratch/$prefix.recovered-$run" "$size"
            same "$scratch/$name" "$scratch/$prefix.recovered-$run" "the ciphertext $run of $name did not open to the file"
          done
          differ "$scratch/$prefix.ciphertext-1" "$scratch/$prefix.ciphertext-2" "two encryptions of $name gave one ciphertext"
          differ "$scratch/$prefix.proof-1" "$scratch/$prefix.proof-2" "two proofs of $name were the same bytes"
          differ "$scratch/$prefix.public-inputs-1" "$scratch/$prefix.public-inputs-2" "two encryptions of $name gave the same public inputs"
          same "$work/inputs-hash-1" "$work/inputs-hash-2" "two encryptions under one salt record gave two plaintext hashes"
          echo "$name: two encryptions under one salt record give one plaintext hash, two ciphertexts, two proofs; both verify and open to the file"

          # The negated secret opens it too.
          flow decrypt /scratch/negated.secret-key "/scratch/$prefix.ciphertext-1" "/scratch/$prefix.hash-a" "/scratch/$prefix.recovered-negated"
          need "$scratch/$prefix.recovered-negated" "$size"
          same "$scratch/$name" "$scratch/$prefix.recovered-negated" "the negated secret did not open $name"

          echo "== refusal: decrypt with the secret key of another key pair, and with the hash of another preparation"
          expect_failure on_root plain "plaintext hash" "wrong secret key" "$prefix.recovered-other-key" \
            decrypt /scratch/second.secret-key "/scratch/$prefix.ciphertext-1" "/scratch/$prefix.hash-a" "/scratch/$prefix.recovered-other-key"
          expect_failure on_root plain "plaintext hash" "wrong plaintext hash" "$prefix.recovered-other-hash" \
            decrypt /scratch/first.secret-key "/scratch/$prefix.ciphertext-1" "/scratch/$prefix.hash-b" "/scratch/$prefix.recovered-other-hash"
          decrypt_message=$message

          echo "== refusal: encrypt-prove with a hash that is not the one of this message and this salt record"
          expect_failure on_root notice "plaintext hash file" "does not match the message file and the salt record file" "$prefix.ciphertext-wrong" \
            encrypt-prove /scratch/first.public-key "/scratch/$name" "/scratch/$prefix.record-a" "/scratch/$prefix.hash-b" \
            "/scratch/$prefix.ciphertext-wrong" "/scratch/$prefix.proof-wrong" "/scratch/$prefix.public-inputs-wrong"
          encrypt_message=''${message##*$'\n'}
          [ ! -e "$scratch/$prefix.proof-wrong" ] || refuse "a proof was written for a hash that does not match"
          [ ! -e "$scratch/$prefix.public-inputs-wrong" ] || refuse "public inputs were written for a hash that does not match"
        done
        grep -qF "    \"$decrypt_message\"" "$install_text" || refuse "INSTALL.txt does not show the message of decrypt for a wrong key or a wrong hash"
        grep -qF "    \"$encrypt_message\"" "$install_text" || refuse "INSTALL.txt does not show the message of encrypt-prove for a wrong hash"
        echo "== refusal: encrypt-prove with the hash and salt record of one file for another file"
        expect_failure on_root notice "plaintext hash file" "does not match the message file and the salt record file" other-file.ciphertext \
          encrypt-prove /scratch/first.public-key /scratch/full /scratch/flow-short.record-a /scratch/flow-short.hash-a \
          /scratch/other-file.ciphertext /scratch/other-file.proof /scratch/other-file.public-inputs
        [ ! -e "$scratch/other-file.proof" ] || refuse "a proof was written for another file's hash"
        [ ! -e "$scratch/other-file.public-inputs" ] || refuse "public inputs were written for another file's hash"

        echo "== refusal: no option supplies a salt, an ephemeral scalar or proof randomness, and the refusal leaves no file"
        head -c 32 /dev/zero | tr '\0' 'v' > "$scratch/option-value"
        expect_usage() {
          local before after
          before=$(listing)
          run_captured on_root "$program" "$@"
          after=$(listing)
          [ "$status" != 0 ] || refuse "accepted: $*"
          [[ $message == "usage: verifiable-encryption example"* ]] || refuse "'$*' did not end in the usage"
          [[ $message == *"verifiable-encryption $1 "* ]] || refuse "the usage shown for '$*' does not list $1"
          [ "$before" = "$after" ] || refuse "'$*' left a file in the scratch directory"
        }
        keygen_files=(/scratch/option-secret-key /scratch/option-public-key)
        prepare_files=(/scratch/short /scratch/option-record /scratch/option-hash)
        encrypt_files=(/scratch/recipient-key /scratch/short /scratch/flow-short.record-a /scratch/flow-short.hash-a
          /scratch/option-ciphertext /scratch/option-proof /scratch/option-public-inputs)
        for option in --salt --ephemeral-scalar --randomness-file; do
          # The option and its value before the files, after the files, and in the place of an output file.
          expect_usage keygen "$option" /scratch/option-value "''${keygen_files[@]}"
          expect_usage keygen "''${keygen_files[@]}" "$option" /scratch/option-value
          expect_usage keygen "$option" "''${keygen_files[1]}"
          expect_usage prepare-hash "$option" /scratch/option-value "''${prepare_files[@]}"
          expect_usage prepare-hash "''${prepare_files[@]}" "$option" /scratch/option-value
          expect_usage prepare-hash "''${prepare_files[0]}" "$option" "''${prepare_files[2]}"
          expect_usage encrypt-prove "$option" /scratch/option-value "''${encrypt_files[@]}"
          expect_usage encrypt-prove "''${encrypt_files[@]}" "$option" /scratch/option-value
          expect_usage encrypt-prove "''${encrypt_files[@]:0:4}" "$option" "''${encrypt_files[@]:5}"
          expect_usage decrypt "$option" /scratch/option-value /scratch/first.secret-key /scratch/flow-short.ciphertext-1 /scratch/flow-short.hash-a /scratch/option-message
        done
        echo "== the same argument lists without the option are accepted, so the option was the reason"
        flow keygen "''${keygen_files[@]}"
        flow prepare-hash "''${prepare_files[@]}"
        flow encrypt-prove "''${encrypt_files[@]}"
        register_secret "$scratch/option-secret-key"
        register_public "$scratch/option-public-key" 64
        register_public "$scratch/option-hash" 32
        need "$scratch/option-record" 40
        tail -c 32 "$scratch/option-record" > "$scratch/option-salt"
        register_secret "$scratch/option-salt"
        register_public "$scratch/option-ciphertext" 224
        register_public "$scratch/option-proof" 192
        register_public "$scratch/option-public-inputs" 192
        compare_words "$scratch/option-public-inputs" "$scratch/option-ciphertext" "$scratch/recipient-key" "$scratch/flow-short.hash-a" control

        echo "== refusal: a root with no random source gives no key pair, no hash and no encryption, and no output file"
        expect_failure without_random plain "could not obtain randomness" "/dev/urandom" no-random.secret-key \
          keygen /scratch/no-random.secret-key /scratch/no-random.public-key
        [ ! -e "$scratch/no-random.public-key" ] || refuse "a public key was written without a random source"
        expect_failure without_random plain "could not obtain randomness" "/dev/urandom" no-random.record \
          prepare-hash /scratch/short /scratch/no-random.record /scratch/no-random.hash
        [ ! -e "$scratch/no-random.hash" ] || refuse "a hash was written without a random source"
        expect_failure without_random notice "could not obtain randomness" "/dev/urandom" no-random.ciphertext \
          encrypt-prove /scratch/first.public-key /scratch/short /scratch/flow-short.record-a /scratch/flow-short.hash-a \
          /scratch/no-random.ciphertext /scratch/no-random.proof /scratch/no-random.public-inputs
        [ ! -e "$scratch/no-random.proof" ] || refuse "a proof was written without a random source"
        [ ! -e "$scratch/no-random.public-inputs" ] || refuse "public inputs were written without a random source"

        echo "== the secret keys, the salts and the messages are in no line the commands printed and in no public file"
        # The values searched for: every secret key and salt, and both messages. A value holding a zero byte is
        # planted too, so that a capture that drops zero bytes cannot pass.
        printf 'planted\000secret\000with\000zero\000bytes\000' > "$work/zero-value"
        values=("''${secret_files[@]}" "$scratch/short" "$scratch/full" "$work/zero-value")
        # The control: a command run through the same capture prints each value as raw bytes and as hexadecimal
        # text, and a copy of a public file ends with each value; every search must find it.
        capture_log=$work/planted-capture
        : > "$capture_log"
        for value in "''${values[@]}"; do
          run_captured cat "$value" > /dev/null
          run_captured printf '%s\n' "$(hex_of "$value")" > /dev/null
        done
        capture_log=$printed
        for value in "''${values[@]}"; do
          holds_raw "$work/planted-capture" "$value" || refuse "the control: the raw search missed a captured $value"
          holds_hex_text "$work/planted-capture" "$value" || refuse "the control: the text search missed a captured $value"
          { cat "$scratch/flow-short.proof-1"; cat "$value"; } > "$work/planted-public"
          holds_raw "$work/planted-public" "$value" || refuse "the control: the raw search missed $value planted in a public file"
          { cat "$scratch/flow-short.proof-1"; hex_of "$value"; } > "$work/planted-public"
          holds_hex_text "$work/planted-public" "$value" || refuse "the control: the text search missed $value planted in a public file"
        done
        for message_file in short full; do
          text=$(head -c "$(( $(stat -c %s "$scratch/$message_file") - 1 ))" "$scratch/$message_file")
          capture_log=$work/planted-capture
          run_captured printf '%s' "$text" > /dev/null
          capture_log=$printed
          holds_text "$work/planted-capture" "$text" || refuse "the control: the text search missed the message $message_file"
          { cat "$scratch/flow-short.proof-1"; printf '%s' "$text"; } > "$work/planted-public"
          holds_text "$work/planted-public" "$text" || refuse "the control: the text search missed the message $message_file in a public file"
        done
        # The searches themselves.
        searches=0
        for value in "''${values[@]}"; do
          for target in "$printed" "''${public_files[@]}"; do
            if holds_raw "$target" "$value"; then refuse "$target holds the bytes of $value"; fi
            if holds_hex_text "$target" "$value"; then refuse "$target holds the hexadecimal of $value"; fi
            searches=$((searches + 2))
          done
        done
        for message_file in short full; do
          text=$(head -c "$(( $(stat -c %s "$scratch/$message_file") - 1 ))" "$scratch/$message_file")
          for target in "$printed" "''${public_files[@]}"; do
            if holds_text "$target" "$text"; then refuse "$target holds the text of the message $message_file"; fi
            searches=$((searches + 1))
          done
        done
        echo "''${#secret_files[@]} secrets and two messages: $searches searches, none finds one in the $(wc -l < "$printed") lines printed or in the ''${#public_files[@]} public files; every search first finds a planted copy through the same capture"
        # The mode check can fail: a copy made readable by others reads as another mode.
        cp "$scratch/first.secret-key" "$scratch/readable-secret-key"
        chmod 644 "$scratch/readable-secret-key"
        [ "$(mode_of "$scratch/readable-secret-key")" != 600 ] || refuse "the control: the mode check cannot tell a readable file"

        echo "== policy-id installs the example key into the compiled policy of the archive, and reproduces the packaged policy and its id"
        for packaged in policy/recipient-policy.json example/applied-policy.txt example/policy-id.txt; do
          [ -s "$unpacked/$top/$packaged" ] || refuse "the archive lacks $packaged"
        done
        check_shipped ${release.compiled-policy}/recipient-policy.json policy/recipient-policy.json
        check_shipped ${release.example-policy}/applied-policy.txt example/applied-policy.txt
        check_shipped ${release.example-policy}/policy-id.txt example/policy-id.txt
        on_root "$program" policy-id /scratch/recipient-key /scratch/applied-policy > "$work/installed"
        cat "$work/installed"
        [ "$(head -n 1 "$work/installed")" = "$notice" ] || refuse "policy-id does not begin with the notice"
        installed_id=$(sed -n 's/^policy id: //p' "$work/installed")
        [[ $installed_id =~ ^[0-9a-f]{56}$ ]] || refuse "policy-id printed no policy id of 28 bytes: '$installed_id'"
        cmp "$scratch/applied-policy" "$unpacked/$top/example/applied-policy.txt" \
          || refuse "the applied policy is not the packaged applied policy"
        [ "$installed_id" = "$(tr -d '\n' < "$unpacked/$top/example/policy-id.txt")" ] \
          || refuse "the policy id is not the packaged policy id"
        # Blake2b-224 of the language byte 3 and the bytes of the script, computed here by another program.
        recomputed=$({ printf '\003'; tr -d '\n' < "$scratch/applied-policy" | xxd -r -p; } | b2sum -l 224 | cut -d' ' -f1)
        [ "$installed_id" = "$recomputed" ] || refuse "the policy id is not the Blake2b-224 of the applied script: $recomputed"
        if cmp -s "$scratch/applied-policy" <(jq -r '.validators[] | select(.title == "recipient_policy.recipient_policy.mint") | .compiledCode' \
          "$unpacked/$top/policy/recipient-policy.json"); then
          refuse "the applied policy is the compiled policy with nothing applied"
        fi
        on_root "$program" policy-id /scratch/recipient-key /scratch/applied-again > /dev/null
        cmp "$scratch/applied-policy" "$scratch/applied-again" || refuse "the same key gave another applied policy"

        echo "== policy-id for another key gives another policy and another id"
        jq -r '.honest_example.ephemeral_point.bytes' "$corpus" | xxd -r -p > "$scratch/other-key"
        [ "$(stat -c %s "$scratch/other-key")" = 64 ] || refuse "the other key is not 64 bytes"
        on_root "$program" policy-id /scratch/other-key /scratch/applied-other > "$work/installed-other"
        other_id=$(sed -n 's/^policy id: //p' "$work/installed-other")
        [[ $other_id =~ ^[0-9a-f]{56}$ ]] || refuse "policy-id printed no policy id for the other key"
        [ "$other_id" != "$installed_id" ] || refuse "two keys gave one policy id"
        if cmp -s "$scratch/applied-policy" "$scratch/applied-other"; then refuse "two keys gave one applied policy"; fi

        echo "== refusal: a recipient key that is the identity, of small order, off the curve or not canonical"
        { head -c 63 /dev/zero; printf '\001'; } > "$scratch/identity-key"
        # Points of order two and four, derived from the curve equation by a program of its own.
        python3 ${./small-order-points.py} > "$work/small-order-points"
        [ "$(wc -l < "$work/small-order-points")" = 3 ] || refuse "the derivation gave other than three points"
        while read -r name bytes; do
          printf '%s' "$bytes" | xxd -r -p > "$scratch/small-order-key-$name"
          [ "$(stat -c %s "$scratch/small-order-key-$name")" = 64 ] || refuse "the $name key is not 64 bytes"
        done < "$work/small-order-points"
        head -c 64 /dev/zero > "$scratch/off-curve-key"
        printf '%s' 73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001 \
          | xxd -r -p > "$scratch/modulus-key"
        { cat "$scratch/modulus-key"; head -c 31 /dev/zero; printf '\001'; } > "$scratch/modulus-key-file"
        expect_key_refused() {
          local refused=$1
          if message=$(on_root "$program" policy-id "/scratch/$refused" "/scratch/$refused.applied" 2>&1); then
            refuse "policy-id accepted $refused"
          fi
          echo "$message"
          [ "$(echo "$message" | head -n 1)" = "$notice" ] || refuse "the refusal of $refused does not begin with the notice"
          case "$message" in
            *"verifiable-encryption: recipient key: "*) ;;
            *) refuse "the refusal of $refused does not say the recipient key is refused" ;;
          esac
          [ ! -e "$scratch/$refused.applied" ] || refuse "an applied policy was written for $refused"
        }
        for refused in identity-key small-order-key-order-two small-order-key-order-four \
          small-order-key-order-four-other off-curve-key modulus-key-file; do
          expect_key_refused "$refused"
        done
        grep -qF "recipient key: identity" <<< "$(on_root "$program" policy-id /scratch/identity-key /scratch/x 2>&1)" \
          || refuse "the identity is not refused as the identity"
        grep -qF "recipient key: not in the subgroup" <<< "$(on_root "$program" policy-id /scratch/small-order-key-order-two /scratch/x 2>&1)" \
          || refuse "a point of order two is not refused as outside the subgroup"
        grep -qF "recipient key: not on the curve" <<< "$(on_root "$program" policy-id /scratch/off-curve-key /scratch/x 2>&1)" \
          || refuse "a point off the curve is not refused as off the curve"
        grep -qF "./verifiable-encryption policy-id test-recipient-key applied-policy" "$install_text" \
          || refuse "INSTALL.txt does not show the command policy-id"
        message=$(on_root "$program" policy-id /scratch/identity-key /scratch/x 2>&1 || true)
        grep -qF "prints \"$(echo "$message" | tail -n 1)\"" "$install_text" \
          || refuse "INSTALL.txt does not show the message the program prints for the identity"

        echo "== the archive holds the cost report the build made, and its publication places the packaged policy"
        report_directory=example/cost-report
        for shipped in cost-report.txt publication-transaction.txt mint-transaction.txt always-refusing-script.txt; do
          [ -s "$unpacked/$top/$report_directory/$shipped" ] || refuse "the archive lacks $report_directory/$shipped"
          check_shipped ${release.cost-report}/$shipped "$report_directory/$shipped"
        done
        packaged_policy=$(tr -d '\n' < "$unpacked/$top/example/applied-policy.txt")
        [ -n "$packaged_policy" ] || refuse "the packaged applied policy is empty"
        # The publication transaction carries the packaged script, byte for byte, and the mint carries none: it
        # names the published output as a reference input.
        grep -qF "$packaged_policy" "$unpacked/$top/$report_directory/publication-transaction.txt" \
          || refuse "the publication transaction does not carry the packaged applied policy"
        if grep -qF "$packaged_policy" "$unpacked/$top/$report_directory/mint-transaction.txt"; then
          refuse "the mint transaction carries the script instead of naming the published output"
        fi
        grep -qx "applied-policy-id: $(tr -d '\n' < "$unpacked/$top/example/policy-id.txt")" "$unpacked/$top/$report_directory/cost-report.txt" \
          || refuse "the cost report does not name the packaged policy id"
        grep -qF "example/cost-report" "$install_text" || refuse "INSTALL.txt does not mention the cost report"

        echo "== development keys go only into a test prerelease: a final release is refused for its own reason"
        failure=${release.packaging-as-a-final-release-fails}
        cat "$failure"/testBuildFailure.log
        grep -qF "refused: development keys go only into a test prerelease (a version with a -pre.N suffix); 0.1.0 is not one" \
          "$failure"/testBuildFailure.log || refuse "packaging as a final release did not fail for its own reason"
        [ ! -e "$failure/${release.archiveName}" ] || refuse "an archive was made for a final release"
        prerelease_archive=${release.release-as-a-test-prerelease}/${release.archiveName}
        prerelease_version=$(tar -xzOf "$prerelease_archive" --wildcards '*/VERSION')
        echo "$prerelease_version" | grep -qx "version: 0.1.0-pre.3" \
          || refuse "the same packaging as the test prerelease 0.1.0-pre.3 did not carry its version"
        prerelease_listing=$(tar -tzf "$prerelease_archive")
        echo "$prerelease_listing" | grep -q "/keys/proving-key.bin$" \
          || refuse "the test prerelease does not carry the keys"
        echo "version 0.1.0 is refused; 0.1.0-pre.3 is packaged with the keys; this checkout's 0.0.0 is the placeholder"

        echo "== the published check, every step, from local files"
        published=${pkgs.lib.getExe (mkApp "check-published-local" (publishedCheck true))}
        tag=v0.1.0-pre.1
        mkdir -p "$work/releases/$tag"
        cp "$archive/${release.archiveName}" "$archive/${release.checksumName}" "$work/releases/$tag/"
        chmod u+w "$work/releases/$tag"/*
        "$published" "$tag" "$work/releases" "$archive" \
          | tee "$work/published-output"
        grep -q "matches its checksum and the archive built at its revision, which runs in a clean root and equals Lean" "$work/published-output" \
          || refuse "the published check did not accept the archive it was given"

        echo "== the public command ignores the environment that once switched it"
        public=${pkgs.lib.getExe publicApp}
        cp "$archive/${release.checksumName}" "$work/releases/$tag/"
        chmod u+w "$work/releases/$tag"/*
        if message=$(RELEASES_BASE_URL=file://$work/releases ARCHIVE_AT_TAG=$archive "$public" v0.0.0-pre.0 2>&1); then
          refuse "the public command accepted a release that does not exist"
        fi
        echo "$message"
        case "$message" in
          *"could not download https://github.com/lambdasistemi/cardano-verifiable-encryption/releases/download/v0.0.0-pre.0/"*) ;;
          *) refuse "the public command did not go to the release host" ;;
        esac

        echo "== the public command starts no namespace on the host"
        bwrap=${pkgs.bubblewrap}
        grep -qx "$bwrap" ${cleanRootClosure}/store-paths \
          || refuse "the clean-root runner does not hold bubblewrap, so this leg could not fail"
        if grep -qx "$bwrap" ${publicClosure}/store-paths; then
          refuse "the public command holds bubblewrap, which needs user namespaces on the host"
        fi
        echo "the public command's closure holds no bubblewrap; the clean-root runner's does"

        echo "== refusal: a checksum file that names another file"
        other=$(sed 's/  .*$/  another-file.tar.gz/' "$archive/${release.checksumName}")
        echo "$other" > "$work/releases/$tag/${release.checksumName}"
        if message=$("$published" "$tag" "$work/releases" /nonexistent 2>&1); then
          refuse "a checksum file naming another file was accepted"
        fi
        echo "$message"
        case "$message" in
          *"does not match its checksum file"*|*"does not name exactly"*) ;;
          *) refuse "the checksum step did not refuse first" ;;
        esac

        echo "== refusal: a checksum file that lists the archive and one more line"
        { cat "$archive/${release.checksumName}"; cat "$archive/${release.checksumName}"; } \
          > "$work/releases/$tag/${release.checksumName}"
        if message=$("$published" "$tag" "$work/releases" /nonexistent 2>&1); then
          refuse "a checksum file with an extra line was accepted"
        fi
        echo "$message"
        case "$message" in
          *"does not name exactly"*) ;;
          *) refuse "the checksum file was not required to name exactly the archive" ;;
        esac

        echo "== refusal: an archive built at the tag that differs from the published one"
        cp "$archive/${release.checksumName}" "$work/releases/$tag/"
        chmod u+w "$work/releases/$tag"/*
        mkdir "$work/other-build"
        cp "$archive/${release.archiveName}" "$work/other-build/"
        chmod u+w "$work/other-build/${release.archiveName}"
        printf 'x' >> "$work/other-build/${release.archiveName}"
        if message=$("$published" "$tag" "$work/releases" "$work/other-build" 2>&1); then
          refuse "a differing archive was accepted"
        fi
        echo "$message"
        case "$message" in
          *"differs from the archive built at"*) ;;
          *) refuse "the comparison did not name the difference" ;;
        esac

        echo "== refusal: an archive at the tag that cannot be read is not a difference"
        if message=$("$published" "$tag" "$work/releases" /nonexistent 2>&1); then
          refuse "an unreadable archive was accepted"
        fi
        echo "$message"
        case "$message" in
          *"could not compare"*) ;;
          *) refuse "a comparison failure was not reported as one" ;;
        esac

        echo "== the comparison with what Lean evaluates"
        "$compare" "$expected" "$work/program-output"
      '';
    };

    # The released verification key, example proof and public inputs, converted by this build for
    # the on-chain verifier and checked with arkworks case by case; then the compiled verifier,
    # built from the Aiken project, run on each case. The accepted case is the example proof. Each
    # refused case is that proof with one thing changed, and it must be refused for its own reason.
    #
    # Then the compiled policy, applied to the released key and verification key, run in a complete
    # transaction for each case: the script context is built by the phase two of the ledger from the
    # transaction and the outputs its inputs resolve to, under the cost model of the committed
    # protocol parameters. Each change that a case answers is made to the policy, and a case must
    # then fail.
    check-policy = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
        pkgs.coreutils
        pkgs.aiken
        pkgs.jq
        pkgs.util-linux
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.gnused
        evaluateCases
        evaluatePolicyCases
      ];
      text = ''
        # A hosted runner's account may have a shell that refuses every command, as the account of
        # the build sandbox does not: nothing in this check may depend on the shell of whoever runs it.
        export SHELL=${pkgs.shadow}/bin/nologin
        # `script` gives the compiler the terminal it writes its errors to, and starts it through the
        # shell of the invoking account: the shell is named here instead.
        in_terminal() {
          SHELL=${pkgs.runtimeShell} script --quiet --return --command "$1" /dev/null
        }
        ${rustWorkDirectory}
        export HOME="$work/home"
        mkdir "$HOME"

        echo "== the released key, proof and public inputs, converted; arkworks checks every case"
        cargo run --locked --offline --release -p verifiable-encryption-onchain-vectors -- \
          ${release.development-keys}/keys/verification-key.bin \
          ${release.example-proof}/proof.bin \
          ${release.example-proof}/public-inputs.bin \
          "$work/cases"

        echo "== the Aiken project builds"
        cp -r ${release.onchainSource} "$work/onchain"
        chmod -R u+w "$work/onchain"
        mkdir -p "$work/onchain/build/packages"
        cp -r ${release.aikenStandardLibrary} "$work/onchain/build/packages/aiken-lang-stdlib"
        chmod -R u+w "$work/onchain/build/packages"
        printf '[[packages]]\nname = "aiken-lang/stdlib"\nversion = "v3.0.0"\nsource = "github"\n' \
          > "$work/onchain/build/packages/packages.toml"
        (cd "$work/onchain" && in_terminal "aiken check") | sed 's/\x1b\[[0-9;]*m//g' | tee "$work/unit-tests.log"
        (cd "$work/onchain" && in_terminal "aiken build --trace-level verbose --trace-filter user-defined")
        jq -r '.validators[] | select(.title == "groth16_check.groth16_check.mint") | .compiledCode' \
          "$work/onchain/plutus.json" > "$work/groth16-check.cbor"

        echo "== the compiled verifier, run on each case"
        evaluate-cases "$work/groth16-check.cbor" "$work/cases"

        echo "== the runner fails on a list of cases that is not the required list"
        mkdir "$work/short-list"
        cp "$work"/cases/* "$work/short-list/"
        head -n 3 "$work/cases/cases.txt" > "$work/short-list/cases.txt"
        if evaluate-cases "$work/groth16-check.cbor" "$work/short-list" > "$work/short-list.log" 2>&1; then
          echo "the runner passed a shortened list of cases" >&2
          exit 1
        fi
        grep -qF "the list of cases is not the required list" "$work/short-list.log"

        # Each change to the decoding of a word, compiled and run on the same cases, must fail the
        # case that binds that part of the decoding, and no other outcome is accepted.
        mutant() {
          name=$1
          expression=$2
          failing=$3
          echo "== a verifier that $name fails $failing"
          rm -rf "$work/mutant"
          cp -r "$work/onchain" "$work/mutant"
          sed -i "$expression" "$work/mutant/lib/groth16.ak"
          if cmp --silent "$work/onchain/lib/groth16.ak" "$work/mutant/lib/groth16.ak"; then
            echo "the change that $name did not alter the source" >&2
            exit 1
          fi
          (cd "$work/mutant" && in_terminal "aiken build --trace-level verbose --trace-filter user-defined")
          jq -r '.validators[] | select(.title == "groth16_check.groth16_check.mint") | .compiledCode' \
            "$work/mutant/plutus.json" > "$work/mutant.cbor"
          if evaluate-cases "$work/mutant.cbor" "$work/cases" > "$work/mutant.log" 2>&1; then
            echo "a verifier that $name passed every case" >&2
            exit 1
          fi
          grep -E "^FAILED " "$work/mutant.log" | cut -c1-120
          grep -qE "^FAILED +$failing " "$work/mutant.log"
        }
        mutant "accepts a word equal to the modulus" \
          's/if number < scalar_modulus {/if number <= scalar_modulus {/' modulus-in-key-x
        mutant "refuses the largest canonical word" \
          's/if number < scalar_modulus {/if number < scalar_modulus - 1 {/' modulus-minus-one-in-key-x
        mutant "accepts any word below twice the modulus" \
          's/if number < scalar_modulus {/if number < 2 * scalar_modulus {/' modulus-added-to-key-x
        mutant "accepts a word of 33 bytes" \
          's/if length_of_bytearray(word) == 32 {/if length_of_bytearray(word) >= 32 {/' long-word-for-key-x
        mutant "accepts a word of 31 bytes" \
          's/if length_of_bytearray(word) == 32 {/if length_of_bytearray(word) <= 32 {/' short-word-for-key-x
        mutant "has a modulus one too large" \
          's/58699938581184513/58699938581184514/' modulus-in-key-x
        mutant "has a modulus one too small" \
          's/58699938581184513/58699938581184512/' modulus-minus-one-in-key-x

        echo "== the compiled policy, in a complete transaction for each case"
        # The policy built twice from the same sources: without traces, which decides every case
        # and gives its execution units, and with traces, which says why a case is refused.
        policy_blueprints() {
          directory=$1
          (cd "$directory" && in_terminal "aiken build")
          cp "$directory/plutus.json" "$directory/without-traces.json"
          (cd "$directory" && in_terminal "aiken build --trace-level verbose --trace-filter user-defined")
          cp "$directory/plutus.json" "$directory/with-traces.json"
        }
        cargo build --locked --offline --release -p verifiable-encryption-onchain-evaluation
        run_policy() {
          directory=$1
          "$work/target/release/policy-evaluation" \
            "$directory/without-traces.json" "$directory/with-traces.json" \
            ${release.development-keys}/keys/verification-key.bin \
            ${release.example-proof}/proof.bin \
            ${release.example-proof}/public-inputs.bin \
            ${protocolParameters} > "$directory/policy-results.txt"
        }
        policy_blueprints "$work/onchain"
        run_policy "$work/onchain"
        evaluate-policy-cases "$work/onchain/policy-results.txt" ${protocolParameters} "$work/unit-tests.log"

        echo "== the proof of a fresh encrypt-prove: the compiled policy accepts the mint for it, and refuses it beside the public inputs of another statement"
        fresh="$work/fresh"
        mkdir -p "$fresh/keys"
        install -m 0755 ${release.verifiable-encryption}/bin/verifiable-encryption "$fresh/"
        install -m 0644 ${../setup/manifest.txt} "$fresh/manifest.txt"
        install -m 0644 ${release.development-keys}/keys/proving-key.bin ${release.development-keys}/keys/verification-key.bin "$fresh/keys/"
        (
          cd "$fresh"
          printf 'a file for the mint\n' > message
          ./verifiable-encryption keygen secret.key public.key
          ./verifiable-encryption prepare-hash message record hash
          ./verifiable-encryption encrypt-prove public.key message record hash ciphertext proof public-inputs
        )
        "$work/target/release/policy-evaluation" \
          "$work/onchain/without-traces.json" "$work/onchain/with-traces.json" \
          ${release.development-keys}/keys/verification-key.bin \
          "$fresh/proof" "$fresh/public-inputs" \
          ${protocolParameters} > "$fresh/policy-results.txt"
        grep -q "^case one_mint_is_reachable accepted " "$fresh/policy-results.txt" || {
          echo "the honest mint was not accepted for the proof of encrypt-prove" >&2
          exit 1
        }
        "$work/target/release/policy-evaluation" \
          "$work/onchain/without-traces.json" "$work/onchain/with-traces.json" \
          ${release.development-keys}/keys/verification-key.bin \
          "$fresh/proof" ${release.example-proof}/public-inputs.bin \
          ${protocolParameters} > "$fresh/policy-results-other.txt"
        grep -q "^case one_mint_is_reachable refused " "$fresh/policy-results-other.txt" || {
          echo "the honest mint was accepted for a proof of another statement" >&2
          exit 1
        }

        echo "== the policy evaluated here is the policy of the archive, and the honest mint was evaluated under the packaged policy id"
        compiled_code() {
          jq -r '.validators[] | select(.title == "recipient_policy.recipient_policy.mint") | .compiledCode' "$1"
        }
        compiled_code "$work/onchain/without-traces.json" > "$work/compiled-here"
        compiled_code ${release.compiled-policy}/recipient-policy.json > "$work/compiled-packaged"
        [ -s "$work/compiled-here" ] || { echo "no compiled policy was read" >&2; exit 1; }
        cmp "$work/compiled-here" "$work/compiled-packaged"
        # The id printed beside the honest mint is the hash of the script that mint was evaluated under.
        grep -q "^case one_mint_is_reachable accepted " "$work/onchain/policy-results.txt" || {
          echo "the honest mint was not accepted" >&2
          exit 1
        }
        evaluated=$(sed -n 's/^policy-of-case one_mint_is_reachable //p' "$work/onchain/policy-results.txt")
        [ "$(echo "$evaluated" | wc -w)" = 1 ] || { echo "the evaluation printed no single policy id for the honest mint" >&2; exit 1; }
        [ "$evaluated" = "$(tr -d '\n' < ${release.example-policy}/policy-id.txt)" ] || {
          echo "the packaged policy id is not the id of the policy evaluated here: $evaluated" >&2
          exit 1
        }

        echo "== the mint of the cost report spends the units of the honest mint evaluated here"
        # The report measures the mint in the form in which it is sent (a reference script, a signed body);
        # the evaluation above is the same policy in the same honest case. The units must agree, and a
        # report whose figure is one step off must be refused by the same comparison.
        same_units() {
          honest=$(sed -n 's/^case one_mint_is_reachable accepted steps=\([0-9]*\) memory=\([0-9]*\) .*/\1 \2/p' "$work/onchain/policy-results.txt")
          [ "$(echo "$honest" | wc -w)" = 2 ] || { echo "the evaluation printed no units for the honest mint" >&2; return 1; }
          reported="$(sed -n 's/^mint-cpu-steps: //p' "$1") $(sed -n 's/^mint-memory-units: //p' "$1")"
          [ "$honest" = "$reported" ] || { echo "the report says '$reported', the honest mint spent '$honest'" >&2; return 1; }
        }
        same_units ${release.cost-report}/cost-report.txt
        cost_steps=$(sed -n 's/^mint-cpu-steps: //p' ${release.cost-report}/cost-report.txt)
        sed "s/^mint-cpu-steps: .*/mint-cpu-steps: $((cost_steps + 1))/" ${release.cost-report}/cost-report.txt > "$work/off-by-one-report.txt"
        if same_units "$work/off-by-one-report.txt" 2> "$work/off-by-one.log"; then
          echo "a report one step off was accepted" >&2
          exit 1
        fi
        cat "$work/off-by-one.log"

        # A runner that is given fewer cases than are required, none, or all but the case of the other key,
        # must say so.
        echo "== the runner fails on results that are not the required results"
        head -n 5 "$work/onchain/policy-results.txt" > "$work/short-results.txt"
        : > "$work/empty-results.txt"
        grep -v "^case other_key_is_refused " "$work/onchain/policy-results.txt" > "$work/dropped-results.txt"
        for results in short-results empty-results dropped-results; do
          if evaluate-policy-cases "$work/$results.txt" ${protocolParameters} "$work/unit-tests.log" > "$work/$results.log" 2>&1; then
            echo "the runner passed the $results" >&2
            exit 1
          fi
          grep -qF "the results are not the required results" "$work/$results.log"
        done
        grep -qF "the required case other_key_is_refused is not in the results exactly once" "$work/dropped-results.log"

        # Each change to the policy, built and evaluated in the same transactions, must fail the
        # case that binds that part of it, and no other outcome is accepted.
        policy_mutant() {
          name=$1
          file=$2
          expression=$3
          failing=$4
          echo "== a policy that $name fails $failing"
          rm -rf "$work/policy-mutant"
          cp -r "$work/onchain" "$work/policy-mutant"
          sed -i -z "$expression" "$work/policy-mutant/lib/$file"
          if cmp --silent "$work/onchain/lib/$file" "$work/policy-mutant/lib/$file"; then
            echo "the change that $name did not alter the source" >&2
            exit 1
          fi
          policy_blueprints "$work/policy-mutant"
          run_policy "$work/policy-mutant"
          if evaluate-policy-cases "$work/policy-mutant/policy-results.txt" ${protocolParameters} "$work/unit-tests.log" > "$work/policy-mutant.log" 2>&1; then
            echo "a policy that $name passed every case" >&2
            exit 1
          fi
          grep -E "^FAILED " "$work/policy-mutant.log" | cut -c1-140
          grep -qE "^FAILED +$failing " "$work/policy-mutant.log"
        }
        key_x=$(od -An -v -tx1 -N32 ${release.example-proof}/public-inputs.bin | tr -d ' \n')
        key_y=$(od -An -v -tx1 -j32 -N32 ${release.example-proof}/public-inputs.bin | tr -d ' \n')
        policy_mutant "accepts the name among other entries" policy.ak \
          's/if entries == \[Pair(name, 1)\] {/if list.has(entries, Pair(name, 1)) {/' second-positive-name
        policy_mutant "accepts any positive quantity of the name" policy.ak \
          's/if entries == \[Pair(name, 1)\] {/if list.any(entries, fn(Pair(entry, quantity)) { entry == name \&\& quantity > 0 }) {/' two_tokens_are_refused
        policy_mutant "accepts a burn of the name" policy.ak \
          's/if entries == \[Pair(name, 1)\] {/if list.any(entries, fn(Pair(entry, _)) { entry == name }) {/' attest-with-a-burn-of-its-name
        policy_mutant "does not compare the name" policy.ak \
          's/if entries == \[Pair(name, 1)\] {/if entries != [] \&\& list.all(entries, fn(Pair(_, quantity)) { quantity == 1 }) {/' wrong-name
        policy_mutant "hashes the plaintext hash before the body digest" policy.ak \
          's/bytearray.concat(body_digest, plaintext_hash),/bytearray.concat(plaintext_hash, body_digest),/' one_mint_is_reachable
        policy_mutant "swaps the two words of the key in the statement" policy.ak \
          's/\[key_x, key_y, ephemeral_x/[key_y, key_x, ephemeral_x/' one_mint_is_reachable
        policy_mutant "has the recipient's key in its source" policy.ak \
          "s/\[key_x, key_y, ephemeral_x/[#\"$key_x\", #\"$key_y\", ephemeral_x/" other_key_is_refused
        policy_mutant "accepts a burn with a positive entry" policy.ak \
          's/quantity < 0 })/quantity < 2 })/' burn_with_a_mint_is_refused
        policy_mutant "does not check the proof" policy.ak \
          's/groth16.verify(/True || groth16.verify(/' a-different-proof
        policy_mutant "takes its key from the redeemer" policy.ak \
          's/    proof: Proof,\n  }\n  Burn/    proof: Proof,\n    redeemer_key_x: ByteArray,\n    redeemer_key_y: ByteArray,\n  }\n  Burn/; s/plaintext_hash, proof } ->/plaintext_hash, proof, redeemer_key_x, redeemer_key_y } ->/; s/\[key_x, key_y, ephemeral_x/[redeemer_key_x, redeemer_key_y, ephemeral_x/; s/      proof: some_proof(),\n    }/      proof: some_proof(),\n      redeemer_key_x: #"",\n      redeemer_key_y: #"",\n    }/' redeemer-with-a-key
        policy_mutant "accepts a word equal to the modulus" groth16.ak \
          's/if number < scalar_modulus {/if number <= scalar_modulus {/' modulus-in-ephemeral-x
        policy_mutant "refuses the largest canonical word" groth16.ak \
          's/if number < scalar_modulus {/if number < scalar_modulus - 1 {/' modulus-minus-one-in-ephemeral-x
        policy_mutant "accepts any word below twice the modulus" groth16.ak \
          's/if number < scalar_modulus {/if number < 2 * scalar_modulus {/' modulus-added-to-ephemeral-x
        policy_mutant "accepts a word of 33 bytes" groth16.ak \
          's/if length_of_bytearray(word) == 32 {/if length_of_bytearray(word) >= 32 {/' long-word-for-ephemeral-x
        policy_mutant "accepts a word of 31 bytes" groth16.ak \
          's/if length_of_bytearray(word) == 32 {/if length_of_bytearray(word) <= 32 {/' short-word-for-ephemeral-x
        policy_mutant "has a modulus one too large" groth16.ak \
          's/58699938581184513/58699938581184514/' modulus-in-ephemeral-x
        policy_mutant "has a modulus one too small" groth16.ak \
          's/58699938581184513/58699938581184512/' modulus-minus-one-in-ephemeral-x

        # An empty burn cannot be put in a transaction, so the policy itself is tested on it.
        echo "== a policy that accepts an empty burn fails its test"
        rm -rf "$work/policy-mutant"
        cp -r "$work/onchain" "$work/policy-mutant"
        sed -i 's/if entries == \[\] {/if False {/' "$work/policy-mutant/lib/policy.ak"
        if cmp --silent "$work/onchain/lib/policy.ak" "$work/policy-mutant/lib/policy.ak"; then
          echo "the change that accepts an empty burn did not alter the source" >&2
          exit 1
        fi
        if (cd "$work/policy-mutant" && in_terminal "aiken check") | sed 's/\x1b\[[0-9;]*m//g' > "$work/policy-mutant.log"; then
          echo "a policy that accepts an empty burn passed its tests" >&2
          exit 1
        fi
        grep -E "FAIL .*empty_burn_is_refused" "$work/policy-mutant.log"
      '';
    };

    # The walkthrough of a release run on a test network, and the record of that run, each executed:
    # the tool that extracts the commands of the page, the runner that checks a download and runs them
    # in an environment holding only the programs the page lists, the writer of the public record and
    # the check that a record holds no secret. The runner is exercised offline against the archive this
    # revision builds, up to the first step that needs the network.
    check-run-tools = {
      runtimeInputs = [
        pkgs.python3
        pkgs.bash
        pkgs.bubblewrap
        pkgs.cacert
        pkgs.coreutils
        pkgs.curl
        pkgs.diffutils
        pkgs.findutils
        pkgs.gawk
        pkgs.git
        pkgs.gnugrep
        pkgs.gnused
        pkgs.gnutar
        pkgs.gzip
        pkgs.jq
        pkgs.xxd
      ];
      text = ''
        python3 ${./run-tools-test.py} ${runTools}/nix ${../docs/walkthrough.md} ${release.release} ${../koios/tests/data} 2>&1
      '';
    };

    # The committed record of a run on preprod, replayed offline by the program of the archive this
    # revision builds: digest, name, policy id, transaction bytes, mint entries, confirmation, the
    # positive lookup attested and the lookup of the changed ciphertext not found. A record with one
    # byte of its transaction changed, and one with a recorded block answer changed, must each be
    # refused.
    check-release-run = {
      runtimeInputs = [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.gnutar
        pkgs.gzip
        pkgs.jq
      ];
      text = ''
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        tar -xzf ${release.release}/${release.archiveName} -C "$work"
        program=$(echo "$work"/verifiable-encryption-*/verifiable-encryption)
        refuse() { echo "REFUSAL LEG FAILED: $*" >&2; exit 1; }
        recorded=0
        for record in ${../release-runs}/*/; do
          recorded=$((recorded + 1))
          name=$(basename "$record")
          echo "== replay of $name"
          "$program" check-run "$record" | tee "$work/replay"
          [ "$(tail -n 1 "$work/replay")" = pass ] || refuse "the replay of $name did not end with pass"
          for line in "body digest" "token name" "policy id" "transaction bytes" "mint entries" "confirmation" "positive lookup: attested" "changed-body lookup: not found"; do
            grep -q "^$line" "$work/replay" || refuse "the replay did not say '$line'"
          done
          echo "== refusal: one byte of the transaction changed"
          mkdir "$work/transaction-altered"
          jq '.ledger_evidence.transaction_bytes |= (.[0:40] + (if .[40:41] == "0" then "1" else "0" end) + .[41:])' \
            "$record/record.json" > "$work/transaction-altered/record.json"
          if message=$("$program" check-run "$work/transaction-altered" 2>&1); then
            refuse "a record with a changed transaction byte was accepted"
          fi
          echo "$message"
          case "$message" in *"transaction bytes"*) ;; *) refuse "the refusal does not name the transaction bytes" ;; esac
          echo "== refusal: a recorded block answer changed"
          mkdir "$work/block-altered"
          jq '(.ledger_evidence.answers[] | select(.request.path == "/block_info") | .response) |= gsub("\"block_height\"[ ]*:[ ]*[0-9]+"; "\"block_height\":0")' \
            "$record/record.json" > "$work/block-altered/record.json"
          cmp -s "$record/record.json" "$work/block-altered/record.json" && refuse "the block answers were not changed"
          if message=$("$program" check-run "$work/block-altered" 2>&1); then
            refuse "a record with a changed block answer was accepted"
          fi
          echo "$message"
          rm -rf "$work/transaction-altered" "$work/block-altered"
        done
        [ "$recorded" -ge 1 ] || refuse "no record is committed under release-runs"
        echo "$recorded recorded run replayed offline"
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

  # The release check starts namespaces, which a host may forbid and a Nix build sandbox grants:
  # its application shows what the built check printed and starts nothing itself. The check of the
  # walkthrough runner starts namespaces too, so its application does the same.
  showBuilt =
    name:
    mkApp name {
      runtimeInputs = [ pkgs.coreutils ];
      text = ''
        cat ${checks.${name}}
      '';
    };
  showRelease = showBuilt "check-release";
  showRunTools = showBuilt "check-run-tools";
in
{
  inherit checks;
  apps =
    builtins.mapAttrs (name: spec: {
      type = "app";
      program = pkgs.lib.getExe (mkApp name spec);
    }) (scripts // networkApps)
    // {
      check-release = {
        type = "app";
        program = pkgs.lib.getExe showRelease;
      };
      check-run-tools = {
        type = "app";
        program = pkgs.lib.getExe showRunTools;
      };
    };
}
