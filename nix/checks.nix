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

  # The crate with its tests, the checkout-only vector generator and the vectors.
  rustCheckSource = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../rustfmt.toml
      ../src
      ../tests
      ../examples
      ../vectors
      ../docs/project/worked-example.md
    ];
  };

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
  '';

  # The one clean-root runner and the one comparison, shared by the release check and the
  # published check.
  cleanRoot = pkgs.writeShellApplication {
    name = "clean-root";
    runtimeInputs = [ pkgs.coreutils ];
    # An empty environment, and a root that holds only what the caller unpacked into it:
    # no store, no checkout, no build tools.
    text = ''
      root=$1
      shift
      exec ${pkgs.coreutils}/bin/env -i ${pkgs.lib.getExe pkgs.bubblewrap} \
        --unshare-all --die-with-parent --clearenv \
        --ro-bind "$root" / --chdir / "$@"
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
  # root, and prints what the program prints there.
  runArchive = pkgs.writeShellApplication {
    name = "run-archive";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnutar
      pkgs.gzip
    ];
    text = ''
      dir=$1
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
      ${pkgs.lib.getExe cleanRoot} "$work/root" "/$top/verifiable-encryption" example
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

  # Apps that need the network: not flake checks.
  networkApps = {
    check-published = publishedCheck false;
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

    rust-test = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.gcc
      ];
      text = ''
        ${rustWorkDirectory}
        cargo test --locked --offline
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

    rust-clippy = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustc
        pkgs.clippy
        pkgs.gcc
      ];
      text = ''
        ${rustWorkDirectory}
        cargo clippy --locked --offline --all-targets -- -D warnings
      '';
    };

    rust-format = {
      runtimeInputs = [
        pkgs.cargo
        pkgs.rustfmt
      ];
      text = ''
        ${rustWorkDirectory}
        cargo fmt --check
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
        pkgs.gnugrep
        pkgs.gnused
        pkgs.gnutar
        pkgs.gzip
      ];
      text = ''
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        expected=${release.lean-example}
        archive=${release.release}
        compare=${pkgs.lib.getExe compareExample}
        clean_root=${pkgs.lib.getExe cleanRoot}
        run_archive=${pkgs.lib.getExe runArchive}
        refuse() { echo "REFUSAL LEG FAILED: $*" >&2; exit 1; }

        echo "== the archive holds the executable, instructions, licence and version file"
        listing=$(tar -tzf "$archive/${release.archiveName}")
        echo "$listing"
        for entry in verifiable-encryption INSTALL.txt LICENSE VERSION; do
          echo "$listing" | grep -q "/$entry$" || refuse "the archive lacks $entry"
        done
        tar -xzOf "$archive/${release.archiveName}" --wildcards '*/VERSION' | tee "$work/version-file"
        grep -qx "version: $(cat ${../version.txt})" "$work/version-file" \
          || refuse "the version file does not carry the repository's version"
        grep -q '^revision: .' "$work/version-file" || refuse "the version file names no revision"

        echo "== the download, checked, unpacked and run in a clean root"
        "$run_archive" "$archive" > "$work/program-output"
        cat "$work/program-output"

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
  # its application shows what the built check printed and starts nothing itself.
  showRelease = mkApp "check-release" {
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      cat ${checks.check-release}
    '';
  };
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
    };
}
