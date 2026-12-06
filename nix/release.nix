# The small-number example as a download: a statically linked program, Lean's
# evaluation of the same values, and one reproducible archive with its checksum file.
{
  pkgs,
  self,
  leanSource,
  cardanoCli,
}:
let
  rustSource = pkgs.lib.fileset.toSource {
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
      ../setup
      ../docs/project/byte-format.md
    ];
  };

  # The one version source of the repository.
  version = pkgs.lib.removeSuffix "\n" (builtins.readFile ../version.txt);
  revision = self.rev or "uncommitted changes";

  archiveName = "verifiable-encryption-x86_64-linux.tar.gz";
  checksumName = "${archiveName}.sha256";

  # glibc linked statically, so the program runs in a root that holds nothing else.
  verifiable-encryption = pkgs.rustPlatform.buildRustPackage {
    pname = "verifiable-encryption";
    inherit version;
    src = rustSource;
    cargoLock.lockFile = ../Cargo.lock;
    # The static C library is named to the final link only: the build scripts of the dependencies
    # are host programs, and a static library on their link path breaks them.
    env.RUSTFLAGS = "-C target-feature=+crt-static -L native=${pkgs.glibc.static}/lib";
    doCheck = false;
  };

  # The history index, a separate program that follows a node from genesis, and the live test that
  # starts local networks and checks the index against the log of the node. Neither is in the archive.
  history-index = pkgs.rustPlatform.buildRustPackage {
    pname = "history-index";
    inherit version;
    src = rustSource;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--package"
      "verifiable-encryption-history"
    ];
    doCheck = false;
  };

  check-mint-tools-live = pkgs.rustPlatform.buildRustPackage {
    pname = "check-mint-tools-live";
    inherit version;
    src = rustSource;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--package"
      "verifiable-encryption-local-network"
    ];
    doCheck = false;
  };

  # The development setup program: phase 1 from the public seed, phase 2 for the released circuit.
  development-setup = pkgs.rustPlatform.buildRustPackage {
    pname = "development-setup";
    inherit version;
    src = rustSource;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--package"
      "verifiable-encryption-setup"
    ];
    doCheck = false;
  };

  # The development keys and their transcripts: both phases, built from the committed settings and
  # manifest alone. Phase 2 reads the phase 1 file the first phase wrote and refuses it unless its
  # checksum is the manifest's.
  development-keys =
    pkgs.runCommand "development-keys" { nativeBuildInputs = [ development-setup ]; }
      ''
        mkdir -p $out
        development-setup phase1 ${../setup/settings.txt} $out
        development-setup phase2 ${../setup/settings.txt} ${../setup/manifest.txt} $out/phase1.bin $out
      '';

  # What Lean evaluates from VerifiableEncryption.Toy, at build time.
  lean-example = pkgs.runCommand "lean-example" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
    export HOME="$TMPDIR"
    cp -r ${leanSource} lean
    chmod -R u+w lean
    cd lean
    lake build >&2
    lake env lean ExampleOutput.lean > $out
  '';

  # What Lean evaluates of the mint-and-burn example from VerifiableEncryption.Toy, at build time.
  lean-example-burn = pkgs.runCommand "lean-example-burn" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
    export HOME="$TMPDIR"
    cp -r ${leanSource} lean
    chmod -R u+w lean
    cd lean
    lake build >&2
    lake env lean ExampleBurnOutput.lean > $out
  '';

  # The sentence every part of a release that carries or loads the development keys says: it is
  # the notice line of the committed settings, the one source of it.
  notice = builtins.head (
    builtins.match ".*\nnotice ([^\n]*)\n.*" (builtins.readFile ../setup/settings.txt)
  );

  # Refuses a file that does not carry the notice, naming the file. Packaging runs it on every text
  # file of the archive; the checks run it on the notes of the prerelease.
  requireNotice = pkgs.writeShellApplication {
    name = "require-notice";
    runtimeInputs = [ pkgs.gnugrep ];
    text = ''
      for file in "$@"; do
        if ! grep -qF ${pkgs.lib.escapeShellArg notice} "$file"; then
          echo "refused: $file does not carry the development keys notice: ${notice}" >&2
          exit 1
        fi
      done
    '';
  };

  # Development keys go only into a test prerelease. The release kind is read from the one version
  # source: the checkout's placeholder (0.0.0, which no tag names) and a version with a -pre.N suffix
  # are accepted; any other version, a final release, is refused before anything is packaged.
  requireTestPrerelease = pkgs.writeShellApplication {
    name = "require-test-prerelease";
    runtimeInputs = [ pkgs.gnugrep ];
    text = ''
      version=$1
      if [ "$version" != 0.0.0 ] && ! printf '%s' "$version" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+-pre\.[0-9]+$'; then
        echo "refused: development keys go only into a test prerelease (a version with a -pre.N suffix); $version is not one" >&2
        exit 1
      fi
    '';
  };

  # The published proof of the honest example and its public inputs: the program run in the
  # layout of the archive, with the randomness of a fixed label, so the same bytes come out every
  # time. Anyone can make a proof of their own with fresh randomness.
  example-proof =
    pkgs.runCommand "example-proof"
      {
        nativeBuildInputs = [
          pkgs.coreutils
          pkgs.xxd
        ];
      }
      ''
        mkdir -p layout/vectors layout/keys $out
        install -m 0755 ${verifiable-encryption}/bin/verifiable-encryption layout/
        install -m 0644 ${../vectors/corpus.json} layout/vectors/corpus.json
        install -m 0644 ${development-keys}/keys/proving-key.bin layout/keys/proving-key.bin
        printf '%s' 'verifiable-encryption example proof, public test randomness, protects nothing' \
          | sha256sum | cut -d' ' -f1 | xxd -r -p > randomness
        layout/verifiable-encryption prove-example --randomness-file randomness \
          $out/proof.bin $out/public-inputs.bin
      '';

  # The Aiken project: its manifest, its lock and its sources. The standard library it names is
  # fetched here by revision and hash, so building the project reads no network.
  onchainSource = pkgs.lib.fileset.toSource {
    root = ../onchain;
    fileset = pkgs.lib.fileset.unions [
      ../onchain/aiken.toml
      ../onchain/aiken.lock
      ../onchain/lib
      ../onchain/validators
    ];
  };
  aikenStandardLibrary = pkgs.fetchFromGitHub {
    owner = "aiken-lang";
    repo = "stdlib";
    rev = "v3.0.0";
    sha256 = "08h9qpnsy6yl8sljahg3fxm8gi4a3ghaqx2q6wnbi2z5af7mck1q";
  };

  # The compiled policy: the blueprint the Aiken compiler writes for the project, without traces.
  # `script` gives the compiler the terminal it writes its errors to, and starts it through the
  # shell of the invoking account: the shell is named here instead.
  compiled-policy =
    pkgs.runCommand "compiled-policy"
      {
        nativeBuildInputs = [
          pkgs.aiken
          pkgs.util-linux
        ];
      }
      ''
        export HOME="$TMPDIR/home"
        mkdir "$HOME"
        cp -r ${onchainSource} onchain
        chmod -R u+w onchain
        mkdir -p onchain/build/packages
        cp -r ${aikenStandardLibrary} onchain/build/packages/aiken-lang-stdlib
        chmod -R u+w onchain/build/packages
        printf '[[packages]]\nname = "aiken-lang/stdlib"\nversion = "v3.0.0"\nsource = "github"\n' \
          > onchain/build/packages/packages.toml
        cd onchain
        SHELL=${pkgs.runtimeShell} script --quiet --return --command "aiken build" /dev/null
        mkdir -p $out
        cp plutus.json $out/recipient-policy.json
      '';

  # The recipient key of the honest example applied to the compiled policy: the program run in the
  # layout of the archive, which prints the policy id and writes the applied script. The packaged
  # policy and its id are what the program makes, not copies of them.
  example-policy =
    pkgs.runCommand "example-policy"
      {
        nativeBuildInputs = [
          pkgs.coreutils
          pkgs.gnused
          pkgs.jq
          pkgs.xxd
        ];
      }
      ''
        mkdir -p layout/keys layout/policy $out
        install -m 0755 ${verifiable-encryption}/bin/verifiable-encryption layout/
        install -m 0644 ${development-keys}/keys/verification-key.bin layout/keys/verification-key.bin
        install -m 0644 ${compiled-policy}/recipient-policy.json layout/policy/recipient-policy.json
        jq -r .honest_example.recipient_public_key.bytes ${../vectors/corpus.json} | xxd -r -p > recipient-key
        layout/verifiable-encryption policy-id recipient-key $out/applied-policy.txt > printed
        sed -n 's/^policy id: //p' printed > $out/policy-id.txt
        [ -s $out/policy-id.txt ]
      '';

  # The program that measures the cost of publishing the policy once as a reference script and of
  # minting under it.
  cost-report-program = pkgs.rustPlatform.buildRustPackage {
    pname = "cost-report";
    inherit version;
    src = rustSource;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--package"
      "verifiable-encryption-onchain-evaluation"
      "--bin"
      "cost-report"
    ];
    doCheck = false;
  };

  # The cost report under a file of protocol parameters: the script published is the packaged
  # applied policy, rebuilt here from the compiled policy and the example key and refused unless it
  # is byte for byte the packaged one. The build fails when a figure is above its limit.
  mkCostReport =
    { protocolParameters }:
    pkgs.runCommand "cost-report" { nativeBuildInputs = [ cost-report-program ]; } ''
      mkdir -p $out
      cost-report ${compiled-policy}/recipient-policy.json \
        ${development-keys}/keys/verification-key.bin \
        ${example-proof}/proof.bin ${example-proof}/public-inputs.bin \
        ${example-policy}/applied-policy.txt ${protocolParameters} \
        ${pkgs.lib.escapeShellArg revision} $out
    '';
  cost-report = mkCostReport { protocolParameters = ../protocol-parameters/preprod-epoch-329.json; };

  # The same report under parameters whose transaction size limit is one thousand bytes. It must not
  # build, and it must say which limit the figure is above.
  tightened-parameters =
    pkgs.runCommand "tightened-parameters" { nativeBuildInputs = [ pkgs.jq ]; } ''
      jq '.parameters.max_tx_size = 1000' ${../protocol-parameters/preprod-epoch-329.json} > $out
    '';
  cost-report-above-a-limit-fails = pkgs.testers.testBuildFailure (mkCostReport {
    protocolParameters = tightened-parameters;
  });

  # The pinned cardano-cli the commands call, made to run in a root that holds nothing else. The
  # tool is a dynamically linked program of the Nix store, so it travels with the shared libraries
  # it names, found by walking what each file needs through the search directories it carries, and
  # with the loader of its C library. A static launcher beside them, the only file the commands
  # call, starts the loader with the carried libraries and nothing else: the tool and every library
  # are given a search directory inside the carried directory, so a library missing from it fails
  # at once instead of being found in the store.
  cardano-cli-launcher =
    pkgs.runCommand "cardano-cli-launcher"
      {
        nativeBuildInputs = [ pkgs.gcc ];
        source = ./cardano-cli-launcher.c;
      }
      ''
        mkdir -p $out
        gcc -O2 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pie -no-pie -Wall -Werror -o $out/cardano-cli $source
      '';

  carried-cardano-cli =
    pkgs.runCommand "carried-cardano-cli"
      {
        nativeBuildInputs = [
          pkgs.patchelf
          pkgs.coreutils
          pkgs.findutils
          pkgs.gnugrep
        ];
      }
      ''
        tool=${cardanoCli}/bin/cardano-cli
        mkdir -p $out/lib
        install -m 0755 "$tool" $out/cardano-cli
        chmod u+w $out/cardano-cli
        loader=$(patchelf --print-interpreter "$tool")
        install -m 0755 "$loader" $out/lib/ld-linux-x86-64.so.2
        search=$(patchelf --print-rpath "$tool" | tr ':' ' ')
        pending=$(patchelf --print-needed "$tool")
        carried=" ld-linux-x86-64.so.2 "
        while [ -n "$pending" ]; do
          name=$(printf '%s\n' "$pending" | head -n 1)
          pending=$(printf '%s\n' "$pending" | tail -n +2)
          case "$carried" in *" $name "*) continue ;; esac
          found=""
          for directory in $search; do
            if [ -e "$directory/$name" ]; then found="$directory/$name"; break; fi
          done
          if [ -z "$found" ]; then
            echo "carried-cardano-cli: no search directory of the tool holds $name" >&2
            exit 1
          fi
          install -m 0644 "$(readlink -f "$found")" "$out/lib/$name"
          chmod u+w "$out/lib/$name"
          carried="$carried$name "
          pending=$(printf '%s\n%s\n' "$pending" "$(patchelf --print-needed "$out/lib/$name")")
          pending=$(printf '%s\n' "$pending" | grep -v '^$' || true)
        done
        for library in $out/lib/*.so*; do
          case "$library" in */ld-linux-x86-64.so.2) continue ;; esac
          patchelf --set-rpath '$ORIGIN' "$library"
        done
        patchelf --set-rpath '$ORIGIN/lib' $out/cardano-cli
        # The loader is started by the launcher and named by no absolute path: the interpreter the
        # tool and the C library carry is a relative name that is never followed.
        patchelf --set-interpreter lib/ld-linux-x86-64.so.2 $out/cardano-cli
        patchelf --set-interpreter lib/ld-linux-x86-64.so.2 $out/lib/libc.so.6
        # The tool and its libraries name the store nowhere any more.
        for file in $out/cardano-cli $out/lib/*; do
          if patchelf --print-rpath "$file" 2>/dev/null | grep -q /nix/store; then
            echo "carried-cardano-cli: $file still names the store" >&2
            exit 1
          fi
          if patchelf --print-interpreter "$file" 2>/dev/null | grep -q "^/"; then
            echo "carried-cardano-cli: $file names an interpreter by an absolute path" >&2
            exit 1
          fi
        done
      '';

  # Fixed ordering, times and owners, and no name or time in the compressed stream. The text of
  # the instructions is a parameter so that a check can package without the notice and require the
  # packaging to fail.
  mkRelease =
    {
      instructions,
      releaseVersion ? version,
    }:
    let
      directory = "verifiable-encryption-${releaseVersion}-x86_64-linux";
    in
    pkgs.runCommand "verifiable-encryption-release"
      {
        nativeBuildInputs = [
          pkgs.gnutar
          pkgs.gzip
          pkgs.coreutils
          requireNotice
          requireTestPrerelease
        ];
      }
      ''
        require-test-prerelease ${pkgs.lib.escapeShellArg releaseVersion}
        mkdir -p stage/${directory} $out
        install -m 0755 ${verifiable-encryption}/bin/verifiable-encryption stage/${directory}/
        install -m 0644 ${instructions} stage/${directory}/INSTALL.txt
        install -m 0644 ${../docs/project/byte-format.md} stage/${directory}/byte-format.md
        install -m 0644 ${../docs/walkthrough.md} stage/${directory}/WALKTHROUGH.md
        # The recorded runs: every file under release-runs/, read-only for others, as the archive's files are.
        mkdir -p stage/${directory}/release-runs
        cp -r ${../release-runs}/. stage/${directory}/release-runs/
        chmod -R u+w stage/${directory}/release-runs
        find stage/${directory}/release-runs -type d -exec chmod 0755 {} +
        find stage/${directory}/release-runs -type f -exec chmod 0644 {} +
        mkdir -p stage/${directory}/vectors/independent
        install -m 0644 ${../vectors/corpus.json} stage/${directory}/vectors/corpus.json
        for answer in ${../vectors/independent}/*.json; do
          install -m 0644 "$answer" stage/${directory}/vectors/independent/
        done
        mkdir -p stage/${directory}/keys stage/${directory}/setup stage/${directory}/example
        install -m 0644 ${development-keys}/keys/proving-key.bin stage/${directory}/keys/
        install -m 0644 ${development-keys}/keys/verification-key.bin stage/${directory}/keys/
        install -m 0644 ${../setup/manifest.txt} stage/${directory}/manifest.txt
        install -m 0644 ${../setup/settings.txt} stage/${directory}/setup/settings.txt
        install -m 0644 ${../setup/transcript-phase1.txt} stage/${directory}/setup/transcript-phase1.txt
        install -m 0644 ${../setup/transcript-phase2.txt} stage/${directory}/setup/transcript-phase2.txt
        install -m 0644 ${example-proof}/proof.bin stage/${directory}/example/proof.bin
        install -m 0644 ${example-proof}/public-inputs.bin stage/${directory}/example/public-inputs.bin
        install -m 0644 ${example-policy}/applied-policy.txt stage/${directory}/example/applied-policy.txt
        install -m 0644 ${example-policy}/policy-id.txt stage/${directory}/example/policy-id.txt
        mkdir -p stage/${directory}/example/cost-report
        for shipped in cost-report.txt publication-transaction.txt mint-transaction.txt always-refusing-script.txt; do
          install -m 0644 ${cost-report}/$shipped stage/${directory}/example/cost-report/$shipped
        done
        mkdir -p stage/${directory}/policy
        install -m 0644 ${compiled-policy}/recipient-policy.json stage/${directory}/policy/recipient-policy.json
        mkdir -p stage/${directory}/tools/cardano-cli-files/lib
        install -m 0755 ${cardano-cli-launcher}/cardano-cli stage/${directory}/tools/cardano-cli
        install -m 0755 ${carried-cardano-cli}/cardano-cli stage/${directory}/tools/cardano-cli-files/cardano-cli
        for library in ${carried-cardano-cli}/lib/*; do
          install -m 0755 "$library" stage/${directory}/tools/cardano-cli-files/lib/
        done
        install -m 0644 ${../LICENSE} stage/${directory}/LICENSE
        printf 'version: %s\nrevision: %s\n' ${pkgs.lib.escapeShellArg releaseVersion} ${pkgs.lib.escapeShellArg revision} \
          > stage/${directory}/VERSION
        chmod 0644 stage/${directory}/VERSION
        require-notice stage/${directory}/INSTALL.txt stage/${directory}/WALKTHROUGH.md stage/${directory}/manifest.txt \
          stage/${directory}/release-runs/*/record.json \
          stage/${directory}/setup/settings.txt stage/${directory}/setup/transcript-phase1.txt \
          stage/${directory}/setup/transcript-phase2.txt
        tar --create --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
          --directory stage ${directory} | gzip -n -9 > $out/${archiveName}
        (cd $out && sha256sum ${archiveName} > ${checksumName})
      '';

  release = mkRelease { instructions = ./INSTALL.txt; };

  # The same packaging as a test prerelease, which is accepted, and as a final release, which must
  # not build.
  release-as-a-test-prerelease = mkRelease {
    instructions = ./INSTALL.txt;
    releaseVersion = "0.1.0-pre.3";
  };
  release-as-a-final-release = mkRelease {
    instructions = ./INSTALL.txt;
    releaseVersion = "0.1.0";
  };
  packaging-as-a-final-release-fails = pkgs.testers.testBuildFailure release-as-a-final-release;

  # The same packaging with the notice taken out of the instructions. It must not build.
  release-without-notice = mkRelease {
    instructions = pkgs.writeText "INSTALL.txt" (
      builtins.replaceStrings [ notice ] [ "(removed)" ] (builtins.readFile ./INSTALL.txt)
    );
  };
  packaging-without-notice-fails = pkgs.testers.testBuildFailure release-without-notice;

in
{
  inherit
    rustSource
    archiveName
    checksumName
    history-index
    check-mint-tools-live
    cardano-cli-launcher
    carried-cardano-cli
    verifiable-encryption
    development-setup
    development-keys
    example-proof
    compiled-policy
    example-policy
    cost-report
    cost-report-above-a-limit-fails
    onchainSource
    aikenStandardLibrary
    lean-example
    lean-example-burn
    notice
    requireNotice
    release
    release-as-a-test-prerelease
    packaging-without-notice-fails
    packaging-as-a-final-release-fails
    ;
}
