# The small-number example as a download: a statically linked program, Lean's
# evaluation of the same values, and one reproducible archive with its checksum file.
{
  pkgs,
  self,
  leanSource,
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
    buildInputs = [ pkgs.glibc.static ];
    env.RUSTFLAGS = "-C target-feature=+crt-static";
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

  # Fixed ordering, times and owners, and no name or time in the compressed stream.
  release =
    let
      directory = "verifiable-encryption-${version}-x86_64-linux";
    in
    pkgs.runCommand "verifiable-encryption-release"
      {
        nativeBuildInputs = [
          pkgs.gnutar
          pkgs.gzip
          pkgs.coreutils
        ];
      }
      ''
        mkdir -p stage/${directory} $out
        install -m 0755 ${verifiable-encryption}/bin/verifiable-encryption stage/${directory}/
        install -m 0644 ${./INSTALL.txt} stage/${directory}/INSTALL.txt
        install -m 0644 ${../docs/project/byte-format.md} stage/${directory}/byte-format.md
        mkdir -p stage/${directory}/vectors/independent
        install -m 0644 ${../vectors/corpus.json} stage/${directory}/vectors/corpus.json
        for answer in ${../vectors/independent}/*.json; do
          install -m 0644 "$answer" stage/${directory}/vectors/independent/
        done
        install -m 0644 ${../LICENSE} stage/${directory}/LICENSE
        printf 'version: %s\nrevision: %s\n' ${pkgs.lib.escapeShellArg version} ${pkgs.lib.escapeShellArg revision} \
          > stage/${directory}/VERSION
        chmod 0644 stage/${directory}/VERSION
        tar --create --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
          --directory stage ${directory} | gzip -n -9 > $out/${archiveName}
        (cd $out && sha256sum ${archiveName} > ${checksumName})
      '';
in
{
  inherit
    rustSource
    archiveName
    checksumName
    verifiable-encryption
    development-setup
    development-keys
    lean-example
    release
    ;
}
