//! `prove-example` and `verify-proof`, run as the built program. The keys of the archive sit beside
//! the program; in a build directory there are none, so these tests cover what does not need them:
//! the notice every command that loads the keys begins with, and the refusal of each input that is
//! not a proof or public inputs, before any key is read. The proofs themselves, the refusals of
//! false public inputs and the byte-identical example proof are checked by `check-release` against
//! the archive.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

/// The sentence the issue fixes, typed here and nowhere else in the tests.
const NOTICE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-proof-commands-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(arguments: &[&Path]) -> Output {
    Command::new(PROGRAM).args(arguments).output().unwrap()
}

fn words(arguments: &[&str]) -> Output {
    Command::new(PROGRAM).args(arguments).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn the_usage_lists_both_commands() {
    let output = words(&[]);
    assert!(!output.status.success());
    let message = text(&output.stderr);
    assert!(
        message.contains("prove-example [--randomness-file FILE] PROOF-FILE PUBLIC-INPUTS-FILE")
    );
    assert!(message.contains("verify-proof PROOF-FILE PUBLIC-INPUTS-FILE"));
}

#[test]
fn both_commands_print_the_notice_before_they_look_for_the_keys() {
    let scratch = Scratch::new("notice");
    let proof = scratch.write("proof", &[0u8; 192]);
    let public = scratch.write("public", &[0u8; 192]);
    let made_proof = scratch.path("made-proof");
    let made_public = scratch.path("made-public");

    // No keys sit beside a test build: each command says so, after the notice, and writes nothing.
    let prove = run(&[Path::new("prove-example"), &made_proof, &made_public]);
    assert!(!prove.status.success());
    assert_eq!(text(&prove.stdout).lines().next(), Some(NOTICE));
    assert!(
        text(&prove.stderr).contains("verifiable-encryption: cannot read"),
        "{}",
        text(&prove.stderr)
    );
    assert!(!made_proof.exists() && !made_public.exists());

    // A proof file of the right length, public inputs of six zero words and no verification key.
    let verify = run(&[Path::new("verify-proof"), &proof, &public]);
    assert!(!verify.status.success());
    assert_eq!(text(&verify.stdout).lines().next(), Some(NOTICE));
}

#[test]
fn verify_proof_refuses_each_input_that_is_not_a_proof_or_public_inputs() {
    let scratch = Scratch::new("inputs");
    let proof = scratch.write("proof", &[0u8; 192]);
    let public = scratch.write("public", &[0u8; 192]);
    let verify = |proof: &Path, public: &Path| run(&[Path::new("verify-proof"), proof, public]);

    let short_proof = scratch.write("short-proof", &[0u8; 191]);
    let output = verify(&short_proof, &public);
    assert!(!output.status.success());
    assert_eq!(text(&output.stdout).lines().next(), Some(NOTICE));
    assert!(
        text(&output.stderr).contains("proof file: wrong length, 191 bytes where a proof has 192"),
        "{}",
        text(&output.stderr)
    );

    let long_proof = scratch.write("long-proof", &[0u8; 193]);
    assert!(text(&verify(&long_proof, &public).stderr).contains("193 bytes where a proof has 192"));

    let short_public = scratch.write("short-public", &[0u8; 191]);
    assert!(text(&verify(&proof, &short_public).stderr)
        .contains("public inputs file: wrong length, 191 bytes where six words have 192"));

    // The modulus itself, in each of the six words.
    let modulus = [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ];
    for index in 0..6 {
        let mut bytes = vec![0u8; 192];
        bytes[32 * index..32 * index + 32].copy_from_slice(&modulus);
        let file = scratch.write("modulus-public", &bytes);
        let message = text(&verify(&proof, &file).stderr);
        assert!(
            message.contains(&format!(
                "public inputs file: word {} is at or above the field modulus",
                index + 1
            )),
            "word {}: {message}",
            index + 1
        );
    }

    // A proof file of the right length whose bytes are not three points.
    let output = verify(&proof, &public);
    assert!(
        text(&output.stderr).contains("proof file: not a proof"),
        "{}",
        text(&output.stderr)
    );

    // A file that cannot be read.
    let missing = scratch.path("missing");
    let output = verify(&missing, &public);
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("cannot read"));
}

#[test]
fn prove_example_refuses_a_randomness_file_that_is_not_32_bytes() {
    let scratch = Scratch::new("randomness");
    let short = scratch.write("randomness", &[7u8; 31]);
    let proof = scratch.path("proof");
    let public = scratch.path("public");
    let output = run(&[
        Path::new("prove-example"),
        Path::new("--randomness-file"),
        &short,
        &proof,
        &public,
    ]);
    assert!(!output.status.success());
    assert_eq!(text(&output.stdout).lines().next(), Some(NOTICE));
    assert!(
        text(&output.stderr)
            .contains("randomness file: wrong length, 31 bytes where the proof randomness has 32"),
        "{}",
        text(&output.stderr)
    );
    assert!(!proof.exists() && !public.exists());
}

#[test]
fn prove_example_refuses_one_file_for_the_proof_and_the_public_inputs() {
    let scratch = Scratch::new("aliased");
    let same = scratch.path("both");
    let linked = scratch.path("linked");
    scratch.write("existing", b"kept");
    std::os::unix::fs::symlink(scratch.path("existing"), &linked).unwrap();
    let existing = scratch.path("existing");
    let dotted = scratch.0.join(".").join("both");
    for (proof, public) in [(&same, &same), (&same, &dotted), (&existing, &linked)] {
        let output = run(&[Path::new("prove-example"), proof, public]);
        assert!(!output.status.success());
        assert_eq!(text(&output.stdout).lines().next(), Some(NOTICE));
        assert!(
            text(&output.stderr)
                .contains("are the same file; the proof and its public inputs need two files"),
            "{}: {}",
            proof.display(),
            text(&output.stderr)
        );
    }
    assert!(!same.exists(), "nothing was written");
    assert_eq!(std::fs::read(&existing).unwrap(), b"kept");
}

#[test]
fn two_output_files_are_written_together_or_not_at_all() {
    use verifiable_encryption::proving::write_both;
    let scratch = Scratch::new("both-or-neither");
    let (a, b) = (scratch.path("a"), scratch.path("b"));
    write_both((&a, b"first"), (&b, b"second")).unwrap();
    assert_eq!(std::fs::read(&a).unwrap(), b"first");
    assert_eq!(std::fs::read(&b).unwrap(), b"second");

    // One file named twice, plainly and through the directory it sits in: refused before anything is
    // written.
    let same = scratch.path("same");
    let dotted = scratch.0.join(".").join("same");
    for second in [&same, &dotted] {
        let message = write_both((&same, b"first"), (second, b"second")).unwrap_err();
        assert!(message.contains("are the same file"), "{message}");
    }
    assert!(!same.exists());

    // The second file cannot be created: its directory is missing. The first is not left behind.
    let (c, missing) = (
        scratch.path("c"),
        scratch.path("no-such-directory").join("d"),
    );
    assert!(write_both((&c, b"first"), (&missing, b"second")).is_err());
    assert!(!c.exists());

    // The second destination is a directory: it cannot be replaced by a file. The first file, which
    // was moved into place before, is removed again, and no temporary file stays.
    let (e, directory) = (scratch.path("e"), scratch.path("directory"));
    std::fs::create_dir(&directory).unwrap();
    assert!(write_both((&e, b"first"), (&directory, b"second")).is_err());
    assert!(!e.exists());
    let leftovers: Vec<_> = std::fs::read_dir(&scratch.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".partial"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
