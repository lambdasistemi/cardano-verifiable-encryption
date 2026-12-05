//! `encrypt-prove` and `decrypt`, run as the built program from a staged archive directory: the
//! program, the manifest and the development keys side by side, as the archive lays them out. The
//! keys are the `development-keys` package, named by `VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS`; a
//! test that needs them fails without it.
//!
//! What is checked here: the complete flow with fresh randomness, the refusals by exit status and
//! absent output files, the commands that are not there (an option that would supply a salt, a
//! scalar or proof randomness), what the commands say, and that the program the archive ships does
//! not carry the test entry point.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-encrypt-decrypt-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).unwrap()
    }

    /// The files in the working directory (the archive directory is not among them).
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "archive")
            .collect();
        names.sort();
        names
    }

    /// The program from a staged archive directory, run in the working directory.
    fn run(&self, arguments: &[&str]) -> Output {
        // A program copied a moment ago can still be held open for writing by a child that another
        // test forked in that moment: the system says so with "text file busy" and the start is retried.
        for _ in 0..100 {
            match Command::new(self.path("archive/verifiable-encryption"))
                .current_dir(&self.0)
                .args(arguments)
                .output()
            {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other.expect("the program starts"),
            }
        }
        panic!("the program is still busy after five seconds")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A working directory with the archive directory inside it: the program, the manifest and,
/// when asked for, the keys.
fn staged(with_keys: bool) -> Scratch {
    let scratch = Scratch::new();
    let archive = scratch.path("archive");
    std::fs::create_dir(&archive).unwrap();
    let program = archive.join("verifiable-encryption");
    std::fs::copy(PROGRAM, &program).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/setup/manifest.txt"),
        archive.join("manifest.txt"),
    )
    .unwrap();
    if with_keys {
        let keys = std::env::var_os("VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS").expect(
            "VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS must name the development-keys package",
        );
        std::fs::create_dir(archive.join("keys")).unwrap();
        for name in ["proving-key.bin", "verification-key.bin"] {
            let copy = archive.join("keys").join(name);
            std::fs::copy(Path::new(&keys).join("keys").join(name), &copy).unwrap();
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    scratch
}

fn describe(output: &Output) -> String {
    format!(
        "status {:?}, stdout {:?}, stderr {:?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn succeeded(output: Output) -> Output {
    assert!(output.status.success(), "{}", describe(&output));
    output
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Neither the bytes nor their hexadecimal text appear in anything the program said.
fn assert_not_said(output: &Output, secret: &[u8], what: &str) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !contains(stream, secret),
            "{what} said: {}",
            describe(output)
        );
        assert!(
            !contains(stream, hex(secret).as_bytes()),
            "{what} said in hexadecimal: {}",
            describe(output)
        );
    }
}

/// A message that ends in zero bytes and is long enough to be told from its surroundings.
const MESSAGE: &[u8] = b"the file the sender encrypts: 3 final zeros\0\0\0";

/// The key pair, the salted hash and the record of `MESSAGE`, made by the built program.
fn prepared(scratch: &Scratch) {
    scratch.write("message", MESSAGE);
    succeeded(scratch.run(&["keygen", "secret.key", "public.key"]));
    succeeded(scratch.run(&["prepare-hash", "message", "record", "hash"]));
}

const ENCRYPT: [&str; 8] = [
    "encrypt-prove",
    "public.key",
    "message",
    "record",
    "hash",
    "ciphertext",
    "proof",
    "public-inputs",
];

#[test]
fn the_usage_lists_both_commands_in_the_argument_order_of_the_contract() {
    let scratch = staged(false);
    let output = scratch.run(&[]);
    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(
        message.contains(
            "verifiable-encryption encrypt-prove RECIPIENT-KEY-FILE MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE CIPHERTEXT-FILE PROOF-FILE PUBLIC-INPUTS-FILE"
        ),
        "{message}"
    );
    assert!(
        message.contains(
            "verifiable-encryption decrypt SECRET-KEY-FILE CIPHERTEXT-FILE PLAINTEXT-HASH-FILE MESSAGE-FILE"
        ),
        "{message}"
    );
}

#[test]
fn the_whole_flow_with_fresh_randomness_proves_verifies_and_returns_the_exact_bytes() {
    let scratch = staged(true);
    prepared(&scratch);
    let encrypted = succeeded(scratch.run(&ENCRYPT));
    for (file, length) in [("ciphertext", 224), ("proof", 192), ("public-inputs", 192)] {
        assert_eq!(scratch.read(file).len(), length, "{file}");
    }
    // Anyone verifies the proof against the public inputs.
    let verified = succeeded(scratch.run(&["verify-proof", "proof", "public-inputs"]));
    assert!(String::from_utf8_lossy(&verified.stdout).contains("proof accepted"));
    // The public inputs end with the published hash; they begin with the recipient's key.
    assert_eq!(
        scratch.read("public-inputs")[..64],
        scratch.read("public.key")
    );
    assert_eq!(scratch.read("public-inputs")[160..], scratch.read("hash"));
    assert_eq!(
        scratch.read("public-inputs")[64..128],
        scratch.read("ciphertext")[..64]
    );
    // The key holder gets the original file back, final zero bytes included.
    succeeded(scratch.run(&["decrypt", "secret.key", "ciphertext", "hash", "recovered"]));
    assert_eq!(scratch.read("recovered"), MESSAGE);

    // Nothing the commands said holds a secret; no public file holds a secret either.
    let secret = scratch.read("secret.key");
    let record = scratch.read("record");
    let salt = &record[8..];
    assert_not_said(&encrypted, &secret, "encrypt-prove");
    assert_not_said(&encrypted, salt, "encrypt-prove");
    assert_not_said(&encrypted, MESSAGE, "encrypt-prove");
    for public in ["public.key", "hash", "ciphertext", "proof", "public-inputs"] {
        let bytes = scratch.read(public);
        for (name, hidden) in [
            ("secret key", &secret[..]),
            ("salt", salt),
            ("message", MESSAGE),
        ] {
            assert!(!contains(&bytes, hidden), "{public} holds the {name}");
        }
    }
}

#[test]
fn the_same_inputs_encrypted_twice_give_the_same_hash_and_two_different_ciphertexts() {
    let scratch = staged(true);
    prepared(&scratch);
    succeeded(scratch.run(&ENCRYPT));
    let mut again = ENCRYPT;
    again[5..].copy_from_slice(&["ciphertext-2", "proof-2", "public-inputs-2"]);
    succeeded(scratch.run(&again));
    assert_ne!(scratch.read("ciphertext"), scratch.read("ciphertext-2"));
    assert_ne!(scratch.read("proof"), scratch.read("proof-2"));
    assert_eq!(
        scratch.read("public-inputs")[160..],
        scratch.read("public-inputs-2")[160..]
    );
    for suffix in ["", "-2"] {
        succeeded(scratch.run(&[
            "verify-proof",
            &format!("proof{suffix}"),
            &format!("public-inputs{suffix}"),
        ]));
    }
}

#[test]
fn a_hash_for_another_message_or_another_salt_is_refused_with_none_of_the_three_files() {
    let scratch = staged(true);
    prepared(&scratch);
    // The hash of the same bytes under another salt, and the hash of other bytes.
    scratch.write("other-message", b"another message entirely");
    succeeded(scratch.run(&["prepare-hash", "message", "other-record", "other-salt-hash"]));
    succeeded(scratch.run(&[
        "prepare-hash",
        "other-message",
        "third-record",
        "other-message-hash",
    ]));
    let before = scratch.names();
    for wrong in ["other-salt-hash", "other-message-hash"] {
        let mut arguments = ENCRYPT;
        arguments[4] = wrong;
        let output = scratch.run(&arguments);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{wrong}: {}",
            describe(&output)
        );
        let message = stderr(&output);
        assert!(
            message.contains("plaintext hash") && message.contains("does not match"),
            "{wrong}: {message}"
        );
        assert_eq!(scratch.names(), before, "{wrong}");
    }
    // Control: with its own hash the same files are accepted, so the refusals are the hash's doing.
    succeeded(scratch.run(&ENCRYPT));
    assert_eq!(scratch.read("ciphertext").len(), 224);
}

#[test]
fn a_manifest_that_does_not_name_the_proving_key_is_refused_naming_the_manifest() {
    let scratch = staged(true);
    prepared(&scratch);
    let mut key = scratch.read("archive/keys/proving-key.bin");
    key[200] ^= 1;
    std::fs::write(scratch.path("archive/keys/proving-key.bin"), key).unwrap();
    let before = scratch.names();
    let output = scratch.run(&ENCRYPT);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert!(
        stderr(&output).contains("manifest"),
        "{}",
        describe(&output)
    );
    assert_eq!(scratch.names(), before);
}

#[test]
fn decrypt_with_another_secret_key_or_another_hash_exits_nonzero_and_leaves_no_message_file() {
    let scratch = staged(true);
    prepared(&scratch);
    succeeded(scratch.run(&ENCRYPT));
    succeeded(scratch.run(&["keygen", "other-secret.key", "other-public.key"]));
    succeeded(scratch.run(&["prepare-hash", "message", "another-record", "another-hash"]));
    let before = scratch.names();
    for (secret, hash) in [("other-secret.key", "hash"), ("secret.key", "another-hash")] {
        let output = scratch.run(&["decrypt", secret, "ciphertext", hash, "recovered"]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{secret} {hash}: {}",
            describe(&output)
        );
        assert!(!scratch.path("recovered").exists());
        assert_eq!(scratch.names(), before);
        // The refusal does not reveal the plaintext.
        assert_not_said(&output, MESSAGE, "decrypt");
    }
    // Control: the right pair is accepted.
    succeeded(scratch.run(&["decrypt", "secret.key", "ciphertext", "hash", "recovered"]));
    assert_eq!(scratch.read("recovered"), MESSAGE);
}

#[test]
fn decrypt_says_nothing_of_the_secret_key_or_the_message() {
    let scratch = staged(true);
    prepared(&scratch);
    succeeded(scratch.run(&ENCRYPT));
    let output =
        succeeded(scratch.run(&["decrypt", "secret.key", "ciphertext", "hash", "recovered"]));
    assert_not_said(&output, &scratch.read("secret.key"), "decrypt");
    assert_not_said(&output, MESSAGE, "decrypt");
}

#[test]
fn no_existing_file_is_replaced_by_either_command() {
    let scratch = staged(true);
    prepared(&scratch);
    for existing in ["ciphertext", "proof", "public-inputs"] {
        let before = scratch.names();
        scratch.write(existing, b"precious");
        let output = scratch.run(&ENCRYPT);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{existing}: {}",
            describe(&output)
        );
        assert_eq!(scratch.read(existing), b"precious");
        let mut expected = before.clone();
        expected.push(existing.to_string());
        expected.sort();
        assert_eq!(scratch.names(), expected, "{existing}");
        std::fs::remove_file(scratch.path(existing)).unwrap();
    }
    succeeded(scratch.run(&ENCRYPT));
    scratch.write("recovered", b"precious");
    let output = scratch.run(&["decrypt", "secret.key", "ciphertext", "hash", "recovered"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(scratch.read("recovered"), b"precious");
}

/// The words that would supply what only the operating system may supply.
const OPTIONS: [&str; 9] = [
    "--salt",
    "--salt=00",
    "--ephemeral-scalar",
    "--scalar=00",
    "--randomness-file",
    "--seed",
    "--proof-randomness=00",
    "--entropy",
    "--",
];

#[test]
fn no_option_supplies_a_salt_a_scalar_or_proof_randomness_and_a_refusal_writes_no_file() {
    let scratch = staged(true);
    prepared(&scratch);
    let before = scratch.names();
    for option in OPTIONS {
        // The option in every position of the command and as a value in the middle.
        for position in 1..=ENCRYPT.len() {
            let mut arguments: Vec<&str> = ENCRYPT.to_vec();
            arguments.insert(position, option);
            let output = scratch.run(&arguments);
            assert_eq!(
                output.status.code(),
                Some(1),
                "{arguments:?}: {}",
                describe(&output)
            );
            assert!(
                stderr(&output).contains("usage:"),
                "{arguments:?}: {}",
                describe(&output)
            );
            assert_eq!(scratch.names(), before, "{arguments:?}");
        }
        let mut arguments: Vec<&str> = ENCRYPT.to_vec();
        arguments[6] = option;
        let output = scratch.run(&arguments);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{arguments:?}: {}",
            describe(&output)
        );
        assert_eq!(scratch.names(), before, "{arguments:?}");
        let decrypt = scratch.run(&["decrypt", option, "ciphertext", "hash", "recovered"]);
        assert_eq!(decrypt.status.code(), Some(1), "{}", describe(&decrypt));
        assert!(!scratch.path("recovered").exists());
    }
    // Control: without an option the same command is accepted, so the refusals are the option's doing.
    succeeded(scratch.run(&ENCRYPT));
}

#[test]
fn the_program_has_no_command_for_the_test_entry_point() {
    let scratch = staged(false);
    for command in [
        "check-encryption",
        "encrypt-with",
        "encrypt-prove-with-values",
    ] {
        let output = scratch.run(&[command, "archive", "corpus.json"]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{command}: {}",
            describe(&output)
        );
        assert!(stderr(&output).contains("usage:"), "{command}");
    }
}

/// The checkout-only test entry point, built beside the program by `cargo test`.
fn test_entry_point() -> PathBuf {
    Path::new(PROGRAM)
        .parent()
        .unwrap()
        .join("examples")
        .join("check-encryption")
}

/// Every file under the directory that carries the bytes.
fn carriers(directory: &Path, words: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(carriers(&path, words));
        } else if contains(&std::fs::read(&path).unwrap(), words) {
            found.push(path);
        }
    }
    found.sort();
    found
}

#[test]
fn nothing_in_the_archive_directory_carries_the_test_entry_point_and_the_search_finds_it_where_it_is(
) {
    // The words are the first line the entry point prints, whatever it is given.
    let said = Command::new(test_entry_point()).output().unwrap();
    let first_line = String::from_utf8_lossy(&said.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let words = first_line.as_bytes();
    assert!(
        words.len() > 20,
        "the entry point names itself: {first_line:?}"
    );
    // Control: the search finds the words in the entry point itself, so that their absence below means something.
    let entry_point = std::fs::read(test_entry_point()).expect(
        "the test entry point is built beside the program: cargo builds examples with the tests",
    );
    assert!(
        contains(&entry_point, words),
        "the words are in the test entry point"
    );
    // The archive directory as the archive lays it out: the program, the manifest, the keys.
    let scratch = staged(true);
    let archive = scratch.path("archive");
    assert_eq!(
        carriers(&archive, words),
        Vec::<PathBuf>::new(),
        "the archive carries the test entry point"
    );
    // Control: the entry point installed beside the program is found, and the search names the file.
    std::fs::copy(test_entry_point(), archive.join("check-encryption")).unwrap();
    assert_eq!(
        carriers(&archive, words),
        vec![archive.join("check-encryption")]
    );
}
