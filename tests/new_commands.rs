//! `keygen` and `prepare-hash`, run as the built program: files in, files out. Every output file
//! is compared with values computed apart from the production path, and every refusal is asserted
//! by its exit status and by the absence of an output file.

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use verifiable_encryption::reference::byte_format::{encode, MAXIMUM_LENGTH};
use verifiable_encryption::reference::encryption::plaintext_hash;
use verifiable_encryption::reference::field::{Field, U256};
use verifiable_encryption::reference::jubjub::decode_point;

const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

/// A directory of its own, removed when the test ends; the program runs inside it.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-new-commands-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(PROGRAM)
            .current_dir(&self.0)
            .args(arguments)
            .output()
            .expect("the program starts")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn describe(output: &Output) -> String {
    format!(
        "status {:?}, stdout {:?}, stderr {:?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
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

/// Neither the bytes nor their hexadecimal text appear in what the program said.
fn assert_not_said(output: &Output, secret: &[u8]) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(!contains(stream, secret), "{}", describe(output));
        assert!(
            !contains(stream, hex(secret).as_bytes()),
            "{}",
            describe(output)
        );
    }
}

fn subgroup_order() -> [u8; 32] {
    Fr::MODULUS.to_bytes_be().try_into().unwrap()
}

fn field_modulus() -> [u8; 32] {
    Fq::MODULUS.to_bytes_be().try_into().unwrap()
}

/// `sk·G` computed with arkworks, as the 64 bytes x then y.
fn public_key_of(secret: &[u8]) -> Vec<u8> {
    let scalar = Fr::from_be_bytes_mod_order(secret);
    let point = (EdwardsAffine::generator() * scalar).into_affine();
    [
        point.x.into_bigint().to_bytes_be(),
        point.y.into_bigint().to_bytes_be(),
    ]
    .concat()
}

fn keygen_succeeds(scratch: &Scratch, secret: &str, public: &str) -> (Vec<u8>, Vec<u8>, Output) {
    let output = scratch.run(&["keygen", secret, public]);
    assert!(output.status.success(), "{}", describe(&output));
    (
        std::fs::read(scratch.path(secret)).unwrap(),
        std::fs::read(scratch.path(public)).unwrap(),
        output,
    )
}

#[test]
fn keygen_writes_a_valid_secret_key_and_its_public_key_and_says_nothing_of_the_secret() {
    let scratch = Scratch::new();
    let (secret, public, output) = keygen_succeeds(&scratch, "secret.key", "public.key");
    assert_eq!(secret.len(), 32);
    assert!(secret.as_slice() > [0u8; 32].as_slice(), "1 ≤ sk");
    assert!(secret.as_slice() < subgroup_order().as_slice(), "sk < s");
    assert_eq!(public.len(), 64);
    assert_eq!(public, public_key_of(&secret), "the public key is sk·G");
    decode_point(&public).expect("the reference accepts the public key as a point");
    assert_eq!(mode(&scratch.path("secret.key")), 0o600);
    assert_not_said(&output, &secret);
    assert!(!contains(&public, &secret));
    assert_eq!(scratch.names(), ["public.key", "secret.key"]);
}

#[test]
fn keygen_gives_a_different_pair_each_time() {
    let scratch = Scratch::new();
    let mut secrets = Vec::new();
    for run in 0..4 {
        let (secret, _, _) = keygen_succeeds(&scratch, &format!("s{run}"), &format!("p{run}"));
        secrets.push(secret);
    }
    secrets.sort();
    secrets.dedup();
    assert_eq!(secrets.len(), 4);
}

#[test]
fn keygen_with_one_name_for_both_files_is_refused_and_writes_nothing() {
    let scratch = Scratch::new();
    let output = scratch.run(&["keygen", "key", "key"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert!(String::from_utf8_lossy(&output.stderr).contains("same file"));
    assert_eq!(scratch.names(), Vec::<String>::new());
    let output = scratch.run(&["keygen", "key", "./key"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(scratch.names(), Vec::<String>::new());
}

#[test]
fn keygen_in_a_missing_directory_writes_neither_file_and_leaves_existing_files_alone() {
    let scratch = Scratch::new();
    scratch.write("secret.key", b"an earlier secret");
    let output = scratch.run(&["keygen", "secret.key", "missing/public.key"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(
        std::fs::read(scratch.path("secret.key")).unwrap(),
        b"an earlier secret"
    );
    assert_eq!(scratch.names(), ["secret.key"]);
    // An existing secret key file is not replaced, and no public key is written beside it.
    let output = scratch.run(&["keygen", "secret.key", "public.key"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
    assert_eq!(
        std::fs::read(scratch.path("secret.key")).unwrap(),
        b"an earlier secret"
    );
    assert_eq!(scratch.names(), ["secret.key"]);
    std::fs::remove_file(scratch.path("secret.key")).unwrap();
    keygen_succeeds(&scratch, "secret.key", "public.key");
}

#[test]
fn no_option_supplies_a_secret_or_a_salt_and_a_refusal_writes_no_file() {
    let scratch = Scratch::new();
    scratch.write("message", b"a message");
    let refused: [&[&str]; 10] = [
        &["keygen", "--secret", "00", "s", "p"],
        &["keygen", "--secret=00", "s", "p"],
        &["keygen", "s", "p", "--secret", "00"],
        &["keygen", "s", "--secret"],
        &["keygen", "--salt", "s", "p"],
        &["prepare-hash", "--salt", "00", "message", "r", "h"],
        &["prepare-hash", "--salt=00", "message", "r", "h"],
        &["prepare-hash", "message", "r", "--salt"],
        &["prepare-hash", "message", "--salt", "h"],
        &["prepare-hash", "message", "r", "h", "--salt", "00"],
    ];
    for arguments in refused {
        let output = scratch.run(arguments);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{arguments:?}: {}",
            describe(&output)
        );
        assert_eq!(
            scratch.names(),
            ["message"],
            "{arguments:?} wrote a file: {}",
            describe(&output)
        );
    }
    // Control: the same words without the option are accepted, so that the refusals above are the option's doing.
    let output = scratch.run(&["prepare-hash", "message", "r", "h"]);
    assert!(output.status.success(), "{}", describe(&output));
    let output = scratch.run(&["keygen", "s", "p"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(scratch.names(), ["h", "message", "p", "r", "s"]);
}

/// The plaintext hash the reference computes for a salt word and a message.
fn reference_hash(salt: &[u8], message: &[u8]) -> Vec<u8> {
    let fields = encode(&U256::from_be_bytes(salt.try_into().unwrap()), message).unwrap();
    let fields: Vec<Field> = fields
        .iter()
        .map(|f| Field::from_canonical(f).expect("a packed field is below the modulus"))
        .collect();
    let hash = plaintext_hash(&fields.try_into().unwrap());
    hash.to_u256().to_be_bytes().to_vec()
}

fn messages() -> Vec<Vec<u8>> {
    let mut messages: Vec<Vec<u8>> =
        vec![vec![], vec![0], b"a\0".to_vec(), vec![0; MAXIMUM_LENGTH]];
    for length in [1, 16, 30, 31, 32, 62, 63, 92, 93] {
        messages.push(
            (0..length)
                .map(|i| (i as u8).wrapping_mul(37) | 1)
                .collect(),
        );
    }
    messages
}

#[test]
fn prepare_hash_writes_the_hash_of_the_message_under_the_salt_of_a_private_record() {
    let mut salts = Vec::new();
    for (n, message) in messages().iter().enumerate() {
        let scratch = Scratch::new();
        scratch.write("message", message);
        let output = scratch.run(&["prepare-hash", "message", "salt.record", "hash"]);
        assert!(output.status.success(), "{n}: {}", describe(&output));
        let record = std::fs::read(scratch.path("salt.record")).unwrap();
        let hash = std::fs::read(scratch.path("hash")).unwrap();
        assert_eq!(record.len(), 40, "{n}");
        assert_eq!(&record[..8], b"VESALT01", "{n}");
        let salt = &record[8..];
        assert!(
            salt < field_modulus().as_slice(),
            "{n}: the salt is below the modulus"
        );
        assert_eq!(
            hash,
            reference_hash(salt, message),
            "{n}: the plaintext hash"
        );
        assert!(
            hash.as_slice() < field_modulus().as_slice(),
            "{n}: canonical word"
        );
        assert_eq!(mode(&scratch.path("salt.record")), 0o600, "{n}");
        assert_not_said(&output, salt);
        assert!(
            !contains(&hash, salt),
            "{n}: the hash file holds no byte string of the salt"
        );
        if message.len() >= 8 {
            assert!(!contains(&hash, message), "{n}");
            assert!(
                !contains(&record, message),
                "{n}: the record holds no message bytes"
            );
            assert_not_said(&output, message);
        }
        assert_eq!(scratch.names(), ["hash", "message", "salt.record"], "{n}");
        salts.push(salt.to_vec());
    }
    salts.sort();
    salts.dedup();
    assert_eq!(salts.len(), messages().len(), "every run drew its own salt");
}

#[test]
fn prepare_hash_of_one_message_twice_gives_two_salts_and_two_hashes() {
    let scratch = Scratch::new();
    scratch.write("message", b"the same message");
    let mut results = Vec::new();
    for run in 0..2 {
        let (record, hash) = (format!("r{run}"), format!("h{run}"));
        let output = scratch.run(&["prepare-hash", "message", &record, &hash]);
        assert!(output.status.success(), "{}", describe(&output));
        results.push((
            std::fs::read(scratch.path(&record)).unwrap(),
            std::fs::read(scratch.path(&hash)).unwrap(),
        ));
    }
    assert_ne!(results[0].0, results[1].0);
    assert_ne!(results[0].1, results[1].1);
}

#[test]
fn prepare_hash_refuses_a_message_over_93_bytes_and_writes_neither_file() {
    let scratch = Scratch::new();
    scratch.write("message", &[7u8; 94]);
    let output = scratch.run(&["prepare-hash", "message", "r", "h"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    let said = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(said.starts_with("verifiable-encryption: "), "{said}");
    assert!(said.contains("93"), "{said}");
    assert_eq!(scratch.names(), ["message"]);
    // An endless file is refused for its length, and not read to its end.
    let output = scratch.run(&["prepare-hash", "/dev/zero", "r", "h"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(scratch.names(), ["message"]);
}

#[test]
fn prepare_hash_refuses_a_missing_message_equal_destinations_and_a_message_it_would_overwrite() {
    let scratch = Scratch::new();
    let output = scratch.run(&["prepare-hash", "absent", "r", "h"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(scratch.names(), Vec::<String>::new());
    scratch.write("message", b"keep me");
    for arguments in [
        ["prepare-hash", "message", "x", "x"],
        ["prepare-hash", "message", "x", "./x"],
        ["prepare-hash", "message", "message", "h"],
        ["prepare-hash", "message", "r", "message"],
        ["prepare-hash", "message", "r", "missing/h"],
    ] {
        let output = scratch.run(&arguments);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{arguments:?}: {}",
            describe(&output)
        );
        assert_eq!(scratch.names(), ["message"], "{arguments:?}");
        assert_eq!(std::fs::read(scratch.path("message")).unwrap(), b"keep me");
    }
    // Control: a plain request over the same message is accepted.
    let output = scratch.run(&["prepare-hash", "message", "r", "h"]);
    assert!(output.status.success(), "{}", describe(&output));
}

#[test]
fn prepare_hash_never_replaces_an_existing_output() {
    let scratch = Scratch::new();
    scratch.write("long", &[1u8; 94]);
    scratch.write("short", b"short");
    scratch.write("r", b"old record");
    scratch.write("h", b"old hash");
    let output = scratch.run(&["prepare-hash", "long", "r", "h"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert_eq!(std::fs::read(scratch.path("r")).unwrap(), b"old record");
    assert_eq!(std::fs::read(scratch.path("h")).unwrap(), b"old hash");
    let output = scratch.run(&["prepare-hash", "short", "r", "h"]);
    assert_eq!(output.status.code(), Some(1), "{}", describe(&output));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
    assert_eq!(std::fs::read(scratch.path("r")).unwrap(), b"old record");
    assert_eq!(std::fs::read(scratch.path("h")).unwrap(), b"old hash");
    std::fs::remove_file(scratch.path("r")).unwrap();
    std::fs::remove_file(scratch.path("h")).unwrap();
    let output = scratch.run(&["prepare-hash", "short", "r", "h"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(std::fs::read(scratch.path("r")).unwrap().len(), 40);
    assert_eq!(std::fs::read(scratch.path("h")).unwrap().len(), 32);
}
