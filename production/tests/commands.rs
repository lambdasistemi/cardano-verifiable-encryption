//! What `keygen` and `prepare-hash` do with files, with an injected source: the shared vectors'
//! secret and salt are fed in as the drawn values and the files are compared with the corpus.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use support::{bytes, text, word};
use verifiable_encryption_production::commands::{keygen, prepare_hash};
use verifiable_encryption_production::record::parse_salt_record;
use verifiable_encryption_production::source::RandomnessError;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-production-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A source that gives one value, then fails.
fn once(value: [u8; 32]) -> impl FnMut(&mut [u8; 32]) -> Result<(), RandomnessError> {
    let mut given = false;
    move |bytes: &mut [u8; 32]| {
        if given {
            return Err(RandomnessError("the source gave its one value".to_string()));
        }
        given = true;
        *bytes = value;
        Ok(())
    }
}

fn no_source(bytes: &mut [u8; 32]) -> Result<(), RandomnessError> {
    let _ = bytes;
    Err(RandomnessError("no random source here".to_string()))
}

#[test]
fn keygen_writes_the_honest_secret_and_its_corpus_public_key_with_the_secret_for_its_owner_only() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let secret = word(text(honest, "recipient_secret"));
    let expected_public = bytes(text(honest.get("recipient_public_key").unwrap(), "bytes"));
    let scratch = Scratch::new();
    let (secret_file, public_file) = (scratch.path("secret"), scratch.path("public"));
    keygen(&secret_file, &public_file, &mut once(secret)).unwrap();
    assert_eq!(std::fs::read(&secret_file).unwrap(), secret);
    assert_eq!(std::fs::read(&public_file).unwrap(), expected_public);
    assert_eq!(mode(&secret_file), 0o600);
    assert_eq!(scratch.names(), ["public", "secret"]);
}

#[test]
fn keygen_without_a_random_source_says_so_and_writes_no_file() {
    let scratch = Scratch::new();
    let refusal = keygen(
        &scratch.path("secret"),
        &scratch.path("public"),
        &mut no_source,
    )
    .unwrap_err()
    .to_string();
    assert!(refusal.contains("randomness"), "{refusal}");
    assert!(refusal.contains("no random source here"), "{refusal}");
    assert_eq!(scratch.names(), Vec::<String>::new());
}

#[test]
fn keygen_with_one_name_for_both_files_is_refused_and_writes_nothing() {
    let scratch = Scratch::new();
    let one = scratch.path("key");
    let mut calls = 0;
    let mut source = |bytes: &mut [u8; 32]| {
        calls += 1;
        *bytes = [0u8; 32];
        bytes[31] = 5;
        Ok(())
    };
    keygen(&one, &scratch.path("./key"), &mut source).unwrap_err();
    assert_eq!(scratch.names(), Vec::<String>::new());
    let _ = calls;
}

#[test]
fn prepare_hash_writes_the_corpus_hash_and_a_private_record_of_the_corpus_salt() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let salt = word(text(honest, "salt"));
    let scratch = Scratch::new();
    let message = scratch.path("message");
    std::fs::write(&message, bytes(text(honest, "source"))).unwrap();
    let (record, hash) = (scratch.path("record"), scratch.path("hash"));
    prepare_hash(&message, &record, &hash, &mut once(salt)).unwrap();
    assert_eq!(
        std::fs::read(&hash).unwrap(),
        word(text(honest, "plaintext_hash"))
    );
    assert_eq!(
        parse_salt_record(&std::fs::read(&record).unwrap()),
        Ok(salt)
    );
    assert_eq!(mode(&record), 0o600);
    assert_eq!(scratch.names(), ["hash", "message", "record"]);
}

#[test]
fn prepare_hash_of_the_two_messages_that_differ_by_a_final_zero_gives_the_corpus_hashes() {
    let corpus = support::corpus();
    let salt = word(text(corpus.get("honest_example").unwrap(), "salt"));
    let case = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("two_messages_differing_by_a_final_zero")
        .unwrap();
    let mut written = Vec::new();
    for side in ["first", "second"] {
        let scratch = Scratch::new();
        let message = scratch.path("message");
        let side = case.get(side).unwrap();
        std::fs::write(&message, bytes(text(side, "source"))).unwrap();
        let (record, hash) = (scratch.path("record"), scratch.path("hash"));
        prepare_hash(&message, &record, &hash, &mut once(salt)).unwrap();
        let hash = std::fs::read(&hash).unwrap();
        assert_eq!(hash, word(text(side, "plaintext_hash")));
        written.push(hash);
    }
    assert_ne!(written[0], written[1]);
}

#[test]
fn prepare_hash_refuses_a_long_message_a_missing_message_and_a_missing_source_and_writes_nothing() {
    let salt = word(text(
        support::corpus().get("honest_example").unwrap(),
        "salt",
    ));
    let scratch = Scratch::new();
    let long = scratch.path("long");
    std::fs::write(&long, vec![9u8; 94]).unwrap();
    let (record, hash) = (scratch.path("record"), scratch.path("hash"));
    let refusal = prepare_hash(&long, &record, &hash, &mut once(salt))
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("94"), "{refusal}");
    assert!(refusal.contains("93"), "{refusal}");
    prepare_hash(&scratch.path("absent"), &record, &hash, &mut once(salt)).unwrap_err();
    let ok = scratch.path("ok");
    std::fs::write(&ok, b"fine").unwrap();
    let refusal = prepare_hash(&ok, &record, &hash, &mut no_source)
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("randomness"), "{refusal}");
    assert_eq!(scratch.names(), ["long", "ok"]);
}

#[test]
fn prepare_hash_never_replaces_an_existing_output_and_writes_when_none_exists() {
    let salt = word(text(
        support::corpus().get("honest_example").unwrap(),
        "salt",
    ));
    let scratch = Scratch::new();
    let (record, hash) = (scratch.path("record"), scratch.path("hash"));
    std::fs::write(&record, b"old record").unwrap();
    std::fs::write(&hash, b"old hash").unwrap();
    let long = scratch.path("long");
    std::fs::write(&long, vec![9u8; 94]).unwrap();
    prepare_hash(&long, &record, &hash, &mut once(salt)).unwrap_err();
    assert_eq!(std::fs::read(&record).unwrap(), b"old record");
    assert_eq!(std::fs::read(&hash).unwrap(), b"old hash");
    let good = scratch.path("good");
    std::fs::write(&good, b"good").unwrap();
    // Both exist, then only one of them: either way the existing file is refused and kept.
    let error = prepare_hash(&good, &record, &hash, &mut once(salt)).unwrap_err();
    assert!(error.to_string().contains("already exists"), "{error}");
    for (kept, removed) in [(&record, &hash), (&hash, &record)] {
        std::fs::remove_file(removed).unwrap();
        prepare_hash(&good, &record, &hash, &mut once(salt)).unwrap_err();
        assert!(
            !removed.exists(),
            "nothing is written beside an existing output"
        );
        assert!(std::fs::read(kept).unwrap().starts_with(b"old"));
        std::fs::write(removed, b"old again").unwrap();
    }
    std::fs::remove_file(&record).unwrap();
    std::fs::remove_file(&hash).unwrap();
    prepare_hash(&good, &record, &hash, &mut once(salt)).unwrap();
    assert_eq!(std::fs::read(&hash).unwrap().len(), 32);
    assert_eq!(
        parse_salt_record(&std::fs::read(&record).unwrap()),
        Ok(salt)
    );
}

#[test]
fn prepare_hash_refuses_to_overwrite_the_message_or_to_write_both_outputs_to_one_file() {
    let salt = word(text(
        support::corpus().get("honest_example").unwrap(),
        "salt",
    ));
    let scratch = Scratch::new();
    let message = scratch.path("message");
    std::fs::write(&message, b"keep me").unwrap();
    let other = scratch.path("other");
    prepare_hash(&message, &message, &other, &mut once(salt)).unwrap_err();
    prepare_hash(&message, &other, &message, &mut once(salt)).unwrap_err();
    prepare_hash(&message, &other, &scratch.path("./other"), &mut once(salt)).unwrap_err();
    assert_eq!(std::fs::read(&message).unwrap(), b"keep me");
    assert_eq!(scratch.names(), ["message"]);
}

#[test]
fn a_refusal_that_needs_no_randomness_draws_none() {
    let scratch = Scratch::new();
    let mut calls = 0;
    let mut counting = |bytes: &mut [u8; 32]| {
        calls += 1;
        *bytes = [0u8; 32];
        Ok(())
    };
    let long = scratch.path("long");
    std::fs::write(&long, vec![9u8; 94]).unwrap();
    let (record, hash) = (scratch.path("record"), scratch.path("hash"));
    prepare_hash(&long, &record, &hash, &mut counting).unwrap_err();
    prepare_hash(&long, &long, &hash, &mut counting).unwrap_err();
    keygen(&record, &scratch.path("./record"), &mut counting).unwrap_err();
    assert_eq!(calls, 0);
}
