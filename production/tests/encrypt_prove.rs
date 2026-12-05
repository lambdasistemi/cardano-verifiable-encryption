//! `encrypt-prove` and `decrypt` as the production path runs them on files, with an injected source:
//! which checks come before which output, what the three outputs are, and that the proof verifies
//! under the development verification key. A real proof needs the development keys, named by the
//! environment; the tests that need none use an archive with no keys in it, which also shows that
//! the refusals come before any key is looked for.

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use support::{key_of, small, Listed};
use verifiable_encryption_circuit::circuit::PublicInputs;
use verifiable_encryption_circuit::poseidon::{body_frame, sponge};
use verifiable_encryption_circuit::proof::{proof_from_bytes, verification_key_from_bytes, verify};
use verifiable_encryption_circuit::words::{field_from_word, field_to_word};
use verifiable_encryption_production::commands::{
    decrypt, encrypt_prove, prepare_hash, EncryptProveFiles,
};
use verifiable_encryption_production::record::encode_salt_record;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-encrypt-prove-{}-{}",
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

/// The input files of one encryption, in a scratch directory of their own.
struct Inputs {
    scratch: Scratch,
    secret: [u8; 32],
    key: [u8; 64],
}

const MESSAGE: &[u8] = b"the agreed text, with a trailing zero\0";

fn inputs_for(message: &[u8], salt: [u8; 32]) -> Inputs {
    let scratch = Scratch::new();
    let (secret, key) = key_of(1_000_003);
    scratch.write("key", &key);
    scratch.write("message", message);
    scratch.write("record", &encode_salt_record(&salt));
    let hash =
        verifiable_encryption_production::encryption::plaintext_hash(&salt, message).unwrap();
    scratch.write("hash", &hash);
    Inputs {
        scratch,
        secret,
        key,
    }
}

fn inputs() -> Inputs {
    inputs_for(MESSAGE, small(31_337))
}

impl Inputs {
    fn files(&self) -> EncryptProveFiles<'static> {
        let leak =
            |name: &str| -> &'static Path { Box::leak(self.scratch.path(name).into_boxed_path()) };
        EncryptProveFiles {
            recipient_key: leak("key"),
            message: leak("message"),
            salt_record: leak("record"),
            plaintext_hash: leak("hash"),
            ciphertext: leak("ciphertext"),
            proof: leak("proof"),
            public_inputs: leak("public-inputs"),
        }
    }

    fn inputs_only() -> Vec<&'static str> {
        vec!["hash", "key", "message", "record"]
    }
}

/// An archive directory: the manifest, and the keys when asked for.
fn archive(with_keys: bool) -> Scratch {
    let archive = Scratch::new();
    archive.write("manifest.txt", &support::manifest_text());
    if with_keys {
        std::fs::create_dir(archive.path("keys")).unwrap();
        for name in ["proving-key.bin", "verification-key.bin"] {
            let copy = archive.path("keys").join(name);
            std::fs::copy(support::development_keys().join("keys").join(name), &copy).unwrap();
            std::fs::set_permissions(&copy, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                .unwrap();
        }
    }
    archive
}

#[test]
fn a_hash_that_does_not_match_the_message_and_the_salt_is_refused_before_a_key_is_looked_for_and_before_any_draw(
) {
    let inputs = inputs();
    let mut wrong = std::fs::read(inputs.scratch.path("hash")).unwrap();
    wrong[31] ^= 1;
    inputs.scratch.write("hash", &wrong);
    // An archive with a manifest and no keys: reaching for the proving key would be a different refusal.
    let archive = archive(false);
    let mut source = Listed::new(vec![small(5), small(6)]);
    let refusal = encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
        source.draw(b)
    })
    .unwrap_err()
    .to_string();
    assert!(refusal.contains("plaintext hash"), "{refusal}");
    assert!(refusal.contains("does not match"), "{refusal}");
    assert_eq!(
        source.asked, 0,
        "nothing is drawn before the hash is checked"
    );
    assert_eq!(inputs.scratch.names(), Inputs::inputs_only());
}

#[test]
fn each_input_that_is_not_what_it_should_be_is_refused_by_name_with_nothing_drawn_and_nothing_written(
) {
    let archive = archive(false);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("key", vec![0u8; 63], "recipient key"),
        (
            "key",
            [small(0).to_vec(), small(1).to_vec()].concat(),
            "recipient key",
        ),
        ("message", vec![7u8; 94], "message"),
        ("record", vec![0u8; 39], "salt record"),
        (
            "record",
            [b"VESALX01".to_vec(), small(1).to_vec()].concat(),
            "salt record",
        ),
        (
            "record",
            [b"VESALT01".to_vec(), [0xffu8; 32].to_vec()].concat(),
            "salt record",
        ),
        ("hash", vec![0u8; 31], "plaintext hash"),
        ("hash", vec![0xffu8; 32], "plaintext hash"),
    ];
    for (name, contents, expected) in cases {
        let inputs = inputs();
        inputs.scratch.write(name, &contents);
        let mut source = Listed::new(vec![small(5), small(6)]);
        let refusal = encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
            source.draw(b)
        })
        .unwrap_err()
        .to_string();
        assert!(refusal.contains(expected), "{name}: {refusal}");
        assert_eq!(source.asked, 0, "{name}");
        assert_eq!(inputs.scratch.names(), Inputs::inputs_only(), "{name}");
    }
}

#[test]
fn a_proving_key_the_manifest_does_not_name_is_refused_naming_the_manifest_and_nothing_is_written()
{
    let inputs = inputs();
    // The archive keys are the real ones; each alteration below breaks the match with the manifest.
    let tampered_key = archive(true);
    let mut key_bytes = std::fs::read(tampered_key.path("keys/proving-key.bin")).unwrap();
    key_bytes[100] ^= 1;
    std::fs::write(tampered_key.path("keys/proving-key.bin"), key_bytes).unwrap();

    let tampered_manifest = archive(true);
    let mut manifest = support::manifest_text();
    let at = String::from_utf8_lossy(&manifest)
        .find("proving-key keys/proving-key.bin ")
        .unwrap()
        + "proving-key keys/proving-key.bin ".len();
    manifest[at] = if manifest[at] == b'0' { b'1' } else { b'0' };
    tampered_manifest.write("manifest.txt", &manifest);

    let no_manifest = archive(true);
    std::fs::remove_file(no_manifest.path("manifest.txt")).unwrap();

    let garbage_manifest = archive(true);
    garbage_manifest.write("manifest.txt", b"format 1\n");

    for (label, archive) in [
        ("tampered key", &tampered_key),
        ("tampered manifest", &tampered_manifest),
        ("no manifest", &no_manifest),
        ("garbage manifest", &garbage_manifest),
    ] {
        let mut source = Listed::new(vec![small(5), small(6)]);
        let refusal = encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
            source.draw(b)
        })
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("manifest"), "{label}: {refusal}");
        assert_eq!(inputs.scratch.names(), Inputs::inputs_only(), "{label}");
    }
}

#[test]
fn the_three_outputs_verify_open_to_the_message_and_hide_the_scalar_and_the_salt() {
    let archive = archive(true);
    let (salt, scalar, seed) = (small(31_337), small(0xabcdef), small(0x123456));
    let inputs = inputs_for(MESSAGE, salt);
    let mut source = Listed::new(vec![scalar, seed]);
    encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
        source.draw(b)
    })
    .unwrap();
    assert_eq!(
        source.asked, 2,
        "the scalar and the proof seed, nothing else"
    );
    let mut expected = Inputs::inputs_only();
    expected.extend(["ciphertext", "proof", "public-inputs"]);
    expected.sort();
    assert_eq!(inputs.scratch.names(), expected);

    let ciphertext = std::fs::read(inputs.scratch.path("ciphertext")).unwrap();
    let proof = std::fs::read(inputs.scratch.path("proof")).unwrap();
    let public = std::fs::read(inputs.scratch.path("public-inputs")).unwrap();
    let hash = std::fs::read(inputs.scratch.path("hash")).unwrap();
    assert_eq!(
        (ciphertext.len(), proof.len(), public.len()),
        (224, 192, 192)
    );

    // The public inputs are the key, E, the digest of the body and the hash, in that order.
    let body: [_; 5] = std::array::from_fn(|i| {
        field_from_word(ciphertext[64 + 32 * i..96 + 32 * i].try_into().unwrap()).unwrap()
    });
    let digest = field_to_word(&sponge(&body_frame(&body)));
    assert_eq!(
        public,
        [
            inputs.key.to_vec(),
            ciphertext[..64].to_vec(),
            digest.to_vec(),
            hash.clone()
        ]
        .concat()
    );

    // The proof verifies under the development verification key.
    let verification_key = verification_key_from_bytes(
        &std::fs::read(archive.path("keys/verification-key.bin")).unwrap(),
    )
    .unwrap();
    let accepted = verify(
        &verification_key,
        &PublicInputs::from_bytes(&public).unwrap(),
        &proof_from_bytes(&proof).unwrap(),
    )
    .unwrap();
    assert!(accepted, "the proof verifies for these public inputs");

    // The key holder opens the ciphertext to the original bytes, final zero byte included.
    let message_out = inputs.scratch.path("recovered");
    decrypt(
        &inputs.scratch.write("secret", &inputs.secret),
        &inputs.scratch.path("ciphertext"),
        &inputs.scratch.path("hash"),
        &message_out,
    )
    .unwrap();
    assert_eq!(std::fs::read(&message_out).unwrap(), MESSAGE);

    // Neither the salt nor the scalar nor the proof seed is in a public file.
    for (name, file) in [
        ("ciphertext", &ciphertext),
        ("proof", &proof),
        ("public inputs", &public),
    ] {
        for (secret_name, secret) in [
            ("salt", salt),
            ("scalar", scalar),
            ("seed", seed),
            ("secret key", inputs.secret),
        ] {
            assert!(
                !file.windows(32).any(|window| window == secret),
                "{name} holds the {secret_name}"
            );
        }
    }
}

#[test]
fn two_runs_with_one_salt_record_give_one_plaintext_hash_and_different_ciphertexts_and_both_verify()
{
    let archive = archive(true);
    let inputs = inputs();
    let verification_key = verification_key_from_bytes(
        &std::fs::read(archive.path("keys/verification-key.bin")).unwrap(),
    )
    .unwrap();
    let mut results = Vec::new();
    for (scalar, seed) in [(small(1001), small(2001)), (small(1002), small(2002))] {
        let run = Scratch::new();
        let mut files = inputs.files();
        let (ciphertext, proof, public) = (run.path("c"), run.path("p"), run.path("i"));
        files.ciphertext = Box::leak(ciphertext.clone().into_boxed_path());
        files.proof = Box::leak(proof.clone().into_boxed_path());
        files.public_inputs = Box::leak(public.clone().into_boxed_path());
        let mut source = Listed::new(vec![scalar, seed]);
        encrypt_prove(&files, archive.0.as_path(), &mut |b| source.draw(b)).unwrap();
        let public_bytes = std::fs::read(&public).unwrap();
        assert!(verify(
            &verification_key,
            &PublicInputs::from_bytes(&public_bytes).unwrap(),
            &proof_from_bytes(&std::fs::read(&proof).unwrap()).unwrap()
        )
        .unwrap());
        results.push((std::fs::read(&ciphertext).unwrap(), public_bytes));
    }
    assert_ne!(results[0].0, results[1].0, "different ciphertexts");
    assert_eq!(
        results[0].1[160..],
        results[1].1[160..],
        "the same plaintext hash"
    );
    assert_ne!(results[0].1[..192], results[1].1[..192]);
}

#[test]
fn no_destination_that_exists_is_replaced_and_no_other_output_is_left_behind() {
    let archive = archive(true);
    for existing in ["ciphertext", "proof", "public-inputs"] {
        let inputs = inputs();
        inputs.scratch.write(existing, b"precious");
        let mut source = Listed::new(vec![small(5), small(6)]);
        let refusal = encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
            source.draw(b)
        })
        .unwrap_err()
        .to_string();
        assert!(refusal.contains(existing), "{existing}: {refusal}");
        let mut expected = Inputs::inputs_only();
        expected.push(existing);
        expected.sort();
        assert_eq!(inputs.scratch.names(), expected, "{existing}");
        assert_eq!(
            std::fs::read(inputs.scratch.path(existing)).unwrap(),
            b"precious"
        );
    }
}

#[test]
fn two_outputs_with_one_name_are_refused_and_an_output_cannot_be_an_input() {
    let archive = archive(true);
    let inputs = inputs();
    let mut files = inputs.files();
    files.proof = files.ciphertext;
    let mut source = Listed::new(vec![small(5), small(6)]);
    encrypt_prove(&files, archive.0.as_path(), &mut |b| source.draw(b)).unwrap_err();
    assert_eq!(inputs.scratch.names(), Inputs::inputs_only());

    for input in ["key", "message", "record", "hash"] {
        let mut files = inputs.files();
        let same: &'static Path = Box::leak(inputs.scratch.path(input).into_boxed_path());
        files.public_inputs = same;
        let mut source = Listed::new(vec![small(5), small(6)]);
        encrypt_prove(&files, archive.0.as_path(), &mut |b| source.draw(b)).unwrap_err();
        assert_eq!(inputs.scratch.names(), Inputs::inputs_only(), "{input}");
    }
}

#[test]
fn a_source_that_fails_at_the_scalar_or_at_the_proof_seed_gives_an_error_and_no_output() {
    let archive = archive(true);
    for values in [vec![], vec![small(5)]] {
        let inputs = inputs();
        let mut source = Listed::new(values);
        let refusal = encrypt_prove(&inputs.files(), archive.0.as_path(), &mut |b| {
            source.draw(b)
        })
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("randomness"), "{refusal}");
        assert_eq!(inputs.scratch.names(), Inputs::inputs_only());
    }
}

#[test]
fn prepare_hash_then_encrypt_prove_agree_on_the_record_the_first_wrote() {
    let archive = archive(true);
    let scratch = Scratch::new();
    let (_, key) = key_of(777);
    scratch.write("key", &key);
    scratch.write("message", MESSAGE);
    let mut source = Listed::new(vec![small(424_242)]);
    prepare_hash(
        &scratch.path("message"),
        &scratch.path("record"),
        &scratch.path("hash"),
        &mut |b| source.draw(b),
    )
    .unwrap();
    let files = EncryptProveFiles {
        recipient_key: &scratch.path("key"),
        message: &scratch.path("message"),
        salt_record: &scratch.path("record"),
        plaintext_hash: &scratch.path("hash"),
        ciphertext: &scratch.path("ciphertext"),
        proof: &scratch.path("proof"),
        public_inputs: &scratch.path("public-inputs"),
    };
    let mut source = Listed::new(vec![small(5), small(6)]);
    encrypt_prove(&files, archive.0.as_path(), &mut |b| source.draw(b)).unwrap();
    assert!(scratch.path("ciphertext").exists());
}

fn secret_file(inputs: &Inputs, secret: &[u8]) -> PathBuf {
    inputs.scratch.write("secret", secret)
}

/// The ciphertext, hash and key of one encryption, for the decrypt tests; no proof is made.
fn sealed() -> Inputs {
    let inputs = inputs();
    let record = std::fs::read(inputs.scratch.path("record")).unwrap();
    let salt = verifiable_encryption_production::record::parse_salt_record(&record).unwrap();
    let encryption = verifiable_encryption_production::encryption::encrypt(
        &inputs.key,
        &small(77),
        &salt,
        MESSAGE,
    )
    .unwrap();
    inputs.scratch.write("ciphertext", &encryption.ciphertext());
    inputs
}

#[test]
fn decrypt_writes_the_message_only_when_every_check_passed() {
    let inputs = sealed();
    let secret = secret_file(&inputs, &inputs.secret);
    let message = inputs.scratch.path("out");
    decrypt(
        &secret,
        &inputs.scratch.path("ciphertext"),
        &inputs.scratch.path("hash"),
        &message,
    )
    .unwrap();
    assert_eq!(std::fs::read(&message).unwrap(), MESSAGE);
}

#[test]
fn decrypt_with_another_secret_or_another_hash_or_a_damaged_ciphertext_writes_nothing() {
    let inputs = sealed();
    let (other_secret, _) = key_of(1_000_004);
    let mut wrong_hash = std::fs::read(inputs.scratch.path("hash")).unwrap();
    wrong_hash[0] ^= 0x01;
    let mut damaged = std::fs::read(inputs.scratch.path("ciphertext")).unwrap();
    damaged[200] ^= 1;
    let mut off_curve = std::fs::read(inputs.scratch.path("ciphertext")).unwrap();
    off_curve[63] ^= 1;
    inputs.scratch.write("wrong-hash", &wrong_hash);
    inputs.scratch.write("damaged", &damaged);
    inputs.scratch.write("off-curve", &off_curve);
    inputs.scratch.write("other-secret", &other_secret);
    inputs.scratch.write("short-secret", &other_secret[1..]);
    inputs.scratch.write("zero-secret", &[0u8; 32]);
    inputs.scratch.write("secret", &inputs.secret);
    let before = inputs.scratch.names();
    let cases = [
        ("other-secret", "ciphertext", "hash"),
        ("short-secret", "ciphertext", "hash"),
        ("zero-secret", "ciphertext", "hash"),
        ("secret", "ciphertext", "wrong-hash"),
        ("secret", "damaged", "hash"),
        ("secret", "off-curve", "hash"),
        ("secret", "missing", "hash"),
        ("secret", "ciphertext", "missing"),
        ("missing", "ciphertext", "hash"),
    ];
    for (secret, ciphertext, hash) in cases {
        let out = inputs.scratch.path("out");
        let refusal = decrypt(
            &inputs.scratch.path(secret),
            &inputs.scratch.path(ciphertext),
            &inputs.scratch.path(hash),
            &out,
        );
        assert!(refusal.is_err(), "{secret} {ciphertext} {hash}");
        assert_eq!(
            inputs.scratch.names(),
            before,
            "{secret} {ciphertext} {hash}"
        );
    }
}

#[test]
fn decrypt_never_replaces_an_existing_file_nor_writes_over_an_input() {
    let inputs = sealed();
    let secret = secret_file(&inputs, &inputs.secret);
    let existing = inputs.scratch.write("out", b"precious");
    let ciphertext = inputs.scratch.path("ciphertext");
    let hash = inputs.scratch.path("hash");
    decrypt(&secret, &ciphertext, &hash, &existing).unwrap_err();
    assert_eq!(std::fs::read(&existing).unwrap(), b"precious");
    let before = std::fs::read(&ciphertext).unwrap();
    for input in [&secret, &ciphertext, &hash] {
        decrypt(&secret, &ciphertext, &hash, input).unwrap_err();
    }
    assert_eq!(std::fs::read(&ciphertext).unwrap(), before);
}
