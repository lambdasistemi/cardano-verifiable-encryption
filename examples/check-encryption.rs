//! The test entry point of the encryption path: the production encryption with a supplied salt,
//! ephemeral scalar and proof seed, compared with the shared test vectors.
//!
//! It is a checkout-only example. It is not part of the released executable, and nothing in the
//! released program names it: `check-encryption` fails when the text below, which only this
//! file carries, appears in the program the archive ships.
//!
//! ```text
//! cargo run --release --example check-encryption -- ARCHIVE-DIRECTORY [CORPUS-FILE]
//! ```
//!
//! The archive directory holds `manifest.txt` and `keys/`. Every expected value is read from the
//! corpus at run time; none is typed here.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verifiable_encryption::json::{parse, Json};
use verifiable_encryption_circuit::circuit::PublicInputs;
use verifiable_encryption_circuit::proof::{proof_from_bytes, verification_key_from_bytes, verify};
use verifiable_encryption_production::commands::{decrypt, encrypt_prove, EncryptProveFiles};
use verifiable_encryption_production::encryption::encrypt;
use verifiable_encryption_production::record::encode_salt_record;

/// The words that identify this entry point. The check of the released program looks for them.
const MARKER: &str = "check-encryption test entry point: supplied salt, scalar and proof seed";

/// The seed of the proof randomness, fixed so that a run can be repeated.
const PROOF_SEED: [u8; 32] = [7; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("not hexadecimal: {text}"));
    }
    Ok((0..text.len() / 2)
        .map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("checked"))
        .collect())
}

fn field(value: &Json, name: &str) -> Result<Vec<u8>, String> {
    unhex(value.get(name)?.as_str()?)
}

fn word(bytes: Vec<u8>) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{} bytes where a word has 32", bytes.len()))
}

fn words(value: &Json, name: &str) -> Result<[[u8; 32]; 5], String> {
    let list = value.get(name)?.as_array()?;
    if list.len() != 5 {
        return Err(format!("{name}: {} words where there are 5", list.len()));
    }
    let mut out = [[0u8; 32]; 5];
    for (slot, item) in out.iter_mut().zip(list) {
        *slot = word(unhex(item.as_str()?)?)?;
    }
    Ok(out)
}

/// Every value the vectors state for one message under the honest example's key, salt and scalar.
struct Expected {
    name: String,
    message: Vec<u8>,
    fields: [[u8; 32]; 5],
    plaintext_hash: [u8; 32],
    body: [[u8; 32]; 5],
    body_digest: [u8; 32],
}

/// The values every case shares: the recipient, the salt, the scalar, the points and the pads.
struct Shared {
    secret: [u8; 32],
    key: Vec<u8>,
    salt: [u8; 32],
    scalar: [u8; 32],
    ephemeral: Vec<u8>,
    shared: Vec<u8>,
    pads: [[u8; 32]; 5],
}

fn read_corpus(path: &Path) -> Result<(Shared, Vec<Expected>), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let corpus = parse(&text)?;
    let honest = corpus.get("honest_example")?;
    let shared = Shared {
        secret: word(field(honest, "recipient_secret")?)?,
        key: field(honest.get("recipient_public_key")?, "bytes")?,
        salt: word(field(honest, "salt")?)?,
        scalar: word(field(honest, "ephemeral_scalar")?)?,
        ephemeral: field(honest.get("ephemeral_point")?, "bytes")?,
        shared: field(honest.get("shared_point")?, "bytes")?,
        pads: words(honest, "pads")?,
    };
    let mut cases = vec![Expected {
        name: "the honest example".to_string(),
        message: field(honest, "source")?,
        fields: words(honest, "packed_fields")?,
        plaintext_hash: word(field(honest, "plaintext_hash")?)?,
        body: words(honest, "body")?,
        body_digest: word(field(honest, "body_digest")?)?,
    }];
    let pair = corpus
        .get("byte_format_cases")?
        .get("two_messages_differing_by_a_final_zero")?;
    for which in ["first", "second"] {
        let case = pair.get(which)?;
        cases.push(Expected {
            name: format!("two messages differing by a final zero: the {which}"),
            message: field(case, "source")?,
            fields: words(case, "packed_fields")?,
            plaintext_hash: word(field(case, "plaintext_hash")?)?,
            body: words(case, "body")?,
            body_digest: word(field(case, "body_digest")?)?,
        });
    }
    Ok((shared, cases))
}

/// Collects every disagreement, so that one run lists them all.
#[derive(Default)]
struct Comparison {
    failures: Vec<String>,
    compared: usize,
}

impl Comparison {
    fn equal(&mut self, case: &str, what: &str, got: &[u8], want: &[u8]) {
        self.compared += 1;
        if got != want {
            self.failures.push(format!(
                "{case}: {what}\n  production {}\n  vectors    {}",
                hex(got),
                hex(want)
            ));
        }
    }
}

fn scratch_directory() -> Result<PathBuf, String> {
    let directory = std::env::temp_dir().join(format!("check-encryption-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    Ok(directory)
}

/// A source that gives the listed values and then fails: the scalar, then the proof seed.
fn listed(
    values: Vec<[u8; 32]>,
) -> impl FnMut(&mut [u8; 32]) -> Result<(), verifiable_encryption_production::source::RandomnessError>
{
    let mut values = values.into_iter();
    move |bytes| match values.next() {
        Some(value) => {
            *bytes = value;
            Ok(())
        }
        None => Err(verifiable_encryption_production::source::RandomnessError(
            "the supplied values are spent".to_string(),
        )),
    }
}

fn check_case(
    comparison: &mut Comparison,
    shared: &Shared,
    case: &Expected,
    archive: &Path,
    directory: &Path,
) -> Result<(), String> {
    let name = case.name.as_str();
    let encryption = encrypt(&shared.key, &shared.scalar, &shared.salt, &case.message)
        .map_err(|error| format!("{name}: encrypt refused: {error:?}"))?;
    for (index, (got, want)) in encryption.fields.iter().zip(&case.fields).enumerate() {
        comparison.equal(name, &format!("packed field {index}"), got, want);
    }
    comparison.equal(
        name,
        "plaintext hash",
        &encryption.plaintext_hash,
        &case.plaintext_hash,
    );
    comparison.equal(
        name,
        "ephemeral point",
        &encryption.ephemeral,
        &shared.ephemeral,
    );
    comparison.equal(name, "shared point", &encryption.shared, &shared.shared);
    for index in 0..5 {
        comparison.equal(
            name,
            &format!("pad {index}"),
            &encryption.pads[index],
            &shared.pads[index],
        );
        comparison.equal(
            name,
            &format!("body word {index}"),
            &encryption.body[index],
            &case.body[index],
        );
    }
    comparison.equal(
        name,
        "body digest",
        &encryption.body_digest,
        &case.body_digest,
    );
    let ciphertext = [shared.ephemeral.clone(), case.body.concat()].concat();
    comparison.equal(
        name,
        "ciphertext bytes (224)",
        &encryption.ciphertext(),
        &ciphertext,
    );
    let public_inputs = [
        shared.key.clone(),
        shared.ephemeral.clone(),
        case.body_digest.to_vec(),
        case.plaintext_hash.to_vec(),
    ]
    .concat();
    comparison.equal(
        name,
        "public input bytes (192)",
        &encryption.public_inputs,
        &public_inputs,
    );

    // The same encryption through the command's files, with the scalar and the seed supplied.
    let slug: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let folder = directory.join(slug);
    std::fs::create_dir_all(&folder).map_err(|error| error.to_string())?;
    let write = |file: &str, bytes: &[u8]| -> Result<PathBuf, String> {
        let path = folder.join(file);
        std::fs::write(&path, bytes).map_err(|error| error.to_string())?;
        Ok(path)
    };
    let (key, message) = (write("key", &shared.key)?, write("message", &case.message)?);
    let record = write("record", &encode_salt_record(&shared.salt))?;
    let hash = write("hash", &case.plaintext_hash)?;
    let files = EncryptProveFiles {
        recipient_key: &key,
        message: &message,
        salt_record: &record,
        plaintext_hash: &hash,
        ciphertext: &folder.join("ciphertext"),
        proof: &folder.join("proof"),
        public_inputs: &folder.join("public-inputs"),
    };
    let mut source = listed(vec![shared.scalar, PROOF_SEED]);
    encrypt_prove(&files, archive, &mut source)
        .map_err(|refusal| format!("{name}: encrypt-prove refused: {refusal}"))?;
    let read = |path: &Path| std::fs::read(path).map_err(|error| error.to_string());
    comparison.equal(
        name,
        "ciphertext file",
        &read(files.ciphertext)?,
        &ciphertext,
    );
    comparison.equal(
        name,
        "public inputs file",
        &read(files.public_inputs)?,
        &public_inputs,
    );

    // The proof verifies under the development verification key.
    let verification_key =
        verification_key_from_bytes(&read(&archive.join("keys/verification-key.bin"))?)?;
    let public = PublicInputs::from_bytes(&read(files.public_inputs)?)
        .map_err(|error| format!("{name}: public inputs file: {error:?}"))?;
    let proof = proof_from_bytes(&read(files.proof)?)?;
    let accepted = verify(&verification_key, &public, &proof)
        .map_err(|error| format!("{name}: verification could not run: {error:?}"))?;
    comparison.compared += 1;
    if !accepted {
        comparison.failures.push(format!(
            "{name}: the proof does not verify under the development verification key"
        ));
    }

    // The key holder recovers the bytes with the secret of the vectors.
    let secret = write("secret", &shared.secret)?;
    let recovered = folder.join("recovered");
    decrypt(&secret, files.ciphertext, &hash, &recovered)
        .map_err(|refusal| format!("{name}: decrypt refused: {refusal}"))?;
    comparison.equal(name, "recovered bytes", &read(&recovered)?, &case.message);
    Ok(())
}

fn run() -> Result<(), String> {
    println!("{MARKER}");
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (archive, corpus) = match arguments.as_slice() {
        [archive] => (
            PathBuf::from(archive),
            Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/corpus.json"),
        ),
        [archive, corpus] => (PathBuf::from(archive), PathBuf::from(corpus)),
        _ => return Err("usage: check-encryption ARCHIVE-DIRECTORY [CORPUS-FILE]".to_string()),
    };
    let (shared, cases) = read_corpus(&corpus)?;
    let directory = scratch_directory()?;
    let mut comparison = Comparison::default();
    let mut outcome = Ok(());
    for case in &cases {
        if let Err(error) = check_case(&mut comparison, &shared, case, &archive, &directory) {
            outcome = Err(error);
            break;
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    for failure in &comparison.failures {
        eprintln!("{failure}");
    }
    outcome?;
    if comparison.failures.is_empty() {
        println!(
            "check-encryption: {} values over {} messages equal the vectors, every proof verifies, every message is recovered",
            comparison.compared,
            cases.len()
        );
        Ok(())
    } else {
        Err(format!(
            "{} values differ from the vectors",
            comparison.failures.len()
        ))
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("check-encryption: {message}");
            ExitCode::FAILURE
        }
    }
}
