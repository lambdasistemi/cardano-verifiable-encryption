//! What the `prove-example` and `verify-proof` commands do with bytes and files. Both load the
//! development keys that sit in the archive, beside the program, and both say first that the keys
//! are for test networks only.
//!
//! The honest example is read from the archive's `vectors/corpus.json`; the program holds none of
//! the test inputs. A proof file is the 192 bytes of the three points. A public inputs file is the
//! 192 bytes of the six words of `ByteFormat.publicInputs`: the policy key, the ephemeral point,
//! the body digest and the plaintext hash.

use crate::json::{parse, Json};
use std::fmt;
use std::path::Path;
use verifiable_encryption_circuit::assign::{assign_honest, AssignError};
use verifiable_encryption_circuit::circuit::{PublicInputs, PublicInputsError};
use verifiable_encryption_circuit::proof::{
    proof_from_bytes, proof_to_bytes, prove_with_seed, proving_key_from_bytes,
    verification_key_from_bytes, verify,
};

pub use verifiable_encryption_circuit::proof::DEVELOPMENT_KEYS_NOTICE;

/// Where the keys and the test vectors sit, relative to the directory of the program.
pub const PROVING_KEY: &str = "keys/proving-key.bin";
pub const VERIFICATION_KEY: &str = "keys/verification-key.bin";
pub const CORPUS: &str = "vectors/corpus.json";

/// The most bytes read from a key file, and from the vectors file.
pub const MAXIMUM_KEY_BYTES: usize = 8 << 20;
pub const MAXIMUM_CORPUS_BYTES: usize = 1 << 20;

/// Why a command refused its input or could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofRefusal {
    /// A file the program reads from the archive is missing or unreadable.
    File {
        path: String,
        reason: String,
    },
    /// A key file is not a key.
    Key(String),
    /// The honest example in the vectors file is not readable as the program expects.
    Corpus(String),
    Assignment(AssignError),
    ProofFile(String),
    PublicInputs(PublicInputsError),
    /// The proof could not be made or checked at all.
    Synthesis(String),
    Randomness(String),
    /// The proof does not verify for these public inputs.
    Refused,
}

impl fmt::Display for ProofRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofRefusal::File { path, reason } => {
                write!(formatter, "cannot read {path}: {reason}")
            }
            ProofRefusal::Key(message) => write!(formatter, "{message}"),
            ProofRefusal::Corpus(message) => write!(formatter, "{CORPUS}: {message}"),
            ProofRefusal::Assignment(error) => write!(formatter, "the honest example: {error:?}"),
            ProofRefusal::ProofFile(message) => write!(formatter, "proof file: {message}"),
            ProofRefusal::PublicInputs(PublicInputsError::Length { length }) => write!(
                formatter,
                "public inputs file: wrong length, {length} bytes where six words have 192"
            ),
            ProofRefusal::PublicInputs(PublicInputsError::NonCanonical { index }) => write!(
                formatter,
                "public inputs file: word {} is at or above the field modulus",
                index + 1
            ),
            ProofRefusal::Synthesis(message) => write!(formatter, "{message}"),
            ProofRefusal::Randomness(message) => {
                write!(formatter, "could not obtain randomness: {message}")
            }
            ProofRefusal::Refused => write!(
                formatter,
                "proof refused: it does not verify for these public inputs"
            ),
        }
    }
}

/// A file of the archive, at most `limit` bytes.
pub fn read_file(directory: &Path, name: &str, limit: usize) -> Result<Vec<u8>, ProofRefusal> {
    use std::io::Read;
    let path = directory.join(name);
    let fail = |error: std::io::Error| ProofRefusal::File {
        path: path.display().to_string(),
        reason: error.to_string(),
    };
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .map_err(fail)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.len() > limit {
        return Err(ProofRefusal::File {
            path: path.display().to_string(),
            reason: format!("more than {limit} bytes"),
        });
    }
    Ok(bytes)
}

fn hex_bytes(value: &Json, name: &str) -> Result<Vec<u8>, ProofRefusal> {
    let corpus = |message: String| ProofRefusal::Corpus(message);
    let text = value.as_str().map_err(corpus)?;
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProofRefusal::Corpus(format!("{name} is not hexadecimal")));
    }
    Ok((0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("checked"))
        .collect())
}

/// The public inputs and the proof of the honest example of the vectors file, with the proof
/// randomness drawn from `seed`.
pub fn prove_example(directory: &Path, seed: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>), ProofRefusal> {
    let corpus_text = read_file(directory, CORPUS, MAXIMUM_CORPUS_BYTES)?;
    let corpus = parse(&String::from_utf8_lossy(&corpus_text)).map_err(ProofRefusal::Corpus)?;
    let example = corpus.get("honest_example").map_err(ProofRefusal::Corpus)?;
    let field = |name: &str| example.get(name).map_err(ProofRefusal::Corpus);
    let key: [u8; 64] = hex_bytes(
        field("recipient_public_key")?
            .get("bytes")
            .map_err(ProofRefusal::Corpus)?,
        "recipient_public_key",
    )?
    .try_into()
    .map_err(|_| ProofRefusal::Corpus("recipient_public_key is not 64 bytes".to_string()))?;
    let scalar: [u8; 32] = hex_bytes(field("ephemeral_scalar")?, "ephemeral_scalar")?
        .try_into()
        .map_err(|_| ProofRefusal::Corpus("ephemeral_scalar is not 32 bytes".to_string()))?;
    let mut fields = [[0u8; 32]; 5];
    let packed = field("packed_fields")?
        .as_array()
        .map_err(ProofRefusal::Corpus)?;
    if packed.len() != fields.len() {
        return Err(ProofRefusal::Corpus(
            "packed_fields is not five words".to_string(),
        ));
    }
    for (slot, word) in fields.iter_mut().zip(packed) {
        *slot = hex_bytes(word, "packed_fields")?
            .try_into()
            .map_err(|_| ProofRefusal::Corpus("a packed field is not 32 bytes".to_string()))?;
    }
    let assignment = assign_honest(&key, &scalar, &fields).map_err(ProofRefusal::Assignment)?;
    let proving = proving_key_from_bytes(&read_file(directory, PROVING_KEY, MAXIMUM_KEY_BYTES)?)
        .map_err(ProofRefusal::Key)?;
    let proof = prove_with_seed(&proving, &assignment.public, &assignment.witness, seed)
        .map_err(|error| ProofRefusal::Synthesis(format!("the proof was not made: {error:?}")))?;
    Ok((proof_to_bytes(&proof), assignment.public.to_bytes()))
}

/// Check a proof file against a public inputs file under the verification key of the archive. A
/// proof that does not verify is `Err(Refused)`. Both files are read before any key is loaded.
pub fn verify_proof(
    directory: &Path,
    proof: &[u8],
    public_inputs: &[u8],
) -> Result<(), ProofRefusal> {
    let public = PublicInputs::from_bytes(public_inputs).map_err(ProofRefusal::PublicInputs)?;
    let proof = proof_from_bytes(proof).map_err(ProofRefusal::ProofFile)?;
    let key =
        verification_key_from_bytes(&read_file(directory, VERIFICATION_KEY, MAXIMUM_KEY_BYTES)?)
            .map_err(ProofRefusal::Key)?;
    match verify(&key, &public, &proof) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ProofRefusal::Refused),
        Err(error) => Err(ProofRefusal::Synthesis(format!(
            "the proof was not checked: {error:?}"
        ))),
    }
}

/// The directory and file name a path will create or replace, the directory resolved.
fn destination(path: &Path) -> Option<(std::path::PathBuf, std::ffi::OsString)> {
    let parent = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Some((
        std::fs::canonicalize(parent).ok()?,
        path.file_name()?.to_os_string(),
    ))
}

/// Whether two paths name one destination: the same path, the same directory and file name by
/// other names, or one existing file reached by two names.
pub fn same_destination(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if first == second {
        return true;
    }
    if let (Some(a), Some(b)) = (destination(first), destination(second)) {
        if a == b {
            return true;
        }
    }
    match (std::fs::metadata(first), std::fs::metadata(second)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

fn partial(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".partial");
    std::path::PathBuf::from(name)
}

/// Write two files so that either both exist afterwards or neither is left behind: each is written
/// beside its destination under a temporary name, then both are moved into place. The destinations
/// must be two different files.
pub fn write_both(first: (&Path, &[u8]), second: (&Path, &[u8])) -> Result<(), String> {
    if same_destination(first.0, second.0) {
        return Err(format!(
            "{} and {} are the same file; the proof and its public inputs need two files",
            first.0.display(),
            second.0.display()
        ));
    }
    let (first_temporary, second_temporary) = (partial(first.0), partial(second.0));
    let discard = || {
        let _ = std::fs::remove_file(&first_temporary);
        let _ = std::fs::remove_file(&second_temporary);
    };
    let fail =
        |path: &Path, error: std::io::Error| format!("cannot write {}: {error}", path.display());
    for (temporary, destination, bytes) in [
        (&first_temporary, first.0, first.1),
        (&second_temporary, second.0, second.1),
    ] {
        if let Err(error) = std::fs::write(temporary, bytes) {
            discard();
            return Err(fail(destination, error));
        }
    }
    if let Err(error) = std::fs::rename(&first_temporary, first.0) {
        discard();
        return Err(fail(first.0, error));
    }
    if let Err(error) = std::fs::rename(&second_temporary, second.0) {
        discard();
        let _ = std::fs::remove_file(first.0);
        return Err(fail(second.0, error));
    }
    Ok(())
}
