//! The values the on-chain verifier is run on, made from the released verification key, proof and
//! public inputs, and the answer arkworks gives for each.
//!
//! The released files are read with the circuit crate. Every point is written in its compressed
//! form, the form the Plutus builtins read. Every public input is a 32-byte big-endian word, as in
//! `ByteFormat.publicInputs`. The cases are the honest proof, the same proof with each one of the
//! six public inputs changed, the same proof with each one of the six words replaced by the word
//! plus the field modulus (the same field element, not canonical), each word replaced by the
//! modulus, by the largest canonical word, by a word one byte short and by a word one byte long,
//! and two lists of the wrong length.

pub mod data;

use ark_bls12_381::Bls12_381;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Proof, VerifyingKey};
use ark_serialize::CanonicalSerialize;
use data::Data;
use verifiable_encryption_circuit::circuit::PublicInputs;
use verifiable_encryption_circuit::proof::verify;
use verifiable_encryption_circuit::words::{field_from_word, field_to_word};
use verifiable_encryption_circuit::Fq;

/// What the on-chain verifier must do with a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expectation {
    Accept,
    /// Refused because the pairing equation does not hold.
    RefuseEquation,
    /// Refused because a public input is not a canonical field element, before any arithmetic.
    RefuseNotCanonical,
    /// Refused because there are not six public inputs.
    RefuseCount,
}

impl Expectation {
    /// The word the check reads.
    pub fn word(self) -> &'static str {
        match self {
            Expectation::Accept => "accept",
            Expectation::RefuseEquation => "refuse-equation",
            Expectation::RefuseNotCanonical => "refuse-not-canonical",
            Expectation::RefuseCount => "refuse-count",
        }
    }
}

/// One thing to run the compiled verifier on.
pub struct Case {
    pub name: String,
    pub expectation: Expectation,
    /// The six words (or however many the case sends).
    pub words: Vec<Vec<u8>>,
}

/// What each public input is, in the order of `ByteFormat.publicInputs`.
pub const INPUT_NAMES: [&str; 6] = [
    "key-x",
    "key-y",
    "ephemeral-x",
    "ephemeral-y",
    "body-digest",
    "plaintext-hash",
];

/// The cases for the honest public inputs: six words.
pub fn cases(honest: &[[u8; 32]; 6]) -> Vec<Case> {
    let words = |changed: Option<(usize, Vec<u8>)>| -> Vec<Vec<u8>> {
        let mut words: Vec<Vec<u8>> = honest.iter().map(|word| word.to_vec()).collect();
        if let Some((index, word)) = changed {
            words[index] = word;
        }
        words
    };
    let mut cases = vec![Case {
        name: "honest-proof".to_string(),
        expectation: Expectation::Accept,
        words: words(None),
    }];
    for (index, name) in INPUT_NAMES.iter().enumerate() {
        let one = Fq::from(1u64);
        let changed = field_from_word(&honest[index]).expect("honest words are canonical") + one;
        cases.push(Case {
            name: format!("changed-{name}"),
            expectation: Expectation::RefuseEquation,
            words: words(Some((index, field_to_word(&changed).to_vec()))),
        });
    }
    // Every input is sent as a word the field cannot hold, each in its own case, and as the
    // largest word it can hold: the boundaries of `decodeField` on each side.
    let modulus: Vec<u8> = Fq::MODULUS.to_bytes_be();
    let largest = field_to_word(&-Fq::from(1u64));
    for (index, name) in INPUT_NAMES.iter().enumerate() {
        if let Some(alias) = add_modulus(&honest[index]) {
            cases.push(Case {
                name: format!("modulus-added-to-{name}"),
                expectation: Expectation::RefuseNotCanonical,
                words: words(Some((index, alias.to_vec()))),
            });
        }
        cases.push(Case {
            name: format!("modulus-in-{name}"),
            expectation: Expectation::RefuseNotCanonical,
            words: words(Some((index, modulus.clone()))),
        });
        cases.push(Case {
            name: format!("modulus-minus-one-in-{name}"),
            expectation: Expectation::RefuseEquation,
            words: words(Some((index, largest.to_vec()))),
        });
        cases.push(Case {
            name: format!("short-word-for-{name}"),
            expectation: Expectation::RefuseNotCanonical,
            words: words(Some((index, honest[index][1..].to_vec()))),
        });
        let mut long = vec![0u8];
        long.extend_from_slice(&honest[index]);
        cases.push(Case {
            name: format!("long-word-for-{name}"),
            expectation: Expectation::RefuseNotCanonical,
            words: words(Some((index, long))),
        });
    }
    let mut five = words(None);
    five.pop();
    cases.push(Case {
        name: "five-inputs".to_string(),
        expectation: Expectation::RefuseCount,
        words: five,
    });
    let mut seven = words(None);
    seven.push(vec![0u8; 32]);
    cases.push(Case {
        name: "seven-inputs".to_string(),
        expectation: Expectation::RefuseCount,
        words: seven,
    });
    cases
}

/// The word plus the field modulus, as a 256-bit word, or `None` when that does not fit: the
/// words that have such an alias are the ones the canonical check must refuse.
pub fn add_modulus(word: &[u8; 32]) -> Option<[u8; 32]> {
    let modulus = Fq::MODULUS.to_bytes_be();
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for position in (0..32).rev() {
        let digit = word[position] as u16 + modulus[position] as u16 + carry;
        sum[position] = (digit & 0xff) as u8;
        carry = digit >> 8;
    }
    (carry == 0).then_some(sum)
}

/// The compressed bytes of one point.
fn compressed<T: CanonicalSerialize>(point: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    point
        .serialize_compressed(&mut bytes)
        .expect("a point writes to memory");
    bytes
}

/// The verification key as the parameter of the verifier: five fields, `alpha`, `beta`, `gamma`,
/// `delta` and the list of the constant point followed by one point for each public input.
pub fn key_data(key: &VerifyingKey<Bls12_381>) -> Data {
    Data::Constructor(
        0,
        vec![
            Data::Bytes(compressed(&key.alpha_g1)),
            Data::Bytes(compressed(&key.beta_g2)),
            Data::Bytes(compressed(&key.gamma_g2)),
            Data::Bytes(compressed(&key.delta_g2)),
            Data::List(
                key.gamma_abc_g1
                    .iter()
                    .map(|point| Data::Bytes(compressed(point)))
                    .collect(),
            ),
        ],
    )
}

/// The proof as the verifier and the policy read it: `a`, `b` and `c` as compressed points.
pub fn proof_data(proof: &Proof<Bls12_381>) -> Data {
    Data::Constructor(
        0,
        vec![
            Data::Bytes(compressed(&proof.a)),
            Data::Bytes(compressed(&proof.b)),
            Data::Bytes(compressed(&proof.c)),
        ],
    )
}

/// The script context the verifier is run with: a transaction the verifier ignores, the redeemer
/// (the public inputs and the proof) and the minting information.
pub fn context_data(words: &[Vec<u8>], proof: &Proof<Bls12_381>) -> Data {
    let redeemer = Data::Constructor(
        0,
        vec![
            Data::List(words.iter().cloned().map(Data::Bytes).collect()),
            proof_data(proof),
        ],
    );
    Data::Constructor(
        0,
        vec![
            Data::Integer(0),
            redeemer,
            Data::Constructor(0, vec![Data::Bytes(vec![0u8; 28])]),
        ],
    )
}

/// What arkworks says of a case: the expectation it implies. A list that is not six words, or a
/// word that is not canonical, is refused before verification, as `PublicInputs` refuses it.
pub fn arkworks_verdict(
    key: &VerifyingKey<Bls12_381>,
    proof: &Proof<Bls12_381>,
    words: &[Vec<u8>],
) -> Result<Expectation, String> {
    if words.len() != 6 {
        return Ok(Expectation::RefuseCount);
    }
    let mut joined = Vec::new();
    for word in words {
        if word.len() != 32 {
            return Ok(Expectation::RefuseNotCanonical);
        }
        joined.extend_from_slice(word);
    }
    match PublicInputs::from_bytes(&joined) {
        Err(_) => Ok(Expectation::RefuseNotCanonical),
        Ok(public) => match verify(key, &public, proof) {
            Ok(true) => Ok(Expectation::Accept),
            Ok(false) => Ok(Expectation::RefuseEquation),
            Err(error) => Err(format!("arkworks could not check the proof: {error:?}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_modulus_added_to_zero_is_the_modulus() {
        let sum = add_modulus(&[0u8; 32]).expect("fits");
        assert_eq!(sum.to_vec(), Fq::MODULUS.to_bytes_be());
    }

    #[test]
    fn a_word_too_large_has_no_alias() {
        assert_eq!(add_modulus(&[0xff; 32]), None);
    }

    #[test]
    fn every_input_is_changed_in_its_own_case() {
        let honest: [[u8; 32]; 6] = std::array::from_fn(|index| {
            let mut word = [0u8; 32];
            word[31] = index as u8 + 1;
            word
        });
        let all = cases(&honest);
        for (index, name) in INPUT_NAMES.iter().enumerate() {
            let case = all
                .iter()
                .find(|case| case.name == format!("changed-{name}"))
                .expect("a case for the input");
            for (position, word) in case.words.iter().enumerate() {
                assert_eq!(*word == honest[position].to_vec(), position != index);
            }
        }
        assert_eq!(
            all.iter()
                .filter(|case| case.expectation == Expectation::Accept)
                .count(),
            1
        );
    }
}
