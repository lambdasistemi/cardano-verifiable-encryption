//! What each transaction does: the honest attestation, and each thing that can be done to it or
//! beside it.
//!
//! A case names the key applied to the policy, the redeemer, the entries under the policy and the
//! entries under an unrelated policy. The token name of an attestation is computed here from the
//! words the redeemer carries, so a case that changes a word changes the name with it, and is
//! refused for the word and not for the name. A case that is about the name changes the name only.

use ark_bls12_381::Bls12_381;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Proof;
use pallas_crypto::hash::Hasher;
use verifiable_encryption_circuit::words::{field_from_word, field_to_word};
use verifiable_encryption_onchain_vectors::data::Data;
use verifiable_encryption_onchain_vectors::{add_modulus, proof_data, INPUT_NAMES};

/// The released values a case starts from.
pub struct Honest {
    /// The six public inputs, in the order of `publicInputs`: the key, the ephemeral point, the
    /// digest of the body and the hash of the plaintext.
    pub words: [[u8; 32]; 6],
    pub proof: Proof<Bls12_381>,
}

/// One transaction to evaluate.
pub struct Case {
    pub name: String,
    /// The two words of the key applied to the policy.
    pub key: [Vec<u8>; 2],
    pub redeemer: Data,
    /// The entries under the policy: a name and a quantity.
    pub entries: Vec<(Vec<u8>, i64)>,
    /// The entries under an unrelated policy.
    pub unrelated: Vec<(Vec<u8>, i64)>,
}

/// The name of the token an attestation mints: Blake2b-256 of the four words it carries.
pub fn token_name(words: &[Vec<u8>; 4]) -> Vec<u8> {
    Hasher::<256>::hash(&words.concat()).to_vec()
}

fn attest(words: &[Vec<u8>; 4], proof: Data) -> Data {
    let mut fields: Vec<Data> = words.iter().cloned().map(Data::Bytes).collect();
    fields.push(proof);
    Data::Constructor(0, fields)
}

fn burn() -> Data {
    Data::Constructor(1, vec![])
}

fn another_name(name: &[u8]) -> Vec<u8> {
    let mut other = name.to_vec();
    other[31] ^= 1;
    other
}

/// The word of a field element one above the word.
fn plus_one(word: &[u8]) -> Vec<u8> {
    let word: [u8; 32] = word.try_into().expect("32 bytes");
    let value = field_from_word(&word).expect("a canonical word") + Fq::from(1u64);
    field_to_word(&value).to_vec()
}

/// The key that is twice the key of the proof: another point of the subgroup.
fn other_key(key: &[Vec<u8>; 2]) -> [Vec<u8>; 2] {
    let coordinate = |word: &Vec<u8>| {
        field_from_word(word.as_slice().try_into().expect("32 bytes")).expect("canonical")
    };
    let point = EdwardsAffine::new_unchecked(coordinate(&key[0]), coordinate(&key[1]));
    assert!(point.is_on_curve(), "the key of the proof is a point");
    let doubled = (point.into_group() + point.into_group()).into_affine();
    [
        field_to_word(&doubled.x).to_vec(),
        field_to_word(&doubled.y).to_vec(),
    ]
}

/// Every case, for the released values.
pub fn cases(honest: &Honest) -> Vec<Case> {
    let word = |index: usize| honest.words[index].to_vec();
    let key = [word(0), word(1)];
    let words = [word(2), word(3), word(4), word(5)];
    let proof = proof_data(&honest.proof);
    let name = token_name(&words);
    let unrelated_name = b"an unrelated token".to_vec();

    let mut cases = Vec::new();
    let mut add = |name: &str,
                   key: &[Vec<u8>; 2],
                   redeemer: Data,
                   entries: Vec<(Vec<u8>, i64)>,
                   unrelated: Vec<(Vec<u8>, i64)>| {
        cases.push(Case {
            name: name.to_string(),
            key: key.clone(),
            redeemer,
            entries,
            unrelated,
        });
    };

    // What the policy accepts.
    add(
        "one_mint_is_reachable",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), 1)],
        vec![],
    );
    add(
        "mint-beside-an-unrelated-policy",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), 1)],
        vec![(unrelated_name.clone(), 5)],
    );
    add(
        "mint_then_burn_is_reachable",
        &key,
        burn(),
        vec![(name.clone(), -1)],
        vec![],
    );
    add(
        "burn-of-two-names",
        &key,
        burn(),
        vec![(name.clone(), -1), (another_name(&name), -3)],
        vec![],
    );
    add(
        "burn-beside-an-unrelated-mint",
        &key,
        burn(),
        vec![(name.clone(), -1)],
        vec![(unrelated_name.clone(), 5)],
    );

    // The proof, the key and each word: refused because the pairing equation does not hold.
    add(
        "other_key_is_refused",
        &other_key(&key),
        attest(&words, proof.clone()),
        vec![(name.clone(), 1)],
        vec![],
    );
    for (index, input) in ["key-x", "key-y"].iter().enumerate() {
        let mut changed = key.clone();
        changed[index] = plus_one(&key[index]);
        add(
            &format!("changed-{input}"),
            &changed,
            attest(&words, proof.clone()),
            vec![(name.clone(), 1)],
            vec![],
        );
    }
    let largest = field_to_word(&-Fq::from(1u64)).to_vec();
    let modulus = Fq::MODULUS.to_bytes_be();
    for (index, input) in INPUT_NAMES[2..].iter().enumerate() {
        let with = |label: String, replacement: Vec<u8>| {
            let mut changed = words.clone();
            changed[index] = replacement;
            (label, token_name(&changed), changed)
        };
        let honest_word = words[index].clone();
        let lengths = (
            honest_word[1..].to_vec(),
            [vec![0u8], honest_word.clone()].concat(),
        );
        let mut variants = vec![
            // The equation fails for a word that was changed, or is the largest canonical word.
            with(
                if *input == "plaintext-hash" {
                    "wrong_hash_is_refused".to_string()
                } else {
                    format!("changed-{input}")
                },
                plus_one(&honest_word),
            ),
            with(format!("modulus-minus-one-in-{input}"), largest.clone()),
            // A word that is not canonical is refused before anything else is done with it.
            with(format!("modulus-in-{input}"), modulus.clone()),
            with(format!("short-word-for-{input}"), lengths.0),
            with(format!("long-word-for-{input}"), lengths.1),
        ];
        let alias = add_modulus(honest_word.as_slice().try_into().expect("32 bytes")).expect(
            "the released words have an alias, as the verifier cases of the released proof require",
        );
        variants.push(with(format!("modulus-added-to-{input}"), alias.to_vec()));
        for (label, changed_name, changed) in variants {
            add(
                &label,
                &key,
                attest(&changed, proof.clone()),
                vec![(changed_name, 1)],
                vec![],
            );
        }
    }
    for (index, input) in ["key-x", "key-y"].iter().enumerate() {
        let mut changed = key.clone();
        changed[index] = modulus.clone();
        add(
            &format!("modulus-in-{input}"),
            &changed,
            attest(&words, proof.clone()),
            vec![(name.clone(), 1)],
            vec![],
        );
    }
    // A proof of the same shape that is not the proof of this statement, and proofs whose points
    // do not decode.
    let Data::Constructor(_, parts) = &proof else {
        unreachable!("a proof is a constructor")
    };
    add(
        "a-different-proof",
        &key,
        attest(
            &words,
            Data::Constructor(
                0,
                vec![parts[2].clone(), parts[1].clone(), parts[0].clone()],
            ),
        ),
        vec![(name.clone(), 1)],
        vec![],
    );
    for (label, index, length) in [("a", 0, 48), ("b", 1, 96)] {
        let mut broken = parts.clone();
        broken[index] = Data::Bytes(vec![0u8; length]);
        add(
            &format!("proof-point-{label}-does-not-decode"),
            &key,
            attest(&words, Data::Constructor(0, broken)),
            vec![(name.clone(), 1)],
            vec![],
        );
    }

    // The entries of an attestation are exactly the computed name at quantity one.
    add(
        "wrong-name",
        &key,
        attest(&words, proof.clone()),
        vec![(another_name(&name), 1)],
        vec![],
    );
    add(
        "two_tokens_are_refused",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), 2)],
        vec![],
    );
    add(
        "second-positive-name",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), 1), (another_name(&name), 1)],
        vec![],
    );
    add(
        "mint-mixed-with-a-burn",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), 1), (another_name(&name), -1)],
        vec![],
    );
    add(
        "attest-with-a-burn-of-its-name",
        &key,
        attest(&words, proof.clone()),
        vec![(name.clone(), -1)],
        vec![],
    );

    // The burn branch.
    add(
        "burn_with_a_mint_is_refused",
        &key,
        burn(),
        vec![(name.clone(), -1), (another_name(&name), 1)],
        vec![],
    );
    add(
        "burn-of-a-mint-only",
        &key,
        burn(),
        vec![(name.clone(), 1)],
        vec![],
    );

    // A redeemer that is not one of the two shapes, and one that brings a key of its own.
    let mut with_a_key: Vec<Data> = words.iter().cloned().map(Data::Bytes).collect();
    with_a_key.push(proof.clone());
    with_a_key.extend(key.iter().cloned().map(Data::Bytes));
    add(
        "redeemer-with-a-key",
        &other_key(&key),
        Data::Constructor(0, with_a_key),
        vec![(name.clone(), 1)],
        vec![],
    );
    add(
        "unknown-redeemer",
        &key,
        Data::Constructor(2, vec![]),
        vec![(name.clone(), 1)],
        vec![],
    );
    cases
}
