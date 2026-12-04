//! The four circuits that each drop one equation of `Circuit`, built with the real curve and
//! the real hash (`Toy.lean` shows the same four with whole numbers).

use super::honest::{ephemeral_scalar, honest, recipient};
use verifiable_encryption::reference::byte_format::{decode, DecodeError};
use verifiable_encryption::reference::encryption::{
    body_digest, circuit_equations, mask, plaintext_hash, unmask, Ciphertext, Equations, Statement,
    Witness,
};
use verifiable_encryption::reference::field::{Field, U256};
use verifiable_encryption::reference::jubjub::{generator, multiply};

/// Which equation the weakened circuit leaves out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    EphemeralBinding,
    Masking,
    DigestBinding,
    HashBinding,
}

impl Dropped {
    /// The Lean theorem that shows the equation is necessary.
    pub fn theorem(self) -> &'static str {
        match self {
            Dropped::EphemeralBinding => "ephemeral_binding_is_necessary",
            Dropped::Masking => "masking_is_necessary",
            Dropped::DigestBinding => "digest_binding_is_necessary",
            Dropped::HashBinding => "hash_binding_is_necessary",
        }
    }

    /// The value of the dropped equation in `equations`.
    pub fn value_in(self, equations: &Equations) -> bool {
        match self {
            Dropped::EphemeralBinding => equations.ephemeral_binding,
            Dropped::Masking => equations.masking,
            Dropped::DigestBinding => equations.digest_binding,
            Dropped::HashBinding => equations.hash_binding,
        }
    }

    /// The values of the three equations that stay in the circuit.
    pub fn others_in(self, equations: &Equations) -> [bool; 3] {
        let all = [
            (Dropped::EphemeralBinding, equations.ephemeral_binding),
            (Dropped::Masking, equations.masking),
            (Dropped::DigestBinding, equations.digest_binding),
            (Dropped::HashBinding, equations.hash_binding),
        ];
        let mut kept = all.iter().filter(|(d, _)| *d != self).map(|(_, v)| *v);
        [
            kept.next().unwrap(),
            kept.next().unwrap(),
            kept.next().unwrap(),
        ]
    }
}

pub struct Refutation {
    pub dropped: Dropped,
    pub witness: Witness,
    pub statement: Statement,
    /// The ciphertext the verifier holds and the key holder decrypts.
    pub held: Ciphertext,
    /// The body the prover used when it satisfied the weakened circuit.
    pub proved_body: [Field; 5],
    pub equations: Equations,
    pub unmasked: [Field; 5],
    pub unmasked_hash: Field,
    /// The hash recomputed by the key holder differs from the claimed one.
    pub hash_mismatch: bool,
    pub decoding: Result<(U256, Vec<u8>), DecodeError>,
}

fn build(
    dropped: Dropped,
    witness: Witness,
    statement: Statement,
    proved_body: [Field; 5],
    held: Ciphertext,
) -> Refutation {
    let keys = recipient();
    let equations = circuit_equations(&statement, &witness, &proved_body);
    let unmasked = unmask(&keys.secret, &held);
    let unmasked_hash = plaintext_hash(&unmasked);
    let fields: Vec<U256> = unmasked.iter().map(|f| f.to_u256()).collect();
    Refutation {
        dropped,
        witness,
        decoding: decode(&fields),
        hash_mismatch: unmasked_hash != statement.plaintext_hash,
        statement,
        held,
        proved_body,
        equations,
        unmasked,
        unmasked_hash,
    }
}

pub fn all() -> Vec<Refutation> {
    let keys = recipient();
    let honest = honest();
    let scalar = ephemeral_scalar();
    let witness = Witness {
        scalar,
        plaintext: honest.packed,
    };
    let generator_point = generator();
    let honest_ciphertext = Ciphertext {
        ephemeral: honest.ephemeral,
        body: honest.body,
    };
    let honest_statement = honest.statement.clone();

    // A published point that is not the generator times the scalar: the generator times the
    // scalar plus one. The pads use it, the proof never ties it to the scalar.
    let one = U256::ONE;
    let other_scalar = scalar.checked_add(&one).expect("the scalar plus one fits");
    let fake_ephemeral = multiply(&other_scalar, &generator_point);
    let fake_body = mask(&honest.packed, &honest.shared, &fake_ephemeral);
    let ephemeral_binding = build(
        Dropped::EphemeralBinding,
        witness.clone(),
        Statement {
            key: keys.public,
            ephemeral: fake_ephemeral,
            body_digest: body_digest(&fake_body),
            plaintext_hash: honest.plaintext_hash,
        },
        fake_body,
        Ciphertext {
            ephemeral: fake_ephemeral,
            body: fake_body,
        },
    );

    // A body of zeros: nothing ties it to the plaintext.
    let zero_body = [Field::zero(); 5];
    let masking = build(
        Dropped::Masking,
        witness.clone(),
        Statement {
            body_digest: body_digest(&zero_body),
            ..honest_statement.clone()
        },
        zero_body,
        Ciphertext {
            ephemeral: honest.ephemeral,
            body: zero_body,
        },
    );

    // A digest of another body: the proof speaks about the honest body, the verifier holds the
    // other one.
    let other_body = [1, 2, 3, 4, 5].map(Field::from_u64);
    let digest_binding = build(
        Dropped::DigestBinding,
        witness.clone(),
        Statement {
            body_digest: body_digest(&other_body),
            ..honest_statement.clone()
        },
        honest.body,
        Ciphertext {
            ephemeral: honest.ephemeral,
            body: other_body,
        },
    );

    // A hash of nothing in particular: the honest ciphertext does not decrypt to data with it.
    let hash_binding = build(
        Dropped::HashBinding,
        witness,
        Statement {
            plaintext_hash: Field::zero(),
            ..honest_statement
        },
        honest.body,
        honest_ciphertext,
    );

    vec![ephemeral_binding, masking, digest_binding, hash_binding]
}
