//! For each of the four equations of the circuit: a statement the circuit without that equation
//! accepts, with the other three equations true and the dropped one false, while the key holder
//! cannot read back data with the claimed hash. Real Jubjub and Poseidon.

mod support;

use support::refutations::{all, Dropped};

#[test]
fn there_are_four_refutations_one_for_each_equation() {
    let dropped: Vec<Dropped> = all().iter().map(|r| r.dropped).collect();
    assert_eq!(
        dropped,
        [
            Dropped::EphemeralBinding,
            Dropped::Masking,
            Dropped::DigestBinding,
            Dropped::HashBinding
        ]
    );
}

#[test]
fn the_dropped_equation_is_false_and_the_three_others_are_true() {
    for refutation in all() {
        let name = refutation.dropped.theorem();
        assert!(
            !refutation.dropped.value_in(&refutation.equations),
            "{name}: dropped equation"
        );
        assert_eq!(
            refutation.dropped.others_in(&refutation.equations),
            [true; 3],
            "{name}"
        );
    }
}

#[test]
fn the_key_holder_cannot_read_back_data_with_the_claimed_hash() {
    for refutation in all() {
        assert!(refutation.hash_mismatch, "{}", refutation.dropped.theorem());
        assert_ne!(
            refutation.unmasked_hash,
            refutation.statement.plaintext_hash
        );
    }
}

#[test]
fn the_verifier_holds_the_ciphertext_the_statement_describes() {
    for refutation in all() {
        let name = refutation.dropped.theorem();
        let digest =
            verifiable_encryption::reference::encryption::body_digest(&refutation.held.body);
        match refutation.dropped {
            Dropped::DigestBinding => {
                assert_eq!(digest, refutation.statement.body_digest, "{name}");
                assert_ne!(refutation.held.body, refutation.proved_body, "{name}");
            }
            _ => assert_eq!(refutation.held.body, refutation.proved_body, "{name}"),
        }
    }
}

#[test]
fn a_body_of_zeros_decodes_to_a_refusal_with_a_named_reason() {
    let masking = all()
        .into_iter()
        .find(|r| r.dropped == Dropped::Masking)
        .unwrap();
    assert!(masking.decoding.is_err(), "{:?}", masking.decoding);
}

#[test]
fn a_wrong_hash_still_decodes_to_the_source_but_not_to_the_claimed_hash() {
    let hash = all()
        .into_iter()
        .find(|r| r.dropped == Dropped::HashBinding)
        .unwrap();
    assert_eq!(
        hash.decoding.map(|(_, bytes)| bytes),
        Ok(support::inputs::SOURCE.to_vec())
    );
}
