//! The committed corpus: it equals what the generator produces from the fixed test inputs, and it
//! holds every case the issue names, with each refusal's reason.

mod support;

use support::corpus;
use support::json::{parse, Json};
use support::legs;

fn committed_text() -> String {
    std::fs::read_to_string(legs::corpus_path(&support::checkout())).unwrap()
}

fn committed() -> Json {
    parse(&committed_text()).unwrap()
}

fn names(list: &Json) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|c| c.get("name").unwrap().as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_committed_corpus_is_what_the_generator_produces() {
    let generated = corpus::build(&support::checkout()).unwrap();
    assert_eq!(legs::same_bytes(&committed_text(), &generated), Ok(()));
}

#[test]
fn the_corpus_has_a_format_version_the_lean_revision_and_the_parameter_table() {
    let corpus = committed();
    assert_eq!(corpus.get("format_version").unwrap().as_int(), Ok(1));
    let pinned = corpus.get("pinned").unwrap();
    assert_eq!(pinned.get("lean_revision").unwrap().as_str(), Ok("0adf620"));
    let parameters = pinned.get("parameters").unwrap();
    for key in ["modulus", "subgroup_order", "generator", "poseidon"] {
        assert!(parameters.get(key).is_ok(), "no parameter {key}");
    }
    let poseidon = parameters.get("poseidon").unwrap();
    assert_eq!(
        poseidon.get("constants_sha256").unwrap().as_str().unwrap(),
        corpus::constants_digest()
    );
    assert_eq!(poseidon.get("round_constants").unwrap().as_int(), Ok(195));
}

#[test]
fn the_honest_example_names_its_lean_theorems_and_holds_every_intermediate_value() {
    let corpus = committed();
    let example = corpus.get("honest_example").unwrap();
    let theorems: Vec<&str> = example
        .get("lean_theorems")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(theorems, ["encrypt_satisfies_circuit", "decrypt_encrypt"]);
    for key in [
        "salt",
        "recipient_secret",
        "recipient_public_key",
        "ephemeral_scalar",
        "ephemeral_point",
        "shared_point",
        "source",
        "length",
        "packed_fields",
        "pads",
        "body",
        "body_bytes",
        "body_digest",
        "plaintext_hash",
        "name_preimage",
        "name",
        "circuit_equations",
        "recovered",
    ] {
        assert!(example.get(key).is_ok(), "no value {key}");
    }
    assert_eq!(example.get("pads").unwrap().as_array().unwrap().len(), 5);
    assert_eq!(
        example
            .get("name_preimage")
            .unwrap()
            .as_str()
            .unwrap()
            .len(),
        256
    );
    assert_eq!(example.get("name").unwrap().as_str().unwrap().len(), 64);
    assert!(example
        .get("source")
        .unwrap()
        .as_str()
        .unwrap()
        .ends_with("00"));
    let equations = example.get("circuit_equations").unwrap();
    for key in [
        "ephemeral_binding",
        "masking",
        "digest_binding",
        "hash_binding",
    ] {
        assert_eq!(equations.get(key).unwrap(), &Json::Bool(true), "{key}");
    }
    let recovered = example.get("recovered").unwrap();
    assert_eq!(recovered.get("equals_source").unwrap(), &Json::Bool(true));
    assert_eq!(
        recovered.get("source").unwrap(),
        example.get("source").unwrap()
    );
}

#[test]
fn the_accepted_byte_format_cases_cover_every_slot_boundary_and_trailing_zeros() {
    let corpus = committed();
    let cases = corpus.get("byte_format_cases").unwrap();
    let accepted = cases.get("accepted").unwrap();
    for length in [0, 1, 30, 31, 32, 62, 63, 92, 93] {
        assert!(
            names(accepted).contains(&format!("length {length}")),
            "length {length}"
        );
    }
    for case in accepted.as_array().unwrap() {
        assert_eq!(
            case.get("decoded_equals_source").unwrap(),
            &Json::Bool(true)
        );
    }
    let trailing = names(accepted);
    assert!(trailing.iter().any(|n| n.contains("final zero byte")));
    assert!(trailing
        .iter()
        .any(|n| n.contains("several final zero bytes")));
}

#[test]
fn two_messages_that_differ_by_a_final_zero_have_different_fields_and_hashes() {
    let corpus = committed();
    let pair = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("two_messages_differing_by_a_final_zero")
        .unwrap();
    let (first, second) = (pair.get("first").unwrap(), pair.get("second").unwrap());
    for key in ["packed_fields", "plaintext_hash", "body", "name"] {
        assert_ne!(first.get(key).unwrap(), second.get(key).unwrap(), "{key}");
    }
}

#[test]
fn every_refusal_has_its_stage_and_a_reason() {
    let corpus = committed();
    let refused = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("refused")
        .unwrap();
    let list = refused.as_array().unwrap();
    // The name of each refusal, the stage that refuses it and the reason it names, in order.
    let wanted = [
        ("94 bytes", "encode", "length_above_93"),
        (
            "salt at the modulus, as the encoder sees it",
            "encode",
            "salt_at_or_above_modulus",
        ),
        ("length of 94", "decode", "length_above_93"),
        (
            "salt at the modulus, as the decoder sees it",
            "decode",
            "salt_at_or_above_modulus",
        ),
        ("first slot of 256^31", "decode", "slot_above_248_bits"),
        ("second slot of 256^31", "decode", "slot_above_248_bits"),
        ("third slot of 256^31", "decode", "slot_above_248_bits"),
        (
            "nonzero byte after a message of one byte",
            "decode",
            "nonzero_padding",
        ),
        (
            "nonzero byte after a message of 31 bytes",
            "decode",
            "nonzero_padding",
        ),
        (
            "nonzero byte after a message of 92 bytes",
            "decode",
            "nonzero_padding",
        ),
        (
            "field word equal to the modulus",
            "decode_field",
            "at_or_above_modulus",
        ),
        (
            "field word one above the modulus",
            "decode_field",
            "at_or_above_modulus",
        ),
        (
            "a valid value plus the modulus",
            "decode_field",
            "at_or_above_modulus",
        ),
        ("field word of 31 bytes", "decode_field", "wrong_width"),
        ("field word of 33 bytes", "decode_field", "wrong_width"),
        ("body with an extra field", "decode_body", "wrong_length"),
        ("body of four fields", "decode_body", "wrong_length"),
        (
            "body whose last field equals the modulus",
            "decode_body",
            "word_at_or_above_modulus",
        ),
        (
            "body whose first field is a valid value plus the modulus",
            "decode_body",
            "word_at_or_above_modulus",
        ),
        (
            "x one modulus too large",
            "decode_point",
            "x_at_or_above_modulus",
        ),
        (
            "y one modulus too large",
            "decode_point",
            "y_at_or_above_modulus",
        ),
        ("the identity", "decode_point", "identity"),
        ("a point off the curve", "decode_point", "not_on_curve"),
        (
            "a point of order two, outside the subgroup",
            "decode_point",
            "not_in_subgroup",
        ),
        (
            "a point of the full curve group, outside the subgroup",
            "decode_point",
            "not_in_subgroup",
        ),
        ("63 bytes", "decode_point", "wrong_length"),
        ("65 bytes", "decode_point", "wrong_length"),
        (
            "unmasked fields with nonzero padding",
            "decrypt",
            "nonzero_padding",
        ),
    ];
    let found: Vec<(String, String, String)> = list
        .iter()
        .map(|c| {
            let text = |key: &str| c.get(key).unwrap().as_str().unwrap().to_string();
            (text("name"), text("stage"), text("reason"))
        })
        .collect();
    let expected: Vec<(String, String, String)> = wanted
        .iter()
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn the_four_refutations_show_the_dropped_equation_false_and_the_others_true() {
    let corpus = committed();
    let refutations = corpus.get("refutations").unwrap().as_array().unwrap();
    let theorems: Vec<&str> = refutations
        .iter()
        .map(|r| r.get("lean_theorem").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        theorems,
        [
            "ephemeral_binding_is_necessary",
            "masking_is_necessary",
            "digest_binding_is_necessary",
            "hash_binding_is_necessary"
        ]
    );
    let dropped = [
        "ephemeral_binding",
        "masking",
        "digest_binding",
        "hash_binding",
    ];
    for (refutation, dropped) in refutations.iter().zip(dropped) {
        let equations = refutation.get("equations").unwrap();
        for key in [
            "ephemeral_binding",
            "masking",
            "digest_binding",
            "hash_binding",
        ] {
            assert_eq!(
                equations.get(key).unwrap(),
                &Json::Bool(key != dropped),
                "{theorems:?} {key}"
            );
        }
        let holder = refutation.get("key_holder").unwrap();
        assert_eq!(
            holder.get("hash_differs_from_claim").unwrap(),
            &Json::Bool(true)
        );
        for key in [
            "private_witness",
            "claimed_public_inputs",
            "ciphertext_held_by_the_verifier",
        ] {
            assert!(refutation.get(key).is_ok(), "no {key}");
        }
    }
}
