//! The reference against the answers published by others, and the comparison able to fail.

mod support;

use support::independent::{
    check_jubjub, check_poseidon, load, perturb_first_poseidon_word, without_last_element,
};

#[test]
fn the_reference_equals_the_published_poseidon_permutation() {
    let answers = load(&support::independent_directory()).unwrap();
    let lines = check_poseidon(&answers.poseidon).unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("permutation poseidonperm_x5_255_3")),
        "{lines:?}"
    );
}

#[test]
fn the_reference_equals_the_published_jubjub_multiples() {
    let answers = load(&support::independent_directory()).unwrap();
    let lines = check_jubjub(&answers.jubjub).unwrap();
    assert!(
        lines.iter().any(|l| l.contains("7 public keys")),
        "{lines:?}"
    );
}

#[test]
fn a_changed_published_poseidon_word_is_refused_naming_both_sides() {
    let answers = load(&support::independent_directory()).unwrap();
    let (changed, original, altered) = perturb_first_poseidon_word(&answers.poseidon).unwrap();
    assert_ne!(original, altered);
    let message = check_poseidon(&changed).unwrap_err();
    assert!(message.contains("output word 0"), "{message}");
    assert!(
        message.contains(&format!("published {altered}")),
        "{message}"
    );
    assert!(
        message.contains(&format!("reference {original}")),
        "{message}"
    );
}

#[test]
fn a_published_list_shorter_than_the_reference_list_is_refused() {
    let answers = load(&support::independent_directory()).unwrap();
    for (path, label) in [
        (
            &["constants", "round_constants"][..],
            "Poseidon round constant",
        ),
        (&["constants", "matrix"][..], "Poseidon matrix word"),
        (
            &["permutations", "0", "output"][..],
            "Poseidon permutation poseidonperm_x5_255_3, output word",
        ),
    ] {
        let shorter = without_last_element(&answers.poseidon, path).unwrap();
        let message = check_poseidon(&shorter).unwrap_err();
        assert!(message.starts_with(label), "{path:?}: {message}");
        assert!(message.contains("words, reference"), "{path:?}: {message}");
    }
}

#[test]
fn an_empty_published_list_of_cases_is_refused() {
    let answers = load(&support::independent_directory()).unwrap();
    let mut doc = answers.poseidon.clone();
    while let Ok(shorter) = without_last_element(&doc, &["permutations"]) {
        doc = shorter;
    }
    assert!(check_poseidon(&doc)
        .unwrap_err()
        .contains("no published permutation"));
    let mut doc = answers.jubjub.clone();
    while let Ok(shorter) = without_last_element(&doc, &["multiples"]) {
        doc = shorter;
    }
    assert!(check_jubjub(&doc)
        .unwrap_err()
        .contains("no published public key"));
}
