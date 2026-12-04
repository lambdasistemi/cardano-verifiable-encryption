//! The instruments of the check, each shown able to fail: the JSON reader and writer, SHA-256,
//! the pinned Lean files, the comparison of corpora and the protection of the independent answers.

mod support;

use support::corpus::{self, CORPUS_PATH};
use support::json::{parse, Json};
use support::legs;
use support::sha256::sha256_hex;

#[test]
fn sha256_gives_the_fips_180_answers() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn json_survives_a_write_and_a_read_and_refuses_trailing_text() {
    let value = Json::object(vec![
        ("text", Json::string("a \"quoted\" line\nand a tab\t")),
        (
            "numbers",
            Json::Array(vec![
                Json::Int(0),
                Json::Int(-7),
                Json::Bool(true),
                Json::Null,
            ]),
        ),
        ("empty", Json::Array(vec![])),
    ]);
    let written = value.to_pretty_string();
    assert_eq!(parse(&written), Ok(value));
    assert!(parse("{} x").is_err());
    assert!(parse("[1, 2").is_err());
}

#[test]
fn the_committed_corpus_pins_the_lean_files_of_the_checkout() {
    let text = std::fs::read_to_string(legs::corpus_path(&support::checkout())).unwrap();
    let corpus = parse(&text).unwrap();
    let lines = legs::check_pins(&corpus, &support::checkout()).unwrap();
    assert_eq!(lines.len(), corpus::LEAN_FILES.len());
}

#[test]
fn a_changed_pinned_hash_is_refused_naming_the_file_and_both_hashes() {
    let text = std::fs::read_to_string(legs::corpus_path(&support::checkout())).unwrap();
    let corpus = parse(&text).unwrap();
    let (changed, path) = legs::perturb_first_pin(&corpus).unwrap();
    let message = legs::check_pins(&changed, &support::checkout()).unwrap_err();
    assert!(message.contains(&path), "{message}");
    assert!(
        message.contains("the corpus pins") && message.contains("the checkout has"),
        "{message}"
    );
}

#[test]
fn a_pin_list_that_lacks_a_file_the_reference_implements_is_refused() {
    let text = std::fs::read_to_string(legs::corpus_path(&support::checkout())).unwrap();
    let corpus = parse(&text).unwrap();
    let shorter =
        support::independent::without_last_element(&corpus, &["pinned", "lean_files"]).unwrap();
    let message = legs::check_pins(&shorter, &support::checkout()).unwrap_err();
    assert!(message.contains("the corpus pins"), "{message}");
}

#[test]
fn corpora_are_compared_byte_for_byte_and_the_first_difference_is_named() {
    assert_eq!(legs::same_bytes("a\nb\n", "a\nb\n"), Ok(()));
    let message = legs::same_bytes("a\nb\nc\n", "a\nx\nc\n").unwrap_err();
    assert!(
        message.contains("line 2") && message.contains("`b`") && message.contains("`x`"),
        "{message}"
    );
    assert!(legs::same_bytes("a\n", "a\nb\n")
        .unwrap_err()
        .contains("line 2"));
    assert!(legs::same_bytes("a\nb\n", "a\n")
        .unwrap_err()
        .contains("line 2"));
}

#[test]
fn the_independent_answers_are_protected_from_the_generator() {
    let before = vec![
        ("a".to_string(), "1".to_string()),
        ("b".to_string(), "2".to_string()),
    ];
    assert_eq!(legs::same_answers(&before, &before), Ok(()));
    let after = vec![
        ("a".to_string(), "1".to_string()),
        ("b".to_string(), "3".to_string()),
    ];
    assert!(legs::same_answers(&before, &after)
        .unwrap_err()
        .contains("\"b\""));
    assert!(legs::same_answers(&[], &[]).is_err());
}

#[test]
fn b2sum_and_the_reference_agree_and_a_changed_input_is_refused() {
    let preimage = vec![7u8; 128];
    assert!(legs::compare_with_b2sum("sevens", &preimage, &preimage).is_ok());
    let mut other = preimage.clone();
    other[0] ^= 1;
    let message = legs::compare_with_b2sum("sevens", &other, &preimage).unwrap_err();
    assert!(
        message.contains("b2sum ") && message.contains("reference "),
        "{message}"
    );
}

#[test]
fn the_generator_writes_the_corpus_path_and_no_independent_file() {
    let scratch = std::env::temp_dir().join(format!("harness-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    legs::copy_checkout_subset(&support::checkout(), &scratch).unwrap();
    let answers = scratch.join("vectors/independent");
    let before = legs::directory_hashes(&answers).unwrap();
    assert!(
        !scratch.join(CORPUS_PATH).exists(),
        "the copy starts without a corpus"
    );
    legs::write_corpus(&scratch).unwrap();
    assert_eq!(
        legs::same_answers(&before, &legs::directory_hashes(&answers).unwrap()),
        Ok(())
    );
    let written = std::fs::read_to_string(scratch.join(CORPUS_PATH)).unwrap();
    let committed = std::fs::read_to_string(support::checkout().join(CORPUS_PATH)).unwrap();
    assert_eq!(legs::same_bytes(&committed, &written), Ok(()));
    let _ = std::fs::remove_dir_all(&scratch);
}

const SECTION: &str = "Real values from the reference";

fn corpus_and_page() -> (Json, String) {
    let corpus =
        parse(&std::fs::read_to_string(legs::corpus_path(&support::checkout())).unwrap()).unwrap();
    let page = std::fs::read_to_string(support::checkout().join("docs/project/worked-example.md"))
        .unwrap();
    (corpus, page)
}

#[test]
fn the_values_the_worked_example_shows_equal_the_corpus() {
    let (corpus, page) = corpus_and_page();
    let shown = legs::check_page_values(&corpus, "worked-example", &page, SECTION).unwrap();
    assert!(shown >= 40, "{shown} values");
}

#[test]
fn a_value_the_page_shows_differently_from_the_corpus_is_refused_naming_it() {
    let (corpus, _) = corpus_and_page();
    let page = format!(
        "## {SECTION}\n\n<!-- corpus-values -->\n```text\nhonest_example.length: 17\n```\n"
    );
    let message = legs::check_page_values(&corpus, "page", &page, SECTION).unwrap_err();
    assert!(
        message.contains("honest_example.length shows 17, the corpus has 16"),
        "{message}"
    );
}

#[test]
fn a_block_without_its_marker_is_refused_and_so_is_a_value_in_the_prose() {
    let (corpus, page) = corpus_and_page();
    let unmarked = page.replacen("<!-- corpus-values -->\n", "", 1);
    let message = legs::check_page_values(&corpus, "page", &unmarked, SECTION).unwrap_err();
    assert!(message.contains("is not marked"), "{message}");
    let loose = page.replacen(
        "All the secrets on this page are public test values.",
        "The name is e251f68767fc186899cfce1688a6535375f60dc75f6fef010937e39273bbb3c9.",
        1,
    );
    let message = legs::check_page_values(&corpus, "page", &loose, SECTION).unwrap_err();
    assert!(message.contains("outside a compared block"), "{message}");
}

#[test]
fn a_page_without_the_section_a_value_or_a_closed_block_is_refused() {
    let (corpus, _) = corpus_and_page();
    let empty = legs::check_page_values(&corpus, "page", "no section here", SECTION).unwrap_err();
    assert!(empty.contains("no section"), "{empty}");
    let none = format!("## {SECTION}\n\nonly prose\n");
    let message = legs::check_page_values(&corpus, "page", &none, SECTION).unwrap_err();
    assert!(message.contains("shows no corpus value"), "{message}");
    let unknown =
        format!("## {SECTION}\n<!-- corpus-values -->\n```text\nhonest_example.nothing: 1\n```\n");
    assert!(legs::check_page_values(&corpus, "page", &unknown, SECTION).is_err());
    let open =
        format!("## {SECTION}\n<!-- corpus-values -->\n```text\nhonest_example.length: 16\n");
    let message = legs::check_page_values(&corpus, "page", &open, SECTION).unwrap_err();
    assert!(message.contains("not closed"), "{message}");
}

/// A copy of what the generator reads, with the corpus destination replaced by a link to an
/// independent answer, and what the generator did to that answer.
fn generate_through_a_link(hard: bool) -> (String, String, std::fs::Metadata, String) {
    let scratch = std::env::temp_dir().join(format!("link-{}-{hard}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    legs::copy_checkout_subset(&support::checkout(), &scratch).unwrap();
    let answer = scratch.join("vectors/independent/poseidon-permutation.json");
    let before = std::fs::read_to_string(&answer).unwrap();
    let destination = scratch.join(CORPUS_PATH);
    if hard {
        std::fs::hard_link(&answer, &destination).unwrap();
    } else {
        std::os::unix::fs::symlink(&answer, &destination).unwrap();
    }
    legs::write_corpus(&scratch).unwrap();
    let after = std::fs::read_to_string(&answer).unwrap();
    let written = std::fs::read_to_string(&destination).unwrap();
    let kind = std::fs::symlink_metadata(&destination).unwrap();
    let _ = std::fs::remove_dir_all(&scratch);
    (before, after, kind, written)
}

#[test]
fn the_generator_does_not_write_through_a_symbolic_link_to_an_independent_answer() {
    let (before, after, kind, written) = generate_through_a_link(false);
    assert_eq!(
        before, after,
        "an independent answer was overwritten through the link"
    );
    assert!(
        kind.is_file(),
        "the destination is a regular file after the generator ran"
    );
    let committed = std::fs::read_to_string(support::checkout().join(CORPUS_PATH)).unwrap();
    assert_eq!(legs::same_bytes(&committed, &written), Ok(()));
}

#[test]
fn the_generator_does_not_write_through_a_hard_link_to_an_independent_answer() {
    let (before, after, _, written) = generate_through_a_link(true);
    assert_eq!(
        before, after,
        "an independent answer was overwritten through the link"
    );
    let committed = std::fs::read_to_string(support::checkout().join(CORPUS_PATH)).unwrap();
    assert_eq!(legs::same_bytes(&committed, &written), Ok(()));
}

#[test]
fn the_reference_package_of_the_dependency_lock_reaches_no_other_package() {
    let lock = std::fs::read_to_string(support::checkout().join("Cargo.lock")).unwrap();
    assert_eq!(
        legs::check_lock(&lock),
        Ok(vec!["verifiable-encryption-reference".to_string()])
    );
}

#[test]
fn a_lock_in_which_the_reference_has_a_dependency_or_is_missing_is_refused() {
    for name in [
        "ark-ff",
        "jubjub",
        "bls12_381",
        "light-poseidon",
        "ff",
        "zcash_primitives",
        "halo2_proofs",
    ] {
        let lock = format!(
            "[[package]]\nname = \"verifiable-encryption-reference\"\ndependencies = [\n \"{name}\",\n]\n\n[[package]]\nname = \"{name}\"\n"
        );
        let message = legs::check_lock(&lock).unwrap_err();
        assert!(message.contains(name), "{name}: {message}");
    }
    assert!(legs::check_lock("").is_err());
}
