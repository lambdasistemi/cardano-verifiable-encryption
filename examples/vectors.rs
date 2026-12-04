//! The checkout-only check and generator of the test vectors. It is not part of the released
//! executable.
//!
//! `check` compares the reference with the answers published by others before anything is
//! generated, then regenerates the corpus and compares it with the committed one. Every leg that
//! can fail is shown failing. `generate` writes `vectors/corpus.json` and no other file.

#[path = "../tests/support/mod.rs"]
mod support;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use support::{corpus, legs};

fn need_failure(
    name: &str,
    outcome: Result<impl Sized, String>,
    needed: &[String],
) -> Result<(), String> {
    match outcome {
        Ok(_) => Err(format!(
            "{name}: the comparison accepted what it must refuse"
        )),
        Err(message) => {
            println!("{message}");
            for needed in needed {
                if !message.contains(needed.as_str()) {
                    return Err(format!(
                        "{name}: the refusal does not say \"{needed}\": {message}"
                    ));
                }
            }
            Ok(())
        }
    }
}

fn scratch_directory() -> Result<PathBuf, String> {
    let directory = std::env::temp_dir().join(format!("check-vectors-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    Ok(directory)
}

fn check() -> Result<(), String> {
    let checkout = support::checkout();
    let answers = support::independent::load(&support::independent_directory())?;

    println!("== the reference against the answers published by others");
    for line in support::independent::check_poseidon(&answers.poseidon)? {
        println!("{line}");
    }
    for line in support::independent::check_jubjub(&answers.jubjub)? {
        println!("{line}");
    }

    println!("== a changed published Poseidon word must be refused, naming both sides");
    let (changed, original, altered) =
        support::independent::perturb_first_poseidon_word(&answers.poseidon)?;
    need_failure(
        "Poseidon",
        support::independent::check_poseidon(&changed),
        &[
            "output word 0".to_string(),
            format!("published {altered}"),
            format!("reference {original}"),
        ],
    )?;

    println!("== Blake2b-256 against b2sum");
    let honest = support::honest::honest();
    let preimages = vec![
        ("nothing".to_string(), Vec::new()),
        ("abc".to_string(), b"abc".to_vec()),
        ("128 zero bytes".to_string(), vec![0; 128]),
        ("129 bytes of the letter a".to_string(), vec![b'a'; 129]),
        (
            "the name preimage of the honest example".to_string(),
            honest.name_preimage.clone(),
        ),
    ];
    for line in legs::check_blake2b(&preimages)? {
        println!("{line}");
    }
    println!("== a changed preimage must be refused, naming both sides");
    let mut altered_preimage = honest.name_preimage.clone();
    altered_preimage[0] ^= 1;
    let tool = legs::b2sum_256(&honest.name_preimage)?;
    let reference = corpus::bytes_hex(&verifiable_encryption::reference::blake2b::blake2b_256(
        &altered_preimage,
    ));
    need_failure(
        "Blake2b-256",
        legs::compare_with_b2sum(
            "the name preimage with one bit changed",
            &altered_preimage,
            &honest.name_preimage,
        ),
        &[format!("b2sum {tool}"), format!("reference {reference}")],
    )?;

    println!("== the pinned Lean files and the parameter table");
    let committed = std::fs::read_to_string(legs::corpus_path(&checkout))
        .map_err(|e| format!("{}: {e}", corpus::CORPUS_PATH))?;
    let committed_json = legs::parse_corpus(&committed)?;
    for line in legs::check_pins(&committed_json, &checkout)? {
        println!("{line}");
    }
    println!("== a changed pinned hash must be refused, naming the file");
    let (changed_pins, path) = legs::perturb_first_pin(&committed_json)?;
    need_failure(
        "pinned Lean files",
        legs::check_pins(&changed_pins, &checkout),
        &[
            path,
            "the corpus pins".to_string(),
            "the checkout has".to_string(),
        ],
    )?;

    println!("== the corpus regenerated from the fixed test inputs, byte for byte");
    let generated = corpus::build(&checkout)?;
    legs::same_bytes(&committed, &generated)?;
    println!(
        "the committed corpus equals the regenerated one ({} bytes, sha256 {})",
        generated.len(),
        support::sha256::sha256_hex(generated.as_bytes())
    );
    println!("== a changed corpus must be refused, naming the line");
    let damaged = committed.replacen("a", "b", 1);
    need_failure(
        "corpus",
        legs::same_bytes(&damaged, &generated),
        &["differs from the committed one at line".to_string()],
    )?;

    println!("== the values the documentation shows against the corpus");
    let page_name = "docs/project/worked-example.md";
    let page = std::fs::read_to_string(checkout.join(page_name))
        .map_err(|e| format!("{page_name}: {e}"))?;
    let section = "Real values from the reference";
    let shown = legs::check_page_values(&committed_json, page_name, &page, section)?;
    println!("{page_name}: {shown} values equal the corpus");
    println!("== a changed value, an unmarked block, a loose value and a missing section must be refused");
    let altered_page = page.replacen("honest_example.name: ", "honest_example.name: 0", 1);
    need_failure(
        "documentation",
        legs::check_page_values(&committed_json, page_name, &altered_page, section),
        &[
            "honest_example.name shows 0".to_string(),
            "the corpus has".to_string(),
        ],
    )?;
    let unmarked_page = page.replacen("<!-- corpus-values -->\n", "", 1);
    need_failure(
        "documentation",
        legs::check_page_values(&committed_json, page_name, &unmarked_page, section),
        &["is not marked".to_string()],
    )?;
    let loose_page = page.replacen(
        "All the secrets on this page are public test values.",
        "The name is e251f68767fc186899cfce1688a6535375f60dc75f6fef010937e39273bbb3c9.",
        1,
    );
    need_failure(
        "documentation",
        legs::check_page_values(&committed_json, page_name, &loose_page, section),
        &["outside a compared block".to_string()],
    )?;
    need_failure(
        "documentation",
        legs::check_page_values(&committed_json, page_name, "a page with no values", section),
        &["no section".to_string()],
    )?;

    println!("== the reference package of the dependency lock reaches no other package");
    let lock = std::fs::read_to_string(checkout.join("Cargo.lock")).map_err(|e| e.to_string())?;
    let packages = legs::check_lock(&lock)?;
    println!(
        "Cargo.lock: the reference reaches {} package(s): {}",
        packages.len(),
        packages.join(", ")
    );
    println!("== a lock that names a forbidden library must be refused, naming it");
    need_failure(
        "Cargo.lock",
        legs::check_lock(&format!(
            "{lock}\n[[package]]\nname = \"verifiable-encryption-reference\"\ndependencies = [\n \"ark-ff\",\n]\n"
        )),
        &["ark-ff".to_string()],
    )?;

    println!("== the generator writes one file and leaves the independent answers as they are");
    let scratch = scratch_directory()?;
    legs::copy_checkout_subset(&checkout, &scratch)?;
    let answers_directory = scratch.join("vectors/independent");
    let before = legs::directory_hashes(&answers_directory)?;
    legs::write_corpus(&scratch)?;
    let after = legs::directory_hashes(&answers_directory)?;
    legs::same_answers(&before, &after)?;
    let written =
        std::fs::read_to_string(legs::corpus_path(&scratch)).map_err(|e| e.to_string())?;
    legs::same_bytes(&committed, &written)?;
    println!(
        "the generator wrote {} and the {} independent files are unchanged",
        corpus::CORPUS_PATH,
        before.len()
    );
    println!(
        "== a corpus destination linked to an independent answer is replaced, not written through"
    );
    for hard in [false, true] {
        let destination = scratch.join(corpus::CORPUS_PATH);
        let _ = std::fs::remove_file(&destination);
        let answer = answers_directory.join(&before[0].0);
        if hard {
            std::fs::hard_link(&answer, &destination).map_err(|e| e.to_string())?;
        } else {
            std::os::unix::fs::symlink(&answer, &destination).map_err(|e| e.to_string())?;
        }
        legs::write_corpus(&scratch)?;
        legs::same_answers(&before, &legs::directory_hashes(&answers_directory)?)?;
        let kind = if hard { "hard link" } else { "symbolic link" };
        println!("with a {kind} as the destination the independent files are unchanged");
    }
    println!("== an answer file rewritten by a generator must be refused");
    let first = before[0].0.clone();
    std::fs::write(answers_directory.join(&first), "rewritten").map_err(|e| e.to_string())?;
    let rewritten = legs::directory_hashes(&answers_directory)?;
    let outcome = need_failure(
        "generator",
        legs::same_answers(&before, &rewritten),
        &[first],
    );
    let _ = std::fs::remove_dir_all(&scratch);
    outcome
}

fn generate(root: &Path) -> Result<(), String> {
    legs::write_corpus(root)?;
    println!("wrote {}", legs::corpus_path(root).display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check"] => check().map(|()| "check-vectors: every leg holds".to_string()),
        ["generate"] => generate(&support::checkout()).map(|()| "generated".to_string()),
        _ => Err("usage: vectors check | vectors generate".to_string()),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("vectors: {message}");
            ExitCode::FAILURE
        }
    }
}
