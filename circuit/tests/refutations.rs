//! The four refutations of `Toy.lean`, at the diagnostic level and at the released level. Every
//! row comes from the committed vectors' `refutations`; a row's assignments are fed to the
//! circuit as the corpus gives them.

mod support;

use support::refutations;
use verifiable_encryption_circuit::circuit::{diagnose, released_satisfied, Report};

fn held(report: &Report, group: &str) -> bool {
    match group {
        "ephemeral_binding" => report.ephemeral_binding,
        "masking" => report.masking,
        "digest_binding" => report.digest_binding,
        "hash_binding" => report.hash_binding,
        other => panic!("no group {other}"),
    }
}

#[test]
fn the_corpus_has_the_four_rows_of_the_issue() {
    let rows = refutations();
    let theorems: Vec<&str> = rows.iter().map(|r| r.theorem.as_str()).collect();
    assert_eq!(
        theorems,
        [
            "ephemeral_binding_is_necessary",
            "masking_is_necessary",
            "digest_binding_is_necessary",
            "hash_binding_is_necessary"
        ]
    );
    let failing: Vec<&str> = rows.iter().map(|r| r.failing_group.as_str()).collect();
    assert_eq!(
        failing,
        [
            "ephemeral_binding",
            "masking",
            "digest_binding",
            "hash_binding"
        ]
    );
}

/// Each row fed directly to the diagnostic synthesis fails exactly its named group.
#[test]
fn each_refutation_fails_exactly_its_own_group_in_the_diagnostic_system() {
    for row in refutations() {
        let report = diagnose(&row.public, &row.witness, &row.body)
            .unwrap_or_else(|e| panic!("{}: the system was not built: {e:?}", row.theorem));
        assert!(
            report.constraints > 1000,
            "{}: only {} constraints were evaluated",
            row.theorem,
            report.constraints
        );
        for (group, holds) in &row.holds {
            assert_eq!(
                held(&report, group),
                *holds,
                "{}: group {group} should {}",
                row.theorem,
                if *holds { "hold" } else { "fail" }
            );
        }
        assert!(
            report.requirements(),
            "{}: the requirements beyond the relation still hold",
            row.theorem
        );
        assert!(
            !held(&report, &row.failing_group),
            "{}: its named group {} fails",
            row.theorem,
            row.failing_group
        );
    }
}

/// The same assignment through the released synthesis leaves the released system unsatisfied.
/// The released system has no body variable: it is checked with the row's retained inputs, its
/// private scalar and plaintext and its false public inputs.
#[test]
fn each_refutation_leaves_the_released_system_unsatisfied() {
    // The hash row changes only the plaintext hash of the honest example; with the corpus's own
    // honest hash put back, its assignments are the honest example and the system holds.
    let corpus = support::corpus();
    let honest_hash = support::field(
        corpus
            .get("honest_example")
            .unwrap()
            .get("plaintext_hash")
            .unwrap()
            .as_str()
            .unwrap(),
    );
    let rows = refutations();
    let mut baseline = rows[3].public.clone();
    baseline.plaintext_hash = honest_hash;
    let (honest_ok, honest_count) = released_satisfied(&baseline, &rows[3].witness).expect("built");
    assert!(
        honest_ok,
        "the honest example satisfies the released system"
    );
    for row in refutations() {
        let (satisfied, count) =
            released_satisfied(&row.public, &row.witness).unwrap_or_else(|e| {
                panic!("{}: the released system was not built: {e:?}", row.theorem)
            });
        assert_eq!(
            count, honest_count,
            "{}: the same system as the honest one",
            row.theorem
        );
        assert!(
            !satisfied,
            "{}: the released system must be unsatisfied",
            row.theorem
        );
    }
}
