//! The verifier's decision: attested, pending, not found, unavailable or refused, whichever source
//! gave the observation.

use std::cell::RefCell;
use verifiable_encryption_history::lookup::{
    lookup_mint, HistorySource, Lookup, Observation, Place, SourceError, Transaction,
};

type Asked = ([u8; 28], Vec<u8>, Option<[u8; 32]>);
type Minted = Vec<(Vec<u8>, i64)>;

const POLICY: [u8; 28] = [0xa1; 28];
const NAME: [u8; 32] = [0x11; 32];
const OTHER: [u8; 32] = [0x22; 32];

fn place(number: u64) -> Place {
    Place {
        hash: format!("{number:064x}"),
        height: number,
        slot: number * 2,
    }
}

fn transaction(id: u8, after: u64, minted: Minted) -> Transaction {
    Transaction {
        tx_id: [id; 32],
        block: place(100),
        blocks_after: after,
        minted,
    }
}

fn one_token() -> Minted {
    vec![(NAME.to_vec(), 1)]
}

/// A source that answers what it was given and remembers what it was asked.
struct Fixed {
    answer: Result<Observation, SourceError>,
    asked: RefCell<Vec<Asked>>,
}

impl Fixed {
    fn answering(transactions: Vec<Transaction>) -> Fixed {
        Fixed {
            answer: Ok(Observation {
                tip: Some(place(100 + 5)),
                transactions,
            }),
            asked: RefCell::new(Vec::new()),
        }
    }

    fn failing(error: SourceError) -> Fixed {
        Fixed {
            answer: Err(error),
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl HistorySource for Fixed {
    fn describe(&self) -> String {
        "a fixed source".to_string()
    }

    fn observe(
        &self,
        policy: &[u8; 28],
        name: &[u8],
        transaction: Option<&[u8; 32]>,
    ) -> Result<Observation, SourceError> {
        self.asked
            .borrow_mut()
            .push((*policy, name.to_vec(), transaction.copied()));
        self.answer.clone()
    }
}

fn lookup(source: &Fixed, transaction: Option<[u8; 32]>) -> Lookup {
    lookup_mint(source, &POLICY, &NAME, transaction.as_ref())
}

#[test]
fn a_mint_is_pending_below_three_blocks_after_its_block_and_attested_from_three() {
    for (after, attested) in [
        (0, false),
        (1, false),
        (2, false),
        (3, true),
        (4, true),
        (50, true),
    ] {
        let source = Fixed::answering(vec![transaction(7, after, one_token())]);
        let result = lookup(&source, None);
        match (result, attested) {
            (Lookup::Attested(found), true) | (Lookup::Pending(found), false) => {
                assert_eq!(found.blocks_after, after);
                assert_eq!(found.tx_id, [7; 32]);
                assert_eq!(found.block, place(100));
                assert_eq!(found.tip, place(105));
            }
            (other, _) => panic!("{after} blocks after: {other:?}"),
        }
    }
}

#[test]
fn the_source_is_asked_for_the_policy_and_the_name_and_the_narrowing_it_was_given() {
    let source = Fixed::answering(vec![transaction(7, 3, one_token())]);
    lookup(&source, None);
    lookup(&source, Some([7; 32]));
    assert_eq!(
        *source.asked.borrow(),
        vec![
            (POLICY, NAME.to_vec(), None),
            (POLICY, NAME.to_vec(), Some([7; 32]))
        ]
    );
}

#[test]
fn a_search_that_completed_and_matched_nothing_is_not_found() {
    let empty = Fixed::answering(vec![]);
    assert_eq!(lookup(&empty, None), Lookup::NotFound);
    let at_the_start = Fixed {
        answer: Ok(Observation {
            tip: None,
            transactions: vec![],
        }),
        asked: RefCell::new(Vec::new()),
    };
    assert_eq!(lookup(&at_the_start, None), Lookup::NotFound);
}

#[test]
fn a_source_that_cannot_answer_is_unavailable_with_its_reason_and_never_not_found() {
    let source = Fixed::failing(SourceError::Unavailable("connection refused".to_string()));
    match lookup(&source, None) {
        Lookup::Unavailable(reason) => assert!(reason.contains("connection refused"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_source_of_another_network_is_refused_with_its_reason() {
    let source = Fixed::failing(SourceError::WrongNetwork(
        "magic 764824073, not 1".to_string(),
    ));
    match lookup(&source, None) {
        Lookup::Refused(reason) => assert!(reason.contains("764824073"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn only_a_transaction_whose_mint_under_the_policy_is_exactly_the_name_with_quantity_one_counts() {
    let cases: Vec<(&str, Minted)> = vec![
        ("quantity two", vec![(NAME.to_vec(), 2)]),
        (
            "the name beside another name",
            vec![(NAME.to_vec(), 1), (OTHER.to_vec(), 1)],
        ),
        ("another name alone", vec![(OTHER.to_vec(), 1)]),
        ("a burn of the name", vec![(NAME.to_vec(), -1)]),
        ("nothing under the policy", vec![]),
    ];
    for (what, minted) in cases {
        let source = Fixed::answering(vec![transaction(7, 9, minted)]);
        assert_eq!(lookup(&source, None), Lookup::NotFound, "{what}");
    }
    // The control: the same transaction with exactly the name, quantity one, is attested.
    let control = Fixed::answering(vec![transaction(7, 9, one_token())]);
    assert!(matches!(lookup(&control, None), Lookup::Attested(_)));
}

#[test]
fn a_burn_after_the_mint_leaves_the_mint_attested() {
    let burn = transaction(8, 1, vec![(NAME.to_vec(), -1)]);
    let mint = transaction(7, 4, one_token());
    let source = Fixed::answering(vec![burn, mint]);
    match lookup(&source, None) {
        Lookup::Attested(found) => assert_eq!(found.tx_id, [7; 32]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_transaction_asked_for_narrows_the_search_even_when_the_source_returns_more() {
    let source = Fixed::answering(vec![
        transaction(7, 4, one_token()),
        transaction(9, 1, one_token()),
    ]);
    match lookup(&source, Some([9; 32])) {
        Lookup::Pending(found) => assert_eq!(found.tx_id, [9; 32]),
        other => panic!("{other:?}"),
    }
    assert_eq!(lookup(&source, Some([5; 32])), Lookup::NotFound);
}

#[test]
fn of_several_mints_the_one_with_most_blocks_after_it_is_reported() {
    let source = Fixed::answering(vec![
        transaction(9, 1, one_token()),
        transaction(7, 4, one_token()),
        transaction(8, 2, one_token()),
    ]);
    match lookup(&source, None) {
        Lookup::Attested(found) => assert_eq!(found.tx_id, [7; 32]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_found_mint_with_no_tip_is_an_answer_that_cannot_be_trusted_and_is_unavailable() {
    let source = Fixed {
        answer: Ok(Observation {
            tip: None,
            transactions: vec![transaction(7, 4, one_token())],
        }),
        asked: RefCell::new(Vec::new()),
    };
    match lookup(&source, None) {
        Lookup::Unavailable(reason) => assert!(reason.contains("tip"), "{reason}"),
        other => panic!("{other:?}"),
    }
}
