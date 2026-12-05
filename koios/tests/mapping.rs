//! The mapping of what the preprod Koios answers to the history and the chain interfaces, against
//! responses recorded once from the real service (`tests/data`, each with its url and the day it was
//! recorded). A response that is cut, an error and an answer that does not have the fields
//! the mapping needs are each unavailable, with the field named; a complete empty answer is not found.

mod support;

use serde_json::Value;
use support::{recorded, truncated, Canned};
use verifiable_encryption_chain::documents::Reference;
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_chain::source::Source;
use verifiable_encryption_history::lookup::{
    lookup_mint, HistorySource, Lookup, Observation, SourceError,
};
use verifiable_encryption_koios::{HttpError, Koios};
use verifiable_encryption_onchain_evaluation::script::unhex;

// What the recorded answers say, read from them by eye: the token of a real mint on preprod, the
// transaction that minted it, the block that holds it, and the tip at the time of recording.
const POLICY: &str = "3d75707d39f2107dda3cf26c0a2422919984181646006ef9bc577521";
const NAME: &str = "f9b2fee4929c3ed52688a97934d0302460e6748fb3b28ad0174fe42e6fb0807a";
const MINT: &str = "fd3603046cd40afc6a5ad613280236b00e1fe07f20081fd82be3d422c3a39490";
const BLOCK: &str = "f5993642490267af37c17c4e2f7daf88d95cca66ec2e114dfc7ace5d52458ce2";
const BLOCK_HEIGHT: u64 = 286_593;
const BLOCK_SLOT: u64 = 12_985_228;
const TIP: &str = "0c40556037a889600564f1ed1c8e000b36c96e4e7a68e0eac960973cd38cae90";
const TIP_HEIGHT: u64 = 5_492_956;
const TIP_SLOT: u64 = 140_787_162;

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).unwrap().try_into().unwrap()
}

fn koios(canned: Canned) -> Koios<Canned> {
    Koios::new(canned, Network::Preprod, "the preprod service".to_string())
}

/// What the recorded service answers to a search for the real token.
fn history() -> Canned {
    Canned::new()
        .with("genesis")
        .with("mint-history")
        .with("mint-transaction")
        .with("tip")
        .with("block-info")
        .with("block-info-after-1")
        .with("block-info-after-2")
        .with("block-info-after-3")
}

fn observe(canned: Canned) -> (Result<Observation, SourceError>, Canned) {
    let source = koios(canned);
    let result = source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None);
    (result, source_into_http(source))
}

fn source_into_http(source: Koios<Canned>) -> Canned {
    source.into_http()
}

/// The recorded response of an example, changed by `edit`.
fn edited(name: &str, edit: impl FnOnce(&mut Value)) -> Result<String, HttpError> {
    let mut document: Value = serde_json::from_str(&recorded(name).response).unwrap();
    edit(&mut document);
    Ok(document.to_string())
}

fn unavailable(result: Result<Observation, SourceError>) -> String {
    match result {
        Err(SourceError::Unavailable(reason)) => reason,
        other => panic!("expected unavailable, got {other:?}"),
    }
}

#[test]
fn the_recorded_examples_say_where_and_when_they_were_recorded() {
    for name in [
        "genesis",
        "tip",
        "protocol-parameters",
        "mint-history",
        "mint-history-empty",
        "mint-transaction",
        "outputs",
        "outputs-recent",
        "block-info",
        "block-info-unknown",
        "block-info-after-1",
        "block-info-after-2",
        "block-info-after-3",
    ] {
        let example = recorded(name);
        assert!(example.path.starts_with('/'), "{name}");
        assert_eq!(example.recorded, "2026-12-05", "{name}");
    }
}

#[test]
fn a_real_mint_maps_to_its_transaction_block_and_the_blocks_after_it() {
    let (result, canned) = observe(history());
    let observed = result.unwrap();
    let tip = observed.tip.expect("a tip");
    assert_eq!(
        (tip.hash.as_str(), tip.height, tip.slot),
        (TIP, TIP_HEIGHT, TIP_SLOT)
    );
    assert_eq!(observed.transactions.len(), 1, "the burn is not a mint");
    let mint = &observed.transactions[0];
    assert_eq!(mint.tx_id, fixed::<32>(MINT));
    assert_eq!(
        (mint.block.hash.as_str(), mint.block.height, mint.block.slot),
        (BLOCK, BLOCK_HEIGHT, BLOCK_SLOT)
    );
    assert_eq!(
        mint.blocks_after, 3,
        "the three blocks that link to the inclusion block"
    );
    assert_eq!(mint.minted, vec![(unhex(NAME).unwrap(), 1)]);
    // The network is read first; the tip is read after the transaction that is counted against it; and
    // the block that holds the mint is read again after the tip.
    let history_path = format!("GET /asset_history?_asset_policy={POLICY}&_asset_name={NAME}");
    assert_eq!(
        canned.seen(),
        vec![
            "GET /genesis".to_string(),
            history_path,
            "POST /tx_info".to_string(),
            "GET /tip".to_string(),
            // The block of the mint, the three blocks that follow it, and the block of the mint again.
            "POST /block_info".to_string(),
            "POST /block_info".to_string(),
            "POST /block_info".to_string(),
            "POST /block_info".to_string(),
            "POST /block_info".to_string(),
        ]
    );
}

#[test]
fn the_real_mint_is_attested_through_the_decision_of_the_verifier() {
    let source = koios(history());
    match lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None) {
        Lookup::Attested(found) => {
            assert_eq!(found.tx_id, fixed::<32>(MINT));
            assert_eq!(found.blocks_after, 3);
            assert_eq!(found.block.height, BLOCK_HEIGHT);
            assert_eq!(found.tip.height, TIP_HEIGHT);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_complete_empty_history_is_not_found_and_asks_for_nothing_more() {
    let canned = Canned::new().with("genesis").with("mint-history-empty");
    let source = koios(canned);
    let result = lookup_mint(&source, &fixed(POLICY), &[0u8; 32], None);
    assert_eq!(result, Lookup::NotFound);
    assert_eq!(
        source.into_http().seen(),
        vec![
            "GET /genesis".to_string(),
            format!(
                "GET /asset_history?_asset_policy={POLICY}&_asset_name={}",
                "00".repeat(32)
            )
        ]
    );
}

#[test]
fn a_search_narrowed_to_a_transaction_asks_about_that_transaction_only() {
    let source = koios(history());
    let narrowed = source
        .observe(&fixed(POLICY), &unhex(NAME).unwrap(), Some(&fixed(MINT)))
        .unwrap();
    assert_eq!(narrowed.transactions.len(), 1);
    // Another transaction than the one that minted: the history holds none, no transaction is asked about.
    let other = koios(Canned::new().with("genesis").with("mint-history"));
    let found = other
        .observe(&fixed(POLICY), &unhex(NAME).unwrap(), Some(&[0xab; 32]))
        .unwrap();
    assert!(found.transactions.is_empty());
    assert_eq!(
        other.into_http().seen().len(),
        2,
        "genesis and history, no transaction information"
    );
}

#[test]
fn a_service_of_another_network_is_refused_before_any_other_answer_is_used() {
    for (network, magic) in [(Network::Local, "42"), (Network::Mainnet, "764824073")] {
        let source = Koios::new(history(), network, "the service".to_string());
        match source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None) {
            Err(SourceError::WrongNetwork(reason)) => {
                assert!(
                    reason.contains(magic) && reason.contains("magic 1"),
                    "{reason}"
                )
            }
            other => panic!("{network:?}: {other:?}"),
        }
        let outputs = source.outputs(&[Reference::parse(&format!("{MINT}#0")).unwrap()]);
        assert!(outputs.err().unwrap().contains(magic));
        assert!(source.parameters().err().unwrap().contains(magic));
        assert_eq!(
            source.into_http().seen(),
            vec!["GET /genesis".to_string(); 1],
            "{network:?}: nothing but the genesis was asked"
        );
    }
}

#[test]
fn an_unreadable_genesis_is_unavailable_and_not_a_network() {
    let cases: Vec<(&str, Result<String, HttpError>, &str)> = vec![
        ("an empty answer", Ok("[]".to_string()), "genesis"),
        (
            "no network magic",
            edited("genesis", |each| {
                each[0].as_object_mut().unwrap().remove("networkmagic");
            }),
            "networkmagic",
        ),
        (
            "a magic that is no number",
            edited("genesis", |each| each[0]["networkmagic"] = "preprod".into()),
            "networkmagic",
        ),
        ("a failure", Err(HttpError("HTTP 500".to_string())), "500"),
        (
            "an answer cut in half",
            Ok(truncated(&recorded("genesis").response)),
            "genesis",
        ),
    ];
    for (what, response, reason) in cases {
        let canned = Canned::new().with_response("genesis", response);
        let (result, _) = observe(canned);
        let said = unavailable(result);
        assert!(said.contains(reason), "{what}: {said}");
    }
}

#[test]
fn an_answer_that_is_cut_or_failed_is_unavailable_whichever_endpoint_gave_it() {
    for endpoint in ["mint-history", "mint-transaction", "tip", "block-info"] {
        let cut = truncated(&recorded(endpoint).response);
        for (what, response) in [
            ("cut in half", Ok(cut)),
            ("a failure", Err(HttpError("HTTP 503".to_string()))),
            ("an empty body", Ok(String::new())),
        ] {
            let canned = history().with_response(endpoint, response);
            let (result, _) = observe(canned);
            let said = unavailable(result);
            assert!(
                said.contains(&endpoint_word(endpoint)),
                "{endpoint}, {what}: {said}"
            );
        }
    }
}

fn endpoint_word(example: &str) -> String {
    match example {
        "mint-history" => "asset_history",
        "mint-transaction" => "tx_info",
        "block-info" => "block_info",
        other => other,
    }
    .to_string()
}

#[test]
fn an_answer_without_the_fields_the_mapping_needs_is_unavailable_and_names_the_field() {
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, &str, Edit, &str)> = vec![
        (
            "mint-history",
            "an error body in place of the array",
            Box::new(|each| *each = serde_json::json!({"code": "PGRST", "message": "no"})),
            "array",
        ),
        (
            "mint-history",
            "no minting transactions",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("minting_txs");
            }),
            "minting_txs",
        ),
        (
            "mint-history",
            "a quantity that is no number",
            Box::new(|each| each[0]["minting_txs"][1]["quantity"] = "many".into()),
            "quantity",
        ),
        (
            "mint-history",
            "a transaction without a hash",
            Box::new(|each| {
                each[0]["minting_txs"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("tx_hash");
            }),
            "tx_hash",
        ),
        (
            "mint-transaction",
            "no information on the transaction asked about",
            Box::new(|each| *each = serde_json::json!([])),
            "no information",
        ),
        (
            "mint-transaction",
            "information on another transaction",
            Box::new(|each| each[0]["tx_hash"] = "ab".repeat(32).into()),
            "another transaction",
        ),
        (
            "mint-transaction",
            "no block hash",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("block_hash");
            }),
            "block_hash",
        ),
        (
            "mint-transaction",
            "a block height that is no number",
            Box::new(|each| each[0]["block_height"] = "high".into()),
            "block_height",
        ),
        (
            "mint-transaction",
            "no absolute slot",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("absolute_slot");
            }),
            "absolute_slot",
        ),
        (
            "mint-transaction",
            "no minted assets for a transaction that the history says minted",
            Box::new(|each| each[0]["assets_minted"] = Value::Null),
            "assets_minted",
        ),
        (
            "tip",
            "no tip",
            Box::new(|each| *each = serde_json::json!([])),
            "tip",
        ),
        (
            "tip",
            "no block height",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("block_height");
            }),
            "block_height",
        ),
        (
            "tip",
            "a tip below the block that holds the mint",
            Box::new(|each| each[0]["block_height"] = 1.into()),
            "below",
        ),
        (
            "block-info",
            "no hash for the block",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("hash");
            }),
            "hash",
        ),
        (
            "block-info",
            "another block than the one asked about",
            Box::new(|each| each[0]["hash"] = "ab".repeat(32).into()),
            "left the chain",
        ),
        (
            "block-info",
            "the block at another height",
            Box::new(|each| each[0]["block_height"] = 5.into()),
            "left the chain",
        ),
        (
            "block-info",
            "a block height that is no number",
            Box::new(|each| each[0]["block_height"] = "high".into()),
            "block_height",
        ),
    ];
    for (endpoint, what, edit, reason) in cases {
        let canned = history().with_response(endpoint, edited(endpoint, edit));
        let (result, _) = observe(canned);
        let said = unavailable(result);
        assert!(said.contains(reason), "{endpoint}, {what}: {said}");
        assert!(
            said.contains(&endpoint_word(endpoint)),
            "{endpoint}, {what}: {said}"
        );
    }
}

#[test]
fn answers_that_contradict_each_other_are_an_incomplete_observation_and_not_an_absence() {
    // The history names the mint of the name, and the transaction's own information says it minted
    // another name, or the same name in another quantity, or nothing under the policy: the two
    // cannot both be true.
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "another name",
            Box::new(|each| each[0]["assets_minted"][0]["asset_name"] = "ab".repeat(32).into()),
        ),
        (
            "another quantity",
            Box::new(|each| each[0]["assets_minted"][0]["quantity"] = "2".into()),
        ),
        (
            "no mint of the policy at all",
            Box::new(|each| each[0]["assets_minted"] = serde_json::json!([])),
        ),
    ];
    for (what, edit) in cases {
        let canned = history().with_response("mint-transaction", edited("mint-transaction", edit));
        let source = koios(canned);
        let said = unavailable(source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None));
        assert!(
            said.contains("asset_history") && said.contains("tx_info") && said.contains("disagree"),
            "{what}: {said}"
        );
        match lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None) {
            Lookup::Unavailable(_) => {}
            other => panic!("{what}: {other:?}"),
        }
    }
}

#[test]
fn a_transaction_observed_whole_whose_mint_is_not_exactly_the_name_once_stays_a_mismatch() {
    // The history says the transaction minted the name once, the transaction says so and also minted
    // another token under the policy: the answers agree, and the mint is not an attestation.
    let canned = history().with_response(
        "mint-transaction",
        edited("mint-transaction", |each| {
            let mut other = each[0]["assets_minted"][0].clone();
            other["asset_name"] = "ab".repeat(32).into();
            each[0]["assets_minted"].as_array_mut().unwrap().push(other);
        }),
    );
    let source = koios(canned);
    assert_eq!(
        lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None),
        Lookup::NotFound
    );
}

#[test]
fn a_block_the_service_forgets_between_the_first_and_the_last_read_is_never_attested() {
    // The block is known when its followers are read and unknown when it is read again at the end: a
    // roll-backward came between the answers.
    let straddling = history().with_sequence(
        "block-info",
        vec![
            Ok(recorded("block-info").response),
            Ok(recorded("block-info-unknown").response),
        ],
    );
    let source = koios(straddling);
    let said = unavailable(source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None));
    assert!(
        said.contains("block_info") && said.contains("left the chain"),
        "{said}"
    );
    match lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None) {
        Lookup::Unavailable(reason) => assert!(reason.contains("left the chain"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_block_the_service_does_not_know_at_all_is_never_reported() {
    let source =
        koios(history().with_response("block-info", Ok(recorded("block-info-unknown").response)));
    let said = unavailable(source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None));
    assert!(said.contains("left the chain"), "{said}");
}

#[test]
fn a_block_with_the_three_blocks_that_link_to_it_is_attested_whatever_the_tip_says() {
    // The control, and the tip is informational: a tip that is on no chain the blocks are on does not
    // change what the four linked blocks establish.
    for tip in [
        history(),
        history().with_response(
            "tip",
            edited("tip", |each| {
                each[0]["hash"] = "ab".repeat(32).into();
                each[0]["block_height"] = (TIP_HEIGHT + 10).into();
            }),
        ),
    ] {
        let source = koios(tip);
        match lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None) {
            Lookup::Attested(found) => assert_eq!(found.blocks_after, 3),
            other => panic!("{other:?}"),
        }
    }
}

/// What `lookup_mint` says when one of the blocks that follow the mint's block is answered in another
/// way than the service recorded it, and how many blocks link.
fn after_changing(block: &str, edit: impl FnOnce(&mut Value)) -> Lookup {
    let source = koios(history().with_response(block, edited(block, edit)));
    lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None)
}

#[test]
fn a_block_that_does_not_name_the_one_before_it_as_its_parent_breaks_the_link_and_is_only_pending()
{
    // The follower of the follower names another parent: it is a block of another fork.
    let broken = after_changing("block-info-after-2", |each| {
        each[0]["parent_hash"] = "ab".repeat(32).into();
    });
    match broken {
        Lookup::Pending(found) => assert_eq!(found.blocks_after, 1, "only the first link holds"),
        other => panic!("{other:?}"),
    }
    let first_broken = after_changing("block-info-after-1", |each| {
        each[0]["parent_hash"] = "ab".repeat(32).into();
    });
    match first_broken {
        Lookup::Pending(found) => assert_eq!(found.blocks_after, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_follower_at_the_wrong_height_or_with_another_hash_than_the_one_named_breaks_the_link() {
    let height = after_changing("block-info-after-3", |each| {
        each[0]["block_height"] = 1.into()
    });
    assert!(
        matches!(&height, Lookup::Pending(found) if found.blocks_after == 2),
        "{height:?}"
    );
    let hash = after_changing("block-info-after-3", |each| {
        each[0]["hash"] = "ab".repeat(32).into();
    });
    assert!(
        matches!(&hash, Lookup::Pending(found) if found.blocks_after == 2),
        "{hash:?}"
    );
}

#[test]
fn a_follower_the_service_does_not_know_or_does_not_have_yet_is_pending() {
    let unknown = after_changing("block-info-after-2", |each| *each = serde_json::json!([]));
    assert!(
        matches!(&unknown, Lookup::Pending(found) if found.blocks_after == 1),
        "{unknown:?}"
    );
    // The newest block of the chain has no child.
    let newest = after_changing("block-info", |each| each[0]["child_hash"] = Value::Null);
    assert!(
        matches!(&newest, Lookup::Pending(found) if found.blocks_after == 0),
        "{newest:?}"
    );
}

#[test]
fn a_follower_that_cannot_be_read_is_unavailable_and_never_pending() {
    for response in [
        Err(HttpError("HTTP 503".to_string())),
        Ok(truncated(&recorded("block-info-after-2").response)),
    ] {
        let source = koios(history().with_response("block-info-after-2", response));
        let said = unavailable(source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None));
        assert!(said.starts_with("block_info"), "{said}");
    }
}

#[test]
fn an_answer_with_as_many_rows_as_a_page_holds_may_be_a_partial_page_and_is_unavailable() {
    let full = |name: &str| {
        edited(name, |each| {
            let row = each[0].clone();
            *each = Value::Array(vec![row; 1000]);
        })
    };
    let pages: Vec<(&str, Canned)> = vec![
        (
            "tx_info",
            history().with_response("mint-transaction", full("mint-transaction")),
        ),
        ("tip", history().with_response("tip", full("tip"))),
    ];
    for (endpoint, canned) in pages {
        let said = unavailable(observe(canned).0);
        assert!(
            said.starts_with(endpoint) && said.contains("page limit"),
            "{endpoint}: {said}"
        );
    }
    let outputs = Canned::new()
        .with("genesis")
        .with_response("outputs-recent", full("outputs-recent"));
    let error = koios(outputs)
        .outputs(&recent_references())
        .err()
        .expect("refused");
    assert!(
        error.starts_with("utxo_info") && error.contains("page limit"),
        "{error}"
    );
}

#[test]
fn what_a_transaction_mints_under_other_policies_is_not_counted() {
    let canned = history().with_response(
        "mint-transaction",
        edited("mint-transaction", |each| {
            let mut other = each[0]["assets_minted"][0].clone();
            other["policy_id"] = "cd".repeat(28).into();
            other["quantity"] = "9".into();
            each[0]["assets_minted"].as_array_mut().unwrap().push(other);
        }),
    );
    let observed = koios(canned)
        .observe(&fixed(POLICY), &unhex(NAME).unwrap(), None)
        .unwrap();
    assert_eq!(
        observed.transactions[0].minted,
        vec![(unhex(NAME).unwrap(), 1)]
    );
}

fn reference(text: &str) -> Reference {
    Reference::parse(text).unwrap()
}

const SPENDABLE: &str = "8691c168aa6a43003a44025d160a6c2aa0c9a930528867935714a809a66cc7e0#0";
const WITH_ASSETS: &str = "8691c168aa6a43003a44025d160a6c2aa0c9a930528867935714a809a66cc7e0#1";

#[test]
fn the_outputs_of_the_recorded_answer_map_to_address_lovelace_assets_and_script() {
    let source = koios(Canned::new().with("genesis").with("outputs-recent"));
    let references = [
        SPENDABLE,
        WITH_ASSETS,
        "e98556db121b0fa59b91881f31a2c306b90f0307af217c5834d105fabe674c44#0",
        "e98556db121b0fa59b91881f31a2c306b90f0307af217c5834d105fabe674c44#1",
    ]
    .map(reference);
    let utxos = source.outputs(&references).unwrap();
    let plain = utxos.get(&references[0]).expect("the unspent output");
    assert_eq!(plain.lovelace, 1_720_000);
    assert!(!plain.has_assets);
    assert!(plain.script.is_none());
    // The payment credential the service reports is the first key hash of the address.
    assert_eq!(
        &plain.address[1..29],
        &unhex("bb0d11c67a800ec30d8fc052b799ae0f35462ecac5649cdcd2fb6fa7").unwrap()[..]
    );
    assert_eq!(plain.address[0] & 0x0f, 0, "a test network address");
    let with_assets = utxos.get(&references[1]).expect("the output with assets");
    assert_eq!(with_assets.lovelace, 52_024_399);
    assert!(with_assets.has_assets);
    assert_eq!(utxos.get(&references[2]).unwrap().lovelace, 3_000_000);
}

#[test]
fn a_spent_output_and_an_output_the_service_does_not_know_are_not_in_the_answer() {
    let source = koios(Canned::new().with("genesis").with("outputs"));
    let references = [
        "8e0280beebc3d12626e87b182f4205d75e49981042f54081cd35f3a4a85630b0#0",
        "02e9a39dec6fad8a889a619b71a3cf06fab8475a6d19ea6e949846b5e0ba8747#0",
        &format!("{MINT}#1"),
        &format!("{}#0", "00".repeat(32)),
    ]
    .map(reference);
    let utxos = source.outputs(&references).unwrap();
    assert!(
        utxos.get(&references[0]).is_some(),
        "an unspent output with a Byron address"
    );
    assert!(utxos.get(&references[1]).is_some());
    assert!(utxos.get(&references[2]).is_none(), "spent");
    assert!(utxos.get(&references[3]).is_none(), "unknown");
}

#[test]
fn an_output_answer_that_is_cut_failed_or_does_not_say_what_the_mapping_needs_is_refused_by_field()
{
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "no lovelace",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("value");
            }),
            "value",
        ),
        (
            "a lovelace that is no number",
            Box::new(|each| each[0]["value"] = "much".into()),
            "value",
        ),
        (
            "no address",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("address");
            }),
            "address",
        ),
        (
            "an address that is no address",
            Box::new(|each| each[0]["address"] = "not an address".into()),
            "address",
        ),
        (
            "no flag for a spent output",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("is_spent");
            }),
            "is_spent",
        ),
        (
            "an assets field that is no list",
            Box::new(|each| each[0]["asset_list"] = "none".into()),
            "asset_list",
        ),
        (
            "an output that was not asked for",
            Box::new(|each| each[0]["tx_index"] = 9.into()),
            "not asked for",
        ),
        (
            "an answer that is not a list",
            Box::new(|each| *each = serde_json::json!({"message": "no"})),
            "array",
        ),
    ];
    for (what, edit, reason) in cases {
        let canned = Canned::new()
            .with("genesis")
            .with_response("outputs-recent", edited("outputs-recent", edit));
        let error = koios(canned)
            .outputs(&recent_references())
            .err()
            .unwrap_or_else(|| panic!("{what}: accepted"));
        assert!(error.contains("utxo_info"), "{what}: {error}");
        assert!(error.contains(reason), "{what}: {error}");
    }
    for response in [
        Ok(truncated(&recorded("outputs-recent").response)),
        Err(HttpError("HTTP 502".to_string())),
    ] {
        let canned = Canned::new()
            .with("genesis")
            .with_response("outputs-recent", response);
        let error = koios(canned)
            .outputs(&recent_references())
            .err()
            .expect("refused");
        assert!(error.contains("utxo_info"), "{error}");
    }
}

/// The output of a real answer, with a reference script as the service describes one: `hash`,
/// `size`, `type` and `bytes`. The recorded outputs hold none, so the field is made, with the hash
/// that Blake2b-224 gives over the language byte and the bytes.
fn with_script(kind: &str, language_byte: u8, bytes: &[u8], hash: Option<String>) -> Canned {
    let mut preimage = vec![language_byte];
    preimage.extend_from_slice(bytes);
    let hash = hash.unwrap_or_else(|| {
        let digest = pallas_crypto::hash::Hasher::<224>::hash(&preimage);
        digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    });
    let response = edited("outputs-recent", |each| {
        each[0]["reference_script"] = serde_json::json!({
            "hash": hash,
            "size": bytes.len(),
            "type": kind,
            "bytes": bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "value": null
        });
    });
    Canned::new()
        .with("genesis")
        .with_response("outputs-recent", response)
}

#[test]
fn a_reference_script_maps_to_its_language_and_the_bytes_the_ledger_holds() {
    let bytes = [
        0x4e, 0x4d, 0x01, 0x00, 0x00, 0x33, 0x22, 0x22, 0x20, 0x05, 0x12, 0x00, 0x12, 0x00, 0x11,
    ];
    let source = koios(with_script("plutusV3", 3, &bytes, None));
    let utxos = source.outputs(&recent_references()).unwrap();
    let held = utxos
        .get(&reference(SPENDABLE))
        .unwrap()
        .script
        .clone()
        .unwrap();
    assert_eq!(held.language, "PlutusScriptV3");
    assert_eq!(held.bytes, bytes);
    let source = koios(with_script("plutusV2", 2, &bytes, None));
    let utxos = source.outputs(&recent_references()).unwrap();
    assert_eq!(
        utxos
            .get(&reference(SPENDABLE))
            .unwrap()
            .script
            .clone()
            .unwrap()
            .language,
        "PlutusScriptV2"
    );
}

#[test]
fn a_reference_script_whose_hash_is_not_the_hash_of_its_bytes_is_refused() {
    let bytes = [0x41, 0x01];
    let source = koios(with_script("plutusV3", 3, &bytes, Some("00".repeat(28))));
    let error = source.outputs(&recent_references()).err().expect("refused");
    assert!(
        error.contains("reference_script") && error.contains("hash"),
        "{error}"
    );
}

#[test]
fn the_protocol_parameters_map_to_the_numbers_of_the_recorded_answer() {
    let source = koios(Canned::new().with("genesis").with("protocol-parameters"));
    let parameters = source.parameters().unwrap();
    let document: Value = serde_json::from_str(&recorded("protocol-parameters").response).unwrap();
    let number = |value: &Value| value.as_u64().unwrap();
    assert_eq!(parameters.network, "preprod");
    assert_eq!(parameters.fees.per_byte, number(&document["txFeePerByte"]));
    assert_eq!(parameters.fees.constant, number(&document["txFeeFixed"]));
    assert_eq!(
        parameters.fees.per_output_byte,
        number(&document["utxoCostPerByte"])
    );
    assert_eq!(
        parameters.maximum_transaction_size as u64,
        number(&document["maxTxSize"])
    );
    assert_eq!(
        parameters.collateral_percent,
        number(&document["collateralPercentage"])
    );
    assert_eq!(
        parameters.maximum_memory,
        number(&document["maxTxExecutionUnits"]["memory"])
    );
    assert_eq!(
        parameters.maximum_steps,
        number(&document["maxTxExecutionUnits"]["steps"])
    );
    let model: Vec<i64> = document["costModels"]["PlutusV3"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| each.as_i64().unwrap())
        .collect();
    assert_eq!(parameters.cost_model, model);
    assert!(
        model.len() > 200,
        "the cost model of Plutus V3 is read whole"
    );
}

#[test]
fn parameters_that_are_cut_failed_or_without_the_cost_model_are_refused() {
    let cases: Vec<(Result<String, HttpError>, &str)> = vec![
        (
            Ok(truncated(&recorded("protocol-parameters").response)),
            "protocol parameters",
        ),
        (Err(HttpError("HTTP 500".to_string())), "500"),
        (
            edited("protocol-parameters", |each| {
                each["costModels"]
                    .as_object_mut()
                    .unwrap()
                    .remove("PlutusV3");
            }),
            "Plutus V3",
        ),
    ];
    for (response, reason) in cases {
        let canned = Canned::new()
            .with("genesis")
            .with_response("protocol-parameters", response);
        let error = koios(canned).parameters().err().expect("refused");
        assert!(error.contains("cli_protocol_params"), "{error}");
        assert!(error.contains(reason), "{error}");
    }
}

/// The four references the recorded request of `outputs-recent` asks for, in its order.
fn recent_references() -> [Reference; 4] {
    [
        SPENDABLE,
        WITH_ASSETS,
        "e98556db121b0fa59b91881f31a2c306b90f0307af217c5834d105fabe674c44#0",
        "e98556db121b0fa59b91881f31a2c306b90f0307af217c5834d105fabe674c44#1",
    ]
    .map(reference)
}

#[test]
fn an_answer_about_another_asset_is_not_an_answer_about_the_one_asked_for() {
    // A row for another policy or another name, whole and well formed, is not what was asked: it is
    // not an empty history of the asset asked for.
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "another policy",
            Box::new(|each| each[0]["policy_id"] = "cd".repeat(28).into()),
        ),
        (
            "another name",
            Box::new(|each| each[0]["asset_name"] = "ab".repeat(32).into()),
        ),
        (
            "no policy",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("policy_id");
            }),
        ),
        (
            "no name",
            Box::new(|each| {
                each[0].as_object_mut().unwrap().remove("asset_name");
            }),
        ),
    ];
    for (what, edit) in cases {
        let canned = history().with_response("mint-history", edited("mint-history", edit));
        let source = koios(canned);
        let said = unavailable(source.observe(&fixed(POLICY), &unhex(NAME).unwrap(), None));
        assert!(
            said.starts_with("asset_history") && said.contains("another asset")
                || said.contains("policy_id")
                || said.contains("asset_name"),
            "{what}: {said}"
        );
        assert!(matches!(
            lookup_mint(&source, &fixed(POLICY), &unhex(NAME).unwrap(), None),
            Lookup::Unavailable(_)
        ));
    }
    // The control: the row for the asset asked for, whatever the case of its hexadecimal.
    let upper = history().with_response(
        "mint-history",
        edited("mint-history", |each| {
            let name = each[0]["asset_name"].as_str().unwrap().to_uppercase();
            each[0]["asset_name"] = name.into();
        }),
    );
    assert!(matches!(
        lookup_mint(&koios(upper), &fixed(POLICY), &unhex(NAME).unwrap(), None),
        Lookup::Attested(_)
    ));
}
