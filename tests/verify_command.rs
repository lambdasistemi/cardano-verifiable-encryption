//! `verify`, run as the built program from a staged archive: it derives the policy id and the token
//! name from the recipient key, the ciphertext and the plaintext hash, asks a history source, and
//! prints exactly one of five results, each with its own first word and exit status.
//!
//! Every expectation is derived from other commands of the program or computed here by other code:
//! the policy id from `policy-id`, the token name as Blake2b-256 of the public inputs `encrypt-prove`
//! wrote. The history sources are stand-ins that answer what the test says; the live test asks a real
//! index of a real node.

#[path = "support/fake_index.rs"]
mod fake_index;
#[path = "support/fake_koios.rs"]
mod fake_koios;
#[path = "support/staging.rs"]
mod staging;

use fake_index::{block, hit, incomplete_search, index_of, search, FakeIndex};
use fake_koios::{nothing_listens, FakeKoios, Reply};
use pallas_crypto::hash::Hasher;
use serde_json::json;
use staging::{describe, hex, staged, statement, stderr, stdout, succeeded, Scratch};
use std::process::Output;
use verifiable_encryption_history::protocol::Request;

/// The sentence the issue fixes, typed here and nowhere else in the tests.
const NOTICE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

const TX_ID: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";
const INCLUSION: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
/// The blocks that follow the block of the mint on the chain of the stand-in service.
const FOLLOWERS: [&str; 3] = [
    "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
    "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
    "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3",
];
const TIP: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";

/// The five results and the statuses they end with.
const ATTESTED: i32 = 0;
const REFUSED: i32 = 1;
const PENDING: i32 = 2;
const NOT_FOUND: i32 = 3;
const UNAVAILABLE: i32 = 4;

struct Case {
    scratch: Scratch,
    policy_id: String,
    /// The token name: Blake2b-256 of the words the proof's public inputs carry after the key.
    name: String,
}

impl Case {
    fn new() -> Case {
        let scratch = staged();
        let statement = statement();
        scratch.write("recipient.key", &statement.key);
        scratch.write("ciphertext", &statement.ciphertext);
        scratch.write("hash", &statement.plaintext_hash);
        let said = succeeded(scratch.run(&["policy-id", "recipient.key", "applied"]));
        let policy_id = stdout(&said)
            .lines()
            .find_map(|line| line.strip_prefix("policy id: ").map(str::to_string))
            .expect("a policy id");
        let name = hex(Hasher::<256>::hash(&statement.public_inputs[64..192]).as_ref());
        Case {
            scratch,
            policy_id,
            name,
        }
    }

    fn verify(&self, network: &str, source: &[&str], extra: &[&str]) -> Output {
        let mut arguments = vec![
            "verify",
            "--network",
            network,
            "--recipient-key",
            "recipient.key",
            "--ciphertext",
            "ciphertext",
            "--plaintext-hash",
            "hash",
        ];
        arguments.extend_from_slice(source);
        arguments.extend_from_slice(extra);
        self.scratch.run(&arguments)
    }

    fn through(&self, index: &FakeIndex, extra: &[&str]) -> Output {
        let socket = index.socket.display().to_string();
        self.verify("local", &["--history-socket", &socket], extra)
    }

    /// An index of the local network that holds the mint with `after` blocks after its block.
    fn index_with_mint(&self, name: &str, after: u64) -> FakeIndex {
        let tip = block(TIP, 100 + after, 500);
        let reply = search(
            Some(tip),
            vec![hit(
                TX_ID,
                block(INCLUSION, 100, 400),
                after,
                &[(&self.name, 1)],
            )],
        );
        index_of(name, 42, reply)
    }
}

fn first_word(output: &Output) -> String {
    let text = if output.stdout.is_empty() {
        stderr(output)
    } else {
        stdout(output)
    };
    text.split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches(':')
        .to_string()
}

/// The text after `name: ` on its line of the result.
fn field(output: &Output, name: &str) -> String {
    stdout(output)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")).map(str::to_string))
        .unwrap_or_else(|| panic!("no line {name}: in {}", describe(output)))
}

fn status(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("the program ended with a status")
}

// ---------------------------------------------------------------------------------------------
// The results

#[test]
fn an_attested_result_names_the_transaction_block_depth_tip_source_network_and_rule_and_warns() {
    let case = Case::new();
    let index = case.index_with_mint("attested", 3);
    let output = case.through(&index, &[]);
    assert_eq!(status(&output), ATTESTED, "{}", describe(&output));
    assert_eq!(first_word(&output), "attested");
    let text = stdout(&output);
    assert!(
        text.lines()
            .next()
            .unwrap()
            .contains(&hex(&statement().key)),
        "the first line names the key: {text}"
    );
    assert_eq!(field(&output, "transaction"), TX_ID);
    let inclusion = field(&output, "inclusion block");
    assert!(
        inclusion.contains(INCLUSION)
            && inclusion.contains("height 100")
            && inclusion.contains("slot 400"),
        "{inclusion}"
    );
    assert_eq!(field(&output, "blocks after the inclusion block"), "3");
    let tip = field(&output, "tip");
    assert!(
        tip.contains(TIP) && tip.contains("height 103") && tip.contains("slot 500"),
        "{tip}"
    );
    assert!(
        field(&output, "source").contains(&index.socket.display().to_string()),
        "{text}"
    );
    assert_eq!(field(&output, "network"), "local");
    let rule = field(&output, "confirmation rule");
    assert!(
        rule.contains("at least 3 blocks after the inclusion block"),
        "{rule}"
    );
    assert_eq!(field(&output, "policy id"), case.policy_id);
    assert_eq!(field(&output, "token name"), case.name);
    let warning = field(&output, "warning");
    assert!(
        warning.contains(NOTICE) && warning.contains("even for a confirmed mint"),
        "{warning}"
    );
}

#[test]
fn a_pending_result_names_the_same_things_and_warns_too() {
    let case = Case::new();
    let index = case.index_with_mint("pending", 2);
    let output = case.through(&index, &[]);
    assert_eq!(status(&output), PENDING, "{}", describe(&output));
    assert_eq!(first_word(&output), "pending");
    assert_eq!(field(&output, "transaction"), TX_ID);
    assert_eq!(field(&output, "blocks after the inclusion block"), "2");
    assert!(field(&output, "tip").contains(TIP));
    assert!(field(&output, "confirmation rule").contains("at least 3 blocks"));
    assert!(field(&output, "warning").contains(NOTICE));
}

#[test]
fn the_boundary_is_three_blocks_after_the_inclusion_block_through_the_command() {
    let case = Case::new();
    for (after, expected, word) in [
        (0, PENDING, "pending"),
        (1, PENDING, "pending"),
        (2, PENDING, "pending"),
        (3, ATTESTED, "attested"),
        (4, ATTESTED, "attested"),
    ] {
        let index = case.index_with_mint(&format!("boundary{after}"), after);
        let output = case.through(&index, &[]);
        assert_eq!(
            status(&output),
            expected,
            "{after} blocks after: {}",
            describe(&output)
        );
        assert_eq!(first_word(&output), word, "{after} blocks after");
        assert_eq!(
            field(&output, "blocks after the inclusion block"),
            after.to_string()
        );
    }
}

#[test]
fn the_index_is_asked_for_the_policy_id_and_the_token_name_derived_from_the_inputs() {
    let case = Case::new();
    let index = case.index_with_mint("derived", 3);
    succeeded(case.through(&index, &[]));
    let seen = index.seen();
    assert_eq!(
        seen[0],
        Request::Status,
        "the network of the index is asked first"
    );
    assert_eq!(
        seen[1],
        Request::Search {
            policy: case.policy_id.clone(),
            name: case.name.clone(),
            transaction: None
        }
    );
    assert_eq!(seen.len(), 2);
}

#[test]
fn a_transaction_asked_for_narrows_the_search() {
    let case = Case::new();
    let index = case.index_with_mint("narrowed", 3);
    succeed_with(&case, &index, &["--transaction", TX_ID]);
    assert_eq!(
        index.seen()[1],
        Request::Search {
            policy: case.policy_id.clone(),
            name: case.name.clone(),
            transaction: Some(TX_ID.to_string())
        }
    );
    // The index answers about another transaction than the one asked for: it does not count.
    let other = "ab".repeat(32);
    let output = case.through(&index, &["--transaction", &other]);
    assert_eq!(status(&output), NOT_FOUND, "{}", describe(&output));
}

fn succeed_with(case: &Case, index: &FakeIndex, extra: &[&str]) {
    let output = case.through(index, extra);
    assert_eq!(status(&output), ATTESTED, "{}", describe(&output));
}

#[test]
fn a_search_that_completed_and_found_nothing_is_not_found() {
    let case = Case::new();
    let index = index_of("empty", 42, search(Some(block(TIP, 100, 500)), vec![]));
    let output = case.through(&index, &[]);
    assert_eq!(status(&output), NOT_FOUND, "{}", describe(&output));
    assert_eq!(first_word(&output), "not");
    assert!(
        stdout(&output).starts_with("not found"),
        "{}",
        describe(&output)
    );
    assert_eq!(field(&output, "policy id"), case.policy_id);
    assert_eq!(field(&output, "token name"), case.name);
    assert_eq!(field(&output, "network"), "local");
    assert!(field(&output, "source").contains(&index.socket.display().to_string()));
    assert!(
        !stdout(&output).contains("warning"),
        "{}",
        describe(&output)
    );
}

#[test]
fn a_chain_a_roll_backward_emptied_has_no_mint_to_report() {
    let case = Case::new();
    let index = index_of("emptied", 42, search(None, vec![]));
    let output = case.through(&index, &[]);
    assert_eq!(status(&output), NOT_FOUND, "{}", describe(&output));
}

#[test]
fn a_found_transaction_whose_mint_under_the_policy_is_not_exactly_the_name_once_is_not_found() {
    let case = Case::new();
    let other = "cd".repeat(32);
    for (what, minted) in [
        ("quantity two", vec![(case.name.as_str(), 2)]),
        (
            "another token beside it",
            vec![(case.name.as_str(), 1), (other.as_str(), 1)],
        ),
        ("only a burn", vec![(case.name.as_str(), -1)]),
    ] {
        let reply = search(
            Some(block(TIP, 110, 500)),
            vec![hit(TX_ID, block(INCLUSION, 100, 400), 10, &minted)],
        );
        let index = index_of(&format!("inspect-{}", what.len()), 42, reply);
        let output = case.through(&index, &[]);
        assert_eq!(status(&output), NOT_FOUND, "{what}: {}", describe(&output));
    }
}

#[test]
fn a_burn_after_the_mint_leaves_the_mint_attested() {
    let case = Case::new();
    let reply = search(
        Some(block(TIP, 110, 500)),
        vec![
            hit(TX_ID, block(INCLUSION, 100, 400), 10, &[(&case.name, 1)]),
            hit(
                &"dd".repeat(32),
                block(&"e1".repeat(32), 105, 450),
                5,
                &[(&case.name, -1)],
            ),
        ],
    );
    let index = index_of("burned", 42, reply);
    let output = case.through(&index, &[]);
    assert_eq!(status(&output), ATTESTED, "{}", describe(&output));
    assert_eq!(field(&output, "transaction"), TX_ID);
}

#[test]
fn an_index_that_gives_no_complete_answer_is_unavailable_with_its_reason() {
    let case = Case::new();
    let absent = FakeIndex::answering("absent", Box::new(|_| None));
    let socket = absent.socket.display().to_string();
    drop(absent);
    let gone = case.verify("local", &["--history-socket", &socket], &[]);
    let garbage = FakeIndex::answering(
        "garbage",
        Box::new(|_| Some("this is not an answer".to_string())),
    );
    let closed = FakeIndex::answering("closed", Box::new(|_| None));
    let refused = FakeIndex::answering(
        "refused",
        Box::new(|request| match request {
            Request::Status => Some(fake_index::status(42)),
            _ => Some(r#"{"answer":"refused","reason":"not a question"}"#.to_string()),
        }),
    );
    let cut = FakeIndex::answering(
        "cut",
        Box::new(|request| match request {
            Request::Status => Some(fake_index::status(42)),
            _ => Some(r#"{"answer":"search","tip":null,"found":[{"tx_id""#.to_string()),
        }),
    );
    let cases = [
        ("an index that is not there", gone, "cannot connect"),
        (
            "an answer that is not an answer",
            case.through(&garbage, &[]),
            "not an answer",
        ),
        (
            "an index that closes without answering",
            case.through(&closed, &[]),
            "closed the connection",
        ),
        (
            "an index that refuses the search",
            case.through(&refused, &[]),
            "not a question",
        ),
        (
            "an answer that is cut",
            case.through(&cut, &[]),
            "not an answer",
        ),
    ];
    for (what, output, reason) in cases {
        assert_eq!(
            status(&output),
            UNAVAILABLE,
            "{what}: {}",
            describe(&output)
        );
        assert_eq!(first_word(&output), "unavailable", "{what}");
        assert!(
            stdout(&output).contains(reason),
            "{what}: {}",
            describe(&output)
        );
        assert_eq!(field(&output, "network"), "local", "{what}");
    }
}

#[test]
fn each_of_the_five_results_has_its_own_first_word_and_its_own_status() {
    let case = Case::new();
    let attested = case.through(&case.index_with_mint("five-a", 3), &[]);
    let pending = case.through(&case.index_with_mint("five-p", 1), &[]);
    let not_found = case.through(&index_of("five-n", 42, search(None, vec![])), &[]);
    let unavailable = case.verify(
        "local",
        &["--history-socket", "/nonexistent/index.sock"],
        &[],
    );
    let refused = case.verify(
        "local",
        &["--history-socket", "x"],
        &["--transaction", "short"],
    );
    let results = [attested, pending, not_found, unavailable, refused];
    let words: Vec<String> = results.iter().map(first_word).collect();
    let statuses: Vec<i32> = results.iter().map(status).collect();
    assert_eq!(
        words,
        ["attested", "pending", "not", "unavailable", "refused"]
    );
    assert_eq!(
        statuses,
        [ATTESTED, PENDING, NOT_FOUND, UNAVAILABLE, REFUSED]
    );
    // Distinct, and every result but the first is a failure of the shell's test.
    let mut unique = statuses.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5);
    assert!(statuses[1..].iter().all(|status| *status != 0));
}

// ---------------------------------------------------------------------------------------------
// Refusals of the inputs: before any query

/// A refusal says `refused:` first, the reason, and nothing on the standard output; the index was
/// not asked.
fn refused_for(case: &Case, extra: &[&str], reason: &str) {
    let index = case.index_with_mint("refusal", 3);
    let socket = index.socket.display().to_string();
    let output = case.verify("local", &["--history-socket", &socket], extra);
    assert_eq!(status(&output), REFUSED, "{reason}: {}", describe(&output));
    assert_eq!(
        first_word(&output),
        "refused",
        "{reason}: {}",
        describe(&output)
    );
    assert!(
        stderr(&output).starts_with("refused: "),
        "{reason}: {}",
        describe(&output)
    );
    assert!(
        stderr(&output).contains(reason),
        "expected {reason}: {}",
        describe(&output)
    );
    assert!(
        stdout(&output).is_empty(),
        "{reason}: {}",
        describe(&output)
    );
    assert!(
        index.seen().is_empty(),
        "{reason}: the index was asked: {:?}",
        index.seen()
    );
}

#[test]
fn a_key_that_is_not_a_point_of_the_subgroup_is_refused_before_any_query() {
    let case = Case::new();
    case.scratch.write("recipient.key", &[1u8; 64]);
    refused_for(&case, &[], "recipient key");
}

#[test]
fn a_policy_id_that_is_not_the_one_derived_from_the_key_is_refused_before_any_query() {
    let case = Case::new();
    let wrong = "00".repeat(28);
    refused_for(
        &case,
        &["--policy-id", &wrong],
        &format!("policy id {wrong} is not the policy id {}", case.policy_id),
    );
    // The control: the derived one, in either case, is accepted.
    let index = case.index_with_mint("policy-control", 3);
    succeed_with(&case, &index, &["--policy-id", &case.policy_id]);
    succeed_with(
        &case,
        &index,
        &["--policy-id", &case.policy_id.to_uppercase()],
    );
}

#[test]
fn a_ciphertext_of_the_wrong_length_is_refused_before_any_query() {
    let case = Case::new();
    case.scratch
        .write("ciphertext", &statement().ciphertext[..200]);
    refused_for(
        &case,
        &[],
        "ciphertext: 200 bytes where a ciphertext has 224",
    );
}

#[test]
fn a_ciphertext_whose_body_word_is_not_a_field_element_is_refused_before_any_query() {
    let case = Case::new();
    let mut ciphertext = statement().ciphertext.clone();
    ciphertext[64..96].fill(0xff);
    case.scratch.write("ciphertext", &ciphertext);
    refused_for(
        &case,
        &[],
        "ciphertext: body word 0 is not below the field modulus",
    );
}

#[test]
fn an_ephemeral_point_that_is_not_a_point_of_the_subgroup_is_refused_before_any_query() {
    let case = Case::new();
    let mut ciphertext = statement().ciphertext.clone();
    ciphertext[..64].fill(1);
    case.scratch.write("ciphertext", &ciphertext);
    refused_for(&case, &[], "ciphertext: ephemeral point");
}

#[test]
fn a_plaintext_hash_that_is_not_one_word_below_the_modulus_is_refused_before_any_query() {
    let case = Case::new();
    case.scratch.write("hash", &[0u8; 31]);
    refused_for(&case, &[], "plaintext hash: 31 bytes where a hash has 32");
    case.scratch.write("hash", &[0xffu8; 32]);
    refused_for(
        &case,
        &[],
        "plaintext hash: the word is at or above the field modulus",
    );
}

#[test]
fn a_transaction_id_that_is_not_32_bytes_of_hexadecimal_is_refused_before_any_query() {
    let case = Case::new();
    refused_for(
        &case,
        &["--transaction", "abcd"],
        "transaction: abcd is not 64 hexadecimal digits",
    );
    refused_for(&case, &["--transaction", &"zz".repeat(32)], "transaction: ");
}

#[test]
fn an_unknown_network_and_a_missing_or_doubled_source_are_refused() {
    let case = Case::new();
    let output = case.verify("testnet", &["--history-socket", "x"], &[]);
    assert_eq!(first_word(&output), "refused");
    assert!(
        stderr(&output).contains("network: testnet is not one of local, preprod and mainnet"),
        "{}",
        describe(&output)
    );
    let neither = case.verify("local", &[], &[]);
    assert_eq!(first_word(&neither), "refused");
    assert!(
        stderr(&neither).contains("--history-socket or --koios-url"),
        "{}",
        describe(&neither)
    );
    let both = case.verify(
        "preprod",
        &["--history-socket", "x", "--koios-url", "http://127.0.0.1:1"],
        &[],
    );
    assert_eq!(first_word(&both), "refused");
    assert!(stderr(&both).contains("not both"), "{}", describe(&both));
    let unknown = case.verify("local", &["--history-socket", "x"], &["--cardano-cli", "x"]);
    assert_eq!(first_word(&unknown), "refused");
    assert!(
        stderr(&unknown).contains("\"--cardano-cli\" is not an option of this command"),
        "{}",
        describe(&unknown)
    );
}

#[test]
fn an_index_that_follows_a_node_of_another_network_is_refused_and_not_searched() {
    let case = Case::new();
    let index = index_of("other-network", 42, search(None, vec![]));
    let socket = index.socket.display().to_string();
    let output = case.verify("preprod", &["--history-socket", &socket], &[]);
    assert_eq!(status(&output), REFUSED, "{}", describe(&output));
    assert_eq!(first_word(&output), "refused");
    assert!(
        stderr(&output).contains("42") && stderr(&output).contains("preprod"),
        "{}",
        describe(&output)
    );
    assert_eq!(index.seen(), vec![Request::Status], "nothing was searched");
}

#[test]
fn the_usage_lists_verify_with_its_arguments_and_its_five_statuses() {
    let output = staged().run(&[]);
    let message = stderr(&output);
    for line in [
        "verifiable-encryption verify --network NETWORK --recipient-key RECIPIENT-KEY-FILE --ciphertext CIPHERTEXT-FILE --plaintext-hash PLAINTEXT-HASH-FILE (--history-socket SOCKET | --koios-url URL) [--policy-id POLICY-ID] [--transaction TRANSACTION-ID]",
        "verify ends with 0 attested, 1 refused, 2 pending, 3 not found, 4 unavailable",
    ] {
        assert!(message.contains(line), "the usage lacks {line}: {message}");
    }
}

// ---------------------------------------------------------------------------------------------
// Koios as the source

/// A Koios service that holds the mint at height `included` with the tip at height `tip`; the block
/// that holds it is still known after the tip is read only when `block_stays`.
fn koios_answering(
    case: &Case,
    genesis_magic: &str,
    tip: u64,
    included: u64,
    block_stays: bool,
    linked: usize,
) -> FakeKoios {
    let (policy, name) = (case.policy_id.clone(), case.name.clone());
    let genesis = genesis_magic.to_string();
    FakeKoios::answering(move |seen| {
        let line = seen.request_line.as_str();
        let body = if line.starts_with("GET /api/v1/genesis") {
            json!([{"networkmagic": genesis, "networkid": "Testnet"}])
        } else if line.starts_with("GET /api/v1/asset_history") {
            json!([{"policy_id": policy, "asset_name": name, "minting_txs": [
                {"tx_hash": TX_ID, "quantity": "1", "block_time": 1, "metadata": []}
            ]}])
        } else if line.starts_with("POST /api/v1/tx_info") {
            json!([{"tx_hash": TX_ID, "block_hash": INCLUSION, "block_height": included,
                    "absolute_slot": 400,
                    "assets_minted": [{"policy_id": policy, "asset_name": name, "quantity": "1"}]}])
        } else if line.starts_with("GET /api/v1/tip") {
            json!([{"hash": TIP, "block_height": tip, "abs_slot": 500}])
        } else if line.starts_with("POST /api/v1/block_info") {
            // The block of the mint and three that follow it, each naming its parent and its child.
            let asked: serde_json::Value = serde_json::from_str(&seen.body).unwrap();
            let asked = asked["_block_hashes"][0].as_str().unwrap_or_default();
            let chain: Vec<&str> = std::iter::once(INCLUSION).chain(FOLLOWERS).collect();
            match chain.iter().position(|each| *each == asked) {
                Some(at) if block_stays => json!([{
                    "hash": asked,
                    "block_height": included + at as u64,
                    "parent_hash": if at == 0 || at > linked { "00".repeat(32) } else { chain[at - 1].to_string() },
                    "child_hash": chain.get(at + 1)
                }]),
                _ => json!([]),
            }
        } else {
            return Reply::Status(404, format!("no such request: {line}"));
        };
        Reply::Body(body.to_string())
    })
}

#[test]
fn a_mint_read_from_koios_is_attested_with_the_service_as_its_source_and_nothing_else_asked() {
    let case = Case::new();
    let koios = koios_answering(&case, "1", 100_103, 100_000, true, 3);
    let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
    assert_eq!(status(&output), ATTESTED, "{}", describe(&output));
    // The service is followed block by block: the count stops at the three blocks the rule asks for,
    // and the tip, which is above them, is only reported.
    assert_eq!(field(&output, "blocks after the inclusion block"), "3");
    assert_eq!(field(&output, "network"), "preprod");
    assert!(
        field(&output, "source").contains(&koios.base),
        "{}",
        describe(&output)
    );
    assert!(field(&output, "tip").contains(TIP));
    assert_eq!(
        koios.asked(),
        [
            "GET /genesis",
            "GET /asset_history",
            "POST /tx_info",
            "GET /tip",
            "POST /block_info",
            "POST /block_info",
            "POST /block_info",
            "POST /block_info",
            "POST /block_info"
        ],
        "the network is read first, the tip after the transaction, then the block of the mint, the three that follow it and the block of the mint again"
    );
    let history = &koios.seen()[1].request_line;
    assert!(
        history.contains(&format!(
            "_asset_policy={}&_asset_name={}",
            case.policy_id, case.name
        )),
        "{history}"
    );
    for request in koios.seen() {
        let names: Vec<&str> = request
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(
            !names.contains(&"authorization") && !names.contains(&"apikey"),
            "{names:?}"
        );
    }
}

#[test]
fn a_service_of_another_network_is_refused_before_anything_else_is_asked_of_it() {
    let case = Case::new();
    let koios = koios_answering(&case, "764824073", 100_103, 100_000, true, 3);
    let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
    assert_eq!(status(&output), REFUSED, "{}", describe(&output));
    assert_eq!(first_word(&output), "refused");
    assert!(
        stderr(&output).contains("764824073") && stderr(&output).contains("magic 1"),
        "{}",
        describe(&output)
    );
    assert_eq!(koios.asked(), ["GET /genesis"]);
}

#[test]
fn a_service_that_fails_or_answers_in_part_or_is_not_there_is_unavailable_and_never_not_found() {
    let case = Case::new();
    let (policy, name) = (case.policy_id.clone(), case.name.clone());
    let failing = FakeKoios::answering(move |seen| {
        if seen.request_line.starts_with("GET /api/v1/genesis") {
            Reply::Body(json!([{"networkmagic": "1"}]).to_string())
        } else {
            let _ = (&policy, &name);
            Reply::Status(500, "boom".to_string())
        }
    });
    let output = case.verify("preprod", &["--koios-url", &failing.base], &[]);
    assert_eq!(status(&output), UNAVAILABLE, "{}", describe(&output));
    assert!(
        stdout(&output).contains("asset_history") && stdout(&output).contains("500"),
        "{}",
        describe(&output)
    );

    let cut = FakeKoios::answering(|seen| {
        if seen.request_line.starts_with("GET /api/v1/genesis") {
            Reply::Body(json!([{"networkmagic": "1"}]).to_string())
        } else {
            Reply::Cut {
                declared: 500,
                sent: r#"[{"policy_id":"3d75"#.to_string(),
            }
        }
    });
    let output = case.verify("preprod", &["--koios-url", &cut.base], &[]);
    assert_eq!(status(&output), UNAVAILABLE, "{}", describe(&output));
    assert!(
        stdout(&output).contains("asset_history"),
        "{}",
        describe(&output)
    );

    let output = case.verify("preprod", &["--koios-url", &nothing_listens()], &[]);
    assert_eq!(status(&output), UNAVAILABLE, "{}", describe(&output));
    assert!(stdout(&output).contains("genesis"), "{}", describe(&output));
}

#[test]
fn a_complete_empty_answer_from_koios_is_not_found() {
    let case = Case::new();
    let koios = FakeKoios::answering(|seen| {
        if seen.request_line.starts_with("GET /api/v1/genesis") {
            Reply::Body(json!([{"networkmagic": "1"}]).to_string())
        } else {
            Reply::Body("[]".to_string())
        }
    });
    let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
    assert_eq!(status(&output), NOT_FOUND, "{}", describe(&output));
    assert_eq!(first_word(&output), "not");
}

#[test]
fn a_block_that_left_the_chain_between_the_answers_is_unavailable_and_never_attested() {
    let case = Case::new();
    let koios = koios_answering(&case, "1", 100_103, 100_000, false, 3);
    let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
    assert_eq!(status(&output), UNAVAILABLE, "{}", describe(&output));
    assert_eq!(first_word(&output), "unavailable");
    assert!(
        stdout(&output).contains("block_info") && stdout(&output).contains("left the chain"),
        "{}",
        describe(&output)
    );
}

#[test]
fn a_well_formed_partial_page_from_koios_is_unavailable_and_never_not_found() {
    let case = Case::new();
    for (what, status_code, headers) in [
        ("a 206 status", 206, vec![]),
        (
            "a range that starts after the first entry",
            200,
            vec![("content-range".to_string(), "9-24/25".to_string())],
        ),
        (
            "a range that starts after the first entry and has no total",
            200,
            vec![("content-range".to_string(), "9-9/*".to_string())],
        ),
        (
            "a range that does not reach the total",
            200,
            vec![("content-range".to_string(), "0-0/7".to_string())],
        ),
    ] {
        let koios = FakeKoios::answering(move |seen| {
            if seen.request_line.starts_with("GET /api/v1/genesis") {
                Reply::Body(json!([{"networkmagic": "1"}]).to_string())
            } else {
                Reply::Raw {
                    status: status_code,
                    headers: headers.clone(),
                    body: "[]".to_string(),
                }
            }
        });
        let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
        assert_eq!(
            status(&output),
            UNAVAILABLE,
            "{what}: {}",
            describe(&output)
        );
        assert_eq!(first_word(&output), "unavailable", "{what}");
        assert!(
            stdout(&output).contains("partial"),
            "{what}: {}",
            describe(&output)
        );
    }
}

#[test]
fn followers_that_do_not_link_to_the_block_of_the_mint_leave_it_pending() {
    let case = Case::new();
    for (linked, word, expected) in [
        (2, "pending", PENDING),
        (0, "pending", PENDING),
        (3, "attested", ATTESTED),
    ] {
        let koios = koios_answering(&case, "1", 100_103, 100_000, true, linked);
        let output = case.verify("preprod", &["--koios-url", &koios.base], &[]);
        assert_eq!(
            status(&output),
            expected,
            "{linked} linked: {}",
            describe(&output)
        );
        assert_eq!(first_word(&output), word, "{linked} linked");
        assert_eq!(
            field(&output, "blocks after the inclusion block"),
            linked.to_string(),
            "{linked} linked"
        );
    }
}

#[test]
fn an_index_that_cannot_say_its_search_is_complete_is_unavailable_with_its_reason_and_never_not_found(
) {
    let case = Case::new();
    for reason in [
        "the history index is not connected to its node",
        "the history index has not caught up with its node: it holds block 3 and the node holds block 9",
    ] {
        let index = index_of("incomplete", 42, incomplete_search(reason));
        let output = case.through(&index, &[]);
        assert_eq!(status(&output), UNAVAILABLE, "{reason}: {}", describe(&output));
        assert_eq!(first_word(&output), "unavailable", "{reason}");
        assert!(stdout(&output).contains(reason), "{reason}: {}", describe(&output));
    }
}

// ---------------------------------------------------------------------------------------------
// The name `verify` derives is the name of the shared vectors.

#[test]
fn the_name_verify_derives_for_the_vectors_example_is_the_name_of_the_vectors() {
    let corpus: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/corpus.json"))
            .unwrap(),
    )
    .unwrap();
    let example = &corpus["honest_example"];
    let text = |value: &serde_json::Value| value.as_str().expect("hexadecimal").to_string();
    let vectors_name = text(&example["name"]);
    // The ciphertext as the byte format lays it out: the ephemeral point, then the body.
    let ciphertext = staging::unhex(&format!(
        "{}{}",
        text(&example["ephemeral_point"]["bytes"]),
        text(&example["body_bytes"])
    ));
    assert_eq!(ciphertext.len(), 224);
    let case = Case::new();
    case.scratch.write(
        "recipient.key",
        &staging::unhex(&text(&example["recipient_public_key"]["bytes"])),
    );
    case.scratch.write("ciphertext", &ciphertext);
    case.scratch
        .write("hash", &staging::unhex(&text(&example["plaintext_hash"])));
    // The index answers for the vectors' name only, so that a verify that asks another name finds
    // nothing, and the name it asked is what the index saw.
    let index = index_of(
        "vectors",
        42,
        search(Some(block(TIP, 103, 500)), Vec::new()),
    );
    let output = case.through(&index, &[]);
    assert_eq!(
        field(&output, "token name"),
        vectors_name,
        "{}",
        describe(&output)
    );
    let asked: Vec<String> = index
        .seen()
        .into_iter()
        .filter_map(|request| match request {
            Request::Search { name, .. } => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked,
        vec![vectors_name.clone()],
        "the index was asked another name"
    );
    // The control: the statement of the other case has another name.
    let other = Case::new();
    assert_ne!(other.name, vectors_name);
}
