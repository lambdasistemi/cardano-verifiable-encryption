//! `check-mint-tools-live`: the live test of the history index on a local network.
//!
//! It starts two networks at once to show that they share nothing, keeps one, produces blocks one
//! at a time, starts the history index when the chain already holds blocks, and then requires what
//! the index reports to equal what the log of the node says. It stands at exactly two and exactly
//! three blocks after a chosen block, removes blocks from the node and requires the index to drop
//! them, and finally stops the index and requires its absence to be reported as such.

mod mint;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use verifiable_encryption_history::protocol::{query, Request, Response, Status, Unavailable};
use verifiable_encryption_history::{confirmation, Confirmation};
use verifiable_encryption_local_network::network::{AdoptedBlock, LocalNetwork, NetworkConfig};

const NETWORK_MAGIC: &str = "42";
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT_LIMIT: Duration = Duration::from_secs(90);
/// The longest path a Unix socket address can hold, less a margin.
const SOCKET_PATH_LIMIT: usize = 100;

const CHECKS: &[&str] = &[
    "two networks started at once share no directory, socket or node",
    "stopping one network leaves the other running",
    "each production step yields exactly one block, and the log of the node holds no other",
    "the index follows from genesis: blocks produced before it started are all recorded",
    "the index holds every block the node adopted, each with the blocks after it",
    "the index reports exactly two blocks after the chosen block, and the rule says pending",
    "the index reports exactly three blocks after the chosen block, and the rule says confirmed",
    "the index reports four blocks after the chosen block, and the rule says confirmed",
    "after the node loses its blocks the index drops every block it had recorded",
    "the index counts the roll-backward once",
    "the blocks produced after the roll-backward are followed and are not the dropped ones",
    "a running index that finds nothing answers that it found nothing",
    "a stopped index is reported as unavailable, for a block, a mint and a status",
    "the packaged commands and the pinned cardano-cli read the funding and the protocol parameters from the node",
    "publish-policy writes an unsigned publication, the key of the funds signs it, and the node accepts it",
    "the published output holds the applied policy as its reference script, at the address that refuses every spend",
    "mint writes the units that uplc spends on the exact bytes of the transaction, with the proof encrypt-prove made",
    "the node refuses the same mint written with fewer units",
    "the node accepts the mint written by the command",
    "the minted entries under the policy are exactly one token, quantity one, named by the statement",
    "the node refuses the same mint a second time",
    "the node refuses a mint that names a real reference output of another chain, and only that input",
    "the commands asked for another network than the node's are refused by the node, and write nothing",
    "verify reports pending at 0, 1 and exactly 2 blocks after the inclusion block, naming the block, the tip, the source, the network and the rule",
    "verify reports attested for key at exactly 3 blocks after the inclusion block, naming the same inclusion block, and warns that the development keys could forge",
    "the original ciphertext with one changed body byte is not found, and the original is attested again",
    "the token output is spent in a transaction of its own, confirmed by 3 blocks, and verify still reports attested for key",
    "the token is burned by the released policy's pure burn in a transaction of its own, confirmed by 3 blocks, and verify still reports attested for key",
    "the original output is spent and no output of the chain holds the token",
    "after the node loses the inclusion block verify no longer reports the mint",
    "after the history source is stopped verify reports unavailable",
    "the commands and the tool they call run from the unpacked archive alone with an empty environment, and an archive without the tool is refused naming where it belongs",
    "a key other than the recipient's and a plaintext hash other than the minted one find no mint on the chain that holds the original, each for its own reason",
    "a key that is not a point and a policy id that is not the derived one are refused before any query by verify, mint and publish-policy, against a source that is not there and against the chain that holds the original mint, and nothing is written",
];

struct Arguments {
    node: PathBuf,
    index: PathBuf,
    archive: PathBuf,
    genesis: PathBuf,
    directory: PathBuf,
}

fn arguments() -> Result<Arguments, String> {
    let mut node = None;
    let mut index = None;
    let mut archive = None;
    let mut genesis = None;
    let mut directory = None;
    let mut given = std::env::args().skip(1);
    while let Some(flag) = given.next() {
        let value = given.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--node" => node = Some(PathBuf::from(value)),
            "--index" => index = Some(PathBuf::from(value)),
            "--archive" => archive = Some(PathBuf::from(value)),
            "--genesis" => genesis = Some(PathBuf::from(value)),
            "--directory" => directory = Some(PathBuf::from(value)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Arguments {
        node: node.ok_or("--node is required")?,
        index: index.ok_or("--index is required")?,
        archive: archive.ok_or("--archive is required")?,
        genesis: genesis.ok_or("--genesis is required")?,
        directory: directory.ok_or("--directory is required")?,
    })
}

/// What each check found: the evidence when it held, the reason when it did not.
#[derive(Default)]
struct Report {
    results: Vec<(&'static str, Result<String, String>)>,
}

/// A check failed; the test stops, and every check not yet reached is reported as not reached.
struct Stop;

impl Report {
    fn pass(&mut self, name: &'static str, evidence: impl Into<String>) {
        let evidence = evidence.into();
        println!("PASS {name}: {evidence}");
        self.results.push((name, Ok(evidence)));
    }

    fn fail(&mut self, name: &'static str, reason: impl Into<String>) -> Stop {
        let reason = reason.into();
        println!("FAIL {name}: {reason}");
        self.results.push((name, Err(reason)));
        Stop
    }

    /// Records the outcome of a check and stops the test when it failed.
    fn check(&mut self, name: &'static str, outcome: Result<String, String>) -> Result<(), Stop> {
        match outcome {
            Ok(evidence) => {
                self.pass(name, evidence);
                Ok(())
            }
            Err(reason) => Err(self.fail(name, reason)),
        }
    }

    fn finish(self) -> bool {
        let reached: HashSet<&str> = self.results.iter().map(|(name, _)| *name).collect();
        let mut all_passed = self.results.iter().all(|(_, result)| result.is_ok());
        for name in CHECKS {
            if !reached.contains(name) {
                println!("FAIL {name}: not reached, an earlier check failed");
                all_passed = false;
            }
        }
        println!(
            "{} of {} checks passed",
            self.results
                .iter()
                .filter(|(_, result)| result.is_ok())
                .count(),
            CHECKS.len()
        );
        all_passed
    }
}

fn wait_for<T>(
    what: &str,
    mut probe: impl FnMut() -> Result<Option<T>, String>,
) -> Result<T, String> {
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        if let Some(found) = probe()? {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(format!("gave up waiting for {what}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn process_alive(id: u32) -> bool {
    Path::new(&format!("/proc/{id}")).exists()
}

/// The history index as a separate process.
struct Index {
    child: Child,
    socket: PathBuf,
}

impl Index {
    fn start(program: &Path, node_socket: &Path, directory: &Path) -> Result<Self, String> {
        let socket = directory.join("index.sock");
        let log = std::fs::File::create(directory.join("index.log")).map_err(|e| e.to_string())?;
        let child = Command::new(program)
            .arg("--node-socket")
            .arg(node_socket)
            .args(["--network-magic", NETWORK_MAGIC])
            .arg("--listen")
            .arg(&socket)
            .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|e| format!("the index did not start: {e}"))?;
        let index = Index { child, socket };
        wait_for("the index to answer", || {
            Ok(query(&index.socket, &Request::Status, QUERY_TIMEOUT).ok())
        })?;
        Ok(index)
    }

    fn ask(&self, request: &Request) -> Result<Response, Unavailable> {
        query(&self.socket, request, QUERY_TIMEOUT)
    }

    fn status(&self) -> Result<Status, String> {
        match self.ask(&Request::Status) {
            Ok(Response::Status(status)) => Ok(status),
            other => Err(format!("the index did not answer a status: {other:?}")),
        }
    }

    /// The count of blocks after the block, or nothing when the followed chain does not hold it.
    fn blocks_after(&self, hash: &str) -> Result<Option<u64>, String> {
        match self.ask(&Request::Block { hash: hash.into() }) {
            Ok(Response::Block { found }) => Ok(found.map(|found| found.blocks_after)),
            other => Err(format!(
                "the index did not answer for block {hash}: {other:?}"
            )),
        }
    }

    /// The block the followed chain holds the transaction in, and the blocks after it: nothing when
    /// the chain does not hold it.
    fn transaction_block(&self, tx_id: &str) -> Result<Option<(String, u64)>, String> {
        match self.ask(&Request::Transaction {
            tx_id: tx_id.into(),
        }) {
            Ok(Response::Transaction { found }) => {
                Ok(found.map(|found| (found.block.hash, found.blocks_after)))
            }
            other => Err(format!(
                "the index did not answer for transaction {tx_id}: {other:?}"
            )),
        }
    }

    /// Waits until the index follows exactly `blocks` blocks and its tip is `tip`.
    fn wait_for_tip(&self, blocks: u64, tip: &str) -> Result<Status, String> {
        let mut last = String::from("no status yet");
        wait_for(
            &format!("the index to hold {blocks} blocks ending at {tip}"),
            || match self.status() {
                Ok(status) => {
                    let at_tip = status.tip.as_ref().map(|t| t.hash.as_str()) == Some(tip);
                    if status.blocks == blocks && at_tip {
                        return Ok(Some(status));
                    }
                    last = format!("{status:?}");
                    Ok(None)
                }
                Err(error) => {
                    last = error;
                    Ok(None)
                }
            },
        )
        .map_err(|error| format!("{error}; last status: {last}"))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The transaction was submitted and the block produced for it is the last of `chain`: the index must
/// hold the transaction in that block. Three more blocks are produced, and the index must then count
/// exactly three blocks after the block it holds the transaction in. A transaction that is in no block
/// yet, or in another block than the one produced for it, fails here.
fn confirmed_in_its_block(
    network: &mut LocalNetwork,
    index: &Index,
    chain: &mut Vec<AdoptedBlock>,
    tx_id: &str,
) -> Result<String, String> {
    let expected = chain.last().ok_or("no block")?.hash.clone();
    match index.transaction_block(tx_id)? {
        Some((block, 0)) if block == expected => {}
        other => {
            return Err(format!(
                "transaction {tx_id} is not in the block {expected} produced for it: the index says {other:?}"
            ));
        }
    }
    for _ in 0..3 {
        include_block(network, index, chain)?;
    }
    match index.transaction_block(tx_id)? {
        Some((block, 3)) if block == expected => Ok(format!(
            "transaction {tx_id} in block {block}, exactly 3 blocks after it"
        )),
        other => Err(format!(
            "expected transaction {tx_id} in block {expected} with 3 blocks after it, the index says {other:?}"
        )),
    }
}

/// Produces one block and requires the log of the node to hold `expected_total` blocks, the last
/// of them the one returned.
fn produce(network: &mut LocalNetwork, expected_total: usize) -> Result<AdoptedBlock, String> {
    let block = network.produce_block().map_err(|e| e.to_string())?;
    let adopted = network.adopted_blocks().map_err(|e| e.to_string())?;
    if adopted.len() != expected_total || adopted.last() != Some(&block) {
        return Err(format!(
            "after the step the log of the node holds {} blocks, expected {expected_total}, the last being {block:?}: {adopted:?}",
            adopted.len()
        ));
    }
    if !network.forging_is_off().map_err(|e| e.to_string())? {
        return Err("the node is still forging after the step".to_string());
    }
    Ok(block)
}

/// Produces one block, adds it to the chain the test holds and waits for the index to follow it.
fn include_block(
    network: &mut LocalNetwork,
    index: &Index,
    chain: &mut Vec<AdoptedBlock>,
) -> Result<(), String> {
    let block = produce(network, chain.len() + 1)?;
    chain.push(block.clone());
    index.wait_for_tip(chain.len() as u64, &block.hash)?;
    Ok(())
}

fn run(report: &mut Report, arguments: &Arguments) -> Result<(), Stop> {
    let configuration = |name: &str| -> Result<NetworkConfig, String> {
        let directory = arguments.directory.join(name);
        std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        Ok(NetworkConfig {
            node: arguments.node.clone(),
            genesis: arguments.genesis.clone(),
            directory,
        })
    };
    let (first, second) = (configuration("a"), configuration("b"));

    // Two networks at once.
    let started = match (first, second) {
        (Ok(first), Ok(second)) => std::thread::scope(|scope| {
            let a = scope.spawn(|| LocalNetwork::start(&first));
            let b = scope.spawn(|| LocalNetwork::start(&second));
            (
                a.join().expect("start thread"),
                b.join().expect("start thread"),
            )
        }),
        (Err(error), _) | (_, Err(error)) => {
            return Err(report.fail(CHECKS[0], format!("no directory for a network: {error}")));
        }
    };
    let (mut main, mut other) = match started {
        (Ok(a), Ok(b)) => (a, b),
        (Err(a), Ok(_)) => return Err(report.fail(CHECKS[0], format!("the first network: {a}"))),
        (Ok(_), Err(b)) => return Err(report.fail(CHECKS[0], format!("the second network: {b}"))),
        (Err(a), Err(b)) => {
            return Err(report.fail(CHECKS[0], format!("both networks: {a}; {b}")));
        }
    };
    let outcome = (|| {
        if main.directory() == other.directory() || main.socket() == other.socket() {
            return Err("the two networks share a directory or a socket".to_string());
        }
        if main.node_process_id() == other.node_process_id() {
            return Err("the two networks share a node".to_string());
        }
        for network in [&main, &other] {
            let length = network.socket().as_os_str().len();
            if length >= SOCKET_PATH_LIMIT {
                return Err(format!("a socket path of {length} bytes is too long"));
            }
            if !process_alive(network.node_process_id()) || !network.socket().exists() {
                return Err("a network is not running with its socket".to_string());
            }
        }
        // One block on the first network is in the second network's log nowhere.
        let block = produce(&mut main, 1)?;
        let other_blocks = other.adopted_blocks().map_err(|e| e.to_string())?;
        if !other_blocks.is_empty() {
            return Err(format!(
                "the second network holds blocks it was not asked for: {other_blocks:?}"
            ));
        }
        Ok(format!(
            "directories {} and {}, nodes {} and {}; a block ({}) of the first is not in the second",
            main.directory().display(),
            other.directory().display(),
            main.node_process_id(),
            other.node_process_id(),
            block.hash
        ))
    })();
    report.check(CHECKS[0], outcome)?;

    let other_process = other.node_process_id();
    other.stop();
    let outcome = if process_alive(other_process) {
        Err(format!("the stopped node {other_process} is still running"))
    } else if !process_alive(main.node_process_id()) {
        Err("the first network stopped with the second".to_string())
    } else {
        Ok(format!(
            "node {other_process} is gone, node {} runs",
            main.node_process_id()
        ))
    };
    report.check(CHECKS[1], outcome)?;

    // Two blocks before the index starts.
    let outcome = produce(&mut main, 2);
    let second_block = match outcome {
        Ok(block) => block,
        Err(error) => return Err(report.fail(CHECKS[2], error)),
    };
    let mut chain: Vec<AdoptedBlock> = main
        .adopted_blocks()
        .map_err(|e| report.fail(CHECKS[2], e.to_string()))?;
    report.pass(
        CHECKS[2],
        format!(
            "two blocks produced on request, the second {}",
            second_block.hash
        ),
    );

    // The index starts on a chain that already holds blocks, and follows it from genesis.
    let mut index = match Index::start(&arguments.index, &main.socket(), &arguments.directory) {
        Ok(index) => index,
        Err(error) => return Err(report.fail(CHECKS[3], error)),
    };
    let outcome = index.wait_for_tip(2, &second_block.hash).map(|status| {
        format!(
            "the index holds {} blocks ending at {}",
            status.blocks, second_block.hash
        )
    });
    report.check(CHECKS[3], outcome)?;

    // The chosen block is the third; blocks follow it one at a time.
    let chosen = match produce(&mut main, 3) {
        Ok(block) => block,
        Err(error) => return Err(report.fail(CHECKS[5], error)),
    };
    chain.push(chosen.clone());
    let mut counts = Vec::new();
    for step in 0..=4u64 {
        if step > 0 {
            let block = match produce(&mut main, 3 + step as usize) {
                Ok(block) => block,
                Err(error) => return Err(report.fail(CHECKS[5], error)),
            };
            chain.push(block);
        }
        let tip = chain.last().expect("a block").hash.clone();
        if let Err(error) = index.wait_for_tip(chain.len() as u64, &tip) {
            return Err(report.fail(CHECKS[5], error));
        }
        let after = match index.blocks_after(&chosen.hash) {
            Ok(Some(after)) => after,
            Ok(None) => {
                return Err(report.fail(
                    CHECKS[5],
                    "the index does not hold the chosen block".to_string(),
                ));
            }
            Err(error) => return Err(report.fail(CHECKS[5], error)),
        };
        counts.push(after);
        match step {
            2 => {
                let outcome = if after == 2 && confirmation(after) == Confirmation::Pending {
                    Ok(format!("{after} blocks after {}, pending", chosen.hash))
                } else {
                    Err(format!("expected exactly 2 blocks after the chosen block and pending, got {after} and {:?}", confirmation(after)))
                };
                report.check(CHECKS[5], outcome)?;
            }
            3 => {
                let outcome = if after == 3 && confirmation(after) == Confirmation::Confirmed {
                    Ok(format!("{after} blocks after {}, confirmed", chosen.hash))
                } else {
                    Err(format!("expected exactly 3 blocks after the chosen block and confirmed, got {after} and {:?}", confirmation(after)))
                };
                report.check(CHECKS[6], outcome)?;
            }
            4 => {
                let outcome = if after == 4 && confirmation(after) == Confirmation::Confirmed {
                    Ok(format!("{after} blocks after {}, confirmed", chosen.hash))
                } else {
                    Err(format!("expected 4 blocks after the chosen block and confirmed, got {after} and {:?}", confirmation(after)))
                };
                report.check(CHECKS[7], outcome)?;
            }
            _ => {}
        }
    }
    if counts != [0, 1, 2, 3, 4] {
        return Err(report.fail(
            CHECKS[5],
            format!("the counts after the chosen block were {counts:?}"),
        ));
    }

    // Every block the node adopted is in the index, each with the blocks after it.
    let adopted = main
        .adopted_blocks()
        .map_err(|e| report.fail(CHECKS[4], e.to_string()))?;
    let outcome = (|| {
        if adopted != chain {
            return Err(format!(
                "the log of the node holds {adopted:?}, the test produced {chain:?}"
            ));
        }
        for (position, block) in adopted.iter().enumerate() {
            let expected = (adopted.len() - 1 - position) as u64;
            match index.blocks_after(&block.hash)? {
                Some(found) if found == expected => {}
                other => {
                    return Err(format!("block {} of slot {}: expected {expected} blocks after, the index says {other:?}", block.hash, block.slot));
                }
            }
        }
        Ok(format!(
            "{} blocks, hash by hash, equal to the log of the node",
            adopted.len()
        ))
    })();
    report.check(CHECKS[4], outcome)?;

    // The policy is published and a token minted, through the commands of the release archive and
    // the pinned cardano-cli, on the chain the index follows.
    let tools = mint::Tools {
        program: arguments.archive.join("verifiable-encryption"),
        cli: arguments.archive.join("tools/cardano-cli"),
        socket: main.socket(),
        work: arguments.directory.join("mint"),
        genesis: arguments.genesis.clone(),
    };
    let mut flow = mint::Flow::default();
    report.check(CHECKS[13], flow.prepare(&tools))?;
    report.check(CHECKS[31], flow.takes_its_tools_from_the_archive(&tools))?;
    let outcome = flow
        .publish(&tools)
        .and_then(|said| include_block(&mut main, &index, &mut chain).map(|()| said));
    report.check(CHECKS[14], outcome)?;
    report.check(CHECKS[15], flow.published(&tools))?;
    report.check(CHECKS[16], flow.mint(&tools))?;
    report.check(CHECKS[17], flow.refuses_other_units(&tools))?;
    report.check(CHECKS[22], flow.refuses_the_wrong_network(&tools))?;
    let outcome = (|| {
        let directory = arguments.directory.join("c");
        std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        let mut third = LocalNetwork::start(&NetworkConfig {
            node: arguments.node.clone(),
            genesis: arguments.genesis.clone(),
            directory,
        })
        .map_err(|e| e.to_string())?;
        flow.refuses_another_chains_reference_output(&tools, &mut third)
    })();
    report.check(CHECKS[21], outcome)?;
    let outcome = flow
        .accepts_the_mint(&tools)
        .and_then(|said| include_block(&mut main, &index, &mut chain).map(|()| said));
    report.check(CHECKS[18], outcome)?;
    report.check(CHECKS[19], flow.entries(&tools))?;
    report.check(CHECKS[20], flow.refuses_the_mint_again(&tools))?;

    // verify, through the command of the archive, asked of the index that follows this node. The
    // mint is in the last block of the chain the test holds; what verify must say of each count of
    // blocks after it, of the block and of the tip comes from the log of the node.
    let inclusion = chain.len() - 1;
    let socket = index.socket.clone();
    let standing = |chain: &[AdoptedBlock], result: (i32, &'static str)| -> (u64, String, String) {
        let _ = result;
        (
            (chain.len() - 1 - inclusion) as u64,
            chain[inclusion].hash.clone(),
            chain.last().expect("a block").hash.clone(),
        )
    };
    let outcome = (|| {
        let mut said = Vec::new();
        for step in 0..=2u64 {
            if step > 0 {
                include_block(&mut main, &index, &mut chain)?;
            }
            let (after, block, tip) = standing(&chain, mint::PENDING);
            if after != step {
                return Err(format!(
                    "the log of the node holds {after} blocks after the mint, expected {step}"
                ));
            }
            said.push(flow.verified(
                &tools,
                &socket,
                &mint::Standing {
                    result: mint::PENDING,
                    blocks_after: after,
                    inclusion: &block,
                    tip: &tip,
                },
            )?);
        }
        Ok(said.join("; "))
    })();
    report.check(CHECKS[23], outcome)?;
    let outcome = (|| {
        include_block(&mut main, &index, &mut chain)?;
        let (after, block, tip) = standing(&chain, mint::ATTESTED);
        if after != 3 {
            return Err(format!(
                "the log of the node holds {after} blocks after the mint, expected 3"
            ));
        }
        flow.verified(
            &tools,
            &socket,
            &mint::Standing {
                result: mint::ATTESTED,
                blocks_after: after,
                inclusion: &block,
                tip: &tip,
            },
        )
    })();
    report.check(CHECKS[24], outcome)?;
    let outcome = flow
        .verified_not_found_for_a_changed_body(&tools, &socket)
        .and_then(|said| {
            let (after, block, tip) = standing(&chain, mint::ATTESTED);
            flow.verified_quoted(
                &tools,
                &socket,
                &mint::Standing {
                    result: mint::ATTESTED,
                    blocks_after: after,
                    inclusion: &block,
                    tip: &tip,
                },
                "verify, the original ciphertext again",
            )
            .map(|restored| format!("{said}; then the original: {restored}"))
        });
    report.check(CHECKS[25], outcome)?;
    report.check(
        CHECKS[32],
        flow.finds_no_mint_for_another_key_or_hash(&tools, &socket),
    )?;
    let outcome = flow
        .refuses_bad_keys_and_policy_ids_before_any_query(&tools)
        .and_then(|absent| {
            flow.refuses_with_the_chain_that_holds_the_mint_as_the_source(&tools, &socket)
                .map(|real| {
                    format!("{absent}; with the chain that holds the mint as the source: {real}")
                })
        });
    report.check(CHECKS[33], outcome)?;

    // The token output is spent, then the token is burned, each in a transaction of its own and each
    // confirmed by three blocks; verify says attested after each.
    let attested_now = |flow: &mint::Flow, chain: &[AdoptedBlock]| {
        let (after, block, tip) = standing(chain, mint::ATTESTED);
        flow.verified(
            &tools,
            &socket,
            &mint::Standing {
                result: mint::ATTESTED,
                blocks_after: after,
                inclusion: &block,
                tip: &tip,
            },
        )
    };
    let outcome = (|| {
        let said = flow.spend_token_output(&tools)?;
        include_block(&mut main, &index, &mut chain)?;
        let confirmed = confirmed_in_its_block(&mut main, &index, &mut chain, flow.spend_id())?;
        let held = flow.token_after_the_spend(&tools)?;
        let verified = attested_now(&flow, &chain)?;
        Ok(format!("{said}; {confirmed}; {held}; {verified}"))
    })();
    report.check(CHECKS[26], outcome)?;
    let outcome = (|| {
        let said = flow.burn_token(&tools)?;
        include_block(&mut main, &index, &mut chain)?;
        let confirmed = confirmed_in_its_block(&mut main, &index, &mut chain, flow.burn_id())?;
        let verified = attested_now(&flow, &chain)?;
        Ok(format!("{said}; {confirmed}; {verified}"))
    })();
    report.check(CHECKS[27], outcome)?;
    report.check(CHECKS[28], flow.spent_and_burned(&tools))?;

    // The node loses its blocks; the index must drop what it recorded.
    let dropped: Vec<String> = chain.iter().map(|block| block.hash.clone()).collect();
    if let Err(error) = main.restart_with_empty_volatile_database() {
        return Err(report.fail(CHECKS[8], format!("the node did not restart: {error}")));
    }
    let mut last_status = String::from("no status yet");
    let outcome = wait_for(
        "the index to follow the node again and drop its blocks",
        || {
            let status = index.status()?;
            last_status = format!("{status:?}");
            Ok((status.node_connected && status.blocks == 0).then_some(status))
        },
    )
    .map_err(|error| format!("{error}; last status: {last_status}"))
    .and_then(|status| {
        for hash in &dropped {
            if let Some(after) = index.blocks_after(hash)? {
                return Err(format!(
                    "the index still holds dropped block {hash} with {after} blocks after it"
                ));
            }
        }
        Ok(status)
    });
    let status = match outcome {
        Ok(status) => status,
        Err(error) => return Err(report.fail(CHECKS[8], error)),
    };
    report.pass(
        CHECKS[8],
        format!(
            "none of the {} recorded blocks is held, the tip is the start of the chain",
            dropped.len()
        ),
    );
    let outcome = if status.rollbacks == 1 {
        Ok("one roll-backward dropped blocks".to_string())
    } else {
        Err(format!(
            "expected one roll-backward that dropped blocks, the index counts {}",
            status.rollbacks
        ))
    };
    report.check(CHECKS[9], outcome)?;

    // The inclusion block left the chain: verify no longer reports the mint.
    let outcome = tools.verify("ciphertext", &socket).and_then(|verdict| {
        match (verdict.status, verdict.stdout.starts_with("not found")) {
            (status, true) if status == mint::NOT_FOUND.0 => Ok(format!(
                "exit {status}: {}",
                verdict.stdout.trim().replace('\n', " | ")
            )),
            _ => Err(format!(
                "expected not found after the roll-backward, got {}",
                verdict.stdout
            )),
        }
    });
    report.check(CHECKS[29], outcome)?;

    // The chain grows again from the start; the index follows the new blocks.
    let outcome = (|| {
        let total_before = main.adopted_blocks().map_err(|e| e.to_string())?.len();
        let first_new = produce(&mut main, total_before + 1)?;
        let second_new = produce(&mut main, total_before + 2)?;
        index.wait_for_tip(2, &second_new.hash)?;
        for block in [&first_new, &second_new] {
            if dropped.contains(&block.hash) {
                return Err(format!(
                    "the new block {} is one of the dropped ones",
                    block.hash
                ));
            }
        }
        for hash in &dropped {
            if index.blocks_after(hash)?.is_some() {
                return Err(format!("the dropped block {hash} came back"));
            }
        }
        if index.blocks_after(&first_new.hash)? != Some(1) {
            return Err("the first new block does not have one block after it".to_string());
        }
        Ok(format!(
            "the index holds {} and {}",
            first_new.hash, second_new.hash
        ))
    })();
    report.check(CHECKS[10], outcome)?;

    // An answer that found nothing, then the absence of an answer.
    let absent = "00".repeat(32);
    let outcome = match (
        index.ask(&Request::Block {
            hash: absent.clone(),
        }),
        index.ask(&Request::Mint {
            policy: "00".repeat(28),
            name: String::new(),
        }),
    ) {
        (Ok(Response::Block { found: None }), Ok(Response::Mints { found }))
            if found.is_empty() =>
        {
            Ok("an unknown block and an unknown token are answered as not found".to_string())
        }
        other => Err(format!(
            "expected answers that found nothing, got {other:?}"
        )),
    };
    report.check(CHECKS[11], outcome)?;

    index.stop();
    let mint = Request::Mint {
        policy: "00".repeat(28),
        name: String::new(),
    };
    let outcome = match (
        index.ask(&Request::Block { hash: absent }),
        index.ask(&mint),
        index.ask(&Request::Status),
    ) {
        (Err(first), Err(second), Err(third)) => Ok(format!("{first}; {second}; {third}")),
        other => Err(format!(
            "a stopped index was not reported as unavailable: {other:?}"
        )),
    };
    report.check(CHECKS[12], outcome)?;

    let outcome = tools.verify("ciphertext", &socket).and_then(|verdict| {
        if verdict.status == mint::UNAVAILABLE.0
            && verdict.stdout.starts_with("unavailable: cannot connect")
            && verdict.stdout.contains(&format!("source: history index at {}", socket.display()))
            && verdict.stdout.contains("network: local")
        {
            Ok(format!(
                "exit 4: {}",
                verdict.stdout.trim().replace('\n', " | ")
            ))
        } else {
            Err(format!(
                "expected unavailable because the index cannot be connected to, after it stopped, got status {} and {:?} {:?}",
                verdict.status, verdict.stdout, verdict.stderr
            ))
        }
    });
    report.check(CHECKS[30], outcome)?;

    main.stop();
    Ok(())
}

fn main() {
    let arguments = match arguments() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("check-mint-tools-live: {error}");
            std::process::exit(2);
        }
    };
    let mut report = Report::default();
    let _ = run(&mut report, &arguments);
    if !report.finish() {
        std::process::exit(1);
    }
}
