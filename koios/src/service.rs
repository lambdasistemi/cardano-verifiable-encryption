//! The mapping of Koios answers to the chain and history interfaces.
//!
//! Every answer is read whole or not at all: an error status, an answer that is cut, text that is
//! not JSON and JSON that lacks a field the mapping needs are each a failure that names the endpoint
//! and the field. Only a complete answer that holds nothing means that the service holds nothing.

use crate::transport::Http;
use pallas_addresses::Address;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::str::FromStr;
use verifiable_encryption_chain::documents::{
    read_parameters, HeldScript, Output, Reference, Utxos,
};
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_chain::source::Source;
use verifiable_encryption_history::lookup::{
    HistorySource, Observation, Place, SourceError, Transaction,
};
use verifiable_encryption_history::CONFIRMATION_BLOCKS;
use verifiable_encryption_onchain_evaluation::parameters::Parameters;
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};
use verifiable_encryption_onchain_evaluation::transaction::Script;

/// What the check of the network found, kept for the rest of the source's life.
#[derive(Clone)]
enum Checked {
    Fine,
    Unavailable(String),
    WrongNetwork(String),
}

/// What the service says of one transaction: its block, and what it minted under the policy.
struct Described {
    block: Place,
    id: [u8; 32],
    minted: Vec<(Vec<u8>, i64)>,
}

/// A Koios service of one network, reached through `H`.
pub struct Koios<H: Http> {
    http: H,
    network: Network,
    name: String,
    checked: RefCell<Option<Checked>>,
}

impl<H: Http> Koios<H> {
    /// `name` is what results say the answers came from: the address of the service.
    pub fn new(http: H, network: Network, name: String) -> Koios<H> {
        Koios {
            http,
            network,
            name,
            checked: RefCell::new(None),
        }
    }

    /// The transport, to see what it was asked.
    pub fn into_http(self) -> H {
        self.http
    }

    /// The network of the service is its genesis's: read before any other answer is used, once.
    fn check_network(&self) -> Checked {
        if let Some(checked) = self.checked.borrow().clone() {
            return checked;
        }
        let checked = match self.read_network() {
            Ok(magic) if magic == self.network.magic() => Checked::Fine,
            Ok(magic) => Checked::WrongNetwork(format!(
                "the service {} is of the network with magic {magic}, not magic {}",
                self.name,
                self.network.magic()
            )),
            Err(reason) => Checked::Unavailable(reason),
        };
        *self.checked.borrow_mut() = Some(checked.clone());
        checked
    }

    fn read_network(&self) -> Result<u64, String> {
        let answer = self.get("genesis", "/genesis")?;
        let first = array("genesis", &answer)?
            .first()
            .ok_or("genesis: no genesis in the answer")?;
        match &first["networkmagic"] {
            Value::String(text) => text.parse().ok(),
            Value::Number(number) => number.as_u64(),
            _ => None,
        }
        .ok_or_else(|| "genesis: networkmagic is missing or is not a number".to_string())
    }

    fn get(&self, endpoint: &str, path: &str) -> Result<Value, String> {
        let text = self
            .http
            .get(path)
            .map_err(|error| format!("{endpoint}: {}", error.0))?;
        parse(endpoint, &text)
    }

    fn post(&self, endpoint: &str, body: &Value) -> Result<Value, String> {
        let text = self
            .http
            .post(&format!("/{endpoint}"), &body.to_string())
            .map_err(|error| format!("{endpoint}: {}", error.0))?;
        parse(endpoint, &text)
    }

    fn history(&self, policy: &[u8; 28], name: &[u8]) -> Result<Vec<([u8; 32], i64)>, String> {
        let path = format!(
            "/asset_history?_asset_policy={}&_asset_name={}",
            hex(policy),
            hex(name)
        );
        let answer = self.get("asset_history", &path)?;
        let rows = array("asset_history", &answer)?;
        if rows.len() > 1 {
            return Err("asset_history: more than one asset for the one asked about".to_string());
        }
        let mut minting = Vec::new();
        for row in rows {
            // A row is about the asset asked for, or the answer is not about it.
            let same = |field: &str, wanted: &[u8]| {
                row[field]
                    .as_str()
                    .map(|text| text.eq_ignore_ascii_case(&hex(wanted)))
            };
            match (same("policy_id", policy), same("asset_name", name)) {
                (Some(true), Some(true)) => {}
                (Some(_), Some(_)) => {
                    return Err(
                        "asset_history: the answer is about another asset than the one asked for"
                            .to_string(),
                    );
                }
                _ => {
                    return Err(
                        "asset_history: a row without its policy_id or its asset_name".to_string(),
                    )
                }
            }
            let transactions = row["minting_txs"]
                .as_array()
                .ok_or("asset_history: no minting_txs in the answer")?;
            for each in transactions {
                let id = transaction_id("asset_history", &each["tx_hash"])?;
                let quantity = each["quantity"]
                    .as_str()
                    .and_then(|text| text.parse::<i64>().ok())
                    .ok_or("asset_history: a quantity that is not a number")?;
                minting.push((id, quantity));
            }
        }
        Ok(minting)
    }

    fn information(&self, policy: &[u8; 28], asked: &[[u8; 32]]) -> Result<Vec<Described>, String> {
        let answer = self.post(
            "tx_info",
            &json!({
                "_tx_hashes": asked.iter().map(|id| hex(id)).collect::<Vec<_>>(),
                "_inputs": false,
                "_metadata": false,
                "_assets": true,
                "_withdrawals": false,
                "_certs": false,
                "_scripts": false,
                "_bytecode": false
            }),
        )?;
        let mut found = Vec::new();
        for each in array("tx_info", &answer)? {
            let id = transaction_id("tx_info", &each["tx_hash"])?;
            if !asked.contains(&id) {
                return Err(
                    "tx_info: information on another transaction than the ones asked about"
                        .to_string(),
                );
            }
            let hash = each["block_hash"]
                .as_str()
                .ok_or("tx_info: no block_hash in the answer")?;
            let height = each["block_height"]
                .as_u64()
                .ok_or("tx_info: block_height is missing or is not a number")?;
            let slot = each["absolute_slot"]
                .as_u64()
                .ok_or("tx_info: absolute_slot is missing or is not a number")?;
            let minted = each["assets_minted"]
                .as_array()
                .ok_or("tx_info: assets_minted is missing for a transaction that minted")?;
            let mut under_the_policy = Vec::new();
            for asset in minted {
                let asset_policy = asset["policy_id"]
                    .as_str()
                    .ok_or("tx_info: a minted asset without policy_id")?;
                if !asset_policy.eq_ignore_ascii_case(&hex(policy)) {
                    continue;
                }
                let name = unhex(
                    asset["asset_name"]
                        .as_str()
                        .ok_or("tx_info: a minted asset without asset_name")?,
                )
                .map_err(|_| "tx_info: an asset_name that is not hexadecimal".to_string())?;
                let quantity = asset["quantity"]
                    .as_str()
                    .and_then(|text| text.parse::<i64>().ok())
                    .ok_or("tx_info: a minted quantity that is not a number")?;
                under_the_policy.push((name, quantity));
            }
            found.push(Described {
                block: Place {
                    hash: hash.to_string(),
                    height,
                    slot,
                },
                id,
                minted: under_the_policy,
            });
        }
        if let Some(missing) = asked
            .iter()
            .find(|id| !found.iter().any(|each| each.id == **id))
        {
            return Err(format!(
                "tx_info: no information on the transaction {} that asset_history names",
                hex(missing)
            ));
        }
        Ok(found)
    }

    fn tip(&self) -> Result<Place, String> {
        let answer = self.get("tip", "/tip")?;
        let tip = array("tip", &answer)?
            .first()
            .ok_or("tip: no tip in the answer")?;
        Ok(Place {
            hash: tip["hash"]
                .as_str()
                .ok_or("tip: no hash in the answer")?
                .to_string(),
            height: tip["block_height"]
                .as_u64()
                .ok_or("tip: block_height is missing or is not a number")?,
            slot: tip["abs_slot"]
                .as_u64()
                .ok_or("tip: abs_slot is missing or is not a number")?,
        })
    }

    fn observation(
        &self,
        policy: &[u8; 28],
        name: &[u8],
        transaction: Option<&[u8; 32]>,
    ) -> Result<Observation, String> {
        let mut minting: Vec<([u8; 32], i64)> = Vec::new();
        for (id, quantity) in self.history(policy, name)? {
            let wanted = transaction.is_none_or(|narrow| *narrow == id);
            if quantity > 0 && wanted && !minting.iter().any(|(each, _)| *each == id) {
                minting.push((id, quantity));
            }
        }
        if minting.is_empty() {
            return Ok(Observation {
                tip: None,
                transactions: Vec::new(),
            });
        }
        let asked: Vec<[u8; 32]> = minting.iter().map(|(id, _)| *id).collect();
        let information = self.information(policy, &asked)?;
        // Two answers that cannot both be true are an incomplete observation: the history says the
        // transaction minted the name in this quantity, and the transaction's own information does not.
        for (id, quantity) in &minting {
            let described = information.iter().find(|each| each.id == *id);
            if !described.is_some_and(|each| each.minted.contains(&(name.to_vec(), *quantity))) {
                return Err(format!(
                    "asset_history and tx_info disagree about the transaction {}: the history says it minted {quantity} of the name, the transaction does not",
                    hex(id)
                ));
            }
        }
        // The tip is only reported: what confirms a mint is the blocks that link to its block.
        let tip = self.tip()?;
        let mut transactions = Vec::new();
        let mut linked: Vec<(String, u64)> = Vec::new();
        for Described {
            block,
            id: tx_id,
            minted,
        } in information
        {
            if tip.height < block.height {
                return Err(format!(
                    "tip: the tip (block {}) is below the block {} that holds the transaction",
                    tip.height, block.height
                ));
            }
            let known = linked.iter().find(|(hash, _)| *hash == block.hash);
            let blocks_after = match known {
                Some((_, count)) => *count,
                None => {
                    let count = self.blocks_linked_after(&block)?;
                    linked.push((block.hash.clone(), count));
                    count
                }
            };
            transactions.push(Transaction {
                tx_id,
                block,
                blocks_after,
                minted,
            });
        }
        Ok(Observation {
            tip: Some(tip),
            transactions,
        })
    }

    /// One block as the service describes it, or nothing when it does not know it.
    fn block(&self, hash: &str) -> Result<Option<Linked>, String> {
        let answer = self.post("block_info", &json!({"_block_hashes": [hash]}))?;
        for each in array("block_info", &answer)? {
            let said = each["hash"]
                .as_str()
                .ok_or("block_info: no hash in the answer")?;
            let height = each["block_height"]
                .as_u64()
                .ok_or("block_info: block_height is missing or is not a number")?;
            if !said.eq_ignore_ascii_case(hash) {
                continue;
            }
            return Ok(Some(Linked {
                hash: said.to_ascii_lowercase(),
                height,
                parent: each["parent_hash"].as_str().map(str::to_ascii_lowercase),
                child: each["child_hash"].as_str().map(str::to_ascii_lowercase),
            }));
        }
        Ok(None)
    }

    /// How many of the blocks that follow `block` are linked to it, up to the blocks the confirmation
    /// rule asks for: each is the child the one before names, names the one before as its parent, and is
    /// one block higher. The block that holds the mint is read again after them: a block the service no
    /// longer knows, or knows at another height, left the chain while the answers were read, and the
    /// mint is not reported. A follower that is not known, not yet there or not linked ends the count
    /// there; the blocks after it are not looked at.
    fn blocks_linked_after(&self, block: &Place) -> Result<u64, String> {
        let left = || {
            format!(
                "block_info: the block {} that holds the transaction has left the chain: the answers straddle a roll-backward",
                block.hash
            )
        };
        let at = |linked: Option<Linked>| match linked {
            Some(each) if each.height == block.height => Ok(each),
            _ => Err(left()),
        };
        let mut current = at(self.block(&block.hash)?)?;
        let mut linked = 0;
        while linked < CONFIRMATION_BLOCKS {
            let Some(child) = current.child.clone() else {
                break;
            };
            let Some(next) = self.block(&child)? else {
                break;
            };
            if next.hash != child
                || next.parent.as_deref() != Some(&current.hash)
                || next.height != current.height + 1
            {
                break;
            }
            linked += 1;
            current = next;
        }
        at(self.block(&block.hash)?)?;
        Ok(linked)
    }

    fn output(
        &self,
        entry: &Value,
        asked: &[Reference],
    ) -> Result<Option<(Reference, Output)>, String> {
        let transaction = transaction_id("utxo_info", &entry["tx_hash"])?;
        let index = entry["tx_index"]
            .as_u64()
            .ok_or("utxo_info: tx_index is missing or is not a number")?;
        let reference = Reference { transaction, index };
        if !asked.contains(&reference) {
            return Err(format!(
                "utxo_info: the output {reference} was not asked for"
            ));
        }
        let spent = entry["is_spent"]
            .as_bool()
            .ok_or("utxo_info: is_spent is missing or is not a flag")?;
        if spent {
            return Ok(None);
        }
        let address = entry["address"]
            .as_str()
            .ok_or("utxo_info: no address in the answer")?;
        let address = Address::from_str(address)
            .map_err(|error| {
                format!("utxo_info: the address of {reference} is not an address: {error}")
            })?
            .to_vec();
        let lovelace = entry["value"]
            .as_str()
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or("utxo_info: value is missing or is not a number of lovelace")?;
        let has_assets = match &entry["asset_list"] {
            Value::Null => false,
            Value::Array(assets) => !assets.is_empty(),
            _ => return Err("utxo_info: asset_list is not a list".to_string()),
        };
        let script = match &entry["reference_script"] {
            Value::Null => None,
            script => Some(held_script(script)?),
        };
        Ok(Some((
            reference,
            Output {
                address,
                lovelace,
                has_assets,
                script,
            },
        )))
    }
}

fn held_script(script: &Value) -> Result<HeldScript, String> {
    let kind = script["type"]
        .as_str()
        .ok_or("utxo_info: the reference_script has no type")?;
    let bytes = unhex(
        script["bytes"]
            .as_str()
            .ok_or("utxo_info: the reference_script has no bytes")?,
    )
    .map_err(|_| "utxo_info: the bytes of the reference_script are not hexadecimal".to_string())?;
    let language = match kind {
        "plutusV1" => "PlutusScriptV1",
        "plutusV2" => "PlutusScriptV2",
        "plutusV3" => "PlutusScriptV3",
        other => other,
    };
    if language == "PlutusScriptV3" {
        let said = script["hash"]
            .as_str()
            .ok_or("utxo_info: the reference_script has no hash")?;
        let computed = hex(&Script(bytes.clone()).hash());
        if !said.eq_ignore_ascii_case(&computed) {
            return Err(format!(
                "utxo_info: the reference_script hash {said} is not the hash {computed} of its bytes"
            ));
        }
    }
    Ok(HeldScript {
        language: language.to_string(),
        bytes,
    })
}

fn parse(endpoint: &str, text: &str) -> Result<Value, String> {
    serde_json::from_str(text)
        .map_err(|error| format!("{endpoint}: the answer is not whole JSON: {error}"))
}

/// The most rows the service answers in one page. An answer that holds that many may have been cut
/// there, and what was cut is not known.
const PAGE_LIMIT: usize = 1000;

fn array<'a>(endpoint: &str, answer: &'a Value) -> Result<&'a Vec<Value>, String> {
    let rows = answer
        .as_array()
        .ok_or_else(|| format!("{endpoint}: the answer is not an array"))?;
    if rows.len() >= PAGE_LIMIT {
        return Err(format!(
            "{endpoint}: {} rows reach the page limit of the service, the answer may be a partial page",
            rows.len()
        ));
    }
    Ok(rows)
}

fn transaction_id(endpoint: &str, value: &Value) -> Result<[u8; 32], String> {
    value
        .as_str()
        .and_then(|text| unhex(text).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("{endpoint}: tx_hash is missing or is not 32 bytes of hexadecimal"))
}

impl<H: Http> Source for Koios<H> {
    fn outputs(&self, references: &[Reference]) -> Result<Utxos, String> {
        self.require_network()?;
        let answer = self.post(
            "utxo_info",
            &json!({
                "_utxo_refs": references.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "_extended": true
            }),
        )?;
        let mut outputs = Vec::new();
        for entry in array("utxo_info", &answer)? {
            outputs.extend(self.output(entry, references)?);
        }
        Ok(Utxos::new(outputs))
    }

    fn parameters(&self) -> Result<Parameters, String> {
        self.require_network()?;
        let text = self
            .http
            .get("/cli_protocol_params")
            .map_err(|error| format!("cli_protocol_params: {}", error.0))?;
        read_parameters(&text, self.network)
            .map_err(|error| format!("cli_protocol_params: {error}"))
    }
}

impl<H: Http> Koios<H> {
    /// The bytes of a transaction as the service serves them, or none when the service has no such
    /// transaction. The answer is read whole by the rule of every answer, and holds exactly one row,
    /// the asked transaction's.
    pub fn transaction_bytes(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.require_network()?;
        let answer = self.post("tx_cbor", &json!({"_tx_hashes": [hex(id)]}))?;
        match array("tx_cbor", &answer)?.as_slice() {
            [] => Ok(None),
            [row] => {
                if transaction_id("tx_cbor", &row["tx_hash"])? != *id {
                    return Err(
                        "tx_cbor: the answer is about another transaction than the one asked for"
                            .to_string(),
                    );
                }
                unhex(
                    row["cbor"]
                        .as_str()
                        .ok_or("tx_cbor: no cbor in the answer")?,
                )
                .map(Some)
                .map_err(|_| "tx_cbor: the cbor is not hexadecimal".to_string())
            }
            _ => Err("tx_cbor: more than one row for the one transaction asked about".to_string()),
        }
    }

    /// For the commands: the network is the stated one, or the reason it is not.
    fn require_network(&self) -> Result<(), String> {
        match self.check_network() {
            Checked::Fine => Ok(()),
            Checked::Unavailable(reason) | Checked::WrongNetwork(reason) => Err(reason),
        }
    }
}

impl<H: Http> HistorySource for Koios<H> {
    fn describe(&self) -> String {
        format!("Koios at {}", self.name)
    }

    fn observe(
        &self,
        policy: &[u8; 28],
        name: &[u8],
        transaction: Option<&[u8; 32]>,
    ) -> Result<Observation, SourceError> {
        match self.check_network() {
            Checked::Fine => {}
            Checked::Unavailable(reason) => return Err(SourceError::Unavailable(reason)),
            Checked::WrongNetwork(reason) => return Err(SourceError::WrongNetwork(reason)),
        }
        self.observation(policy, name, transaction)
            .map_err(SourceError::Unavailable)
    }
}

/// A block with the hashes of its parent and its child, as the service describes it.
struct Linked {
    hash: String,
    height: u64,
    parent: Option<String>,
    child: Option<String>,
}
