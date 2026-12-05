//! Where the outputs to spend and the protocol parameters come from: a source of the stated
//! network, asked by the command itself.
//!
//! A source answers for one network. The one implemented here is a node, reached through the pinned
//! `cardano-cli` with the magic of the stated network: a node of another magic refuses the
//! connection, so what it answers is the network's own state or nothing. A file that the caller made
//! carries no network and is not a source.

use crate::documents::{read_parameters, read_utxos, Reference, Utxos};
use crate::network::Network;
use std::path::PathBuf;
use std::process::Command;
use verifiable_encryption_onchain_evaluation::parameters::Parameters;

/// What a command needs to know of the chain of its network.
pub trait Source {
    /// The outputs of the references that are unspent on the source's network. A reference the
    /// network does not hold is not in the answer.
    fn outputs(&self, references: &[Reference]) -> Result<Utxos, String>;

    /// The protocol parameters in force on the source's network.
    fn parameters(&self) -> Result<Parameters, String>;
}

/// A node, asked with `cardano-cli query` over the node's socket.
pub struct CardanoCli {
    /// The `cardano-cli` program.
    pub program: PathBuf,
    /// The socket of the node.
    pub socket: PathBuf,
    /// The network the transaction is for: its magic is the one the connection names.
    pub network: Network,
}

impl CardanoCli {
    /// The words that name the network to `cardano-cli`.
    fn network_arguments(&self) -> Vec<String> {
        match self.network {
            Network::Mainnet => vec!["--mainnet".to_string()],
            other => vec!["--testnet-magic".to_string(), other.magic().to_string()],
        }
    }

    fn query(&self, subcommand: &str, extra: &[String]) -> Result<String, String> {
        let output = Command::new(&self.program)
            .args(["query", subcommand])
            .args(extra)
            .args(self.network_arguments())
            .arg("--socket-path")
            .arg(&self.socket)
            .arg("--output-json")
            .output()
            .map_err(|error| format!("cannot run {}: {error}", self.program.display()))?;
        if !output.status.success() {
            return Err(format!(
                "the node at {} did not answer {} for the network {}: {}",
                self.socket.display(),
                subcommand,
                self.network.name(),
                String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("no reason given")
            ));
        }
        String::from_utf8(output.stdout).map_err(|_| {
            format!(
                "{} {subcommand}: the answer is not text",
                self.program.display()
            )
        })
    }
}

impl Source for CardanoCli {
    fn outputs(&self, references: &[Reference]) -> Result<Utxos, String> {
        let mut selection = Vec::new();
        for reference in references {
            selection.push("--tx-in".to_string());
            selection.push(reference.to_string());
        }
        read_utxos(&self.query("utxo", &selection)?)
    }

    fn parameters(&self) -> Result<Parameters, String> {
        read_parameters(&self.query("protocol-parameters", &[])?, self.network)
    }
}
