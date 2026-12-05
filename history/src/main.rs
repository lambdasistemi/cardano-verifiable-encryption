//! `history-index`: follows a Cardano node from genesis and answers queries about its chain.
//!
//! ```text
//! history-index --node-socket PATH --network-magic N --listen PATH
//! ```

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use verifiable_encryption_history::follow::{follow, Shared};
use verifiable_encryption_history::serve::serve;

struct Arguments {
    node_socket: PathBuf,
    network_magic: u64,
    listen: PathBuf,
}

fn arguments() -> Result<Arguments, String> {
    let mut node_socket = None;
    let mut network_magic = None;
    let mut listen = None;
    let mut given = std::env::args().skip(1);
    while let Some(flag) = given.next() {
        let value = given.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--node-socket" => node_socket = Some(PathBuf::from(value)),
            "--network-magic" => {
                network_magic = Some(
                    value
                        .parse()
                        .map_err(|_| "the network magic is not a number")?,
                )
            }
            "--listen" => listen = Some(PathBuf::from(value)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Arguments {
        node_socket: node_socket.ok_or("--node-socket is required")?,
        network_magic: network_magic.ok_or("--network-magic is required")?,
        listen: listen.ok_or("--listen is required")?,
    })
}

#[tokio::main]
async fn main() {
    let arguments = match arguments() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("history-index: {error}");
            std::process::exit(2);
        }
    };
    let shared = Arc::new(Mutex::new(Shared {
        network_magic: arguments.network_magic,
        ..Shared::default()
    }));
    tokio::spawn(follow(
        arguments.node_socket,
        arguments.network_magic,
        Arc::clone(&shared),
    ));
    if let Err(error) = serve(&arguments.listen, shared).await {
        eprintln!(
            "history-index: cannot answer queries on {}: {error}",
            arguments.listen.display()
        );
        std::process::exit(1);
    }
}
