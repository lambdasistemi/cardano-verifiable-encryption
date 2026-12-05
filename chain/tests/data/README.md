# Documents recorded from a local network

The three JSON files are what `cardano-cli` 10.15.1.0 wrote when it queried a one-node local network
run by `cardano-node` 10.7.0, started by `just check-mint-tools` on 2026-12-05 from the genesis in
`nix/local-network/genesis`:

| File | Command |
|---|---|
| `local-network-protocol-parameters.json` | `cardano-cli query protocol-parameters --testnet-magic 42 --socket-path SOCKET` |
| `local-network-funds.json` | `cardano-cli query utxo --address ADDRESS --output-json --testnet-magic 42 --socket-path SOCKET`, for the address the genesis funds |
| `local-network-published-output.json` | `cardano-cli query utxo --tx-in TRANSACTION-ID#0 --output-json --testnet-magic 42 --socket-path SOCKET`, for the output of a publication that holds the applied policy as its reference script |

The files are the only test data of the readers of these documents. They are read by
`recorded_documents.rs` and by nothing else.
