# Responses recorded from the public preprod Koios

Each file holds one request to the public, keyless preprod Koios service and the answer it gave:
the request's url and method, its body when it is a POST, the day it was recorded, the status line
and the response text exactly as received. The mapping tests read them and nothing else reads them.

They were recorded once, on 2026-12-05, with 20 requests that carried no key and no personal data.
Thirteen of the answers are kept; the others did not answer a question the mapping asks (a request
that named an endpoint the service does not have, and requests that found where a real mint and a
real unspent output are) and were not kept.

| File | Request | What it holds |
|---|---|---|
| `genesis.json` | `GET /genesis` | the genesis of the network: its magic, which names the network |
| `tip.json` | `GET /tip` | the newest block |
| `protocol-parameters.json` | `GET /cli_protocol_params` | the protocol parameters, in the format `cardano-cli` writes |
| `mint-history.json` | `GET /asset_history` for a real token | one mint of quantity 1 and the burn that followed it |
| `mint-history-empty.json` | `GET /asset_history` for a token nobody minted | a complete answer with nothing in it |
| `mint-transaction.json` | `POST /tx_info` for the mint | its block, slot and what it minted |
| `outputs.json` | `POST /utxo_info` for four references | an unspent output with a Byron address, one with a Shelley address, a spent output, and one reference the service does not know |
| `outputs-recent.json` | `POST /utxo_info` for four recent references | unspent outputs with and without assets |
| `block-info.json` | `POST /block_info` for the block that holds the mint | the block read again after the tip, with its hash and height |
| `block-info-unknown.json` | `POST /block_info` for a block the service does not know | a complete empty answer: what a block that left the chain answers |
| `block-info-after-1.json`, `block-info-after-2.json`, `block-info-after-3.json` | `POST /block_info` for each of the three blocks that follow the block of the mint, each named as the child of the one before | blocks whose parent hashes and heights link to the block of the mint |

None of the recorded outputs holds a reference script. The mapping of that field is tested on an
output of `outputs-recent.json` with the field written as the service's published description of it
shows (`hash`, `size`, `type`, `bytes`), and that test says so.
