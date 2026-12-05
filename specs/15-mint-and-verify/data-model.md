# Data

| Value | Fields | Rules |
|---|---|---|
| network | local test network, preprod, mainnet | signing with a key file is refused on mainnet |
| reference output | transaction id, index | exists on the stated network; its script's hash equals the policy id |
| mint summary | key, policy id, reference output, network, token name, quantity | printed before any transaction is written |
| lookup result | attested, pending, not found, unavailable | one per query; not found only after a search that completed |
| found mint | transaction id, inclusion block (hash, height, slot), blocks after it, tip, source, network | its mint under the policy is exactly the computed name, quantity one; inclusion block is an ancestor of the tip |
| confirmation rule | required blocks after the inclusion block: three | confirmed when the count is at least three, pending below |
| index state | blocks on the followed chain, mints per block | a roll-backward removes the blocks after the rollback point and their mints |
| pinned Koios example | request URL, date recorded, response body | committed as test data, read by the mapping test only |
