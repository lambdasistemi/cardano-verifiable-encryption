# The local network's genesis

A one-node Cardano network for the live test of the mint tools. The files are the pinned input
of the test; the start time is the one value written at each run.

- The files come from the genesis the Singular project runs its development network with. Two
  values differ: the slot lasts two seconds instead of a tenth of a second, and the security
  parameter is 300 instead of 10 (in the Shelley and in the Byron genesis, which must agree).
- Two seconds leave the test time to read the log of the node between one slot and the next. A
  security parameter of 300 lets the chain wait 1800 seconds for its next block before the node can
  no longer forge; with 10 the wait is 60 seconds.
- The block-producing keys are test keys. They are public and secure nothing.
- The Shelley genesis holds the word `PLACEHOLDER` where the start time goes, and the Byron genesis
  holds `"startTime": 0`. The test writes the time of the run into a copy of each.
- The funds the genesis holds, in the Shelley genesis file as `initialFunds`, belong to a public test
  key whose seed is the 32 bytes of the text `e2e-genesis-utxo-key-seed-000001`. The live test of the
  mint tools signs with it and asserts that its address is the one the genesis funds.
