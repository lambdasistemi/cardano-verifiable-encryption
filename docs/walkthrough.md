# Mint and verify on preprod

You have a Linux machine and no copy of this repository. You download one tagged release, check
its checksum, and follow this page. By the end you have encrypted a small public file to a key
holder, minted the attestation on the Cardano preprod test network, seen the verifier report the
mint confirmed, and decrypted the file. The recovered bytes equal the original.

A second reader holds only the key holder's public key, the ciphertext file and the plaintext hash.
That reader finds the same mint. With one byte of the ciphertext body changed, the same reader finds
no matching attestation.

Every command that proves or loads the keys prints this notice, and so does this page:

    development keys, test networks only, whoever ran the setup could forge attestations

The release carries a proving key and a verification key from a setup run on one machine. Use them
on test networks only. Nothing here touches mainnet.

This page is one source. The site shows it, the release archive carries it as `WALKTHROUGH.md`, and
the runner of the project executes its commands as written, in a clean environment, to produce
[the recorded run](project/roadmap.md#the-run-on-preprod).

```mermaid
flowchart LR
  download["Download and check the release"] --> keys["Payment key and key holder's key"]
  keys --> sender["Sender hashes, encrypts and proves"]
  sender --> publish["Publish the policy once, or reuse its output"]
  publish --> mint["Mint the attestation"]
  mint --> confirm["Verifier reports the mint confirmed"]
  confirm --> changed["Changed ciphertext finds no mint"]
  confirm --> open["Key holder decrypts"]
```

## What you need

### Programs beyond the archive

The archive carries its own program and its own `cardano-cli`. Every other program this page uses is
listed here, and the page uses no other. Run the commands in `bash`, in one session, from one
empty directory.

- `bash`
- `cat`
- `cmp`
- `curl`
- `grep`
- `gzip`
- `head`
- `jq`
- `sed`
- `seq`
- `sha256sum`
- `sleep`
- `tail`
- `tar`
- `tee`
- `xxd`

### Test funds

The network is preprod, which has no value. The first run needs one output of at least 12 test ada
that holds no tokens. The measured costs that add up to it, from the cost report in the archive
(`example/cost-report/cost-report.txt`), are the deposit of the reference script, 8.95 ada; the
publication fee, about 0.25 ada; the mint fee, about 0.43 ada; and the token output, which the
mint pays for itself. The collateral, 5 ada in the report, is returned when the script succeeds.
Once the policy is published, a later run needs only 4 ada.

Request test ada for the address that the payment key block prints, from the preprod faucet of the Cardano
testnets (`https://docs.cardano.org/cardano-testnets/tools/faucet`). The faucet asks for
no key and no personal data. Wait until the output shows in a block before you go on.

### Files to keep

The key holder's key pair (`key-holder-secret-key`, `key-holder-public-key`) and the output that
holds the published policy (`reference-output`) belong to later runs. Keep them where the first run
wrote them, and a later run publishes nothing: the commands below check that output and reuse it.

## The steps

Every block continues the one before it. The first block stops the session at the first command
that fails; if you would rather keep your terminal, put the blocks in a file and run it with
`bash`.

Set `tag` to the release you follow, for example `tag=v0.1.0-pre.7`, before the first block.

```sh
# Stop at the first command that fails, and name the release.
set -euo pipefail
tag=${tag:?set tag to the release tag first, for example tag=v0.1.0-pre.7}
```

### Download and check the release

```sh
# Downloads the release.
base=https://github.com/lambdasistemi/cardano-verifiable-encryption/releases/download/$tag
curl --fail --silent --show-error --location --remote-name "$base/verifiable-encryption-x86_64-linux.tar.gz"
curl --fail --silent --show-error --location --remote-name "$base/verifiable-encryption-x86_64-linux.tar.gz.sha256"
```

Unpack only after the check prints `OK`. The two functions after it call the program and the
`cardano-cli` of the archive from wherever you are.

```sh
# Check the download, unpack it and name the archive's two programs.
sha256sum -c verifiable-encryption-x86_64-linux.tar.gz.sha256
tar -xzf verifiable-encryption-x86_64-linux.tar.gz
set -- verifiable-encryption-*-x86_64-linux
archive=$PWD/$1
verifiable-encryption() { "$archive/verifiable-encryption" "$@"; }
cardano-cli() { "$archive/tools/cardano-cli" "$@"; }
```

### Keys

The payment key pays for the transactions and signs them. Set `payment_key` to the path of a payment
signing key you already have, or leave it unset and one is made here. The block prints the address
of the key, which is the address to fund.

```sh
# Make or keep a payment key, and name its address.
payment_key=${payment_key:-payment.skey}
[ -e "$payment_key" ] || cardano-cli address key-gen --verification-key-file payment.vkey --signing-key-file "$payment_key"
cardano-cli key verification-key --signing-key-file "$payment_key" --verification-key-file payment.vkey
address=$(cardano-cli address build --payment-verification-key-file payment.vkey --testnet-magic 1)
echo "$address"
```

The key holder makes a key pair once and keeps the secret key to itself. The policy id follows from
the public key alone, so anyone holding that key names the same policy.

```sh
# The key holder makes a key pair once, and the policy of its public key is named.
[ -e key-holder-secret-key ] || verifiable-encryption keygen key-holder-secret-key key-holder-public-key
verifiable-encryption policy-id key-holder-public-key applied-policy | sed -n 's/^policy id: //p' > policy-id
cat policy-id
```

### Encrypt and prove

The sender hashes the file under a fresh salt before proving, so the plaintext hash is fixed before
anything is encrypted. The ciphertext file itself goes to the verifier and to the key holder.

```sh
# The sender prepares the plaintext hash, then encrypts and proves.
printf 'a small public file, made for this walkthrough\n' > message
verifiable-encryption prepare-hash message salt-record plaintext-hash
verifiable-encryption encrypt-prove key-holder-public-key message salt-record plaintext-hash ciphertext proof public-inputs
verifiable-encryption verify-proof proof public-inputs
```

The negative case is made now. It changes the first byte of the body, the most significant byte of
the first field word: to `00` when it is anything else, to `01` when it is `00` already. A word
below the modulus stays below it whatever its other bytes are, because the new top byte is the
smallest that differs, so the verifier asks the network about a different name instead of refusing
the file.

```sh
# Make the changed ciphertext of the negative case.
original=$(head -c 65 ciphertext | tail -c 1 | xxd -p)
if [ "$original" = 00 ]; then changed=01; else changed=00; fi
{ head -c 64 ciphertext; printf '%s' "$changed" | xxd -r -p; tail -c +66 ciphertext; } > changed-ciphertext
cmp ciphertext changed-ciphertext || true
```

### Publish the policy once, or reuse its output

The next block names the public service that answers for preprod, two helpers that submit a signed
transaction and wait for an output, one that says whether the output kept from an earlier run holds this key holder's policy, and the
verifier's call.

```sh
# Name the service and the helpers for the steps that need the network.
koios=${koios:-https://preprod.koios.rest/api/v1}
submit() {
  jq -r .cborHex "$1" | xxd -r -p > "$1.cbor"
  curl --fail-with-body --silent --show-error -X POST -H 'content-type: application/cbor' --data-binary @"$1.cbor" "$koios/submittx"
  echo
}
wait_for_output() {
  for attempt in $(seq 1 "${wait_attempts:-90}"); do
    if curl --fail --silent --show-error -X POST -H 'content-type: application/json' \
         -d "{\"_utxo_refs\":[\"$1\"]}" "$koios/utxo_info" | jq -e '.[0] | select(.is_spent == false)' > /dev/null; then
      return 0
    fi
    sleep "${wait_seconds:-10}"
  done
  echo "the output $1 did not appear" >&2
  return 1
}
reference_state() {
  local answer
  answer=$(curl --fail --silent --show-error -X POST -H 'content-type: application/json' \
    -d "{\"_utxo_refs\":[\"$1\"],\"_extended\":true}" "$koios/utxo_info" 2> /dev/null) || { echo unknown; return 0; }
  printf '%s' "$answer" | jq -r --arg policy "$(cat policy-id)" '
    if type != "array" then "unknown"
    elif length == 0 then "absent"
    elif .[0].is_spent == false and .[0].reference_script.hash == $policy then "holds"
    else "unknown" end' 2> /dev/null || echo unknown
}
verify() {
  verifiable-encryption verify --network preprod --recipient-key key-holder-public-key \
    --ciphertext "$1" --plaintext-hash plaintext-hash --koios-url "$koios"
}
```

Choose the output that pays. A later run, which publishes nothing, needs a smaller one.

```sh
# Needs the network. Choose the output that pays, from the address of the payment key.
if [ -e reference-output ]; then needed=4000000; else needed=12000000; fi
funding=$(curl --fail --silent --show-error -X POST -H 'content-type: application/json' \
  -d "{\"_addresses\":[\"$address\"]}" "$koios/address_info" \
  | jq -r --argjson needed "$needed" '[.[0].utxo_set[]? | select((.asset_list | length) == 0 and (.value | tonumber) >= $needed)] | first | if . == null then "" else "\(.tx_hash)#\(.tx_index)" end')
[ -n "$funding" ] || { echo "no output of $address holds $needed lovelace and no tokens: fund the address first" >&2; false; }
echo "funding output: $funding"
```

`publish-policy` writes the signed transaction and prints its identifier, `submit` sends it to the
network, and the output that holds the policy is index 0 of the transaction. The file
`reference-output` is written with that output before the submission is sent, so a run that stops
at any point after it, even one that never saw the network's answer, leaves it.

When `reference-output` exists, a run never publishes. It asks the network about that output and
acts on one of three answers. The output is there, unspent, and holds this key holder's policy:
nothing is published and the run goes on. The network answers that the output does not exist: the
publication may still be waiting for a block, which the network cannot tell from a publication that
never arrived, so the run stops and says to run again later; if you know that the network never
accepted the publication, delete `reference-output` yourself and run again. Any other answer, such
as an error, a partial answer or an output without the policy: the run stops and publishes nothing.
`mint` then checks once more that the output holds this key holder's policy and refuses otherwise.

```sh
# Needs the network. Publish the policy once, or reuse the output that holds it.
publication=""
if [ ! -e reference-output ]; then
  verifiable-encryption publish-policy --network preprod --recipient-key key-holder-public-key \
    --koios-url "$koios" --funding "$funding" --signing-key "$payment_key" publication-transaction | tee publish-output
  grep -q "^policy id: $(cat policy-id)\$" publish-output
  publication=$(sed -n 's/^transaction id: //p' publish-output)
  echo "$publication#0" > reference-output
  submit publication-transaction
else
  case $(reference_state "$(cat reference-output)") in
    holds) echo "the output in reference-output holds the policy: nothing is published" ;;
    absent)
      echo "the output in reference-output is not on the chain, and its publication may still be waiting for a block: run again later, and delete reference-output first only if the network never accepted that publication" >&2
      false ;;
    *)
      echo "the network gave no complete answer about the output in reference-output: nothing was published, run again later" >&2
      false ;;
  esac
fi
reference=$(cat reference-output)
wait_for_output "$reference"
if [ -n "$publication" ]; then
  wait_for_output "$publication#1"
  funding=$publication#1
fi
echo "reference output: $reference"
```

### Mint the attestation

```sh
# Needs the network. Mint the attestation under the published policy, and wait for it to appear.
verifiable-encryption mint --network preprod --recipient-key key-holder-public-key \
  --public-inputs public-inputs --proof proof --reference-output "$reference" \
  --koios-url "$koios" --funding "$funding" --signing-key "$payment_key" mint-transaction | tee mint-output
minted=$(sed -n 's/^transaction id: //p' mint-output)
submit mint-transaction
wait_for_output "$minted#0"
```

### Verify

The verifier needs the key holder's public key, the ciphertext file and the plaintext hash, nothing
else. It reports a mint confirmed when at least three blocks follow the block that holds it, and it
checks that those blocks link to each other. Until then it says `pending` or `not found`, so the
block waits and asks again.

```sh
# Needs the network. Ask until the verifier reports the mint confirmed.
status=1
for attempt in $(seq 1 "${wait_attempts:-90}"); do
  status=0
  verify ciphertext > verify-output 2>&1 || status=$?
  if [ "$status" -eq 0 ]; then break; fi
  sleep "${wait_seconds:-10}"
done
echo "$status" > verify-status
cat verify-output
[ "$status" -eq 0 ]
```

With one byte of the body changed, the same lookup finds no mint and ends with status 3.

```sh
# Needs the network. Look for the mint of the changed ciphertext.
status=0
verify changed-ciphertext > changed-verify-output 2>&1 || status=$?
echo "$status" > changed-verify-status
cat changed-verify-output
[ "$status" -eq 3 ]
```

### Decrypt

```sh
# The key holder opens the ciphertext, and the recovered file is compared with the original.
verifiable-encryption decrypt key-holder-secret-key ciphertext plaintext-hash recovered
cmp message recovered
echo "the recovered file equals the original"
```

## What this proves, and what it does not

A confirmed mint under the policy of the key holder's public key, with the name that the verifier
computes from the ciphertext body and the plaintext hash, is the evidence that the project's Lean
specification defines. The proof system's soundness depends on a trustworthy setup, and the
development keys of this release are not one: whoever ran the setup could forge attestations. The
result also rests on the public service telling the truth about preprod, and says nothing about
mainnet or about preprod after a reset. [Premises and limits](project/premises.md) lists each
premise.
