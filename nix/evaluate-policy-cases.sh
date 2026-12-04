# Compares what the policy did in each complete transaction with what each case must do.
#
#   evaluate-policy-cases <results> <protocol-parameters> <unit-tests>
#
# The results are what `policy-evaluation` printed: a line for each case with its outcome, the
# steps and memory the policy spent and, for a refusal, what the policy said. The protocol
# parameters are the committed file the evaluation read, and the unit tests are what `aiken check`
# printed.
#
# The list of results is not trusted. The cases that must be there, and what each must do, are
# written below from the six public inputs and the Lean declarations; the run fails unless the
# results are exactly those cases with those outcomes, each refused for its own reason, and unless
# the evaluation ran under the cost model of the committed file.

results=$1
parameters=$2
unit_tests=$3

# The words a case changes: the four the redeemer carries, and the two of the key.
redeemer_words="ephemeral-x ephemeral-y body-digest plaintext-hash"

# What a case must do, from its name; nothing for a name that is not required.
required_expectation() {
  case $1 in
    one_mint_is_reachable | mint-beside-an-unrelated-policy | mint_then_burn_is_reachable | burn-of-two-names | burn-beside-an-unrelated-mint) echo accept ;;
    other_key_is_refused | changed-* | wrong_hash_is_refused | modulus-minus-one-in-* | a-different-proof) echo refuse-equation ;;
    modulus-in-* | modulus-added-to-* | short-word-for-* | long-word-for-*) echo refuse-not-canonical ;;
    proof-point-*-does-not-decode) echo refuse-proof-point ;;
    wrong-name | two_tokens_are_refused | second-positive-name | mint-mixed-with-a-burn | attest-with-a-burn-of-its-name) echo refuse-entries ;;
    burn_with_a_mint_is_refused | burn-of-a-mint-only) echo refuse-burn ;;
    redeemer-with-a-key | unknown-redeemer) echo refuse-shape ;;
  esac
}

required="one_mint_is_reachable mint-beside-an-unrelated-policy mint_then_burn_is_reachable burn-of-two-names burn-beside-an-unrelated-mint"
required="$required other_key_is_refused changed-key-x changed-key-y wrong_hash_is_refused a-different-proof"
required="$required modulus-in-key-x modulus-in-key-y"
for input in $redeemer_words; do
  required="$required modulus-added-to-$input modulus-in-$input modulus-minus-one-in-$input short-word-for-$input long-word-for-$input"
  if [ "$input" != plaintext-hash ]; then
    required="$required changed-$input"
  fi
done
required="$required proof-point-a-does-not-decode proof-point-b-does-not-decode"
required="$required wrong-name two_tokens_are_refused second-positive-name mint-mixed-with-a-burn attest-with-a-burn-of-its-name"
required="$required burn_with_a_mint_is_refused burn-of-a-mint-only redeemer-with-a-key unknown-redeemer"
required_count=$(echo "$required" | wc -w)

failures=0

# The parameters the evaluation ran under are the committed file's.
epoch=$(jq -r '.epoch' "$parameters")
network=$(jq -r '.network' "$parameters")
values=$(jq -r '.parameters.cost_models.PlutusV3 | length' "$parameters")
maximum_steps=$(jq -r '.parameters.max_tx_ex_steps' "$parameters")
maximum_memory=$(jq -r '.parameters.max_tx_ex_mem' "$parameters")
header=$(grep -c "^parameters $network epoch $epoch: the cost model of Plutus V3 has $values values; a transaction may spend $maximum_steps steps and $maximum_memory memory\$" "$results" || true)
if [ "$header" -ne 1 ]; then
  echo "the evaluation did not run under the $network parameters of epoch $epoch" >&2
  failures=$((failures + 1))
fi
echo "protocol parameters: $network epoch $epoch, a cost model of $values values for Plutus V3"

# The list holds each required case once, with nothing else.
listed=$(grep -c "^case " "$results" || true)
if [ "$listed" -ne "$required_count" ]; then
  echo "the results hold $listed cases where $required_count are required" >&2
  failures=$((failures + 1))
fi
for name in $required; do
  if [ "$(grep -c "^case $name " "$results")" -ne 1 ]; then
    echo "the required case $name is not in the results exactly once" >&2
    failures=$((failures + 1))
  fi
done
if [ "$failures" -ne 0 ]; then
  echo "the results are not the required results" >&2
  exit 1
fi

count=0
while read -r _ name outcome steps memory reason; do
  count=$((count + 1))
  steps=${steps#steps=}
  memory=${memory#memory=}
  reason=${reason#reason=}
  cost="steps=$steps memory=$memory"
  expectation=$(required_expectation "$name")
  if [ -z "$expectation" ]; then
    echo "FAILED    $name is not a case that is required"
    failures=$((failures + 1))
    continue
  fi
  if [ "$steps" -gt "$maximum_steps" ] || [ "$memory" -gt "$maximum_memory" ]; then
    echo "FAILED    $name spends more than a transaction may ($cost)"
    failures=$((failures + 1))
  fi
  case $expectation in
    accept) wanted="" ;;
    refuse-equation) wanted="the pairing equation does not hold" ;;
    refuse-not-canonical) wanted="a public input is not a canonical field element" ;;
    refuse-proof-point) wanted="BLST_BAD_ENCODING" ;;
    refuse-entries) wanted="the entries are not exactly the computed name at quantity one" ;;
    refuse-burn) wanted="a burn has an entry that is not negative" ;;
    refuse-shape) wanted="the validator crashed / exited prematurely" ;;
    *)
      echo "unknown expectation $expectation for $name" >&2
      exit 2
      ;;
  esac
  if [ "$expectation" = accept ]; then
    if [ "$outcome" = accepted ]; then
      printf 'accepted  %-40s %s\n' "$name" "$cost"
    else
      printf 'FAILED    %-40s refused, expected accepted: %s\n' "$name" "$reason"
      failures=$((failures + 1))
    fi
  elif [ "$outcome" = accepted ]; then
    printf 'FAILED    %-40s accepted, expected refused\n' "$name"
    failures=$((failures + 1))
  elif [ "$expectation" = refuse-shape ]; then
    # A redeemer that is not one of the two shapes ends before the policy says anything: its
    # reason is that the script crashed and that none of the reasons of the policy came first.
    if [ "$reason" = "$wanted" ]; then
      printf 'refused   %-40s %s (a redeemer of no known shape)\n' "$name" "$cost"
    else
      printf 'FAILED    %-40s refused, but with %s\n' "$name" "$reason"
      failures=$((failures + 1))
    fi
  elif printf '%s' "$reason" | grep -qF "$wanted"; then
    printf 'refused   %-40s %s (%s)\n' "$name" "$cost" "$wanted"
  else
    printf 'FAILED    %-40s refused, but not because %s: %s\n' "$name" "$wanted" "$reason"
    failures=$((failures + 1))
  fi
done < <(grep "^case " "$results")

# The cost model of the file is the one the evaluation ran under.
control=$(grep -c "^control cost-models-are-used steps=[0-9]* steps-under-doubled-model=[0-9]*\$" "$results" || true)
if [ "$control" -ne 1 ]; then
  echo "the evaluation did not show that it runs under the cost model it was given" >&2
  failures=$((failures + 1))
fi
grep "^control " "$results"

# An empty burn cannot be put in a transaction: a policy runs only for a policy id in the mint
# field, and a policy id there has at least one entry. The refusal is a test of the policy itself.
if grep -q "PASS .*empty_burn_is_refused" "$unit_tests"; then
  echo "refused   empty_burn_is_refused (no transaction can carry it: tested on the policy itself)"
else
  echo "FAILED    empty_burn_is_refused is not among the passing tests of the policy"
  failures=$((failures + 1))
fi

if [ "$count" -ne "$required_count" ]; then
  echo "$count cases were checked where $required_count are required" >&2
  exit 1
fi
if [ "$failures" -ne 0 ]; then
  echo "$failures of $count cases did not end as expected" >&2
  exit 1
fi
echo "all $count cases ended as expected, and the empty burn is refused"
