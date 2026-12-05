# Runs a compiled script, parameterized by a key, on each case of a directory, and compares what
# it does with what the case expects.
#
#   evaluate-cases <compiled-script> <directory>
#
# The script is the hex of the compiled code, as the blueprint holds it. The directory holds
# `key.arg`, the parameter, `cases.txt`, one line `<name> <expectation>` for each case, and
# `<name>.arg`, the script context of each case. An accepted case ends without error. A refused
# case ends with an error and its trace names the reason the case expects; a refusal for another
# reason is a failure.
#
# The list of cases is not trusted. The cases that must be there, and what each must do, are
# written below from the six public inputs; the run fails unless the list is exactly those cases
# with those expectations, and unless as many cases were run as are required.

script=$1
directory=$2

inputs="key-x key-y ephemeral-x ephemeral-y body-digest plaintext-hash"

# What a case must do, from its name; nothing for a name that is not required.
required_expectation() {
  case $1 in
    honest-proof) echo accept ;;
    changed-* | modulus-minus-one-in-*) echo refuse-equation ;;
    modulus-added-to-* | modulus-in-* | short-word-for-* | long-word-for-*) echo refuse-not-canonical ;;
    five-inputs | seven-inputs) echo refuse-count ;;
  esac
}

required="honest-proof five-inputs seven-inputs"
for input in $inputs; do
  required="$required changed-$input modulus-added-to-$input modulus-in-$input"
  required="$required modulus-minus-one-in-$input short-word-for-$input long-word-for-$input"
done
required_count=$(echo "$required" | wc -w)

failures=0

# The list holds each required case once, with the expectation required of it, and nothing else.
listed=$(wc -l < "$directory/cases.txt")
if [ "$listed" -ne "$required_count" ]; then
  echo "the list of cases has $listed cases where $required_count are required" >&2
  failures=$((failures + 1))
fi
for name in $required; do
  want=$(required_expectation "$name")
  if [ "$(grep -c "^$name " "$directory/cases.txt")" -ne 1 ]; then
    echo "the required case $name is not listed exactly once" >&2
    failures=$((failures + 1))
  elif ! grep -qx "$name $want" "$directory/cases.txt"; then
    echo "the case $name does not expect $want" >&2
    failures=$((failures + 1))
  fi
done
if [ "$failures" -ne 0 ]; then
  echo "the list of cases is not the required list" >&2
  exit 1
fi

key=$(cat "$directory/key.arg")
count=0

while read -r name expectation; do
  count=$((count + 1))
  context=$(cat "$directory/$name.arg")
  status=0
  output=$(aiken uplc eval --cbor "$script" "$key" "$context" 2>&1) || status=$?
  cost=$(printf "%s\n" "$output" | tr "\n" " " | sed -n -e "s/.*\"cpu\": \([0-9]*\).*\"mem\": \([0-9]*\).*/cpu=\1 memory=\2/p" -e "s/.*cpu: \([0-9]*\).*memory: \([0-9]*\).*/cpu=\1 memory=\2/p")
  case $expectation in
    accept) reason="" ;;
    refuse-equation) reason="the pairing equation does not hold" ;;
    refuse-not-canonical) reason="not a canonical field element" ;;
    refuse-count) reason="there are not six public inputs" ;;
    *)
      echo "unknown expectation $expectation for $name" >&2
      exit 2
      ;;
  esac
  if [ "$expectation" = accept ]; then
    if [ "$status" -eq 0 ]; then
      printf 'accepted  %-34s %s\n' "$name" "$cost"
    else
      printf 'FAILED    %-34s refused, expected accepted\n' "$name"
      printf '%s\n' "$output" | sed 's/^/          /'
      failures=$((failures + 1))
    fi
  else
    if [ "$status" -ne 0 ] && printf '%s' "$output" | grep -qF "$reason"; then
      printf 'refused   %-34s %s (%s)\n' "$name" "$cost" "$reason"
    elif [ "$status" -ne 0 ]; then
      printf 'FAILED    %-34s refused, but not because %s\n' "$name" "$reason"
      printf '%s\n' "$output" | sed 's/^/          /'
      failures=$((failures + 1))
    else
      printf 'FAILED    %-34s accepted, expected refused\n' "$name"
      failures=$((failures + 1))
    fi
  fi
done < "$directory/cases.txt"

if [ "$count" -ne "$required_count" ]; then
  echo "$count cases were run where $required_count are required" >&2
  exit 1
fi
if [ "$failures" -ne 0 ]; then
  echo "$failures of $count cases did not end as expected" >&2
  exit 1
fi
echo "all $count cases ended as expected"
