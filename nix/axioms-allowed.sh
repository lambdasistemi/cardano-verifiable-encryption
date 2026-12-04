#!/usr/bin/env bash
# Read what `#print axioms` printed and allow only Lean's standard axioms.
#
#   axioms-allowed.sh AXIOMS_LOG AXIOMS_LEAN
#   axioms-allowed.sh --self-test
#
# AXIOMS_LOG is the output of `lake env lean Axioms.lean`; AXIOMS_LEAN is the
# file whose `#print axioms` lines produced it.
#
# Lean wraps a long message wherever the message has a space, so the output is
# first put on one line with single spaces. Every message must then be read:
# the lists that were read and the messages without axioms must add up to the
# number of `#print axioms` lines, and no "depends on axioms" may be left
# unread. Anything else fails.
#
# The self-test feeds the same reading a planted axiom in every wrapping shape
# and requires each to be refused.
set -euo pipefail

allowed() {
  local log=$1 list=$2
  local flat lists read_lists mentions without expected outside
  flat=$(tr '\n\t\r' '   ' < "$log" | tr -s ' ')
  lists=$(grep -o -E "depends on axioms: \[[^]]*\]" <<< "$flat" || true)
  read_lists=$(grep -c . <<< "$lists" || true)
  mentions=$(grep -o "depends on axioms" <<< "$flat" | grep -c . || true)
  without=$(grep -o "does not depend on any axioms" <<< "$flat" | grep -c . || true)
  expected=$(grep -c "^#print axioms" "$list" || true)

  if [ "$mentions" -ne "$read_lists" ]; then
    echo "read $read_lists axiom lists, but $mentions messages name axioms" >&2
    return 1
  fi
  if [ $((read_lists + without)) -ne "$expected" ]; then
    echo "read $((read_lists + without)) axiom messages, expected $expected" >&2
    return 1
  fi

  outside=$(sed -e 's/^[^[]*\[//' -e 's/\]$//' <<< "$lists" | tr ',' '\n' | tr -d ' ' \
    | grep -v -x -E 'propext|Quot\.sound|Classical\.choice' | grep . || true)
  if [ -n "$outside" ]; then
    echo "$outside" >&2
    echo "a theorem depends on an axiom outside the allowed list" >&2
    return 1
  fi
  echo "$expected theorems, standard axioms only"
}

self_test() {
  local dir
  dir=$(mktemp -d)
  # Each case: the verdict wanted, the number of `#print axioms` lines, the output.
  local -a cases=(
    "pass|1|'T.a' depends on axioms: [propext, Classical.choice, Quot.sound]"
    "pass|1|'T.a' depends on axioms: [propext,\n Classical.choice,\n Quot.sound]"
    "pass|1|'T.a' depends on axioms:\n  [propext, Quot.sound]"
    "pass|2|'T.a' does not depend on any axioms\n'T.b' depends on axioms: [propext]"
    "pass|1|'T.a' does not depend on\n  any axioms"
    "fail|1|'T.a' depends on axioms: [planted, propext]"
    "fail|1|'T.a' depends on axioms: [planted,\n propext,\n Classical.choice]"
    "fail|1|'T.a' depends on axioms: [propext,\n zz_planted]"
    "fail|1|'T.a' depends on axioms:\n  [propext, T.planted]"
    "fail|1|'T.a' depends on\n axioms: [T.planted]"
    "fail|1|'T.a' depends on axioms: [\n    T.planted,\n    propext]"
    "fail|1|'T.a' depends on axioms: [propext,\n\tT.planted]"
    "fail|1|'T.a' depends on axioms: [propext,\r\n T.planted]\r"
    "fail|1|'T.a' depends on axioms: [Quot_sound]"
    "fail|1|'T.a' depends on axioms: [ClassicalXchoice]"
    "fail|1|'T.a' depends on axioms: [sorryAx]"
    "fail|2|'T.a' depends on axioms: [propext]"
    "fail|1|'T.a' depends on axioms: propext, T.planted"
    "fail|2|'T.a' depends on axioms: [propext, T.planted\n'T.b' does not depend on any axioms"
    "fail|1|'T.a' depends on axioms: [propext]\n'T.b' depends on axioms: [propext]"
    "fail|2|'T.a' depends on axioms: T.planted\n'T.b' does not depend on any axioms\n'T.c' does not depend on any axioms"
  )
  local entry want count text n=0 verdict
  for entry in "${cases[@]}"; do
    n=$((n + 1))
    want=${entry%%|*}
    entry=${entry#*|}
    count=${entry%%|*}
    text=${entry#*|}
    printf '%b\n' "$text" > "$dir/log"
    : > "$dir/list"
    for _ in $(seq "$count"); do echo "#print axioms x" >> "$dir/list"; done
    if allowed "$dir/log" "$dir/list" > /dev/null 2>&1; then verdict=pass; else verdict=fail; fi
    if [ "$verdict" != "$want" ]; then
      echo "self-test case $n: wanted $want, got $verdict" >&2
      printf '%b\n' "$text" >&2
      rm -rf "$dir"
      return 1
    fi
  done
  rm -rf "$dir"
  echo "self-test: $n cases, every planted axiom refused"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
else
  allowed "$1" "$2"
fi
