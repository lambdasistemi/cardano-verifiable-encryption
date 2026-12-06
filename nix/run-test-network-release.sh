#!/usr/bin/env bash
# Tool, not a guarantee: runs the walkthrough of a published release on a test network, in an
# environment that holds only the programs the page lists, so that the page can be followed by a
# first-time user with no checkout. It spends the test ada of the key it is given and its result
# is a directory of files; the record of a run is written from that directory by run-record.py.
#
# usage: run-test-network-release.sh [--offline] [--local-archive DIRECTORY] [--work DIRECTORY]
#                                    [--state DIRECTORY] [--walkthrough FILE] [--until TITLE]
#                                    [--koios-url URL] [--env NAME=VALUE]... TAG SIGNING-KEY-FILE
#
#   TAG               the release whose archive the walkthrough downloads
#   SIGNING-KEY-FILE  a funded payment signing key of a test network, outside the work directory,
#                     the state directory and this repository; it is shown to the walkthrough
#                     read-only, never copied, and nothing prints it
#   --offline         skip every step that needs the network
#   --local-archive   take the archive and its checksum file from DIRECTORY instead of downloading
#   --work            the directory the walkthrough runs in (default: a new one under the state directory)
#   --state           where the key holder's keys and the published output are kept between runs
#   --walkthrough     the page to run (default: docs/walkthrough.md of this repository)
#   --koios-url       the service the walkthrough asks instead of the public preprod one
#   --until           stop after the step whose title starts with TITLE
#   --env             set a variable the walkthrough reads, such as wait_seconds=1 (repeatable)
set -euo pipefail

usage() {
  sed -n '/^# usage:/,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
  exit 2
}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
offline=0
local_archive=""
work=""
state=""
page="$here/../docs/walkthrough.md"
until_title=""
service=""
extra_environment=()
while [ $# -gt 0 ]; do
  case $1 in
    --offline) offline=1; shift ;;
    --local-archive) local_archive=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --state) state=$2; shift 2 ;;
    --walkthrough) page=$2; shift 2 ;;
    --koios-url) service=$2; shift 2 ;;
    --until) until_title=$2; shift 2 ;;
    --env) extra_environment+=(--setenv "${2%%=*}" "${2#*=}"); shift 2 ;;
    --*) usage ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || usage
tag=$1
key=$2
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-pre\.[0-9]+)?$ ]] || { echo "the tag is not a release tag: $tag" >&2; exit 2; }
[ -f "$key" ] || { echo "the signing key file does not exist" >&2; exit 2; }
# Nothing the run writes may be inside a checkout: the work directory and the state directory hold
# the key holder's secret and the salt record.
state=${state:-${XDG_STATE_HOME:-$HOME/.local/state}/cardano-verifiable-encryption-runs}
repository=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null || true)
# The fence is checked on the resolved path before a directory is made, so a refusal writes nothing.
inside_repository() {
  local resolved
  resolved=$(realpath -m "$1")
  [ -n "$repository" ] && case $resolved/ in "$(readlink -f "$repository")"/*) return 0 ;; esac
  return 1
}
for written in "$state" "$work"; do
  if [ -n "$written" ] && inside_repository "$written"; then
    echo "the work directory and the state directory must be outside the repository" >&2
    exit 2
  fi
done
mkdir -p "$state"
state=$(cd "$state" && pwd -P)
if [ -n "$work" ]; then mkdir -p "$work"; else work=$(mktemp -d "$state/run.XXXXXX"); fi
work=$(cd "$work" && pwd -P)

# The signing key stays outside the work directory, the state directory and the repository.
key=$(readlink -f "$key")
for forbidden in "$work" "$state" ${repository:+"$repository"}; do
  case $key in
    "$forbidden"/*)
      echo "the signing key must be outside the work directory, the state directory and the repository" >&2
      exit 2
      ;;
  esac
done
[ -z "$(ls -A "$work")" ] || { echo "the work directory is not empty" >&2; exit 2; }
if [ -n "$local_archive" ]; then local_archive=$(cd "$local_archive" && pwd); fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# The environment: the listed programs and nothing else on the path.
mkdir "$scratch/bin"
python3 "$here/walkthrough.py" extract "$page" "$scratch/steps"
for name in $(python3 "$here/walkthrough.py" programs "$page"); do
  found=$(command -v "$name") || { echo "the walkthrough lists $name and this machine has none" >&2; exit 2; }
  target=$(readlink -f "$found")
  if [ "$(basename "$target")" = "$name" ]; then
    ln -s "$target" "$scratch/bin/$name"
  else
    printf '#!%s\nexec -a %s %s "$@"\n' "$(command -v bash)" "$name" "$target" > "$scratch/bin/$name"
    chmod +x "$scratch/bin/$name"
  fi
done

# The steps run in one shell, in the order of the page, each recording how it ended.
cat > "$scratch/driver.sh" <<'DRIVER'
cd /work
current=""
title=""
record() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> /work/results.tsv; }
trap 'status=$?; if [ -n "$current" ]; then record "$current" "$title" "$status"; fi; exit "$status"' EXIT
while IFS=$'\t' read -r number kind title; do
  current=$number
  case $kind in
    network) if [ "$offline" = 1 ]; then current=""; continue; fi ;;
    download) if [ -n "$from_local" ]; then
        echo "== $title (the archive was placed by the runner)"
        record "$number" "$title" 0
        current=""
        continue
      fi ;;
  esac
  echo "== $title"
  . "/steps/$number.sh"
  record "$number" "$title" 0
  current=""
  case $title in "$until_title"*) if [ -n "$until_title" ]; then break; fi ;; esac
done < /steps/index.tsv
DRIVER

arguments=(--unshare-all --die-with-parent --clearenv
  --tmpfs / --ro-bind /nix/store /nix/store --proc /proc --dev /dev --tmpfs /tmp
  --ro-bind "$scratch/bin" /bin --ro-bind "$scratch/steps" /steps --ro-bind "$scratch/driver.sh" /driver.sh
  --bind "$work" /work --chdir /work
  --setenv PATH /bin --setenv HOME /work --setenv tag "$tag"
  --setenv offline "$offline" --setenv from_local "$local_archive" --setenv until_title "$until_title"
  "${extra_environment[@]}")
if [ -n "$service" ]; then arguments+=(--setenv koios "$service"); fi
arguments+=(--ro-bind "$key" /secrets/payment.skey --setenv payment_key /secrets/payment.skey)
if [ "$offline" = 0 ]; then
  authority=${SSL_CERT_FILE:-${NIX_SSL_CERT_FILE:-/etc/ssl/certs/ca-bundle.crt}}
  [ -e "$authority" ] || authority=/etc/ssl/certs/ca-certificates.crt
  arguments+=(--share-net)
  if [ -e "$authority" ]; then
    arguments+=(--ro-bind "$(readlink -f "$authority")" /etc/ssl/certs/ca-bundle.crt
      --setenv SSL_CERT_FILE /etc/ssl/certs/ca-bundle.crt)
  fi
  for file in /etc/resolv.conf /etc/hosts /etc/nsswitch.conf; do
    [ ! -e "$file" ] || arguments+=(--ro-bind "$(readlink -f "$file")" "$file")
  done
fi

# The keys and the output kept from an earlier run are put in front of the walkthrough, and what
# the run made of them is kept again, whatever happens.
for kept in key-holder-secret-key key-holder-public-key reference-output; do
  [ ! -e "$state/$kept" ] || cp -p "$state/$kept" "$work/$kept"
done
# A local archive is put where the download would have put it, before the walkthrough starts.
if [ -n "$local_archive" ]; then
  cp "$local_archive"/verifiable-encryption-x86_64-linux.tar.gz "$local_archive"/verifiable-encryption-x86_64-linux.tar.gz.sha256 "$work/"
fi
keep() {
  for kept in key-holder-secret-key key-holder-public-key reference-output; do
    [ ! -e "$work/$kept" ] || cp -p "$work/$kept" "$state/$kept"
  done
}
status=0
bwrap "${arguments[@]}" "$(command -v bash)" /driver.sh || status=$?
keep
echo "the walkthrough ended with status $status; its files are in $work" >&2
exit "$status"
