#!/usr/bin/env bash
# Tool, not a guarantee: asks the public preprod service, with no key, whether each endpoint of
# koios-endpoints.txt exists: one request to each, shaped as the real one is but naming nothing that
# exists (a transaction of zeros, an address that holds nothing, an empty body for the submission), and an
# answer of 404 means the service has no such endpoint. An endpoint that exists answers 200, or 400 or 415
# to the submission; nothing is submitted and nothing is stored.
#
# usage: probe-koios-endpoints.sh [BASE-URL]
set -euo pipefail
base=${1:-https://preprod.koios.rest/api/v1}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
status=0
while IFS='|' read -r request _; do
  case $request in '#'* | '') continue ;; esac
  read -r method path <<< "$request"
  zeros=0000000000000000000000000000000000000000000000000000000000000000
  case $path in
    /asset_history) query="?_asset_policy=${zeros:0:56}&_asset_name=$zeros"; body="" ;;
    /tx_info | /tx_cbor) query=""; body="{\"_tx_hashes\":[\"$zeros\"]}" ;;
    /utxo_info) query=""; body="{\"_utxo_refs\":[\"$zeros#0\"]}" ;;
    /block_info) query=""; body="{\"_block_hashes\":[\"$zeros\"]}" ;;
    /address_info) query=""; body="{\"_addresses\":[\"addr_test1vp3twqv6nga8cfd47mp94h6zurm99e8fsvsv3cgfzul707gapy2me\"]}" ;;
    *) query=""; body="" ;;
  esac
  if [ "$method" = GET ]; then
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 "$base$path$query")
  elif [ "$path" = /submittx ]; then
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 -X POST \
      -H 'content-type: application/cbor' --data-binary '' "$base$path")
  else
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 -X POST \
      -H 'content-type: application/json' -d "$body" "$base$path")
  fi
  if [ "$code" = 404 ]; then
    echo "MISSING $method $path: the service answers 404"
    status=1
  else
    echo "found   $method $path: the service answers $code"
  fi
done < "$here/koios-endpoints.txt"
exit "$status"
