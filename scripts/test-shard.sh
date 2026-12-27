#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Splits the packages of `go list ./...` over several CI machines.
#
#   scripts/test-shard.sh <shard> <shards>   print the packages of one shard
#   scripts/test-shard.sh --check <shards>   fail unless the shards together
#                                            hold every package exactly once
#
# The slow packages of scripts/test-slow-packages.txt come first and are
# dealt out like cards, so they do not end up on one machine. A package that
# is not listed there is still tested; the list only balances. An entry that
# is no package is an error, so a renamed package is noticed.
set -euo pipefail

GO=${GO:-go}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() { echo "usage: $0 <shard> <shards> | --check <shards>" >&2; exit 2; }
number() { [[ $1 =~ ^[1-9][0-9]?$ ]] || usage; }

[[ $# -eq 2 ]] || usage
number "$2"
shards=$2

module=$("$GO" list -m)
all=$("$GO" list ./... | sort)
[[ -n $all ]] || { echo "test-shard: go list ./... found no packages" >&2; exit 1; }
slow=$(sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e '/^$/d' -e "s|^|$module/|" "$here/test-slow-packages.txt")
missing=$(comm -13 <(echo "$all") <(sort <<<"$slow"))
if [[ -n $missing ]]; then
  echo "test-shard: not a package, or listed twice, in scripts/test-slow-packages.txt:" >&2
  echo "$missing" >&2
  exit 1
fi

# Deals 1..n, then n..1, and so on: the first machine does not always get the
# slower one of two neighbours.
shard() {
  { echo "$slow"; comm -23 <(echo "$all") <(sort <<<"$slow"); } |
    awk -v n="$shards" -v want="$1" '{ r = int((NR-1)/n); i = (NR-1)%n; s = r%2 ? n-i : i+1; if (s == want) print }'
}

if [[ $1 == --check ]]; then
  got=$(for ((i = 1; i <= shards; i++)); do shard "$i"; done | sort)
  if [[ $got != "$all" ]]; then
    echo "test-shard: the $shards shards do not hold every package exactly once:" >&2
    diff <(echo "$all") <(echo "$got") >&2 || true
    exit 1
  fi
  echo "test-shard: $(wc -l <<<"$all") packages in $shards shards"
  exit 0
fi
number "$1"
[[ $1 -le $shards ]] || usage
out=$(shard "$1")
[[ -n $out ]] || { echo "test-shard: shard $1 of $shards is empty" >&2; exit 1; }
echo "$out"
