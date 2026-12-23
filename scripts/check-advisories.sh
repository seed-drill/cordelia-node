#!/bin/sh
# Check Cargo.lock against the RustSec advisories: vulnerabilities, unsound
# and unmaintained crates, and yanked versions. It fails on each that
# scripts/advisories-waived.txt does not waive, and on one whose waiver
# has ended. It needs cargo-audit on PATH, and the network for the
# database.
#
# Usage: sh scripts/check-advisories.sh [today, as YYYY-MM-DD]

set -eu

cd "$(dirname "$0")/.."
TODAY="${1:-$(date -u +%Y-%m-%d)}"

set --
while read -r id until why; do
  case "$id" in
    '' | '#'*) continue ;;
    RUSTSEC-[0-9]*) ;;
    *) echo "not an advisory: $id" >&2; exit 2 ;;
  esac
  case "$until" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *) echo "$id: no last day" >&2; exit 2 ;;
  esac
  [ -n "$why" ] || { echo "$id: no reason" >&2; exit 2; }
  # Days as numbers: YYYYMMDD.
  if [ "$(echo "$until" | tr -d -)" -lt "$(echo "$TODAY" | tr -d -)" ]; then
    echo "$id: the waiver ended on $until: look again. $why"
    continue
  fi
  set -- "$@" --ignore "$id"
done < scripts/advisories-waived.txt

exec cargo-audit audit --deny warnings "$@"
