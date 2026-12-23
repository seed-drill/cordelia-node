#!/bin/sh
# Check Cargo.lock against the RustSec advisories: vulnerabilities, unsound
# and unmaintained crates, and yanked versions. It fails on each that
# scripts/advisories-waived.txt does not waive, and on one whose waiver
# has ended. It refuses a waiver whose last day is no day, or is more than
# 93 days ahead. It needs cargo-audit on PATH, and the network for the
# database.
#
# Usage: sh scripts/check-advisories.sh [today, as YYYY-MM-DD]

set -eu

cd "$(dirname "$0")/.."
MOST_DAYS=93

# The day $1 (YYYY-MM-DD) as a count of days, or a failure where the
# calendar has no such day. `date` reads a day in another way on each
# system, so it is worked out here.
day() {
  case "$1" in
    20[0-9][0-9]-[01][0-9]-[0-3][0-9]) ;;
    *) return 1 ;;
  esac
  y=${1%%-*} m=${1#*-} d=${1##*-}
  m=${m%-*}
  # With a leading zero the shell would read an octal number.
  m=${m#0} d=${d#0}
  case "$m" in
    1 | 3 | 5 | 7 | 8 | 10 | 12) last=31 ;;
    4 | 6 | 9 | 11) last=30 ;;
    # Every fourth year of this century, 2000 among them, is a leap year.
    2) last=$((y % 4 == 0 ? 29 : 28)) ;;
    *) return 1 ;;
  esac
  [ "$d" -ge 1 ] && [ "$d" -le "$last" ] || return 1
  # A year counted from March ends with its leap day.
  [ "$m" -gt 2 ] || y=$((y - 1)) m=$((m + 12))
  echo $((365 * y + y / 4 + (153 * (m - 3) + 2) / 5 + d))
}

NAMED="${1:-$(date -u +%Y-%m-%d)}"
TODAY=$(day "$NAMED") || { echo "not a day: $NAMED" >&2; exit 2; }

set --
while read -r id until why; do
  case "$id" in
    '' | '#'*) continue ;;
    RUSTSEC-[0-9]*) ;;
    *) echo "not an advisory: $id" >&2; exit 2 ;;
  esac
  [ -n "$why" ] || { echo "$id: no reason" >&2; exit 2; }
  last_day=$(day "$until") || { echo "$id: $until is no last day" >&2; exit 2; }
  if [ $((last_day - TODAY)) -gt "$MOST_DAYS" ]; then
    echo "$id: $until is more than $MOST_DAYS days ahead" >&2
    exit 2
  fi
  if [ "$last_day" -lt "$TODAY" ]; then
    echo "$id: the waiver ended on $until: look again. $why"
    continue
  fi
  set -- "$@" --ignore "$id"
done < scripts/advisories-waived.txt

exec cargo-audit audit --deny warnings "$@"
