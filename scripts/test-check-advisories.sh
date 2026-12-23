#!/bin/sh
# Tests of check-advisories.sh: which waivers it passes on to cargo-audit,
# which have ended, and which it refuses. A stand-in for cargo-audit prints
# what it is asked. Nothing is downloaded.
#
# Usage: sh scripts/test-check-advisories.sh

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0

mkdir -p "$WORK/scripts" "$WORK/stubs"
cp "$HERE/check-advisories.sh" "$WORK/scripts/"
printf '#!/bin/sh\necho "asked: $*"\n' > "$WORK/stubs/cargo-audit"
chmod +x "$WORK/stubs/cargo-audit"

# expect <today> <last day> <exit code> <what it says>: one waiver.
expect() {
    printf '# a comment\n\nRUSTSEC-2000-0001 %s a reason\n' "$2" \
        > "$WORK/scripts/advisories-waived.txt"
    code=0
    said=$(PATH="$WORK/stubs:$PATH" sh "$WORK/scripts/check-advisories.sh" "$1" 2>&1) || code=$?
    case "$code $said" in
        "$3 "*"$4"*) echo "ok: $2, on $1" ;;
        *) echo "FAILED: $2, on $1: exit $code: $said"; FAILED=1 ;;
    esac
}

WAIVED="--ignore RUSTSEC-2000-0001"
# Its last day is the last on which it holds.
expect 2026-12-23 2026-12-23 0 "$WAIVED"
expect 2026-12-24 2026-12-23 0 "the waiver ended on 2026-12-23"
# It is at most 93 days ahead: over a year's end, and over a leap day.
expect 2026-12-23 2027-03-26 0 "$WAIVED"
expect 2026-12-23 2027-03-27 2 "more than 93 days ahead"
expect 2027-12-01 2028-03-03 0 "$WAIVED"
expect 2027-12-01 2028-03-04 2 "more than 93 days ahead"
expect 2026-12-23 2099-12-31 2 "more than 93 days ahead"
# And it is a day.
for no_day in 2027-02-29 2027-02-31 2027-04-31 2027-01-00 2027-00-10 2027-13-01 soon; do
    expect 2026-12-23 "$no_day" 2 "$no_day is no last day"
done
expect 2028-02-01 2028-02-29 0 "$WAIVED"
expect today 2027-02-01 2 "not a day: today"

exit "$FAILED"
