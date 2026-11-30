#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/brittle-cli.XXXXXX")
trap 'chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }

: > "$tmp/empty"
[ "$("$ROOT/bsum" < /dev/null)" = "bb69752a58ae55ce36fbeae058bcc39c  -" ] || fail "empty stdin"
if [ "$(printf x | "$ROOT/bsum" -4 - | cut -d' ' -f1)" = "$("$ROOT/bsum" -4 -- "$tmp/empty" < /dev/null | cut -d' ' -f1)" ]; then fail "stdin data was ignored"; fi

printf abc > "$tmp/abc"
file_sum=$("$ROOT/bsum" "$tmp/abc" | cut -d' ' -f1)
stdin_sum=$(printf abc | "$ROOT/bsum" | cut -d' ' -f1)
[ "$file_sum" = "$stdin_sum" ] || fail "file and stdin disagree"

dd if=/dev/zero of="$tmp/exact" bs=65536 count=1 2>/dev/null
file_sum=$("$ROOT/bsum" "$tmp/exact" | cut -d' ' -f1)
stdin_sum=$("$ROOT/bsum" < "$tmp/exact" | cut -d' ' -f1)
[ "$file_sum" = "$stdin_sum" ] || fail "exact buffer boundary"

printf x > "$tmp/-1"
one=$(CDPATH= cd "$tmp" && "$ROOT/bsum" -1 -- -1 | cut -d' ' -f1)
two=$(CDPATH= cd "$tmp" && "$ROOT/bsum" -1 -- ./-1 | cut -d' ' -f1)
[ "$one" = "$two" ] || fail "end-of-options handling"

mkdir "$tmp/directory"
if "$ROOT/bsum" "$tmp/directory" > "$tmp/out" 2> /dev/null; then fail "directory read error returned success"; fi
[ ! -s "$tmp/out" ] || fail "read error emitted a digest"
if "$ROOT/bsum" "$tmp/empty" 1>&- 2>/dev/null; then fail "closed stdout returned success"; fi

newline_name="$tmp/a
b"
printf x > "$newline_name"
out=$("$ROOT/bsum" "$newline_name")
[ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" = 1 ] || fail "raw newline in checksum output"
case "$out" in \\*"\\n"*) ;; *) fail "filename was not escaped" ;; esac

printf 'do not lose me\n' > "$tmp/b"
if "$ROOT/gauss2" "$tmp/directory" "$tmp/b" >/dev/null 2>&1; then fail "gauss2 accepted a read error"; fi
[ "$(cat "$tmp/b")" = "do not lose me" ] || fail "gauss2 damaged the other input"
if "$ROOT/wagner3" "$tmp/directory" "$tmp/b" >/dev/null 2>&1; then fail "wagner3 accepted a read error"; fi
[ "$(cat "$tmp/b")" = "do not lose me" ] || fail "wagner3 damaged the other input"

printf same > "$tmp/a"
ln "$tmp/a" "$tmp/alias"
if "$ROOT/gauss2" "$tmp/a" "$tmp/alias" >/dev/null 2>&1; then fail "gauss2 accepted aliased inputs"; fi
if "$ROOT/wagner3" "$tmp/a" "$tmp/alias" >/dev/null 2>&1; then fail "wagner3 accepted aliased inputs"; fi
[ "$(cat "$tmp/a")" = same ] || fail "aliased input was damaged"

mkdir "$tmp/readonly"
printf 'I owe you $10.\n' > "$tmp/readonly/a"
printf 'I owe you $10,000.\n' > "$tmp/readonly/b"
chmod 555 "$tmp/readonly"
if [ ! -w "$tmp/readonly" ]; then
    if "$ROOT/gauss2" "$tmp/readonly/a" "$tmp/readonly/b" >/dev/null 2>&1; then fail "unwritable output directory returned success"; fi
    [ "$(cat "$tmp/readonly/a")" = 'I owe you $10.' ] || fail "failed gauss2 rewrite damaged A"
    [ "$(cat "$tmp/readonly/b")" = 'I owe you $10,000.' ] || fail "failed gauss2 rewrite damaged B"
fi
chmod 755 "$tmp/readonly"

echo "ok: bsum streams and reports I/O errors; attack rewrites preserve inputs on failure"
