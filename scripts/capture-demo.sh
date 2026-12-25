#!/usr/bin/env bash
# Capture a real demo transcript from the built CLI. The transcript is the
# source of truth for the GIF; nothing in it is hand-written output.
set -u
cd "$(dirname "$0")/.."
OUT="demo/transcript.txt"
mkdir -p demo
{
  echo "# triggate demo - real CLI output, synthetic fixtures only"
  echo "\$ node dist/cli.js replay"
  node dist/cli.js replay
  echo "exit code: $?"
  echo ""
  echo "\$ node dist/cli.js scan examples/fixtures/anacron-shaped"
  node dist/cli.js scan examples/fixtures/anacron-shaped
  echo "exit code: $?"
  echo ""
  echo "\$ node dist/cli.js scan --diff examples/sample.diff"
  node dist/cli.js scan --diff examples/sample.diff
  echo "exit code: $?"
} > "$OUT" 2>&1
echo "wrote $OUT ($(wc -l < "$OUT") lines)"
