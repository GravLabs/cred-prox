#!/usr/bin/env bash
# Committed corpus-feed + canary witness for the four usage-metering fuzz targets
# (M56 security pass harness unit). Two jobs:
#
# 1) Feed every corpus seed through the built harness the way the fuzzer feeds it — on
#    STDIN. Passing the seed as argv (the original host smoke's mistake) hands the
#    harness the PATH STRING, not the bytes: SharpFuzz's OutOfProcess runner reads
#    stdin, so an argv feed runs every seed as an empty input and proves nothing.
#
# 2) Canary: in `canary` mode the usage targets throw a seeded violation when the body
#    contains CANARY-FIRE (corpus/<target>/canary). The canary block demands that the
#    marker kills the run, that the same seed survives with canary off, that an empty
#    stdin survives, and that a 700000-byte zero stream survives the read loop — an
#    execution witness that the BODY arrives, not just that a process starts.
#
# REGRESSION WITNESS (F-8): sseusageopenai/seed3 and sseusageanthropic/seed3 carry the
# string- and null-typed token counts that once threw InvalidOperationException past both
# SSE readers' JsonException-only catches (documented BCL behaviour of TryGetInt64 on a
# non-Number kind), and crash-01..crash-23 in sseusageopenai are the 23 reproducer inputs
# from that target's first container leg, absorbed from its findings directory. Since the
# readers' value-kind guard every seed here, canary included, must feed FULLY GREEN with
# no per-seed exemption; any red is new.
#
# Run from the repo root:  bash tests/CredProx.Fuzz/feed-corpus.sh
# The log's own lines (FEED*, CANARY*, FEEDCORPUS-*) are the evidence.
set -u
cd "$(dirname "$0")/../.." || exit 9
DLL=tests/CredProx.Fuzz/bin/Release/net10.0/CredProx.Fuzz.dll
# Scratch logs are PER-RUN (instrument integrity): fixed
# /tmp paths let a second concurrent run overwrite the exception excerpt a SEEDFAIL
# line just quoted, so the failure message could describe the other run. mktemp -d
# per invocation, removed on exit.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== build harness (Release) =="
dotnet build tests/CredProx.Fuzz/CredProx.Fuzz.csproj -c Release > "$WORK/build.log" 2>&1 \
  || { echo "FEEDCORPUS-FAIL build (see $WORK/build.log)"; exit 9; }

echo "== feed every seed on stdin =="
bad=0
for t in usageopenai usageanthropic sseusageopenai sseusageanthropic; do
  tb=0
  for f in tests/CredProx.Fuzz/corpus/$t/*; do
    dotnet "$DLL" "$t" < "$f" > "$WORK/seed.log" 2>&1
    rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "SEEDFAIL $t $(basename "$f") rc=$rc"
      grep -m2 -E 'Unhandled exception|InvariantViolation|InvalidOperationException' "$WORK/seed.log" || true
      tb=1
    fi
  done
  [ "$tb" -ne 0 ] && bad=$((bad + 1))
  echo "FEED $t $(ls "tests/CredProx.Fuzz/corpus/$t" | wc -l) seeds bad=$tb"
done

echo "== canary execution witness =="
canarybad=0
for t in usageopenai usageanthropic sseusageopenai sseusageanthropic; do
  tb=0
  dotnet "$DLL" "$t" canary < "tests/CredProx.Fuzz/corpus/$t/canary" > "$WORK/canary.log" 2>&1
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "CANARYFAIL $t marker seed survived canary mode"; tb=1
  elif ! grep -q 'canary: seeded invariant violation' "$WORK/canary.log"; then
    echo "CANARYFAIL $t died without the canary message (rc=$rc)"; tb=1
  fi
  dotnet "$DLL" "$t" < "tests/CredProx.Fuzz/corpus/$t/canary" > /dev/null 2>&1; rc=$?
  [ "$rc" -ne 0 ] && { echo "CANARYFAIL $t marker seed died with canary OFF (rc=$rc)"; tb=1; }
  dotnet "$DLL" "$t" canary < /dev/null > /dev/null 2>&1; rc=$?
  [ "$rc" -ne 0 ] && { echo "CANARYFAIL $t empty input died in canary mode (rc=$rc)"; tb=1; }
  head -c 700000 /dev/zero | dotnet "$DLL" "$t" > /dev/null 2>&1; rc=$?
  [ "$rc" -ne 0 ] && { echo "CANARYFAIL $t 700000-byte zero stream died in the read loop (rc=$rc)"; tb=1; }
  [ "$tb" -ne 0 ] && canarybad=1 || echo "CANARY $t ok (marker killed the run; canary-off, empty and zero-stream controls survived)"
done

if [ "$bad" -eq 0 ] && [ "$canarybad" -eq 0 ]; then
  echo "FEEDCORPUS-GREEN"
  exit 0
fi
echo "FEEDCORPUS-RED feed=$bad canary=$canarybad (every red is new: since the F-8 value-kind guard no seed here is exempt)"
exit 1
