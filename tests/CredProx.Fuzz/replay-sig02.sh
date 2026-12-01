#!/usr/bin/env bash
# Committed STDIN-shape replay witness for the 23 sseusageopenai reproducer inputs
# (corpus crash-01..crash-23 — the 23 inputs recorded by the first container leg).
#
# Why this sibling to feed-corpus.sh exists: the original evaluation replay passed each
# seed file as ARGV. The harness takes the TARGET from argv and reads the BODY from
# stdin (Program.cs header; same trap as the 2026-11-26 vacuous-witness incident), so
# that replay ran 23 empty inputs and proved nothing. The committed rule this script
# enforces: a zero-hit replay claim is only admissible with an execution witness in the
# SAME batch — a body that must die (canary) and bodies that must survive (empty stdin,
# and the argv shape, which must NOT deliver the body).
#
# One batch, four verdicts:
#   loop   every crash seed on STDIN must exit 0 (clean at this tip: the inputs are the
#          F-8 value-kind shapes; fatal on pre-guard library bytes, green since the
#          readers' guard landed — see the evaluation doc's E3 section);
#   C1     canary body on STDIN in canary mode must die WITH the canary message;
#   C2     the same file passed as ARGV with stdin=/dev/null must exit 0 with NO
#          message (the non-vacuity control: argv delivers no body);
#   C3     empty stdin in canary mode must exit 0.
# Any canary/control failure stops BEFORE any seed is counted.
#
# Run from the repo root:  bash tests/CredProx.Fuzz/replay-sig02.sh
# The log's own lines (E3C-*) are the evidence; the header names the tip before any run.
set -u
cd "$(dirname "$0")/../.." || exit 9
DLL=tests/CredProx.Fuzz/bin/Release/net10.0/CredProx.Fuzz.dll
CORPUS=tests/CredProx.Fuzz/corpus/sseusageopenai
MSG='canary: seeded invariant violation'
# Scratch logs are PER-RUN (same instrument-integrity rule as feed-corpus.sh).
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "E3C-HEADER $(date -u +%H:%M:%SZ) tip=$(git rev-parse --short HEAD) batch=build+3controls+23seeds stop=controls-first"
dotnet build tests/CredProx.Fuzz/CredProx.Fuzz.csproj -c Release > "$WORK/build.log" 2>&1 \
  || { echo "E3C-ABORT build-failed $(date -u +%H:%M:%SZ)"; exit 9; }
echo "E3C-BUILD rc=0 $(date -u +%H:%M:%SZ)"

# C1 — canary body on STDIN must die, with the canary message.
dotnet "$DLL" sseusageopenai canary < "$CORPUS/canary" > "$WORK/c1.log" 2>&1
rc=$?; hits=$(grep -c "$MSG" "$WORK/c1.log")
echo "E3C-C1 canary-on-stdin rc=$rc msg-hits=$hits expect=nonzero-with-message $(date -u +%H:%M:%SZ)"
if [ "$rc" -eq 0 ] || [ "$hits" -eq 0 ]; then echo "E3C-STOP canary-did-not-fire $(date -u +%H:%M:%SZ)"; exit 1; fi

# C2 — same file as ARGV, empty stdin: must survive with NO message (argv delivers no body).
dotnet "$DLL" sseusageopenai "$CORPUS/canary" canary < /dev/null > "$WORK/c2.log" 2>&1
rc=$?; hits=$(grep -c "$MSG" "$WORK/c2.log")
echo "E3C-C2 canary-as-argv rc=$rc msg-hits=$hits expect=zero-no-message $(date -u +%H:%M:%SZ)"
if [ "$rc" -ne 0 ] || [ "$hits" -ne 0 ]; then echo "E3C-STOP argv-control-failed $(date -u +%H:%M:%SZ)"; exit 1; fi

# C3 — empty stdin in canary mode must survive.
dotnet "$DLL" sseusageopenai canary < /dev/null > "$WORK/c3.log" 2>&1
rc=$?
echo "E3C-C3 empty-stdin rc=$rc expect=zero $(date -u +%H:%M:%SZ)"
if [ "$rc" -ne 0 ]; then echo "E3C-STOP empty-stdin-died $(date -u +%H:%M:%SZ)"; exit 1; fi

# The 23 reproducer seeds on STDIN.
clean=0; bad=0
for i in $(seq -w 1 23); do
  timeout 15 dotnet "$DLL" sseusageopenai < "$CORPUS/crash-$i" > "$WORK/seed-$i.log" 2>&1
  rc=$?
  if [ "$rc" -eq 0 ]; then
    clean=$((clean + 1)); echo "E3C-SEED crash-$i rc=0 clean"
  else
    bad=$((bad + 1)); echo "E3C-SEED crash-$i rc=$rc"
    grep -m2 -E 'Unhandled exception|InvariantViolation|InvalidOperationException' "$WORK/seed-$i.log" || true
  fi
done
echo "E3C-RESULT seeds=23 clean=$clean nonzero=$bad $(date -u +%H:%M:%SZ)"
if [ "$clean" -eq 23 ] && [ "$bad" -eq 0 ]; then
  echo "E3C-GREEN $(date -u +%H:%M:%SZ)"
  exit 0
fi
echo "E3C-RED $(date -u +%H:%M:%SZ)"
exit 1
