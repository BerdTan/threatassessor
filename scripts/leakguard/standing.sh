#!/bin/bash
# Standing leak check (CR-4, Entry 330). Exit 1 on: a leaking channel in the probe, the decoy found anywhere,
# an unlisted output surface, a secret in tracked files, or the second detector (Betterleaks) finding a registered value.
# LEAKGUARD_REQUIRE_SECOND=1 makes "second detector not run" a failure (CI sets it).
#   bash scripts/leakguard/standing.sh                     check only
#   LEAKGUARD_APPLY=1 bash scripts/leakguard/standing.sh   patch traces under ~/.claude first (session end), then check:
#                                                          the decoy check then catches whatever the patch missed
cd "$(git rev-parse --show-toplevel)" || exit 2
PY="${PYTHON:-python3}"; [ -x .venv/bin/python ] && PY=.venv/bin/python
SCRUB=.claude/skills/secret-scrub/scripts/secret_scrub.py
rc=0
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT   # no fixed /tmp names: a planted symlink or a parallel run cannot hijack the output
if [ "${LEAKGUARD_APPLY:-}" = "1" ] && [ -f .env ]; then
  echo "== scrub --apply"; PYTHONPATH=. $PY $SCRUB --patterns --apply | head -1
fi
echo "== output surfaces"; PYTHONPATH=. $PY scripts/leakguard/surfaces.py || rc=1
echo "== probe"
DEEP=""; [ -f report/03_aws_3tier/ground_truth.json ] && DEEP="--deep"
PYTHONPATH=. $PY scripts/leakguard/probe.py $DEEP > "$TMPD/probe.out" 2>&1; prc=$?
tail -1 "$TMPD/probe.out"; [ $prc -eq 0 ] || { echo "probe: a channel LEAKS"; rc=1; }
echo "== routes (responses)"
if [ -f report/03_aws_3tier/ground_truth.json ]; then
  PYTHONPATH=. $PY scripts/leakguard/routes_probe.py --redact > "$TMPD/routes.out" 2>&1; rrc=$?
  grep '^summary' "$TMPD/routes.out"; [ $rrc -eq 0 ] || { echo "routes: a response LEAKS"; rc=1; }
else echo "no report/ data here (CI): routes probe skipped"; fi
echo "== decoy"
if [ -f .env ]; then PYTHONPATH=. $PY scripts/leakguard/decoy.py || rc=1; else echo "no .env here (CI): decoy check skipped"; fi
echo "== second detector (Betterleaks, audit path)"
PYTHONPATH=. $PY scripts/leakguard/second_detector.py; srd=$?
case $srd in
  0) ;;
  4) echo "second detector did NOT RUN: only one engine checked this time"
     [ "${LEAKGUARD_REQUIRE_SECOND:-}" = "1" ] && rc=1 ;;
  *) echo "second detector FAILED (exit $srd)"; rc=1 ;;   # 1 = real value or unfinished scan; anything else = it did not run properly
esac
echo "== tracked files and key shapes"
PYTHONPATH=. $PY $SCRUB --patterns --also-tracked --no-default-locations >"$TMPD/scrub.out"; src=$?
head -1 "$TMPD/scrub.out"; [ $src -eq 0 ] || rc=1
echo "standing leak check: $([ $rc -eq 0 ] && echo PASS || echo FAIL)"
exit $rc
