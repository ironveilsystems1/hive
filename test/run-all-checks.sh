#!/usr/bin/env bash
# run-all-checks.sh — every WASP-Hive check, in one run.
#
#   bash test/run-all-checks.sh
#
# WASP_TEST_WASP=<a WASP checkout> adds the end-to-end reporter test (WASP's
# wasp-hive-report.sh against this server); without it that test says SKIPPED.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 1
fail=0
_run() { echo ""; echo "━━ $*"; "$@" || { echo "  ✗ $* failed"; fail=1; }; }

for f in install.sh lib/*.sh hive/install-hive.sh lib/boxes/*.sh test/*.sh; do
  bash -n "$f" || { echo "  ✗ syntax: $f"; fail=1; }
done
BB="${BUSYBOX:-$(command -v busybox 2>/dev/null || true)}"
if [ -n "$BB" ]; then
  for f in hive/install-hive.sh lib/boxes/*.sh; do "$BB" sh -n "$f" || { echo "  ✗ BusyBox sh: $f"; fail=1; }; done
fi
python3 -B -c "import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]" hive/*.py lib/boxes/*.py || fail=1
rm -rf hive/__pycache__

for c in test/check-*.py; do _run python3 "$c"; done
_run python3 test/test-hive.py
_run python3 test/test-linkcheck.py
_run bash test/test-installer.sh
_run bash test/test-boxes.sh
_run bash test/test-alpine-image.sh
_run bash test/test-hive-report.sh
_run bash test/test-library.sh
rm -rf hive/__pycache__ test/__pycache__

echo ""
if [ "$fail" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
