#!/usr/bin/env bash
# SUBSTITUTE run script: Slither on every lab contract, one JSON report per file in ./reports.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p reports
for f in *.sol; do
  echo "== $f"
  slither "$f" --json "reports/${f%.sol}.json" >/dev/null 2>&1 || true
  python3 - "$f" "reports/${f%.sol}.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[2]))
for r in d.get("results", {}).get("detectors", []):
    if r["impact"] in ("High", "Medium", "Low"):
        print(f"  {r['impact']:7} {r['check']}")
PY
done
