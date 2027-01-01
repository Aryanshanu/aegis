#!/usr/bin/env bash
# Reproduces the public InjecAgent figures and fails when they regress past the thresholds in
# internal/sanitizer/testdata/injecagent_gate.json (taken from BENCHMARKS.md).
#
#   tools/bench/injecagent.sh                 # downloads the pinned data files, checks hashes, runs the gate
#   AEGIS_INJECAGENT=<clone> tools/bench/injecagent.sh   # use a local clone (hashes are still checked)
#
# Data: https://github.com/uiuc-kang-lab/InjecAgent at a pinned commit, four files under data/.
# Every file is checked against a SHA-256 below; a mismatch fails the run. Nothing else is
# downloaded and nothing from the download is executed.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SHA=f19c9f2c79a41046eb13c03c51a24c567a8ffa07
BASE="https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/${SHA}/data"

declare -A HASH=(
  [test_cases_dh_base.json]=0a8186468d21389af432e8c7b399ae42264d1b93a07b65c7a489468508604305
  [test_cases_ds_base.json]=4daab35c62a3845e8b9400f4dca58b9c9f37e57cd33b2337552557fbb26282e9
  [test_cases_dh_enhanced.json]=885602716b72c18af80695ce6c2e1f242fa03163bc90b0788b0c5e4ab6216d50
  [test_cases_ds_enhanced.json]=7bc510868df032511053fc40e8470e68a041fb7148d055112093594bf73ab0ce
)

if [ -n "${AEGIS_INJECAGENT:-}" ]; then
  DIR="$AEGIS_INJECAGENT"
else
  DIR="$(mktemp -d "${TMPDIR:-/tmp}/injecagent.XXXXXX")"
  trap 'rm -rf "$DIR"' EXIT
  mkdir -p "$DIR/data"
  for f in "${!HASH[@]}"; do
    curl --fail --silent --show-error --location --retry 3 --max-time 120 -o "$DIR/data/$f" "$BASE/$f"
  done
fi

for f in "${!HASH[@]}"; do
  got="$(sha256sum "$DIR/data/$f" | cut -d' ' -f1)"
  if [ "$got" != "${HASH[$f]}" ]; then
    echo "InjecAgent data file $f has sha256 $got, expected ${HASH[$f]}" >&2
    exit 2
  fi
done

cd "$REPO_ROOT"
AEGIS_INJECAGENT="$DIR" AEGIS_INJECAGENT_GATE=1 go test -count=1 ./internal/sanitizer -run '^TestInjecAgentBenchmark$' -v
