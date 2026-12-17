#!/usr/bin/env sh
# Reproducible AegisTransit Benchmark Suite Runner (POSIX: Linux / macOS)
# Runs release Criterion micro-benchmarks AND end-to-end `aegis bench` throughput benchmarks.
#
# Environment overrides:
#   AEGIS_BENCH_SIZES   - Comma-separated sizes for `aegis bench` (default: 10MB,100MB,1GB)
#   AEGIS_BENCH_MODES   - Comma-separated modes for `aegis bench` (default: ephemeral,fairswap)
#   AEGIS_BENCH_JSON    - JSON report output path (default: docs/benchmarks/e2e-results.json)
#   AEGIS_BENCH_MD      - Markdown report output path (default: docs/benchmarks/e2e-results.md)

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

SIZES="${AEGIS_BENCH_SIZES:-10MB,100MB,1GB}"
MODES="${AEGIS_BENCH_MODES:-ephemeral,fairswap}"
OUT_JSON="${AEGIS_BENCH_JSON:-docs/benchmarks/e2e-results.json}"
OUT_MD="${AEGIS_BENCH_MD:-docs/benchmarks/e2e-results.md}"

echo "=== [1/2] Running Criterion micro-benchmarks (release) ==="
cargo bench --offline --bench aegis_benchmarks -- --warm-up-time 1 --measurement-time 2 --sample-size 10

echo ""
echo "=== [2/2] Running end-to-end CLI benchmark suite ($SIZES | $MODES) ==="
cargo run --release --offline --bin aegis -- bench \
  --sizes "$SIZES" \
  --mode "$MODES" \
  --output-json "$OUT_JSON" \
  --output-md "$OUT_MD"
