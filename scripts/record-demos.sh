#!/usr/bin/env bash
# Renders AegisTransit Charmbracelet VHS terminal demos into docs/demos/*.gif,
# or falls back cleanly to asciinema (.cast) recording if `vhs` is not installed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

ensure_aegis_binary() {
    if [[ -x "$REPO_ROOT/target/release/aegis" ]]; then
        export PATH="$REPO_ROOT/target/release:$PATH"
        return 0
    fi
    if command -v aegis >/dev/null 2>&1; then
        return 0
    fi
    if command -v cargo >/dev/null 2>&1; then
        echo "[aegis] Building release CLI binary (target/release/aegis)..."
        cargo build --release -p aegis-cli
        export PATH="$REPO_ROOT/target/release:$PATH"
        return 0
    fi
    echo "Error: Neither 'aegis' binary nor 'cargo' toolchain was found in PATH." >&2
    exit 1
}

render_with_vhs() {
    echo "[vhs] Rendering docs/demos/lite-mode-demo.tape -> docs/demos/lite-mode-demo.gif"
    vhs "$REPO_ROOT/docs/demos/lite-mode-demo.tape"

    echo "[vhs] Rendering docs/demos/chaos-fairswap-demo.tape -> docs/demos/chaos-fairswap-demo.gif"
    vhs "$REPO_ROOT/docs/demos/chaos-fairswap-demo.tape"

    echo ""
    echo "Done! Generated GIF demos:"
    ls -lh "$REPO_ROOT/docs/demos/lite-mode-demo.gif" "$REPO_ROOT/docs/demos/chaos-fairswap-demo.gif"
}

record_with_asciinema() {
    echo "[fallback] 'vhs' not found in PATH; recording interactive asciinema .cast files instead."
    echo ""

    local tmp_dir="/tmp/aegis-lite-demo"
    mkdir -p "$tmp_dir"
    head -c 524288 /dev/urandom > "$tmp_dir/secret.bin"

    local lite_cast="$REPO_ROOT/docs/demos/lite-mode-demo.cast"
    local chaos_cast="$REPO_ROOT/docs/demos/chaos-fairswap-demo.cast"

    echo "[asciinema] Recording Lite Mode demo -> $lite_cast"
    asciinema rec --overwrite "$lite_cast" -c "bash -lc '
        set -euo pipefail
        cd \"$tmp_dir\"
        rm -rf received alice.json alice.pub.json lite.ticket
        aegis keygen --out alice.json
        aegis send secret.bin --mode ephemeral --local-relay --session-out lite.ticket --wait-secs 20 &
        sleep 2
        aegis receive --ticket \"\$(cat lite.ticket)\" --output ./received
        cmp -s secret.bin received/secret.bin && echo \"Bit-exact verification: PASS\"
    '"

    echo "[asciinema] Recording Chaos & FairSwap demo -> $chaos_cast"
    asciinema rec --overwrite "$chaos_cast" -c "bash -lc '
        set -euo pipefail
        aegis demo-chaos
    '"

    echo ""
    echo "Recorded asciinema casts:"
    echo "  - $lite_cast"
    echo "  - $chaos_cast"
    echo "To render GIFs later, install Charmbracelet VHS (https://github.com/charmbracelet/vhs) and re-run ./scripts/record-demos.sh."
}

main() {
    ensure_aegis_binary

    if command -v vhs >/dev/null 2>&1; then
        render_with_vhs
    elif command -v asciinema >/dev/null 2>&1; then
        record_with_asciinema
    else
        cat >&2 <<'EOF'
Error: Neither 'vhs' nor 'asciinema' is installed in PATH.

Install Charmbracelet VHS (recommended for GIF output):
  https://github.com/charmbracelet/vhs#installation
  e.g., brew install vhs   OR   go install github.com/charmbracelet/vhs@latest

Or install asciinema for .cast terminal recordings:
  https://asciinema.org/docs/installation

Once installed, re-run:
  ./scripts/record-demos.sh
EOF
        exit 1
    fi
}

main "$@"
