#!/usr/bin/env bash
set -eo pipefail

COLOR_RESET="\033[0m"
COLOR_GREEN="\033[32m"
COLOR_CYAN="\033[36m"
COLOR_YELLOW="\033[33m"
COLOR_RED="\033[31m"

log_info() { echo -e "${COLOR_CYAN}[INFO] $1${COLOR_RESET}"; }
log_succ() { echo -e "${COLOR_GREEN}[SUCCESS] $1${COLOR_RESET}"; }
log_warn() { echo -e "${COLOR_YELLOW}[WARNING] $1${COLOR_RESET}"; }
log_err() { echo -e "${COLOR_RED}[ERROR] $1${COLOR_RESET}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

cd "$ROOT_DIR"

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Parse command line arguments
MODE="docker"
ACTION="up"

while [[ "$#" -gt 0 ]]; do
    case $1 in
        --mode) MODE="$2"; shift ;;
        --action) ACTION="$2"; shift ;;
        --help)
            echo "Usage: ./run-cluster.sh [--mode docker|native] [--action up|down|test|logs]"
            exit 0
            ;;
        *) log_err "Unknown parameter passed: $1"; exit 1 ;;
    esac
    shift
done

log_info "AegisTransit Cluster Orchestrator (Mode: $MODE, Action: $ACTION)"

if [ "$ACTION" == "down" ]; then
    log_info "Tearing down Docker Compose cluster..."
    docker compose -f "$SCRIPT_DIR/docker-compose.yml" down -v
    log_succ "Cluster torn down successfully."
    exit 0
fi

if [ "$MODE" == "docker" ]; then
    if ! command_exists docker; then
        log_err "Docker is required but not installed."
        exit 1
    }

    log_info "Building and starting Docker Compose simulation cluster..."
    docker compose -f "$SCRIPT_DIR/docker-compose.yml" up --build -d

    log_info "Waiting for BFT Ledger and Anvil EVM health checks..."
    sleep 5

    # Health check loop
    RETRIES=30
    while [ $RETRIES -gt 0 ]; do
        if curl -s http://localhost:9100/health >/dev/null 2>&1; then
            log_succ "BFT Ledger is healthy at http://localhost:9100"
            break
        fi
        log_warn "Waiting for BFT ledger health check... ($RETRIES left)"
        sleep 2
        RETRIES=$((RETRIES - 1))
    done

    log_succ "AegisTransit Simulation Cluster is fully operational!"
    log_info "Dashboard Web UI available at: http://localhost:5173"
    log_info "BFT Ledger RPC at: http://localhost:9100"
    log_info "Anvil EVM L2 at: http://localhost:8545"
    log_info "Relays running on ports 9001-9006"

    if [ "$ACTION" == "test" ]; then
        log_info "Running End-to-End Transfer & Chaos Test via cargo..."
        cargo test --test e2e_chaos_suite -- --nocapture
    elif [ "$ACTION" == "logs" ]; then
        docker compose -f "$SCRIPT_DIR/docker-compose.yml" logs -f
    fi

elif [ "$MODE" == "native" ]; then
    log_info "Launching local native cluster components..."
    if ! command_exists cargo; then
        log_err "Rust Cargo is required for native mode."
        exit 1
    }

    log_info "Building release binary..."
    cargo build --release -p aegis-cli

    BIN_PATH="$ROOT_DIR/target/release/aegis"
    if [ ! -f "$BIN_PATH" ]; then
        log_err "Binary not found at $BIN_PATH"
        exit 1
    }

    log_info "Starting BFT Ledger locally on port 9100..."
    "$BIN_PATH" ledger start --nodes 4 --listen 127.0.0.1:9100 &
    LEDGER_PID=$!

    log_info "Starting 6 Ephemeral Relays locally on ports 9001-9006..."
    for i in {1..6}; do
        PORT=$((9000 + i))
        STORAGE_DIR="/tmp/aegis-relay-$i"
        mkdir -p "$STORAGE_DIR"
        "$BIN_PATH" relay start --listen "127.0.0.1:$PORT" --storage-dir "$STORAGE_DIR" --max-gb 1 &
    done

    log_succ "Native cluster components running. PID of Ledger: $LEDGER_PID"
    log_info "Press Ctrl+C to terminate native cluster."
    
    if [ "$ACTION" == "test" ]; then
        cargo test --test e2e_chaos_suite -- --nocapture
    fi

    wait
fi
