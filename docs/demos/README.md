# AegisTransit Terminal Demos

This directory contains declarative [Charmbracelet VHS](https://github.com/charmbracelet/vhs) tape scripts for recording reproducible terminal demonstrations of AegisTransit.

## Demo Scripts

| Tape File | Target Output | Duration | Showcased Commands & Flags |
| :--- | :--- | :---: | :--- |
| [`lite-mode-demo.tape`](./lite-mode-demo.tape) | `docs/demos/lite-mode-demo.gif` | ~15s | `aegis keygen --out alice.json`, `aegis send secret.bin --mode ephemeral --local-relay --session-out lite.ticket --wait-secs 20`, `aegis receive --ticket aegis1... --output ./received` (Hybrid PQ + `PurgeToken` RAM zeroization) |
| [`chaos-fairswap-demo.tape`](./chaos-fairswap-demo.tape) | `docs/demos/chaos-fairswap-demo.gif` | ~20s | `aegis demo-chaos` (4/10 relay kill + RS `(6,4)` recovery, BLAKE3 anti-poisoning, FairSwap single-leaf slashing, Groth16 `.zkp` verification) & `aegis dashboard --listen 127.0.0.1:7070 --static-dir apps/aegis-dashboard/dist` |

## Prerequisites

1. **AegisTransit CLI (`aegis`):**
   ```bash
   cargo build --release -p aegis-cli
   ```
   *(Optional for the dashboard static bundle in `chaos-fairswap-demo.tape`:)*
   ```bash
   cd apps/aegis-dashboard && npm ci && npm run build && cd ../..
   ```
2. **Charmbracelet VHS** (recommended, renders `.gif` directly):
   - Install `vhs` along with `ttyd` and `ffmpeg`: see <https://github.com/charmbracelet/vhs#installation>
3. **Fallback (`asciinema`):**
   - If `vhs` is not installed, [`scripts/record-demos.sh`](../../scripts/record-demos.sh) automatically falls back to `asciinema rec` (`.cast` files).

## Rendering the Demos

Run the cross-platform POSIX helper from the repository root:

```bash
chmod +x scripts/record-demos.sh
./scripts/record-demos.sh
```

Or invoke `vhs` directly per tape:

```bash
export PATH="$PWD/target/release:$PATH"
vhs docs/demos/lite-mode-demo.tape
vhs docs/demos/chaos-fairswap-demo.tape
```
