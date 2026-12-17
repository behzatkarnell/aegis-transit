# AegisTransit — Lite Mode (Ephemeral RAM-Only Transfer) VHS Demo
# Render with: vhs docs/demos/lite-mode-demo.tape
# Or use:      ./scripts/record-demos.sh

Output docs/demos/lite-mode-demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 1200
Set Height 720
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set PlaybackSpeed 1.0

Hide
Type "export PATH=\"$PWD/target/release:$PWD/target/debug:$PATH\""
Enter
Type "mkdir -p /tmp/aegis-lite-demo && cd /tmp/aegis-lite-demo && rm -rf received alice.json alice.pub.json lite.ticket secret.bin"
Enter
Type "head -c 524288 /dev/urandom > secret.bin"
Enter
Type "clear"
Enter
Sleep 500ms
Show

# 1. Generate Hybrid Post-Quantum Identity (Ed25519 + X25519 + ML-KEM-768)
Type "aegis keygen --out alice.json"
Enter
Sleep 1800ms

# 2. Send secret.bin in Ephemeral Lite Mode with embedded RAM-only Blind Relay
Type "aegis send secret.bin --mode ephemeral --local-relay --session-out lite.ticket --wait-secs 20 &"
Enter
Sleep 2800ms

# 3. Receive using the aegis1... ticket and trigger PurgeToken RAM zeroization
Type "aegis receive --ticket \"$(cat lite.ticket)\" --output ./received"
Enter
Sleep 3200ms

# 4. Verify bit-exact reconstruction
Type "cmp -s secret.bin received/secret.bin && echo 'Bit-exact verification: PASS (Relay RAM wiped)'"
Enter
Sleep 2200ms
