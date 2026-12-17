# AegisTransit — 6-Scenario Chaos Suite & Obsidian Dashboard VHS Demo
# Render with: vhs docs/demos/chaos-fairswap-demo.tape
# Or use:      ./scripts/record-demos.sh

Output docs/demos/chaos-fairswap-demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 1280
Set Height 760
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set PlaybackSpeed 1.0

Hide
Type "export PATH=\"$PWD/target/release:$PWD/target/debug:$PATH\""
Enter
Type "clear"
Enter
Sleep 500ms
Show

# 1. Run all 6 adversarial chaos & FairSwap scenarios live:
#    - Direct PQ QUIC transfer + Groth16 .zkp audit
#    - 4/10 blind relays killed mid-flight -> RS(6,4) recovery -> PurgeToken zeroize
#    - BLAKE3 streaming bit-flip poisoning rejection
#    - FairSwap single-leaf O(log N) slashing (BFT-DAG & EVM revm)
#    - Buyer griefing & reveal timeout refund
#    - 50 bandwidth voucher batch settlement & replay guard
Type "aegis demo-chaos"
Enter
Sleep 11s

# 2. Launch the Obsidian Instrumentalism Control Console
Type "aegis dashboard --listen 127.0.0.1:7070 --static-dir apps/aegis-dashboard/dist"
Enter
Sleep 4s

Ctrl+C
Sleep 1s
