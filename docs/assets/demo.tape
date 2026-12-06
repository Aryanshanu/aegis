# VHS Tape definition to record the Aegis Rogue-Agent Kill Switch Demo GIF
# Run with: vhs docs/assets/demo.tape

Output docs/assets/demo-killswitch.gif

Set FontSize 15
Set Width 1200
Set Height 720
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Type "go run ./cmd/cli demo --scenario=rogue-agent"
Enter
Sleep 7s
Type "q"
Sleep 500ms
