# grokbot-link Live Terminal Demo (Charmbracelet VHS tape)
# License: Apache-2.0 — https://github.com/euanformoney/grokbot-link
#
# Generate GIF & MP4 locally:
#   brew install vhs        # https://github.com/charmbracelet/vhs
#   npm run build
#   PATH="$PWD/bin:$PATH" vhs examples/vhs-demo.tape
#
# Security: Runs strictly read-only commands by default — zero focus stealing,
# zero app restarts, zero open CDP ports, zero credential file access.

Output assets/demo-live.gif
Output assets/demo-live.mp4

Require grokbot-link

Set Shell "zsh"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.3
Set Width 1280
Set Height 720
Set Padding 24
Set Margin 16
Set MarginFill "#0A0C16"
Set BorderRadius 12
Set WindowBar Colorful
Set Framerate 30
Set TypingSpeed 38ms
Set PlaybackSpeed 1.0

Set Theme { "name": "GrokbotLinkDark", "black": "#0A0C16", "red": "#F43F5E", "green": "#10B981", "yellow": "#F59E0B", "blue": "#3B82F6", "magenta": "#7C5CFF", "cyan": "#22D3EE", "white": "#E2E8F0", "brightBlack": "#475569", "brightRed": "#FB7185", "brightGreen": "#34D399", "brightYellow": "#FBBF24", "brightBlue": "#60A5FA", "brightMagenta": "#A78BFA", "brightCyan": "#67E8F9", "brightWhite": "#F8FAFC", "background": "#0E1324", "foreground": "#E2E8F0", "selectionBackground": "#273157", "cursorColor": "#7C5CFF" }

# Clean prompt without leaking local hostnames or private env vars
Hide
Type 'export PS1="%F{cyan}❯%f "'
Enter
Type "clear"
Enter
Show

Sleep 500ms

# Beat 1: Zero-touch diagnostic — 0ms L0 persistence, 0 open CDP ports, 0 focus steals
Type "# 1. Zero-touch health check (0 restarts, 0 open CDP ports, 0 focus steals)"
Enter
Sleep 400ms
Type "grokbot-link doctor"
Enter
Sleep 2.8s

# Beat 2: Instant 0ms roster read — works even during SAND_AWAY_PARK background sleep
Type "# 2. Instant 0ms local .kblob roster read (sleep-proof)"
Enter
Sleep 350ms
Type "grokbot-link bots"
Enter
Sleep 2.2s

# Beat 3: Weekly Quota Guard & sleep-proof Routine inventory
Type "# 3. Weekly Quota Guard (75% warn / 90% block) & Routines"
Enter
Sleep 350ms
Type "grokbot-link usage"
Enter
Sleep 1.8s
Type "grokbot-link routines --enabled-only"
Enter
Sleep 2.2s

# Beat 4: Declarative Fleet-as-Code dry-run diff (no secrets touched)
Type "# 4. Declarative Fleet-as-Code dry-run plan"
Enter
Sleep 350ms
Type "grokbot-link fleet plan examples/grokbot.example.yaml"
Enter
Sleep 2.4s

# Beat 5: Live zero-dependency ANSI telemetry dashboard snapshot
Type "# 5. Zero-dependency live telemetry snapshot"
Enter
Sleep 350ms
Type "grokbot-link top --once"
Enter
Sleep 3s
