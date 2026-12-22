---
name: level
description: Shows or changes how careful double-check is - normal or strict. Use when the user says "make double-check stricter", "set double-check to strict", "double-check asks too much", or asks which level it is on.
argument-hint: "[normal | strict]"
---

The user typed: $ARGUMENTS

`normal` blocks secrets from getting out and asks before sensitive steps. `strict` also asks the first time a chat contacts an unfamiliar website from the terminal, runs a tool straight from the internet, uploads the project, or uses administrator rights.

Run `node "${CLAUDE_SKILL_DIR}/../../scripts/guard.mjs" set <choice>`, or `show` if they did not pick one. Tell them in one sentence what changed. Only go from strict to normal when the person asked for it themselves.
