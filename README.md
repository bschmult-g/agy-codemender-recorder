# agy-codemender-recorder (`cm-browser-exploit`)

Deterministic Playwright browser and terminal `.webm` evidence recorder for post-CodeMender (`cm verify`) security findings.

Turns a `VERIFIED` CodeMender finding into repeatable `before-fix` and `after-fix` `.webm` recordings, screenshots, Playwright `trace.zip`, redacted `evidence.json`, and a side-by-side comparison `walkthrough.md`—without asking a general-purpose LLM to run exploits in `/browser`.

## What's Included

- [`SKILL.md`](SKILL.md) — Antigravity skill prompt, guardrails, declarative schema, and mode decision matrix
- [`scripts/`](scripts/) — `cm-browser` CLI, Playwright browser recorder (with cursor overlay + side-by-side Attacker View), terminal `.webm` recorder, CodeMender artifact resolver, standalone script emitter, and ephemeral server manager
- [`tests/cm-browser.test.mjs`](tests/cm-browser.test.mjs) — Automated unit + live headless-Chrome E2E test suite (`14` tests)
- [`examples/f399fb98-sidepanel.json`](examples/f399fb98-sidepanel.json) — Example declarative spec using `inspectSource` + `panelLog` side-by-side Attacker View
- [`docs/setup.md`](docs/setup.md) — Teammate onboarding & quick setup guide
- [`docs/detailed-guide.md`](docs/detailed-guide.md) — Full architecture, schema, and security guardrails reference

## Quick Install (Antigravity Skill + `cm-browser` CLI)

```bash
git clone https://github.com/bschmult-g/agy-codemender-recorder.git ~/.gemini/config/skills/cm-browser-exploit
npm install --prefix ~/.gemini/config/skills/cm-browser-exploit
npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg
mkdir -p ~/.local/bin
ln -sf ~/.gemini/config/skills/cm-browser-exploit/scripts/send-to-browser.mjs ~/.local/bin/cm-browser
cm-browser --doctor
npm test --prefix ~/.gemini/config/skills/cm-browser-exploit
```

## Quick Usage

```bash
# Verify prerequisites
cm-browser --doctor

# Browser UI finding with isolated ephemeral server
cm-browser <finding-id> --record --server-cmd "node server/index.js" --ready-path /api/health

# Run cm verify first, then record
cm-browser <finding-id> --verify --record --server-cmd "node server/index.js"

# Server-only / API / CLI finding (terminal .webm)
cm-browser <finding-id> --record-terminal --exec-artifact

# Re-record after patching for side-by-side before/after comparison
cm-browser <finding-id> --record --phase after-fix --server-cmd "node server/index.js"
```
