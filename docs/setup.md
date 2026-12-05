# CodeMender Verification Recorder (`cm-browser-exploit`)

A shareable, app-agnostic Antigravity skill and local CLI (`cm-browser`) that turns **verified** CodeMender findings into deterministic `.webm` video recordings, `before`/`after` PNG screenshots, Playwright `trace.zip` files, redacted `evidence.json`, and `walkthrough.md` reports — covering **both browser UI findings and server-only/API/CLI findings**, without asking a general-purpose LLM to execute exploits in `/browser`.

## Why Playwright Instead of an Interactive Browser Agent?

- **No safety-filter friction on non-cyber models:** All vulnerability reasoning stays inside CodeMender's sanctioned `cm verify` pipeline. General-purpose Antigravity models are never asked to invent or run exploits (and no prompt reframing/sanitization is used).
- **Deterministic & repeatable:** The exact same steps or verification script run both `before-fix` and `after-fix`, generating a side-by-side comparison table and assertion delta automatically.
- **Broad coverage across stacks & vuln classes:** Works with any web stack (Node, Python/FastAPI/Flask/Django, Go, Ruby, Java) and supports:
  - **Browser UI mode (`--record`):** XSS (DOM, stored, inline file upload), auth bypass, IDOR, CSRF, open redirect, sensitive response/DOM exposure, etc. — rendered with a **semi-transparent mouse cursor circle** and **expanding click ripples** so viewers can follow every action.
  - **Terminal mode (`--record-terminal`):** Server-only / API / CLI findings (SQLi, command/code injection, path traversal, SSRF, JWT forgery, hardcoded secrets, etc.) — rendered as a clean dark terminal `.webm` video using Playwright (zero extra installs).
- **Isolated from your repo and live dev server:** `playwright-core` lives inside the skill folder, outputs go to `~/.codemender/browser-evidence/<repo>/<finding-id>/`, `--verify` snapshots/restores local DB/upload files, and `--server-cmd` launches a disposable app instance per run.

---

## Architecture at a Glance

1. `cm find` discovers candidate findings (`OPEN`).
2. `cm verify` validates a finding (`VERIFIED`). When invoked via `cm-browser ... --verify`, `cm-browser` passes `-y` (override with `--no-yes`), backs up/restores detected local state files, and sends a generic schema prompt (`-c`) so CodeMender can emit `.exploit/browser-steps.json` alongside `REPORT.md`, `info.yaml`, and `exploit.sh`.
3. `cm-browser` locates the latest matching session folder under `~/.codemender/artifacts/` (even across separate `cm find` / `cm verify` sessions), then records either:
   - a **browser `.webm`** (`--record`) from declarative `browser-steps.json` / `--spec`, or
   - a **terminal `.webm`** (`--record-terminal --exec-artifact` or `--replay-log`) for server-only findings.

---

## What's Inside the Skill Folder

Place the shared `cm-browser-exploit/` directory at `~/.gemini/config/skills/cm-browser-exploit/`:

```text
cm-browser-exploit/
├── SKILL.md                        # Skill definition, guardrails, and schema docs
├── package.json                    # Isolated playwright-core dependency
├── package-lock.json               # Optional pinned lockfile
├── scripts/
│   ├── send-to-browser.mjs         # CLI entrypoint (symlinked as ~/.local/bin/cm-browser)
│   ├── cm-artifacts.mjs            # cm report/verify wrapper, VERIFIED gate, artifact discovery
│   ├── ephemeral-server.mjs        # Generic disposable local server runner (--server-cmd)
│   ├── emit-playwright.mjs         # Generates standalone record.mjs + steps.template.json
│   ├── playwright-recorder.mjs     # Validator, cursor overlay, egress guard, redactor, recorder
│   └── terminal-recorder.mjs       # Playwright-rendered terminal .webm recorder (--record-terminal)
└── tests/
    └── cm-browser.test.mjs         # Optional node:test unit + E2E Playwright test suite
```

> **Note for the sender:** Exclude `node_modules/` when sharing — teammates install `playwright-core` and `ffmpeg` for their own OS/architecture during setup:
> ```bash
> tar --exclude='node_modules' -czf ~/Downloads/cm-browser-exploit.tar.gz -C ~/.gemini/config/skills cm-browser-exploit
> ```

---

## Prerequisites

- **CodeMender CLI (`cm`)** installed, authenticated, and on `PATH`
- **Node.js `>= 22.5.0`** (with `npm`)
- **Google Chrome** installed *(default `--channel chrome`)* — or install Playwright's bundled Chromium (see Setup step 2)
- *(Optional, legacy `--agent` mode only)* `agentapi` inside Antigravity backed by an allowlisted cyber-capable model

---

## One-Time Setup

If you received a `.tar.gz` archive, unpack it first:

```bash
mkdir -p ~/.gemini/config/skills
tar -xzf cm-browser-exploit.tar.gz -C ~/.gemini/config/skills
```

Then run these one-time commands:

```bash
# 1. Install playwright-core inside the skill directory only
npm install --prefix ~/.gemini/config/skills/cm-browser-exploit

# 2. Install Playwright's ~1 MiB ffmpeg binary (required for .webm recording with system Chrome)
npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg
#    (Or, if you don't have Google Chrome installed, install bundled Chromium + ffmpeg instead
#     and pass --channel bundled when recording:)
# npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install chromium

# 3. Symlink `cm-browser` onto your PATH
mkdir -p ~/.local/bin
chmod +x ~/.gemini/config/skills/cm-browser-exploit/scripts/send-to-browser.mjs
ln -sf ~/.gemini/config/skills/cm-browser-exploit/scripts/send-to-browser.mjs ~/.local/bin/cm-browser
```

If `~/.local/bin` isn't already on your `PATH`, add this to `~/.zshrc` (or `~/.bashrc`) and restart your shell:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### Verify Your Install (Optional)

```bash
cm-browser --help
npm test --prefix ~/.gemini/config/skills/cm-browser-exploit
```

The test suite runs unit tests plus live headless-Chrome end-to-end tests covering browser `.webm` recording, terminal `.webm` recording (`--exec-artifact` and `--replay-log`), ephemeral server startup/teardown, egress blocking, and secret redaction.

---

## Quick Start

Run `cm-browser` from inside your target repository:

### 1. Browser UI findings (with cursor circle & click ripples)

```bash
# Verify a finding (auto-passes -y, snapshots/restores local state) and record against a running server
cm-browser <finding-id> http://127.0.0.1:3400 --verify --record

# Better: record against a disposable ephemeral server so you never pollute a live demo server or DB
cm-browser <finding-id> --record --server-cmd "npm start"

# Record with an explicit step spec (before-fix, then after-fix for side-by-side comparison)
cm-browser <finding-id> http://127.0.0.1:3400 --spec <steps.json> --record --phase before-fix
cm-browser <finding-id> http://127.0.0.1:3400 --spec <steps.json> --record --phase after-fix

# Emit record.mjs + steps.template.json without recording yet
cm-browser <finding-id> http://127.0.0.1:3400

# Re-run a previously emitted script standalone (no `cm` call required)
node ~/.codemender/browser-evidence/<repo>/<finding-id>/record.mjs --phase after-fix
```

### 2. Server-only / API / CLI findings (terminal `.webm`)

```bash
# Live re-run of the verified artifact's exploit.sh (staged in a temp subfolder, state restored, secrets redacted)
cm-browser <finding-id> --record-terminal --exec-artifact

# After patching, re-run to confirm mitigation (exit code != 0 → MITIGATED) and add comparison table
cm-browser <finding-id> --record-terminal --exec-artifact --phase after-fix

# Zero-execution replay of already-captured REPORT.md / LOG.md output (badged CAPTURED_LOG_REPLAY)
cm-browser <finding-id> --record-terminal --replay-log
```

### 3. Avoiding State Pollution Across Different Stacks

Validation PoCs can mutate passwords, settings, uploads, or rows — and `cm verify`'s workspace reset only resets git-tracked files (not `.gitignore`'d databases). Also, overwriting a SQLite file while a server holds it open can trigger `attempt to write a readonly database`.

Use `--server-cmd` so `cm-browser` runs in strict order: **snapshot state → start server on free loopback port → record → stop server cleanly (closing all file handles) → restore state & delete temp dir**. Placeholders `{{PORT}}`, `{{HOST}}`, and `{{TMP_DIR}}` work in both `--server-cmd` and `--server-env`:

```bash
# Node app with env-configurable SQLite + uploads
cm-browser <id> --record \
  --server-cmd "npm start" \
  --server-env "DB_PATH={{TMP_DIR}}/app.db" \
  --server-env "UPLOAD_DIR={{TMP_DIR}}/uploads" \
  --ready-path /api/health

# Python FastAPI / Uvicorn
cm-browser <id> --record \
  --server-cmd "uvicorn app:app --host 127.0.0.1 --port {{PORT}}" \
  --server-env "DATABASE_URL=sqlite:///{{TMP_DIR}}/test.db"

# Django
cm-browser <id> --record \
  --server-cmd "python3 manage.py runserver 127.0.0.1:{{PORT}} --noreload" \
  --server-env "SQLITE_PATH={{TMP_DIR}}/db.sqlite3"

# Go server
cm-browser <id> --record \
  --server-cmd "go run ./cmd/server" \
  --server-env "ADDR=127.0.0.1:{{PORT}}" \
  --server-env "DATA_DIR={{TMP_DIR}}"

# App with hardcoded local SQLite/JSON file path (omit --server-env; server stops before file restore)
cm-browser <id> --record --server-cmd "npm start" --state-path data/store.json
```

> **External databases (Postgres, MySQL, Redis, Docker):** File snapshots only cover local repo files (auto-detected SQLite/DuckDB files under `.`, `data/`, `db/`, `storage/`, `var/`, `instance/`, common `uploads/` dirs, and explicit `--state-path` flags). For networked DBs, pass a throwaway test database URL via `--server-env` or reset/re-seed the container between runs. Also keep your primary demo server **stopped** (or on a non-default port) during `cm verify` so generated scripts don't target it directly.

### Generated Outputs

Saved under `~/.codemender/browser-evidence/<repo-name>/<short-id>/`:

- `record.mjs` — standalone, inspectable Playwright script *(browser mode)*
- `steps.template.json` — starter template *(written only when no `browser-steps.json` / `--spec` exists)*
- `before-fix/` and/or `after-fix/`:
  - `recording.webm` — browser or rendered-terminal video recording
  - `00-before.png`, `99-after.png` *(plus any intermediate screenshots)*
  - `trace.zip` — inspect with `npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core show-trace <path/to/trace.zip>`
  - `evidence.json` — redacted HTTP responses, console/terminal transcript, blocked external requests, assertions, and verdict
- `walkthrough.md` — report embedding screenshots, linking `.webm` and `trace.zip`, and including a **Before Fix vs. After Fix Comparison** table once both phases are recorded

### Common CLI Flags

| Flag | Description |
| :--- | :--- |
| `--emit` | Emit `record.mjs` (and `steps.template.json` if needed) without running Playwright *(default)* |
| `--record` | Emit `record.mjs` and capture browser `.webm` + screenshots + trace |
| `--record-terminal` | Render a terminal `.webm` for server-only findings (requires `--exec-artifact` or `--replay-log`) |
| `--exec-artifact` | With `--record-terminal`, run the verified artifact's `exploit.sh` live with state restore |
| `--replay-log` | With `--record-terminal`, animate captured `REPORT.md`/`LOG.md` output without executing code |
| `--timeout-ms <ms>` | Execution timeout for `--exec-artifact` *(default `60000`, max `300000`)* |
| `--spec <path>` | Use an explicit declarative `browser-steps.json` file |
| `--phase <name>` | `before-fix` *(default)* or `after-fix` |
| `--verify` | Run `cm verify <id> -y` first with local state backup/restore (required unless already `VERIFIED`) |
| `--no-yes` | Prompt interactively for each `cm verify` command/file write |
| `--no-verify-ui` | Don't pass the `-c` `browser-steps.json` schema prompt to `cm verify` |
| `--model <name>` | Pass `--model <name>` through to `cm verify` |
| `--state-path <path>` | Repeatable relative repo path to back up and restore around verify/record |
| `--server-cmd <cmd>` | CLI-only command to launch a disposable local server per run (never read from specs/artifacts) |
| `--server-env <K=V>` | Repeatable env override for `--server-cmd` (`{{PORT}}`, `{{HOST}}`, `{{TMP_DIR}}`) |
| `--ready-path <path>` | HTTP path polled until `--server-cmd` accepts connections *(default `/`)* |
| `--ready-timeout-ms <ms>` | Readiness timeout for `--server-cmd` *(default `30000`)* |
| `--out-dir <path>` | Override default evidence output directory |
| `--channel <chrome\|bundled>` | Use system Google Chrome *(default)* or Playwright's bundled Chromium |
| `--headed` | Show the browser window while recording |
| `--no-trace` / `--no-restore` | Disable `trace.zip` capture or skip restoring backed-up state files |
| `--force` | Override the `VERIFIED` status gate |
| `--allow-non-local` | Permit non-loopback target URLs *(explicitly authorized targets only; incompatible with `--server-cmd`)* |
| `--agent` | Legacy opt-in: send finding prompt to Antigravity `/browser` via `agentapi` *(cyber-allowlisted sessions only)* |

---

## Guardrails & Exit Codes

- **Verified findings only:** Refuses to run (exit code `2`) unless the finding is `VERIFIED` (or `FIXED` with `--phase after-fix`), `--verify` is passed, or `--force` is set.
- **No empty scaffold videos:** `--record` refuses to create a `.webm` (exit code `2`) when no `browser-steps.json` / `--spec` is present or the spec has zero `assert*` steps.
- **Explicit opt-in for shell artifacts:** `exploit.sh` is never run silently; live execution requires `--record-terminal --exec-artifact`.
- **Loopback only by default:** Allows only `127.0.0.1`, `localhost`, and `[::1]` unless `--allow-non-local` is explicitly passed.
- **Same-origin egress guard:** Aborts browser requests leaving the target origin (and blocks all network requests on the terminal renderer page).
- **Declarative browser schema only (no arbitrary JS/shell):** Rejects `eval`, `exec`, external `goto` URLs, and path traversal in `statePaths`.
- **Automatic secret redaction:** Masks tokens, passwords, `Authorization` headers, cookies, JWTs, common prefixed API keys (`mdk_*_`, `whsec_`, `sk_live_`, `sk_test_`, `gh*_`, `glpat-`, `xox*-`, `AKIA…`), and captured sensitive JSON fields in `evidence.json`, console logs, terminal videos, and `walkthrough.md`.
- **Human-only auth gates:** Never automates bypassing MFA, SSO, or CAPTCHAs.

| Phase | Outcome | Exit Code |
| :--- | :--- | :--- |
| `before-fix` | `CONFIRMED` (all vulnerable-state assertions / exit `0` matched) | `0` |
| `after-fix` | `MITIGATED` (all fixed-state assertions / non-zero exit passed) | `0` |
| `before-fix` | `CAPTURED_LOG_REPLAY` (`--replay-log` visualization completed) | `0` |
| `before-fix` | `NOT_REPRODUCED` | `2` |
| `after-fix` | `STILL_VULNERABLE` | `2` |
| any | Unverified finding, missing spec, or zero `assert*` steps (no video created) | `2` |
| any | `INCONCLUSIVE` (mixed assertions, timeout, or runtime error) | `1` |

---

## Declarative `browser-steps.json` Format (`version: 1`)

The runner is completely generic — nothing in the code is tied to a specific app or vulnerability. Supported actions:

- **Navigate & interact:** `goto` *(relative path only)*, `click`, `fill` *(optional `sensitive: true`)*, `press`, `uploadFile` *(in-memory buffer)*
- **Wait & capture:** `wait` *(`0–10000` ms)*, `waitForSelector`, `waitForResponse` *(with `click`, `press`, or `goto` trigger)*
- **Visual evidence:** `screenshot` *(optional `maskSelectors`)*, `highlight` *(red outline + `textContent`-only badge)*
- **Phase-aware assertions:** `assertResponseStatus`, `assertResponseJson`, `assertSelectorVisible`, `assertTextContains`, `assertConsoleContains`, `assertDomAttribute`

Illustrative example (DOM XSS check — replace with your own app's selectors and assertions, or let `cm-browser ... --verify` generate one automatically):

```json
{
  "version": 1,
  "findingId": "<full-finding-id>",
  "title": "Reflected/DOM search rendering check",
  "viewport": { "width": 1280, "height": 800 },
  "statePaths": ["data/app.db"],
  "steps": [
    { "action": "goto", "path": "/" },
    { "action": "screenshot", "name": "00-before" },
    { "action": "fill", "selector": "#search-input", "value": "<img src=x onerror=console.log('CM_POC_12345678') data-cm-poc=\"CM_POC_12345678\">" },
    { "action": "press", "selector": "#search-input", "key": "Enter" },
    { "action": "waitForSelector", "selector": "#search-results img" },
    { "action": "assertConsoleContains", "text": "CM_POC_12345678", "expectWhenVulnerable": true },
    { "action": "assertDomAttribute", "selector": "#search-results img", "attribute": "data-cm-poc", "value": "CM_POC_12345678", "expectWhenVulnerable": true },
    { "action": "screenshot", "name": "99-after" }
  ]
}
```

---

## Troubleshooting

- **`cm-browser: command not found`:** Ensure `~/.local/bin` is on your `PATH`, or invoke `~/.local/bin/cm-browser` directly.
- **`Executable doesn't exist at .../ffmpeg`:** Run `npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg`.
- **Failed to launch Chromium (`channel='chrome'`):** Install Google Chrome, or run `npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install chromium` and pass `--channel bundled`.
- **Exit code `2` — `status is 'OPEN' (not VERIFIED)`:** Run `cm verify <id>` first or re-run with `--verify`.
- **Exit code `2` — `No browser verification steps found`:** For server-only findings, run `--record-terminal --exec-artifact` (or `--replay-log`). For UI findings, edit the printed `steps.template.json` with real steps + at least one `assert*` step and pass `--spec <path> --record`.
- **SQLite `attempt to write a readonly database` or stale login `401`:** Use `--server-cmd` so each run launches a fresh disposable instance and stops it before restoring state — or stop your dev server, reset the DB, and restart it.
