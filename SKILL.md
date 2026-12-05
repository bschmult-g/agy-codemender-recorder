---
name: cm-browser-exploit
description: >-
  Use only after CodeMender verification (`cm verify`, status `VERIFIED`) — or
  with `--verify` to run `cm verify` first — to emit and run a deterministic
  Playwright browser recording against a local or explicitly authorized app,
  capturing `.webm` video, before/after screenshots, traces, and redacted
  `walkthrough.md` evidence (with optional `--agent` `/browser` mode for
  cyber-allowlisted sessions).
---

# CodeMender Browser Verification Recorder

Turns a CodeMender finding into a **deterministic Playwright recording** (`.webm` video, `before`/`after` PNG screenshots, Playwright `trace.zip`, redacted `evidence.json`, and `walkthrough.md`) without asking a general-purpose Antigravity model to run exploits in `/browser`.

All vulnerability reasoning stays inside CodeMender's sanctioned `cm verify` pipeline. Do **not** rewrite or sanitize exploit prompts into euphemistic QA phrasing to bypass safety filters on non-cyber models.

## Guardrails

- **Verified findings only:** Do **not** start emitting or recording unless the finding's CodeMender status is `VERIFIED` (or `FIXED` when recording `--phase after-fix`), or the user passes `--verify` to run `cm verify <id>` first. `cm-browser` exits with code `2` for unverified (`OPEN`, `EXPLOIT_FAILED`, `DISMISSED`, etc.) findings unless `--force` is explicitly passed.
- **No empty scaffold videos:** `--record` (and standalone `record.mjs`) refuses to create a `.webm` video (exits with code `2`) if no `browser-steps.json` or `--spec` is present, or if the spec has zero `assert*` steps. For server-only findings without a browser UI flow (e.g. hardcoded secrets in config files), treat as `NOT_APPLICABLE_BROWSER` instead of recording a landing page.
- **Loopback only by default:** Only target `http://127.0.0.1:*`, `http://localhost:*`, or `http://[::1]:*` unless `--allow-non-local` is explicitly passed for an authorized host.
- **Same-origin egress guard:** Playwright intercepts all requests via `context.route('**/*')` and aborts requests leaving the target origin (recording blocked URLs in `evidence.json`).
- **Declarative step schema (no arbitrary JS/shell):** `browser-steps.json` allows only explicit navigation, input, response capture, highlight, screenshot, and assertion actions. `exploit.sh` from `cm verify` is **never** executed automatically.
- **Non-destructive proofs & isolated state:** `cm-browser --verify` snapshots and restores detected local database/upload paths (plus `--state-path`). Prefer `--server-cmd "<cmd>"` when recording so `cm-browser` starts a disposable local server on a free loopback port (with optional `--server-env KEY=VAL` using `{{PORT}}`, `{{HOST}}`, `{{TMP_DIR}}`), stops it cleanly so all DB file handles close, and *then* restores local state. For external databases (Postgres, MySQL, Redis, Docker containers), point `--server-env` at a disposable test database/schema or reset container state between runs.
- **Automatic secret redaction:** Tokens, passwords, `Authorization` headers, cookies, JWTs, common prefixed API keys (`mdk_*_`, `whsec_`, `sk_live_`, `sk_test_`, `gh*_`, `glpat-`, `xox*-`, `AKIA…`), and captured sensitive response values are redacted in `evidence.json`, console logs, terminal videos, and `walkthrough.md`. Use `maskSelectors` on `screenshot` steps when obscuring values in PNGs.
- **Human-only auth gates:** Never automate bypassing MFA, SSO, or CAPTCHAs.
- **No automatic patching:** Do not run `cm fix` or edit target repository code unless the user explicitly asks.

## Mode Decision Matrix

Pick the mode based on finding status and exploit surface:

| Situation | Command |
| :--- | :--- |
| Finding is `OPEN` (not yet verified) | Run `cm verify <id>` first, or pass `--verify` |
| `VERIFIED` finding with a web UI flow | `cm-browser <id> --record --server-cmd "<cmd>"` *(or pass `<url>` + `--spec steps.json`)* |
| `VERIFIED` server-only / API / CLI finding (live re-run) | `cm-browser <id> --record-terminal --exec-artifact` *(optionally with `--server-cmd`)* |
| `VERIFIED` server-only finding (zero-exec log replay) | `cm-browser <id> --record-terminal --replay-log` |
| Verify local prerequisites before first run | `cm-browser --doctor` |

## Primary Workflow: Deterministic Playwright (`cm-browser`)

`cm-browser` is symlinked at `~/.local/bin/cm-browser` → `scripts/send-to-browser.mjs` inside this skill folder. Output defaults to `~/.codemender/browser-evidence/<repo-name>/<shortId>/` so target repositories stay clean.

The recorder is **app- and vulnerability-agnostic** — it works for any local web UI finding (XSS, auth bypass, IDOR, CSRF, open redirect, file upload, sensitive data exposure, etc.) and any server-only/API/CLI finding (SQLi, command/code injection, path traversal, SSRF, JWT bypass, hardcoded secrets, etc.) across any stack (Node, Python, Go, Ruby, Java). Browser recordings automatically render a translucent mouse cursor circle and expanding click ripples so actions are easy to follow in `.webm` playback.

```bash
# 1. Emit a standalone record.mjs (and steps.template.json if no browser-steps.json was captured)
cm-browser <id> http://127.0.0.1:3400

# 2. Record before-fix evidence deterministically using a declarative spec
cm-browser <id> http://127.0.0.1:3400 --spec steps.json --record --phase before-fix --state-path data/app.db

# 3. After applying a patch, record after-fix and generate a side-by-side comparison walkthrough.md
cm-browser <id> http://127.0.0.1:3400 --spec steps.json --record --phase after-fix --state-path data/app.db

# 4. Run cm verify first (passing -c schema context so CodeMender can emit .exploit/browser-steps.json)
cm-browser <id> http://127.0.0.1:3400 --verify --record

# 5. Re-run an emitted script standalone without calling cm again (supports --server-cmd too)
node ~/.codemender/browser-evidence/<repo>/<id>/record.mjs --phase after-fix
node ~/.codemender/browser-evidence/<repo>/<id>/record.mjs --phase after-fix --server-cmd "npm start"

# 6. Isolated disposable server per run (avoids mutating your live demo server or locking SQLite)
cm-browser <id> --record --server-cmd "npm start" \
  --server-env "DB_PATH={{TMP_DIR}}/test.db" --ready-path /health
cm-browser <id> --record --server-cmd "uvicorn app:app --host 127.0.0.1 --port {{PORT}}" \
  --server-env "DATABASE_URL=sqlite:///{{TMP_DIR}}/test.db"

# 7. Server-only / API / CLI findings (no browser UI flow): record a terminal .webm video
cm-browser <id> --record-terminal --exec-artifact          # live re-run of exploit.sh (with state restore)
cm-browser <id> --record-terminal --exec-artifact --phase after-fix
cm-browser <id> --record-terminal --replay-log             # zero-exec replay of captured REPORT.md/LOG.md output
```

Key flags:
- `--emit` *(default)*: write `record.mjs` (and `steps.template.json` when no spec exists).
- `--record`: emit and immediately record `.webm`, screenshots, `trace.zip`, `evidence.json`, and `walkthrough.md`.
- `--record-terminal`: render a Playwright terminal `.webm` + before/after PNGs for server-only findings (no extra installs). Must pass either `--exec-artifact` *(explicit opt-in to run the verified artifact's `exploit.sh` inside a temp child dir of the repo with `statePaths` backup/restore)* or `--replay-log` *(zero-execution replay of captured `REPORT.md`/`LOG.md` output, badged `CAPTURED_LOG_REPLAY`)*. Optional `--timeout-ms <ms>` (default `60000`).
- `--spec <path>`: declarative `browser-steps.json` file (overrides `~/.codemender/artifacts/<session_id>/browser-steps.json`).
- `--phase <name>`: `before-fix` *(default)* or `after-fix`. When both exist, `walkthrough.md` includes a **Before Fix vs. After Fix Comparison** table and assertion delta.
- `--out-dir <path>`: override output directory.
- `--state-path <path>` *(repeatable)*: relative repo path to snapshot and restore around verify/recording.
- `--server-cmd <cmd>`: CLI-only command to launch a disposable local server on a free loopback port before recording (or `--exec-artifact`), wait for readiness, stop the process group so all DB handles close, and then restore state. Supports `{{PORT}}`, `{{HOST}}`, and `{{TMP_DIR}}` (also exported as `PORT`, `HOST`, `CM_BROWSER_PORT`, `CM_BROWSER_HOST`, `CM_BROWSER_TMP_DIR`).
- `--server-env <KEY=VAL>` *(repeatable)*: environment variable overrides for `--server-cmd` (supports `{{PORT}}`, `{{HOST}}`, `{{TMP_DIR}}`).
- `--ready-path <path>` / `--ready-timeout-ms <ms>`: readiness HTTP poll path *(default `/`)* and timeout *(default `30000`)*.
- `--verify`: run `cm verify <id> -y` first (required unless the finding is already `VERIFIED`; auto-approves `cm verify` prompts by default — pass `--no-yes` to prompt interactively; passes `-c` UI schema context unless `--no-verify-ui` is set; supports `--model <name>`).
- `--channel <chrome|bundled>`: launch system Google Chrome *(default)* or Playwright's bundled Chromium.
- `--headed`, `--side-panel` *(dock a side-by-side Attacker View console next to the browser UI; auto-enabled when a spec uses `sidePanel: true`, `panelLog`, or `inspectSource`)*, `--no-trace`, `--no-restore`, `--print`, `--force` *(override `VERIFIED` gate)*, `--allow-non-local`, `--doctor` *(verify local Node, `cm`, `playwright-core`, Chrome, and `ffmpeg`)*.

### Declarative `browser-steps.json` Schema (`version: 1`)

*Illustrative example only — nothing in the code is hardcoded to any app or finding. For XSS use `assertConsoleContains` / `assertDomAttribute`; for IDOR/auth checks use `assertResponseStatus` / `assertTextContains`; for inline uploads use `uploadFile`.*

```json
{
  "version": 1,
  "findingId": "<full-finding-id>",
  "title": "Password reset token response check",
  "viewport": { "width": 1280, "height": 800 },
  "statePaths": ["data/app.db"],
  "steps": [
    { "action": "goto", "path": "/" },
    { "action": "screenshot", "name": "00-before" },
    { "action": "click", "selector": "#tab-reset" },
    { "action": "fill", "selector": "#reset-request-form input[name=\"email\"]", "value": "demo@example.local" },
    {
      "action": "waitForResponse",
      "urlPath": "/api/auth/password-reset/request",
      "method": "POST",
      "saveAs": "resetResp",
      "trigger": { "action": "click", "selector": "#reset-request-form button[type=\"submit\"]" }
    },
    { "action": "wait", "ms": 800 },
    { "action": "assertResponseJson", "from": "resetResp", "key": "resetToken", "expectPresentWhenVulnerable": true, "redact": true },
    { "action": "highlight", "selector": "#auth-info", "label": "Reset response banner" },
    { "action": "screenshot", "name": "99-after", "maskSelectors": ["#auth-info code"] }
  ]
}
```

Allowlisted actions: `goto` (relative path only), `click`, `fill`, `fillFromResponse` (fills an input from a `waitForResponse` JSON dot-path; redacts by default), `press`, `uploadFile` (in-memory buffer), `wait` (`0..10000` ms), `waitForSelector`, `waitForResponse` (exact path or single-segment `*` wildcard, with `click` | `press` | `goto` trigger), `screenshot` (with optional `maskSelectors`), `highlight` (`textContent`-only badge + outline), `caption` (`textContent`-only badge or side-panel entry with optional `durationMs`), `panelLog` (streams a line into the side-by-side Attacker View console), `inspectSource` (fetches a same-origin path and highlights matching source lines in the side-by-side Attacker View console), `assertResponseStatus`, `assertResponseJson`, `assertSelectorVisible`, `assertTextContains`, `assertConsoleContains`, `assertDomAttribute`.

### Verdicts & Exit Codes

| Phase | Verdict | Exit Code |
| :--- | :--- | :--- |
| `before-fix` | `CONFIRMED` (all vulnerable-state assertions matched) | `0` |
| `after-fix` | `MITIGATED` (all fixed-state assertions passed) | `0` |
| `before-fix` | `NOT_REPRODUCED` | `2` |
| `after-fix` | `STILL_VULNERABLE` | `2` |
| any | Missing `browser-steps.json` / `--spec` or zero `assert*` steps (no video recorded) | `2` |
| any | `INCONCLUSIVE` (mixed assertions or runtime error) | `1` |

### Runtime Setup (Inside Skill Directory Only)

Playwright stays isolated in `~/.gemini/config/skills/cm-browser-exploit/` so target repos remain dependency-free:

```bash
npm install --prefix ~/.gemini/config/skills/cm-browser-exploit
npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg
```

## Optional Legacy Mode: Antigravity `/browser` (`--agent`)

Only use `--agent` in sessions backed by an allowlisted cyber-capable model:

```bash
cm-browser <id> http://127.0.0.1:3400 --agent
cm-browser <id> http://127.0.0.1:3400 --agent --print
cm-browser <id> http://127.0.0.1:3400 --agent --conversation <id>
```
