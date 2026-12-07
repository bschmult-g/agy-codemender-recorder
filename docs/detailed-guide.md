# `cm-browser-exploit` — Detailed Technical & Operational Guide

> **Note:** Experimental, as-is sample skill and CLI for testing with CodeMender—not an officially supported Google Cloud product. Always run against local or explicitly authorized non-production environments.

A complete technical reference covering what was built, why each design decision was made, how browser and terminal recordings work, how app-agnostic state/server isolation works across stacks, security guardrails, CLI and schema specs, verification results, and known limitations.

> **Companion doc:** For a shorter, teammate-facing onboarding guide (zero personal paths), see `cm-browser-exploit-setup.md` in this same folder.

---

## 1. Background & Design Decision

Previously, `cm-browser` sent a CodeMender finding's title, CWE, analysis, and a truncated `cm report --artifacts` file listing to Antigravity's `/browser` agent via `agentapi`. Without allowlisted cyber-permissive models in Antigravity, general-purpose models hit safety filters and refused to execute exploit flows—and agent-driven recordings were non-deterministic.

Two alternatives were evaluated:

| Approach | Outcome | Why |
| :--- | :--- | :--- |
| **Prompt sanitization / reframing** (disguising exploit prompts as neutral QA steps to avoid safety filters on non-cyber models) | **Rejected / not built** | Reframing exploit instructions to evade safety filters is filter evasion rather than using the sanctioned cyber-allowlisted model path. It is also brittle: models evaluate semantic intent rather than keywords alone, producing inconsistent refusals and non-repeatable runs. |
| **Deterministic Playwright recording** (browser UI + rendered terminal `.webm`) | **Built** | Keeps vulnerability reasoning inside CodeMender's sanctioned `cm verify` pipeline (which supports allowlisted cyber models and `-c/--context`). Recording is deterministic, repeatable (`before-fix` vs `after-fix`), fast, and requires zero general-purpose LLM exploit prompting. |

The legacy `agentapi` prompt workflow remains available strictly behind explicit `--agent` opt-in for sessions backed by an allowlisted cyber-capable model.

---

## 2. High-Level Architecture

```mermaid
flowchart TB
    CM_FIND["cm find (OPEN findings)"] --> CM_VERIFY["cm verify &lt;id&gt; -y -c &lt;UI schema&gt;<br/>(wrapped in withStateBackup)"]
    CM_VERIFY --> ART["~/.codemender/artifacts/&lt;session_id&gt;/<br/>info.yaml · REPORT.md · LOG.md · exploit.sh · browser-steps.json?"]
    CM_RPT["cm report -y -f json --plain"] --> CLI["cm-browser<br/>(scripts/send-to-browser.mjs)"]
    ART -->|"cross-session rank scan"| CLI
    SPEC["--spec &lt;steps.json&gt;<br/>(optional manual recipe)"] --> CLI

    CLI --> GATE{"VERIFIED gate<br/>(or FIXED + after-fix,<br/>or --force)"}
    GATE -->|"fail"| EXIT2["Exit 2 (no video created)"]

    GATE -->|"--emit (default)"| EMIT["emit-playwright.mjs<br/>record.mjs + steps.template.json"]
    GATE -->|"--record"| ISO1["Outer withStateBackup<br/>→ optional withEphemeralServer"]
    ISO1 --> PW["playwright-recorder.mjs<br/>16 declarative actions + cursor overlay<br/>+ same-origin egress guard + redaction"]

    GATE -->|"--record-terminal --exec-artifact"| ISO2["Outer withStateBackup<br/>→ optional withEphemeralServer"]
    ISO2 --> TERM1["terminal-recorder.mjs (live)<br/>staged .cm-browser-exec-* → bash exploit.sh<br/>→ dark terminal HTML on about:blank"]

    GATE -->|"--record-terminal --replay-log"| TERM2["terminal-recorder.mjs (no-exec)<br/>REPORT.md / LOG.md transcript<br/>→ badged CAPTURED_LOG_REPLAY"]

    PW --> OUT["~/.codemender/browser-evidence/&lt;repo&gt;/&lt;shortId&gt;/<br/>before-fix/ · after-fix/ · walkthrough.md"]
    TERM1 --> OUT
    TERM2 --> OUT

    GATE -. "--agent (explicit opt-in)" .-> AGY["agentapi → Antigravity /browser"]
```

### Design Principle: App- & Vulnerability-Agnostic

Nothing in the executable code is hardcoded to any repository, framework, environment variable, or vulnerability class:
- **Browser UI mode (`--record`):** Handles DOM/stored/file-upload XSS, authentication bypass, IDOR, CSRF, open redirect, sensitive response/DOM disclosure, missing access controls, etc.
- **Terminal mode (`--record-terminal`):** Handles server-only, API, and CLI findings such as hardcoded secrets, JWT forgery, SQL injection, command/code injection, path traversal, SSRF, prototype pollution, deserialization, etc.
- **Stacks:** Works with Node.js, Python (FastAPI/Flask/Django), Go, Ruby, Java, or any local HTTP server or CLI script.

---

## 3. Repository & File Inventory

All code lives inside `~/.gemini/config/skills/cm-browser-exploit/` so target repositories remain clean and dependency-free. The CLI symlink is `~/.local/bin/cm-browser` → `~/.gemini/config/skills/cm-browser-exploit/scripts/send-to-browser.mjs`.

| File | Purpose & Key Exports |
| :--- | :--- |
| `SKILL.md` | Skill frontmatter, guardrails, workflows, schema docs, and exit codes. Portable (all literal user home paths removed). |
| `package.json` / `package-lock.json` | Isolated ESM package (`cm-browser-recorder` `v0.2.0`, `node >= 22.5.0`). Single runtime dependency: `playwright-core` (`^1.52.0`). `npm test` runs `node --test tests/*.test.mjs`. |
| `scripts/send-to-browser.mjs` | Executable CLI entrypoint (`cm-browser`). Parses flags, rejects conflicting option combos, enforces the `VERIFIED` status gate, wraps `cm verify` in `withStateBackup`, coordinates outer `withStateBackup` + `withEphemeralServer`, refuses empty/zero-assertion browser recordings, and dispatches `--emit`, `--record`, `--record-terminal`, or `--agent`. |
| `scripts/cm-artifacts.mjs` | CodeMender CLI & artifact integration: `CM_VERIFY_UI_CONTEXT`, `parseCmReportJson`, `runCmReport`, `runCmVerify`, `resolveFinding`, `checkFindingEligibility`, `parseSimpleYaml`, `extractEndpointHints`, `readCmArtifactsSummary`, `detectLocalStatePaths`, `resolveSessionArtifacts`. |
| `scripts/ephemeral-server.mjs` | Generic disposable server manager: `parseServerEnvEntries`, `expandPlaceholders`, `allocateFreePort`, `isUrlReachable`, `withEphemeralServer` (plus internal process-group shutdown `SIGTERM` → `3s` grace → `SIGKILL`). |
| `scripts/emit-playwright.mjs` | Standalone script generator: `buildScaffoldSpec`, `buildEmittedScriptSource`, `emitPlaywrightFiles`. Emits executable `record.mjs` (`0755`) and `steps.template.json` (when no spec exists). |
| `scripts/playwright-recorder.mjs` | Core browser recorder & shared helpers: `LOOPBACK_HOSTS`, `validateTargetUrl`, `validatePhase`, `redactSecretString`, `redactText`, `redactValue`, `redactHeaders`, `getByDotPath`, `validateStepSpec`, `resolveSafeStatePath`, `withStateBackup`, `isAllowedRequestUrl`, `renderWalkthrough`, `loadChromium`, `runRecording`. Also injects the translucent mouse cursor circle and click ripple overlay. |
| `scripts/terminal-recorder.mjs` | Playwright-rendered terminal `.webm` recorder: `extractCapturedTranscript`, `runTerminalRecording`. Supports live `terminal-exec` (`--exec-artifact`) and zero-exec `terminal-replay` (`--replay-log`). |
| `tests/cm-browser.test.mjs` | 11 `node:test` unit and live headless-Chrome end-to-end tests. |

### Installed Local Runtime Binaries
- `playwright-core` inside `~/.gemini/config/skills/cm-browser-exploit/node_modules/`
- Playwright `ffmpeg` build `v1011` (`~1 MiB`) in `~/Library/Caches/ms-playwright/ffmpeg-1011` (required by Playwright's `recordVideo` even when using system Chrome)
- Reuses `/Applications/Google Chrome.app` via `channel: 'chrome'` *(alternative: `npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install chromium` and run with `--channel bundled`)*

---

## 4. Deep Dive Into Key Subsystems

### 4.1 CodeMender Report Parsing & Cross-Session Artifact Discovery (`cm-artifacts.mjs`)

Two real-world `cm` CLI behaviors were discovered and handled:
1. **Noisy `cm report` output & interactive update prompt:**
   - `runCmReport()` passes `-y` (`cm report -y -f json --plain`) with `stdio: ['ignore', 'pipe', 'pipe']` so release-update checks (`Update now? [y/N]:`) never stall execution.
   - `parseCmReportJson()` uses a string-aware bracket-depth scanner (`findJsonArraySlice`) rather than `indexOf('[')` / `lastIndexOf(']')`, so leading or trailing log lines like `2026-12-04 [INFO] Session log: ...` and brackets inside JSON strings do not break parsing.
2. **Cross-session artifact layout & CWE-only `info.yaml` IDs:**
   - `cm verify` writes verification artifacts into a **new** directory under `~/.codemender/artifacts/<new_session_id>/`, while `finding.session_id` in `cm report -f json` can remain pinned to an older session directory.
   - Some `cm verify` runs put the CWE (e.g., `"CWE-798"`) in `info.yaml`'s `vulnerability_id` instead of the finding UUID.
   - `resolveSessionArtifacts()` scans all direct subdirectories of `~/.codemender/artifacts/` (realpath-checked against prefix traversal) and ranks candidates:
     - **Rank 3 (highest):** Contains `browser-steps.json` whose `findingId` matches `finding.finding_id`.
     - **Rank 2:** Contains `info.yaml` whose `vulnerability_id` matches `finding.finding_id`.
     - **Rank 1:** Contains `info.yaml` whose `vulnerability_title` matches `finding.title` (case-insensitive trimmed), provided `vulnerability_id` is absent, a CWE (`/^CWE-\d+$/i`), or matches `finding.finding_id` (a conflicting UUID is never matched).
     - **Tie-breakers:** Prefer directories containing `browser-steps.json`, then newest `mtimeMs`.
   - When `--verify` is passed (and neither `--agent` nor `--no-verify-ui` is set), `runCmVerify()` passes `-y` by default (override with `--no-yes`) and `-c <CM_VERIFY_UI_CONTEXT>`, instructing CodeMender's own verification agent to also write a declarative `.exploit/browser-steps.json` when the finding is web-accessible.

### 4.2 Eligibility & Empty-Video Gates (`cm-artifacts.mjs`, `send-to-browser.mjs`, `emit-playwright.mjs`)

1. **`VERIFIED` status gate (`checkFindingEligibility`):**
   - `VERIFIED` → allowed.
   - `FIXED` → allowed **only** when `--phase after-fix` (and `--verify` was not just run); rejected on `before-fix` with a hint to pass `--phase after-fix`.
   - `OPEN`, `EXPLOIT_FAILED`, `DISMISSED`, `REOPENED`, `UNKNOWN` → rejected with **exit code `2`** before emitting or recording (suggests `cm verify <id>`, `--verify`, or `--force`).
2. **No empty landing-page scaffold videos:**
   - `--record` refuses to launch Playwright or create a `.webm` (**exit code `2`**) if no `browser-steps.json` or `--spec` was found (`isScaffold`), printing the matched artifact directory, generated `steps.template.json`, and exact `--record-terminal` commands for server-only findings.
   - Both `--record` and standalone `record.mjs` also refuse to record (**exit code `2`**) if the spec contains **zero `assert*` steps**.
   - `SCAFFOLD_RECORDED` exits with code **`2`** (never `0`).

### 4.3 Browser Recording & Visual Cursor Overlay (`playwright-recorder.mjs`)

- **Mouse cursor circle & click ripples:** Injected via `context.addInitScript(installCursorOverlayScript)` (zero `innerHTML`, `pointer-events: none`, `aria-hidden="true"`):
  - `26px` translucent red circle (`#__cm_browser_cursor__`) with red border and crisp white outer halo (`box-shadow: 0 0 0 2px rgba(255, 255, 255, 0.7)`) for contrast on both light and dark UIs.
  - Starts with `opacity: 0` until the first `pointermove` so `00-before.png` has no stray dot at `(0, 0)`.
  - Smooth cursor travel (`page.mouse.move(cx, cy, { steps: 10 })`) before every `click`, `fill`, and `press` (including `waitForResponse` triggers).
  - Expanding ripple animation on `pointerdown` (`scale(0.8)` → `scale(2.4)` over `360ms`, fading out and self-removing after `400ms`), with short visual beats (`160ms` after `click`, `120ms` after `fill`, `400ms` tail pause before closing context).
- **Automatic before/after screenshots:** Guarantees `00-before.png` (after first `goto` if no explicit `00-before`/`before` screenshot step exists) and `99-after.png` (at the end if the last step isn't a screenshot). Captures `error-state.png` on timeout/failure.
- **Native `.webm` & Playwright trace:** Saves `recording.webm` (renamed from Playwright's random hash file after `context.close()` flushes the stream) and `trace.zip` (disable with `--no-trace`).
- **Same-origin egress guard:** `context.route('**/*', ...)` allows only `about:`, `blob:`, `data:`, and requests whose `origin === targetOrigin` (and loopback hostname unless `--allow-non-local`). External requests (e.g., Google Fonts or open-redirect targets) are aborted with `blockedbyclient` and recorded under `blockedRequests` in `evidence.json` and `walkthrough.md`.
- **Automatic comparison walkthrough (`renderWalkthrough`):** Writes `walkthrough.md` for each finding. Whenever both `before-fix/evidence.json` and `after-fix/evidence.json` exist in `<out-dir>`, automatically adds a **Before Fix vs. After Fix Comparison** table and an **Assertion Delta** table.

### 4.4 Declarative `browser-steps.json` Schema (`version: 1`)

Strictly allowlisted — rejects unknown actions (`evaluate`, `exec`, `shell`, etc.), external or protocol-relative `goto` URLs (`https://...`, `//...`, `javascript:...`), `..` or absolute `statePaths`, invalid screenshot names, `wait > 10000ms`, `timeoutMs` outside `100..30000ms`, uploads `> 1 MB`, and `__proto__`/`constructor`/`prototype` JSON dot-paths.

| Action | Required Fields | Optional Fields | Notes |
| :--- | :--- | :--- | :--- |
| `goto` | `path` | — | Relative path only (`/`, `#`, or `?`). |
| `click` | `selector` | `timeoutMs` | Glides cursor, clicks, ripples, waits `160ms`. |
| `fill` | `selector`, `value` | `sensitive`, `timeoutMs` | Glides cursor, clicks to focus, fills, waits `120ms`. If `sensitive: true`, masks value in logs and dynamic redaction list. |
| `press` | `selector`, `key` | `timeoutMs` | Glides cursor, presses key (e.g. `Enter`). |
| `uploadFile` | `selector`, `filename`, `mimeType`, `content` | `timeoutMs` | In-memory UTF-8 buffer via `setInputFiles` (safe basename only, no host file reads). |
| `wait` | `ms` | — | Clamped `0..10000` ms. |
| `waitForSelector` | `selector` | `state`, `timeoutMs` | `state`: `visible` *(default)*, `attached`, `hidden`, `detached`. |
| `waitForResponse` | `urlPath`, `saveAs`, `trigger` | `method`, `timeoutMs` | Registers listener before firing `trigger` (`click`, `press`, or `goto`). Raw JSON kept in memory only; redacted copy saved to `evidence.json`. |
| `screenshot` | `name` | `fullPage`, `maskSelectors` | `name` matches `/^[a-z0-9_-]{1,64}$/i`. `maskSelectors` uses Playwright's native visual mask overlay. |
| `highlight` | `selector` | `label` | Red `3px` outline + fixed dark bottom-right badge using `textContent` only (never `innerHTML`). |
| `assertResponseStatus` | `from`, `statusWhenVulnerable` | `statusWhenFixed`, `description` | `after-fix` checks `=== statusWhenFixed` if provided, otherwise `!== statusWhenVulnerable`. |
| `assertResponseJson` | `from`, `key` | `expectPresentWhenVulnerable`, `equalsWhenVulnerable`, `redact`, `description` | Safe own-property dot-path lookup. When `redact` is true *(default)*, captured string (`>= 4` chars) is added to dynamic secret scrubbing across console/errors/markdown. |
| `assertSelectorVisible` | `selector` | `expectWhenVulnerable`, `timeoutMs`, `description` | Checks visibility via `locator.isVisible()`. |
| `assertTextContains` | `selector`, `text` | `expectWhenVulnerable`, `description` | Substring check on `textContent`. |
| `assertConsoleContains` | `text` | `expectWhenVulnerable`, `description` | Checks captured browser console messages (useful for XSS canaries like `CM_POC_<short8>`). |
| `assertDomAttribute` | `selector`, `attribute` | `value`, `expectWhenVulnerable`, `description` | Checks attribute existence or exact match (e.g. `data-cm-poc`). |

### 4.5 Terminal `.webm` Recorder (`terminal-recorder.mjs`)

For server-only, API, and CLI findings with no browser UI flow, `--record-terminal` renders a `1280x720` macOS-style dark terminal UI on `about:blank` via Playwright (zero extra binaries required; `asciinema`/`agg`/`vhs` are not needed).

Two **explicit opt-in** modes (passing neither or both exits with an error):
1. **`--exec-artifact` (live execution):**
   - Copies only top-level **regular files** (never symlinks, skips `.log` and `manifest.json`, capped at `2 MB`/file and `8 MB` total) from the matched `~/.codemender/artifacts/<session_id>/` into a temp direct child folder `<repo>/.cm-browser-exec-<rand>/` (because CodeMender's `exploit.sh` resolves `REPO_ROOT="${SCRIPT_DIR}/.."`).
   - Executes `spawn('bash', [stagedExploit])` detached (`shell: false`), capturing up to `512 KB` of stdout/stderr with configurable timeout (`--timeout-ms`, default `60000`, range `1000..300000`). Kills the full process group on timeout.
   - Removes `.cm-browser-exec-<rand>/` in `finally` and wraps the run inside `withStateBackup`.
   - Verdicts: `before-fix` exit `0` → `CONFIRMED` (else `NOT_REPRODUCED`); `after-fix` exit `!= 0` → `MITIGATED` (else `STILL_VULNERABLE`); timeout → `INCONCLUSIVE`.
   - Uses the same `evidence.json` schema as browser recordings, so `walkthrough.md` automatically produces **Before Fix vs. After Fix Comparison** tables when both phases are recorded.
2. **`--replay-log` (zero-execution replay):**
   - Never runs any script. Extracts the longest reproduction fenced block from `REPORT.md` matching `[*]`/`[+]`/`[-]`/`EXPLOIT SUCCESSFUL`/`$ .exploit/` (or falls back to `LOG.md`, capped at `16 KB`).
   - Clearly badged **`CAPTURED LOG REPLAY (NO EXEC)`** in the video header and `walkthrough.md` (`verdict: CAPTURED_LOG_REPLAY`).
   - Refuses `--phase after-fix` because replaying historical logs cannot verify a fix.

Security in the terminal renderer:
- Zero `innerHTML` — every line is inserted via `document.createElement` + `textContent`, so XSS payloads in stdout display safely as literal text.
- All non-`about:` requests are aborted via `context.route('**/*', ...)`.
- Every line is passed through `redactText()` before rendering or saving to `evidence.json`.
- Paces up to `200` displayed lines (`40–260ms`/line, targeting `~6s` total playback plus `1.2s` hold on the final verdict frame).

### 4.6 App-Agnostic State & Ephemeral Server Isolation (`ephemeral-server.mjs`, `withStateBackup`)

**Why this was needed:** Two real-world failures occurred when validating against a shared dev server:
1. `cm verify`'s workspace reset only reverts **git-tracked** files — `.gitignore`'d local databases (like `data/app.db`) kept mutated passwords (causing a later `52a9da74` run to fail login with `401 Invalid email or password`).
2. Replacing a SQLite file while a server holds an open file descriptor can leave SQLite returning `ERR_SQLITE_ERROR: attempt to write a readonly database`.

**How it is solved (for any stack):**
1. **`detectLocalStatePaths(repoPath)`** shallow-scans `.`, `data/`, `db/`, `storage/`, `var/`, and `instance/` for `.db`, `.sqlite`, `.sqlite3`, and `.duckdb` files, plus existing `data/uploads`, `uploads`, `storage/uploads`, and `public/uploads` directories (merged with any user-supplied `--state-path` flags).
2. **`withStateBackup()`** automatically tracks SQLite `-wal` and `-shm` sidecar files alongside `.db`/`.sqlite`/`.sqlite3` files, restores files in place via `copyFileSync` (preserving inodes), removes stray sidecars/directories created during the run (such as newly seeded `data/uploads/`), and runs inside `try / finally`.
3. **`cm verify` protection:** `cm-browser --verify` wraps `runCmVerify()` inside `withStateBackup()` and warns on stderr if `targetUrl` is already listening before verification starts.
4. **Strict execution order with `--server-cmd`:**
   ```text
   1. Snapshot statePaths (DB + -wal/-shm + uploads) in outer withStateBackup
   2. Allocate free loopback port (127.0.0.1:0) & create throwaway {{TMP_DIR}}
   3. Start --server-cmd with exported PORT, HOST, CM_BROWSER_PORT, CM_BROWSER_HOST, CM_BROWSER_TMP_DIR
      plus any repeatable --server-env KEY=VAL (expanding {{PORT}}, {{HOST}}, {{TMP_DIR}})
   4. Poll --ready-path every 150ms until any HTTP status responds (fails fast on early exit with redacted log tail)
   5. Run Playwright browser recording OR --record-terminal --exec-artifact (skipStateBackup: true internally)
   6. Kill ephemeral server process group (SIGTERM → 3s grace → SIGKILL) and await close so ALL DB handles close
   7. Delete {{TMP_DIR}}
   8. Outer withStateBackup restores original statePaths cleanly
   ```
   Because `--server-cmd` is strictly a CLI flag (never read from `browser-steps.json` or `cm verify` artifacts), untrusted findings cannot inject server commands.

**Examples across stacks:**
```bash
# Node app with env-configurable SQLite + uploads
cm-browser <id> --record \
  --server-cmd "node server/index.js" \
  --server-env "APP_DB_PATH={{TMP_DIR}}/app.db" \
  --server-env "APP_UPLOAD_DIR={{TMP_DIR}}/uploads" \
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

# App with hardcoded local SQLite/JSON path (no env override needed; server stops before restore)
cm-browser <id> --record --server-cmd "npm start" --state-path data/store.json

# Live terminal exploit against an ephemeral HTTP server
cm-browser <id> --record-terminal --exec-artifact \
  --server-cmd "npm start" --ready-path /health
```

**External databases (Postgres, MySQL, Redis, Docker):** Local file snapshots only back up files inside the repo. For networked databases, pass a disposable test database URL via `--server-env` (e.g., `DATABASE_URL=postgres://.../test_ephemeral`) or re-seed/reset the container between runs.

### 4.7 Secret Redaction Rules (`playwright-recorder.mjs`)

Strings of length `>= 8` are masked as `<first4>…[redacted]`; shorter strings become `[REDACTED]`. Redaction covers:
- **Object keys (recursive, depth cap `10`):** `/token|password|passwd|secret|authorization|cookie|api[_-]?key|session|credential|private[_-]?key/i`
- **HTTP headers:** `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`
- **JWTs:** `eyJ... . eyJ... . ...`
- **Bearer headers in text:** `Bearer <token>`
- **Inline JSON secret fields in text:** `resetToken`, `token`, `accessToken`, `refreshToken`, `password`, `newPassword`, `secret`, `apiKey`, `sessionId`
- **Prefixed API keys / cloud tokens:** `mdk_live_`, `mdk_test_`, `mdk_usr_`, `mdk_api_`, `mdk_sec_`, `whsec_`, `sk_live_`, `sk_test_`, `pk_live_`, `pk_test_`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `glpat-`, `xoxb-`/`xoxa-`/`xoxp-`/`xoxr-`/`xoxs-`, `AKIA[0-9A-Z]{16}`
- **Dynamic captured values:** Any string captured by `assertResponseJson` with `redact: true` *(default)* or filled with `sensitive: true` (`>= 4` chars) is scrubbed from console logs, page errors, and markdown output.
- **Visual PNG masking:** Optional `maskSelectors` array on `screenshot` steps overlays Playwright's opaque mask over sensitive DOM nodes.

---

## 5. Complete CLI Reference & Exit Codes

```text
cm-browser <finding-id> [url] [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--url <url>` | 2nd arg or `CM_BROWSER_URL` | Target base URL (loopback only unless `--allow-non-local`; optional when using `--server-cmd` or `--record-terminal`). |
| `--repo <path>` | `cwd` | Target repository path. |
| `--emit` | *default mode* | Write `record.mjs` (and `steps.template.json` when no spec exists) without recording. |
| `--record` | `false` | Emit `record.mjs` and record browser `.webm`, PNGs, `trace.zip`, `evidence.json`, `walkthrough.md`. |
| `--record-terminal` | `false` | Record Playwright-rendered terminal `.webm` (must pair with `--exec-artifact` or `--replay-log`). |
| `--exec-artifact` | `false` | With `--record-terminal`, run the verified artifact's `exploit.sh` live. |
| `--replay-log` | `false` | With `--record-terminal`, animate captured `REPORT.md`/`LOG.md` output without executing code. |
| `--timeout-ms <ms>` | `60000` | Timeout for `--exec-artifact` (`1000..300000`). |
| `--spec <path>` | artifact `browser-steps.json` | Explicit declarative `browser-steps.json` file. |
| `--phase <name>` | `before-fix` | Phase label (`before-fix`, `after-fix`, or `/^[a-z0-9_-]{1,40}$/i`). |
| `--out-dir <path>` | `~/.codemender/browser-evidence/<repo>/<shortId>/` | Evidence output directory. |
| `--state-path <path>` | auto-detected | Repeatable relative repo path to back up and restore around verify/record. |
| `--server-cmd <cmd>` | — | CLI-only command to launch a disposable local server per run. |
| `--server-env <K=V>` | `[]` | Repeatable env override for `--server-cmd` (`{{PORT}}`, `{{HOST}}`, `{{TMP_DIR}}`). |
| `--ready-path <path>` | `/` | Relative HTTP path polled for `--server-cmd` readiness. |
| `--ready-timeout-ms <ms>` | `30000` | Readiness timeout for `--server-cmd` (`500..120000`). |
| `--verify` | `false` | Run `cm verify <id> -y` first (wrapped in `withStateBackup`). |
| `--no-verify-ui` | `false` | Skip passing `-c <CM_VERIFY_UI_CONTEXT>` to `cm verify`. |
| `--model <name>` | — | Pass `--model <name>` through to `cm verify`. |
| `--yes`, `-y` | `true` | Pass `-y` to `cm verify` (skip confirmation prompts; sandbox & command policy remain enabled). |
| `--no-yes` | `false` | Prompt interactively for each `cm verify` command/file write. |
| `--channel <chrome\|bundled>` | `chrome` | Use installed Google Chrome or Playwright's bundled Chromium. |
| `--headed` | `false` | Show the browser window during recording. |
| `--no-trace` | `false` | Disable `trace.zip` capture. |
| `--no-restore` | `false` | Leave backed-up local state changes on disk instead of restoring. |
| `--print` | `false` | Print emitted `record.mjs` (or agent prompt with `--agent`) to stdout without writing files. |
| `--force` | `false` | Override the `VERIFIED` status gate. |
| `--allow-non-local` | `false` | Permit non-loopback target URLs (authorized targets only; rejected with `--server-cmd`). |
| `--agent` | `false` | Legacy opt-in: dispatch finding prompt to Antigravity `/browser` via `agentapi`. |
| `--conversation <id>` | — | With `--agent`, append to an existing Antigravity conversation. |
| `-h`, `--help` | `false` | Print CLI help. |

### Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| **`0`** | `CONFIRMED` (`before-fix`), `MITIGATED` (`after-fix`), `CAPTURED_LOG_REPLAY` (`--replay-log`), or successful `--emit` / `--help`. |
| **`2`** | `NOT_REPRODUCED` (`before-fix`), `STILL_VULNERABLE` (`after-fix`), `SCAFFOLD_RECORDED`, unverified finding blocked by gate, missing `browser-steps.json`/`--spec`, or zero `assert*` steps (no `.webm` created). |
| **`1`** | `INCONCLUSIVE` (mixed assertions, selector timeout, `exploit.sh` timeout, runtime error) or invalid CLI arguments. |

---

## 6. Verification Results Ledger

### 6.1 Automated Test Suite (`11/11` passing, `18.0s`)
Command: `npm test --prefix ~/.gemini/config/skills/cm-browser-exploit` plus `node --check scripts/send-to-browser.mjs`

1. Secret redaction (`Bearer`, JWT, inline JSON, dynamic token, `mdk_usr_`, `ghp_`, `AKIA…`, recursive object keys, `Authorization` / `Set-Cookie` headers).
2. `validateTargetUrl` and `isAllowedRequestUrl` (loopback enforcement, scheme checks, same-origin egress block).
3. `validateStepSpec` (accepts full valid spec; rejects `version: 2`, `evaluate`, `exec`, `https://` / `//` / `javascript:` `goto`, `..` / absolute `statePaths`, traversal screenshot names, `wait > 10000`, `__proto__` keys, traversal upload filenames).
4. `checkFindingEligibility` (`VERIFIED`, `OPEN`, `EXPLOIT_FAILED` after `--verify`, `DISMISSED`, `FIXED` on `before-fix` vs `after-fix`, `--force`).
5. Artifact loader (`parseCmReportJson` with leading/trailing `[INFO]` lines and brackets in titles, `parseSimpleYaml`, `extractEndpointHints`, cross-session matching with CWE-only `info.yaml` ID + matching title, UUID mismatch rejection).
6. `emitPlaywrightFiles` (escapes hostile backticks, `${process.exit(1)}`, quotes, newlines; passes `node --check`; writes `steps.template.json`).
7. `withStateBackup` (restores mutated `.db` and deletes stray `.db-wal` sidecar even when `fn` throws).
8. End-to-end browser Playwright recording against local `127.0.0.1` fixture toggling `before-fix` (`CONFIRMED`) → `after-fix` (`MITIGATED`), asserting non-empty `.webm` + `trace.zip` + screenshots, zero `pageErrors` with cursor overlay, blocked external `https://example.invalid/blocked-pixel.png`, secret redaction in `evidence.json` and `walkthrough.md`, and the comparison/delta tables.
9. End-to-end terminal Playwright recording (`--exec-artifact` `before-fix` `CONFIRMED` → `after-fix` `MITIGATED`, DB restore, `.cm-browser-exec-*` cleanup, `mdk_live_` redaction; `--replay-log` `CAPTURED_LOG_REPLAY`, `whsec_` redaction, and rejection on `--phase after-fix`).
10. `detectLocalStatePaths` across multi-stack dirs (`app.sqlite3`, `instance/flask.db`, `storage/uploads`).
11. `withEphemeralServer` (free port allocation, `{{PORT}}`/`{{HOST}}`/`{{TMP_DIR}}` placeholder expansion, readiness polling, server stopped and temp dir removed on exit, fast fail on early exit with code `3`).

### 6.2 Live End-to-End Recordings Verified on `sample-app`

All runs kept `<repo>/sample-app` `git status --short` empty and `data/app.db` SHA-256 identical (`62dbef222525db43a236a5b7ac3d651cd1877c6716e2ad1507b278e77705265e`).

| Finding | Type & Severity | Mode | Spec Source | Verdict & Exit | Output Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`4265b9cc`** | `CWE-640` (`CRITICAL`) — Password reset token exposed in HTTP response | Browser UI (`--record`) | Hand-written scratch spec (`4265b9cc-steps.json`) | **`CONFIRMED`** (`exit 0`, `278 KB` `.webm`, `1.4 MB` `trace.zip`, `resetToken` redacted & visually masked) | `~/.codemender/browser-evidence/sample-app/4265b9cc/` |
| **`52a9da74`** | `CWE-79` (`LOW`) — DOM-based XSS in ticket search | Browser UI (`--record --server-cmd ...`) | **Auto-generated by `cm verify -c`** (`ChBhYzUw…/browser-steps.json`) | **`CONFIRMED`** (`exit 0`, ran on ephemeral port `64903`, mouse cursor circle & injected `<img>` verified visually) | `~/.codemender/browser-evidence/sample-app/52a9da74/` |
| **`03190f80`** | `CWE-798` (`CRITICAL`) — Hardcoded cryptographic secrets / JWT forgery | Terminal live (`--record-terminal --exec-artifact`) | Verified artifact `ChA5MWYw…/exploit.sh` | **`CONFIRMED`** (`exit 0`, `0.11s`, forged JWT redacted to `eyJh…[redacted]`, shows `401` vs `200`) | `~/.codemender/browser-evidence/sample-app/03190f80/` |
| **`f399fb98`** | `CRITICAL` (`OPEN`) | Negative gate check | — | Blocked (`exit 2`, prompted to run `cm verify` / `--verify`) | *(no video written)* |

---

## 7. Known Limitations & Suggested Next Enhancements

- **Stale `03190f80` recording artifact:** `03190f80`'s saved `.webm`/`99-after.png` was captured just before `mdk_usr_` was added to `PREFIXED_KEY_RE` (so `mdk_usr_demo_4a92f1e0c83b` appears in that earlier screenshot). Re-run `cm-browser 03190f80 --record-terminal --exec-artifact` if you want the saved capture refreshed with `mdk_usr_` masked.
- **Pre-existing port `3400` server:** The older `sample-app` process running on `127.0.0.1:3400` had stale credentials / readonly SQLite handle from an earlier standalone `cm verify` run. Stop it and run `npm run reset-db && npm start` before recording directly against port `3400` (or keep using `--server-cmd`).
- **`cm verify` outer backup not yet re-run against the live `cm` backend:** `withStateBackup()` itself is unit-tested and proven in live `--record` and `--record-terminal` runs, though a new live `cm verify` backend call wasn't executed after wrapping `runCmVerify()`.
- **Standalone `record.mjs` and `--server-cmd`:** `--server-cmd` is currently a `cm-browser` CLI option rather than embedded in emitted `record.mjs` scripts. Run `cm-browser <id> --record --server-cmd ...` for ephemeral server isolation, or run `node record.mjs --url http://127.0.0.1:<port> --phase after-fix` against a running server.
- **Chained browser inputs (future enhancement):** For multi-step flows where a step needs to copy a value returned in an earlier API response into a subsequent form input (e.g., completing the full `4265b9cc` password reset → admin login chain in the UI), adding a declarative `fillFromResponse` action and standalone `caption` overlay action would make demo videos even clearer without introducing arbitrary `eval`.
- **External databases:** File-level `withStateBackup` covers local files only; networked DBs (Postgres/MySQL/Redis) and Docker containers require a disposable test DB URL via `--server-env` or an external reset/seed step between runs.

---

## 8. Sharing With Teammates

Package the skill folder excluding `node_modules/`:

```bash
tar --exclude='node_modules' -czf ~/Downloads/cm-browser-exploit.tar.gz -C ~/.gemini/config/skills cm-browser-exploit
```

Share `cm-browser-exploit.tar.gz` together with `cm-browser-exploit-setup.md`. Teammates unpack into `~/.gemini/config/skills/`, run `npm install --prefix ~/.gemini/config/skills/cm-browser-exploit`, install Playwright's `~1 MiB` `ffmpeg` binary (`npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg`), symlink `~/.local/bin/cm-browser`, and run `npm test --prefix ~/.gemini/config/skills/cm-browser-exploit`.
