# `cm-browser-exploit` — Deterministic Evidence Recorder for CodeMender

> [!NOTE]
> **Experimental / As-Is Sample:** This repository is an unofficial, experimental sample skill and CLI for testing with CodeMender—it is not an officially supported Google Cloud product. Always run against **local** or **explicitly authorized non-production environments** (never production).

Turns any `VERIFIED` CodeMender (`cm verify`) finding into repeatable **`before-fix`** and **`after-fix`** verification evidence—capturing `.webm` video (with a translucent mouse cursor circle, click ripples, and an optional side-by-side **Attacker View** console), before/after PNG screenshots, Playwright `trace.zip`, redacted `evidence.json`, and an automatic comparison `walkthrough.md`.

All vulnerability reasoning stays inside CodeMender's sanctioned `cm verify` pipeline; recording is 100% deterministic via an allowlisted declarative schema (zero `eval` or arbitrary JS).

---

## Prerequisites

- **Node.js `>= 22.5.0`** (`node -v`)
- **CodeMender CLI (`cm`)** installed and authenticated (`cm health`)
- **Google Chrome** installed locally (or Playwright's bundled Chromium via `--channel bundled`)

---

## 5-Minute Getting Started

### Step 1: Install the Skill, Playwright `ffmpeg`, and CLI (one time)
```bash
git clone https://github.com/bschmult-g/agy-codemender-recorder.git ~/.gemini/config/skills/cm-browser-exploit
npm install --prefix ~/.gemini/config/skills/cm-browser-exploit
npx --prefix ~/.gemini/config/skills/cm-browser-exploit playwright-core install ffmpeg
mkdir -p ~/.local/bin
ln -sf ~/.gemini/config/skills/cm-browser-exploit/scripts/send-to-browser.mjs ~/.local/bin/cm-browser
```

Verify your local setup (Node, `cm`, `playwright-core`, Chrome, and `ffmpeg`):
```bash
cm-browser --doctor
npm test --prefix ~/.gemini/config/skills/cm-browser-exploit
```

### Step 2: Record a Web UI Finding (Isolated Ephemeral Server)
From your target repository:
```bash
# If the finding is already VERIFIED in `cm report`:
cm-browser <finding-id> --record \
  --server-cmd "node server/index.js" \
  --ready-path /api/health

# If the finding is still OPEN (runs `cm verify -y -c <UI schema>` first, then records):
cm-browser <finding-id> --verify --record \
  --server-cmd "node server/index.js" \
  --ready-path /api/health
```
- Use `--side-panel` (or `inspectSource` / `panelLog` in a custom `--spec` like [`examples/example-sidepanel.json`](examples/example-sidepanel.json)) to dock a side-by-side **Attacker View** showing cookieless `GET` requests, highlighted source snippets, and live assertion verdicts next to the app UI.

### Step 3: Record a Server-Only / API / CLI Finding (Terminal `.webm`)
No browser UI required—renders a crisp dark terminal `.webm` directly via Playwright:
```bash
# Live re-run of CodeMender's verified exploit.sh (with local state backup/restore):
cm-browser <finding-id> --record-terminal --exec-artifact

# Zero-execution animated replay of captured REPORT.md / LOG.md output:
cm-browser <finding-id> --record-terminal --replay-log
```

### Step 4: Record `after-fix` for a Side-by-Side Comparison
After applying a patch (e.g., via `cm fix`), re-run with `--phase after-fix`:
```bash
cm-browser <finding-id> --record --phase after-fix \
  --server-cmd "node server/index.js" \
  --ready-path /api/health
```
`~/.codemender/browser-evidence/<repo>/<shortId>/walkthrough.md` automatically updates with a **Before Fix vs. After Fix Comparison** table and **Assertion Delta**.

---

## Safety & Operational Notes

- **Verified findings only:** Exits with code `2` on unverified (`OPEN`, `EXPLOIT_FAILED`, `DISMISSED`) findings unless `--verify` or `--force` is passed.
- **Loopback-only & same-origin egress guard:** Refuses non-loopback targets unless `--allow-non-local` is explicitly passed, and aborts any browser request attempting to leave the target origin.
- **Local state vs. external DBs:** Automatically snapshots/restores local SQLite (`-wal`/`-shm`) and upload directories when `--server-cmd` stops the server. For remote Postgres/MySQL/Redis, pass a disposable test DB URL via `--server-env`.
- **Redaction & `trace.zip`:** Tokens, JWTs, cookies, `Authorization` headers, and common API keys are automatically redacted in `evidence.json`, `walkthrough.md`, and terminal videos. Note that Playwright's `trace.zip` captures raw HTTP traffic—pass `--no-trace` when recording against shared staging environments with sensitive data.

---

## Repository Contents

- [`SKILL.md`](SKILL.md) — IDE agent instructions, guardrails, declarative schema, and mode decision matrix
- [`scripts/`](scripts/) — `cm-browser` CLI, Playwright browser recorder (cursor overlay + Attacker View), terminal `.webm` recorder, artifact resolver, standalone emitter, and ephemeral server manager
- [`tests/cm-browser.test.mjs`](tests/cm-browser.test.mjs) — Automated unit + live headless-Chrome E2E test suite (`14` tests)
- [`examples/example-sidepanel.json`](examples/example-sidepanel.json) — Example declarative spec using the side-by-side Attacker View
- [`docs/setup.md`](docs/setup.md) & [`docs/detailed-guide.md`](docs/detailed-guide.md) — Setup guide and full technical reference
