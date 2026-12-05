#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  checkFindingEligibility,
  detectLocalStatePaths,
  readCmArtifactsSummary,
  resolveFinding,
  resolveSessionArtifacts,
  runCmReport,
  runCmVerify,
} from './cm-artifacts.mjs';
import {
  buildEmittedScriptSource,
  buildScaffoldSpec,
  emitPlaywrightFiles,
} from './emit-playwright.mjs';
import {
  isUrlReachable,
  parseServerEnvEntries,
  withEphemeralServer,
} from './ephemeral-server.mjs';
import {
  LOOPBACK_HOSTS,
  loadChromium,
  runRecording,
  validatePhase,
  validateStepSpec,
  validateTargetUrl,
  withStateBackup,
} from './playwright-recorder.mjs';
import { runTerminalRecording } from './terminal-recorder.mjs';

const MAX_ANALYSIS_CHARS = 6000;
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const RECORDER_MODULE_PATH = path.join(SCRIPT_DIR, 'playwright-recorder.mjs');

const USAGE = `Usage:
  cm-browser <finding-id> [url] [options]

Default mode (deterministic Playwright, no LLM browser prompting):
  cm-browser 4265b9cc http://127.0.0.1:3400
  cm-browser 4265b9cc http://127.0.0.1:3400 --spec steps.json --record
  cm-browser 4265b9cc http://127.0.0.1:3400 --spec steps.json --record --phase after-fix
  cm-browser 4265b9cc http://127.0.0.1:3400 --verify --record

Terminal mode (for server-only / CLI / API findings without a UI flow):
  cm-browser 03190f80 --record-terminal --exec-artifact
  cm-browser 03190f80 --record-terminal --exec-artifact --phase after-fix
  cm-browser 03190f80 --record-terminal --replay-log

Legacy agent mode (explicit opt-in; requires allowlisted cyber model in Antigravity):
  cm-browser 4265b9cc http://127.0.0.1:3400 --agent
  cm-browser 4265b9cc http://127.0.0.1:3400 --agent --print

Options:
  --url <url>             Target app base URL (or pass as 2nd arg / CM_BROWSER_URL;
                          loopback only unless --allow-non-local)
  --repo <path>           Target git repo path (default: current working directory)
  --emit                  Emit deterministic record.mjs script without executing (default)
  --record                Emit record.mjs and immediately capture .webm + screenshots
  --record-terminal       Record a Playwright-rendered terminal .webm for server-only findings
                          (requires explicit --exec-artifact or --replay-log)
  --exec-artifact         With --record-terminal, execute the verified artifact's exploit.sh
                          live inside a staged repo subfolder with local state backup/restore
  --replay-log            With --record-terminal, animate captured REPORT.md/LOG.md output
                          without executing any code (labeled CAPTURED_LOG_REPLAY)
  --timeout-ms <ms>       Timeout in ms for --exec-artifact (default: 60000, max: 300000)
  --spec <path>           Declarative browser-steps.json file (overrides captured artifact spec)
  --phase <name>          Recording phase label: before-fix (default) or after-fix
  --out-dir <path>        Output directory (default: ~/.codemender/browser-evidence/<repo>/<id>/)
  --state-path <path>     Repeatable relative repo path to back up and restore around verify/record
  --server-cmd <cmd>      Start a disposable local server per run (stopped before restoring state);
                          supports {{PORT}}, {{HOST}}, {{TMP_DIR}} (also exported as env vars)
  --server-env <K=V>      Repeatable env override for --server-cmd (supports {{PORT}}/{{HOST}}/{{TMP_DIR}})
  --ready-path <path>     HTTP path polled to wait for --server-cmd readiness (default: /)
  --ready-timeout-ms <ms> Readiness timeout in ms for --server-cmd (default: 30000)
  --verify                Run 'cm verify <id>' first (required unless finding is already VERIFIED)
  --no-verify-ui          Do not pass the declarative browser-steps.json -c context to 'cm verify'
  --model <name>          Optional model passthrough to 'cm verify --model'
  --yes, -y               Pass '-y' to 'cm verify' to skip confirmation prompts (default: on)
  --no-yes                Prompt interactively for each 'cm verify' command/file write
  --channel <name>        Playwright Chromium channel: chrome (default) or bundled
  --headed                Show the browser window while recording
  --side-panel            Dock a side-by-side Attacker View console next to the browser UI
  --no-trace              Disable Playwright trace.zip capture
  --no-restore            Keep local state changes instead of restoring backed-up state paths
  --print                 Print emitted record.mjs (or agent prompt with --agent) to stdout
  --force                 Override the VERIFIED status gate (also allows FIXED only with --phase after-fix)
  --allow-non-local       Permit non-loopback target URLs (use only on authorized targets)
  --agent                 Use legacy Antigravity /browser agentapi prompt dispatch
  --conversation <id>     With --agent, send to an existing Antigravity conversation
  --doctor                Verify local environment (Node, cm CLI, playwright-core, browser, ffmpeg)
  -h, --help              Show this help text
`;

async function runDoctor(channel = 'chrome') {
  const skillDir = path.resolve(SCRIPT_DIR, '..');
  const checks = [];
  const addCheck = (name, ok, detail, hint = '') => {
    checks.push({ name, ok, detail, hint });
  };

  const [major, minor] = process.versions.node.split('.').map(Number);
  const nodeOk = major > 22 || (major === 22 && minor >= 5);
  addCheck(
    'Node.js >= 22.5',
    nodeOk,
    `v${process.versions.node}`,
    nodeOk ? '' : 'Install Node.js >= 22.5.0'
  );

  try {
    const cmOut = execFileSync('cm', ['--version'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5000,
    }).trim();
    addCheck('CodeMender CLI (cm)', true, cmOut.split(/\r?\n/)[0] || 'found');
  } catch (err) {
    addCheck('CodeMender CLI (cm)', false, err.message.split(/\r?\n/)[0], 'Ensure `cm` is installed and on PATH');
  }

  let chromium = null;
  try {
    chromium = await loadChromium();
    addCheck('playwright-core', true, `loaded from ${skillDir}`);
  } catch (err) {
    addCheck(
      'playwright-core',
      false,
      err.message.split(/\r?\n/)[0],
      `Run: npm install --prefix ${skillDir}`
    );
  }

  if (chromium) {
    const launchOpts = { headless: true };
    if (channel === 'chrome') {
      launchOpts.channel = 'chrome';
    }
    let browser = null;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-browser-doctor-'));
    try {
      browser = await chromium.launch(launchOpts);
      addCheck(`Browser (${channel})`, true, 'launched headless');
      try {
        const ctx = await browser.newContext({
          viewport: { width: 320, height: 240 },
          recordVideo: { dir: tmpDir, size: { width: 320, height: 240 } },
        });
        const page = await ctx.newPage();
        await page.setContent('<body style="background:#0d1117;color:#e6edf3">cm-browser doctor</body>');
        await page.waitForTimeout(200);
        const vid = page.video();
        await ctx.close();
        const vidPath = vid ? await vid.path().catch(() => '') : '';
        const ffmpegOk = Boolean(vidPath && fs.existsSync(vidPath) && fs.statSync(vidPath).size > 0);
        addCheck(
          'Playwright ffmpeg (.webm)',
          ffmpegOk,
          ffmpegOk ? 'recording verified' : 'no .webm produced',
          ffmpegOk ? '' : `Run: npx --prefix ${skillDir} playwright-core install ffmpeg`
        );
      } catch (err) {
        addCheck(
          'Playwright ffmpeg (.webm)',
          false,
          err.message.split(/\r?\n/)[0],
          `Run: npx --prefix ${skillDir} playwright-core install ffmpeg`
        );
      }
    } catch (err) {
      addCheck(
        `Browser (${channel})`,
        false,
        err.message.split(/\r?\n/)[0],
        channel === 'chrome'
          ? `Install Google Chrome or run: npx --prefix ${skillDir} playwright-core install chromium (and use --channel bundled)`
          : `Run: npx --prefix ${skillDir} playwright-core install chromium`
      );
    } finally {
      if (browser) await browser.close().catch(() => {});
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  let allOk = true;
  for (const c of checks) {
    const badge = c.ok ? 'OK  ' : 'FAIL';
    process.stdout.write(`[${badge}] ${c.name}: ${c.detail}\n`);
    if (!c.ok) {
      allOk = false;
      if (c.hint) {
        process.stdout.write(`       Hint: ${c.hint}\n`);
      }
    }
  }
  process.exitCode = allOk ? 0 : 1;
}

function die(message, code = 1) {
  process.stderr.write(`Error: ${message}\n`);
  process.exit(code);
}

function truncate(text, limit) {
  if (!text) return '';
  const str = String(text).trim();
  return str.length > limit ? `${str.slice(0, limit)}\n...[truncated]` : str;
}

function defaultOutDir(repoPath, shortId) {
  const repoSlug = path.basename(repoPath).replace(/[^a-zA-Z0-9._-]/g, '_') || 'repo';
  return path.join(os.homedir(), '.codemender', 'browser-evidence', repoSlug, shortId);
}

function exitCodeForVerdict(verdict) {
  if (verdict === 'CONFIRMED' || verdict === 'MITIGATED' || verdict === 'CAPTURED_LOG_REPLAY') {
    return 0;
  }
  if (verdict === 'NOT_REPRODUCED' || verdict === 'STILL_VULNERABLE' || verdict === 'SCAFFOLD_RECORDED') {
    return 2;
  }
  return 1;
}

function countAssertions(spec) {
  return (spec?.steps || []).filter((s) => typeof s.action === 'string' && s.action.startsWith('assert')).length;
}

function collectTrackedStatePaths(repoPath, ...lists) {
  const merged = new Set();
  for (const list of lists) {
    for (const item of list || []) {
      if (item) merged.add(item);
    }
  }
  if (fs.existsSync(path.join(repoPath, 'data'))) {
    merged.add('data/uploads');
  }
  return [...merged];
}

function parseReadyTimeout(raw) {
  if (!raw) return 30_000;
  const val = Number(raw);
  if (!Number.isFinite(val) || val < 500 || val > 120_000) {
    die(`Invalid --ready-timeout-ms '${raw}'. Use a number between 500 and 120000.`);
  }
  return Math.round(val);
}

function buildAgentPrompt(finding, repoPath, targetUrl, artifactsText) {
  const shortId = finding.finding_id.slice(0, 8);
  const relFile = finding.file_path
    ? path.relative(repoPath, finding.file_path) || finding.file_path
    : 'unknown';
  const lines = finding.start_line ? `${finding.start_line}-${finding.end_line || finding.start_line}` : 'unknown';
  const cwe = finding.vuln_id || finding.vuln_type || 'unknown';
  const canary = `CM_POC_${shortId}`;

  const targetLine = targetUrl
    ? `\`${targetUrl}\``
    : '(not specified — check the running local localhost server or repo config, or ask the user before opening `/browser`)';

  const sections = [
    `Use the \`cm-browser-exploit\` skill to attempt a live, non-destructive exploit proof-of-concept in Antigravity's IDE browser (\`/browser\`) and record the session as evidence.`,
    '',
    '## Target & Finding',
    `- **Finding ID:** \`${finding.finding_id}\` (\`${shortId}\`)`,
    `- **Status:** \`${finding.status || 'UNKNOWN'}\``,
    `- **Title:** ${finding.title || 'Untitled'}`,
    `- **CWE / Type:** \`${cwe}\``,
    `- **Severity:** \`${finding.severity || 'UNKNOWN'}\``,
    `- **Location:** \`${relFile}:${lines}\``,
    `- **Repo:** \`${repoPath}\``,
    `- **Target URL:** ${targetLine}`,
    `- **Proof Canary:** \`${canary}\` (use a visible non-blocking DOM marker + \`console.warn\`, not \`alert()\`)`,
    '',
    '## CodeMender Analysis & Conceptual Exploit',
    truncate(finding.analysis, MAX_ANALYSIS_CHARS) || '(No analysis text returned.)',
  ];

  if (artifactsText) {
    sections.push('', '## Captured `cm verify` Artifacts', '```text', artifactsText, '```');
  }

  sections.push(
    '',
    '## Output',
    '- Pause and ask me if login MFA/SSO/CAPTCHA appears.',
    '- Back up and restore any local mutable state (DB/uploads) if the exploit writes data.',
    '- Save a short `walkthrough.md` artifact with verdict, embedded `.webp` browser recording, before/after screenshots, and redacted console/DOM proof.',
    '- Do not run `cm fix` or modify the repo.'
  );

  return sections.join('\n');
}

function runAgentMode(finding, status, repoPath, targetUrl, values) {
  const artifactsText = readCmArtifactsSummary(repoPath, finding.session_id || '');
  const prompt = buildAgentPrompt(finding, repoPath, targetUrl, artifactsText);

  if (values.print || !process.env.ANTIGRAVITY_LS_ADDRESS) {
    if (!values.print) {
      process.stderr.write(
        'ANTIGRAVITY_LS_ADDRESS is not set (not inside an Antigravity terminal). Printing prompt so you can paste it into Antigravity IDE /browser:\n\n'
      );
    }
    process.stdout.write(`${prompt}\n`);
    return;
  }

  const childEnv = { ...process.env };
  delete childEnv.ANTIGRAVITY_SOURCE_METADATA;

  const args = values.conversation
    ? ['send-message', values.conversation, prompt]
    : ['new-conversation', prompt];

  try {
    const out = execFileSync('agentapi', args, {
      env: childEnv,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (out.trim()) {
      process.stdout.write(`${out.trim()}\n`);
    } else {
      process.stdout.write(
        `Sent finding ${finding.finding_id.slice(0, 8)} (${status}) to Antigravity via 'agentapi ${args[0]}'.\n`
      );
    }
  } catch (err) {
    const detail = (err.stderr || err.message || '').toString().trim();
    die(`Failed to call 'agentapi ${args[0]}': ${detail}\nRe-run with --agent --print to copy the prompt manually.`);
  }
}

async function runPlaywrightMode(finding, repoPath, targetUrl, values) {
  const shortId = finding.finding_id.slice(0, 8);
  let phase;
  try {
    phase = validatePhase(values.phase);
  } catch (err) {
    die(err.message);
  }

  if (values.channel !== 'chrome' && values.channel !== 'bundled') {
    die(`Invalid --channel '${values.channel}'. Use 'chrome' or 'bundled'.`);
  }

  const outDir = path.resolve(values['out-dir'] || defaultOutDir(repoPath, shortId));
  const artifacts = resolveSessionArtifacts(repoPath, finding);

  let rawSpec;
  let specSource;
  let isScaffold = false;

  if (values.spec) {
    const resolvedSpecPath = path.resolve(values.spec);
    try {
      rawSpec = JSON.parse(fs.readFileSync(resolvedSpecPath, 'utf8'));
    } catch (err) {
      die(`Could not load --spec '${resolvedSpecPath}': ${err.message}`);
    }
    specSource = resolvedSpecPath;
  } else if (artifacts.browserStepsRaw) {
    rawSpec = artifacts.browserStepsRaw;
    specSource = artifacts.browserStepsPath;
  } else {
    rawSpec = buildScaffoldSpec(finding, {
      endpointHints: artifacts.endpointHints,
      detectedStatePaths: artifacts.detectedStatePaths,
    });
    specSource = 'scaffold';
    isScaffold = true;
    if (artifacts.idMismatch) {
      process.stderr.write(
        `Warning: session artifact info.yaml vulnerability_id did not match ${shortId}; ignoring session browser-steps.json and emitting scaffold.\n`
      );
    }
  }

  let validatedSpec;
  try {
    validatedSpec = validateStepSpec(rawSpec, { repoPath });
  } catch (err) {
    die(`Invalid browser step spec (${specSource}): ${err.message}`);
  }

  if (values.print && !values.record) {
    const source = buildEmittedScriptSource({
      finding,
      repoPath,
      targetUrl,
      spec: validatedSpec,
      specSource,
      endpointHints: artifacts.endpointHints,
      artifactDir: artifacts.artifactDir,
      outDir,
      allowNonLocal: values['allow-non-local'],
      recorderModulePath: RECORDER_MODULE_PATH,
    });
    process.stdout.write(source);
    return;
  }

  const emitted = emitPlaywrightFiles({
    finding,
    repoPath,
    targetUrl,
    spec: validatedSpec,
    specSource,
    isScaffold,
    endpointHints: artifacts.endpointHints,
    artifactDir: artifacts.artifactDir,
    outDir,
    allowNonLocal: values['allow-non-local'],
    recorderModulePath: RECORDER_MODULE_PATH,
  });

  if (!values.record) {
    const summaryLines = [
      `Emitted deterministic Playwright recorder for ${shortId} (${finding.vuln_id || finding.vuln_type || 'unknown'}, ${finding.status || 'UNKNOWN'})`,
      `  Script:      ${emitted.scriptPath}`,
      `  Spec source: ${specSource}`,
      emitted.templatePath ? `  Template:    ${emitted.templatePath}` : null,
      artifacts.artifactDir ? `  Artifacts:   ${artifacts.artifactDir}` : null,
      artifacts.endpointHints.length > 0
        ? `  Endpoints:   ${artifacts.endpointHints.map((h) => `${h.method} ${h.path}`).join(', ')}`
        : null,
      '',
      isScaffold
        ? `Next steps:\n  1. Edit ${emitted.templatePath} with UI selectors and assertions.\n  2. Record before fix: cm-browser ${shortId} ${targetUrl || 'http://127.0.0.1:3400'} --spec "${emitted.templatePath}" --record --phase before-fix\n  3. Record after fix:  cm-browser ${shortId} ${targetUrl || 'http://127.0.0.1:3400'} --spec "${emitted.templatePath}" --record --phase after-fix`
        : `Next steps:\n  Record before fix: node "${emitted.scriptPath}" --phase before-fix${targetUrl ? '' : ' --url http://127.0.0.1:3400'}\n  Record after fix:  node "${emitted.scriptPath}" --phase after-fix${targetUrl ? '' : ' --url http://127.0.0.1:3400'}`,
    ].filter((line) => line !== null);
    process.stdout.write(`${summaryLines.join('\n')}\n`);
    return;
  }

  if (isScaffold) {
    const details = [
      `No browser verification steps found for ${shortId} (no browser-steps.json in CodeMender artifacts and no --spec provided). Refusing to record an empty landing-page video.`,
      artifacts.artifactDir
        ? `  Artifacts:   ${artifacts.artifactDir} (${artifacts.files.join(', ') || 'empty'})`
        : '  Artifacts:   (none found matching this finding)',
      emitted.templatePath ? `  Template:    ${emitted.templatePath}` : null,
      '',
      'If this finding is server-only (e.g. hardcoded secrets or config), record a terminal video instead:',
      `  cm-browser ${shortId} --record-terminal --exec-artifact   # live re-run with state restore`,
      `  cm-browser ${shortId} --record-terminal --replay-log      # no-exec replay of captured output`,
      `Otherwise, edit ${emitted.templatePath} with real UI steps and at least one assertion, then run:`,
      `  cm-browser ${shortId} ${targetUrl || 'http://127.0.0.1:3400'} --spec "${emitted.templatePath}" --record`,
    ].filter((line) => line !== null);
    die(details.join('\n'), 2);
  }

  if (countAssertions(validatedSpec) === 0) {
    die(
      `Step spec '${specSource}' contains zero assert* steps. Add at least one assertion (e.g. assertResponseJson, assertSelectorVisible, assertConsoleContains) before recording verification evidence.`,
      2
    );
  }

  if (!targetUrl && !values['server-cmd']) {
    die(
      'Missing target URL for --record. Pass <url>, --url http://127.0.0.1:<port>, --server-cmd "<cmd>", or set CM_BROWSER_URL.'
    );
  }

  const relFile = finding.file_path
    ? path.relative(repoPath, finding.file_path) || finding.file_path
    : 'unknown';
  const restore = !values['no-restore'];
  let result;
  let ephemeralUrl = '';

  if (values['server-cmd']) {
    const readyTimeoutMs = parseReadyTimeout(values['ready-timeout-ms']);
    const trackedPaths = collectTrackedStatePaths(
      repoPath,
      artifacts.detectedStatePaths,
      validatedSpec.statePaths,
      values['state-path']
    );
    const wrapped = await withStateBackup(
      repoPath,
      trackedPaths,
      async (backupInfo) =>
        withEphemeralServer(
          {
            command: values['server-cmd'],
            repoPath,
            url: targetUrl,
            serverEnv: values['server-env'],
            readyPath: values['ready-path'],
            readyTimeoutMs,
          },
          async (srv) => {
            ephemeralUrl = srv.baseUrl;
            process.stderr.write(`Ephemeral server listening at ${srv.baseUrl} (temp dir: ${srv.tmpDir})\n`);
            return await runRecording({
              finding: { ...finding, rel_file: relFile },
              repoPath,
              targetUrl: srv.baseUrl,
              spec: validatedSpec,
              specSource,
              phase,
              outDir: emitted.outDir,
              statePaths: [],
              allowNonLocal: false,
              channel: values.channel,
              headed: values.headed,
              sidePanel: values['side-panel'],
              trace: !values['no-trace'],
              restore: false,
              skipStateBackup: true,
              externalStateBackup: backupInfo,
            });
          }
        ),
      { restore }
    );
    result = wrapped.result;
  } else {
    const trackedPaths = collectTrackedStatePaths(
      repoPath,
      artifacts.detectedStatePaths,
      validatedSpec.statePaths,
      values['state-path']
    );
    result = await runRecording({
      finding: { ...finding, rel_file: relFile },
      repoPath,
      targetUrl,
      spec: validatedSpec,
      specSource,
      phase,
      outDir: emitted.outDir,
      statePaths: trackedPaths,
      allowNonLocal: values['allow-non-local'],
      channel: values.channel,
      headed: values.headed,
      sidePanel: values['side-panel'],
      trace: !values['no-trace'],
      restore,
    });
  }

  const outLines = [
    `Recorded ${shortId} [${result.phase}] → ${result.verdict}`,
    ephemeralUrl ? `  Server:      ephemeral (${ephemeralUrl}, stopped before state restore)` : null,
    `  Script:      ${emitted.scriptPath}`,
    `  Video:       ${result.videoPath || '(none)'}`,
    result.tracePath ? `  Trace:       ${result.tracePath}` : null,
    `  Screenshots: ${result.screenshots.map((s) => s.path).join(', ') || '(none)'}`,
    `  Evidence:    ${result.evidencePath}`,
    `  Walkthrough: ${result.walkthroughPath}`,
    result.stateBackup.backedUp.length > 0
      ? `  State:       backed up [${result.stateBackup.backedUp.join(', ')}] (restored=${result.stateBackup.restored})`
      : null,
    result.blockedRequests.length > 0
      ? `  Blocked:     ${result.blockedRequests.length} non-origin request(s)`
      : null,
    result.error ? `  Error:       ${result.error}` : null,
  ].filter((line) => line !== null);

  process.stdout.write(`${outLines.join('\n')}\n`);
  process.exitCode = exitCodeForVerdict(result.verdict);
}

async function runTerminalMode(finding, repoPath, targetUrl, values) {
  const shortId = finding.finding_id.slice(0, 8);
  let phase;
  try {
    phase = validatePhase(values.phase);
  } catch (err) {
    die(err.message);
  }
  if (values.channel !== 'chrome' && values.channel !== 'bundled') {
    die(`Invalid --channel '${values.channel}'. Use 'chrome' or 'bundled'.`);
  }
  const mode = values['exec-artifact'] ? 'terminal-exec' : 'terminal-replay';
  const outDir = path.resolve(values['out-dir'] || defaultOutDir(repoPath, shortId));
  const artifacts = resolveSessionArtifacts(repoPath, finding);
  const statePaths = [...new Set([...artifacts.detectedStatePaths, ...values['state-path']])];
  const timeoutMs = values['timeout-ms'] ? Number(values['timeout-ms']) : 60_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 1000 || timeoutMs > 300_000) {
    die(`Invalid --timeout-ms '${values['timeout-ms']}'. Use a number between 1000 and 300000.`);
  }

  const restore = !values['no-restore'];
  let result;
  let ephemeralUrl = '';

  if (values['server-cmd']) {
    const readyTimeoutMs = parseReadyTimeout(values['ready-timeout-ms']);
    const trackedPaths = collectTrackedStatePaths(repoPath, statePaths);
    const wrapped = await withStateBackup(
      repoPath,
      trackedPaths,
      async (backupInfo) =>
        withEphemeralServer(
          {
            command: values['server-cmd'],
            repoPath,
            url: targetUrl,
            serverEnv: values['server-env'],
            readyPath: values['ready-path'],
            readyTimeoutMs,
          },
          async (srv) => {
            ephemeralUrl = srv.baseUrl;
            process.stderr.write(`Ephemeral server listening at ${srv.baseUrl} (temp dir: ${srv.tmpDir})\n`);
            return await runTerminalRecording({
              finding,
              repoPath,
              artifactDir: artifacts.artifactDir,
              mode,
              phase,
              outDir,
              targetUrl: srv.baseUrl,
              statePaths: [],
              allowNonLocal: false,
              channel: values.channel,
              headed: values.headed,
              sidePanel: values['side-panel'],
              trace: !values['no-trace'],
              restore: false,
              skipStateBackup: true,
              externalStateBackup: backupInfo,
              timeoutMs,
            });
          }
        ),
      { restore }
    );
    result = wrapped.result;
  } else {
    result = await runTerminalRecording({
      finding,
      repoPath,
      artifactDir: artifacts.artifactDir,
      mode,
      phase,
      outDir,
      targetUrl,
      statePaths,
      allowNonLocal: values['allow-non-local'],
      channel: values.channel,
      headed: values.headed,
      sidePanel: values['side-panel'],
      trace: !values['no-trace'],
      restore,
      timeoutMs,
    });
  }

  const outLines = [
    `Recorded ${shortId} [${result.phase}, ${result.mode}] → ${result.verdict}`,
    ephemeralUrl ? `  Server:      ephemeral (${ephemeralUrl}, stopped before state restore)` : null,
    result.exitCode !== null ? `  Exit code:   ${result.exitCode} (${(result.durationMs / 1000).toFixed(2)}s)` : null,
    `  Video:       ${result.videoPath || '(none)'}`,
    result.tracePath ? `  Trace:       ${result.tracePath}` : null,
    `  Screenshots: ${result.screenshots.map((s) => s.path).join(', ') || '(none)'}`,
    `  Evidence:    ${result.evidencePath}`,
    `  Walkthrough: ${result.walkthroughPath}`,
    result.stateBackup.backedUp.length > 0
      ? `  State:       backed up [${result.stateBackup.backedUp.join(', ')}] (restored=${result.stateBackup.restored})`
      : null,
    result.error ? `  Error:       ${result.error}` : null,
  ].filter((line) => line !== null);

  process.stdout.write(`${outLines.join('\n')}\n`);
  process.exitCode = exitCodeForVerdict(result.verdict);
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        url: { type: 'string' },
        repo: { type: 'string' },
        emit: { type: 'boolean', default: false },
        record: { type: 'boolean', default: false },
        'record-terminal': { type: 'boolean', default: false },
        'exec-artifact': { type: 'boolean', default: false },
        'replay-log': { type: 'boolean', default: false },
        'timeout-ms': { type: 'string' },
        spec: { type: 'string' },
        phase: { type: 'string', default: 'before-fix' },
        'out-dir': { type: 'string' },
        'state-path': { type: 'string', multiple: true, default: [] },
        'server-cmd': { type: 'string' },
        'server-env': { type: 'string', multiple: true, default: [] },
        'ready-path': { type: 'string', default: '/' },
        'ready-timeout-ms': { type: 'string' },
        verify: { type: 'boolean', default: false },
        'no-verify-ui': { type: 'boolean', default: false },
        model: { type: 'string' },
        yes: { type: 'boolean', short: 'y', default: true },
        'no-yes': { type: 'boolean', default: false },
        channel: { type: 'string', default: 'chrome' },
        headed: { type: 'boolean', default: false },
        'side-panel': { type: 'boolean', default: false },
        'no-trace': { type: 'boolean', default: false },
        'no-restore': { type: 'boolean', default: false },
        agent: { type: 'boolean', default: false },
        conversation: { type: 'string' },
        print: { type: 'boolean', default: false },
        force: { type: 'boolean', default: false },
        'allow-non-local': { type: 'boolean', default: false },
        doctor: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (err) {
    die(`${err.message}\n\n${USAGE}`);
  }

  const { values, positionals } = parsed;
  if (values.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (values.doctor) {
    await runDoctor(values.channel);
    return;
  }

  const findingId = positionals[0]?.trim();
  if (!findingId) {
    die(`Missing <finding-id> from 'cm report'.\n\n${USAGE}`);
  }
  if (!/^[a-f0-9-]+$/i.test(findingId)) {
    die(`Invalid finding ID '${findingId}'. Expected hex prefix or UUID from 'cm report'.`);
  }
  if (values.conversation && values.conversation.startsWith('-')) {
    die(`Invalid --conversation value '${values.conversation}'.`);
  }
  if (values.agent && (values.emit || values.record || values.spec || values['record-terminal'])) {
    die('Cannot combine --agent with Playwright options (--emit, --record, --record-terminal, --spec).');
  }
  if ((values['exec-artifact'] || values['replay-log']) && !values['record-terminal']) {
    die('--exec-artifact and --replay-log require --record-terminal.');
  }
  if (values['record-terminal']) {
    if (values.spec || values.emit || values.record) {
      die('Cannot combine --record-terminal with --emit, --record, or --spec.');
    }
    if (values['exec-artifact'] === values['replay-log']) {
      die(
        'With --record-terminal, explicitly choose one mode: --exec-artifact (live re-run of exploit.sh) or --replay-log (no-exec replay of captured output).'
      );
    }
  }
  if (values.conversation && !values.agent) {
    die('--conversation can only be used with --agent.');
  }
  if (values['server-cmd']) {
    if (values.agent) {
      die('Cannot combine --server-cmd with --agent.');
    }
    if (values['replay-log']) {
      die('Cannot combine --server-cmd with --replay-log (replay mode does not contact a server).');
    }
    try {
      parseServerEnvEntries(values['server-env']);
    } catch (err) {
      die(err.message);
    }
    parseReadyTimeout(values['ready-timeout-ms']);
  } else if (values['server-env'].length > 0 || values['ready-timeout-ms']) {
    die('--server-env and --ready-timeout-ms require --server-cmd.');
  }

  const repoPath = path.resolve(values.repo || process.cwd());
  const rawUrl = values.url || positionals[1] || process.env.CM_BROWSER_URL || '';
  let targetUrl = '';
  if (rawUrl) {
    try {
      targetUrl = validateTargetUrl(rawUrl, values['allow-non-local']);
    } catch (err) {
      die(err.message);
    }
    if (values['server-cmd'] && !LOOPBACK_HOSTS.has(new URL(targetUrl).hostname.toLowerCase())) {
      die('--server-cmd only supports loopback target URLs (127.0.0.1, localhost, [::1]).');
    }
  }

  if (values.verify) {
    const withUiSteps = !values.agent && !values['no-verify-ui'];
    const autoYes = values.yes && !values['no-yes'];
    const restoreVerify = !values['no-restore'];
    const verifyStatePaths = collectTrackedStatePaths(
      repoPath,
      detectLocalStatePaths(repoPath),
      values['state-path']
    );

    if (targetUrl && (await isUrlReachable(targetUrl, 600))) {
      process.stderr.write(
        `Warning: ${targetUrl} is already listening. If 'cm verify' hits that live server directly, its open DB handle may persist changes outside local file restore.\n`
      );
    }

    process.stderr.write(`Running 'cm verify ${findingId}${autoYes ? ' -y' : ''}' in ${repoPath}...\n`);
    let verifyOutcome;
    try {
      verifyOutcome = await withStateBackup(
        repoPath,
        verifyStatePaths,
        () =>
          runCmVerify(repoPath, findingId, {
            model: values.model || '',
            withUiSteps,
            yes: autoYes,
          }),
        { restore: restoreVerify }
      );
    } catch (err) {
      die(err.message);
    }
    if (verifyOutcome.backedUp.length > 0 && verifyOutcome.restored) {
      process.stderr.write(
        `Restored local state after 'cm verify': ${verifyOutcome.backedUp.join(', ')}\n`
      );
    }
    if (verifyOutcome.result !== 0) {
      die(`'cm verify ${findingId}' exited with code ${verifyOutcome.result}.`, verifyOutcome.result || 1);
    }
  }

  let findings;
  let finding;
  try {
    findings = runCmReport(repoPath);
    finding = resolveFinding(findings, findingId);
  } catch (err) {
    die(err.message);
  }

  const eligibility = checkFindingEligibility(finding, {
    phase: values.phase,
    ranVerify: values.verify,
    force: values.force,
  });
  if (!eligibility.allowed) {
    die(eligibility.reason, 2);
  }
  const status = eligibility.status;

  if (values.agent) {
    runAgentMode(finding, status, repoPath, targetUrl, values);
    return;
  }

  if (values['record-terminal']) {
    await runTerminalMode(finding, repoPath, targetUrl, values);
    return;
  }

  await runPlaywrightMode(finding, repoPath, targetUrl, values);
}

main().catch((err) => {
  die(err.message || String(err));
});
