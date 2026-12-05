import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  loadChromium,
  redactText,
  renderWalkthrough,
  validatePhase,
  validateTargetUrl,
  withStateBackup,
} from './playwright-recorder.mjs';

const VIEWPORT = { width: 1280, height: 720 };
const MAX_STAGE_FILE_BYTES = 2 * 1024 * 1024;
const MAX_STAGE_TOTAL_BYTES = 8 * 1024 * 1024;
const MAX_TRANSCRIPT_LINES = 200;
const MAX_CAPTURE_BYTES = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 300_000;

export function extractCapturedTranscript(artifactDir) {
  const reportPath = path.join(artifactDir, 'REPORT.md');
  if (fs.existsSync(reportPath)) {
    const report = fs.readFileSync(reportPath, 'utf8').slice(0, 64 * 1024);
    const fenceRe = /```[a-zA-Z0-9_-]*\r?\n([\s\S]*?)```/g;
    let bestBlock = '';
    let match;
    while ((match = fenceRe.exec(report)) !== null) {
      const body = match[1].trim();
      if (!body) continue;
      if (/\[\*\]|\[\+\]|\[-\]|EXPLOIT SUCCESSFUL|\$\s+\.?\/?\.exploit\//.test(body)) {
        if (body.length > bestBlock.length) {
          bestBlock = body;
        }
      }
    }
    if (bestBlock) {
      return {
        source: reportPath,
        lines: bestBlock.split(/\r?\n/).slice(0, MAX_TRANSCRIPT_LINES),
      };
    }
  }

  const logPath = path.join(artifactDir, 'LOG.md');
  if (fs.existsSync(logPath)) {
    const raw = fs.readFileSync(logPath, 'utf8').slice(0, 16 * 1024).trim();
    if (raw) {
      return {
        source: logPath,
        lines: raw.split(/\r?\n/).slice(0, MAX_TRANSCRIPT_LINES),
      };
    }
  }

  throw new Error(
    `No captured terminal output found in '${artifactDir}' (expected a reproduction block in REPORT.md or non-empty LOG.md).`
  );
}

function stageArtifactFiles(repoPath, artifactDir) {
  const realArtifactDir = fs.realpathSync(artifactDir);
  const exploitPath = path.join(realArtifactDir, 'exploit.sh');
  if (!fs.existsSync(exploitPath) || !fs.lstatSync(exploitPath).isFile()) {
    throw new Error(`No regular 'exploit.sh' file found in '${realArtifactDir}'.`);
  }

  const stageDir = fs.mkdtempSync(path.join(repoPath, '.cm-browser-exec-'));
  let totalBytes = 0;
  try {
    for (const entry of fs.readdirSync(realArtifactDir, { withFileTypes: true })) {
      // Only copy regular files (never follow symlinks or recurse into temp subdirs).
      if (!entry.isFile()) continue;
      if (entry.name.endsWith('.log') || entry.name === 'manifest.json') continue;
      const src = path.join(realArtifactDir, entry.name);
      const stat = fs.lstatSync(src);
      if (stat.size > MAX_STAGE_FILE_BYTES) continue;
      if (totalBytes + stat.size > MAX_STAGE_TOTAL_BYTES) break;
      const dst = path.join(stageDir, entry.name);
      fs.copyFileSync(src, dst);
      totalBytes += stat.size;
    }
    const stagedExploit = path.join(stageDir, 'exploit.sh');
    fs.chmodSync(stagedExploit, 0o700);
    return { stageDir, stagedExploit };
  } catch (err) {
    fs.rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}

function runStagedExploit(repoPath, stagedExploit, { targetUrl = '', timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const childEnv = { ...process.env };
  delete childEnv.ANTIGRAVITY_SOURCE_METADATA;
  if (targetUrl) {
    const parsed = new URL(targetUrl);
    childEnv.HOST = parsed.hostname.replace(/^\[|\]$/g, '');
    if (parsed.port) {
      childEnv.PORT = parsed.port;
    }
    childEnv.TARGET_URL = targetUrl;
    childEnv.BASE_URL = targetUrl;
    childEnv.CM_BROWSER_URL = targetUrl;
  }

  const startedAt = Date.now();
  const entries = [];
  let totalBytes = 0;
  let truncated = false;
  let timedOut = false;

  function appendChunk(streamName, chunk, carryRef) {
    if (truncated) return;
    totalBytes += chunk.length;
    if (totalBytes > MAX_CAPTURE_BYTES) {
      truncated = true;
      entries.push({
        tMs: Date.now() - startedAt,
        stream: 'meta',
        text: '...[output truncated at 512 KB]',
      });
      return;
    }
    const combined = carryRef.text + chunk.toString('utf8');
    const parts = combined.split(/\r?\n/);
    carryRef.text = parts.pop() || '';
    const now = Date.now() - startedAt;
    for (const line of parts) {
      entries.push({ tMs: now, stream: streamName, text: redactText(line) });
    }
  }

  return new Promise((resolve, reject) => {
    const child = spawn('bash', [stagedExploit], {
      cwd: repoPath,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });

    const stdoutCarry = { text: '' };
    const stderrCarry = { text: '' };

    child.stdout.on('data', (chunk) => appendChunk('stdout', chunk, stdoutCarry));
    child.stderr.on('data', (chunk) => appendChunk('stderr', chunk, stderrCarry));

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }, timeoutMs);

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`Failed to spawn bash for exploit.sh: ${err.message}`));
    });

    child.on('close', (code, signal) => {
      clearTimeout(timer);
      const now = Date.now() - startedAt;
      if (!truncated && stdoutCarry.text) {
        entries.push({ tMs: now, stream: 'stdout', text: redactText(stdoutCarry.text) });
      }
      if (!truncated && stderrCarry.text) {
        entries.push({ tMs: now, stream: 'stderr', text: redactText(stderrCarry.text) });
      }
      resolve({
        exitCode: code,
        signal: signal || null,
        timedOut,
        durationMs: now,
        entries,
      });
    });
  });
}

function classifyTerminalVerdict(mode, phase, { exitCode, timedOut }) {
  if (mode === 'terminal-replay') {
    return 'CAPTURED_LOG_REPLAY';
  }
  if (timedOut || exitCode === null) {
    return 'INCONCLUSIVE';
  }
  if (phase === 'after-fix') {
    return exitCode === 0 ? 'STILL_VULNERABLE' : 'MITIGATED';
  }
  return exitCode === 0 ? 'CONFIRMED' : 'NOT_REPRODUCED';
}

function initTerminalPageDom(meta) {
  document.title = `cm-browser · ${meta.shortId}`;
  const html = document.documentElement;
  const body = document.body;
  Object.assign(html.style, {
    margin: '0',
    padding: '0',
    width: '100%',
    height: '100%',
    background: '#080c12',
  });
  Object.assign(body.style, {
    margin: '0',
    padding: '28px',
    boxSizing: 'border-box',
    width: '100%',
    height: '100%',
    display: 'flex',
    alignItems: 'stretch',
    justifyContent: 'center',
    background: 'radial-gradient(circle at top left, #132238 0%, #080c12 65%)',
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    color: '#e6edf3',
  });

  const frame = document.createElement('div');
  Object.assign(frame.style, {
    width: '100%',
    height: '100%',
    display: 'flex',
    flexDirection: 'column',
    background: '#0d1117',
    border: '1px solid #30363d',
    borderRadius: '12px',
    overflow: 'hidden',
    boxShadow: '0 24px 64px rgba(0, 0, 0, 0.55)',
  });

  const titleBar = document.createElement('div');
  Object.assign(titleBar.style, {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '12px 16px',
    background: '#161b22',
    borderBottom: '1px solid #30363d',
    fontSize: '13px',
  });

  const leftGroup = document.createElement('div');
  Object.assign(leftGroup.style, { display: 'flex', alignItems: 'center', gap: '8px' });
  for (const color of ['#ff5f56', '#ffbd2e', '#27c93f']) {
    const dot = document.createElement('span');
    Object.assign(dot.style, {
      width: '11px',
      height: '11px',
      borderRadius: '50%',
      background: color,
      display: 'inline-block',
    });
    leftGroup.appendChild(dot);
  }
  const titleText = document.createElement('span');
  Object.assign(titleText.style, { marginLeft: '10px', color: '#c9d1d9', fontWeight: '600' });
  titleText.textContent = `cm-browser · ${meta.shortId} · ${meta.cwe} · ${meta.phase}`;
  leftGroup.appendChild(titleText);

  const modePill = document.createElement('span');
  const isReplay = meta.mode === 'terminal-replay';
  Object.assign(modePill.style, {
    padding: '3px 10px',
    borderRadius: '999px',
    fontSize: '11px',
    fontWeight: '700',
    letterSpacing: '0.04em',
    background: isReplay ? 'rgba(210, 153, 34, 0.18)' : 'rgba(56, 139, 253, 0.18)',
    border: isReplay ? '1px solid rgba(210, 153, 34, 0.6)' : '1px solid rgba(56, 139, 253, 0.6)',
    color: isReplay ? '#e3b341' : '#79c0ff',
  });
  modePill.textContent = isReplay ? 'CAPTURED LOG REPLAY (NO EXEC)' : 'LIVE VERIFICATION RUN';

  titleBar.appendChild(leftGroup);
  titleBar.appendChild(modePill);

  const metaBar = document.createElement('div');
  Object.assign(metaBar.style, {
    padding: '10px 18px',
    background: '#11161d',
    borderBottom: '1px solid #21262d',
    fontSize: '12px',
    color: '#8b949e',
    display: 'flex',
    justifyContent: 'space-between',
    gap: '16px',
  });
  const metaTitle = document.createElement('span');
  Object.assign(metaTitle.style, {
    color: '#e6edf3',
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
  });
  metaTitle.textContent = `[${meta.severity}] ${meta.title}`;
  const metaLoc = document.createElement('span');
  Object.assign(metaLoc.style, { flexShrink: '0', color: '#8b949e' });
  metaLoc.textContent = meta.location;
  metaBar.appendChild(metaTitle);
  metaBar.appendChild(metaLoc);

  const output = document.createElement('div');
  output.id = '__cm_term_out__';
  Object.assign(output.style, {
    flex: '1',
    padding: '16px 20px',
    overflowY: 'auto',
    fontSize: '13.5px',
    lineHeight: '1.52',
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
  });

  const promptLine = document.createElement('div');
  promptLine.id = '__cm_term_prompt__';
  Object.assign(promptLine.style, { marginBottom: '10px', color: '#e6edf3' });
  const promptPrefix = document.createElement('span');
  promptPrefix.style.color = '#3fb950';
  promptPrefix.style.fontWeight = '700';
  promptPrefix.textContent = `${meta.repoName} $ `;
  const promptCmd = document.createElement('span');
  promptCmd.id = '__cm_term_cmd__';
  promptCmd.style.color = '#f0f6fc';
  promptCmd.textContent = '';
  const cursor = document.createElement('span');
  cursor.id = '__cm_term_cursor__';
  Object.assign(cursor.style, {
    display: 'inline-block',
    width: '8px',
    height: '15px',
    background: '#79c0ff',
    verticalAlign: 'text-bottom',
    marginLeft: '2px',
  });
  promptLine.appendChild(promptPrefix);
  promptLine.appendChild(promptCmd);
  promptLine.appendChild(cursor);
  output.appendChild(promptLine);

  const footer = document.createElement('div');
  footer.id = '__cm_term_footer__';
  Object.assign(footer.style, {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '10px 18px',
    background: '#161b22',
    borderTop: '1px solid #30363d',
    fontSize: '12px',
    color: '#8b949e',
  });
  const footerInfo = document.createElement('span');
  footerInfo.id = '__cm_term_footer_info__';
  footerInfo.textContent = 'Ready — secrets redacted automatically';
  const verdictPill = document.createElement('span');
  verdictPill.id = '__cm_term_verdict__';
  Object.assign(verdictPill.style, {
    padding: '3px 10px',
    borderRadius: '6px',
    fontWeight: '700',
    fontSize: '12px',
    background: '#21262d',
    color: '#c9d1d9',
  });
  verdictPill.textContent = 'RUNNING';
  footer.appendChild(footerInfo);
  footer.appendChild(verdictPill);

  frame.appendChild(titleBar);
  frame.appendChild(metaBar);
  frame.appendChild(output);
  frame.appendChild(footer);
  body.appendChild(frame);
}

async function renderTerminalVideo({
  phaseDir,
  channel,
  headed,
  trace,
  meta,
  commandLabel,
  lines,
  verdict,
  footerText,
}) {
  const chromium = await loadChromium();
  const launchOptions = { headless: !headed };
  if (channel === 'chrome') {
    launchOptions.channel = 'chrome';
  } else if (channel !== 'bundled') {
    throw new Error(`Invalid --channel '${channel}'. Use 'chrome' or 'bundled'.`);
  }

  let browser;
  let context;
  let video;
  let videoPath = '';
  let tracePath = '';
  const screenshots = [];

  try {
    browser = await chromium.launch(launchOptions);
  } catch (err) {
    const skillDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    throw new Error(
      `Failed to launch Chromium (channel='${channel}'): ${err.message}\n` +
        `Hint: verify Google Chrome is installed or run 'npx --prefix ${skillDir} playwright-core install chromium'.`
    );
  }

  try {
    context = await browser.newContext({
      viewport: VIEWPORT,
      recordVideo: { dir: phaseDir, size: VIEWPORT },
    });
    if (trace) {
      await context.tracing.start({ screenshots: true, snapshots: true });
    }
    // Never allow any network request from the rendered terminal view.
    await context.route('**/*', async (route) => {
      if (route.request().url().startsWith('about:')) {
        await route.continue();
      } else {
        await route.abort('blockedbyclient');
      }
    });

    const page = await context.newPage();
    video = page.video();
    await page.goto('about:blank');
    await page.evaluate(initTerminalPageDom, meta);
    await page.waitForTimeout(300);

    const beforeShot = path.join(phaseDir, '00-before.png');
    await page.screenshot({ path: beforeShot });
    screenshots.push({ name: '00-before', path: beforeShot });

    // Type the command label in chunks so the prompt reads naturally in the .webm.
    const chunkSize = Math.max(2, Math.ceil(commandLabel.length / 10));
    for (let i = chunkSize; i <= commandLabel.length + chunkSize; i += chunkSize) {
      const slice = commandLabel.slice(0, Math.min(i, commandLabel.length));
      await page.evaluate((text) => {
        const el = document.getElementById('__cm_term_cmd__');
        if (el) el.textContent = text;
      }, slice);
      await page.waitForTimeout(45);
      if (slice.length === commandLabel.length) break;
    }
    await page.evaluate(() => {
      const c = document.getElementById('__cm_term_cursor__');
      if (c) c.style.display = 'none';
    });
    await page.waitForTimeout(250);

    // Pace output between ~2.5s and ~8s total regardless of how fast the script ran.
    const cappedLines = lines.slice(0, MAX_TRANSCRIPT_LINES);
    const perLineMs = cappedLines.length > 0 ? Math.max(40, Math.min(260, Math.floor(6000 / cappedLines.length))) : 200;

    for (const entry of cappedLines) {
      await page.evaluate(({ stream, text }) => {
        const out = document.getElementById('__cm_term_out__');
        if (!out) return;
        const row = document.createElement('div');
        row.style.minHeight = '1.2em';
        if (stream === 'stderr' || /^\s*\[-\]/.test(text)) {
          row.style.color = '#ff7b72';
        } else if (/EXPLOIT SUCCESSFUL/i.test(text)) {
          row.style.color = '#3fb950';
          row.style.fontWeight = '700';
          row.style.marginTop = '4px';
        } else if (/^\s*\[\+\]/.test(text)) {
          row.style.color = '#56d364';
        } else if (/^\s*\[\*\]/.test(text)) {
          row.style.color = '#79c0ff';
        } else if (stream === 'meta') {
          row.style.color = '#d29922';
        } else {
          row.style.color = '#e6edf3';
        }
        row.textContent = text;
        out.appendChild(row);
        out.scrollTop = out.scrollHeight;
      }, entry);
      await page.waitForTimeout(perLineMs);
    }

    if (lines.length > MAX_TRANSCRIPT_LINES) {
      await page.evaluate((omitted) => {
        const out = document.getElementById('__cm_term_out__');
        if (!out) return;
        const row = document.createElement('div');
        row.style.color = '#d29922';
        row.textContent = `...[${omitted} additional line(s) omitted; see evidence.json]`;
        out.appendChild(row);
        out.scrollTop = out.scrollHeight;
      }, lines.length - MAX_TRANSCRIPT_LINES);
    }

    await page.evaluate(
      ({ finalVerdict, finalFooter }) => {
        const info = document.getElementById('__cm_term_footer_info__');
        if (info) info.textContent = finalFooter;
        const pill = document.getElementById('__cm_term_verdict__');
        if (!pill) return;
        pill.textContent = finalVerdict;
        if (finalVerdict === 'CONFIRMED' || finalVerdict === 'STILL_VULNERABLE') {
          pill.style.background = 'rgba(248, 81, 73, 0.2)';
          pill.style.border = '1px solid rgba(248, 81, 73, 0.7)';
          pill.style.color = '#ff7b72';
        } else if (finalVerdict === 'MITIGATED') {
          pill.style.background = 'rgba(63, 185, 80, 0.2)';
          pill.style.border = '1px solid rgba(63, 185, 80, 0.7)';
          pill.style.color = '#56d364';
        } else {
          pill.style.background = 'rgba(210, 153, 34, 0.2)';
          pill.style.border = '1px solid rgba(210, 153, 34, 0.7)';
          pill.style.color = '#e3b341';
        }
      },
      { finalVerdict: verdict, finalFooter: footerText }
    );

    const afterShot = path.join(phaseDir, '99-after.png');
    await page.screenshot({ path: afterShot });
    screenshots.push({ name: '99-after', path: afterShot });
    await page.waitForTimeout(1200);

    if (trace) {
      tracePath = path.join(phaseDir, 'trace.zip');
      await context.tracing.stop({ path: tracePath }).catch(() => {
        tracePath = '';
      });
    }
  } finally {
    if (context) {
      await context.close();
    }
    if (video) {
      try {
        const rawVideoPath = await video.path();
        if (rawVideoPath && fs.existsSync(rawVideoPath)) {
          const targetVideoPath = path.join(phaseDir, 'recording.webm');
          fs.renameSync(rawVideoPath, targetVideoPath);
          videoPath = targetVideoPath;
        }
      } catch {
        // Ignore if video stream failed early.
      }
    }
    if (browser) {
      await browser.close();
    }
  }

  return { videoPath, tracePath, screenshots };
}

export async function runTerminalRecording({
  finding,
  repoPath,
  artifactDir,
  mode,
  phase = 'before-fix',
  outDir,
  targetUrl = '',
  statePaths = [],
  allowNonLocal = false,
  channel = 'chrome',
  headed = false,
  trace = true,
  restore = true,
  skipStateBackup = false,
  externalStateBackup = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  if (mode !== 'terminal-exec' && mode !== 'terminal-replay') {
    throw new Error(`Invalid terminal recording mode '${mode}'.`);
  }
  const validatedPhase = validatePhase(phase);
  if (mode === 'terminal-replay' && validatedPhase === 'after-fix') {
    throw new Error(
      "Cannot use '--replay-log' with '--phase after-fix' because replaying older logs cannot verify a fix. Use '--exec-artifact' for live after-fix verification."
    );
  }
  if (!artifactDir || !fs.existsSync(artifactDir)) {
    throw new Error(
      `No matching CodeMender artifact directory found for ${String(finding?.finding_id || 'unknown').slice(0, 8)}. Run 'cm verify' first.`
    );
  }

  const validatedUrl = targetUrl ? validateTargetUrl(targetUrl, allowNonLocal) : '';
  const clampedTimeout = Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS, Number(timeoutMs) || DEFAULT_TIMEOUT_MS));
  const resolvedRepo = path.resolve(repoPath);
  const resolvedOutDir = path.resolve(outDir);
  const phaseDir = path.join(resolvedOutDir, validatedPhase);
  fs.mkdirSync(phaseDir, { recursive: true });

  const shortId = String(finding?.finding_id || 'unknown').slice(0, 8);
  const cwe = finding?.vuln_id || finding?.vuln_type || 'unknown';
  const relFile =
    finding?.file_path && resolvedRepo
      ? path.relative(resolvedRepo, finding.file_path) || finding.file_path
      : finding?.file_path || 'unknown';
  const location = `${relFile}:${finding?.start_line || '?'}-${finding?.end_line || finding?.start_line || '?'}`;

  let entries = [];
  let exitCode = null;
  let signal = null;
  let timedOut = false;
  let durationMs = 0;
  let specSource = '';
  let commandLabel = '';
  let backupOutcome = { backedUp: [], restored: false };
  let errorText = '';

  if (mode === 'terminal-replay') {
    const captured = extractCapturedTranscript(artifactDir);
    specSource = captured.source;
    commandLabel = `replay ${path.basename(captured.source)} (captured from cm verify — not re-executed)`;
    entries = captured.lines.map((line) => ({
      tMs: 0,
      stream: 'stdout',
      text: redactText(line),
    }));
  } else {
    specSource = path.join(artifactDir, 'exploit.sh');
    commandLabel = 'bash .exploit/exploit.sh';
    const trackedStatePaths = skipStateBackup
      ? []
      : [...new Set([...statePaths, 'data/uploads'])].filter((p) => {
          if (p !== 'data/uploads') return true;
          return fs.existsSync(path.join(resolvedRepo, 'data'));
        });

    const outcome = await withStateBackup(
      resolvedRepo,
      trackedStatePaths,
      async () => {
        const { stageDir, stagedExploit } = stageArtifactFiles(resolvedRepo, artifactDir);
        try {
          return await runStagedExploit(resolvedRepo, stagedExploit, {
            targetUrl: validatedUrl,
            timeoutMs: clampedTimeout,
          });
        } finally {
          fs.rmSync(stageDir, { recursive: true, force: true });
        }
      },
      { restore }
    );
    backupOutcome = externalStateBackup || { backedUp: outcome.backedUp, restored: outcome.restored };
    entries = outcome.result.entries;
    exitCode = outcome.result.exitCode;
    signal = outcome.result.signal;
    timedOut = outcome.result.timedOut;
    durationMs = outcome.result.durationMs;
    if (timedOut) {
      errorText = `exploit.sh timed out after ${clampedTimeout}ms`;
      entries.push({ tMs: durationMs, stream: 'stderr', text: `[-] ${errorText}` });
    }
  }

  const verdict = classifyTerminalVerdict(mode, validatedPhase, { exitCode, timedOut });
  const assertions =
    mode === 'terminal-exec'
      ? [
          {
            type: 'terminalExitCode',
            label: 'exploit.sh exit code == 0',
            vulnerableMatched: !timedOut && exitCode === 0,
            passedForPhase:
              validatedPhase === 'after-fix' ? !timedOut && exitCode !== 0 && exitCode !== null : !timedOut && exitCode === 0,
            detail: timedOut ? `timed out (${clampedTimeout}ms)` : `exit=${exitCode}${signal ? ` (${signal})` : ''}`,
          },
        ]
      : [];

  const footerText =
    mode === 'terminal-replay'
      ? `Captured replay from ${path.basename(specSource)} · ${entries.length} line(s) · secrets redacted`
      : timedOut
        ? `Timed out after ${(clampedTimeout / 1000).toFixed(1)}s · state restored=${backupOutcome.restored}`
        : `Exit code ${exitCode} · ${(durationMs / 1000).toFixed(2)}s · ${entries.length} line(s) · secrets redacted`;

  const media = await renderTerminalVideo({
    phaseDir,
    channel,
    headed,
    trace,
    meta: {
      shortId,
      cwe,
      phase: validatedPhase,
      mode,
      severity: finding?.severity || 'UNKNOWN',
      title: finding?.title || 'Untitled',
      location,
      repoName: path.basename(resolvedRepo) || 'repo',
    },
    commandLabel,
    lines: entries,
    verdict,
    footerText,
  });

  const passedCount = assertions.filter((a) => a.passedForPhase).length;
  const assertionSummary =
    mode === 'terminal-replay' ? 'log replay (no live assertion)' : `${passedCount}/${assertions.length} passed`;

  const evidence = {
    schemaVersion: 1,
    mode,
    recordedAt: new Date().toISOString(),
    findingId: finding?.finding_id || 'unknown',
    phase: validatedPhase,
    verdict,
    assertionSummary,
    targetUrl: validatedUrl || 'in-process / local repo',
    specSource,
    command: commandLabel,
    exitCode,
    signal,
    timedOut,
    durationMs,
    videoPath: media.videoPath,
    tracePath: media.tracePath,
    screenshots: media.screenshots,
    stepLog: [],
    assertions,
    capturedResponses: {},
    blockedRequests: [],
    consoleLogs: entries.slice(0, MAX_TRANSCRIPT_LINES).map((e) => ({ type: e.stream, text: e.text })),
    pageErrors: [],
    stateBackup: backupOutcome,
    error: errorText,
  };

  const evidencePath = path.join(phaseDir, 'evidence.json');
  fs.writeFileSync(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  const walkthroughPath = renderWalkthrough(resolvedOutDir, { ...finding, rel_file: relFile });

  return {
    mode,
    verdict,
    phase: validatedPhase,
    exitCode,
    durationMs,
    outDir: resolvedOutDir,
    phaseDir,
    videoPath: media.videoPath,
    tracePath: media.tracePath,
    evidencePath,
    walkthroughPath,
    screenshots: media.screenshots,
    assertions,
    stateBackup: backupOutcome,
    error: errorText,
  };
}
