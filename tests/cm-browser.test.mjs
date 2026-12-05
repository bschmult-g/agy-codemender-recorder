import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  checkFindingEligibility,
  detectLocalStatePaths,
  extractEndpointHints,
  parseCmReportJson,
  parseSimpleYaml,
  resolveFinding,
  resolveSessionArtifacts,
} from '../scripts/cm-artifacts.mjs';
import { buildScaffoldSpec, emitPlaywrightFiles } from '../scripts/emit-playwright.mjs';
import {
  expandPlaceholders,
  isUrlReachable,
  parseServerEnvEntries,
  withEphemeralServer,
} from '../scripts/ephemeral-server.mjs';
import {
  isAllowedRequestUrl,
  redactHeaders,
  redactText,
  redactValue,
  runRecording,
  validateStepSpec,
  validateTargetUrl,
  withStateBackup,
} from '../scripts/playwright-recorder.mjs';
import { extractCapturedTranscript, runTerminalRecording } from '../scripts/terminal-recorder.mjs';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const SKILL_DIR = path.resolve(TEST_DIR, '..');
const RECORDER_PATH = path.join(SKILL_DIR, 'scripts', 'playwright-recorder.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('redaction masks secrets in text, objects, headers, and dynamic tokens', () => {
  const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signature12345';
  const text = `Bearer supersecret999 jwt=${fakeJwt} {"resetToken":"zznyzcsp"} leak=customSecretVal usr=mdk_usr_elena_4a92f1e0c83b gh=ghp_1234567890abcdef aws=AKIAIOSFODNN7EXAMPLE gcp=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqe30 oauth=ya29.a0AfH6SMC_abcdefghijklmnop12345 llm=sk-proj_1234567890abcdefghijkl`;
  const cleaned = redactText(text, ['customSecretVal']);
  assert.ok(!cleaned.includes('supersecret999'));
  assert.ok(!cleaned.includes('signature12345'));
  assert.ok(!cleaned.includes('zznyzcsp'));
  assert.ok(!cleaned.includes('customSecretVal'));
  assert.ok(!cleaned.includes('4a92f1e0c83b'));
  assert.ok(!cleaned.includes('1234567890abcdef'));
  assert.ok(!cleaned.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!cleaned.includes('AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqe30'));
  assert.ok(!cleaned.includes('a0AfH6SMC_abcdefghijklmnop12345'));
  assert.ok(!cleaned.includes('1234567890abcdefghijkl'));
  assert.ok(cleaned.includes('[redacted]'));

  const obj = redactValue({
    email: 'elena@meridian.local',
    resetToken: 'zznyzcsp',
    nested: { password: 'short', ok: true },
  });
  assert.equal(obj.email, 'elena@meridian.local');
  assert.equal(obj.resetToken, 'zzny…[redacted]');
  assert.equal(obj.nested.password, '[REDACTED]');
  assert.equal(obj.nested.ok, true);

  const headers = redactHeaders({
    'content-type': 'application/json',
    authorization: 'Bearer abcdef123456',
    'set-cookie': 'sid=verysecretcookie; HttpOnly',
  });
  assert.equal(headers['content-type'], 'application/json');
  assert.ok(!headers.authorization.includes('abcdef123456'));
  assert.ok(!headers['set-cookie'].includes('verysecretcookie'));
});

test('validateTargetUrl and isAllowedRequestUrl enforce loopback and same-origin', () => {
  assert.equal(validateTargetUrl('http://127.0.0.1:3400/'), 'http://127.0.0.1:3400');
  assert.equal(validateTargetUrl('http://localhost:8080'), 'http://localhost:8080');
  assert.throws(() => validateTargetUrl('https://example.com'), /non-loopback/);
  assert.throws(() => validateTargetUrl('file:///etc/passwd'), /Unsupported URL scheme/);
  assert.equal(validateTargetUrl('https://example.com/', true), 'https://example.com');

  const origin = 'http://127.0.0.1:3400';
  assert.equal(isAllowedRequestUrl('http://127.0.0.1:3400/api/health', origin, false), true);
  assert.equal(isAllowedRequestUrl('about:blank', origin, false), true);
  assert.equal(isAllowedRequestUrl('data:image/svg+xml;base64,AA==', origin, false), true);
  assert.equal(isAllowedRequestUrl('http://127.0.0.1:9999/other', origin, false), false);
  assert.equal(isAllowedRequestUrl('https://evil.example/leak', origin, false), false);
  assert.equal(isAllowedRequestUrl('file:///etc/passwd', origin, false), false);
});

test('validateStepSpec accepts valid declarative spec and rejects unsafe inputs', () => {
  const repoDir = makeTempDir('cm-spec-repo-');
  try {
    const valid = validateStepSpec(
      {
        version: 1,
        viewport: { width: 1280, height: 720 },
        statePaths: ['data/app.db'],
        steps: [
          { action: 'goto', path: '/' },
          { action: 'screenshot', name: '00-before', maskSelectors: ['#secret'] },
          { action: 'fill', selector: '#email', value: 'user@local', sensitive: false },
          {
            action: 'waitForResponse',
            urlPath: '/api/reset',
            method: 'post',
            saveAs: 'resetResp',
            trigger: { action: 'click', selector: '#submit' },
          },
          { action: 'uploadFile', selector: '#file', filename: 'test.svg', mimeType: 'image/svg+xml', content: '<svg/>' },
          { action: 'fillFromResponse', selector: '#token', from: 'resetResp', key: 'resetToken' },
          { action: 'caption', text: 'Step 2: replay token', durationMs: 250 },
          { action: 'highlight', selector: '#out', label: 'Banner' },
          { action: 'assertResponseStatus', from: 'resetResp', statusWhenVulnerable: 200, statusWhenFixed: 403 },
          { action: 'assertResponseJson', from: 'resetResp', key: 'resetToken', expectPresentWhenVulnerable: true },
          { action: 'assertTextContains', selector: '#out', text: 'ok', timeoutMs: 1500 },
          { action: 'assertDomAttribute', selector: '#out', attribute: 'data-cm-poc', value: 'CM_POC_12345678', timeoutMs: 1500 },
        ],
      },
      { repoPath: repoDir }
    );
    assert.equal(valid.steps.length, 12);
    assert.equal(valid.steps[3].method, 'POST');
    assert.equal(valid.steps[5].sensitive, true);
    assert.equal(valid.steps[6].durationMs, 250);

    const badCases = [
      { version: 2, steps: [] },
      { version: 1, steps: [{ action: 'evaluate', code: 'alert(1)' }] },
      { version: 1, steps: [{ action: 'exec', cmd: 'id' }] },
      { version: 1, steps: [{ action: 'goto', path: 'https://evil.example/' }] },
      { version: 1, steps: [{ action: 'goto', path: '//evil.example/' }] },
      { version: 1, steps: [{ action: 'goto', path: 'javascript:alert(1)' }] },
      { version: 1, statePaths: ['../outside.db'], steps: [] },
      { version: 1, statePaths: ['/etc/passwd'], steps: [] },
      { version: 1, steps: [{ action: 'screenshot', name: '../escape' }] },
      { version: 1, steps: [{ action: 'wait', ms: 60000 }] },
      { version: 1, steps: [{ action: 'assertResponseJson', from: 'r', key: '__proto__.polluted' }] },
      { version: 1, steps: [{ action: 'fillFromResponse', selector: '#x', from: 'r', key: 'constructor.x' }] },
      { version: 1, steps: [{ action: 'caption', text: 'hi', durationMs: 60000 }] },
      { version: 1, steps: [{ action: 'panelLog', text: 'hi', level: 'invalid' }] },
      { version: 1, steps: [{ action: 'inspectSource', path: 'https://evil.example/a.js' }] },
      { version: 1, steps: [{ action: 'uploadFile', selector: '#f', filename: '../a.txt', mimeType: 'text/plain', content: 'x' }] },
    ];
    for (const bad of badCases) {
      assert.throws(() => validateStepSpec(bad, { repoPath: repoDir }), `Expected rejection for ${JSON.stringify(bad)}`);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('checkFindingEligibility blocks unverified findings unless VERIFIED, FIXED (after-fix), or forced', () => {
  assert.equal(checkFindingEligibility({ finding_id: '4265b9cc', status: 'VERIFIED' }).allowed, true);

  const openRes = checkFindingEligibility({ finding_id: '03190f80', status: 'OPEN' });
  assert.equal(openRes.allowed, false);
  assert.match(openRes.reason, /--verify/);

  const afterVerifyFail = checkFindingEligibility(
    { finding_id: '03190f80', status: 'EXPLOIT_FAILED' },
    { ranVerify: true }
  );
  assert.equal(afterVerifyFail.allowed, false);
  assert.match(afterVerifyFail.reason, /after 'cm verify'/);

  assert.equal(checkFindingEligibility({ finding_id: '03190f80', status: 'DISMISSED' }).allowed, false);
  assert.equal(checkFindingEligibility({ finding_id: '4265b9cc', status: 'FIXED' }).allowed, false);
  assert.equal(
    checkFindingEligibility({ finding_id: '4265b9cc', status: 'FIXED' }, { phase: 'after-fix' }).allowed,
    true
  );
  assert.equal(
    checkFindingEligibility({ finding_id: '03190f80', status: 'OPEN' }, { force: true }).allowed,
    true
  );
});

test('cm artifact loader parses noisy JSON, info.yaml, endpoints, and guards ID mismatch', () => {
  const noisy = `[INFO] loading\n[{"finding_id":"4265b9cc-1111","title":"Demo [brackets]"}]\n2026-12-04 [INFO] Session log: /tmp/x.log\n`;
  const findings = parseCmReportJson(noisy);
  assert.equal(findings.length, 1);
  assert.equal(resolveFinding(findings, '4265b9cc').title, 'Demo [brackets]');

  const yaml = parseSimpleYaml(`
vulnerability_id: "4265b9cc-1111"
severity: "CRITICAL"
vulnerability_tags:
  - "CWE-640"
  - "CWE-200"
chained_vulnerabilities: []
`);
  assert.equal(yaml.vulnerability_id, '4265b9cc-1111');
  assert.deepEqual(yaml.vulnerability_tags, ['CWE-640', 'CWE-200']);
  assert.deepEqual(yaml.chained_vulnerabilities, []);

  const hints = extractEndpointHints(
    'Call `POST /api/auth/password-reset/request`, then `POST /api/auth/password-reset/confirm`. Repeat POST /api/auth/password-reset/request.'
  );
  assert.deepEqual(hints, [
    { method: 'POST', path: '/api/auth/password-reset/request' },
    { method: 'POST', path: '/api/auth/password-reset/confirm' },
  ]);

  const tmp = makeTempDir('cm-artifacts-test-');
  try {
    const repoDir = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repoDir, 'data'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'data', 'meridian.db'), 'sqlite');

    const artifactsRoot = path.join(tmp, 'artifacts');
    const sessDir = path.join(artifactsRoot, 'Sess123');
    fs.mkdirSync(sessDir, { recursive: true });
    fs.writeFileSync(path.join(sessDir, 'info.yaml'), 'vulnerability_id: "4265b9cc-1111"\n');
    fs.writeFileSync(path.join(sessDir, 'REPORT.md'), 'Send `GET /api/tickets/export`.\n');
    fs.writeFileSync(
      path.join(sessDir, 'browser-steps.json'),
      JSON.stringify({ version: 1, findingId: '4265b9cc-1111', steps: [{ action: 'goto', path: '/' }] })
    );

    const matched = resolveSessionArtifacts(
      repoDir,
      { finding_id: '4265b9cc-1111', session_id: 'Sess123' },
      { artifactsRoot }
    );
    assert.equal(matched.idMismatch, false);
    assert.ok(matched.browserStepsRaw);
    assert.deepEqual(matched.detectedStatePaths, ['data/meridian.db']);
    assert.equal(matched.endpointHints[0].path, '/api/tickets/export');

    const mismatched = resolveSessionArtifacts(
      repoDir,
      { finding_id: 'deadbeef-9999', session_id: 'Sess123', title: 'Other Finding' },
      { artifactsRoot }
    );
    assert.equal(mismatched.idMismatch, true);
    assert.equal(mismatched.browserStepsRaw, null);

    // Simulates cm verify writing a new session folder whose info.yaml uses a CWE ID + matching title
    // while finding.session_id in `cm report -f json` still points to the earlier session folder.
    const newerSessDir = path.join(artifactsRoot, 'SessNew999');
    fs.mkdirSync(newerSessDir, { recursive: true });
    fs.writeFileSync(
      path.join(newerSessDir, 'info.yaml'),
      'vulnerability_id: "CWE-798"\nvulnerability_title: "Hardcoded Secrets in Config"\n'
    );
    fs.writeFileSync(path.join(newerSessDir, 'poc.js'), '// poc\n');
    const titleMatched = resolveSessionArtifacts(
      repoDir,
      { finding_id: '03190f80-1111', session_id: 'Sess123', title: 'Hardcoded Secrets in Config' },
      { artifactsRoot }
    );
    assert.equal(titleMatched.idMismatch, false);
    assert.equal(path.basename(titleMatched.artifactDir), 'SessNew999');
    assert.ok(titleMatched.files.includes('poc.js'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('emitPlaywrightFiles produces syntax-valid JS with safely escaped finding metadata', () => {
  const outDir = makeTempDir('cm-emit-test-');
  try {
    const hostileFinding = {
      finding_id: '4265b9cc-7280-5997-934c-8eabde951293',
      title: 'Title with `backticks`, ${process.exit(1)}, "quotes", and \nnewlines',
      severity: 'CRITICAL',
      status: 'VERIFIED',
      vuln_id: 'CWE-640',
      file_path: '/tmp/repo/server/routes/auth.js',
      start_line: 135,
      end_line: 156,
    };
    const spec = buildScaffoldSpec(hostileFinding, {
      endpointHints: [{ method: 'POST', path: '/api/auth/password-reset/request' }],
      detectedStatePaths: ['data/meridian.db'],
    });
    const emitted = emitPlaywrightFiles({
      finding: hostileFinding,
      repoPath: '/tmp/repo',
      targetUrl: 'http://127.0.0.1:3400',
      spec,
      specSource: 'scaffold',
      isScaffold: true,
      endpointHints: [{ method: 'POST', path: '/api/auth/password-reset/request' }],
      outDir,
      recorderModulePath: RECORDER_PATH,
    });

    assert.ok(fs.existsSync(emitted.scriptPath));
    assert.ok(fs.existsSync(emitted.templatePath));
    execFileSync(process.execPath, ['--check', emitted.scriptPath], { stdio: 'pipe' });
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('withStateBackup restores mutated DB and removes stray WAL sidecar even after error', async () => {
  const repoDir = makeTempDir('cm-state-test-');
  try {
    const dataDir = path.join(repoDir, 'data');
    fs.mkdirSync(dataDir, { recursive: true });
    const dbFile = path.join(dataDir, 'app.db');
    const walFile = `${dbFile}-wal`;
    fs.writeFileSync(dbFile, 'ORIGINAL_DB_BYTES');

    await assert.rejects(
      () =>
        withStateBackup(repoDir, ['data/app.db'], async () => {
          fs.writeFileSync(dbFile, 'MUTATED_DB_BYTES');
          fs.writeFileSync(walFile, 'NEW_WAL_FILE');
          throw new Error('boom');
        }),
      /boom/
    );

    assert.equal(fs.readFileSync(dbFile, 'utf8'), 'ORIGINAL_DB_BYTES');
    assert.equal(fs.existsSync(walFile), false);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('end-to-end Playwright recording captures before-fix vs after-fix .webm, screenshots, egress block, and redaction', async () => {
  let vulnerable = true;
  const rawSecret = 'zznyzcsp_secret_987';
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
  <body style="font-family: sans-serif; padding: 24px;">
    <h1>Local Auth Fixture</h1>
    <img src="https://example.invalid/blocked-pixel.png" alt="" />
    <form id="reset-form">
      <input id="email" name="email" type="email" />
      <button id="submit" type="submit">Request Reset</button>
    </form>
    <div id="banner" style="margin-top: 16px;"></div>
    <script>
      document.getElementById('reset-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const r = await fetch('/api/reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: document.getElementById('email').value })
        });
        const data = await r.json();
        const banner = document.getElementById('banner');
        if (data.resetToken) {
          banner.textContent = 'Token issued: ' + data.resetToken;
          console.warn('debug leak ' + data.resetToken);
        } else {
          banner.textContent = data.message;
        }
      });
    </script>
  </body>
</html>`);
      return;
    }
    if (req.method === 'POST' && req.url === '/api/reset') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (vulnerable) {
        res.end(JSON.stringify({ message: 'Issued', resetToken: rawSecret }));
      } else {
        res.end(JSON.stringify({ message: 'If an account exists, instructions were sent.' }));
      }
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const outDir = makeTempDir('cm-pw-e2e-');

  const finding = {
    finding_id: '4265b9cc-7280-5997-934c-8eabde951293',
    title: 'Fixture Reset Token Check',
    severity: 'CRITICAL',
    status: 'VERIFIED',
    vuln_id: 'CWE-640',
    file_path: 'server/routes/auth.js',
    rel_file: 'server/routes/auth.js',
    start_line: 135,
    end_line: 156,
  };

  const spec = {
    version: 1,
    findingId: finding.finding_id,
    viewport: { width: 960, height: 600 },
    steps: [
      { action: 'goto', path: '/' },
      { action: 'screenshot', name: '00-before' },
      { action: 'fill', selector: '#email', value: 'elena.vance@meridian.local' },
      {
        action: 'waitForResponse',
        urlPath: '/api/reset',
        method: 'POST',
        saveAs: 'resetResp',
        trigger: { action: 'click', selector: '#submit' },
      },
      { action: 'wait', ms: 300 },
      { action: 'highlight', selector: '#banner', label: 'Response banner' },
      {
        action: 'assertResponseJson',
        from: 'resetResp',
        key: 'resetToken',
        expectPresentWhenVulnerable: true,
        redact: true,
        description: 'Response exposes resetToken',
      },
      { action: 'screenshot', name: '99-after', maskSelectors: ['#banner'] },
    ],
  };

  try {
    const beforeRes = await runRecording({
      finding,
      targetUrl: baseUrl,
      spec,
      specSource: 'fixture',
      phase: 'before-fix',
      outDir,
    });
    assert.equal(beforeRes.verdict, 'CONFIRMED');
    assert.ok(fs.statSync(beforeRes.videoPath).size > 0, 'before-fix recording.webm should be non-empty');
    assert.ok(fs.statSync(beforeRes.tracePath).size > 0, 'before-fix trace.zip should be non-empty');
    assert.equal(beforeRes.screenshots.length, 2);
    assert.ok(beforeRes.blockedRequests.some((r) => r.url.includes('example.invalid')));

    vulnerable = false;
    const afterRes = await runRecording({
      finding,
      targetUrl: baseUrl,
      spec,
      specSource: 'fixture',
      phase: 'after-fix',
      outDir,
    });
    assert.equal(afterRes.verdict, 'MITIGATED');
    assert.ok(fs.statSync(afterRes.videoPath).size > 0, 'after-fix recording.webm should be non-empty');

    const beforeEvidence = JSON.parse(fs.readFileSync(beforeRes.evidencePath, 'utf8'));
    assert.deepEqual(beforeEvidence.pageErrors, [], 'cursor overlay and recording should produce no page errors');
    const beforeEvidenceText = fs.readFileSync(beforeRes.evidencePath, 'utf8');
    const walkthroughText = fs.readFileSync(afterRes.walkthroughPath, 'utf8');
    assert.ok(!beforeEvidenceText.includes(rawSecret), 'raw secret must be redacted in evidence.json');
    assert.ok(!walkthroughText.includes(rawSecret), 'raw secret must be redacted in walkthrough.md');
    assert.ok(walkthroughText.includes('Before Fix vs. After Fix Comparison'));
    assert.ok(walkthroughText.includes('Assertion Delta'));
    assert.ok(walkthroughText.includes('(before-fix/recording.webm)'), 'walkthrough should use portable relative video links');
    assert.ok(walkthroughText.includes('![00-before](before-fix/00-before.png)'), 'walkthrough should use portable relative image links');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('terminal recorder captures live exec-artifact (before/after) and no-exec replay-log .webm with redaction', async () => {
  const tmp = makeTempDir('cm-term-e2e-');
  const repoDir = path.join(tmp, 'repo');
  const artifactDir = path.join(tmp, 'artifact');
  const outDir = path.join(tmp, 'out');
  fs.mkdirSync(path.join(repoDir, 'data'), { recursive: true });
  fs.mkdirSync(artifactDir, { recursive: true });

  const dbPath = path.join(repoDir, 'data', 'app.db');
  fs.writeFileSync(dbPath, 'ORIGINAL');
  fs.writeFileSync(path.join(repoDir, 'flag.txt'), 'vulnerable');
  fs.writeFileSync(
    path.join(artifactDir, 'exploit.sh'),
    `#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "\${SCRIPT_DIR}/.." && pwd)"
echo "[*] Checking repo at \${REPO_ROOT}"
echo "MUTATED" > "\${REPO_ROOT}/data/app.db"
if [ "$(cat "\${REPO_ROOT}/flag.txt")" = "vulnerable" ]; then
  echo "[+] Leaked key: mdk_live_9f82a4c71b6e30d58a91c4e2b7f03618"
  echo "EXPLOIT SUCCESSFUL"
  exit 0
fi
echo "[-] Mitigated" >&2
exit 1
`
  );
  fs.writeFileSync(
    path.join(artifactDir, 'REPORT.md'),
    '# Demo\n\n```bash\n$ .exploit/exploit.sh\n[*] Step 1\n[+] Leaked key: whsec_meridian_ops_7c41d9e028a6b5f3\nEXPLOIT SUCCESSFUL\n```\n'
  );

  const finding = {
    finding_id: '03190f80-bd2d-57e1-be4f-0be20e3c81b2',
    title: 'Hardcoded Secrets Fixture',
    severity: 'CRITICAL',
    status: 'VERIFIED',
    vuln_id: 'CWE-798',
    file_path: path.join(repoDir, 'server/config.js'),
    start_line: 14,
    end_line: 23,
  };

  try {
    const extracted = extractCapturedTranscript(artifactDir);
    assert.ok(extracted.lines.some((l) => l.includes('EXPLOIT SUCCESSFUL')));

    const beforeRes = await runTerminalRecording({
      finding,
      repoPath: repoDir,
      artifactDir,
      mode: 'terminal-exec',
      phase: 'before-fix',
      outDir,
      statePaths: ['data/app.db'],
    });
    assert.equal(beforeRes.verdict, 'CONFIRMED');
    assert.equal(beforeRes.exitCode, 0);
    assert.ok(fs.statSync(beforeRes.videoPath).size > 0);
    assert.equal(fs.readFileSync(dbPath, 'utf8'), 'ORIGINAL', 'state must be restored after exploit.sh');
    assert.equal(
      fs.readdirSync(repoDir).some((n) => n.startsWith('.cm-browser-exec-')),
      false,
      'staging dir must be cleaned up'
    );
    const beforeEvidence = fs.readFileSync(beforeRes.evidencePath, 'utf8');
    assert.ok(!beforeEvidence.includes('9f82a4c71b6e30d58a91c4e2b7f03618'), 'prefixed key must be redacted');

    fs.writeFileSync(path.join(repoDir, 'flag.txt'), 'fixed');
    const afterRes = await runTerminalRecording({
      finding,
      repoPath: repoDir,
      artifactDir,
      mode: 'terminal-exec',
      phase: 'after-fix',
      outDir,
      statePaths: ['data/app.db'],
    });
    assert.equal(afterRes.verdict, 'MITIGATED');
    assert.equal(afterRes.exitCode, 1);
    const walkthrough = fs.readFileSync(afterRes.walkthroughPath, 'utf8');
    assert.ok(walkthrough.includes('Before Fix vs. After Fix Comparison'));

    const replayOut = path.join(tmp, 'replay');
    const replayRes = await runTerminalRecording({
      finding,
      repoPath: repoDir,
      artifactDir,
      mode: 'terminal-replay',
      phase: 'before-fix',
      outDir: replayOut,
    });
    assert.equal(replayRes.verdict, 'CAPTURED_LOG_REPLAY');
    assert.ok(fs.statSync(replayRes.videoPath).size > 0);
    const replayEvidence = fs.readFileSync(replayRes.evidencePath, 'utf8');
    assert.ok(!replayEvidence.includes('7c41d9e028a6b5f3'), 'whsec key must be redacted in replay');

    await assert.rejects(
      () =>
        runTerminalRecording({
          finding,
          repoPath: repoDir,
          artifactDir,
          mode: 'terminal-replay',
          phase: 'after-fix',
          outDir: replayOut,
        }),
      /cannot verify a fix/i
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('detectLocalStatePaths scans common DB and upload locations across stacks', () => {
  const repoDir = makeTempDir('cm-detect-state-');
  try {
    fs.mkdirSync(path.join(repoDir, 'instance'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'storage', 'uploads'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'app.sqlite3'), '');
    fs.writeFileSync(path.join(repoDir, 'instance', 'flask.db'), '');
    const found = detectLocalStatePaths(repoDir);
    assert.deepEqual(found, ['app.sqlite3', 'instance/flask.db', 'storage/uploads']);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('withEphemeralServer spawns on a free port with placeholder expansion, stops before exit, and cleans temp dir', async () => {
  assert.deepEqual(parseServerEnvEntries(['FOO=bar=baz']), [['FOO', 'bar=baz']]);
  assert.throws(() => parseServerEnvEntries(['1BAD=val']), /Invalid environment variable/);
  assert.throws(() => parseServerEnvEntries(['NOEQUALS']), /Expected KEY=VALUE/);
  assert.equal(
    expandPlaceholders('sqlite:///{{TMP_DIR}}/t.db?p={{PORT}}&h={{HOST}}', {
      port: 4321,
      host: '127.0.0.1',
      tmpDir: '/tmp/x',
    }),
    'sqlite:///tmp/x/t.db?p=4321&h=127.0.0.1'.replace('///tmp', '////tmp')
  );

  const repoDir = makeTempDir('cm-ephem-repo-');
  const serverScript = path.join(repoDir, 'srv.mjs');
  fs.writeFileSync(
    serverScript,
    `import fs from 'node:fs';
import http from 'node:http';
const port = Number(process.env.PORT);
const outFile = process.env.CUSTOM_DB;
fs.writeFileSync(outFile, 'seeded:' + port);
const s = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, db: outFile, extra: process.env.PORT_COPY }));
    return;
  }
  res.writeHead(404);
  res.end();
});
s.listen(port, '127.0.0.1');
`
  );

  let observedUrl = '';
  let observedTmp = '';
  try {
    await withEphemeralServer(
      {
        command: `${process.execPath} srv.mjs`,
        repoPath: repoDir,
        serverEnv: ['CUSTOM_DB={{TMP_DIR}}/app.db', 'PORT_COPY={{PORT}}'],
        readyPath: '/health',
        readyTimeoutMs: 10_000,
      },
      async ({ baseUrl, port, tmpDir }) => {
        observedUrl = baseUrl;
        observedTmp = tmpDir;
        const res = await fetch(`${baseUrl}/health`);
        const json = await res.json();
        assert.equal(json.ok, true);
        assert.equal(json.db, path.join(tmpDir, 'app.db'));
        assert.equal(json.extra, String(port));
        assert.equal(fs.readFileSync(path.join(tmpDir, 'app.db'), 'utf8'), `seeded:${port}`);
      }
    );

    assert.equal(fs.existsSync(observedTmp), false, 'ephemeral tmpDir should be deleted on exit');
    assert.equal(await isUrlReachable(observedUrl, 300), false, 'ephemeral server should be stopped on exit');

    await assert.rejects(
      () =>
        withEphemeralServer(
          {
            command: `${process.execPath} -e "console.error('startup-boom'); process.exit(3)"`,
            repoPath: repoDir,
            readyTimeoutMs: 5_000,
          },
          async () => {}
        ),
      /exited early \(code=3/
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('fillFromResponse, caption, wildcard waitForResponse, and async assertSelectorVisible work end-to-end', async () => {
  let vulnerable = true;
  const leakedToken = 'chainTok_918273645';
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
  <body style="font-family: sans-serif; padding: 24px;">
    <button id="issue" type="button">Issue</button>
    <form id="confirm-form">
      <input id="tok" name="token" />
      <button id="confirm" type="submit">Confirm</button>
    </form>
    <div id="result"></div>
    <script>
      document.getElementById('issue').addEventListener('click', async () => {
        await fetch('/api/tickets/42/token', { method: 'POST' });
      });
      document.getElementById('confirm-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const val = document.getElementById('tok').value;
        if (val === '${leakedToken}') {
          setTimeout(() => {
            const el = document.createElement('div');
            el.id = 'async-pwn';
            el.setAttribute('data-cm-poc', 'CM_POC_CHAIN');
            el.textContent = 'Account takeover confirmed';
            document.getElementById('result').appendChild(el);
          }, 300);
        }
      });
    </script>
  </body>
</html>`);
      return;
    }
    if (req.method === 'POST' && req.url === '/api/tickets/42/token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(vulnerable ? { nested: { token: leakedToken } } : { ok: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const outDir = makeTempDir('cm-chain-e2e-');

  const finding = {
    finding_id: 'abcdef12-0000-0000-0000-000000000000',
    title: 'Chained Token Takeover Fixture',
    severity: 'HIGH',
    status: 'VERIFIED',
    vuln_id: 'CWE-640',
  };

  try {
    const chainSpec = {
      version: 1,
      findingId: finding.finding_id,
      steps: [
        { action: 'goto', path: '/' },
        { action: 'caption', text: 'Step 1: request token (<img src=x>)', durationMs: 100 },
        {
          action: 'waitForResponse',
          urlPath: '/api/tickets/*/token',
          method: 'POST',
          saveAs: 'tokResp',
          trigger: { action: 'click', selector: '#issue' },
        },
        { action: 'fillFromResponse', selector: '#tok', from: 'tokResp', key: 'nested.token', sensitive: true },
        { action: 'click', selector: '#confirm' },
        { action: 'assertSelectorVisible', selector: '#async-pwn', timeoutMs: 1500 },
        { action: 'assertTextContains', selector: '#async-pwn', text: 'Account takeover', timeoutMs: 800 },
        { action: 'assertDomAttribute', selector: '#async-pwn', attribute: 'data-cm-poc', value: 'CM_POC_CHAIN', timeoutMs: 800 },
      ],
    };

    const res = await runRecording({
      finding,
      targetUrl: baseUrl,
      spec: chainSpec,
      specSource: 'fixture',
      phase: 'before-fix',
      outDir,
      trace: false,
    });
    assert.equal(res.verdict, 'CONFIRMED');
    const evText = fs.readFileSync(res.evidencePath, 'utf8');
    assert.ok(!evText.includes(leakedToken), 'fillFromResponse secret must be redacted from evidence.json');

    // Verify after-fix with absent element does not stall for 10s when short timeoutMs is used.
    vulnerable = false;
    const fastAfterSpec = {
      version: 1,
      findingId: finding.finding_id,
      steps: [
        { action: 'goto', path: '/' },
        { action: 'assertSelectorVisible', selector: '#async-pwn', timeoutMs: 300 },
        { action: 'assertTextContains', selector: '#async-pwn', text: 'Account takeover', timeoutMs: 300 },
        { action: 'assertDomAttribute', selector: '#async-pwn', attribute: 'data-cm-poc', value: 'CM_POC_CHAIN', timeoutMs: 300 },
      ],
    };
    const started = Date.now();
    const afterRes = await runRecording({
      finding,
      targetUrl: baseUrl,
      spec: fastAfterSpec,
      specSource: 'fixture',
      phase: 'after-fix',
      outDir,
      trace: false,
    });
    const elapsedMs = Date.now() - started;
    assert.equal(afterRes.verdict, 'MITIGATED');
    assert.ok(elapsedMs < 8000, `after-fix assertions should finish quickly, took ${elapsedMs}ms`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('terminal recorder exports TARGET_URL, BASE_URL, and CM_BROWSER_URL to staged exploit.sh', async () => {
  const tmp = makeTempDir('cm-term-env-');
  const repoDir = path.join(tmp, 'repo');
  const artifactDir = path.join(tmp, 'artifact');
  const outDir = path.join(tmp, 'out');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(artifactDir, { recursive: true });
  fs.writeFileSync(
    path.join(artifactDir, 'exploit.sh'),
    `#!/usr/bin/env bash
set -euo pipefail
echo "TARGET_URL=\${TARGET_URL:-}"
echo "BASE_URL=\${BASE_URL:-}"
echo "CM_BROWSER_URL=\${CM_BROWSER_URL:-}"
echo "PORT=\${PORT:-}"
`
  );
  const finding = {
    finding_id: '11223344-0000-0000-0000-000000000000',
    title: 'Env passthrough fixture',
    severity: 'LOW',
    status: 'VERIFIED',
    vuln_id: 'CWE-200',
  };
  try {
    const res = await runTerminalRecording({
      finding,
      repoPath: repoDir,
      artifactDir,
      mode: 'terminal-exec',
      phase: 'before-fix',
      outDir,
      targetUrl: 'http://127.0.0.1:45678',
      trace: false,
    });
    assert.equal(res.verdict, 'CONFIRMED');
    const ev = JSON.parse(fs.readFileSync(res.evidencePath, 'utf8'));
    const joined = ev.consoleLogs.map((l) => l.text).join('\n');
    assert.ok(joined.includes('TARGET_URL=http://127.0.0.1:45678'));
    assert.ok(joined.includes('BASE_URL=http://127.0.0.1:45678'));
    assert.ok(joined.includes('CM_BROWSER_URL=http://127.0.0.1:45678'));
    assert.ok(joined.includes('PORT=45678'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('side-by-side Attacker View renders inspectSource snippet and panelLog alongside the browser UI', async () => {
  let observedInspectHeaders = null;
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': 'sid=should_not_be_sent; Path=/',
      });
      res.end(`<!doctype html>
<html>
  <body style="font-family: sans-serif; padding: 24px;">
    <h1>Login</h1>
    <input id="email" />
    <input id="pw" type="password" />
    <button id="go" type="button">Sign in</button>
    <div id="status"></div>
    <script>
      document.getElementById('go').addEventListener('click', () => {
        document.getElementById('status').textContent = 'Signed in as ADMIN';
      });
    </script>
  </body>
</html>`);
      return;
    }
    if (req.method === 'GET' && req.url === '/js/login.js') {
      observedInspectHeaders = { ...req.headers };
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end([
        '// Client login helper',
        'const DEMO_CREDS = {',
        '  email: "admin@demo.local",',
        '  password: "demo-secret-password-99"',
        '};',
      ].join('\n'));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const outDir = makeTempDir('cm-sidepanel-e2e-');
  const finding = {
    finding_id: 'f399fb98-0000-0000-0000-000000000000',
    title: 'Hardcoded Creds in Client JS',
    severity: 'CRITICAL',
    status: 'VERIFIED',
    vuln_id: 'CWE-798',
  };

  try {
    const spec = {
      version: 1,
      findingId: finding.finding_id,
      sidePanel: true,
      steps: [
        { action: 'goto', path: '/' },
        {
          action: 'inspectSource',
          path: '/js/login.js',
          matches: ['admin@demo.local', 'demo-secret-password-99'],
          contextLines: 2,
          label: 'Fetching /js/login.js to extract embedded credentials...',
          redact: false,
          durationMs: 150,
        },
        {
          action: 'panelLog',
          level: 'success',
          text: '[+] Discovered credentials: email=admin@demo.local, password=demo-secret-password-99 <img src=x>',
          redact: false,
          durationMs: 150,
        },
        { action: 'fill', selector: '#email', value: 'admin@demo.local' },
        { action: 'fill', selector: '#pw', value: 'demo-secret-password-99', sensitive: true },
        { action: 'click', selector: '#go' },
        { action: 'assertSelectorVisible', selector: '#__cm_side_panel__', timeoutMs: 1000 },
        { action: 'assertTextContains', selector: '#status', text: 'Signed in as ADMIN', timeoutMs: 1000 },
      ],
    };

    const res = await runRecording({
      finding,
      targetUrl: baseUrl,
      spec,
      specSource: 'fixture',
      phase: 'before-fix',
      outDir,
      trace: false,
    });
    assert.equal(res.verdict, 'CONFIRMED');
    assert.ok(fs.statSync(res.videoPath).size > 0);
    const ev = JSON.parse(fs.readFileSync(res.evidencePath, 'utf8'));
    assert.deepEqual(ev.pageErrors, [], 'side panel should produce no page errors');
    const inspectStep = ev.stepLog.find((s) => s.action === 'inspectSource');
    assert.equal(inspectStep.matched, true);
    assert.equal(inspectStep.firstMatchLine, 3);
    assert.equal(inspectStep.unauthenticated, true);
    assert.equal(observedInspectHeaders?.cookie, undefined, 'inspectSource must omit cookies');
    assert.equal(observedInspectHeaders?.authorization, undefined, 'inspectSource must omit Authorization header');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
