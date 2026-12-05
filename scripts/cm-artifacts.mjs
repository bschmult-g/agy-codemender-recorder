import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_ARTIFACTS_CHARS = 1500;
const MAX_REPORT_BYTES = 64 * 1024;
const SESSION_ID_RE = /^[A-Za-z0-9_-]+$/;
const ENDPOINT_RE = /\b(GET|POST|PUT|PATCH|DELETE)\s+(\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+)/g;
const DB_EXT_RE = /\.(db|sqlite|sqlite3|duckdb)$/i;
const STATE_SCAN_DIRS = ['.', 'data', 'db', 'storage', 'var', 'instance'];
const UPLOAD_CANDIDATE_DIRS = ['data/uploads', 'uploads', 'storage/uploads', 'public/uploads'];

export const CM_VERIFY_UI_CONTEXT = `If this finding is reachable through the application's web UI, also save a declarative, non-destructive browser check file at .exploit/browser-steps.json (version 1) for deterministic Playwright recording.
Allowed schema:
{
  "version": 1,
  "findingId": "<full-finding-id>",
  "title": "<short description>",
  "sidePanel": true,
  "viewport": { "width": 1280, "height": 800 },
  "statePaths": ["<optional relative mutable local DB/upload paths>"],
  "steps": [
    { "action": "goto", "path": "/..." },
    { "action": "screenshot", "name": "00-before" },
    { "action": "click", "selector": "<css>" },
    { "action": "fill", "selector": "<css>", "value": "<text>", "sensitive": false },
    { "action": "fillFromResponse", "selector": "<css>", "from": "resp", "key": "field.path", "sensitive": true },
    { "action": "press", "selector": "<css>", "key": "Enter" },
    { "action": "uploadFile", "selector": "<css>", "filename": "poc.svg", "mimeType": "image/svg+xml", "content": "..." },
    { "action": "wait", "ms": 800 },
    { "action": "waitForSelector", "selector": "<css>", "state": "visible" },
    { "action": "waitForResponse", "urlPath": "/api/...", "method": "POST", "saveAs": "resp", "trigger": { "action": "click", "selector": "<css>" } },
    { "action": "highlight", "selector": "<css>", "label": "Observed state" },
    { "action": "caption", "text": "Step explanation", "durationMs": 700 },
    { "action": "panelLog", "level": "info", "text": "[*] Attacker step commentary", "durationMs": 500 },
    { "action": "inspectSource", "path": "/js/views/login.js", "match": "hardcoded-pattern", "contextLines": 3, "label": "Fetching exposed client asset", "durationMs": 1200 },
    { "action": "assertResponseStatus", "from": "resp", "statusWhenVulnerable": 200, "statusWhenFixed": 403 },
    { "action": "assertResponseJson", "from": "resp", "key": "field.path", "expectPresentWhenVulnerable": true, "redact": true },
    { "action": "assertSelectorVisible", "selector": "<css>", "expectWhenVulnerable": true },
    { "action": "assertTextContains", "selector": "<css>", "text": "...", "expectWhenVulnerable": true },
    { "action": "assertConsoleContains", "text": "CM_POC_<short8>", "expectWhenVulnerable": true },
    { "action": "assertDomAttribute", "selector": "<css>", "attribute": "data-cm-poc", "value": "CM_POC_<short8>", "expectWhenVulnerable": true },
    { "action": "screenshot", "name": "99-after", "maskSelectors": [] }
  ]
}
Rules: use relative paths only (no external URLs), real CSS selectors from the repo's frontend code, non-blocking/non-destructive checks (never alert()), and include at least one assertion distinguishing vulnerable vs fixed behavior. Do not include eval or arbitrary JavaScript.`;

function findJsonArraySlice(text, startIdx) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = startIdx; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === '[') {
      depth++;
    } else if (ch === ']') {
      depth--;
      if (depth === 0) {
        return text.slice(startIdx, i + 1);
      }
    }
  }
  return null;
}

export function parseCmReportJson(stdout) {
  const text = String(stdout || '');
  let pos = 0;
  let lastError = null;
  while ((pos = text.indexOf('[', pos)) !== -1) {
    const rest = text.slice(pos + 1).trimStart();
    if (rest.startsWith('{') || rest.startsWith(']')) {
      const candidate = findJsonArraySlice(text, pos);
      if (candidate) {
        try {
          const parsed = JSON.parse(candidate);
          if (Array.isArray(parsed)) {
            return parsed;
          }
        } catch (err) {
          lastError = err;
        }
      }
    }
    pos++;
  }
  if (lastError) {
    throw new Error(`Could not parse JSON from 'cm report': ${lastError.message}`);
  }
  throw new Error("No JSON findings array returned by 'cm report'.");
}

export function runCmReport(repoPath) {
  let stdout;
  try {
    stdout = execFileSync('cm', ['report', '-y', '-f', 'json', '--plain'], {
      cwd: repoPath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 20 * 1024 * 1024,
    });
  } catch (err) {
    const detail = (err.stderr || err.message || '').toString().trim();
    throw new Error(`Failed to run 'cm report -y -f json --plain' in ${repoPath}: ${detail}`);
  }
  return parseCmReportJson(stdout);
}

export function runCmVerify(repoPath, findingId, { model = '', withUiSteps = true, yes = true } = {}) {
  const args = ['verify', findingId];
  if (yes) {
    args.push('-y');
  }
  if (model) {
    args.push('--model', model);
  }
  if (withUiSteps) {
    args.push('-c', CM_VERIFY_UI_CONTEXT);
  }

  const res = spawnSync('cm', args, {
    cwd: repoPath,
    stdio: 'inherit',
  });
  if (res.error) {
    throw new Error(`Failed to execute 'cm verify': ${res.error.message}`);
  }
  return res.status ?? 1;
}

export function resolveFinding(findings, idPrefix) {
  const needle = String(idPrefix || '').toLowerCase();
  const matches = findings.filter(
    (f) => typeof f.finding_id === 'string' && f.finding_id.toLowerCase().startsWith(needle)
  );
  if (matches.length === 0) {
    throw new Error(`No finding matching prefix '${idPrefix}'. Run 'cm report' to check available IDs.`);
  }
  if (matches.length > 1) {
    const list = matches.map((m) => `  - ${m.finding_id.slice(0, 12)} (${m.severity}) ${m.title}`).join('\n');
    throw new Error(`Ambiguous finding prefix '${idPrefix}':\n${list}`);
  }
  return matches[0];
}

export function checkFindingEligibility(
  finding,
  { phase = 'before-fix', ranVerify = false, force = false } = {}
) {
  const status = String(finding?.status || 'UNKNOWN').toUpperCase();
  if (force || status === 'VERIFIED') {
    return { allowed: true, status, reason: '' };
  }
  if (status === 'FIXED' && phase === 'after-fix' && !ranVerify) {
    return { allowed: true, status, reason: '' };
  }
  const shortId = String(finding?.finding_id || 'unknown').slice(0, 8);
  if (ranVerify) {
    return {
      allowed: false,
      status,
      reason: `Finding ${shortId} status is '${status}' (not VERIFIED) after 'cm verify'. Skipping. Pass --force to override.`,
    };
  }
  if (status === 'FIXED') {
    return {
      allowed: false,
      status,
      reason: `Finding ${shortId} status is 'FIXED' (not VERIFIED). Re-run with '--phase after-fix' to record post-fix evidence, or pass '--force' to override.`,
    };
  }
  return {
    allowed: false,
    status,
    reason: `Finding ${shortId} status is '${status}' (not VERIFIED). Run 'cm verify ${shortId}' first or re-run with '--verify' (pass '--force' to override).`,
  };
}

function stripQuotes(raw) {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseSimpleYaml(content) {
  const result = {};
  let currentListKey = null;
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line.trim() || line.trimStart().startsWith('#')) {
      continue;
    }
    const listMatch = /^\s*-\s+(.+)$/.exec(line);
    if (listMatch && currentListKey) {
      result[currentListKey].push(stripQuotes(listMatch[1]));
      continue;
    }
    currentListKey = null;
    const kvMatch = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (!kvMatch) {
      continue;
    }
    const [, key, rawVal] = kvMatch;
    const val = rawVal.trim();
    if (val === '') {
      result[key] = [];
      currentListKey = key;
    } else if (val === '[]') {
      result[key] = [];
    } else {
      result[key] = stripQuotes(val);
    }
  }
  return result;
}

export function extractEndpointHints(text) {
  const seen = new Set();
  const hints = [];
  const input = String(text || '');
  ENDPOINT_RE.lastIndex = 0;
  let match;
  while ((match = ENDPOINT_RE.exec(input)) !== null) {
    const method = match[1].toUpperCase();
    const cleanedPath = match[2].replace(/[`'",.);:]+$/g, '');
    if (!cleanedPath.startsWith('/') || cleanedPath.startsWith('//')) {
      continue;
    }
    const key = `${method} ${cleanedPath}`;
    if (!seen.has(key)) {
      seen.add(key);
      hints.push({ method, path: cleanedPath });
    }
  }
  return hints;
}

export function readCmArtifactsSummary(repoPath, sessionId = '') {
  const args = ['report', '-y', '--artifacts', '--plain'];
  if (sessionId && SESSION_ID_RE.test(sessionId)) {
    args.push('--session', sessionId);
  }
  try {
    const stdout = execFileSync('cm', args, {
      cwd: repoPath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 4 * 1024 * 1024,
    }).trim();
    if (!stdout || /No artifacts captured/i.test(stdout)) {
      return '';
    }
    return stdout.slice(0, MAX_ARTIFACTS_CHARS);
  } catch {
    return '';
  }
}

export function detectLocalStatePaths(repoPath) {
  const detected = new Set();
  for (const relDir of STATE_SCAN_DIRS) {
    const absDir = relDir === '.' ? repoPath : path.join(repoPath, relDir);
    try {
      if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) continue;
      for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
        if (entry.isFile() && DB_EXT_RE.test(entry.name)) {
          detected.add(relDir === '.' ? entry.name : path.posix.join(relDir, entry.name));
        }
      }
    } catch {
      // Best-effort hint only.
    }
  }
  for (const relUpload of UPLOAD_CANDIDATE_DIRS) {
    try {
      const absUpload = path.join(repoPath, relUpload);
      if (fs.existsSync(absUpload) && fs.statSync(absUpload).isDirectory()) {
        detected.add(relUpload);
      }
    } catch {
      // Best-effort hint only.
    }
  }
  return [...detected].sort();
}

function readBoundedUtf8(filePath, maxBytes = MAX_REPORT_BYTES) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

const CWE_ID_RE = /^CWE-\d+$/i;

function inspectArtifactDir(realRoot, candidateDir, finding) {
  let realDir;
  let stat;
  try {
    stat = fs.statSync(candidateDir);
    if (!stat.isDirectory()) return null;
    realDir = fs.realpathSync(candidateDir);
  } catch {
    return null;
  }
  if (!realDir.startsWith(`${realRoot}${path.sep}`)) {
    return null;
  }

  let files;
  try {
    files = fs.readdirSync(realDir).sort();
  } catch {
    return null;
  }

  const findingId = String(finding?.finding_id || '').trim().toLowerCase();
  const findingTitle = String(finding?.title || '').trim().toLowerCase();

  let info = null;
  if (files.includes('info.yaml')) {
    try {
      info = parseSimpleYaml(readBoundedUtf8(path.join(realDir, 'info.yaml'), 16 * 1024));
    } catch {
      info = null;
    }
  }

  const infoId = String(info?.vulnerability_id || '').trim().toLowerCase();
  const infoTitle = String(info?.vulnerability_title || '').trim().toLowerCase();
  const infoHasConflictingUuid = Boolean(
    infoId && findingId && !CWE_ID_RE.test(infoId) && infoId !== findingId
  );

  let browserStepsPath = '';
  let browserStepsRaw = null;
  let specIdMatches = false;
  if (files.includes('browser-steps.json')) {
    const candidateSpec = path.join(realDir, 'browser-steps.json');
    try {
      const parsed = JSON.parse(readBoundedUtf8(candidateSpec, 256 * 1024));
      const specId = String(parsed?.findingId || '').trim().toLowerCase();
      if (specId && findingId && specId === findingId) {
        browserStepsPath = candidateSpec;
        browserStepsRaw = parsed;
        specIdMatches = true;
      } else if (!specId && !infoHasConflictingUuid) {
        browserStepsPath = candidateSpec;
        browserStepsRaw = parsed;
      }
    } catch {
      // Ignore malformed JSON so caller falls back cleanly.
    }
  }

  let rank = 0;
  if (specIdMatches) {
    rank = 3;
  } else if (infoId && findingId && infoId === findingId) {
    rank = 2;
  } else if (infoTitle && findingTitle && infoTitle === findingTitle && !infoHasConflictingUuid) {
    rank = 1;
  }

  return {
    realDir,
    mtimeMs: stat.mtimeMs,
    files,
    info,
    infoHasConflictingUuid,
    browserStepsPath,
    browserStepsRaw,
    rank,
  };
}

export function resolveSessionArtifacts(repoPath, finding, { artifactsRoot } = {}) {
  const root = path.resolve(artifactsRoot || path.join(os.homedir(), '.codemender', 'artifacts'));
  const sessionId = typeof finding?.session_id === 'string' ? finding.session_id.trim() : '';
  const detectedStatePaths = repoPath ? detectLocalStatePaths(repoPath) : [];
  const baseHintsText = [finding?.analysis || '', finding?.snippet || ''].join('\n');

  const empty = {
    artifactDir: '',
    files: [],
    info: null,
    idMismatch: false,
    browserStepsPath: '',
    browserStepsRaw: null,
    endpointHints: extractEndpointHints(baseHintsText),
    detectedStatePaths,
  };

  let realRoot;
  try {
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
      return empty;
    }
    realRoot = fs.realpathSync(root);
  } catch {
    return empty;
  }

  const inspected = [];
  let sessionInspect = null;
  try {
    for (const entry of fs.readdirSync(realRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      if (!SESSION_ID_RE.test(entry.name)) continue;
      const item = inspectArtifactDir(realRoot, path.join(realRoot, entry.name), finding);
      if (!item) continue;
      inspected.push(item);
      if (sessionId && entry.name === sessionId) {
        sessionInspect = item;
      }
    }
  } catch {
    return empty;
  }

  const matched = inspected.filter((item) => item.rank > 0);
  matched.sort((a, b) => {
    if (b.rank !== a.rank) return b.rank - a.rank;
    if (Boolean(b.browserStepsRaw) !== Boolean(a.browserStepsRaw)) {
      return b.browserStepsRaw ? 1 : -1;
    }
    return b.mtimeMs - a.mtimeMs;
  });

  const best = matched[0] || (sessionInspect && !sessionInspect.infoHasConflictingUuid ? sessionInspect : null);
  if (!best) {
    return {
      ...empty,
      idMismatch: Boolean(sessionInspect?.infoHasConflictingUuid),
    };
  }

  let reportText = '';
  if (best.files.includes('REPORT.md')) {
    try {
      reportText = readBoundedUtf8(path.join(best.realDir, 'REPORT.md'), MAX_REPORT_BYTES);
    } catch {
      reportText = '';
    }
  }

  const endpointHints = extractEndpointHints([reportText, baseHintsText].join('\n'));

  return {
    artifactDir: best.realDir,
    files: best.files,
    info: best.info,
    idMismatch: false,
    browserStepsPath: best.browserStepsPath,
    browserStepsRaw: best.browserStepsRaw,
    endpointHints,
    detectedStatePaths,
  };
}
