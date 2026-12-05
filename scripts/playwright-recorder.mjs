import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

const PHASE_RE = /^[a-z0-9_-]{1,40}$/i;
const SCREENSHOT_NAME_RE = /^[a-z0-9_-]{1,64}$/i;
const VAR_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,40}$/;
const ATTR_NAME_RE = /^[a-zA-Z_:][-a-zA-Z0-9_:.]*$/;
const SAFE_FILENAME_RE = /^[a-zA-Z0-9._-]{1,128}$/;
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const WAIT_STATES = new Set(['visible', 'attached', 'hidden', 'detached']);
const PANEL_LEVELS = new Set(['info', 'success', 'warn', 'error', 'code']);
const SIDE_PANEL_WIDTH = 420;
const SENSITIVE_KEY_RE =
  /token|password|passwd|secret|authorization|cookie|api[_-]?key|session|credential|private[_-]?key/i;
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)$/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b/g;
const BEARER_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{6,})/gi;
const INLINE_SECRET_JSON_RE =
  /("(?:resetToken|token|accessToken|refreshToken|password|newPassword|secret|apiKey|sessionId)"\s*:\s*")([^"]*)(")/gi;
const PREFIXED_KEY_RE =
  /\b(?:(?:mdk_(?:live|test|usr|api|sec)|whsec|sk_(?:live|test)|pk_(?:live|test)|gh[pousr])_[A-Za-z0-9_-]{6,}|(?:glpat|xox[baprs])-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z._-]{20,}|AKIA[0-9A-Z]{16})\b/g;
const FORBIDDEN_DOT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
const MAX_UPLOAD_BYTES = 1024 * 1024;
const MAX_WAIT_MS = 10_000;
const MAX_TIMEOUT_MS = 30_000;

export function validateTargetUrl(rawUrl, allowNonLocal = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid target URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL scheme '${parsed.protocol}'. Use http:// or https://.`);
  }
  if (!allowNonLocal && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(
      `Refusing non-loopback host '${parsed.hostname}'. Use localhost/127.0.0.1/[::1] or pass --allow-non-local for an authorized target.`
    );
  }
  return parsed.toString().replace(/\/$/, '');
}

export function validatePhase(phase) {
  const cleaned = String(phase || '').trim();
  if (!PHASE_RE.test(cleaned)) {
    throw new Error(`Invalid --phase '${phase}'. Use letters, digits, '-' or '_' (e.g. before-fix, after-fix).`);
  }
  return cleaned;
}

export function redactSecretString(value) {
  const str = String(value ?? '');
  if (str.length >= 8) {
    return `${str.slice(0, 4)}…[redacted]`;
  }
  return '[REDACTED]';
}

export function redactText(text, extraSecrets = []) {
  let out = String(text ?? '');
  out = out.replace(JWT_RE, (m) => redactSecretString(m));
  out = out.replace(BEARER_RE, (_m, prefix, secret) => `${prefix}${redactSecretString(secret)}`);
  out = out.replace(
    INLINE_SECRET_JSON_RE,
    (_m, prefix, secret, suffix) => `${prefix}${redactSecretString(secret)}${suffix}`
  );
  out = out.replace(PREFIXED_KEY_RE, (m) => redactSecretString(m));
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 4 && out.includes(secret)) {
      out = out.split(secret).join(redactSecretString(secret));
    }
  }
  return out;
}

export function redactValue(val, keyHint = '', extraSecrets = [], depth = 0) {
  if (depth > 10) {
    return '[TRUNCATED]';
  }
  if (keyHint && SENSITIVE_KEY_RE.test(keyHint)) {
    if (val === null || val === undefined || val === '') {
      return val;
    }
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      return redactSecretString(String(val));
    }
    return '[REDACTED]';
  }
  if (typeof val === 'string') {
    return redactText(val, extraSecrets);
  }
  if (Array.isArray(val)) {
    return val.map((item) => redactValue(item, '', extraSecrets, depth + 1));
  }
  if (val && typeof val === 'object') {
    const copy = {};
    for (const [k, v] of Object.entries(val)) {
      copy[k] = redactValue(v, k, extraSecrets, depth + 1);
    }
    return copy;
  }
  return val;
}

export function redactHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_HEADER_RE.test(k) ? redactSecretString(String(v)) : redactText(String(v));
  }
  return out;
}

export function getByDotPath(obj, dotPath) {
  const parts = String(dotPath || '').split('.').filter(Boolean);
  if (parts.length === 0) {
    return { present: false, value: undefined };
  }
  let cur = obj;
  for (const part of parts) {
    if (FORBIDDEN_DOT_KEYS.has(part)) {
      throw new Error(`Forbidden JSON key segment '${part}'.`);
    }
    if (cur === null || cur === undefined || typeof cur !== 'object' || !Object.hasOwn(cur, part)) {
      return { present: false, value: undefined };
    }
    cur = cur[part];
  }
  return { present: true, value: cur };
}

function assertNonEmptyString(val, label) {
  if (typeof val !== 'string' || val.trim() === '') {
    throw new Error(`${label} must be a non-empty string.`);
  }
  return val;
}

function validateRelativeNavPath(rawPath, label) {
  const p = assertNonEmptyString(rawPath, label).trim();
  if (/[\r\n\0]/.test(p)) {
    throw new Error(`${label} contains control characters.`);
  }
  if (p.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(p)) {
    throw new Error(`${label} must be a relative path (e.g. '/' or '/#/login'), got '${p}'.`);
  }
  if (!p.startsWith('/') && !p.startsWith('#') && !p.startsWith('?')) {
    throw new Error(`${label} must start with '/', '#', or '?', got '${p}'.`);
  }
  return p;
}

function clampTimeout(raw, label) {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 100 || raw > MAX_TIMEOUT_MS) {
    throw new Error(`${label} must be a number between 100 and ${MAX_TIMEOUT_MS}.`);
  }
  return Math.round(raw);
}

function validateTrigger(trigger, label) {
  if (!trigger || typeof trigger !== 'object' || Array.isArray(trigger)) {
    throw new Error(`${label} must be an object.`);
  }
  if (trigger.action === 'click') {
    return {
      action: 'click',
      selector: assertNonEmptyString(trigger.selector, `${label}.selector`),
      timeoutMs: clampTimeout(trigger.timeoutMs, `${label}.timeoutMs`),
    };
  }
  if (trigger.action === 'press') {
    return {
      action: 'press',
      selector: assertNonEmptyString(trigger.selector, `${label}.selector`),
      key: assertNonEmptyString(trigger.key, `${label}.key`),
      timeoutMs: clampTimeout(trigger.timeoutMs, `${label}.timeoutMs`),
    };
  }
  if (trigger.action === 'goto') {
    return {
      action: 'goto',
      path: validateRelativeNavPath(trigger.path, `${label}.path`),
    };
  }
  throw new Error(`${label}.action must be 'click', 'press', or 'goto', got '${trigger.action}'.`);
}

function validateStatePathEntry(rawEntry, label, repoPath) {
  const entry = assertNonEmptyString(rawEntry, label).trim();
  if (entry.includes('\0') || path.isAbsolute(entry)) {
    throw new Error(`${label} must be a relative path inside the repository: '${entry}'.`);
  }
  const normalized = entry.replace(/\\/g, '/');
  if (normalized === '..' || normalized.startsWith('../') || normalized.includes('/../')) {
    throw new Error(`${label} cannot escape the repository root: '${entry}'.`);
  }
  if (repoPath) {
    resolveSafeStatePath(repoPath, entry);
  }
  return normalized;
}

function validateStep(step, index) {
  const prefix = `steps[${index}]`;
  if (!step || typeof step !== 'object' || Array.isArray(step)) {
    throw new Error(`${prefix} must be an object.`);
  }
  const action = assertNonEmptyString(step.action, `${prefix}.action`);

  switch (action) {
    case 'goto':
      return {
        action,
        path: validateRelativeNavPath(step.path, `${prefix}.path`),
      };

    case 'click':
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };

    case 'fill':
      if (typeof step.value !== 'string') {
        throw new Error(`${prefix}.value must be a string.`);
      }
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        value: step.value,
        sensitive: Boolean(step.sensitive),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };

    case 'fillFromResponse': {
      const from = assertNonEmptyString(step.from, `${prefix}.from`);
      if (!VAR_NAME_RE.test(from)) {
        throw new Error(`${prefix}.from must match ${VAR_NAME_RE}.`);
      }
      const key = assertNonEmptyString(step.key, `${prefix}.key`);
      for (const seg of key.split('.')) {
        if (!seg || FORBIDDEN_DOT_KEYS.has(seg)) {
          throw new Error(`${prefix}.key contains invalid or forbidden segment '${seg}'.`);
        }
      }
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        from,
        key,
        sensitive: step.sensitive === undefined ? true : Boolean(step.sensitive),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };
    }

    case 'press':
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        key: assertNonEmptyString(step.key, `${prefix}.key`),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };

    case 'uploadFile': {
      const filename = assertNonEmptyString(step.filename, `${prefix}.filename`);
      if (!SAFE_FILENAME_RE.test(filename) || filename === '.' || filename === '..') {
        throw new Error(`${prefix}.filename must be a safe basename, got '${filename}'.`);
      }
      const mimeType = assertNonEmptyString(step.mimeType, `${prefix}.mimeType`);
      if (typeof step.content !== 'string') {
        throw new Error(`${prefix}.content must be a string.`);
      }
      if (Buffer.byteLength(step.content, 'utf8') > MAX_UPLOAD_BYTES) {
        throw new Error(`${prefix}.content exceeds ${MAX_UPLOAD_BYTES} bytes.`);
      }
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        filename,
        mimeType,
        content: step.content,
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };
    }

    case 'wait':
      if (typeof step.ms !== 'number' || !Number.isFinite(step.ms) || step.ms < 0 || step.ms > MAX_WAIT_MS) {
        throw new Error(`${prefix}.ms must be a number between 0 and ${MAX_WAIT_MS}.`);
      }
      return { action, ms: Math.round(step.ms) };

    case 'waitForSelector': {
      const state = step.state === undefined ? 'visible' : String(step.state);
      if (!WAIT_STATES.has(state)) {
        throw new Error(`${prefix}.state must be one of ${[...WAIT_STATES].join(', ')}.`);
      }
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        state,
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };
    }

    case 'waitForResponse': {
      const urlPath = validateRelativeNavPath(step.urlPath, `${prefix}.urlPath`);
      if (!urlPath.startsWith('/')) {
        throw new Error(`${prefix}.urlPath must start with '/'.`);
      }
      const method = step.method ? String(step.method).toUpperCase() : '';
      if (method && !HTTP_METHODS.has(method)) {
        throw new Error(`${prefix}.method must be an HTTP method, got '${step.method}'.`);
      }
      const saveAs = assertNonEmptyString(step.saveAs, `${prefix}.saveAs`);
      if (!VAR_NAME_RE.test(saveAs)) {
        throw new Error(`${prefix}.saveAs must match ${VAR_NAME_RE}.`);
      }
      return {
        action,
        urlPath,
        method: method || undefined,
        saveAs,
        trigger: validateTrigger(step.trigger, `${prefix}.trigger`),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };
    }

    case 'screenshot': {
      const name = assertNonEmptyString(step.name, `${prefix}.name`);
      if (!SCREENSHOT_NAME_RE.test(name)) {
        throw new Error(`${prefix}.name must match ${SCREENSHOT_NAME_RE}, got '${name}'.`);
      }
      const maskSelectors = Array.isArray(step.maskSelectors)
        ? step.maskSelectors.map((s, i) => assertNonEmptyString(s, `${prefix}.maskSelectors[${i}]`))
        : [];
      return {
        action,
        name,
        fullPage: Boolean(step.fullPage),
        maskSelectors,
      };
    }

    case 'highlight': {
      const label = step.label === undefined ? '' : String(step.label).slice(0, 160);
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        label,
      };
    }

    case 'caption': {
      const text = assertNonEmptyString(step.text, `${prefix}.text`).slice(0, 160);
      let durationMs = 0;
      if (step.durationMs !== undefined) {
        if (
          typeof step.durationMs !== 'number' ||
          !Number.isFinite(step.durationMs) ||
          step.durationMs < 0 ||
          step.durationMs > MAX_WAIT_MS
        ) {
          throw new Error(`${prefix}.durationMs must be a number between 0 and ${MAX_WAIT_MS}.`);
        }
        durationMs = Math.round(step.durationMs);
      }
      return {
        action,
        text,
        durationMs,
      };
    }

    case 'panelLog': {
      const text = assertNonEmptyString(step.text, `${prefix}.text`).slice(0, 400);
      const level = step.level === undefined ? 'info' : String(step.level);
      if (!PANEL_LEVELS.has(level)) {
        throw new Error(`${prefix}.level must be one of ${[...PANEL_LEVELS].join(', ')}.`);
      }
      let durationMs = 350;
      if (step.durationMs !== undefined) {
        if (
          typeof step.durationMs !== 'number' ||
          !Number.isFinite(step.durationMs) ||
          step.durationMs < 0 ||
          step.durationMs > MAX_WAIT_MS
        ) {
          throw new Error(`${prefix}.durationMs must be a number between 0 and ${MAX_WAIT_MS}.`);
        }
        durationMs = Math.round(step.durationMs);
      }
      return {
        action,
        text,
        level,
        redact: step.redact === undefined ? true : Boolean(step.redact),
        durationMs,
      };
    }

    case 'inspectSource': {
      const srcPath = validateRelativeNavPath(step.path, `${prefix}.path`);
      if (!srcPath.startsWith('/')) {
        throw new Error(`${prefix}.path must start with '/'.`);
      }
      const matches = [];
      if (step.match !== undefined) {
        matches.push(assertNonEmptyString(step.match, `${prefix}.match`).slice(0, 200));
      }
      if (Array.isArray(step.matches)) {
        for (let m = 0; m < step.matches.length; m++) {
          matches.push(assertNonEmptyString(step.matches[m], `${prefix}.matches[${m}]`).slice(0, 200));
        }
      }
      let contextLines = 3;
      if (step.contextLines !== undefined) {
        if (!Number.isInteger(step.contextLines) || step.contextLines < 0 || step.contextLines > 12) {
          throw new Error(`${prefix}.contextLines must be an integer between 0 and 12.`);
        }
        contextLines = step.contextLines;
      }
      let durationMs = 1200;
      if (step.durationMs !== undefined) {
        if (
          typeof step.durationMs !== 'number' ||
          !Number.isFinite(step.durationMs) ||
          step.durationMs < 0 ||
          step.durationMs > MAX_WAIT_MS
        ) {
          throw new Error(`${prefix}.durationMs must be a number between 0 and ${MAX_WAIT_MS}.`);
        }
        durationMs = Math.round(step.durationMs);
      }
      let saveAs;
      if (step.saveAs !== undefined) {
        saveAs = assertNonEmptyString(step.saveAs, `${prefix}.saveAs`);
        if (!VAR_NAME_RE.test(saveAs)) {
          throw new Error(`${prefix}.saveAs must match ${VAR_NAME_RE}.`);
        }
      }
      return {
        action,
        path: srcPath,
        matches,
        contextLines,
        label: step.label === undefined ? '' : String(step.label).slice(0, 160),
        redact: step.redact === undefined ? true : Boolean(step.redact),
        durationMs,
        saveAs,
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
      };
    }

    case 'assertResponseStatus': {
      const from = assertNonEmptyString(step.from, `${prefix}.from`);
      if (!VAR_NAME_RE.test(from)) {
        throw new Error(`${prefix}.from must match ${VAR_NAME_RE}.`);
      }
      if (
        !Number.isInteger(step.statusWhenVulnerable) ||
        step.statusWhenVulnerable < 100 ||
        step.statusWhenVulnerable > 599
      ) {
        throw new Error(`${prefix}.statusWhenVulnerable must be an HTTP status integer.`);
      }
      let statusWhenFixed;
      if (step.statusWhenFixed !== undefined) {
        if (!Number.isInteger(step.statusWhenFixed) || step.statusWhenFixed < 100 || step.statusWhenFixed > 599) {
          throw new Error(`${prefix}.statusWhenFixed must be an HTTP status integer.`);
        }
        statusWhenFixed = step.statusWhenFixed;
      }
      return {
        action,
        from,
        statusWhenVulnerable: step.statusWhenVulnerable,
        statusWhenFixed,
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };
    }

    case 'assertResponseJson': {
      const from = assertNonEmptyString(step.from, `${prefix}.from`);
      if (!VAR_NAME_RE.test(from)) {
        throw new Error(`${prefix}.from must match ${VAR_NAME_RE}.`);
      }
      const key = assertNonEmptyString(step.key, `${prefix}.key`);
      for (const seg of key.split('.')) {
        if (!seg || FORBIDDEN_DOT_KEYS.has(seg)) {
          throw new Error(`${prefix}.key contains invalid or forbidden segment '${seg}'.`);
        }
      }
      if (
        step.equalsWhenVulnerable !== undefined &&
        step.equalsWhenVulnerable !== null &&
        !['string', 'number', 'boolean'].includes(typeof step.equalsWhenVulnerable)
      ) {
        throw new Error(`${prefix}.equalsWhenVulnerable must be a primitive value.`);
      }
      return {
        action,
        from,
        key,
        expectPresentWhenVulnerable:
          step.expectPresentWhenVulnerable === undefined ? true : Boolean(step.expectPresentWhenVulnerable),
        equalsWhenVulnerable: step.equalsWhenVulnerable,
        redact: step.redact === undefined ? true : Boolean(step.redact),
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };
    }

    case 'assertSelectorVisible':
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        expectWhenVulnerable: step.expectWhenVulnerable === undefined ? true : Boolean(step.expectWhenVulnerable),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };

    case 'assertTextContains':
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        text: assertNonEmptyString(step.text, `${prefix}.text`),
        expectWhenVulnerable: step.expectWhenVulnerable === undefined ? true : Boolean(step.expectWhenVulnerable),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };

    case 'assertConsoleContains':
      return {
        action,
        text: assertNonEmptyString(step.text, `${prefix}.text`),
        expectWhenVulnerable: step.expectWhenVulnerable === undefined ? true : Boolean(step.expectWhenVulnerable),
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };

    case 'assertDomAttribute': {
      const attribute = assertNonEmptyString(step.attribute, `${prefix}.attribute`);
      if (!ATTR_NAME_RE.test(attribute)) {
        throw new Error(`${prefix}.attribute is not a valid attribute name: '${attribute}'.`);
      }
      return {
        action,
        selector: assertNonEmptyString(step.selector, `${prefix}.selector`),
        attribute,
        value: step.value === undefined ? undefined : String(step.value),
        expectWhenVulnerable: step.expectWhenVulnerable === undefined ? true : Boolean(step.expectWhenVulnerable),
        timeoutMs: clampTimeout(step.timeoutMs, `${prefix}.timeoutMs`),
        description: step.description ? String(step.description).slice(0, 200) : undefined,
      };
    }

    default:
      throw new Error(`${prefix}.action '${action}' is not in the allowlisted declarative step schema.`);
  }
}

export function validateStepSpec(rawSpec, { repoPath = '' } = {}) {
  if (!rawSpec || typeof rawSpec !== 'object' || Array.isArray(rawSpec)) {
    throw new Error('Step spec must be a JSON object.');
  }
  if (rawSpec.version !== 1) {
    throw new Error(`Unsupported step spec version '${rawSpec.version}'. Expected 1.`);
  }
  if (!Array.isArray(rawSpec.steps)) {
    throw new Error('Step spec must include a steps array.');
  }

  const rawViewport = rawSpec.viewport || {};
  const width = rawViewport.width === undefined ? 1280 : Number(rawViewport.width);
  const height = rawViewport.height === undefined ? 800 : Number(rawViewport.height);
  if (!Number.isInteger(width) || width < 320 || width > 1920) {
    throw new Error('viewport.width must be an integer between 320 and 1920.');
  }
  if (!Number.isInteger(height) || height < 240 || height > 1200) {
    throw new Error('viewport.height must be an integer between 240 and 1200.');
  }

  const statePaths = Array.isArray(rawSpec.statePaths)
    ? rawSpec.statePaths.map((entry, i) => validateStatePathEntry(entry, `statePaths[${i}]`, repoPath))
    : [];

  const steps = rawSpec.steps.map((step, i) => validateStep(step, i));

  return {
    version: 1,
    findingId: rawSpec.findingId ? String(rawSpec.findingId) : undefined,
    title: rawSpec.title ? String(rawSpec.title) : undefined,
    notes: Array.isArray(rawSpec.notes) ? rawSpec.notes.map((n) => String(n)) : undefined,
    sidePanel: Boolean(rawSpec.sidePanel),
    viewport: { width, height },
    statePaths,
    steps,
  };
}

export function resolveSafeStatePath(repoPath, relPath) {
  const root = path.resolve(repoPath);
  const resolved = path.resolve(root, relPath);
  const rel = path.relative(root, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`State path '${relPath}' resolves outside repository root '${root}'.`);
  }
  return resolved;
}

function restoreEntry(backupPath, targetPath, existed, isDir) {
  if (!existed) {
    if (fs.existsSync(targetPath)) {
      fs.rmSync(targetPath, { recursive: true, force: true });
    }
    return;
  }
  if (isDir) {
    fs.rmSync(targetPath, { recursive: true, force: true });
    fs.cpSync(backupPath, targetPath, { recursive: true });
  } else {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    // copyFileSync overwrites an existing file in place (preserving inode for open SQLite handles).
    fs.copyFileSync(backupPath, targetPath);
  }
}

export async function withStateBackup(repoPath, statePaths, fn, { restore = true } = {}) {
  const uniqueRelPaths = [...new Set((statePaths || []).filter(Boolean))];
  if (!repoPath || uniqueRelPaths.length === 0) {
    const result = await fn({ backedUp: [], restored: false });
    return { result, backedUp: [], restored: false };
  }

  const backupRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-browser-state-'));
  const records = [];
  const seenAbs = new Set();

  function trackPath(absPath, relLabel) {
    if (seenAbs.has(absPath)) return;
    seenAbs.add(absPath);
    const existed = fs.existsSync(absPath);
    const isDir = existed ? fs.statSync(absPath).isDirectory() : false;
    const backupPath = path.join(backupRoot, `entry-${records.length}`);
    if (existed) {
      if (isDir) {
        fs.cpSync(absPath, backupPath, { recursive: true });
      } else {
        fs.copyFileSync(absPath, backupPath);
      }
    }
    records.push({ absPath, relLabel, existed, isDir, backupPath });
  }

  try {
    for (const relPath of uniqueRelPaths) {
      const absPath = resolveSafeStatePath(repoPath, relPath);
      trackPath(absPath, relPath);
      if (SQLITE_EXT_RE.test(absPath)) {
        trackPath(`${absPath}-wal`, `${relPath}-wal`);
        trackPath(`${absPath}-shm`, `${relPath}-shm`);
      }
    }

    const backedUp = records.filter((r) => r.existed).map((r) => r.relLabel);
    const willRestore = restore && records.length > 0;
    const result = await fn({ backedUp, restored: willRestore });
    return {
      result,
      backedUp,
      restored: willRestore,
    };
  } finally {
    try {
      if (restore) {
        for (const rec of records) {
          restoreEntry(rec.backupPath, rec.absPath, rec.existed, rec.isDir);
        }
      }
    } finally {
      fs.rmSync(backupRoot, { recursive: true, force: true });
    }
  }
}

export function isAllowedRequestUrl(rawUrl, targetOrigin, allowNonLocal = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol === 'about:' || parsed.protocol === 'blob:' || parsed.protocol === 'data:') {
    return true;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  if (!allowNonLocal && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return false;
  }
  return parsed.origin === targetOrigin;
}

function escapeMdCell(text) {
  return String(text ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

function toRelLink(outDir, targetPath) {
  if (!targetPath) return '';
  const rel = path.relative(outDir, targetPath);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return `file://${targetPath}`;
  }
  return rel.split(path.sep).join('/');
}

function matchesUrlPathPattern(candidate, pattern) {
  if (!pattern.includes('*')) {
    return candidate === pattern;
  }
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/?#]+');
  return new RegExp(`^${escaped}$`).test(candidate);
}

function readEvidenceIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function listPhaseEvidences(outDir) {
  if (!fs.existsSync(outDir)) return [];
  const entries = fs.readdirSync(outDir, { withFileTypes: true });
  const results = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const ev = readEvidenceIfExists(path.join(outDir, entry.name, 'evidence.json'));
    if (ev) {
      results.push(ev);
    }
  }
  const order = { 'before-fix': 0, 'after-fix': 1 };
  results.sort((a, b) => {
    const oa = Object.hasOwn(order, a.phase) ? order[a.phase] : 99;
    const ob = Object.hasOwn(order, b.phase) ? order[b.phase] : 99;
    if (oa !== ob) return oa - ob;
    return String(a.phase).localeCompare(String(b.phase));
  });
  return results;
}

export function renderWalkthrough(outDir, finding) {
  const phases = listPhaseEvidences(outDir);
  const shortId = String(finding?.finding_id || 'unknown').slice(0, 8);
  const cwe = finding?.vuln_id || finding?.vuln_type || 'unknown';
  const location = finding?.file_path
    ? `${finding.rel_file || finding.file_path}:${finding.start_line || '?'}-${finding.end_line || finding.start_line || '?'}`
    : 'unknown';

  const lines = [
    `# Browser Verification Evidence: ${shortId}`,
    '',
    `- **Finding ID:** \`${finding?.finding_id || 'unknown'}\``,
    `- **Title:** ${finding?.title || 'Untitled'}`,
    `- **CWE / Type:** \`${cwe}\``,
    `- **Severity:** \`${finding?.severity || 'UNKNOWN'}\``,
    `- **CodeMender Status:** \`${finding?.status || 'UNKNOWN'}\``,
    `- **Location:** \`${location}\``,
    phases[0]?.targetUrl ? `- **Target URL:** \`${phases[0].targetUrl}\`` : null,
    `- **Recorder:** ${phases[0]?.mode === 'terminal-exec' ? 'Deterministic Playwright Terminal Recorder (live artifact run)' : phases[0]?.mode === 'terminal-replay' ? 'Deterministic Playwright Terminal Recorder (captured log replay — not a live run)' : 'Deterministic Playwright (no LLM browser prompting)'}`,
    '',
  ].filter((line) => line !== null);

  const beforeEv = phases.find((p) => p.phase === 'before-fix');
  const afterEv = phases.find((p) => p.phase === 'after-fix');

  if (beforeEv && afterEv) {
    lines.push(
      '## Before Fix vs. After Fix Comparison',
      '',
      '| Phase | Verdict | Assertions | Recording | Trace |',
      '| :--- | :--- | :--- | :--- | :--- |',
      `| \`before-fix\` | **${escapeMdCell(beforeEv.verdict)}** | ${beforeEv.assertionSummary} | ${beforeEv.videoPath ? `[recording.webm](${toRelLink(outDir, beforeEv.videoPath)})` : '—'} | ${beforeEv.tracePath ? `[trace.zip](${toRelLink(outDir, beforeEv.tracePath)})` : '—'} |`,
      `| \`after-fix\` | **${escapeMdCell(afterEv.verdict)}** | ${afterEv.assertionSummary} | ${afterEv.videoPath ? `[recording.webm](${toRelLink(outDir, afterEv.videoPath)})` : '—'} | ${afterEv.tracePath ? `[trace.zip](${toRelLink(outDir, afterEv.tracePath)})` : '—'} |`,
      ''
    );

    const maxAssertions = Math.max(beforeEv.assertions.length, afterEv.assertions.length);
    if (maxAssertions > 0) {
      lines.push(
        '### Assertion Delta',
        '',
        '| Check | `before-fix` | `after-fix` |',
        '| :--- | :--- | :--- |'
      );
      for (let i = 0; i < maxAssertions; i++) {
        const b = beforeEv.assertions[i];
        const a = afterEv.assertions[i];
        const label = escapeMdCell(b?.label || a?.label || `Check ${i + 1}`);
        const bText = b ? `${b.vulnerableMatched ? 'VULN MATCHED' : 'not matched'} (${escapeMdCell(b.detail)})` : '—';
        const aText = a ? `${a.passedForPhase ? 'MITIGATED' : 'STILL VULNERABLE'} (${escapeMdCell(a.detail)})` : '—';
        lines.push(`| ${label} | ${bText} | ${aText} |`);
      }
      lines.push('');
    }
  }

  for (const ev of phases) {
    lines.push(
      `## Phase: \`${ev.phase}\``,
      '',
      `- **Verdict:** **${ev.verdict}**`,
      `- **Recorded At:** ${ev.recordedAt}`,
      `- **Spec Source:** ${ev.specSource || 'embedded'}`,
      ev.videoPath ? `- **Video:** [recording.webm](${toRelLink(outDir, ev.videoPath)})` : '- **Video:** (not captured)',
      ev.tracePath ? `- **Playwright Trace:** [trace.zip](${toRelLink(outDir, ev.tracePath)})` : null,
      `- **Evidence JSON:** [evidence.json](${toRelLink(outDir, path.join(outDir, ev.phase, 'evidence.json'))})`,
      ev.stateBackup?.backedUp?.length
        ? `- **Local State:** backed up \`${ev.stateBackup.backedUp.join('`, `')}\` (restored: \`${ev.stateBackup.restored}\`)`
        : '- **Local State:** no mutable state paths configured',
      ''
    );

    if (ev.error) {
      lines.push(`> [!WARNING]\n> Execution error: \`${ev.error}\`\n`);
    }

    if (ev.screenshots.length > 0) {
      lines.push('### Screenshots', '');
      for (const shot of ev.screenshots) {
        const relShot = toRelLink(outDir, shot.path);
        lines.push(`**${shot.name}** — [${path.basename(shot.path)}](${relShot})`, '');
        lines.push(`![${shot.name}](${relShot})`, '');
      }
    }

    if (ev.assertions.length > 0) {
      lines.push(
        '### Assertions (Redacted)',
        '',
        '| Check | Vulnerable Condition Matched | Phase Result | Detail |',
        '| :--- | :--- | :--- | :--- |'
      );
      for (const a of ev.assertions) {
        lines.push(
          `| ${escapeMdCell(a.label)} | \`${a.vulnerableMatched}\` | **${a.passedForPhase ? 'PASS' : 'FAIL'}** | ${escapeMdCell(a.detail)} |`
        );
      }
      lines.push('');
    }

    if (Object.keys(ev.capturedResponses || {}).length > 0) {
      lines.push('### Captured HTTP Responses (Redacted)', '');
      for (const [name, resp] of Object.entries(ev.capturedResponses)) {
        lines.push(
          `- **\`${name}\`** — \`${resp.method} ${resp.urlPath}\` → HTTP \`${resp.status}\``,
          '```json',
          JSON.stringify(resp.body, null, 2).slice(0, 2000),
          '```',
          ''
        );
      }
    }

    if (ev.blockedRequests?.length > 0) {
      lines.push('### Blocked Non-Origin Requests', '');
      for (const req of ev.blockedRequests) {
        lines.push(`- \`${req.method}\` (${req.resourceType}): \`${req.url}\``);
      }
      lines.push('');
    }

    if (ev.consoleLogs?.length > 0 || ev.pageErrors?.length > 0) {
      lines.push('### Console & Page Errors (Redacted)', '', '```text');
      for (const entry of ev.consoleLogs || []) {
        lines.push(`[${entry.type}] ${entry.text}`);
      }
      for (const errLine of ev.pageErrors || []) {
        lines.push(`[pageerror] ${errLine}`);
      }
      lines.push('```', '');
    }
  }

  const walkthroughPath = path.join(outDir, 'walkthrough.md');
  const rendered = lines
    .filter((l) => l !== null && l !== undefined)
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trimEnd();
  fs.writeFileSync(walkthroughPath, `${rendered}\n`, 'utf8');
  return walkthroughPath;
}

function computeVerdict(phase, assertions, runError) {
  if (runError) return 'INCONCLUSIVE';
  if (assertions.length === 0) return 'SCAFFOLD_RECORDED';

  const allVulnMatched = assertions.every((a) => a.vulnerableMatched);
  const noneVulnMatched = assertions.every((a) => !a.vulnerableMatched);
  const allPassedForPhase = assertions.every((a) => a.passedForPhase);

  if (phase === 'after-fix') {
    if (allPassedForPhase) return 'MITIGATED';
    if (allVulnMatched) return 'STILL_VULNERABLE';
    return 'INCONCLUSIVE';
  }
  if (allVulnMatched) return 'CONFIRMED';
  if (noneVulnMatched) return 'NOT_REPRODUCED';
  return 'INCONCLUSIVE';
}

async function checkTargetReachable(targetUrl) {
  try {
    await fetch(targetUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(4000),
    });
  } catch (err) {
    throw new Error(
      `Target app is not reachable at ${targetUrl} (${err.message}). Start the local server first and retry.`
    );
  }
}

export async function loadChromium() {
  try {
    const pw = await import('playwright-core');
    return pw.chromium;
  } catch (err) {
    const skillDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    throw new Error(
      `playwright-core is not installed in the cm-browser skill directory (${err.message}).\n` +
        `Run: npm install --prefix ${skillDir}`
    );
  }
}

function installCursorOverlayScript() {
  if (window.__cmBrowserCursorInstalled__) return;
  window.__cmBrowserCursorInstalled__ = true;

  let cursor = null;

  function ensureCursor() {
    if (cursor && cursor.isConnected) return cursor;
    const root = document.documentElement || document.body;
    if (!root) return null;
    cursor = document.createElement('div');
    cursor.id = '__cm_browser_cursor__';
    cursor.setAttribute('aria-hidden', 'true');
    Object.assign(cursor.style, {
      position: 'fixed',
      left: '0px',
      top: '0px',
      width: '26px',
      height: '26px',
      borderRadius: '50%',
      background: 'rgba(217, 48, 37, 0.28)',
      border: '2px solid rgba(217, 48, 37, 0.85)',
      boxShadow: '0 0 0 2px rgba(255, 255, 255, 0.7)',
      transform: 'translate(-50%, -50%) scale(1)',
      transition: 'transform 110ms ease-out, opacity 120ms ease-out',
      pointerEvents: 'none',
      zIndex: '2147483646',
      opacity: '0',
    });
    root.appendChild(cursor);
    return cursor;
  }

  function moveTo(x, y) {
    const el = ensureCursor();
    if (!el) return;
    el.style.left = `${x}px`;
    el.style.top = `${y}px`;
    el.style.opacity = '1';
  }

  function spawnRipple(x, y) {
    const root = document.documentElement || document.body;
    if (!root) return;
    const ripple = document.createElement('div');
    ripple.setAttribute('aria-hidden', 'true');
    Object.assign(ripple.style, {
      position: 'fixed',
      left: `${x}px`,
      top: `${y}px`,
      width: '26px',
      height: '26px',
      borderRadius: '50%',
      background: 'rgba(217, 48, 37, 0.22)',
      border: '2px solid rgba(217, 48, 37, 0.9)',
      transform: 'translate(-50%, -50%) scale(0.8)',
      transition: 'transform 360ms ease-out, opacity 360ms ease-out',
      pointerEvents: 'none',
      zIndex: '2147483645',
      opacity: '0.95',
    });
    root.appendChild(ripple);
    requestAnimationFrame(() => {
      ripple.style.transform = 'translate(-50%, -50%) scale(2.4)';
      ripple.style.opacity = '0';
    });
    setTimeout(() => ripple.remove(), 400);
  }

  window.addEventListener(
    'pointermove',
    (e) => {
      moveTo(e.clientX, e.clientY);
    },
    { capture: true, passive: true }
  );

  window.addEventListener(
    'pointerdown',
    (e) => {
      moveTo(e.clientX, e.clientY);
      const el = ensureCursor();
      if (el) el.style.transform = 'translate(-50%, -50%) scale(0.75)';
      spawnRipple(e.clientX, e.clientY);
    },
    { capture: true, passive: true }
  );

  window.addEventListener(
    'pointerup',
    () => {
      const el = ensureCursor();
      if (el) el.style.transform = 'translate(-50%, -50%) scale(1)';
    },
    { capture: true, passive: true }
  );

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensureCursor, { once: true });
  } else {
    ensureCursor();
  }
}

function installSidePanelScript(panelConfig) {
  if (window.__cmBrowserSidePanelInstalled__) return;
  window.__cmBrowserSidePanelInstalled__ = true;

  function ensurePanel() {
    const root = document.documentElement;
    if (!root) return null;

    if (!document.getElementById('__cm_side_panel_style__')) {
      const style = document.createElement('style');
      style.id = '__cm_side_panel_style__';
      style.textContent = `html { margin-right: ${panelConfig.width}px !important; box-sizing: border-box !important; }`;
      (document.head || root).appendChild(style);
    }

    let panel = document.getElementById('__cm_side_panel__');
    if (panel && panel.isConnected) return panel;

    panel = document.createElement('aside');
    panel.id = '__cm_side_panel__';
    panel.setAttribute('aria-hidden', 'true');
    Object.assign(panel.style, {
      position: 'fixed',
      top: '0',
      right: '0',
      width: `${panelConfig.width}px`,
      height: '100vh',
      zIndex: '2147483644',
      display: 'flex',
      flexDirection: 'column',
      background: '#0d1117',
      borderLeft: '2px solid #30363d',
      boxShadow: '-8px 0 28px rgba(0, 0, 0, 0.45)',
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      color: '#e6edf3',
      boxSizing: 'border-box',
    });

    const header = document.createElement('div');
    Object.assign(header.style, {
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      padding: '10px 14px',
      background: '#161b22',
      borderBottom: '1px solid #30363d',
      fontSize: '12px',
      flexShrink: '0',
    });
    const titleGroup = document.createElement('div');
    Object.assign(titleGroup.style, { display: 'flex', alignItems: 'center', gap: '6px' });
    for (const color of ['#ff5f56', '#ffbd2e', '#27c93f']) {
      const dot = document.createElement('span');
      Object.assign(dot.style, {
        width: '9px',
        height: '9px',
        borderRadius: '50%',
        background: color,
        display: 'inline-block',
      });
      titleGroup.appendChild(dot);
    }
    const titleSpan = document.createElement('span');
    Object.assign(titleSpan.style, { marginLeft: '6px', color: '#f0f6fc', fontWeight: '700' });
    titleSpan.textContent = 'ATTACKER VIEW';
    titleGroup.appendChild(titleSpan);

    const badgeSpan = document.createElement('span');
    Object.assign(badgeSpan.style, {
      padding: '2px 8px',
      borderRadius: '999px',
      fontSize: '10.5px',
      fontWeight: '700',
      background: 'rgba(56, 139, 253, 0.16)',
      border: '1px solid rgba(56, 139, 253, 0.5)',
      color: '#79c0ff',
    });
    badgeSpan.textContent = `${panelConfig.shortId} · ${panelConfig.phase}`;
    header.appendChild(titleGroup);
    header.appendChild(badgeSpan);

    const subHeader = document.createElement('div');
    Object.assign(subHeader.style, {
      padding: '7px 14px',
      background: '#11161d',
      borderBottom: '1px solid #21262d',
      fontSize: '11px',
      color: '#8b949e',
      whiteSpace: 'nowrap',
      overflow: 'hidden',
      textOverflow: 'ellipsis',
      flexShrink: '0',
    });
    subHeader.textContent = `${panelConfig.cwe} · ${panelConfig.title}`;

    const log = document.createElement('div');
    log.id = '__cm_side_panel_log__';
    Object.assign(log.style, {
      flex: '1',
      overflowY: 'auto',
      padding: '12px 14px',
      fontSize: '12px',
      lineHeight: '1.48',
      whiteSpace: 'pre-wrap',
      wordBreak: 'break-word',
    });

    const footer = document.createElement('div');
    footer.id = '__cm_side_panel_footer__';
    Object.assign(footer.style, {
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      padding: '9px 14px',
      background: '#161b22',
      borderTop: '1px solid #30363d',
      fontSize: '11px',
      color: '#8b949e',
      flexShrink: '0',
    });
    const footerLabel = document.createElement('span');
    footerLabel.id = '__cm_side_panel_footer_label__';
    footerLabel.textContent = 'Live browser + attacker trace';
    const verdictBadge = document.createElement('span');
    verdictBadge.id = '__cm_side_panel_verdict__';
    Object.assign(verdictBadge.style, {
      padding: '2px 8px',
      borderRadius: '5px',
      fontWeight: '700',
      fontSize: '11px',
      background: '#21262d',
      color: '#c9d1d9',
    });
    verdictBadge.textContent = 'RUNNING';
    footer.appendChild(footerLabel);
    footer.appendChild(verdictBadge);

    panel.appendChild(header);
    panel.appendChild(subHeader);
    panel.appendChild(log);
    panel.appendChild(footer);
    root.appendChild(panel);
    return panel;
  }

  window.__cmEnsureSidePanel__ = ensurePanel;
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensurePanel, { once: true });
  } else {
    ensurePanel();
  }
}

function renderSidePanelState({ entries, verdict }) {
  if (typeof window.__cmEnsureSidePanel__ === 'function') {
    window.__cmEnsureSidePanel__();
  }
  const log = document.getElementById('__cm_side_panel_log__');
  if (!log) return;
  while (log.firstChild) {
    log.removeChild(log.firstChild);
  }

  for (const item of entries) {
    if (item.kind === 'snippet') {
      const box = document.createElement('div');
      Object.assign(box.style, {
        margin: '6px 0 10px 0',
        background: '#161b22',
        border: '1px solid #30363d',
        borderRadius: '6px',
        overflow: 'hidden',
      });
      const hdr = document.createElement('div');
      Object.assign(hdr.style, {
        padding: '4px 10px',
        background: '#1f2630',
        borderBottom: '1px solid #30363d',
        fontSize: '11px',
        color: '#79c0ff',
        fontWeight: '600',
      });
      hdr.textContent = item.header;
      box.appendChild(hdr);

      const pre = document.createElement('div');
      Object.assign(pre.style, {
        padding: '6px 0',
        fontSize: '11px',
        lineHeight: '1.45',
      });
      for (const ln of item.lines) {
        const row = document.createElement('div');
        Object.assign(row.style, {
          padding: '1px 10px',
          display: 'flex',
          gap: '8px',
          background: ln.matched ? 'rgba(248, 81, 73, 0.22)' : 'transparent',
          borderLeft: ln.matched ? '3px solid #f85149' : '3px solid transparent',
        });
        const num = document.createElement('span');
        Object.assign(num.style, {
          color: ln.matched ? '#ff7b72' : '#6e7681',
          minWidth: '28px',
          textAlign: 'right',
          userSelect: 'none',
          flexShrink: '0',
        });
        num.textContent = String(ln.lineNo);
        const code = document.createElement('span');
        Object.assign(code.style, {
          color: ln.matched ? '#ffdcd7' : '#c9d1d9',
          fontWeight: ln.matched ? '600' : '400',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
        });
        code.textContent = ln.text;
        row.appendChild(num);
        row.appendChild(code);
        pre.appendChild(row);
      }
      box.appendChild(pre);
      log.appendChild(box);
      continue;
    }

    const row = document.createElement('div');
    Object.assign(row.style, { marginBottom: '6px' });
    if (item.level === 'success') {
      row.style.color = '#56d364';
      row.style.fontWeight = '600';
    } else if (item.level === 'error') {
      row.style.color = '#ff7b72';
      row.style.fontWeight = '600';
    } else if (item.level === 'warn') {
      row.style.color = '#e3b341';
    } else if (item.level === 'code') {
      Object.assign(row.style, {
        color: '#c9d1d9',
        background: '#161b22',
        border: '1px solid #30363d',
        borderRadius: '5px',
        padding: '6px 8px',
        fontSize: '11px',
      });
    } else {
      row.style.color = '#79c0ff';
    }
    row.textContent = item.text;
    log.appendChild(row);
  }

  log.scrollTop = log.scrollHeight;

  if (verdict) {
    const pill = document.getElementById('__cm_side_panel_verdict__');
    if (pill) {
      pill.textContent = verdict;
      if (verdict === 'CONFIRMED' || verdict === 'STILL_VULNERABLE') {
        pill.style.background = 'rgba(248, 81, 73, 0.2)';
        pill.style.border = '1px solid rgba(248, 81, 73, 0.7)';
        pill.style.color = '#ff7b72';
      } else if (verdict === 'MITIGATED') {
        pill.style.background = 'rgba(63, 185, 80, 0.2)';
        pill.style.border = '1px solid rgba(63, 185, 80, 0.7)';
        pill.style.color = '#56d364';
      } else {
        pill.style.background = 'rgba(210, 153, 34, 0.2)';
        pill.style.border = '1px solid rgba(210, 153, 34, 0.7)';
        pill.style.color = '#e3b341';
      }
    }
  }
}

function extractSourceSnippet(bodyText, matches, contextLines) {
  const allLines = String(bodyText || '').split(/\r?\n/);
  const needles = (matches || []).map((m) => m.toLowerCase()).filter(Boolean);
  const matchedIndices = [];
  if (needles.length > 0) {
    for (let i = 0; i < allLines.length; i++) {
      const lower = allLines[i].toLowerCase();
      if (needles.some((n) => lower.includes(n))) {
        matchedIndices.push(i);
      }
    }
  }
  if (matchedIndices.length === 0) {
    const slice = allLines.slice(0, Math.min(allLines.length, Math.max(4, contextLines * 2 + 1)));
    return {
      found: false,
      firstMatchLine: null,
      lines: slice.map((text, idx) => ({ lineNo: idx + 1, text: text.slice(0, 180), matched: false })),
    };
  }
  const first = matchedIndices[0];
  const last = Math.min(matchedIndices[matchedIndices.length - 1], first + 12);
  const start = Math.max(0, first - contextLines);
  const end = Math.min(allLines.length - 1, last + contextLines);
  const matchedSet = new Set(matchedIndices);
  const lines = [];
  for (let i = start; i <= end; i++) {
    lines.push({
      lineNo: i + 1,
      text: allLines[i].slice(0, 180),
      matched: matchedSet.has(i),
    });
  }
  return {
    found: true,
    firstMatchLine: first + 1,
    lines,
  };
}

export async function runRecording({
  finding,
  repoPath = '',
  targetUrl,
  spec: rawSpec,
  specSource = 'embedded',
  phase = 'before-fix',
  outDir,
  statePaths = [],
  allowNonLocal = false,
  channel = 'chrome',
  headed = false,
  trace = true,
  restore = true,
  skipStateBackup = false,
  externalStateBackup = null,
  sidePanel = false,
  timeoutMs = 10_000,
}) {
  const validatedUrl = validateTargetUrl(targetUrl, allowNonLocal);
  const targetOrigin = new URL(validatedUrl).origin;
  const validatedPhase = validatePhase(phase);
  const spec = validateStepSpec(rawSpec, { repoPath });
  const mergedStatePaths = skipStateBackup ? [] : [...new Set([...spec.statePaths, ...statePaths])];
  const useSidePanel =
    Boolean(sidePanel) ||
    Boolean(spec.sidePanel) ||
    spec.steps.some((s) => s.action === 'panelLog' || s.action === 'inspectSource');
  const effectiveViewport = useSidePanel
    ? { width: Math.min(1920, spec.viewport.width + SIDE_PANEL_WIDTH), height: spec.viewport.height }
    : spec.viewport;
  const panelEntries = [];

  await checkTargetReachable(validatedUrl);
  const chromium = await loadChromium();

  const resolvedOutDir = path.resolve(outDir);
  const phaseDir = path.join(resolvedOutDir, validatedPhase);
  fs.mkdirSync(phaseDir, { recursive: true });

  const consoleLogs = [];
  const pageErrors = [];
  const blockedRequests = [];
  const screenshots = [];
  const stepLog = [];
  const assertions = [];
  const rawResponses = new Map();
  const capturedResponsesRedacted = {};
  const dynamicSecrets = new Set();
  const hasExplicitBeforeShot = spec.steps.some(
    (s) => s.action === 'screenshot' && (s.name === '00-before' || s.name === 'before')
  );
  const lastStepIsShot = spec.steps.length > 0 && spec.steps[spec.steps.length - 1].action === 'screenshot';

  let videoPath = '';
  let tracePath = '';
  let runError = '';

  const backupOutcome = await withStateBackup(
    repoPath,
    mergedStatePaths,
    async () => {
      const launchOptions = { headless: !headed };
      if (channel === 'chrome') {
        launchOptions.channel = 'chrome';
      } else if (channel !== 'bundled') {
        throw new Error(`Invalid --channel '${channel}'. Use 'chrome' or 'bundled'.`);
      }

      let browser;
      let context;
      let page;
      let video;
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
        try {
          context = await browser.newContext({
            viewport: effectiveViewport,
            recordVideo: { dir: phaseDir, size: effectiveViewport },
          });
        } catch (err) {
          const skillDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
          throw new Error(
            `Failed to initialize Playwright video recording: ${err.message}\n` +
              `Hint: run 'npx --prefix ${skillDir} playwright-core install ffmpeg' (or 'install chromium').`
          );
        }

        if (trace) {
          await context.tracing.start({ screenshots: true, snapshots: true });
        }

        await context.route('**/*', async (route) => {
          const req = route.request();
          const reqUrl = req.url();
          if (isAllowedRequestUrl(reqUrl, targetOrigin, allowNonLocal)) {
            await route.continue();
          } else {
            blockedRequests.push({
              method: req.method(),
              resourceType: req.resourceType(),
              url: redactText(reqUrl),
            });
            await route.abort('blockedbyclient');
          }
        });

        await context.addInitScript(installCursorOverlayScript);
        if (useSidePanel) {
          await context.addInitScript(installSidePanelScript, {
            width: SIDE_PANEL_WIDTH,
            shortId: String(finding?.finding_id || 'unknown').slice(0, 8),
            cwe: finding?.vuln_id || finding?.vuln_type || 'unknown',
            title: finding?.title || spec.title || 'Verification Recording',
            phase: validatedPhase,
          });
        }

        page = await context.newPage();
        page.setDefaultTimeout(timeoutMs);
        video = page.video();

        async function syncSidePanel(verdictLabel = '') {
          if (!useSidePanel) return;
          await page
            .evaluate(renderSidePanelState, { entries: panelEntries.slice(-80), verdict: verdictLabel })
            .catch(() => {});
        }

        async function pushPanelEntry(entry, verdictLabel = '') {
          if (!useSidePanel) return;
          panelEntries.push(entry);
          await syncSidePanel(verdictLabel);
        }

        page.on('console', (msg) => {
          consoleLogs.push({ type: msg.type(), text: msg.text() });
        });
        page.on('pageerror', (err) => {
          pageErrors.push(err.message || String(err));
        });

        async function takeScreenshot(name, { fullPage = false, maskSelectors = [] } = {}) {
          const shotPath = path.join(phaseDir, `${name}.png`);
          const mask = maskSelectors.map((sel) => page.locator(sel));
          await page.screenshot({ path: shotPath, fullPage, ...(mask.length > 0 ? { mask } : {}) });
          screenshots.push({ name, path: shotPath });
        }

        async function moveCursorToLocator(locator, timeout) {
          try {
            await locator.waitFor({ state: 'visible', timeout });
            await locator.scrollIntoViewIfNeeded({ timeout });
            const box = await locator.boundingBox({ timeout });
            if (box) {
              await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 10 });
            }
          } catch {
            // Let the subsequent Playwright action surface any real locator error.
          }
        }

        async function executeTrigger(trigger) {
          const trigTimeout = trigger.timeoutMs || timeoutMs;
          if (trigger.action === 'click') {
            const loc = page.locator(trigger.selector).first();
            await moveCursorToLocator(loc, trigTimeout);
            await loc.click({ timeout: trigTimeout });
            await page.waitForTimeout(160);
          } else if (trigger.action === 'press') {
            const loc = page.locator(trigger.selector).first();
            await moveCursorToLocator(loc, trigTimeout);
            await loc.press(trigger.key, { timeout: trigTimeout });
          } else if (trigger.action === 'goto') {
            const dest = new URL(trigger.path, `${validatedUrl}/`).toString();
            await page.goto(dest, { waitUntil: 'domcontentloaded', timeout: trigTimeout });
          }
        }

        let capturedAutoBefore = false;
        try {
          for (let i = 0; i < spec.steps.length; i++) {
            const step = spec.steps[i];
            const stepTimeout = step.timeoutMs || timeoutMs;
            switch (step.action) {
              case 'goto': {
                const dest = new URL(step.path, `${validatedUrl}/`).toString();
                await page.goto(dest, { waitUntil: 'networkidle', timeout: stepTimeout }).catch(async () => {
                  await page.goto(dest, { waitUntil: 'domcontentloaded', timeout: stepTimeout });
                });
                await syncSidePanel();
                stepLog.push({ index: i, action: 'goto', path: step.path });
                if (!hasExplicitBeforeShot && !capturedAutoBefore) {
                  await takeScreenshot('00-before');
                  capturedAutoBefore = true;
                }
                break;
              }
              case 'click': {
                const loc = page.locator(step.selector).first();
                await moveCursorToLocator(loc, stepTimeout);
                await loc.click({ timeout: stepTimeout });
                await page.waitForTimeout(160);
                stepLog.push({ index: i, action: 'click', selector: step.selector });
                break;
              }
              case 'fill': {
                const loc = page.locator(step.selector).first();
                await moveCursorToLocator(loc, stepTimeout);
                await loc.click({ timeout: stepTimeout });
                await loc.fill(step.value, { timeout: stepTimeout });
                await page.waitForTimeout(120);
                if (step.sensitive && step.value.length >= 4) {
                  dynamicSecrets.add(step.value);
                }
                stepLog.push({
                  index: i,
                  action: 'fill',
                  selector: step.selector,
                  value: step.sensitive ? '[REDACTED]' : redactText(step.value),
                });
                break;
              }
              case 'fillFromResponse': {
                const captured = rawResponses.get(step.from);
                if (!captured) {
                  throw new Error(`fillFromResponse referenced unknown response '${step.from}'.`);
                }
                const { present, value } = getByDotPath(captured.body, step.key);
                if (!present || value === null || value === undefined) {
                  throw new Error(`fillFromResponse key '${step.key}' was not present in response '${step.from}'.`);
                }
                const strVal = String(value);
                const loc = page.locator(step.selector).first();
                await moveCursorToLocator(loc, stepTimeout);
                await loc.click({ timeout: stepTimeout });
                await loc.fill(strVal, { timeout: stepTimeout });
                await page.waitForTimeout(120);
                if (step.sensitive && strVal.length >= 4) {
                  dynamicSecrets.add(strVal);
                }
                stepLog.push({
                  index: i,
                  action: 'fillFromResponse',
                  selector: step.selector,
                  from: step.from,
                  key: step.key,
                  value: step.sensitive ? '[REDACTED]' : redactText(strVal),
                });
                break;
              }
              case 'press': {
                const loc = page.locator(step.selector).first();
                await moveCursorToLocator(loc, stepTimeout);
                await loc.press(step.key, { timeout: stepTimeout });
                stepLog.push({ index: i, action: 'press', selector: step.selector, key: step.key });
                break;
              }
              case 'uploadFile':
                await page.locator(step.selector).first().setInputFiles(
                  {
                    name: step.filename,
                    mimeType: step.mimeType,
                    buffer: Buffer.from(step.content, 'utf8'),
                  },
                  { timeout: stepTimeout }
                );
                stepLog.push({ index: i, action: 'uploadFile', selector: step.selector, filename: step.filename });
                break;
              case 'wait':
                await page.waitForTimeout(step.ms);
                stepLog.push({ index: i, action: 'wait', ms: step.ms });
                break;
              case 'waitForSelector':
                await page.locator(step.selector).first().waitFor({ state: step.state, timeout: stepTimeout });
                stepLog.push({ index: i, action: 'waitForSelector', selector: step.selector, state: step.state });
                break;
              case 'waitForResponse': {
                const matchWithQuery = step.urlPath.includes('?');
                const respPromise = page.waitForResponse(
                  (resp) => {
                    if (step.method && resp.request().method().toUpperCase() !== step.method) {
                      return false;
                    }
                    try {
                      const u = new URL(resp.url());
                      const candidate = matchWithQuery ? `${u.pathname}${u.search}` : u.pathname;
                      return matchesUrlPathPattern(candidate, step.urlPath);
                    } catch {
                      return false;
                    }
                  },
                  { timeout: stepTimeout }
                );
                const [resp] = await Promise.all([respPromise, executeTrigger(step.trigger)]);
                const status = resp.status();
                const headers = resp.headers();
                const contentType = headers['content-type'] || '';
                let body;
                if (contentType.includes('application/json')) {
                  try {
                    body = await resp.json();
                  } catch {
                    body = await resp.text();
                  }
                } else {
                  body = (await resp.text()).slice(0, 4000);
                }
                const entry = {
                  method: resp.request().method(),
                  urlPath: step.urlPath,
                  status,
                  headers,
                  body,
                };
                rawResponses.set(step.saveAs, entry);
                if (useSidePanel) {
                  await pushPanelEntry({
                    kind: 'log',
                    level: status >= 200 && status < 400 ? 'info' : 'warn',
                    text: `[*] ${entry.method} ${step.urlPath} → HTTP ${status}`,
                  });
                }
                stepLog.push({
                  index: i,
                  action: 'waitForResponse',
                  saveAs: step.saveAs,
                  urlPath: step.urlPath,
                  status,
                });
                break;
              }
              case 'screenshot':
                await takeScreenshot(step.name, { fullPage: step.fullPage, maskSelectors: step.maskSelectors });
                stepLog.push({ index: i, action: 'screenshot', name: step.name });
                break;
              case 'highlight':
                await page.locator(step.selector).first().evaluate(
                  (el, { labelText, showFloatingBadge }) => {
                    el.style.outline = '3px solid #d93025';
                    el.style.outlineOffset = '3px';
                    el.scrollIntoView({ block: 'center', behavior: 'instant' });
                    if (labelText && showFloatingBadge) {
                      let badge = document.getElementById('__cm_browser_badge__');
                      if (!badge) {
                        badge = document.createElement('div');
                        badge.id = '__cm_browser_badge__';
                        Object.assign(badge.style, {
                          position: 'fixed',
                          bottom: '16px',
                          right: '16px',
                          zIndex: '2147483647',
                          background: '#111827',
                          color: '#ffffff',
                          border: '2px solid #d93025',
                          borderRadius: '6px',
                          padding: '8px 12px',
                          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                          fontSize: '13px',
                          boxShadow: '0 4px 12px rgba(0,0,0,0.3)',
                        });
                        document.body.appendChild(badge);
                      }
                      badge.textContent = labelText;
                    }
                  },
                  { labelText: step.label, showFloatingBadge: !useSidePanel }
                );
                if (useSidePanel && step.label) {
                  await pushPanelEntry({ kind: 'log', level: 'warn', text: `[*] ${step.label}` });
                }
                stepLog.push({ index: i, action: 'highlight', selector: step.selector });
                break;
              case 'caption':
                if (useSidePanel) {
                  await pushPanelEntry({ kind: 'log', level: 'info', text: `[*] ${step.text}` });
                } else {
                  await page.evaluate((captionText) => {
                    let badge = document.getElementById('__cm_browser_badge__');
                    if (!badge) {
                      badge = document.createElement('div');
                      badge.id = '__cm_browser_badge__';
                      Object.assign(badge.style, {
                        position: 'fixed',
                        bottom: '16px',
                        right: '16px',
                        zIndex: '2147483647',
                        background: '#111827',
                        color: '#ffffff',
                        border: '2px solid #d93025',
                        borderRadius: '6px',
                        padding: '8px 12px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                        fontSize: '13px',
                        boxShadow: '0 4px 12px rgba(0,0,0,0.3)',
                      });
                      document.body.appendChild(badge);
                    }
                    badge.textContent = captionText;
                  }, step.text);
                }
                if (step.durationMs > 0) {
                  await page.waitForTimeout(step.durationMs);
                }
                stepLog.push({ index: i, action: 'caption', text: step.text });
                break;
              case 'panelLog': {
                const displayText = step.redact ? redactText(step.text, [...dynamicSecrets]) : step.text;
                await pushPanelEntry({ kind: 'log', level: step.level, text: displayText });
                if (step.durationMs > 0) {
                  await page.waitForTimeout(step.durationMs);
                }
                stepLog.push({
                  index: i,
                  action: 'panelLog',
                  level: step.level,
                  text: redactText(step.text, [...dynamicSecrets]),
                });
                break;
              }
              case 'inspectSource': {
                const srcUrl = new URL(step.path, `${validatedUrl}/`).toString();
                if (!isAllowedRequestUrl(srcUrl, targetOrigin, allowNonLocal)) {
                  throw new Error(`inspectSource path '${step.path}' resolves outside target origin.`);
                }
                await pushPanelEntry({
                  kind: 'log',
                  level: 'info',
                  text: `[*] ${step.label || `Fetching ${step.path} (unauthenticated)...`}`,
                });
                await pushPanelEntry({
                  kind: 'log',
                  level: 'code',
                  text: `$ curl -s ${srcUrl}`,
                });

                let status;
                let headers = {};
                let rawBody = '';
                const pageUrl = page.url();
                if (pageUrl && pageUrl.startsWith(targetOrigin)) {
                  const fetched = await page.evaluate(async (target) => {
                    const resp = await fetch(target, { credentials: 'omit', cache: 'no-store' });
                    const hdrs = {};
                    resp.headers.forEach((v, k) => {
                      hdrs[k.toLowerCase()] = v;
                    });
                    const text = await resp.text();
                    return { status: resp.status, headers: hdrs, body: text.slice(0, 65536) };
                  }, srcUrl);
                  status = fetched.status;
                  headers = fetched.headers;
                  rawBody = fetched.body;
                } else {
                  const apiResp = await context.request.get(srcUrl, {
                    timeout: stepTimeout,
                    headers: { Cookie: '' },
                  });
                  status = apiResp.status();
                  headers = apiResp.headers();
                  rawBody = (await apiResp.text()).slice(0, 64 * 1024);
                }

                const contentType = String(headers['content-type'] || 'text/plain').split(';')[0].trim();
                const snippet = extractSourceSnippet(rawBody, step.matches, step.contextLines);
                const displayLines = snippet.lines.map((ln) => ({
                  lineNo: ln.lineNo,
                  matched: ln.matched,
                  text: step.redact ? redactText(ln.text, [...dynamicSecrets]) : ln.text,
                }));
                await pushPanelEntry({
                  kind: 'snippet',
                  header: `HTTP ${status} · auth: none (0 cookies) · ${contentType}${snippet.firstMatchLine ? ` · line ${snippet.firstMatchLine}` : ''}`,
                  lines: displayLines,
                });
                if (step.matches.length > 0) {
                  await pushPanelEntry({
                    kind: 'log',
                    level: snippet.found ? 'success' : 'warn',
                    text: snippet.found
                      ? `[+] Matched pattern in ${step.path} (line ${snippet.firstMatchLine})`
                      : `[-] Pattern not found in ${step.path}`,
                  });
                }
                if (step.saveAs) {
                  rawResponses.set(step.saveAs, {
                    method: 'GET',
                    urlPath: step.path,
                    status,
                    headers,
                    body: rawBody.slice(0, 4000),
                  });
                }
                if (step.durationMs > 0) {
                  await page.waitForTimeout(step.durationMs);
                }
                stepLog.push({
                  index: i,
                  action: 'inspectSource',
                  path: step.path,
                  url: srcUrl,
                  unauthenticated: true,
                  contentType,
                  status,
                  matched: snippet.found,
                  firstMatchLine: snippet.firstMatchLine,
                });
                break;
              }
              case 'assertResponseStatus': {
                const captured = rawResponses.get(step.from);
                if (!captured) {
                  throw new Error(`assertResponseStatus referenced unknown response '${step.from}'.`);
                }
                const vulnerableMatched = captured.status === step.statusWhenVulnerable;
                const passedForPhase =
                  validatedPhase === 'after-fix'
                    ? step.statusWhenFixed !== undefined
                      ? captured.status === step.statusWhenFixed
                      : !vulnerableMatched
                    : vulnerableMatched;
                assertions.push({
                  type: 'assertResponseStatus',
                  label: step.description || `${step.from}.status == ${step.statusWhenVulnerable}`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: `status=${captured.status}`,
                });
                break;
              }
              case 'assertResponseJson': {
                const captured = rawResponses.get(step.from);
                if (!captured) {
                  throw new Error(`assertResponseJson referenced unknown response '${step.from}'.`);
                }
                const { present, value } = getByDotPath(captured.body, step.key);
                if (step.redact && present && typeof value === 'string' && value.length >= 4) {
                  dynamicSecrets.add(value);
                }
                let vulnerableMatched;
                if (step.expectPresentWhenVulnerable) {
                  vulnerableMatched =
                    step.equalsWhenVulnerable !== undefined
                      ? present && value === step.equalsWhenVulnerable
                      : present && value !== null && value !== undefined && value !== '';
                } else {
                  vulnerableMatched = !present;
                }
                const passedForPhase = validatedPhase === 'after-fix' ? !vulnerableMatched : vulnerableMatched;
                const displayVal = !present
                  ? 'absent'
                  : step.redact
                    ? redactSecretString(String(value))
                    : JSON.stringify(value);
                assertions.push({
                  type: 'assertResponseJson',
                  label: step.description || `${step.from}.${step.key}`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: present ? `present (${displayVal})` : 'absent',
                });
                break;
              }
              case 'assertSelectorVisible': {
                const waitTimeout = step.timeoutMs || 2000;
                const visible = await page
                  .locator(step.selector)
                  .first()
                  .waitFor({ state: 'visible', timeout: waitTimeout })
                  .then(() => true)
                  .catch(() => false);
                const vulnerableMatched = visible === step.expectWhenVulnerable;
                const passedForPhase = validatedPhase === 'after-fix' ? !vulnerableMatched : vulnerableMatched;
                assertions.push({
                  type: 'assertSelectorVisible',
                  label: step.description || `visible(${step.selector})`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: `visible=${visible}`,
                });
                break;
              }
              case 'assertTextContains': {
                const waitTimeout = step.timeoutMs || 2000;
                const textContent =
                  (await page
                    .locator(step.selector)
                    .first()
                    .textContent({ timeout: waitTimeout })
                    .catch(() => '')) || '';
                const found = textContent.includes(step.text);
                const vulnerableMatched = found === step.expectWhenVulnerable;
                const passedForPhase = validatedPhase === 'after-fix' ? !vulnerableMatched : vulnerableMatched;
                assertions.push({
                  type: 'assertTextContains',
                  label: step.description || `text(${step.selector}) contains '${step.text.slice(0, 40)}'`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: `contains=${found}`,
                });
                break;
              }
              case 'assertConsoleContains': {
                const found = consoleLogs.some((entry) => entry.text.includes(step.text));
                const vulnerableMatched = found === step.expectWhenVulnerable;
                const passedForPhase = validatedPhase === 'after-fix' ? !vulnerableMatched : vulnerableMatched;
                assertions.push({
                  type: 'assertConsoleContains',
                  label: step.description || `console contains '${step.text.slice(0, 40)}'`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: `contains=${found}`,
                });
                break;
              }
              case 'assertDomAttribute': {
                const waitTimeout = step.timeoutMs || 2000;
                const attrVal = await page
                  .locator(step.selector)
                  .first()
                  .getAttribute(step.attribute, { timeout: waitTimeout })
                  .catch(() => null);
                const matched =
                  step.value === undefined ? attrVal !== null : attrVal === step.value;
                const vulnerableMatched = matched === step.expectWhenVulnerable;
                const passedForPhase = validatedPhase === 'after-fix' ? !vulnerableMatched : vulnerableMatched;
                assertions.push({
                  type: 'assertDomAttribute',
                  label: step.description || `${step.selector}[${step.attribute}]`,
                  vulnerableMatched,
                  passedForPhase,
                  detail: attrVal === null ? 'absent' : `present`,
                });
                break;
              }
            }
          }

          if (useSidePanel) {
            for (const a of assertions) {
              panelEntries.push({
                kind: 'log',
                level: a.passedForPhase ? 'success' : 'error',
                text: `${a.passedForPhase ? '[+]' : '[-]'} ${a.label} (${a.detail})`,
              });
            }
            const previewVerdict = computeVerdict(validatedPhase, assertions, '');
            await syncSidePanel(previewVerdict);
          }

          if (!lastStepIsShot) {
            await takeScreenshot('99-after');
          }
          // Brief tail pause so the final visual state renders cleanly in the .webm stream.
          await page.waitForTimeout(400);
        } catch (err) {
          runError = err.message || String(err);
          await takeScreenshot('error-state').catch(() => {});
        }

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
            // Video may be unavailable if context creation failed early.
          }
        }
        if (browser) {
          await browser.close();
        }
      }
    },
    { restore }
  );

  const secretList = [...dynamicSecrets];
  for (const [saveAs, entry] of rawResponses.entries()) {
    capturedResponsesRedacted[saveAs] = {
      method: entry.method,
      urlPath: entry.urlPath,
      status: entry.status,
      headers: redactHeaders(entry.headers),
      body: redactValue(entry.body, '', secretList),
    };
  }

  const redactedConsoleLogs = consoleLogs.slice(0, 200).map((entry) => ({
    type: entry.type,
    text: redactText(entry.text, secretList),
  }));
  const redactedPageErrors = pageErrors.slice(0, 50).map((line) => redactText(line, secretList));
  const redactedError = runError ? redactText(runError, secretList) : '';
  const verdict = computeVerdict(validatedPhase, assertions, redactedError);
  const passedCount = assertions.filter((a) => a.passedForPhase).length;
  const assertionSummary = assertions.length > 0 ? `${passedCount}/${assertions.length} passed` : '0 (scaffold)';

  const evidence = {
    schemaVersion: 1,
    recordedAt: new Date().toISOString(),
    findingId: finding?.finding_id || 'unknown',
    phase: validatedPhase,
    verdict,
    assertionSummary,
    targetUrl: validatedUrl,
    specSource,
    videoPath,
    tracePath,
    screenshots,
    stepLog,
    assertions,
    capturedResponses: capturedResponsesRedacted,
    blockedRequests,
    consoleLogs: redactedConsoleLogs,
    pageErrors: redactedPageErrors,
    stateBackup: externalStateBackup || {
      backedUp: backupOutcome.backedUp,
      restored: backupOutcome.restored,
    },
    error: redactedError,
  };

  const evidencePath = path.join(phaseDir, 'evidence.json');
  fs.writeFileSync(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  const walkthroughPath = renderWalkthrough(resolvedOutDir, finding);

  return {
    verdict,
    phase: validatedPhase,
    outDir: resolvedOutDir,
    phaseDir,
    videoPath,
    tracePath,
    evidencePath,
    walkthroughPath,
    screenshots,
    assertions,
    blockedRequests,
    stateBackup: evidence.stateBackup,
    error: redactedError,
  };
}
