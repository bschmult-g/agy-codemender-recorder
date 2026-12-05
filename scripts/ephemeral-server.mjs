import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { LOOPBACK_HOSTS, redactText } from './playwright-recorder.mjs';

const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SHELL_UNSAFE_TMP_RE = /['"`\\$;|&<>()\n\r\0]/;
const MAX_LOG_TAIL_CHARS = 4096;
const DEFAULT_READY_TIMEOUT_MS = 30_000;
const POLL_INTERVAL_MS = 150;

export function parseServerEnvEntries(entries = []) {
  const parsed = [];
  for (const raw of entries) {
    const str = String(raw ?? '');
    const eq = str.indexOf('=');
    if (eq <= 0) {
      throw new Error(`Invalid --server-env '${str}'. Expected KEY=VALUE.`);
    }
    const key = str.slice(0, eq);
    const value = str.slice(eq + 1);
    if (!ENV_KEY_RE.test(key)) {
      throw new Error(`Invalid environment variable name '${key}' in --server-env.`);
    }
    parsed.push([key, value]);
  }
  return parsed;
}

export function expandPlaceholders(template, { port, host, tmpDir }, { forShell = false } = {}) {
  const safePort = String(Number(port));
  if (!/^\d+$/.test(safePort)) {
    throw new Error(`Invalid port '${port}'.`);
  }
  if (!LOOPBACK_HOSTS.has(String(host).toLowerCase())) {
    throw new Error(`Ephemeral server host must be loopback, got '${host}'.`);
  }
  let out = String(template)
    .replaceAll('{{PORT}}', safePort)
    .replaceAll('{{HOST}}', String(host));

  if (out.includes('{{TMP_DIR}}')) {
    if (forShell && SHELL_UNSAFE_TMP_RE.test(tmpDir)) {
      throw new Error(
        `Temp directory '${tmpDir}' contains characters unsafe for shell substitution; reference $CM_BROWSER_TMP_DIR instead.`
      );
    }
    out = out.replaceAll('{{TMP_DIR}}', tmpDir);
  }
  return out;
}

export function allocateFreePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, host, () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

export async function isUrlReachable(url, timeoutMs = 800) {
  try {
    await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    return true;
  } catch {
    return false;
  }
}

function appendTail(current, chunk) {
  const next = current + chunk.toString('utf8');
  return next.length > MAX_LOG_TAIL_CHARS ? next.slice(-MAX_LOG_TAIL_CHARS) : next;
}

function stopProcessGroup(child, graceMs = 3000) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }

    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      resolve();
    };

    child.once('close', finish);

    const signalGroup = (sig) => {
      try {
        process.kill(-child.pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          // Process already exited.
        }
      }
    };

    signalGroup('SIGTERM');
    const killTimer = setTimeout(() => {
      signalGroup('SIGKILL');
      setTimeout(finish, 500);
    }, graceMs);
  });
}

function validateReadyPath(readyPath) {
  const cleaned = String(readyPath || '/').trim();
  if (!cleaned.startsWith('/') || cleaned.startsWith('//') || /[\r\n\0]/.test(cleaned)) {
    throw new Error(`Invalid --ready-path '${readyPath}'. Must be a relative path starting with '/'.`);
  }
  return cleaned;
}

export async function withEphemeralServer(
  {
    command,
    repoPath,
    url = '',
    serverEnv = [],
    readyPath = '/',
    readyTimeoutMs = DEFAULT_READY_TIMEOUT_MS,
  },
  fn
) {
  const trimmedCmd = String(command || '').trim();
  if (!trimmedCmd) {
    throw new Error('Missing --server-cmd command string.');
  }
  const validatedReadyPath = validateReadyPath(readyPath);
  const envPairs = parseServerEnvEntries(serverEnv);

  let host = '127.0.0.1';
  let port = 0;
  if (url) {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    if (!LOOPBACK_HOSTS.has(hostname)) {
      throw new Error(`--server-cmd only supports loopback URLs, got '${parsed.hostname}'.`);
    }
    host = hostname === '[::1]' ? '::1' : hostname;
    port = parsed.port ? Number(parsed.port) : 0;
  }
  if (!port) {
    port = await allocateFreePort(host === '::1' ? '::1' : '127.0.0.1');
  }

  const hostForUrl = host === '::1' ? '[::1]' : host;
  const baseUrl = `http://${hostForUrl}:${port}`;
  const probeUrl = `${baseUrl}${validatedReadyPath}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-browser-srv-'));

  const childEnv = { ...process.env };
  delete childEnv.ANTIGRAVITY_SOURCE_METADATA;
  childEnv.HOST = hostForUrl;
  childEnv.PORT = String(port);
  childEnv.CM_BROWSER_HOST = hostForUrl;
  childEnv.CM_BROWSER_PORT = String(port);
  childEnv.CM_BROWSER_TMP_DIR = tmpDir;

  for (const [key, rawVal] of envPairs) {
    childEnv[key] = expandPlaceholders(rawVal, { port, host: hostForUrl, tmpDir }, { forShell: false });
  }

  const expandedCmd = expandPlaceholders(trimmedCmd, { port, host: hostForUrl, tmpDir }, { forShell: true });
  let logTail = '';
  let exitedEarly = null;

  const child = spawn('sh', ['-c', expandedCmd], {
    cwd: path.resolve(repoPath),
    env: childEnv,
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  child.stdout.on('data', (chunk) => {
    logTail = appendTail(logTail, chunk);
  });
  child.stderr.on('data', (chunk) => {
    logTail = appendTail(logTail, chunk);
  });
  child.on('close', (code, signal) => {
    exitedEarly = { code, signal };
  });

  try {
    const deadline = Date.now() + Math.max(500, Number(readyTimeoutMs) || DEFAULT_READY_TIMEOUT_MS);
    let ready = false;
    while (Date.now() < deadline) {
      if (exitedEarly) {
        const tail = redactText(logTail.trim());
        throw new Error(
          `Ephemeral server exited early (code=${exitedEarly.code}, signal=${exitedEarly.signal || 'none'}) before ${probeUrl} became reachable.` +
            (tail ? `\nServer output:\n${tail}` : '')
        );
      }
      if (await isUrlReachable(probeUrl, 500)) {
        ready = true;
        break;
      }
      await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
    }

    if (!ready) {
      const tail = redactText(logTail.trim());
      throw new Error(
        `Timed out waiting ${readyTimeoutMs}ms for ephemeral server at ${probeUrl}.` +
          (tail ? `\nServer output:\n${tail}` : '')
      );
    }

    return await fn({ baseUrl, host: hostForUrl, port, tmpDir });
  } finally {
    await stopProcessGroup(child);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
