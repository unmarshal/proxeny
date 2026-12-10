import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

export function killProcessGroup(pid, signal = 'SIGKILL') {
  if (!Number.isInteger(pid) || pid <= 0) return;
  if (process.platform === 'win32') {
    try { process.kill(pid, signal); } catch { /* Already exited. */ }
    return;
  }
  try {
    process.kill(-pid, signal);
  } catch {
    try { process.kill(pid, signal); } catch { /* Already exited. */ }
  }
}

const activeWatchdogPids = new Set();
let signalHandlersInstalled = false;

function killAllActiveWatchdogs() {
  for (const pid of activeWatchdogPids) {
    killProcessGroup(pid, 'SIGKILL');
  }
  activeWatchdogPids.clear();
}

function ensureProcessCleanupHandlers() {
  if (signalHandlersInstalled) return;
  signalHandlersInstalled = true;
  process.on('exit', killAllActiveWatchdogs);
  for (const [sig, exitCode] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]]) {
    process.on(sig, () => {
      killAllActiveWatchdogs();
      process.exit(exitCode);
    });
  }
}

// Inline parent-death watchdog script: runs as its own process-group leader (`detached: true`)
// and spawns the target binary in that SAME process group (`detached: false`).
// If the parent Node process exits normally, receives SIGTERM/SIGINT/SIGHUP, OR is killed by
// SIGKILL, the kernel immediately closes stdin -> EOF fires -> watchdog kills its entire
// process group (Chrome + every Helper process, or Coordinator) atomically.
const WATCHDOG_SCRIPT = `
const { spawn } = require('node:child_process');
const [cmd, ...args] = JSON.parse(process.argv[1]);
const child = spawn(cmd, args, { stdio: ['ignore', 'inherit', 'inherit'] });
let done = false;
function killAll() {
  if (done) return;
  done = true;
  try { process.kill(-process.pid, 'SIGKILL'); } catch {}
  try { child.kill('SIGKILL'); } catch {}
  process.exit(0);
}
process.stdin.resume();
process.stdin.on('end', killAll);
process.stdin.on('close', killAll);
process.stdin.on('error', killAll);
for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
  process.on(sig, killAll);
}
child.on('exit', (code, signal) => {
  done = true;
  process.exit(code ?? (signal ? 1 : 0));
});
child.on('error', err => {
  process.stderr.write(String(err && err.stack || err) + '\\n');
  done = true;
  process.exit(1);
});
`;

/**
 * Spawns `command` under a dedicated process-group parent-death watchdog so neither
 * SIGTERM/SIGINT/SIGHUP nor SIGKILL of the test runner can ever orphan Chrome or Coordinator.
 */
export function spawnWatched(command, args, { stdio = ['ignore', 'pipe', 'pipe'], env = process.env } = {}) {
  ensureProcessCleanupHandlers();
  const child = spawn(
    process.execPath,
    ['-e', WATCHDOG_SCRIPT, JSON.stringify([command, ...args])],
    {
      detached: process.platform !== 'win32',
      stdio: ['pipe', stdio[1] ?? 'pipe', stdio[2] ?? 'pipe'],
      env,
    },
  );
  const pid = child.pid ?? null;
  if (pid) {
    activeWatchdogPids.add(pid);
    child.once('exit', () => {
      activeWatchdogPids.delete(pid);
    });
  }
  const killGroup = (signal = 'SIGKILL') => {
    try { child.stdin?.end(); } catch { /* ignore */ }
    if (pid) {
      killProcessGroup(pid, signal);
      activeWatchdogPids.delete(pid);
    }
  };
  return { child, killGroup };
}

export function findChromiumBinary() {
  const candidates = [
    process.env.PROXENY_CHROMIUM_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    'google-chrome',
    'chromium',
    'chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (candidate.startsWith('/')) {
      if (existsSync(candidate)) return candidate;
      continue;
    }
    const lookup = spawnSync('which', [candidate], { encoding: 'utf8' });
    if (lookup.status === 0 && lookup.stdout.trim()) return lookup.stdout.trim();
  }
  return null;
}

async function discoverInitialPageTarget(debugPort, deadlineMs = 5_000) {
  const start = Date.now();
  const deadline = start + deadlineMs;
  let triedCreate = false;
  let lastDetail = 'no targets returned';

  while (Date.now() < deadline) {
    try {
      const listRes = await fetch(`http://127.0.0.1:${debugPort}/json/list`, {
        signal: AbortSignal.timeout(2_000),
      });
      if (listRes.ok) {
        const targets = await listRes.json();
        const pageTarget = Array.isArray(targets)
          ? targets.find(t => t?.type === 'page' && typeof t.webSocketDebuggerUrl === 'string')
          : null;
        if (pageTarget) return pageTarget;
        lastDetail = `targets=${JSON.stringify(targets)}`;
      } else {
        lastDetail = `HTTP ${listRes.status} from /json/list`;
      }
    } catch (err) {
      lastDetail = err?.message ?? String(err);
    }

    if (!triedCreate && Date.now() - start >= 400) {
      triedCreate = true;
      try {
        const createRes = await fetch(`http://127.0.0.1:${debugPort}/json/new?about%3Ablank`, {
          method: 'PUT',
          signal: AbortSignal.timeout(2_000),
        });
        if (createRes.ok) {
          const created = await createRes.json();
          if (created && typeof created.webSocketDebuggerUrl === 'string') {
            return created;
          }
        }
      } catch (err) {
        lastDetail = err?.message ?? String(err);
      }
    }

    await delay(50);
  }

  throw new Error(`Timed out waiting for initial CDP page target (${lastDetail})`);
}

export async function openCdpBrowser(chromiumBin, profileDir) {
  const { child, killGroup } = spawnWatched(chromiumBin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--no-first-run',
    '--disable-background-networking',
    '--disable-crash-reporter',
    '--disable-component-update',
    '--disable-default-apps',
    '--remote-debugging-port=0',
    `--user-data-dir=${profileDir}`,
    'about:blank',
  ]);

  const openSockets = [];
  let stderr = '';
  let closed = false;
  const exited = new Promise(resolve => child.once('exit', resolve));

  async function close() {
    if (closed) return;
    closed = true;
    for (const sock of openSockets) {
      try { sock.close(); } catch { /* ignore */ }
    }
    openSockets.length = 0;
    try { child.stdout?.destroy(); } catch { /* ignore */ }
    try { child.stderr?.destroy(); } catch { /* ignore */ }
    killGroup('SIGKILL');
    await Promise.race([exited, delay(2_000)]);
  }

  async function attachTarget(wsUrl) {
    const ws = new WebSocket(wsUrl);
    openSockets.push(ws);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('CDP WebSocket open timed out: ' + wsUrl)), 5_000);
      timer.unref?.();
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      }, { once: true });
      ws.addEventListener('error', err => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error('CDP WebSocket connection failed'));
      }, { once: true });
    });

    let nextId = 1;
    const pending = new Map();
    const pageErrors = [];
    const loadResolvers = new Set();

    ws.addEventListener('message', ev => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) entry.reject(new Error(msg.error.message));
        else entry.resolve(msg.result);
      } else if (msg.method === 'Page.loadEventFired') {
        const waiting = [...loadResolvers];
        loadResolvers.clear();
        for (const resolve of waiting) resolve();
      } else if (msg.method === 'Runtime.exceptionThrown') {
        pageErrors.push(msg.params?.exceptionDetails?.exception?.description ?? msg.params?.exceptionDetails?.text ?? 'page exception');
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        pageErrors.push(msg.params.args?.map(a => a.value ?? a.description).join(' ') ?? 'console.error');
      }
    });

    ws.addEventListener('close', () => {
      for (const entry of pending.values()) {
        clearTimeout(entry.timer);
        entry.reject(new Error('CDP WebSocket closed'));
      }
      pending.clear();
    });

    function send(method, params = {}, timeoutMs = 30_000) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP command timed out: ${method}`));
        }, timeoutMs);
        timer.unref?.();
        pending.set(id, { resolve, reject, timer });
        ws.send(JSON.stringify({ id, method, params }));
      });
    }

    await send('Page.enable');
    await send('Runtime.enable');

    async function evaluate(expression, timeoutMs = 30_000) {
      const result = await send('Runtime.evaluate', {
        expression,
        awaitPromise: true,
        returnByValue: true,
      }, timeoutMs);
      if (result.exceptionDetails) {
        throw new Error('CDP evaluate exception: ' + (result.exceptionDetails.exception?.description ?? result.exceptionDetails.text));
      }
      return result.result?.value;
    }

    async function navigate(url, timeoutMs = 15_000) {
      let resolver;
      const loaded = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          loadResolvers.delete(resolver);
          reject(new Error('Page.loadEventFired timed out for ' + url));
        }, timeoutMs);
        timer.unref?.();
        resolver = () => {
          clearTimeout(timer);
          resolve();
        };
        loadResolvers.add(resolver);
      });
      await send('Page.navigate', { url });
      await loaded;
    }

    return { ws, send, evaluate, navigate, pageErrors };
  }

  try {
    const debugPort = await new Promise((resolvePort, reject) => {
      const timer = setTimeout(() => reject(new Error('Chrome DevTools startup timed out\n' + stderr)), 15_000);
      timer.unref?.();
      const onData = chunk => {
        stderr += chunk;
        const m = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//u.exec(stderr);
        if (m) {
          clearTimeout(timer);
          child.stderr.off('data', onData);
          child.off('exit', onExit);
          resolvePort(Number(m[1]));
        }
      };
      const onExit = code => {
        clearTimeout(timer);
        child.stderr.off('data', onData);
        reject(new Error(`Chrome exited early (${code})\n${stderr}`));
      };
      child.stderr.on('data', onData);
      child.once('exit', onExit);
    });

    const pageTarget = await discoverInitialPageTarget(debugPort);
    const mainTab = await attachTarget(pageTarget.webSocketDebuggerUrl);

    async function openTab(url = 'about:blank') {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(url)}`, {
        method: 'PUT',
        signal: AbortSignal.timeout(5_000),
      });
      if (!res.ok) {
        throw new Error(`CDP /json/new failed with HTTP ${res.status}`);
      }
      const target = await res.json();
      if (!target || typeof target.webSocketDebuggerUrl !== 'string') {
        throw new Error('Expected new CDP tab target');
      }
      return attachTarget(target.webSocketDebuggerUrl);
    }

    return {
      send: mainTab.send,
      evaluate: mainTab.evaluate,
      navigate: mainTab.navigate,
      openTab,
      close,
      pageErrors: mainTab.pageErrors,
      getStderr: () => stderr,
    };
  } catch (err) {
    await close();
    throw err;
  }
}
