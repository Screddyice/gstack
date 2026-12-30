/**
 * Layer 2: Server HTTP integration tests for sidebar endpoints.
 * Starts the browse server as a subprocess (no browser via BROWSE_HEADLESS_SKIP),
 * exercises sidebar HTTP endpoints with fetch(). Uses a real terminal agent with a harmless executable.
 */

import { describe, test, expect, beforeAll, afterAll } from 'bun:test';
import { spawn, type Subprocess } from 'bun';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

let serverProc: Subprocess | null = null;
let serverPort: number = 0;
let authToken: string = '';
let tmpDir: string = '';
let stateFile: string = '';
let queueFile: string = '';

async function api(pathname: string, opts: RequestInit & { noAuth?: boolean } = {}): Promise<Response> {
  const { noAuth, ...fetchOpts } = opts;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(fetchOpts.headers as Record<string, string> || {}),
  };
  if (!noAuth && !headers['Authorization'] && authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }
  return fetch(`http://127.0.0.1:${serverPort}${pathname}`, { ...fetchOpts, headers });
}

beforeAll(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sidebar-integ-'));
  stateFile = path.join(tmpDir, 'browse.json');
  queueFile = path.join(tmpDir, 'sidebar-queue.jsonl');

  // Ensure queue dir exists
  fs.mkdirSync(path.dirname(queueFile), { recursive: true });

  const serverScript = path.resolve(__dirname, '..', 'src', 'server.ts');
  serverProc = spawn(['bun', 'run', serverScript], {
    env: {
      ...process.env,
      BROWSE_STATE_FILE: stateFile,
      BROWSE_HEADLESS_SKIP: '1',
      BROWSE_PORT: '0',
      HOME: tmpDir,
      BROWSE_IDLE_TIMEOUT: '300',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  // Wait for state file
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (fs.existsSync(stateFile)) {
      try {
        const state = JSON.parse(fs.readFileSync(stateFile, 'utf-8'));
        if (state.port && state.token) {
          serverPort = state.port;
          authToken = state.token;
          break;
        }
      } catch {}
    }
    await new Promise(r => setTimeout(r, 100));
  }
  if (!serverPort) throw new Error('Server did not start in time');
}, 20000);

let agent: Subprocess | undefined;
beforeAll(async () => {
  agent = spawn([process.execPath, path.resolve(__dirname, '../src/terminal-agent.ts')], {
    env: { ...process.env, HOME: tmpDir, BROWSE_STATE_FILE: stateFile,
      BROWSE_SERVER_PORT: String(serverPort), BROWSE_TERMINAL_BINARY: '/bin/cat' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  const port = path.join(tmpDir, 'terminal-port');
  for (let i = 0; i < 100 && !fs.existsSync(port); i++) await Bun.sleep(25);
  expect(fs.existsSync(port)).toBe(true);
});

afterAll(async () => {
  for (const proc of [serverProc, agent]) {
    if (!proc || proc.exitCode !== null) continue;
    proc.kill();
    await Promise.race([proc.exited, Bun.sleep(1500)]);
    if (proc.exitCode === null && !proc.signalCode) proc.kill(9);
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function post(route: string, body = {}, noAuth = false) {
  return api(route, { method: 'POST', body: JSON.stringify(body), noAuth });
}

async function mint() {
  const res = await post('/pty-session');
  expect(res.status).toBe(200);
  const data = await res.json();
  expect(data.terminalPort).toBe(Number(fs.readFileSync(path.join(tmpDir, 'terminal-port'), 'utf8')));
  expect(data.sessionId).toBeTruthy();
  expect(data.attachToken).toBeTruthy();
  expect(data.leaseExpiresAt).toBeGreaterThan(Date.now());
  expect(data.ptySessionToken).toBe(data.attachToken);
  return data;
}

describe('sidebar terminal over loopback', () => {
  for (const route of ['/pty-session', '/pty-session/reattach', '/pty-dispose', '/pty-restart']) {
    test(route + ' rejects missing and incorrect credentials', async () => {
      expect((await post(route, {}, true)).status).toBe(401);
      expect((await api(route, { method: 'POST', headers: { Authorization: 'Bearer wrong' } })).status).toBe(401);
    });
  }
  test('parallel tabs get distinct leases and credentials', async () => {
    const [a,b] = await Promise.all([mint(), mint()]);
    expect(a.sessionId).not.toBe(b.sessionId);
    expect(a.attachToken).not.toBe(b.attachToken);
    await post('/pty-dispose', { sessionId: a.sessionId });
    const resumed = await post('/pty-session/reattach', { sessionId: b.sessionId });
    expect(resumed.status).toBe(200);
    const data = await resumed.json();
    expect(data.sessionId).toBe(b.sessionId);
    expect(data.attachToken).not.toBe(b.attachToken);
  });
  test('unknown sessions cannot be resumed', async () => {
    for (const sessionId of [null, '', 'unknown']) {
      expect((await post('/pty-session/reattach', { sessionId })).status).toBe(410);
    }
  });
  test('restart invalidates the previous lease and grants a fresh one', async () => {
    const { sessionId, attachToken } = await mint();
    const res = await post('/pty-restart', { sessionId });
    expect(res.status).toBe(200);
    const next = await res.json();
    expect(next.sessionId).not.toBe(sessionId);
    expect(next.attachToken).not.toBe(attachToken);
    expect((await post('/pty-session/reattach', { sessionId })).status).toBe(410);
    expect((await post('/pty-session/reattach', { sessionId: next.sessionId })).status).toBe(200);
  });
  test('pagehide requires the root credential and revokes the lease', async () => {
    const { sessionId, attachToken } = await mint();
    expect((await post('/pty-dispose', { sessionId, authToken: attachToken }, true)).status).toBe(401);
    expect((await post('/pty-session/reattach', { sessionId })).status).toBe(200);
    expect((await post('/pty-dispose', { sessionId, authToken }, true)).status).toBe(200);
    expect((await post('/pty-session/reattach', { sessionId })).status).toBe(410);
  });
  for (const route of ['/sidebar-command', '/sidebar-session/new', '/sidebar-agent/event', '/sidebar-agent/kill', '/sidebar-chat/clear']) {
    test(route + ' cannot enqueue legacy commands', async () => {
      expect((await post(route, { message: 'fixture' })).status).toBe(404);
      expect(fs.existsSync(queueFile)).toBe(false);
    });
  }
});
