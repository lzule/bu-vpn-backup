import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import express from 'express';
import rateLimit from 'express-rate-limit';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import Database from 'better-sqlite3';
import Docker from 'dockerode';

const app = express();

const PORT = parseInt(process.env.PORT || '19080', 10);
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-jwt-secret';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'ChangeMe!123456';
const DB_PATH = process.env.DB_PATH || '/app/data/panel.db';
const XRAY_CONFIG_PATH = process.env.XRAY_CONFIG_PATH || '/app/xray/config.json';
const XRAY_CONTAINER_NAME = process.env.XRAY_CONTAINER_NAME || 'xray-trojan-ws';
const XRAY_API_SERVER = process.env.XRAY_API_SERVER || '127.0.0.1:10085';
const PUBLIC_SERVER = process.env.PUBLIC_SERVER || 'vpn.example.com';
const PUBLIC_SNI = process.env.PUBLIC_SNI || 'vpn.example.com';
const PUBLIC_PORT = parseInt(process.env.PUBLIC_PORT || '443', 10);
const PANEL_PUBLIC_BASE = process.env.PANEL_PUBLIC_BASE || 'https://panel.example.com';
const LOCK_MINUTES = parseInt(process.env.LOCK_MINUTES || '10', 10);
const MAX_LOGIN_FAIL = parseInt(process.env.MAX_LOGIN_FAIL || '5', 10);
const TRAFFIC_POLL_INTERVAL_MS = parseInt(process.env.TRAFFIC_POLL_INTERVAL_MS || '60000', 10);
const TRAFFIC_RETENTION_DAYS = parseInt(process.env.TRAFFIC_RETENTION_DAYS || '90', 10);

const docker = new Docker({ socketPath: '/var/run/docker.sock' });

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

const collectorState = {
  status: 'init',
  lastSampleAt: null,
  lastSuccessAt: null,
  lastError: null,
  consecutiveFailures: 0
};

function nowIso() {
  return new Date().toISOString();
}

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      sub_token TEXT UNIQUE NOT NULL,
      total_up INTEGER NOT NULL DEFAULT 0,
      total_down INTEGER NOT NULL DEFAULT 0,
      last_seen_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_counters (
      email TEXT PRIMARY KEY,
      last_up INTEGER NOT NULL DEFAULT 0,
      last_down INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS traffic_samples (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_email TEXT NOT NULL,
      sample_time INTEGER NOT NULL,
      delta_up INTEGER NOT NULL,
      delta_down INTEGER NOT NULL,
      total_up INTEGER NOT NULL,
      total_down INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_traffic_samples_email_time ON traffic_samples(user_email, sample_time);
    CREATE INDEX IF NOT EXISTS idx_traffic_samples_time ON traffic_samples(sample_time);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      admin_username TEXT,
      action TEXT NOT NULL,
      target TEXT,
      detail TEXT,
      ip TEXT,
      created_at TEXT NOT NULL
    );
  `);
}

function seedAdmin() {
  const row = db.prepare('SELECT id FROM admins WHERE username = ?').get(ADMIN_USER);
  if (!row) {
    const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
    db.prepare('INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)')
      .run(ADMIN_USER, hash, nowIso());
    console.log(`[panel] seeded admin user: ${ADMIN_USER}`);
  }
}

function parseXrayConfig() {
  const raw = fs.readFileSync(XRAY_CONFIG_PATH, 'utf8');
  const config = JSON.parse(raw);
  return { raw, config };
}

function ensureXrayStatsConfig(config) {
  if (!config.api) {
    config.api = { tag: 'api', services: ['StatsService'] };
  }
  if (!Array.isArray(config.api.services)) {
    config.api.services = ['StatsService'];
  }
  if (!config.api.services.includes('StatsService')) {
    config.api.services.push('StatsService');
  }

  if (!config.stats) {
    config.stats = {};
  }

  if (!config.policy) {
    config.policy = {};
  }
  if (!config.policy.levels) {
    config.policy.levels = {};
  }
  if (!config.policy.levels['0']) {
    config.policy.levels['0'] = {};
  }
  config.policy.levels['0'].statsUserUplink = true;
  config.policy.levels['0'].statsUserDownlink = true;

  if (!config.policy.system) {
    config.policy.system = {};
  }
  config.policy.system.statsInboundUplink = true;
  config.policy.system.statsInboundDownlink = true;
  config.policy.system.statsOutboundUplink = true;
  config.policy.system.statsOutboundDownlink = true;

  if (!Array.isArray(config.inbounds)) {
    config.inbounds = [];
  }
  const apiInbound = config.inbounds.find((x) => x.tag === 'api-in');
  if (!apiInbound) {
    config.inbounds.push({
      tag: 'api-in',
      listen: '127.0.0.1',
      port: 10085,
      protocol: 'dokodemo-door',
      settings: { address: '127.0.0.1' }
    });
  }

  if (!Array.isArray(config.outbounds)) {
    config.outbounds = [];
  }
  const apiOutbound = config.outbounds.find((x) => x.tag === 'api');
  if (!apiOutbound) {
    config.outbounds.push({ tag: 'api', protocol: 'freedom' });
  }

  if (!config.routing) {
    config.routing = { rules: [] };
  }
  if (!Array.isArray(config.routing.rules)) {
    config.routing.rules = [];
  }
  const apiRule = config.routing.rules.find((r) => Array.isArray(r.inboundTag) && r.inboundTag.includes('api-in') && r.outboundTag === 'api');
  if (!apiRule) {
    config.routing.rules.push({ type: 'field', inboundTag: ['api-in'], outboundTag: 'api' });
  }
}

function parseXrayClients() {
  const { config } = parseXrayConfig();
  const inbound = (config.inbounds || []).find((item) => item.protocol === 'trojan');
  if (!inbound || !inbound.settings || !Array.isArray(inbound.settings.clients)) {
    throw new Error('xray trojan inbound not found');
  }
  const wsPath = inbound.streamSettings?.wsSettings?.path || '/';
  return { config, inbound, wsPath, clients: inbound.settings.clients };
}

function bootstrapUsersFromXray() {
  const count = db.prepare('SELECT COUNT(1) AS n FROM users').get().n;
  if (count > 0) return;

  const { clients } = parseXrayClients();
  const insert = db.prepare(`
    INSERT INTO users (username, email, password, enabled, sub_token, created_at, updated_at)
    VALUES (?, ?, ?, 1, ?, ?, ?)
  `);
  const ts = nowIso();
  const tx = db.transaction(() => {
    clients.forEach((c, idx) => {
      const email = c.email || `user${idx + 1}`;
      insert.run(email, email, c.password, crypto.randomBytes(24).toString('hex'), ts, ts);
    });
  });
  tx();
}

async function execInXray(cmd) {
  const container = docker.getContainer(XRAY_CONTAINER_NAME);
  const exec = await container.exec({ Cmd: cmd, AttachStdout: true, AttachStderr: true, Tty: true });
  const stream = await exec.start({ hijack: true, stdin: false });
  const output = await new Promise((resolve, reject) => {
    let data = '';
    stream.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });
    stream.on('end', () => resolve(data));
    stream.on('error', reject);
  });
  const info = await exec.inspect();
  return { exitCode: info.ExitCode, output };
}

async function restartXrayContainer() {
  try {
    const container = docker.getContainer(XRAY_CONTAINER_NAME);
    await container.restart();
    return true;
  } catch (err) {
    console.error('[panel] restart xray failed:', err.message);
    return false;
  }
}

async function refreshLastSeenFromXrayLogs() {
  try {
    const container = docker.getContainer(XRAY_CONTAINER_NAME);
    const since = nowUnix() - 300;
    const raw = await container.logs({ stdout: true, stderr: true, since, tail: 800 });
    const text = raw.toString('utf8');
    const found = new Set();
    const re = /email:\s*([a-zA-Z0-9_-]+)/g;
    let match = null;
    while ((match = re.exec(text)) !== null) {
      found.add(match[1]);
    }
    if (found.size === 0) return;
    const ts = nowIso();
    const update = db.prepare('UPDATE users SET last_seen_at = ?, updated_at = ? WHERE email = ?');
    const tx = db.transaction(() => {
      for (const email of found) {
        update.run(ts, ts, email);
      }
    });
    tx();
  } catch (err) {
    console.error('[panel] refresh online failed:', err.message);
  }
}

async function syncUsersToXray() {
  const { raw, config } = parseXrayConfig();
  const inbound = (config.inbounds || []).find((item) => item.protocol === 'trojan');
  if (!inbound || !inbound.settings || !Array.isArray(inbound.settings.clients)) {
    throw new Error('xray trojan inbound not found');
  }

  ensureXrayStatsConfig(config);

  const enabledUsers = db.prepare('SELECT email, password FROM users WHERE enabled = 1 ORDER BY id ASC').all();
  inbound.settings.clients = enabledUsers.map((u) => ({ email: u.email, password: u.password, level: 0 }));

  try {
    fs.writeFileSync(XRAY_CONFIG_PATH, JSON.stringify(config, null, 2));
    const ok = await restartXrayContainer();
    if (!ok) {
      fs.writeFileSync(XRAY_CONFIG_PATH, raw);
      throw new Error('xray restart failed, rolled back config');
    }
  } catch (err) {
    fs.writeFileSync(XRAY_CONFIG_PATH, raw);
    throw err;
  }
}

function getWsPath() {
  return parseXrayClients().wsPath;
}

function createClashYaml(user) {
  const wsPath = getWsPath();
  return `proxies:\n  - name: "${user.username}"\n    type: trojan\n    server: ${PUBLIC_SERVER}\n    port: ${PUBLIC_PORT}\n    password: "${user.password}"\n    sni: ${PUBLIC_SNI}\n    skip-cert-verify: false\n    network: ws\n    ws-opts:\n      path: "${wsPath}"\n      headers:\n        Host: ${PUBLIC_SERVER}\n\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - ${user.username}\n\nmode: rule\nrules:\n  - MATCH,Proxy\n`;
}

function audit(adminUsername, action, target, detail, ip) {
  db.prepare('INSERT INTO audit_logs (admin_username, action, target, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(adminUsername || null, action, target || null, detail ? JSON.stringify(detail) : null, ip || null, nowIso());
}

function getCollectorStatus() {
  const now = Date.now();
  const last = collectorState.lastSampleAt ? new Date(collectorState.lastSampleAt).getTime() : null;
  const lag = last ? Math.max(0, Math.floor((now - last) / 1000)) : null;
  return {
    collectorStatus: collectorState.status,
    lastSampleAt: collectorState.lastSampleAt,
    lastSuccessAt: collectorState.lastSuccessAt,
    sampleLagSeconds: lag,
    collectorError: collectorState.lastError
  };
}

function parseStatsOutput(output) {
  const result = new Map();
  const clean = String(output || '').replace(/[^\x09\x0A\x0D\x20-\x7E]/g, '');
  const begin = clean.indexOf('{');
  const jsonText = begin >= 0 ? clean.slice(begin) : clean;
  const parsed = JSON.parse(jsonText);
  const stats = Array.isArray(parsed?.stat) ? parsed.stat : [];
  for (const item of stats) {
    const name = String(item?.name || '');
    const m = name.match(/^user>>>([^>]+)>>>traffic>>>(uplink|downlink)$/);
    if (!m) continue;
    const email = m[1];
    const dir = m[2];
    const val = Number(item?.value || 0);
    if (!result.has(email)) result.set(email, { up: 0, down: 0 });
    if (dir === 'uplink') result.get(email).up = val;
    if (dir === 'downlink') result.get(email).down = val;
  }
  return result;
}

function mapCollectorError(rawMessage) {
  const msg = String(rawMessage || '').trim();
  if (!msg) return 'unknown error';
  if (msg.includes('failed to dial')) return 'xray stats api unreachable';
  if (msg.includes('statsquery failed')) return msg;
  try {
    const parsed = JSON.parse(msg);
    return parsed?.error || msg;
  } catch {
    return msg;
  }
}

function setCollectorSuccess() {
  const ts = nowIso();
  collectorState.status = collectorState.consecutiveFailures > 0 ? 'degraded' : 'ok';
  collectorState.lastSampleAt = ts;
  collectorState.lastSuccessAt = ts;
  collectorState.lastError = null;
  collectorState.consecutiveFailures = 0;
}

function setCollectorFailure(err) {
  collectorState.consecutiveFailures += 1;
  collectorState.status = collectorState.consecutiveFailures >= 3 ? 'error' : 'degraded';
  collectorState.lastSampleAt = nowIso();
  collectorState.lastError = mapCollectorError(err?.message || err);
}

function setCollectorInitFailure(err) {
  collectorState.status = 'error';
  collectorState.lastSampleAt = nowIso();
  collectorState.lastError = mapCollectorError(err?.message || err);
}

async function runCollectorWithRetry(maxAttempts = 3, delayMs = 2000) {
  let lastErr = null;
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      const counters = await fetchXrayTrafficCounters();
      persistTrafficSnapshot(counters);
      setCollectorSuccess();
      return;
    } catch (err) {
      lastErr = err;
      if (i < maxAttempts - 1) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  setCollectorFailure(lastErr);
  throw lastErr;
}

async function fetchXrayTrafficCounters() {
  const cmd = ['xray', 'api', 'statsquery', `--server=${XRAY_API_SERVER}`, '-pattern', 'user>>>'];
  const { exitCode, output } = await execInXray(cmd);
  if (exitCode !== 0) {
    throw new Error(`statsquery failed: ${output.trim()}`);
  }
  return parseStatsOutput(output);
}

function persistTrafficSnapshot(counterMap) {
  const users = db.prepare('SELECT email FROM users WHERE enabled = 1').all();
  const known = new Set(users.map((x) => x.email));
  const tsUnix = nowUnix();
  const tsIso = nowIso();

  const getCounter = db.prepare('SELECT last_up, last_down FROM user_counters WHERE email = ?');
  const upsertCounter = db.prepare(`
    INSERT INTO user_counters (email, last_up, last_down, updated_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(email) DO UPDATE SET last_up = excluded.last_up, last_down = excluded.last_down, updated_at = excluded.updated_at
  `);
  const insertSample = db.prepare(`
    INSERT INTO traffic_samples (user_email, sample_time, delta_up, delta_down, total_up, total_down)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const updateUserTraffic = db.prepare('UPDATE users SET total_up = total_up + ?, total_down = total_down + ?, last_seen_at = ?, updated_at = ? WHERE email = ?');

  const tx = db.transaction(() => {
    for (const [email, values] of counterMap.entries()) {
      if (!known.has(email)) continue;
      const prev = getCounter.get(email);
      const currentUp = Math.max(0, Math.floor(values.up));
      const currentDown = Math.max(0, Math.floor(values.down));
      const prevUp = prev ? Math.max(0, Math.floor(prev.last_up)) : 0;
      const prevDown = prev ? Math.max(0, Math.floor(prev.last_down)) : 0;

      let deltaUp = currentUp - prevUp;
      let deltaDown = currentDown - prevDown;
      if (deltaUp < 0) deltaUp = 0;
      if (deltaDown < 0) deltaDown = 0;

      upsertCounter.run(email, currentUp, currentDown, tsIso);

      if (deltaUp > 0 || deltaDown > 0) {
        insertSample.run(email, tsUnix, deltaUp, deltaDown, currentUp, currentDown);
        updateUserTraffic.run(deltaUp, deltaDown, tsIso, tsIso, email);
      }
    }
  });

  tx();
}

async function collectTrafficSnapshot() {
  try {
    await runCollectorWithRetry(3, 1500);
  } catch (err) {
    console.error('[panel] collect traffic failed:', err.message);
  }
}

function cleanupOldTraffic() {
  try {
    db.prepare(`DELETE FROM traffic_samples WHERE sample_time < strftime('%s','now','-${TRAFFIC_RETENTION_DAYS} day')`).run();
  } catch (err) {
    console.error('[panel] cleanup traffic failed:', err.message);
  }
}

function startBackgroundJobs() {
  void runCollectorWithRetry(5, 2000).catch((err) => {
    setCollectorInitFailure(err);
    console.error('[panel] initial traffic collect failed:', err.message);
  });
  const poll = setInterval(() => {
    void collectTrafficSnapshot();
  }, TRAFFIC_POLL_INTERVAL_MS);
  poll.unref();

  const cleanup = setInterval(() => {
    cleanupOldTraffic();
  }, 12 * 60 * 60 * 1000);
  cleanup.unref();
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  const token = (header && header.startsWith('Bearer ') ? header.slice(7) : null) || req.cookies.panel_token;
  if (!token) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.admin = payload;
    return next();
  } catch {
    return res.status(401).json({ error: 'invalid token' });
  }
}

function resolveSeriesRange(range) {
  if (range === '7d') {
    return { key: '7d', bucket: 86400, points: 7 };
  }
  if (range === '30d') {
    return { key: '30d', bucket: 86400, points: 30 };
  }
  return { key: '24h', bucket: 3600, points: 24 };
}

app.use(express.json());
app.use(cookieParser());
app.use('/api/auth/login', rateLimit({ windowMs: 15 * 60 * 1000, max: 20 }));
app.use('/api', rateLimit({ windowMs: 60 * 1000, max: 240 }));
app.use('/admin', express.static('/app/public'));

app.get('/healthz', (_req, res) => res.json({ ok: true, ts: nowIso() }));

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
  if (!admin) {
    return res.status(401).json({ error: 'invalid credentials' });
  }

  if (admin.locked_until && new Date(admin.locked_until).getTime() > Date.now()) {
    return res.status(423).json({ error: 'account locked' });
  }

  const okPwd = bcrypt.compareSync(password || '', admin.password_hash);
  if (!okPwd) {
    const nextFail = admin.failed_attempts + 1;
    const lockedUntil = nextFail >= MAX_LOGIN_FAIL ? new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString() : null;
    db.prepare('UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(nextFail, lockedUntil, admin.id);
    audit(admin.username, 'admin_login_failed', admin.username, { reason: 'bad_password' }, req.ip);
    return res.status(401).json({ error: 'invalid credentials' });
  }

  db.prepare('UPDATE admins SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?')
    .run(nowIso(), admin.id);

  const token = jwt.sign({ adminId: admin.id, username: admin.username }, JWT_SECRET, { expiresIn: '8h' });
  res.cookie('panel_token', token, { httpOnly: true, sameSite: 'strict', secure: true, maxAge: 8 * 3600 * 1000 });
  audit(admin.username, 'admin_login_success', admin.username, null, req.ip);
  return res.json({ token, authMethod: 'password' });
});

app.post('/api/auth/logout', authMiddleware, (req, res) => {
  res.clearCookie('panel_token');
  audit(req.admin.username, 'admin_logout', req.admin.username, null, req.ip);
  res.json({ ok: true });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  const admin = db.prepare('SELECT username, created_at, last_login_at FROM admins WHERE id = ?').get(req.admin.adminId);
  res.json({ ...admin, authMethod: 'password' });
});

app.post('/api/auth/totp/setup', authMiddleware, async (req, res) => {
  res.status(410).json({ error: 'totp is disabled' });
});

app.post('/api/auth/totp/enable', authMiddleware, (req, res) => {
  res.status(410).json({ error: 'totp is disabled' });
});

app.get('/api/users', authMiddleware, (_req, res) => {
  void refreshLastSeenFromXrayLogs().finally(() => {
    const rows = db.prepare('SELECT id, username, email, enabled, total_up, total_down, last_seen_at, created_at, updated_at FROM users ORDER BY id ASC').all();
    res.json(rows);
  });
});

app.post('/api/users', authMiddleware, async (req, res) => {
  const { username } = req.body || {};
  const uname = String(username || '').trim();
  if (!uname.match(/^[a-zA-Z0-9_-]{3,32}$/)) {
    return res.status(400).json({ error: 'invalid username' });
  }
  const password = crypto.randomBytes(18).toString('base64url');
  const token = crypto.randomBytes(24).toString('hex');
  const ts = nowIso();

  try {
    db.prepare(`INSERT INTO users (username, email, password, enabled, sub_token, created_at, updated_at)
      VALUES (?, ?, ?, 1, ?, ?, ?)`).run(uname, uname, password, token, ts, ts);
    await syncUsersToXray();
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  audit(req.admin.username, 'user_created', uname, null, req.ip);
  const user = db.prepare('SELECT id, username, email, enabled, sub_token, created_at, updated_at FROM users WHERE username = ?').get(uname);
  return res.json({ ...user, password });
});

app.post('/api/users/:id/reset-password', authMiddleware, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ error: 'user not found' });
  }
  const newPwd = crypto.randomBytes(18).toString('base64url');
  db.prepare('UPDATE users SET password = ?, updated_at = ? WHERE id = ?').run(newPwd, nowIso(), id);
  try {
    await syncUsersToXray();
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
  audit(req.admin.username, 'user_password_reset', user.username, null, req.ip);
  return res.json({ id, username: user.username, password: newPwd });
});

app.post('/api/users/:id/toggle', authMiddleware, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ error: 'user not found' });
  }
  const next = user.enabled ? 0 : 1;
  db.prepare('UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?').run(next, nowIso(), id);
  try {
    await syncUsersToXray();
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
  audit(req.admin.username, 'user_toggle', user.username, { enabled: next }, req.ip);
  return res.json({ id, enabled: !!next });
});

app.post('/api/users/:id/reset-sub-token', authMiddleware, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ error: 'user not found' });
  }
  const newToken = crypto.randomBytes(24).toString('hex');
  db.prepare('UPDATE users SET sub_token = ?, updated_at = ? WHERE id = ?').run(newToken, nowIso(), id);
  audit(req.admin.username, 'user_reset_sub_token', user.username, null, req.ip);
  res.json({ id, sub_token: newToken, sub_url: `/sub/${newToken}` });
});

app.delete('/api/users/:id', authMiddleware, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ error: 'user not found' });
  }
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  db.prepare('DELETE FROM user_counters WHERE email = ?').run(user.email);
  db.prepare('DELETE FROM traffic_samples WHERE user_email = ?').run(user.email);
  try {
    await syncUsersToXray();
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
  audit(req.admin.username, 'user_deleted', user.username, null, req.ip);
  return res.json({ ok: true });
});

app.get('/api/stats/overview', authMiddleware, (_req, res) => {
  void refreshLastSeenFromXrayLogs().finally(() => {
    const totalUsers = db.prepare('SELECT COUNT(1) AS n FROM users').get().n;
    const enabledUsers = db.prepare('SELECT COUNT(1) AS n FROM users WHERE enabled = 1').get().n;
    const onlineUsers = db.prepare("SELECT COUNT(1) AS n FROM users WHERE last_seen_at IS NOT NULL AND datetime(last_seen_at) >= datetime('now', '-5 minutes')").get().n;
    const sum = db.prepare('SELECT COALESCE(SUM(total_up),0) AS up, COALESCE(SUM(total_down),0) AS down FROM users').get();
    res.json({ totalUsers, enabledUsers, onlineUsers, totalUp: sum.up, totalDown: sum.down, ...getCollectorStatus() });
  });
});

app.get('/api/stats/traffic/overview', authMiddleware, (_req, res) => {
  const total = db.prepare('SELECT COALESCE(SUM(total_up),0) AS up, COALESCE(SUM(total_down),0) AS down FROM users').get();
  const today = db.prepare(`
    SELECT COALESCE(SUM(delta_up),0) AS up, COALESCE(SUM(delta_down),0) AS down
    FROM traffic_samples
    WHERE sample_time >= strftime('%s','now','start of day')
  `).get();
  const onlineUsers = db.prepare("SELECT COUNT(1) AS n FROM users WHERE last_seen_at IS NOT NULL AND datetime(last_seen_at) >= datetime('now', '-5 minutes')").get().n;

  const topUsers = db.prepare(`
    SELECT u.id, u.username, COALESCE(SUM(t.delta_up),0) AS up, COALESCE(SUM(t.delta_down),0) AS down
    FROM users u
    LEFT JOIN traffic_samples t ON t.user_email = u.email AND t.sample_time >= strftime('%s','now','-7 day')
    GROUP BY u.id
    ORDER BY (up + down) DESC
    LIMIT 5
  `).all();

  res.json({
    totalUp: total.up,
    totalDown: total.down,
    todayUp: today.up,
    todayDown: today.down,
    onlineUsers,
    topUsers,
    ...getCollectorStatus()
  });
});

app.get('/api/stats/traffic/series', authMiddleware, (req, res) => {
  const userId = req.query.userId ? parseInt(String(req.query.userId), 10) : null;
  const range = resolveSeriesRange(String(req.query.range || '24h'));
  const now = nowUnix();
  const end = Math.floor(now / range.bucket) * range.bucket;
  const start = end - (range.points - 1) * range.bucket;

  let email = null;
  if (userId) {
    const row = db.prepare('SELECT email FROM users WHERE id = ?').get(userId);
    if (!row) {
      return res.status(404).json({ error: 'user not found' });
    }
    email = row.email;
  }

  let sql = `
    SELECT CAST(sample_time / ? AS INTEGER) * ? AS bucket, COALESCE(SUM(delta_up),0) AS up, COALESCE(SUM(delta_down),0) AS down
    FROM traffic_samples
    WHERE sample_time >= ? AND sample_time <= ?
  `;
  const params = [range.bucket, range.bucket, start, end + range.bucket - 1];
  if (email) {
    sql += ' AND user_email = ?';
    params.push(email);
  }
  sql += ' GROUP BY bucket ORDER BY bucket ASC';

  const rows = db.prepare(sql).all(...params);
  const rowMap = new Map(rows.map((r) => [r.bucket, r]));

  const labels = [];
  const up = [];
  const down = [];
  const total = [];

  for (let i = 0; i < range.points; i += 1) {
    const bucket = start + i * range.bucket;
    const d = new Date(bucket * 1000);
    if (range.bucket === 3600) {
      labels.push(`${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')} ${String(d.getUTCHours()).padStart(2, '0')}:00`);
    } else {
      labels.push(`${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`);
    }
    const cur = rowMap.get(bucket);
    const cu = cur ? cur.up : 0;
    const cd = cur ? cur.down : 0;
    up.push(cu);
    down.push(cd);
    total.push(cu + cd);
  }

  res.json({ range: range.key, labels, up, down, total });
});

app.get('/api/stats/traffic/users', authMiddleware, (req, res) => {
  const range = String(req.query.range || 'day');
  const page = Math.max(1, parseInt(String(req.query.page || '1'), 10));
  const pageSize = Math.min(100, Math.max(1, parseInt(String(req.query.pageSize || '20'), 10)));
  const offset = (page - 1) * pageSize;

  const cutoffExpr = range === 'month' ? "strftime('%s','now','-30 day')" : range === 'week' ? "strftime('%s','now','-7 day')" : "strftime('%s','now','-1 day')";

  const rows = db.prepare(`
    SELECT
      u.id,
      u.username,
      u.enabled,
      u.last_seen_at,
      COALESCE(SUM(t.delta_up),0) AS up,
      COALESCE(SUM(t.delta_down),0) AS down
    FROM users u
    LEFT JOIN traffic_samples t
      ON t.user_email = u.email
      AND t.sample_time >= ${cutoffExpr}
    GROUP BY u.id
    ORDER BY (up + down) DESC, u.id ASC
    LIMIT ? OFFSET ?
  `).all(pageSize, offset);

  const total = db.prepare('SELECT COUNT(1) AS n FROM users').get().n;
  res.json({ page, pageSize, total, items: rows.map((r) => ({ ...r, total: r.up + r.down })) });
});

app.get('/api/audit-logs', authMiddleware, (_req, res) => {
  const rows = db.prepare('SELECT id, admin_username, action, target, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 200').all();
  res.json(rows);
});

app.get('/sub/:token', (req, res) => {
  const token = req.params.token;
  const user = db.prepare('SELECT * FROM users WHERE sub_token = ? AND enabled = 1').get(token);
  if (!user) {
    return res.status(404).send('not found');
  }
  db.prepare('UPDATE users SET last_seen_at = ?, updated_at = ? WHERE id = ?').run(nowIso(), nowIso(), user.id);
  res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
  return res.send(createClashYaml(user));
});

app.get('/api/users/:id/subscription', authMiddleware, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) {
    return res.status(404).json({ error: 'user not found' });
  }
  res.json({
    username: user.username,
    subPath: `/sub/${user.sub_token}`,
    subUrl: `${PANEL_PUBLIC_BASE}/sub/${user.sub_token}`,
    yamlPreview: createClashYaml(user)
  });
});

app.get('/admin', (_req, res) => {
  res.sendFile('/app/public/index.html');
});

initDb();
seedAdmin();
bootstrapUsersFromXray();

app.listen(PORT, () => {
  console.log(`[panel] listening on ${PORT}`);
  startBackgroundJobs();
});
