// ESign — Backend multi-utilisateurs isolé avec persistance (/data ou ./persist).
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { createAnisetteManager } = require('./anisette');
const { createAcmeManager } = require('./acme');
const { createKhoindvnChecker } = require('./khoindvn-checker');
const { parseMultipart, inspectCertificateFiles, createSignedStore, signIpaWithCert } = require('./cert-tools');

const ROOT = path.resolve(__dirname, '..');
const RUN = path.join(ROOT, 'run.sh');
const BIN = path.join(ROOT, 'bin', 'plumesign');

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_CONCURRENT_JOBS = Math.max(1, Number(process.env.MAX_CONCURRENT_JOBS || 5));
const SESSION_TTL_DAYS = Math.max(1, Number(process.env.SESSION_TTL_DAYS || 30));
const SESSION_TTL_MS = SESSION_TTL_DAYS * 24 * 60 * 60 * 1000;
const COOKIE_MAX_AGE_SEC = Math.floor(SESSION_TTL_MS / 1000); // 2592000s pour 30 jours
const MAX_HISTORY_ITEMS = 10;
const SID_RE = /^[0-9a-f]{48}$/;
const HIST_ID_RE = /^cert_[a-z0-9_]{6,48}$/;

// ---- Résolution du dossier persistant (Volume Railway /data ou fallback /app/persist) ----
function isDirWritable(dirPath) {
  try {
    if (!fs.existsSync(dirPath)) return false;
    const st = fs.statSync(dirPath);
    if (!st.isDirectory()) return false;
    fs.accessSync(dirPath, fs.constants.W_OK | fs.constants.R_OK);
    const probe = path.join(dirPath, '.probe-' + process.pid + '-' + Date.now());
    fs.writeFileSync(probe, 'ok', { mode: 0o600 });
    fs.unlinkSync(probe);
    return true;
  } catch (_) {
    return false;
  }
}

function resolvePersistDir() {
  if (process.env.PERSIST_DIR && process.env.PERSIST_DIR.trim()) {
    const custom = path.resolve(process.env.PERSIST_DIR.trim());
    fs.mkdirSync(custom, { recursive: true, mode: 0o700 });
    return custom;
  }
  if (isDirWritable('/data')) {
    return '/data';
  }
  const fallback = path.join(ROOT, 'persist');
  fs.mkdirSync(fallback, { recursive: true, mode: 0o700 });
  return fallback;
}

const PERSIST_DIR = resolvePersistDir();
const PERSIST_MOUNTED = path.resolve(PERSIST_DIR) === '/data';
const ACME_DIR = process.env.ACME_DIR || path.join(PERSIST_DIR, 'acme');
const ANISETTE_CACHE_DIR = process.env.ANISETTE_CACHE_DIR || path.join(PERSIST_DIR, 'anisette');
const SESSIONS_ROOT = path.join(PERSIST_DIR, 'sessions');
const DEVICES_FILE = path.join(PERSIST_DIR, 'devices.json');

fs.mkdirSync(ACME_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(ANISETTE_CACHE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(SESSIONS_ROOT, { recursive: true, mode: 0o700 });

const anisetteMgr = createAnisetteManager({ rootDir: ROOT, binPath: BIN, cacheDir: ANISETTE_CACHE_DIR });
const acmeMgr = createAcmeManager({ rootDir: ROOT, acmeDir: ACME_DIR });
const khoindvnChecker = createKhoindvnChecker({ persistDir: PERSIST_DIR });
const signedIpaStore = createSignedStore();

// ---- Utilitaires fichiers / JSON atomique ----
function writeJsonAtomic(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = filePath + '.tmp.' + process.pid + '.' + crypto.randomBytes(4).toString('hex');
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (_) {
    return fallback;
  }
}

// ---- Registre persistant des appareils détectés (non sensible, aucun mot de passe ni jeton) ----
function readDevicesRegistry() {
  const data = readJsonSafe(DEVICES_FILE, []);
  return Array.isArray(data) ? data : [];
}

function upsertDeviceRegistry(info) {
  if (!info || !info.udid) return;
  try {
    const devices = readDevicesRegistry();
    const nowIso = new Date().toISOString();
    const idx = devices.findIndex((d) => d && d.udid === info.udid);
    if (idx >= 0) {
      const existing = devices[idx];
      devices[idx] = {
        udid: info.udid,
        product: info.product || existing.product || null,
        version: info.version || existing.version || null,
        deviceName: info.deviceName || existing.deviceName || null,
        firstSeen: existing.firstSeen || nowIso,
        lastSeen: nowIso,
        count: Number(existing.count || 1) + 1,
      };
    } else {
      devices.push({
        udid: info.udid,
        product: info.product || null,
        version: info.version || null,
        deviceName: info.deviceName || null,
        firstSeen: nowIso,
        lastSeen: nowIso,
        count: 1,
      });
    }
    writeJsonAtomic(DEVICES_FILE, devices);
  } catch (e) {
    console.warn('[persist] Échec mise à jour devices.json:', e.message);
  }
}

function countSavedDevices() {
  return readDevicesRegistry().length;
}

function countSavedSessions() {
  try {
    return fs.readdirSync(SESSIONS_ROOT).filter((name) => SID_RE.test(name)).length;
  } catch (_) {
    return 0;
  }
}

// ---- Gestion des sessions isolées persistantes ----
const sessions = new Map(); // sid -> Session

function emptyJob() {
  return {
    state: 'idle', // idle | running | need2fa | done | error
    log: [],
    error: null,
    expires: null,
    usedUdid: null,
    usedBundle: null,
    hasP12Password: false,
    proc: null,
    cancelled: false,
    startedAt: null,
    meta: null,
  };
}

function formatUdidInfo(u) {
  if (!u || !u.udid) return null;
  const parts = [u.product, u.version].filter(Boolean);
  return parts.length ? parts.join(' · ') : null;
}

function listPlumeAccounts(session) {
  const plumeDir = path.join(session.dataDir, 'PlumeImpactor');
  if (!fs.existsSync(plumeDir)) return [];
  try {
    const out = execFileSync(BIN, ['account', 'list'], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: session.dataDir, RUST_LOG: 'error' },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15000,
    });
    const emails = [];
    for (const m of out.matchAll(/[^\s@,;:"'<>]+@[^\s@,;:"'<>]+\.[^\s@,;:"'<>]+/g)) {
      const e = m[0].trim();
      if (e && !emails.includes(e)) emails.push(e);
    }
    return emails;
  } catch (_) {
    return [];
  }
}

function accountKnown(session, appleId) {
  if (!appleId) return false;
  const plumeDir = path.join(session.dataDir, 'PlumeImpactor');
  if (!fs.existsSync(plumeDir)) return false;
  try {
    const out = execFileSync(BIN, ['account', 'list'], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: session.dataDir, RUST_LOG: 'error' },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15000,
    });
    return out.toLowerCase().includes(appleId.toLowerCase());
  } catch (_) {
    return false;
  }
}

function refreshAppleSessionFlag(session) {
  if (session.savedAppleId) {
    session.hasAppleSession = accountKnown(session, session.savedAppleId);
    return session.hasAppleSession;
  }
  const accounts = listPlumeAccounts(session);
  if (accounts.length > 0) {
    session.savedAppleId = accounts[0];
    session.hasAppleSession = true;
    return true;
  }
  session.hasAppleSession = false;
  return false;
}

function hasSessionState(session) {
  return !!(
    (session.udid && session.udid.udid) ||
    session.savedAppleId ||
    session.lastBundleId ||
    (session.history && session.history.length > 0)
  );
}

function ensureSessionDirs(session) {
  fs.mkdirSync(session.dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(session.historyDir, { recursive: true, mode: 0o700 });
  session.persisted = true;
}

function saveSessionMeta(session) {
  if (!session.persisted && !hasSessionState(session)) return;
  try {
    ensureSessionDirs(session);
    const metaPath = path.join(session.dir, 'meta.json');
    const payload = {
      createdAt: session.createdAt,
      lastSeen: session.lastActivity,
      udid: session.udid.udid || null,
      udidInfo: formatUdidInfo(session.udid),
      product: session.udid.product || null,
      version: session.udid.version || null,
      deviceName: session.udid.deviceName || null,
      savedAppleId: session.savedAppleId || null,
      lastBundleId: session.lastBundleId || null,
      history: (session.history || []).slice(0, MAX_HISTORY_ITEMS).map((h) => ({
        id: h.id,
        createdAt: h.createdAt,
        expires: h.expires || null,
        expiresParis: h.expiresParis || null,
        udid: h.udid || null,
        bundleId: h.bundleId || null,
        hasP12Password: !!h.hasP12Password,
        zipFile: h.zipFile,
      })),
    };
    writeJsonAtomic(metaPath, payload);
  } catch (e) {
    console.warn('[persist] Échec écriture meta.json pour', session.sid.slice(0, 8), ':', e.message);
  }
}

function createSession() {
  const sid = crypto.randomBytes(24).toString('hex');
  const dir = path.join(SESSIONS_ROOT, sid);
  const dataDir = path.join(dir, 'data');
  const outDir = path.join(dir, 'out');
  const historyDir = path.join(outDir, 'history');
  const tfaFile = path.join(dir, '2fa.txt');
  const now = Date.now();
  const s = {
    sid,
    dir,
    dataDir,
    outDir,
    historyDir,
    tfaFile,
    persisted: false,
    createdAt: now,
    lastActivity: now,
    udid: { udid: null, product: null, version: null, deviceName: null, at: null },
    udidNonces: new Map(), // nonce -> expiresAt
    savedAppleId: null,
    hasAppleSession: false,
    lastBundleId: null,
    history: [],
    job: emptyJob(),
  };
  sessions.set(sid, s);
  return s;
}

function loadSessionFromDisk(sid) {
  if (!SID_RE.test(sid)) return null;
  if (sessions.has(sid)) return sessions.get(sid);

  const dir = path.join(SESSIONS_ROOT, sid);
  const metaPath = path.join(dir, 'meta.json');
  if (!fs.existsSync(dir) || !fs.existsSync(metaPath)) return null;

  const meta = readJsonSafe(metaPath, null);
  if (!meta || typeof meta !== 'object') return null;

  const now = Date.now();
  const lastSeen = Number(meta.lastSeen || meta.createdAt || 0);
  if (lastSeen > 0 && now - lastSeen > SESSION_TTL_MS) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
    return null;
  }

  const dataDir = path.join(dir, 'data');
  const outDir = path.join(dir, 'out');
  const historyDir = path.join(outDir, 'history');
  const tfaFile = path.join(dir, '2fa.txt');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(historyDir, { recursive: true, mode: 0o700 });

  const validHistory = (Array.isArray(meta.history) ? meta.history : [])
    .filter((h) => {
      if (!h || !HIST_ID_RE.test(String(h.id || ''))) return false;
      const absZip = path.join(historyDir, h.id + '.zip');
      return fs.existsSync(absZip);
    })
    .slice(0, MAX_HISTORY_ITEMS);

  const s = {
    sid,
    dir,
    dataDir,
    outDir,
    historyDir,
    tfaFile,
    persisted: true,
    createdAt: Number(meta.createdAt || now),
    lastActivity: lastSeen || now,
    udid: {
      udid: meta.udid || null,
      product: meta.product || null,
      version: meta.version || null,
      deviceName: meta.deviceName || null,
      at: meta.udid ? (lastSeen || now) : null,
    },
    udidNonces: new Map(),
    savedAppleId: meta.savedAppleId || null,
    hasAppleSession: false,
    lastBundleId: meta.lastBundleId || null,
    history: validHistory,
    job: emptyJob(),
  };

  refreshAppleSessionFlag(s);
  sessions.set(sid, s);
  return s;
}

function destroySession(sid) {
  const s = sessions.get(sid);
  if (s && s.job && s.job.proc) {
    s.job.cancelled = true;
    try { s.job.proc.kill('SIGTERM'); } catch (_) {}
    s.job.proc = null;
  }
  sessions.delete(sid);
  if (SID_RE.test(sid)) {
    try { fs.rmSync(path.join(SESSIONS_ROOT, sid), { recursive: true, force: true }); } catch (_) {}
  }
}

function sweepExpiredDiskSessions(pruneEmptyOnBoot) {
  const now = Date.now();
  const emptyGraceMs = pruneEmptyOnBoot ? 0 : 10 * 60 * 1000;
  let removed = 0;
  try {
    for (const name of fs.readdirSync(SESSIONS_ROOT)) {
      if (!SID_RE.test(name)) continue;
      if (sessions.has(name)) continue;
      const dir = path.join(SESSIONS_ROOT, name);
      const meta = readJsonSafe(path.join(dir, 'meta.json'), null);
      let lastSeen = meta ? Number(meta.lastSeen || meta.createdAt || 0) : 0;
      if (!lastSeen) {
        try { lastSeen = fs.statSync(dir).mtimeMs; } catch (_) {}
      }
      const hasAccounts = fs.existsSync(path.join(dir, 'data', 'PlumeImpactor', 'accounts.json'));
      const isEmpty = !hasAccounts && (!meta || (!meta.udid && !meta.savedAppleId && (!Array.isArray(meta.history) || meta.history.length === 0)));
      if (!lastSeen || now - lastSeen > SESSION_TTL_MS || (isEmpty && now - lastSeen >= emptyGraceMs)) {
        try {
          fs.rmSync(dir, { recursive: true, force: true });
          removed++;
        } catch (_) {}
      }
    }
  } catch (_) {}
  return removed;
}

// Nettoyage initial des sessions expirées (> 30j) et des dossiers vides sans toucher aux sessions actives
const prunedOnBoot = sweepExpiredDiskSessions(true);
if (prunedOnBoot > 0) console.log('[persist] Nettoyage au démarrage : ' + prunedOnBoot + ' dossier(s) de session vide/expiré supprimé(s).');

// Nettoyage périodique des sessions inactives (> SESSION_TTL_DAYS) et déchargement RAM des sessions oisives
const RAM_IDLE_EVICT_MS = 2 * 60 * 60 * 1000;
const RAM_EMPTY_EVICT_MS = 15 * 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    for (const [n, exp] of s.udidNonces) {
      if (exp < now) s.udidNonces.delete(n);
    }
    const isRunning = s.job.state === 'running' || s.job.state === 'need2fa';
    if (isRunning) continue;
    if (!s.persisted && !hasSessionState(s) && now - s.lastActivity > RAM_EMPTY_EVICT_MS) {
      sessions.delete(sid);
    } else if (now - s.lastActivity > SESSION_TTL_MS) {
      destroySession(sid);
    } else if (now - s.lastActivity > RAM_IDLE_EVICT_MS) {
      saveSessionMeta(s);
      sessions.delete(sid);
    }
  }
  sweepExpiredDiskSessions(false);
}, 15 * 60 * 1000).unref();

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function isLocalHost(hostHeader) {
  return /^(127\.0\.0\.1|localhost)(:\d+)?$/i.test(String(hostHeader || '').trim());
}

function isHttpsRequest(req) {
  const xfp = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (xfp === 'https') return true;
  if (xfp === 'http') return false;
  if (isLocalHost(req.headers.host)) return false;
  return /^https:\/\//i.test(process.env.PUBLIC_URL || '');
}

function buildSessionCookie(sid, req) {
  let c = 'esign_sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + COOKIE_MAX_AGE_SEC;
  if (isHttpsRequest(req)) c += '; Secure';
  return c;
}

function getOrCreateSession(req, res, touch = true) {
  const ck = parseCookies(req);
  const existingSid = ck.esign_sid || '';
  if (SID_RE.test(existingSid)) {
    const s = sessions.get(existingSid) || loadSessionFromDisk(existingSid);
    if (s) {
      if (touch || s.job.state === 'running' || s.job.state === 'need2fa') {
        const prev = s.lastActivity;
        s.lastActivity = Date.now();
        if (s.lastActivity - prev > 5 * 60 * 1000) {
          saveSessionMeta(s);
        }
      }
      return s;
    }
  }
  const s = createSession();
  res.setHeader('Set-Cookie', buildSessionCookie(s.sid, req));
  return s;
}

function activeJobsCount(excludeSid = null) {
  let n = 0;
  for (const [sid, s] of sessions) {
    if (sid === excludeSid) continue;
    if (s.job.state === 'running' || s.job.state === 'need2fa') n++;
  }
  return n;
}

function publicBase(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (isLocalHost(host)) {
    return 'http://' + host;
  }
  if (process.env.PUBLIC_URL) {
    return process.env.PUBLIC_URL.replace(/\/+$/, '');
  }
  if (host) {
    const proto = isHttpsRequest(req) ? 'https' : 'http';
    return proto + '://' + host;
  }
  return 'https://esign-proxy.sarhan85.workers.dev';
}

// ---- Helpers crypto / Apple / OpenSSL ----
function scrub(s, secret) {
  if (secret && secret.length >= 3) return s.split(secret).join('***');
  return s;
}

function rmFile(p) {
  try { fs.unlinkSync(p); } catch (_) {}
}

function wipeAppleSession(session) {
  try { fs.rmSync(path.join(session.dataDir, 'PlumeImpactor'), { recursive: true, force: true }); } catch (_) {}
  fs.mkdirSync(session.dataDir, { recursive: true, mode: 0o700 });
  session.hasAppleSession = false;
}

function runOpensslWithLegacyFallback(argsWithLegacy, argsWithoutLegacy) {
  try {
    execFileSync('openssl', argsWithLegacy, { stdio: ['ignore', 'ignore', 'pipe'], timeout: 20000 });
  } catch (e1) {
    try {
      execFileSync('openssl', argsWithoutLegacy, { stdio: ['ignore', 'ignore', 'pipe'], timeout: 20000 });
    } catch (e2) {
      const msg = (e1.stderr && e1.stderr.toString().trim()) || (e2.stderr && e2.stderr.toString().trim()) || e2.message;
      throw new Error(msg);
    }
  }
}

// esign-export écrit cert.p12 avec un mot de passe VIDE (p12-password.txt = fichier vide).
// OpenSSL 3 refuse « -passin file:<fichier vide> » (Error reading password from BIO) :
// on lit donc le mot de passe en Node et on le transmet via une variable d'environnement.
function opensslPkcs12(args, envExtra) {
  const env = Object.assign({}, process.env, envExtra || {});
  const tries = [['pkcs12', '-legacy'].concat(args), ['pkcs12'].concat(args)];
  let lastErr = null;
  for (const a of tries) {
    try {
      execFileSync('openssl', a, { env, stdio: ['ignore', 'ignore', 'pipe'], timeout: 20000 });
      return;
    } catch (e) {
      lastErr = (e.stderr && e.stderr.toString().trim()) || e.message;
    }
  }
  throw new Error(lastErr);
}

function normalizeSerial(raw) {
  const s = String(raw || '').trim().replace(/^serial=/i, '').replace(/[:\s]/g, '').toUpperCase().replace(/^0+/, '');
  return s || '0';
}

function getCertSerialFromPem(pemPath) {
  const out = execFileSync('openssl', ['x509', '-in', pemPath, '-noout', '-serial'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 15000,
  });
  return normalizeSerial(out);
}

function getProfileCertSerials(profilePath) {
  const raw = fs.readFileSync(profilePath);
  let xml = extractPlistUtf8(raw);
  if (!/<key>DeveloperCertificates<\/key>/.test(xml)) {
    try {
      const verified = execFileSync('openssl', ['smime', '-inform', 'DER', '-verify', '-noverify', '-in', profilePath], {
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 15000,
        maxBuffer: 4 * 1024 * 1024,
      });
      xml = extractPlistUtf8(verified);
    } catch (e) {
      if (e.stdout && e.stdout.length) xml = extractPlistUtf8(e.stdout);
    }
  }
  const m = xml.match(/<key>DeveloperCertificates<\/key>\s*<array>([\s\S]*?)<\/array>/);
  if (!m) return [];
  const serials = [];
  for (const dm of m[1].matchAll(/<data>([\s\S]*?)<\/data>/g)) {
    const b64 = dm[1].replace(/\s+/g, '');
    if (!b64) continue;
    const der = Buffer.from(b64, 'base64');
    try {
      const out = execFileSync('openssl', ['x509', '-inform', 'DER', '-noout', '-serial'], {
        input: der,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'ignore'],
        timeout: 10000,
      });
      serials.push(normalizeSerial(out));
    } catch (_) {}
  }
  return serials;
}

function verifyCertMatchesProfile(pemPath, profilePath) {
  const certSerial = getCertSerialFromPem(pemPath);
  const profileSerials = getProfileCertSerials(profilePath);
  if (profileSerials.length === 0) {
    throw new Error('Impossible de lire les certificats du profil .mobileprovision.');
  }
  if (!profileSerials.includes(certSerial)) {
    throw new Error(
      'Le certificat .p12 (série ' + certSerial + ') ne correspond pas au profil .mobileprovision (série ' + profileSerials.join(', ') + '). ' +
      'Relance la génération en cochant « Autoriser la révocation d’un ancien certificat ».'
    );
  }
  return certSerial;
}

function buildZip(outDir, userPw) {
  const pwFile = path.join(outDir, 'p12-password.txt');
  const certIn = path.join(outDir, 'cert.p12');
  const pem = path.join(outDir, '.tmp-cert.pem');
  const finalP12 = path.join(outDir, 'cert-final.p12');
  const profile = path.join(outDir, 'profile.mobileprovision');
  let inPw = '';
  try { inPw = fs.readFileSync(pwFile, 'utf8').replace(/[\r\n]+$/, ''); } catch (_) {}
  const outPw = userPw || '';
  const env = { WVX_P12_IN: inPw, WVX_P12_OUT: outPw };
  const passin = inPw ? 'env:WVX_P12_IN' : 'pass:';
  const passout = outPw ? 'env:WVX_P12_OUT' : 'pass:';
  const exportOpts = ['-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1'];

  rmFile(finalP12);
  let verifiedSerial = null;
  try {
    opensslPkcs12(['-in', certIn, '-passin', passin, '-nodes', '-out', pem], env);
    fs.chmodSync(pem, 0o600);
    // Vérification stricte : le certificat .p12 doit correspondre à un DeveloperCertificate du profil
    verifiedSerial = verifyCertMatchesProfile(pem, profile);
    // Ré-export compatible iOS / ESign / Feather / Scarlet (3DES + MAC SHA1)
    opensslPkcs12(['-export', '-in', pem, '-out', finalP12].concat(exportOpts, ['-passout', passout]), env);
    // Vérification : relecture du .p12 final
    opensslPkcs12(['-in', finalP12, '-passin', passout, '-info', '-noout'], env);
  } finally {
    rmFile(pem);
  }

  const stage = fs.mkdtempSync(path.join(outDir, 'zip-'));
  try {
    fs.copyFileSync(finalP12, path.join(stage, 'cert.p12'));
    fs.copyFileSync(profile, path.join(stage, 'profile.mobileprovision'));
    fs.writeFileSync(path.join(stage, 'mot-de-passe.txt'),
      outPw ? 'Mot de passe du certificat cert.p12 : ' + outPw + '\n' : 'Le certificat cert.p12 n\'a pas de mot de passe : laisse le champ vide lors de l\'import.\n');
    const zip = path.join(outDir, 'esign-certificat.zip');
    rmFile(zip);
    execFileSync('zip', ['-q', '-j', zip, path.join(stage, 'cert.p12'), path.join(stage, 'profile.mobileprovision'), path.join(stage, 'mot-de-passe.txt')], { timeout: 15000 });
  } finally {
    try { fs.rmSync(stage, { recursive: true, force: true }); } catch (_) {}
  }
  return { verified: true, serial: verifiedSerial };
}

// ---- Journal lisible en français (les lignes brutes restent dans console.log) ----
function frDate(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleDateString('fr-FR', { timeZone: 'Europe/Paris', day: '2-digit', month: '2-digit', year: 'numeric' }) +
    ' à ' + d.toLocaleTimeString('fr-FR', { timeZone: 'Europe/Paris', hour: '2-digit', minute: '2-digit' }) + ' (heure de Paris)';
}

function formatLogLine(raw) {
  let l = String(raw).replace(/\x1b\[[0-9;]*m/g, '');
  l = l.replace(/^\s*Enter password:\s*/i, '');
  const m = l.match(/^\s*\[\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s+[^\]]*\]\s*(.*)$/);
  let level = null;
  if (m) { level = m[1]; l = m[2]; }
  l = l.trim();
  if (!l) return null;
  if (level === 'DEBUG' || level === 'TRACE') return null;
  if (/^(Logging in\.*|Waiting for 2FA code|Done\.?)$/i.test(l)) return null;
  if (/^SESSION_EXPIRED_NO_PASSWORD:\s*/.test(l)) return '⚠ ' + l.replace(/^SESSION_EXPIRED_NO_PASSWORD:\s*/, '');
  if (/^Connexion au compte Apple/i.test(l)) return '→ Connexion au compte Apple...';
  if (/Enter the code sent to your device|Enter .*2FA code/i.test(l)) return '→ Code de validation 2FA requis (regarde ton iPhone)';
  if (/Successfully logged in/i.test(l)) return '✓ Connexion Apple réussie et session sauvegardée';
  if (/^Session déjà enregistrée/i.test(l)) return '✓ Session Apple enregistrée réutilisée (sans mot de passe ni 2FA)';
  if (/^Génération du certificat/i.test(l)) return '→ Génération du certificat et du profil iOS...';
  if (/^Bascule automatique/i.test(l)) return '⚠ ' + l;
  let x;
  if ((x = l.match(/^Team:\s*(.+)$/))) return '✓ Équipe développeur : ' + x[1];
  if ((x = l.match(/^Device registered:\s*(\S+)/))) return '✓ Appareil enregistré : ' + x[1];
  if ((x = l.match(/^App ID:\s*(\S+)/))) return '✓ Identifiant d\'app : ' + x[1];
  if (/^Profile written/i.test(l)) return '✓ Profil de provisionnement créé';
  if (/^Certificate written/i.test(l)) return '✓ Certificat .p12 généré';
  if (/^Profile does not include our certificate/i.test(l)) return '⚠ Synchronisation des certificats Apple pour faire correspondre le profil...';
  if (/^Revoked stale certificate/i.test(l)) return '→ Ancien certificat conflictuel révoqué';
  if (/^Certificate and profile verified/i.test(l)) return '✓ Certificat et profil vérifiés (correspondance exacte)';
  if ((x = l.match(/^Profile expires:\s*(\S+)/))) return '✓ Expiration : ' + frDate(x[1]);
  if (/^(Login failed|Export failed|Fichiers de sortie manquants)/i.test(l) || level === 'ERROR' || /error|erreur|failed|panicked/i.test(l)) return '✕ ' + l;
  if (level === 'WARN') return '⚠ ' + l;
  return l;
}

function archiveZipToHistory(session, { expires, udid, bundleId, hasP12Password }) {
  const srcZip = path.join(session.outDir, 'esign-certificat.zip');
  if (!fs.existsSync(srcZip)) return null;
  fs.mkdirSync(session.historyDir, { recursive: true, mode: 0o700 });
  const id = 'cert_' + Date.now().toString(36) + '_' + crypto.randomBytes(3).toString('hex');
  const dstZip = path.join(session.historyDir, id + '.zip');
  fs.copyFileSync(srcZip, dstZip);
  try { fs.chmodSync(dstZip, 0o600); } catch (_) {}

  const entry = {
    id,
    createdAt: new Date().toISOString(),
    expires: expires || null,
    expiresParis: parisDate(expires),
    udid: udid || null,
    bundleId: bundleId || null,
    hasP12Password: !!hasP12Password,
    zipFile: 'out/history/' + id + '.zip',
  };

  session.history = [entry, ...(session.history || [])];
  if (session.history.length > MAX_HISTORY_ITEMS) {
    const evicted = session.history.slice(MAX_HISTORY_ITEMS);
    session.history = session.history.slice(0, MAX_HISTORY_ITEMS);
    for (const old of evicted) {
      if (old && HIST_ID_RE.test(String(old.id || ''))) {
        rmFile(path.join(session.historyDir, old.id + '.zip'));
      }
    }
  }
  return entry;
}

function parisDate(iso) {
  if (!iso) return null;
  try {
    return new Date(iso).toLocaleString('fr-FR', {
      timeZone: 'Europe/Paris',
      dateStyle: 'full',
      timeStyle: 'short',
    }) + ' (heure de Paris)';
  } catch (_) {
    return iso;
  }
}

function friendlyError(logLines, code) {
  const joined = logLines.join('\n');
  if (/SESSION_EXPIRED_NO_PASSWORD/i.test(joined)) {
    return 'Ta session Apple enregistrée a expiré côté Apple. Entre ton mot de passe une fois pour la renouveler.';
  }
  if (/-21669|incorrect verification code|code de validation incorrect/i.test(joined)) {
    return 'Code 2FA refusé par Apple (code expiré ou incorrect). Réessaie avec un nouveau code.';
  }
  if (/incorrect apple id or password|invalid credentials|-20101|wrong password/i.test(joined)) {
    return 'Identifiant Apple ou mot de passe incorrect.';
  }
  if (/maximum number of certificates|already have a current.*certificate|revoke/i.test(joined)) {
    return 'Limite de certificats Apple atteinte. Coche « Autoriser la révocation d’un ancien certificat » dans les options avancées et réessaie.';
  }
  if (/maximum number of.*app ids|10 app ids/i.test(joined)) {
    return 'Limite hebdomadaire d’App IDs Apple atteinte (10 par semaine pour un compte gratuit). Réutilise un ancien Bundle ID ou réessaie plus tard.';
  }
  if (/locked|disabled|suspended/i.test(joined)) {
    return 'Compte Apple verrouillé ou restreint. Déverrouille-le sur iforgot.apple.com puis réessaie.';
  }
  if (/Anisette error|Provisioning socket|Anisette server error|502 Bad Gateway/i.test(joined)) {
    return 'Serveur technique Apple (Anisette) temporairement indisponible malgré la bascule automatique. Réessaie dans quelques instants.';
  }
  return 'La génération a échoué (code ' + code + '). Ouvre le journal en direct ci-dessous pour le détail.';
}

function startJob(session, { appleId, password, udid, bundleId, force, revoke, p12Password }) {
  if (session.job.proc) {
    session.job.cancelled = true;
    try { session.job.proc.kill('SIGTERM'); } catch (_) {}
    session.job.proc = null;
  }
  rmFile(session.tfaFile);

  ensureSessionDirs(session);
  if (force || !accountKnown(session, appleId)) {
    wipeAppleSession(session);
  }

  const J = {
    state: 'running',
    log: [],
    error: null,
    expires: null,
    usedUdid: udid,
    usedBundle: bundleId,
    hasP12Password: !!p12Password,
    proc: null,
    cancelled: false,
    startedAt: Date.now(),
    meta: { appleId, udid, bundleId, p12Password: p12Password || '' },
  };
  session.job = J;
  session.lastActivity = Date.now();
  session.lastBundleId = bundleId;
  saveSessionMeta(session);

  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: 'C.UTF-8',
    RUST_LOG: 'info',
    DATA_DIR: session.dataDir,
    OUT_DIR: session.outDir,
    TFA_FILE: session.tfaFile,
    APPLE_ID: appleId,
    APPLE_PASSWORD: password || '',
    UDID: udid,
    BUNDLE_ID: bundleId,
    ANISETTE_SERVERS: anisetteMgr.getOrderedServers().join(','),
    ANISETTE_CACHE_DIR: anisetteMgr.cacheDir,
  };
  if (revoke) env.ALLOW_REVOKE = '1';

  const p = spawn('bash', [RUN], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  J.proc = p;
  let secret = password || '';

  const onData = (buf) => {
    for (let line of buf.toString('utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      line = scrub(line, secret);
      console.log('[job ' + session.sid.slice(0, 8) + '] ' + line);
      const pretty = formatLogLine(line);
      if (pretty && J.log[J.log.length - 1] !== pretty) J.log.push(pretty);
      if (J.log.length > 200) J.log.shift();
      if (/Waiting for 2FA code/i.test(line)) J.state = 'need2fa';
      if (/Successfully logged in|Session déjà enregistrée|Génération du certificat/i.test(line)) {
        J.state = 'running';
        if (/Successfully logged in/i.test(line)) {
          session.savedAppleId = appleId;
          session.hasAppleSession = true;
          saveSessionMeta(session);
        }
      }
      const m = line.match(/Profile expires:\s*(\S+)/);
      if (m) J.expires = m[1];
    }
    session.lastActivity = Date.now();
  };

  p.stdout.on('data', onData);
  p.stderr.on('data', onData);

  p.on('close', (code) => {
    J.proc = null;
    secret = '';
    rmFile(session.tfaFile);
    if (J.cancelled) {
      J.state = 'idle';
      J.error = null;
      return;
    }
    if (code === 0 && fs.existsSync(path.join(session.outDir, 'cert.p12')) && fs.existsSync(path.join(session.outDir, 'profile.mobileprovision'))) {
      try {
        buildZip(session.outDir, J.meta && J.meta.p12Password);
        if (J.meta) J.meta.p12Password = '';
        session.savedAppleId = appleId;
        session.lastBundleId = bundleId;
        refreshAppleSessionFlag(session);
        archiveZipToHistory(session, {
          expires: J.expires,
          udid: J.usedUdid,
          bundleId: J.usedBundle,
          hasP12Password: J.hasP12Password,
        });
        const vLine = '✓ Certificat et profil vérifiés (correspondance exacte)';
        if (!J.log.includes(vLine)) J.log.push(vLine);
        J.log.push('✓ Archive ZIP prête au téléchargement');
        J.state = 'done';
        saveSessionMeta(session);
      } catch (e) {
        J.state = 'error';
        J.error = 'Préparation du ZIP échouée : ' + e.message;
        J.log.push('✕ Préparation du ZIP échouée : ' + e.message);
      }
    } else {
      if (J.meta) J.meta.p12Password = '';
      if (J.log.some((l) => /SESSION_EXPIRED_NO_PASSWORD/i.test(l))) {
        wipeAppleSession(session);
      } else {
        refreshAppleSessionFlag(session);
      }
      J.state = 'error';
      J.error = friendlyError(J.log, code);
      saveSessionMeta(session);
    }
    session.lastActivity = Date.now();
  });

  p.on('error', (err) => {
    J.proc = null;
    secret = '';
    if (J.meta) J.meta.p12Password = '';
    J.state = 'error';
    J.error = 'Impossible de lancer le générateur : ' + err.message;
  });
}

// ---- Mobileconfig UDID iOS (isolé par session + nonce) ----
function xmlEsc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function xmlUnesc(s) {
  return String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function mobileconfig(callbackUrl) {
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
    '<plist version="1.0"><dict>\n' +
    '<key>PayloadContent</key><dict><key>URL</key><string>' + xmlEsc(callbackUrl) + '</string>' +
    '<key>DeviceAttributes</key><array><string>UDID</string><string>PRODUCT</string><string>VERSION</string><string>DEVICE_NAME</string></array></dict>\n' +
    '<key>PayloadOrganization</key><string>WVX Cert</string>\n' +
    '<key>PayloadDisplayName</key><string>WVX Cert — Détection UDID</string>\n' +
    '<key>PayloadDescription</key><string>Récupère l\x27UDID et le modèle de cet appareil pour WVX Cert.</string>\n' +
    '<key>PayloadVersion</key><integer>1</integer>\n' +
    '<key>PayloadUUID</key><string>' + crypto.randomUUID().toUpperCase() + '</string>\n' +
    '<key>PayloadIdentifier</key><string>app.esign.udid.' + crypto.randomBytes(4).toString('hex') + '</string>\n' +
    '<key>PayloadType</key><string>Profile Service</string>\n' +
    '</dict></plist>\n';
}

function plistField(txt, key) {
  const m = txt.match(new RegExp('<key>' + key + '</key>\\s*<string>([^<]*)</string>'));
  return m ? xmlUnesc(m[1]).trim() : null;
}

function extractPlistUtf8(buf) {
  const startMarker = Buffer.from('<plist');
  const endMarker = Buffer.from('</plist>');
  const sIdx = buf.indexOf(startMarker);
  const eIdx = buf.indexOf(endMarker);
  if (sIdx >= 0 && eIdx > sIdx) {
    return buf.subarray(sIdx, eIdx + endMarker.length).toString('utf8');
  }
  return buf.toString('utf8');
}

function parseDeviceReply(buf) {
  let txt = extractPlistUtf8(buf);
  if (!/<key>UDID<\/key>/.test(txt)) {
    try {
      const out = execFileSync('openssl', ['smime', '-verify', '-noverify', '-inform', 'der'], {
        input: buf,
        stdio: ['pipe', 'pipe', 'ignore'],
        timeout: 10000,
      });
      txt = extractPlistUtf8(out);
    } catch (e) {
      if (e.stdout && e.stdout.length) txt = extractPlistUtf8(e.stdout);
    }
  }
  const udid = plistField(txt, 'UDID');
  if (!udid || !/^[0-9A-Fa-f-]{20,50}$/.test(udid)) return null;
  const clean = (v) => (v && /^[\w .,()-]{1,60}$/.test(v)) ? v : null;
  const cleanName = (v) => {
    if (!v) return null;
    const s = v.replace(/[\x00-\x1f\x7f<>]/g, '').trim().slice(0, 80);
    return s || null;
  };
  return {
    udid,
    product: clean(plistField(txt, 'PRODUCT')),
    version: clean(plistField(txt, 'VERSION')),
    deviceName: cleanName(plistField(txt, 'DEVICE_NAME')),
  };
}

const DONE_HTML = [
  '<!doctype html>',
  '<html lang="fr" class="dark">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">',
  '<title>UDID détecté — WVX Cert</title>',
  '<style>',
  '  :root{color-scheme:dark}',
  '  *{box-sizing:border-box}',
  '  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#141414;color:#fff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}',
  '  .card{width:100%;max-width:380px;background:#111;border:1px solid #2a2a2a;border-radius:14px;padding:32px 24px;text-align:center}',
  '  .badge{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(81,218,76,.12);border:1px solid rgba(81,218,76,.35);color:#51da4c;font-size:13px;font-weight:500;margin-bottom:18px}',
  '  .dot{width:8px;height:8px;border-radius:50%;background:#51da4c}',
  '  h1{margin:0 0 10px;font-size:22px;font-weight:600;letter-spacing:-.02em}',
  '  p{margin:0 0 24px;color:#999;font-size:14px;line-height:1.55}',
  '  a{display:inline-flex;align-items:center;justify-content:center;width:100%;height:44px;border-radius:10px;background:#fff;color:#000;text-decoration:none;font-weight:600;font-size:14px}',
  '</style>',
  '</head>',
  '<body>',
  '  <div class="card">',
  '    <div class="badge"><span class="dot"></span>UDID reçu</div>',
  '    <h1>Ton iPhone est identifié</h1>',
  '    <p>L’UDID a été associé uniquement à ta session privée. Retourne sur Safari : le champ est déjà rempli.</p>',
  '    <a href="/">Retourner sur WVX Cert</a>',
  '  </div>',
  '</body>',
  '</html>',
].join('\n');

// ---- Utilitaires HTTP ----
function readBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let failed = false;
    req.on('data', (c) => {
      if (failed) return;
      total += c.length;
      if (total > maxBytes) {
        failed = true;
        const err = new Error('Requête trop volumineuse.');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}

function parseJson(buf) {
  try {
    return JSON.parse(buf.toString('utf8') || '{}');
  } catch (_) {
    const err = new Error('JSON invalide.');
    err.status = 400;
    throw err;
  }
}

function send(res, code, contentType, body, extraHeaders) {
  const headers = Object.assign({
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  }, extraHeaders || {});
  res.writeHead(code, headers);
  res.end(body);
}

function json(res, code, obj, extraHeaders) {
  send(res, code, 'application/json; charset=utf-8', JSON.stringify(obj), extraHeaders);
}

function loadIndex() {
  return fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
}

// ---- Serveur HTTP ----
const server = http.createServer(async (req, res) => {
  const isHead = req.method === 'HEAD';
  const method = isHead ? 'GET' : req.method;
  const url = new URL(req.url, 'http://localhost');

  try {
    // 0. Challenge ACME HTTP-01 (Let's Encrypt) pour signer le profil .mobileconfig
    if (method === 'GET' && url.pathname.startsWith('/.well-known/acme-challenge/')) {
      const token = url.pathname.slice('/.well-known/acme-challenge/'.length);
      const keyAuth = acmeMgr.getChallenge(token);
      if (keyAuth) {
        return send(res, 200, 'text/plain; charset=utf-8', keyAuth);
      }
      return send(res, 404, 'text/plain; charset=utf-8', 'Challenge introuvable.');
    }

    // 1. Santé publique (aucune donnée personnelle ni identifiant de session)
    if (method === 'GET' && url.pathname === '/api/health') {
      let disk = null;
      try {
        const s = fs.statfsSync(PERSIST_DIR);
        disk = {
          freeGo: +(s.bavail * s.bsize / 1e9).toFixed(2),
          totalGo: +(s.blocks * s.bsize / 1e9).toFixed(2),
        };
      } catch (_) {}
      return json(res, 200, Object.assign({
        ok: true,
        uptimeSec: Math.round(process.uptime()),
        pid: process.pid,
        persistDir: PERSIST_DIR,
        persistMounted: PERSIST_MOUNTED,
        savedSessionsCount: countSavedSessions(),
        savedDevicesCount: countSavedDevices(),
        activeSessions: sessions.size,
        activeJobs: activeJobsCount(),
        maxConcurrentJobs: MAX_CONCURRENT_JOBS,
        disk,
        anisette: anisetteMgr.getHealth(),
      }, acmeMgr.getHealth()));
    }

    // 1b. Vérificateur en direct (lecture seule) des certificats publics khoindvn.io.vn (sans créer de session)
    if (method === 'GET' && (url.pathname === '/api/khoindvn/certs' || url.pathname === '/api/certs/check')) {
      const forceRefresh = url.searchParams.get('refresh') === '1';
      try {
        const data = await khoindvnChecker.getStatus(forceRefresh);
        return json(res, 200, data);
      } catch (e) {
        return json(res, 502, {
          ok: false,
          source: 'khoindvn.io.vn',
          error: 'Impossible de vérifier khoindvn.io.vn pour le moment : ' + (e && e.message ? e.message : 'erreur réseau'),
        });
      }
    }

    // 1c. Outil 1 : Inspecteur .p12 / .mobileprovision / .zip + OCSP Apple en direct (aucune persistance)
    if (method === 'POST' && url.pathname === '/api/tools/inspect') {
      const { fields, files } = await parseMultipart(req, 12 * 1024 * 1024);
      const result = await inspectCertificateFiles({
        p12Buf: files.p12 ? files.p12.buffer : null,
        profileBuf: files.profile ? files.profile.buffer : null,
        zipBuf: files.zip ? files.zip.buffer : null,
        password: fields.password || '',
        persistDir: PERSIST_DIR,
      });
      return json(res, 200, result);
    }

    // 1d. Outil 2 : Signeur d'IPA temporaire (plumesign) -> IPA signée + lien OTA itms-services://
    if (method === 'POST' && url.pathname === '/api/tools/sign') {
      const { fields, files } = await parseMultipart(req, 120 * 1024 * 1024);
      const result = await signIpaWithCert({
        p12Buf: files.p12 ? files.p12.buffer : null,
        profileBuf: files.profile ? files.profile.buffer : null,
        zipBuf: files.zip ? files.zip.buffer : null,
        ipaBuf: files.ipa ? files.ipa.buffer : null,
        password: fields.password || '',
        customBundleId: fields.customBundleId || '',
        customName: fields.customName || '',
        binPath: BIN,
        signedStore: signedIpaStore,
      });
      const base = publicBase(req);
      const downloadUrl = base + '/api/tools/signed/' + result.token + '/app.ipa';
      const manifestUrl = base + '/api/tools/signed/' + result.token + '/manifest.plist';
      const otaUrl = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(manifestUrl);
      return json(res, 200, Object.assign(result, { downloadUrl, manifestUrl, otaUrl }));
    }

    // 1e. Téléchargement OTA manifest.plist et IPA signée temporaire (15 min max)
    const signedMatch = method === 'GET' && url.pathname.match(/^\/api\/tools\/signed\/([0-9a-f]{32})\/(manifest\.plist|app\.ipa)$/);
    if (signedMatch) {
      const entry = signedIpaStore.get(signedMatch[1]);
      if (!entry) {
        return send(res, 404, 'text/plain; charset=utf-8', 'Lien de téléchargement expiré ou introuvable (valable 15 min).');
      }
      if (signedMatch[2] === 'manifest.plist') {
        const ipaUrl = publicBase(req) + '/api/tools/signed/' + entry.token + '/app.ipa';
        return send(res, 200, 'application/xml; charset=utf-8', signedIpaStore.buildOtaManifest(entry, ipaUrl));
      }
      const safeName = String(entry.name || 'wvx-signed').replace(/[^A-Za-z0-9._-]/g, '_') + '.ipa';
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(entry.sizeBytes),
        'Content-Disposition': 'attachment; filename="' + safeName + '"',
        'Cache-Control': 'no-store',
        'X-Robots-Tag': 'noindex',
      });
      if (isHead) return res.end();
      fs.createReadStream(entry.ipaPath).pipe(res);
      return;
    }

    // 2. Callback UDID iOS (sans cookie — authentifié par sid + nonce à usage unique)
    if (method === 'POST' && url.pathname === '/udid/callback') {
      const sid = url.searchParams.get('sid') || '';
      const n = url.searchParams.get('n') || '';
      const session = SID_RE.test(sid) ? (sessions.get(sid) || loadSessionFromDisk(sid)) : null;
      if (!session) {
        return send(res, 401, 'text/plain; charset=utf-8', 'Session expirée ou introuvable. Recharge la page ESign.');
      }
      const exp = session.udidNonces.get(n);
      if (!exp || exp < Date.now()) {
        return send(res, 401, 'text/plain; charset=utf-8', 'Lien de détection expiré. Relance la détection depuis ESign.');
      }
      const body = await readBody(req, 256 * 1024);
      const info = parseDeviceReply(body);
      if (!info) {
        return send(res, 400, 'text/plain; charset=utf-8', 'UDID introuvable dans la réponse iOS.');
      }
      session.udidNonces.delete(n);
      session.udid = {
        udid: info.udid,
        product: info.product,
        version: info.version,
        deviceName: info.deviceName,
        at: Date.now(),
      };
      session.lastActivity = Date.now();
      saveSessionMeta(session);
      upsertDeviceRegistry(info);
      return send(res, 301, 'text/plain', '', { Location: publicBase(req) + '/udid/done' });
    }

    if (method === 'GET' && url.pathname === '/udid/done') {
      return send(res, 200, 'text/html; charset=utf-8', DONE_HTML);
    }

    // 2b. Logo officiel WVX Cert
    if (method === 'GET' && url.pathname === '/wvx-logo.jpg') {
      const fp = path.join(__dirname, 'wvx-logo.jpg');
      if (fs.existsSync(fp)) {
        return send(res, 200, 'image/jpeg', fs.readFileSync(fp), {
          'Cache-Control': 'public, max-age=86400',
        });
      }
      return send(res, 404, 'text/plain; charset=utf-8', 'Logo introuvable.');
    }

    // 3. Fichiers statiques PWA
    if (method === 'GET' && ['/manifest.webmanifest', '/sw.js', '/icons/icon-180.png', '/icons/icon-192.png', '/icons/icon-512.png'].includes(url.pathname)) {
      const fp = path.join(__dirname, url.pathname.slice(1));
      if (fs.existsSync(fp)) {
        const ct = url.pathname.endsWith('.png')
          ? 'image/png'
          : url.pathname === '/sw.js'
            ? 'application/javascript; charset=utf-8'
            : 'application/manifest+json; charset=utf-8';
        return send(res, 200, ct, fs.readFileSync(fp));
      }
    }

    // 4. Page principale (initialise ou restaure la session privée via cookie HttpOnly 30j)
    if (method === 'GET' && url.pathname === '/') {
      getOrCreateSession(req, res, true);
      return send(res, 200, 'text/html; charset=utf-8', loadIndex());
    }

    // 5. Profil mobileconfig UDID (lié à la session courante)
    if (method === 'GET' && url.pathname === '/udid/profile.mobileconfig') {
      const session = getOrCreateSession(req, res, true);
      const n = crypto.randomBytes(18).toString('base64url');
      session.udidNonces.set(n, Date.now() + 15 * 60 * 1000);
      const cb = publicBase(req) + '/udid/callback?sid=' + encodeURIComponent(session.sid) + '&n=' + encodeURIComponent(n);
      const result = acmeMgr.signMobileconfig(mobileconfig(cb));
      return send(res, 200, 'application/x-apple-aspen-config', result.body, {
        'Content-Disposition': 'attachment; filename="esign-udid.mobileconfig"',
        'X-Mobileconfig-Signed': result.signed ? 'true' : 'false',
      });
    }

    // 6. Statut de la session courante (ne touche pas lastActivity si idle)
    if (method === 'GET' && url.pathname === '/api/status') {
      const session = getOrCreateSession(req, res, false);
      const J = session.job;
      const zipExists = J.state === 'done' && fs.existsSync(path.join(session.outDir, 'esign-certificat.zip'));
      const history = (session.history || []).map((h) => ({
        id: h.id,
        createdAt: h.createdAt,
        expires: h.expires || null,
        expiresParis: h.expiresParis || parisDate(h.expires),
        udid: h.udid || null,
        bundleId: h.bundleId || null,
        hasP12Password: !!h.hasP12Password,
      }));
      return json(res, 200, {
        sidShort: session.sid.slice(0, 8),
        state: J.state,
        error: J.error,
        expires: J.expires,
        expiresParis: parisDate(J.expires),
        log: J.log.slice(-40),
        usedUdid: J.usedUdid,
        usedBundle: J.usedBundle,
        hasP12Password: J.hasP12Password,
        hasZip: zipExists,
        udid: session.udid.udid,
        udidInfo: formatUdidInfo(session.udid),
        deviceName: session.udid.deviceName || null,
        savedAppleId: session.savedAppleId || null,
        hasAppleSession: !!session.hasAppleSession,
        lastBundleId: session.lastBundleId || null,
        history,
        activeJobs: activeJobsCount(),
        maxJobs: MAX_CONCURRENT_JOBS,
        ttlDays: SESSION_TTL_DAYS,
        ttlMinutes: SESSION_TTL_DAYS * 24 * 60,
      });
    }

    // 7. Réinitialiser l'UDID détecté de cette session
    if (method === 'POST' && url.pathname === '/api/udid/reset') {
      const session = getOrCreateSession(req, res, true);
      session.udid = { udid: null, product: null, version: null, deviceName: null, at: null };
      saveSessionMeta(session);
      return json(res, 200, { ok: true });
    }

    // 8. Lancer une génération de certificat (reconnexion auto 1-clic sans mot de passe si jeton Apple actif)
    if (method === 'POST' && url.pathname === '/api/start') {
      const session = getOrCreateSession(req, res, true);
      if (activeJobsCount(session.sid) >= MAX_CONCURRENT_JOBS) {
        return json(res, 429, {
          error: 'Serveur temporairement saturé (' + MAX_CONCURRENT_JOBS + ' générations simultanées max). Réessaie dans 30 secondes.',
        });
      }
      const b = parseJson(await readBody(req));
      const appleId = String(b.appleId || '').trim();
      const password = String(b.password || '');
      const udid = String(b.udid || '').trim();
      const bundleId = String(b.bundleId || '').trim() || ('com.esign.' + crypto.randomBytes(3).toString('hex'));
      const p12Password = String(b.p12Password || '');
      const force = !!b.force;

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(appleId)) {
        return json(res, 400, { error: 'Adresse Apple ID invalide.' });
      }
      const canReuseSession =
        !force &&
        !!session.hasAppleSession &&
        !!session.savedAppleId &&
        session.savedAppleId.toLowerCase() === appleId.toLowerCase() &&
        accountKnown(session, appleId);

      if (!password && !canReuseSession) {
        return json(res, 400, { error: 'Mot de passe Apple manquant.' });
      }
      if (!/^[0-9A-Fa-f-]{20,50}$/.test(udid)) {
        return json(res, 400, { error: 'UDID invalide (vérifie le format ou utilise la détection automatique).' });
      }
      if (!/^[A-Za-z0-9.-]{3,100}$/.test(bundleId)) {
        return json(res, 400, { error: 'Bundle ID invalide (lettres, chiffres, points et tirets uniquement).' });
      }
      if (p12Password.length > 64 || /[\r\n]/.test(p12Password)) {
        return json(res, 400, { error: 'Mot de passe .p12 invalide (64 caractères max, sans retour à la ligne).' });
      }

      startJob(session, {
        appleId,
        password,
        udid,
        bundleId,
        force,
        revoke: !!b.revoke,
        p12Password,
      });
      return json(res, 200, { ok: true, bundleId, reusedSession: !password && canReuseSession });
    }

    // 9. Envoyer le code 2FA (6 chiffres ou "sms")
    if (method === 'POST' && url.pathname === '/api/2fa') {
      const session = getOrCreateSession(req, res, true);
      const b = parseJson(await readBody(req));
      const code = String(b.code || '').trim().toLowerCase();
      if (session.job.state !== 'need2fa') {
        return json(res, 409, { error: "Aucun code 2FA n'est demandé pour le moment." });
      }
      if (!/^(\d{6}|sms)$/.test(code)) {
        return json(res, 400, { error: 'Entre un code à 6 chiffres ou demande un SMS.' });
      }
      fs.writeFileSync(session.tfaFile, code + '\n', { mode: 0o600 });
      if (code !== 'sms') {
        session.job.state = 'running';
      }
      const tfaPath = session.tfaFile;
      setTimeout(() => rmFile(tfaPath), 15000).unref();
      return json(res, 200, { ok: true });
    }

    // 10. Annuler le job en cours
    if (method === 'POST' && url.pathname === '/api/cancel') {
      const session = getOrCreateSession(req, res, true);
      if (session.job.proc) {
        session.job.cancelled = true;
        try { session.job.proc.kill('SIGTERM'); } catch (_) {}
      }
      rmFile(session.tfaFile);
      session.job.state = 'idle';
      session.job.error = null;
      return json(res, 200, { ok: true });
    }

    // 11. Télécharger le ZIP de cette session
    if (method === 'GET' && url.pathname === '/download') {
      const session = getOrCreateSession(req, res, true);
      const zip = path.join(session.outDir, 'esign-certificat.zip');
      if (!fs.existsSync(zip)) {
        return send(res, 404, 'text/plain; charset=utf-8', 'Aucun certificat disponible pour cette session.');
      }
      return send(res, 200, 'application/zip', fs.readFileSync(zip), {
        'Content-Disposition': 'attachment; filename="esign-certificat.zip"',
      });
    }

    // 11b. Télécharger un certificat depuis l'historique privé de cette session
    const histMatch = method === 'GET' && url.pathname.match(/^\/api\/history\/(cert_[a-z0-9_]{6,48})\/download$/);
    if (histMatch) {
      const session = getOrCreateSession(req, res, true);
      const certId = histMatch[1];
      const entry = (session.history || []).find((h) => h && h.id === certId);
      const absZip = path.join(session.historyDir, certId + '.zip');
      if (!entry || !fs.existsSync(absZip)) {
        return send(res, 404, 'text/plain; charset=utf-8', 'Certificat introuvable dans cette session.');
      }
      const safeBundle = String(entry.bundleId || 'certificat').replace(/[^A-Za-z0-9._-]/g, '_');
      return send(res, 200, 'application/zip', fs.readFileSync(absZip), {
        'Content-Disposition': 'attachment; filename="esign-' + safeBundle + '.zip"',
      });
    }

    // 12. Effacer complètement la session courante (compte Apple + fichiers + historique + cookie)
    if (method === 'POST' && url.pathname === '/api/session/reset') {
      const ck = parseCookies(req);
      const oldSid = ck.esign_sid || '';
      if (SID_RE.test(oldSid)) {
        destroySession(oldSid);
      }
      const fresh = createSession();
      return json(res, 200, { ok: true, sidShort: fresh.sid.slice(0, 8) }, {
        'Set-Cookie': buildSessionCookie(fresh.sid, req),
      });
    }

    return send(res, 404, 'text/plain; charset=utf-8', 'Page introuvable.');
  } catch (e) {
    console.error('Erreur requête', req.method, url.pathname, e.message);
    if (res.headersSent) {
      try { res.end(); } catch (_) {}
      return;
    }
    const status = (e && (e.status === 400 || e.status === 413)) ? e.status : 500;
    return json(res, status, { error: status === 500 ? 'Erreur interne du serveur. Réessaie dans un instant.' : e.message });
  }
});

if (process.env.WVX_NO_LISTEN === '1') { module.exports = { buildZip, formatLogLine, verifyCertMatchesProfile }; } else server.listen(PORT, HOST, () => {
  console.log(
    'ESign multi-user server listening on http://' + HOST + ':' + PORT +
    ' (persist=' + PERSIST_DIR + (PERSIST_MOUNTED ? ' [volume]' : ' [local]') +
    ', max=' + MAX_CONCURRENT_JOBS + ' jobs, TTL=' + SESSION_TTL_DAYS + 'd)'
  );
  anisetteMgr.startBackground();
  acmeMgr.startBackground();
});
