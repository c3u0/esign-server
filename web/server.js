// ESign — Backend multi-utilisateurs isolé (Node >= 18, zéro dépendance externe).
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { createAnisetteManager } = require('./anisette');
const { createAcmeManager } = require('./acme');

const ROOT = path.resolve(__dirname, '..');
const RUN = path.join(ROOT, 'run.sh');
const BIN = path.join(ROOT, 'bin', 'plumesign');
const SESSIONS_ROOT = path.join(ROOT, 'sessions');

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_CONCURRENT_JOBS = Math.max(1, Number(process.env.MAX_CONCURRENT_JOBS || 5));
const SESSION_TTL_MIN = Math.max(5, Number(process.env.SESSION_TTL_MIN || 45));
const SESSION_TTL_MS = SESSION_TTL_MIN * 60 * 1000;
const SID_RE = /^[0-9a-f]{48}$/;

// Nettoyage des anciennes sessions au démarrage du conteneur
try { fs.rmSync(SESSIONS_ROOT, { recursive: true, force: true }); } catch (_) {}
fs.mkdirSync(SESSIONS_ROOT, { recursive: true, mode: 0o700 });

const anisetteMgr = createAnisetteManager({ rootDir: ROOT, binPath: BIN });
const acmeMgr = createAcmeManager({ rootDir: ROOT });

// ---- Gestion des sessions isolées ----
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

function createSession() {
  const sid = crypto.randomBytes(24).toString('hex');
  const dir = path.join(SESSIONS_ROOT, sid);
  const dataDir = path.join(dir, 'data');
  const outDir = path.join(dir, 'out');
  const tfaFile = path.join(dir, '2fa.txt');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const now = Date.now();
  const s = {
    sid,
    dir,
    dataDir,
    outDir,
    tfaFile,
    createdAt: now,
    lastActivity: now,
    udid: { udid: null, product: null, version: null, at: null },
    udidNonces: new Map(), // nonce -> expiresAt
    job: emptyJob(),
  };
  sessions.set(sid, s);
  return s;
}

function destroySession(sid) {
  const s = sessions.get(sid);
  if (!s) return;
  if (s.job && s.job.proc) {
    s.job.cancelled = true;
    try { s.job.proc.kill('SIGTERM'); } catch (_) {}
    s.job.proc = null;
  }
  sessions.delete(sid);
  try { fs.rmSync(s.dir, { recursive: true, force: true }); } catch (_) {}
}

// Nettoyage périodique des sessions inactives (> SESSION_TTL_MIN minutes)
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    // Purge les nonces UDID expirés
    for (const [n, exp] of s.udidNonces) {
      if (exp < now) s.udidNonces.delete(n);
    }
    const isRunning = s.job.state === 'running' || s.job.state === 'need2fa';
    const maxIdle = isRunning ? Math.max(SESSION_TTL_MS, 20 * 60 * 1000) : SESSION_TTL_MS;
    if (now - s.lastActivity > maxIdle) {
      destroySession(sid);
    }
  }
}, 5 * 60 * 1000).unref();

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
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  let c = `esign_sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
  if (isHttpsRequest(req)) c += '; Secure';
  return c;
}

function getOrCreateSession(req, res, touch = true) {
  const ck = parseCookies(req);
  const existingSid = ck.esign_sid || '';
  if (SID_RE.test(existingSid) && sessions.has(existingSid)) {
    const s = sessions.get(existingSid);
    if (touch || s.job.state === 'running' || s.job.state === 'need2fa') {
      s.lastActivity = Date.now();
    }
    return s;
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
    return `http://${host}`;
  }
  if (process.env.PUBLIC_URL) {
    return process.env.PUBLIC_URL.replace(/\/+$/, '');
  }
  if (host) {
    const proto = isHttpsRequest(req) ? 'https' : 'http';
    return `${proto}://${host}`;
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

function accountKnown(session, appleId) {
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

function wipeAppleSession(session) {
  try { fs.rmSync(path.join(session.dataDir, 'PlumeImpactor'), { recursive: true, force: true }); } catch (_) {}
  fs.mkdirSync(session.dataDir, { recursive: true, mode: 0o700 });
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

function buildZip(outDir, userPw) {
  const pw = path.join(outDir, 'p12-password.txt');
  const certIn = path.join(outDir, 'cert.p12');
  const pem = path.join(outDir, '.tmp-cert.pem');
  const nopass = path.join(outDir, 'cert-nopass.p12');
  const finalP12 = path.join(outDir, 'cert-final.p12');
  const profile = path.join(outDir, 'profile.mobileprovision');

  try {
    // OpenSSL 3.x (Debian Trixie) exige -legacy pour lire les .p12 chiffrés en RC2/3DES
    runOpensslWithLegacyFallback(
      ['pkcs12', '-legacy', '-in', certIn, '-passin', 'file:' + pw, '-nodes', '-out', pem],
      ['pkcs12', '-in', certIn, '-passin', 'file:' + pw, '-nodes', '-out', pem]
    );
    fs.chmodSync(pem, 0o600);

    // Export compatible iOS / ESign (PBE-SHA1-3DES + SHA1 MAC)
    runOpensslWithLegacyFallback(
      ['pkcs12', '-export', '-in', pem, '-out', nopass, '-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'pass:'],
      ['pkcs12', '-export', '-legacy', '-in', pem, '-out', nopass, '-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'pass:']
    );

    if (userPw) {
      const uf = path.join(outDir, '.tmp-userpw');
      fs.writeFileSync(uf, userPw, { mode: 0o600 });
      try {
        runOpensslWithLegacyFallback(
          ['pkcs12', '-export', '-in', pem, '-out', finalP12, '-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'file:' + uf],
          ['pkcs12', '-export', '-legacy', '-in', pem, '-out', finalP12, '-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'file:' + uf]
        );
      } finally {
        rmFile(uf);
      }
    } else {
      fs.copyFileSync(nopass, finalP12);
    }
  } finally {
    rmFile(pem);
  }

  const stage = fs.mkdtempSync(path.join(outDir, 'zip-'));
  try {
    fs.copyFileSync(finalP12, path.join(stage, 'cert.p12'));
    fs.copyFileSync(profile, path.join(stage, 'profile.mobileprovision'));
    const zip = path.join(outDir, 'esign-certificat.zip');
    rmFile(zip);
    execFileSync('zip', ['-q', '-j', zip, path.join(stage, 'cert.p12'), path.join(stage, 'profile.mobileprovision')], { timeout: 15000 });
  } finally {
    try { fs.rmSync(stage, { recursive: true, force: true }); } catch (_) {}
  }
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
  return `La génération a échoué (code ${code}). Ouvre le journal en direct ci-dessous pour le détail.`;
}

function startJob(session, { appleId, password, udid, bundleId, force, revoke, p12Password }) {
  if (session.job.proc) {
    session.job.cancelled = true;
    try { session.job.proc.kill('SIGTERM'); } catch (_) {}
    session.job.proc = null;
  }
  rmFile(session.tfaFile);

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
    meta: { udid, bundleId, p12Password: p12Password || '' },
  };
  session.job = J;
  session.lastActivity = Date.now();

  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: 'C.UTF-8',
    RUST_LOG: 'info',
    DATA_DIR: session.dataDir,
    OUT_DIR: session.outDir,
    TFA_FILE: session.tfaFile,
    APPLE_ID: appleId,
    APPLE_PASSWORD: password,
    UDID: udid,
    BUNDLE_ID: bundleId,
    ANISETTE_SERVERS: anisetteMgr.getOrderedServers().join(','),
    ANISETTE_CACHE_DIR: anisetteMgr.cacheDir,
  };
  if (revoke) env.ALLOW_REVOKE = '1';

  const p = spawn('bash', [RUN], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  J.proc = p;
  let secret = password;

  const onData = (buf) => {
    for (let line of buf.toString('utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      line = scrub(line, secret);
      J.log.push(line);
      if (J.log.length > 200) J.log.shift();
      if (/Waiting for 2FA code/i.test(line)) J.state = 'need2fa';
      if (/Successfully logged in|Session déjà enregistrée|Génération du certificat/i.test(line)) J.state = 'running';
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
        J.state = 'done';
      } catch (e) {
        J.state = 'error';
        J.error = 'Préparation du ZIP échouée : ' + e.message;
      }
    } else {
      J.state = 'error';
      J.error = friendlyError(J.log, code);
    }
    session.lastActivity = Date.now();
  });

  p.on('error', (err) => {
    J.proc = null;
    secret = '';
    J.state = 'error';
    J.error = 'Impossible de lancer le générateur : ' + err.message;
  });
}

// ---- Mobileconfig UDID iOS (isolé par session + nonce) ----
function xmlEsc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function mobileconfig(callbackUrl) {
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
    '<plist version="1.0"><dict>\n' +
    '<key>PayloadContent</key><dict><key>URL</key><string>' + xmlEsc(callbackUrl) + '</string>' +
    '<key>DeviceAttributes</key><array><string>UDID</string><string>PRODUCT</string><string>VERSION</string></array></dict>\n' +
    '<key>PayloadOrganization</key><string>ESign</string>\n' +
    '<key>PayloadDisplayName</key><string>Détecter mon UDID (ESign)</string>\n' +
    '<key>PayloadDescription</key><string>Envoie uniquement l’UDID de cet iPhone vers ta session privée ESign. Aucun profil n’est conservé.</string>\n' +
    '<key>PayloadVersion</key><integer>1</integer>\n' +
    '<key>PayloadUUID</key><string>' + crypto.randomUUID().toUpperCase() + '</string>\n' +
    '<key>PayloadIdentifier</key><string>app.esign.udid.' + crypto.randomBytes(4).toString('hex') + '</string>\n' +
    '<key>PayloadType</key><string>Profile Service</string>\n' +
    '</dict></plist>\n';
}

function plistField(txt, key) {
  const m = txt.match(new RegExp('<key>' + key + '</key>\\s*<string>([^<]*)</string>'));
  return m ? m[1].trim() : null;
}

function parseDeviceReply(buf) {
  let txt = buf.toString('latin1');
  if (!/<key>UDID<\/key>/.test(txt)) {
    try {
      const out = execFileSync('openssl', ['smime', '-verify', '-noverify', '-inform', 'der'], {
        input: buf,
        stdio: ['pipe', 'pipe', 'ignore'],
        timeout: 10000,
      });
      txt = out.toString('latin1');
    } catch (e) {
      if (e.stdout && e.stdout.length) txt = e.stdout.toString('latin1');
    }
  }
  const udid = plistField(txt, 'UDID');
  if (!udid || !/^[0-9A-Fa-f-]{20,50}$/.test(udid)) return null;
  const clean = (v) => (v && /^[\w .,()-]{1,60}$/.test(v)) ? v : null;
  return {
    udid,
    product: clean(plistField(txt, 'PRODUCT')),
    version: clean(plistField(txt, 'VERSION')),
  };
}

const DONE_HTML = `<!doctype html>
<html lang="fr" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>UDID détecté — ESign</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#141414;color:#fff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  .card{width:100%;max-width:380px;background:#111;border:1px solid #2a2a2a;border-radius:14px;padding:32px 24px;text-align:center}
  .badge{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(81,218,76,.12);border:1px solid rgba(81,218,76,.35);color:#51da4c;font-size:13px;font-weight:500;margin-bottom:18px}
  .dot{width:8px;height:8px;border-radius:50%;background:#51da4c}
  h1{margin:0 0 10px;font-size:22px;font-weight:600;letter-spacing:-.02em}
  p{margin:0 0 24px;color:#999;font-size:14px;line-height:1.55}
  a{display:inline-flex;align-items:center;justify-content:center;width:100%;height:44px;border-radius:10px;background:#fff;color:#000;text-decoration:none;font-weight:600;font-size:14px}
</style>
</head>
<body>
  <div class="card">
    <div class="badge"><span class="dot"></span>UDID reçu</div>
    <h1>Ton iPhone est identifié</h1>
    <p>L’UDID a été associé uniquement à ta session privée. Retourne sur Safari : le champ est déjà rempli.</p>
    <a href="/">Retourner sur ESign</a>
  </div>
</body>
</html>`;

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
        const s = fs.statfsSync(SESSIONS_ROOT);
        disk = {
          freeGo: +(s.bavail * s.bsize / 1e9).toFixed(2),
          totalGo: +(s.blocks * s.bsize / 1e9).toFixed(2),
        };
      } catch (_) {}
      return json(res, 200, Object.assign({
        ok: true,
        uptimeSec: Math.round(process.uptime()),
        pid: process.pid,
        activeSessions: sessions.size,
        activeJobs: activeJobsCount(),
        maxConcurrentJobs: MAX_CONCURRENT_JOBS,
        disk,
        anisette: anisetteMgr.getHealth(),
      }, acmeMgr.getHealth()));
    }

    // 2. Callback UDID iOS (sans cookie — authentifié par sid + nonce à usage unique)
    if (method === 'POST' && url.pathname === '/udid/callback') {
      const sid = url.searchParams.get('sid') || '';
      const n = url.searchParams.get('n') || '';
      const session = SID_RE.test(sid) ? sessions.get(sid) : null;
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
        at: Date.now(),
      };
      session.lastActivity = Date.now();
      return send(res, 301, 'text/plain', '', { Location: publicBase(req) + '/udid/done' });
    }

    if (method === 'GET' && url.pathname === '/udid/done') {
      return send(res, 200, 'text/html; charset=utf-8', DONE_HTML);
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

    // 4. Page principale (initialise la session privée via cookie HttpOnly)
    if (method === 'GET' && url.pathname === '/') {
      getOrCreateSession(req, res, true);
      return send(res, 200, 'text/html; charset=utf-8', loadIndex());
    }

    // 5. Profil mobileconfig UDID (lié à la session courante)
    if (method === 'GET' && url.pathname === '/udid/profile.mobileconfig') {
      const session = getOrCreateSession(req, res, true);
      const n = crypto.randomBytes(18).toString('base64url');
      session.udidNonces.set(n, Date.now() + 15 * 60 * 1000);
      const cb = `${publicBase(req)}/udid/callback?sid=${encodeURIComponent(session.sid)}&n=${encodeURIComponent(n)}`;
      const result = acmeMgr.signMobileconfig(mobileconfig(cb));
      return send(res, 200, 'application/x-apple-aspen-config', result.body, {
        'Content-Disposition': 'attachment; filename="esign-udid.mobileconfig"',
        'X-Mobileconfig-Signed': result.signed ? 'true' : 'false',
      });
    }

    // 6. Statut de la session courante (ne touche pas lastActivity si idle pour permettre l'expiration)
    if (method === 'GET' && url.pathname === '/api/status') {
      const session = getOrCreateSession(req, res, false);
      const J = session.job;
      const zipExists = J.state === 'done' && fs.existsSync(path.join(session.outDir, 'esign-certificat.zip'));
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
        udidInfo: session.udid.udid ? [session.udid.product, session.udid.version].filter(Boolean).join(' · ') : null,
        activeJobs: activeJobsCount(),
        maxJobs: MAX_CONCURRENT_JOBS,
        ttlMinutes: SESSION_TTL_MIN,
      });
    }

    // 7. Réinitialiser l'UDID détecté de cette session
    if (method === 'POST' && url.pathname === '/api/udid/reset') {
      const session = getOrCreateSession(req, res, true);
      session.udid = { udid: null, product: null, version: null, at: null };
      return json(res, 200, { ok: true });
    }

    // 8. Lancer une génération de certificat
    if (method === 'POST' && url.pathname === '/api/start') {
      const session = getOrCreateSession(req, res, true);
      if (activeJobsCount(session.sid) >= MAX_CONCURRENT_JOBS) {
        return json(res, 429, {
          error: `Serveur temporairement saturé (${MAX_CONCURRENT_JOBS} générations simultanées max). Réessaie dans 30 secondes.`,
        });
      }
      const b = parseJson(await readBody(req));
      const appleId = String(b.appleId || '').trim();
      const password = String(b.password || '');
      const udid = String(b.udid || '').trim();
      const bundleId = String(b.bundleId || '').trim() || `com.esign.${crypto.randomBytes(3).toString('hex')}`;
      const p12Password = String(b.p12Password || '');

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(appleId)) {
        return json(res, 400, { error: 'Adresse Apple ID invalide.' });
      }
      if (!password) {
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
        force: !!b.force,
        revoke: !!b.revoke,
        p12Password,
      });
      return json(res, 200, { ok: true, bundleId });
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
      if (session.job.state !== 'done' || !fs.existsSync(zip)) {
        return send(res, 404, 'text/plain; charset=utf-8', 'Aucun certificat disponible pour cette session.');
      }
      return send(res, 200, 'application/zip', fs.readFileSync(zip), {
        'Content-Disposition': 'attachment; filename="esign-certificat.zip"',
      });
    }

    // 12. Effacer complètement la session courante (compte Apple + fichiers + cookie)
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

server.listen(PORT, HOST, () => {
  console.log(`ESign multi-user server listening on http://${HOST}:${PORT} (max ${MAX_CONCURRENT_JOBS} concurrent jobs, TTL ${SESSION_TTL_MIN}m)`);
  anisetteMgr.startBackground();
  acmeMgr.startBackground();
});
