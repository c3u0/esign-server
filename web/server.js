// Outil perso ESign — Nacer uniquement. Aucune dépendance (Node >= 18).
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');           // racine du projet (contient run.sh, bin/, data/, out/)
const RUN = path.join(ROOT, 'run.sh');
const BIN = path.join(ROOT, 'bin', 'plumesign');
const DATA = path.join(ROOT, 'data');
const OUT = path.join(ROOT, 'out');
const TFA = path.join(ROOT, '2fa.txt');
const TOKEN_FILE = path.join(__dirname, 'token.txt');
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';

let TOKEN;
if (fs.existsSync(TOKEN_FILE)) TOKEN = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
if (!TOKEN) { TOKEN = crypto.randomBytes(24).toString('base64url'); fs.writeFileSync(TOKEN_FILE, TOKEN + '\n', { mode: 0o600 }); }
let COOKIE_VAL = crypto.createHash('sha256').update('esign:' + TOKEN).digest('hex');

function safeEq(a, b) { const A = Buffer.from(String(a)), B = Buffer.from(String(b)); return A.length === B.length && crypto.timingSafeEqual(A, B); }
function cookies(req) { const o = {}; (req.headers.cookie || '').split(';').forEach(c => { const i = c.indexOf('='); if (i > 0) o[c.slice(0, i).trim()] = c.slice(i + 1).trim(); }); return o; }
function authed(req) { return safeEq(cookies(req).esk || '', COOKIE_VAL); }
const setAuth = () => 'esk=' + COOKIE_VAL + '; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=2592000';

// ---- état du job (en mémoire uniquement) ----
let job = { state: 'idle', log: [], expires: null, error: null, appleId: null, proc: null };
function scrub(s, secret) { if (secret && secret.length >= 3) s = s.split(secret).join('***'); return s; }
function rmTfa() { try { fs.unlinkSync(TFA); } catch (_) {} }

function accountKnown(appleId) {
  try {
    const out = execFileSync(BIN, ['account', 'list'], { env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: DATA, RUST_LOG: 'info' }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000 });
    return out.toLowerCase().includes(appleId.toLowerCase());
  } catch (e) { return false; }
}
function wipeSession() { try { fs.rmSync(path.join(DATA, 'PlumeImpactor'), { recursive: true, force: true }); } catch (_) {} fs.mkdirSync(DATA, { recursive: true, mode: 0o700 }); } // ne supprime que la session Apple, pas state.json/historique

function startJob({ appleId, password, udid, bundleId, force, revoke, p12Password }) {
  if (job.proc) { try { job.proc.kill('SIGTERM'); } catch (_) {} job.proc = null; }
  rmTfa();
  // Changement de compte (ou reconnexion forcée) : on nettoie la session précédente
  if (force || !accountKnown(appleId)) wipeSession();
  job = { state: 'running', log: [], expires: null, error: null, appleId, proc: null, meta: { appleId, udid, bundleId, p12Password: p12Password || '' }, histId: null };
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, LANG: 'C.UTF-8',
    APPLE_ID: appleId, APPLE_PASSWORD: password, UDID: udid, BUNDLE_ID: bundleId, RUST_LOG: 'info' };
  if (revoke) env.ALLOW_REVOKE = '1';
  const p = spawn('bash', [RUN], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const J = job; J.proc = p;
  let secret = password;
  const onData = (buf) => {
    for (let line of buf.toString('utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      line = scrub(line, secret);
      J.log.push(line); if (J.log.length > 200) J.log.shift();
      if (/Waiting for 2FA code/i.test(line)) J.state = 'need2fa';
      if (/Successfully logged in|Session déjà enregistrée/i.test(line)) J.state = 'running';
      const m = line.match(/Profile expires:\s*(\S+)/); if (m) J.expires = m[1];
    }
  };
  p.stdout.on('data', onData); p.stderr.on('data', onData);
  password = null; // la copie 'secret' ne sert qu'à masquer le mot de passe dans le journal ; elle est effacée à la fin du process
  p.on('close', (code) => {
    secret = null;
    if (job !== J) return; // ancien process : une nouvelle création a déjà commencé
    job.proc = null; rmTfa();
    if (J.cancelled) { J.state = 'error'; J.error = 'Création annulée.'; return; }
    if (code === 0) {
      try {
        buildZip(J.meta && J.meta.p12Password);
        try { const e = recordHistory(Object.assign({}, J.meta, { expires: J.expires, hasP12Password: !!(J.meta && J.meta.p12Password) })); J.histId = e.id; rememberAccount(J.meta && J.meta.appleId); } catch (e2) { console.error('historique', e2.message); }
        J.state = 'done';
      }
      catch (e) { J.state = 'error'; J.error = 'Préparation du zip échouée : ' + e.message; }
    } else {
      J.state = 'error';
      const last = J.log.slice(-6).join('\n');
      const fb = /locked|verrouill/i.test(last) ? 'Apple a verrouillé le compte : débloque-le sur iforgot.apple.com puis réessaie plus tard.' : 'La création a échoué (code ' + code + '). Réessaie ; si ça recommence, regarde « Journal en direct » dans Plus d\'outils.';
      J.error = friendlyError(J.log, fb);
    }
  });
}

function buildZip(userPw) {
  const pw = path.join(OUT, 'p12-password.txt');
  const pem = path.join(OUT, '.tmp-cert.pem');
  try {
    execFileSync('openssl', ['pkcs12', '-in', path.join(OUT, 'cert.p12'), '-passin', 'file:' + pw, '-nodes', '-out', pem], { stdio: 'ignore' });
    fs.chmodSync(pem, 0o600);
    execFileSync('openssl', ['pkcs12', '-export', '-in', pem, '-out', path.join(OUT, 'cert-nopass.p12'), '-name', 'iPhone Developer',
      '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'pass:'], { stdio: 'ignore' });
    if (userPw) {
      const uf = path.join(OUT, '.tmp-userpw'); fs.writeFileSync(uf, userPw, { mode: 0o600 });
      try { execFileSync('openssl', ['pkcs12', '-export', '-in', pem, '-out', path.join(OUT, 'cert-final.p12'), '-name', 'iPhone Developer',
        '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'file:' + uf], { stdio: 'ignore' }); }
      finally { fs.rmSync(uf, { force: true }); }
    } else fs.copyFileSync(path.join(OUT, 'cert-nopass.p12'), path.join(OUT, 'cert-final.p12'));
  } finally { try { fs.unlinkSync(pem); } catch (_) {} }
  const stage = fs.mkdtempSync(path.join(OUT, 'zip-'));
  fs.copyFileSync(path.join(OUT, 'cert-final.p12'), path.join(stage, 'cert.p12'));
  fs.copyFileSync(path.join(OUT, 'profile.mobileprovision'), path.join(stage, 'profile.mobileprovision'));
  const zip = path.join(OUT, 'esign-certificat.zip');
  try { fs.unlinkSync(zip); } catch (_) {}
  execFileSync('zip', ['-q', '-j', zip, path.join(stage, 'cert.p12'), path.join(stage, 'profile.mobileprovision')]);
  fs.rmSync(stage, { recursive: true, force: true });
}

function parisDate(iso) {
  if (!iso) return null;
  try { return new Date(iso).toLocaleString('fr-FR', { timeZone: 'Europe/Paris', dateStyle: 'full', timeStyle: 'short' }) + ' (heure de Paris)'; } catch (_) { return iso; }
}

// ---- Fonctions ajoutées : état local, historique, appareils, QR, outils, Telegram, sessions ----
const STATE_FILE = path.join(DATA, 'state.json');
const HIST_DIR = path.join(DATA, 'history');
const qrcode = require('./vendor/qrcode.js');

function defaultState() {
  return { devices: [], favorites: [], history: [], last: null,
    settings: { idleMinutes: 30, telegram: { botToken: '', chatId: '', enabled: false }, tgSent: {} } };
}
let ST = defaultState();
function loadState() {
  try { const j = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); ST = Object.assign(defaultState(), j); ST.settings = Object.assign(defaultState().settings, j.settings || {}); ST.settings.telegram = Object.assign(defaultState().settings.telegram, (j.settings || {}).telegram || {}); ST.settings.tgSent = ST.settings.tgSent || {}; } catch (_) {}
}
function saveState() {
  fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
  const tmp = STATE_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(ST, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, STATE_FILE); fs.chmodSync(STATE_FILE, 0o600);
}
loadState();

// ---- sessions (déconnexion après inactivité) ----
const sessions = new Map(); // sid -> dernière activité
function newSession() { const sid = crypto.randomBytes(24).toString('base64url'); sessions.set(sid, Date.now()); return sid; }
function idleMs() { return Math.max(1, Number(ST.settings.idleMinutes) || 30) * 60 * 1000; }
function sessionCookie(sid) { return 'esid=' + sid + '; HttpOnly; Secure; SameSite=None; Path=/'; }
const clearCookies = ['esk=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0', 'esid=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0'];
const PUBLIC_ACCESS = process.env.PUBLIC_ACCESS !== '0'; // accès public ouvert (pas de code d'accès)
function sessionState(req) {
  if (PUBLIC_ACCESS) return { ok: true, sid: null, legacy: false };
  if (!authed(req)) return { ok: false };
  const sid = cookies(req).esid;
  if (!sid) return { ok: true, sid: null, legacy: true }; // ancien cookie sans session : on en crée une
  if (!sessions.has(sid)) return { ok: false, expired: true };
  if (Date.now() - sessions.get(sid) > idleMs()) { sessions.delete(sid); return { ok: false, expired: true }; }
  return { ok: true, sid };
}

// ---- liens signés (QR) ----
const dlLinks = new Map(); // id -> { exp, histId, fmt, used }
function signLink(id, exp) { return crypto.createHmac('sha256', TOKEN).update(id + '.' + exp).digest('base64url'); }
function makeDlLink(histId, fmt) {
  const id = crypto.randomBytes(12).toString('base64url'); const exp = Date.now() + 15 * 60 * 1000;
  dlLinks.set(id, { exp, histId, fmt, used: false });
  for (const [k, v] of dlLinks) if (v.exp < Date.now()) dlLinks.delete(k);
  return '/dl/' + id + '/' + exp + '/' + signLink(id, exp);
}
function qrSvg(text) { const q = qrcode(0, 'M'); q.addData(text); q.make(); return q.createSvgTag({ cellSize: 6, margin: 4, scalable: true }); }

// ---- générateur de Bundle ID aléatoire ----
function rndInt(n) { return crypto.randomInt(n); }
function randLetters(n) { const L = 'abcdefghijklmnopqrstuvwxyz'; let s = L[rndInt(26)]; for (let i = 1; i < n; i++) s += L[rndInt(26)]; return s; }
const WORDS = ['nova', 'pixel', 'orbit', 'lumen', 'spark', 'cloud', 'river', 'stone', 'falcon', 'ember', 'quartz', 'maple', 'comet', 'harbor', 'lotus', 'raven', 'cedar', 'delta', 'frost', 'glow', 'kite', 'lunar', 'mango', 'north', 'opal', 'pearl', 'reef', 'solar', 'tide', 'unity', 'vivid', 'wave', 'zen', 'amber', 'bloom', 'coral', 'drift', 'echo'];
function randomBundleId() {
  let b;
  do { b = 'com.' + randLetters(5 + rndInt(4)) + '.' + WORDS[rndInt(WORDS.length)] + (rndInt(3) === 0 ? String(rndInt(100)) : ''); } while (/cherradnacer/.test(b));
  return b;
}

// ---- lecture profil / p12 ----
function tmpWrite(buf, ext) { const d = fs.mkdtempSync(path.join(OUT, 'up-')); const f = path.join(d, 'f' + ext); fs.writeFileSync(f, buf, { mode: 0o600 }); return { d, f }; }
function provisionPlist(buf) {
  let out = null;
  for (const args of [['smime', '-verify', '-noverify', '-inform', 'der'], ['cms', '-verify', '-noverify', '-inform', 'der']]) {
    try { out = execFileSync('openssl', args, { input: buf, stdio: ['pipe', 'pipe', 'ignore'], timeout: 10000 }); break; }
    catch (e) { if (e.stdout && /<plist/.test(e.stdout.toString())) { out = e.stdout; break; } }
  }
  if (!out && /<plist/.test(buf.toString('latin1'))) out = buf;
  if (!out) throw new Error('Fichier .mobileprovision illisible.');
  return out;
}
function arrStrings(xml, key) {
  const m = xml.match(new RegExp('<key>' + key + '</key>\\s*<array>([\\s\\S]*?)</array>'));
  return m ? [...m[1].matchAll(/<string>([^<]*)<\/string>/g)].map(x => x[1]) : [];
}
function readProvision(buf) {
  const { d, f } = tmpWrite(provisionPlist(buf), '.plist');
  try {
    const j = JSON.parse(execFileSync('python3', ['-c', 'import plistlib,json,sys,datetime;d=plistlib.load(open(sys.argv[1],"rb"));print(json.dumps(d,default=lambda o:o.isoformat()+"Z" if isinstance(o,datetime.datetime) else (o.hex() if isinstance(o,(bytes,bytearray)) else str(o))))', f], { encoding: 'utf8' }));
    const ent = j.Entitlements || {};
    const appId = ent['application-identifier'] || null;
    return { name: j.Name || null, team: (j.TeamIdentifier || [])[0] || null, teamName: j.TeamName || null, appId,
      bundleId: appId ? appId.split('.').slice(1).join('.') : null, devices: j.ProvisionedDevices || [],
      entitlements: ent, created: j.CreationDate || null, expires: j.ExpirationDate || null, expiresParis: parisDate(j.ExpirationDate),
      platforms: j.Platform || [] };
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
}
function p12Extract(buf, pw) {
  const { d, f } = tmpWrite(buf, '.p12');
  const pf = path.join(d, 'pw'); fs.writeFileSync(pf, String(pw || ''), { mode: 0o600 });
  try {
    for (const legacy of [['-legacy'], []]) {
      try {
        const pem = execFileSync('openssl', ['pkcs12', ...legacy, '-in', f, '-passin', pw ? 'file:' + pf : 'pass:', '-nodes'], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).toString();
        const hasKey = /PRIVATE KEY/.test(pem);
        const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
        if (!certs.length) continue;
        return { pem, certs, hasKey, dir: d };
      } catch (_) {}
    }
    fs.rmSync(d, { recursive: true, force: true });
    return null;
  } catch (e) { fs.rmSync(d, { recursive: true, force: true }); throw e; }
}
async function ocspCheck(certPem, issuerPem) {
  // Renvoie { status, detail }. Le répondeur OCSP d'Apple n'est joignable qu'en HTTP depuis certains réseaux.
  const dir = fs.mkdtempSync(path.join(OUT, 'oc-'));
  try {
    fs.writeFileSync(path.join(dir, 'c.pem'), certPem); fs.writeFileSync(path.join(dir, 'i.pem'), issuerPem);
    const info = execFileSync('openssl', ['x509', '-in', path.join(dir, 'c.pem'), '-noout', '-ocsp_uri'], { encoding: 'utf8' }).trim();
    if (!info) return { status: 'unknown', detail: "Pas d'adresse OCSP dans le certificat." };
    let url = info;
    try { const u = new URL(info); if (u.protocol === 'http:') url = 'https://' + u.host + u.pathname; } catch (_) {}
    execFileSync('openssl', ['ocsp', '-issuer', path.join(dir, 'i.pem'), '-cert', path.join(dir, 'c.pem'), '-reqout', path.join(dir, 'req.der')], { stdio: 'ignore' });
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/ocsp-request' }, body: fs.readFileSync(path.join(dir, 'req.der')), signal: AbortSignal.timeout(12000) });
    if (!r.ok) return { status: 'unknown', detail: 'Répondeur OCSP injoignable depuis ce serveur (HTTP ' + r.status + ').' };
    fs.writeFileSync(path.join(dir, 'resp.der'), Buffer.from(await r.arrayBuffer()));
    const txt = execFileSync('openssl', ['ocsp', '-respin', path.join(dir, 'resp.der'), '-resp_text', '-noverify'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const m = txt.match(/Cert Status:\s*(\w+)/i);
    if (!m) return { status: 'unknown', detail: 'Réponse OCSP non interprétable.' };
    const s = m[1].toLowerCase();
    return { status: s === 'good' ? 'good' : s === 'revoked' ? 'revoked' : 'unknown', detail: 'OCSP : ' + m[1] };
  } catch (e) { return { status: 'unknown', detail: 'Vérification OCSP impossible : ' + (e.name === 'TimeoutError' ? 'délai dépassé' : 'réseau ou réponse invalide') + '.' }; }
  finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
async function wwdrG3() {
  const f = path.join(DATA, 'AppleWWDRCAG3.pem');
  try { if (fs.existsSync(f)) return fs.readFileSync(f, 'utf8'); } catch (_) {}
  try {
    const r = await fetch('https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer', { signal: AbortSignal.timeout(10000) });
    if (!r.ok) return null;
    const der = path.join(OUT, '.wwdr.der'); fs.writeFileSync(der, Buffer.from(await r.arrayBuffer()));
    const pem = execFileSync('openssl', ['x509', '-inform', 'der', '-in', der], { encoding: 'utf8' }); fs.rmSync(der, { force: true });
    fs.writeFileSync(f, pem, { mode: 0o644 }); return pem;
  } catch (_) { return null; }
}
async function inspectP12(buf, pw) {
  const x = p12Extract(buf, pw);
  if (!x) return { ok: false, error: 'Impossible d\'ouvrir le .p12 : mot de passe incorrect ou fichier invalide.' };
  try {
    const leaf = x.certs[0];
    const info = execFileSync('openssl', ['x509', '-noout', '-subject', '-issuer', '-startdate', '-enddate', '-serial'], { input: leaf, encoding: 'utf8' });
    const g = (k) => { const m = info.match(new RegExp('^' + k + '=(.*)$', 'm')); return m ? m[1].trim() : null; };
    const end = g('notAfter'); const endMs = end ? Date.parse(end + ' UTC') || Date.parse(end) : null;
    let ocsp = { status: 'unknown', detail: 'Émetteur absent du fichier, OCSP impossible.' };
    let issuerPem = x.certs[1];
    if (!issuerPem && /WWDR.*G3|OU=G3/.test(g('issuer') || '')) issuerPem = await wwdrG3();
    if (issuerPem) ocsp = await ocspCheck(leaf, issuerPem);
    return { ok: true, subject: g('subject'), issuer: g('issuer'), notBefore: g('notBefore'), notAfter: end,
      notAfterParis: endMs ? parisDate(new Date(endMs).toISOString()) : null, expired: endMs ? endMs < Date.now() : null,
      hasPrivateKey: x.hasKey, serial: g('serial'), ocsp };
  } finally { fs.rmSync(x.dir, { recursive: true, force: true }); }
}

// ---- traduction des erreurs Apple ----
const ERR_RULES = [
  [/9401|already (in use|exists)|not available|is unavailable/i, "Bundle ID refusé par Apple (9401) : cet identifiant est déjà pris par une autre app. Utilise le 🎲 pour en générer un aléatoire."],
  [/maximum.*(app ?id|appid)|app ?id.*(limit|maximum)|10 app/i, "Limite d'App IDs atteinte (10 par semaine avec un compte gratuit). Attends quelques jours ou supprime d'anciens App IDs."],
  [/maximum.*(device)|device.*(limit|maximum)/i, "Limite d'appareils atteinte pour ce compte."],
  [/maximum.*(certificate)|certificate.*(limit|maximum)|too many cert/i, "Limite de certificats atteinte. Coche « Autoriser la révocation d'un ancien certificat » et réessaie."],
  [/-21669|incorrect.*(verification|code)|invalid.*(code|verification)|wrong.*code/i, "Code 2FA invalide ou expiré. Redemande un code et réessaie."],
  [/-20101|-22406|incorrect.*(password|apple id)|invalid.*(password|credential)|authentication failed/i, "Apple ID ou mot de passe incorrect."],
  [/locked|disabled|-20209|not active/i, "Compte Apple verrouillé ou désactivé. Débloque-le sur iforgot.apple.com."],
  [/udid|device.*(invalid|not)/i, "Problème avec l'appareil / l'UDID : vérifie l'UDID saisi."],
  [/timed? ?out|timeout/i, "Délai dépassé : Apple n'a pas répondu à temps."],
  [/network|connect|dns/i, "Problème de connexion aux serveurs Apple."],
];
function translateLog(lines) {
  return lines.map(l => { let fr = null; if (/error|erreur|fail|invalid|refus|denied|locked|limit|9401/i.test(l)) { for (const [re, msg] of ERR_RULES) if (re.test(l)) { fr = msg; break; } } return { t: l, fr }; });
}
function friendlyError(lines, fallback) {
  const txt = lines.join('\n');
  for (const [re, msg] of ERR_RULES) if (re.test(txt)) return msg;
  return fallback;
}

// ---- Telegram ----
async function tgSend(text) {
  const tg = ST.settings.telegram;
  if (!tg.botToken || !tg.chatId) return { ok: false, error: 'Telegram non configuré.' };
  try {
    const r = await fetch('https://api.telegram.org/bot' + tg.botToken + '/sendMessage', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: tg.chatId, text }), signal: AbortSignal.timeout(15000) });
    const j = await r.json().catch(() => ({}));
    return j.ok ? { ok: true } : { ok: false, error: 'Telegram a refusé : ' + (j.description || r.status) };
  } catch (e) { return { ok: false, error: "Envoi Telegram impossible (réseau)." }; }
}
async function tgTick() {
  const tg = ST.settings.telegram;
  if (!tg.enabled || !tg.botToken || !tg.chatId) return; // rien configuré = rien envoyé
  const now = Date.now(); let changed = false;
  for (const h of ST.history) {
    if (!h.expires) continue;
    const exp = Date.parse(h.expires); const left = exp - now;
    if (left > 0 && left <= 24 * 3600 * 1000 && !ST.settings.tgSent[h.id]) {
      const r = await tgSend('⏳ Ton profil ESign (' + h.bundleId + ') expire le ' + parisDate(h.expires) + '. Pense à le renouveler.');
      if (r.ok) { ST.settings.tgSent[h.id] = now; changed = true; }
    }
  }
  if (changed) saveState();
}
setInterval(() => { tgTick().catch(() => {}); }, 10 * 60 * 1000).unref();
setTimeout(() => { tgTick().catch(() => {}); }, 20 * 1000).unref();

// ---- historique ----
function histEntry(id) { return ST.history.find(h => h.id === id); }
function histFile(h, fmt) { return path.join(HIST_DIR, h.id, fmt === 'alt' ? 'sideloadly-altstore.zip' : 'esign.zip'); }
function limitsInfo() {
  const since = Date.now() - 7 * 24 * 3600 * 1000;
  const recent = ST.history.filter(h => Date.parse(h.date) >= since);
  const appIds = new Set(recent.map(h => (h.appleId || '') + '|' + h.bundleId));
  return { windowDays: 7, appIdsUsed: appIds.size, appIdsMax: 10, generations: recent.length, appsMax: 3,
    note: "Estimation à partir de l'historique local de cet outil (les générations faites ailleurs ne sont pas comptées). Les 3 apps concernent les apps installées en même temps sur l'appareil." };
}
function recordHistory(meta) {
  const id = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) + '-' + crypto.randomBytes(3).toString('hex');
  const dir = path.join(HIST_DIR, id); fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.copyFileSync(path.join(OUT, 'esign-certificat.zip'), path.join(dir, 'esign.zip'));
  // zip Sideloadly / AltStore : mêmes fichiers + README
  const stage = fs.mkdtempSync(path.join(OUT, 'alt-'));
  fs.copyFileSync(path.join(OUT, 'cert-final.p12'), path.join(stage, 'cert.p12'));
  fs.copyFileSync(path.join(OUT, 'profile.mobileprovision'), path.join(stage, 'profile.mobileprovision'));
  fs.writeFileSync(path.join(stage, 'LISEZMOI.txt'),
    "Certificat de développement Apple (compte gratuit) - Bundle ID : " + meta.bundleId + "\n\n" +
    "Contenu : cert.p12" + (meta.hasP12Password ? " (protégé par le mot de passe que tu as choisi)" : " (sans mot de passe)") + " + profile.mobileprovision\n\n" +
    "ESign : importe les deux fichiers dans Réglages > Gestion des certificats.\n" +
    "Sideloadly / AltStore : ces outils signent normalement avec ton identifiant Apple directement et\n" +
    "n'ont pas d'import officiel d'un certificat .p12 + profil. AltStore/SideStore peuvent utiliser un\n" +
    "compte Apple ; un .p12 externe n'est pas pris en charge de façon standard. Ces fichiers servent\n" +
    "surtout aux outils qui acceptent un certificat (ESign, et certains outils de signature sur PC).\n\n" +
    "Le profil expire environ 7 jours après sa création (compte gratuit).\n");
  execFileSync('zip', ['-q', '-j', path.join(dir, 'sideloadly-altstore.zip'), path.join(stage, 'cert.p12'), path.join(stage, 'profile.mobileprovision'), path.join(stage, 'LISEZMOI.txt')]);
  fs.rmSync(stage, { recursive: true, force: true });
  const e = { id, date: new Date().toISOString(), appleId: meta.appleId, udid: meta.udid, bundleId: meta.bundleId, expires: meta.expires || null, hasP12Password: !!meta.hasP12Password };
  ST.history.unshift(e); ST.history = ST.history.slice(0, 50);
  ST.last = { appleId: meta.appleId, udid: meta.udid, bundleId: meta.bundleId };
  saveState();
  return e;
}


// ---- HTTP ----
function readBody(req) { return new Promise((res, rej) => { let b = ''; req.on('data', c => { b += c; if (b.length > 1e5) req.destroy(); }); req.on('end', () => res(b)); req.on('error', rej); }); }
function send(res, code, type, body, extra) { res.writeHead(code, Object.assign({ 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', 'Referrer-Policy': 'no-referrer' }, extra || {})); res.end(body); }
function parseJson(t) { try { return JSON.parse(t || '{}'); } catch (_) { const e = new Error('Requête invalide.'); e.status = 400; throw e; } }
function json(res, code, obj) { send(res, code, 'application/json; charset=utf-8', JSON.stringify(obj)); }

function loadLogin() { return fs.readFileSync(path.join(__dirname, 'login.html'), 'utf8'); }
function loadApp() { return fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8'); }


// ---- Capture automatique de l'UDID (profil de configuration iOS "Profile Service") ----
// Limite : le profil n'est pas signé -> iOS affiche « Non signé » (normal, installable quand même).
let detected = { udid: null, product: null, version: null, at: null };
const nonces = new Map(); // nonce -> expiration (usage unique, 15 min)
function newNonce() {
  const n = crypto.randomBytes(18).toString('base64url');
  nonces.set(n, Date.now() + 15 * 60 * 1000);
  for (const [k, v] of nonces) if (v < Date.now()) nonces.delete(k);
  return n;
}
function publicBase(req) {
  return (process.env.PUBLIC_URL || 'https://esign-proxy.sarhan85.workers.dev').replace(/\/+$/, '');
}
function xmlEsc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function mobileconfig(callbackUrl) {
  return '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n' +
    '<key>PayloadContent</key><dict><key>URL</key><string>' + xmlEsc(callbackUrl) + '</string>' +
    '<key>DeviceAttributes</key><array><string>UDID</string><string>PRODUCT</string><string>VERSION</string></array></dict>\n' +
    '<key>PayloadOrganization</key><string>Outil ESign perso</string>\n' +
    '<key>PayloadDisplayName</key><string>Récupérer mon UDID</string>\n' +
    '<key>PayloadDescription</key><string>Envoie l\'UDID de cet appareil à ton outil ESign perso. Rien d\'autre n\'est lu ni installé.</string>\n' +
    '<key>PayloadVersion</key><integer>1</integer>\n' +
    '<key>PayloadUUID</key><string>' + crypto.randomUUID().toUpperCase() + '</string>\n' +
    '<key>PayloadIdentifier</key><string>perso.esign.udid</string>\n' +
    '<key>PayloadType</key><string>Profile Service</string>\n</dict></plist>\n';
}
function readBodyBuf(req, max) {
  return new Promise((res, rej) => { const a = []; let n = 0;
    let over = false;
    req.on('data', c => { n += c.length; if (over) return; if (n > (max || 2e5)) { over = true; a.length = 0; const e = new Error('Fichier trop volumineux.'); e.status = 413; rej(e); return; } a.push(c); });
    req.on('end', () => { if (!over) res(Buffer.concat(a)); }); req.on('error', rej); });
}
function plistField(txt, key) {
  const m = txt.match(new RegExp('<key>' + key + '</key>\\s*<string>([^<]*)</string>'));
  return m ? m[1].trim() : null;
}
// Le corps est soit un plist en clair, soit un PKCS7 (DER) qui contient le plist : on tente openssl, puis une recherche directe.
function parseDeviceReply(buf) {
  let txt = buf.toString('latin1');
  if (!/<key>UDID<\/key>/.test(txt)) {
    try {
      const out = execFileSync('openssl', ['smime', '-verify', '-noverify', '-inform', 'der'], { input: buf, stdio: ['pipe', 'pipe', 'ignore'], timeout: 10000 });
      txt = out.toString('latin1');
    } catch (e) { if (e.stdout && e.stdout.length) txt = e.stdout.toString('latin1'); }
  }
  const udid = plistField(txt, 'UDID');
  if (!udid || !/^[0-9A-Fa-f-]{20,50}$/.test(udid)) return null;
  const clean = (v) => (v && /^[\w .,()-]{1,60}$/.test(v)) ? v : null;
  return { udid, product: clean(plistField(txt, 'PRODUCT')), version: clean(plistField(txt, 'VERSION')) };
}
const DONE_HTML = '<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UDID récupéré</title><style>body{font-family:-apple-system,system-ui,sans-serif;background:#f5f5f7;color:#1d1d1f;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;text-align:center}div{background:#fff;border-radius:22px;padding:36px 28px;max-width:360px;box-shadow:0 2px 20px rgba(0,0,0,.06)}h1{font-size:24px;font-weight:600;margin:0 0 8px}p{color:#6e6e73;margin:0 0 20px}a{display:inline-block;background:#0071e3;color:#fff;text-decoration:none;padding:12px 26px;border-radius:980px;font-weight:500}</style></head><body><div><h1>C’est bon ✓</h1><p>Ton appareil a envoyé son UDID. Reviens sur l’outil : le champ se remplit tout seul.</p><a href="/">Retourner à l’outil</a></div></body></html>';

const server = http.createServer(async (req, res) => {
  if (req.method === 'HEAD') req.method = 'GET'; // HEAD traité comme GET (curl -I, health checks)
  const url = new URL(req.url, 'http://x');
  try {
    // accès par ?k=TOKEN -> cookie puis redirection sans le jeton dans l'URL
    const k = url.searchParams.get('k');
    if (k !== null && PUBLIC_ACCESS) return send(res, 302, 'text/plain', '', { Location: url.pathname || '/' });
    if (k !== null) {
      if (safeEq(k, TOKEN)) return send(res, 302, 'text/plain', '', { 'Set-Cookie': [setAuth(), sessionCookie(newSession())], Location: '/' });
      return send(res, 401, 'text/html; charset=utf-8', loadLogin().replace('{{ERR}}', 'Code incorrect.'));
    }
    if (url.pathname === '/login' && req.method === 'POST') {
      const p = new URLSearchParams(await readBody(req));
      if (safeEq(p.get('code') || '', TOKEN)) return send(res, 302, 'text/plain', '', { 'Set-Cookie': [setAuth(), sessionCookie(newSession())], Location: '/' });
      return send(res, 401, 'text/html; charset=utf-8', loadLogin().replace('{{ERR}}', 'Code incorrect.'));
    }

    // callback iOS (pas de cookie possible : protégé par un nonce à usage unique)
    if (req.method === 'POST' && url.pathname === '/udid/callback') {
      const n = url.searchParams.get('n') || '';
      const exp = nonces.get(n);
      if (!exp || exp < Date.now()) return send(res, 401, 'text/plain; charset=utf-8', 'Accès refusé. Rouvre ton lien d\'accès.');
      const body = await readBodyBuf(req);
      const info = parseDeviceReply(body);
      if (!info) return send(res, 400, 'text/plain; charset=utf-8', 'UDID introuvable');
      nonces.delete(n);
      detected = { udid: info.udid, product: info.product, version: info.version, at: Date.now() };
      return send(res, 301, 'text/plain', '', { Location: publicBase(req) + '/udid/done' });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/udid/done') return send(res, 200, 'text/html; charset=utf-8', DONE_HTML);
    // lien de téléchargement signé (QR), valable 15 min et à usage unique
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname.startsWith('/dl/')) {
      const parts = url.pathname.split('/'); const id = parts[2] || '', exp = parts[3] || '', sig = parts[4] || '';
      const L = dlLinks.get(id);
      if (!L || !/^\d+$/.test(exp) || Number(exp) !== L.exp || L.exp < Date.now() || L.used || !safeEq(sig, signLink(id, exp)))
        return send(res, 401, 'text/plain; charset=utf-8', 'Lien expiré ou déjà utilisé.');
      const h = histEntry(L.histId); const f = h && histFile(h, L.fmt);
      if (!f || !fs.existsSync(f)) return send(res, 404, 'text/plain; charset=utf-8', 'Fichier introuvable.');
      L.used = true;
      return send(res, 200, 'application/zip', fs.readFileSync(f), { 'Content-Disposition': 'attachment; filename="' + (L.fmt === 'alt' ? 'sideloadly-altstore.zip' : 'esign-certificat.zip') + '"' });
    }
    // PWA : fichiers publics sans données sensibles
    if ((req.method === 'GET' || req.method === 'HEAD') && ['/manifest.webmanifest', '/sw.js', '/icons/icon-180.png', '/icons/icon-192.png', '/icons/icon-512.png'].includes(url.pathname)) {
      const fp = path.join(__dirname, url.pathname === '/manifest.webmanifest' ? 'manifest.webmanifest' : url.pathname.slice(1));
      const ct = url.pathname.endsWith('.png') ? 'image/png' : url.pathname === '/sw.js' ? 'application/javascript' : 'application/manifest+json';
      if (fs.existsSync(fp)) return send(res, 200, ct, fs.readFileSync(fp));
    }

    // liens temporaires signés (manifest OTA, ipa OTA, profil UDID) — pas de cookie, signature HMAC
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname.startsWith('/t/')) {
      const parts = url.pathname.split('/');
      const L = checkTmpLink(parts);
      if (!L) return send(res, 401, 'text/plain; charset=utf-8', 'Lien expiré ou invalide.');
      if (L.kind === 'udidprofile') {
        const cb = publicBase(req) + '/udid/callback?n=' + newNonce();
        return send(res, 200, 'application/x-apple-aspen-config', mobileconfig(cb), { 'Content-Disposition': 'attachment; filename="udid.mobileconfig"' });
      }
      const it = libItem(L.ref);
      if (!it || !fs.existsSync(libPath(it))) return send(res, 404, 'text/plain', 'Introuvable.');
      if (L.kind === 'ipa') return send(res, 200, 'application/octet-stream', fs.readFileSync(libPath(it)), { 'Content-Disposition': 'attachment; filename="app.ipa"' });
      if (L.kind === 'manifest') {
        const ipaUrl = publicBase(req) + makeTmpLink('ipa', it.id, 15, false);
        return send(res, 200, 'text/xml', installManifest(ipaUrl, it.bundleId || 'com.example.app', it.name || 'App', (it.info && it.info.shortVersion) || '1.0'));
      }
      return send(res, 404, 'text/plain', 'Introuvable.');
    }
    const SS = sessionState(req);
    if (!SS.ok) {
      const extra = SS.expired ? { 'Set-Cookie': clearCookies } : {};
      if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/') return send(res, 401, 'text/html; charset=utf-8', loadLogin().replace('{{ERR}}', SS.expired ? 'Déconnecté après inactivité. Entre ton code.' : ''), extra);
      return send(res, 401, 'text/plain; charset=utf-8', 'Accès refusé. Rouvre ton lien d\'accès.', extra);
    }
    // activité utilisateur : tout sauf le sondage d'état
    if (SS.legacy) { SS.sid = newSession(); res.setHeader('Set-Cookie', sessionCookie(SS.sid)); }
    if (url.pathname !== '/api/status' && url.pathname !== '/api/log') sessions.set(SS.sid, Date.now());
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/') return send(res, 200, 'text/html; charset=utf-8', loadApp());
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/udid/profile.mobileconfig') {
      const cb = publicBase(req) + '/udid/callback?n=' + newNonce();
      return send(res, 200, 'application/x-apple-aspen-config', mobileconfig(cb), { 'Content-Disposition': 'attachment; filename="udid.mobileconfig"' });
    }
    if (req.method === 'POST' && url.pathname === '/api/udid/reset') { detected = { udid: null, product: null, version: null, at: null }; return json(res, 200, { ok: true }); }

    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/status') {
      return json(res, 200, { state: job.state, error: job.error, expires: job.expires, expiresParis: parisDate(job.expires), log: job.log.slice(-15), histId: job.histId, usedUdid: (job.meta && job.meta.udid) || null, usedBundle: (job.meta && job.meta.bundleId) || null, limits: limitsInfo(), idleMinutes: ST.settings.idleMinutes, udid: detected.udid, udidInfo: detected.udid ? [detected.product, detected.version].filter(Boolean).join(' · ') : null });
    }
    if (req.method === 'POST' && url.pathname === '/api/start') {
      const b = parseJson(await readBody(req));
      const appleId = String(b.appleId || '').trim(), password = String(b.password || '');
      const udid = String(b.udid || '').trim(), bundleId = String(b.bundleId || '').trim();
      if (!/^[^\s@]+@[^\s@]+$/.test(appleId)) return json(res, 400, { error: 'Apple ID invalide.' });
      if (!password) return json(res, 400, { error: 'Mot de passe manquant.' });
      if (!/^[0-9A-Fa-f-]{20,50}$/.test(udid)) return json(res, 400, { error: 'UDID invalide.' });
      if (!/^[A-Za-z0-9.-]{3,100}$/.test(bundleId)) return json(res, 400, { error: 'Bundle ID invalide.' });
      const p12Password = String(b.p12Password || '');
      if (p12Password.length > 64 || /[\r\n]/.test(p12Password)) return json(res, 400, { error: 'Mot de passe du .p12 invalide.' });
      try { startJob({ appleId, password, udid, bundleId, force: !!b.force, revoke: !!b.revoke, p12Password }); }
      catch (e) { return json(res, 409, { error: e.message }); }
      return json(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/2fa') {
      const b = parseJson(await readBody(req));
      const code = String(b.code || '').trim().toLowerCase();
      if (job.state !== 'need2fa') return json(res, 409, { error: "Pas de code demandé pour l'instant." });
      if (!/^(\d{6}|sms)$/.test(code)) return json(res, 400, { error: 'Code à 6 chiffres ou « sms ».' });
      fs.writeFileSync(TFA, code + '\n', { mode: 0o600 });
      if (code !== 'sms') job.state = 'running';
      setTimeout(rmTfa, 15000); // plumesign le lit tout de suite ; filet de sécurité
      return json(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/cancel') {
      if (job.proc) { job.cancelled = true; job.proc.kill('SIGTERM'); }
      rmTfa(); return json(res, 200, { ok: true });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/download') {
      const zip = path.join(OUT, 'esign-certificat.zip');
      if (job.state !== 'done' || !fs.existsSync(zip)) return send(res, 404, 'text/plain; charset=utf-8', 'Rien à télécharger.');
      return send(res, 200, 'application/zip', fs.readFileSync(zip), { 'Content-Disposition': 'attachment; filename="esign-certificat.zip"' });
    }
    // ---------- nouvelles routes (authentifiées) ----------
    if (req.method === 'POST' && url.pathname === '/api/logout') {
      sessions.delete(SS.sid);
      return send(res, 200, 'application/json', '{"ok":true}', { 'Set-Cookie': clearCookies });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/state') {
      const tg = ST.settings.telegram;
      return json(res, 200, { devices: ST.devices, favorites: ST.favorites, hasLast: !!ST.last, limits: limitsInfo(),
        history: ST.history.map(h => ({ id: h.id, date: h.date, dateParis: parisDate(h.date), udid: h.udid, bundleId: h.bundleId, expires: h.expires, expiresParis: parisDate(h.expires), hasP12Password: h.hasP12Password,
          hasEsign: fs.existsSync(histFile(h, 'esign')), hasAlt: fs.existsSync(histFile(h, 'alt')) })),
        settings: { idleMinutes: ST.settings.idleMinutes, telegram: { configured: !!(tg.botToken && tg.chatId), enabled: !!tg.enabled, chatIdMasked: tg.chatId ? ('…' + String(tg.chatId).slice(-3)) : '' } } });
    }
    if (req.method === 'POST' && url.pathname === '/api/devices') {
      const b = parseJson(await readBody(req));
      const name = String(b.name || '').trim().slice(0, 40), udid = String(b.udid || '').trim();
      if (!name) return json(res, 400, { error: 'Donne un nom à l\'appareil.' });
      if (!/^[0-9A-Fa-f-]{20,50}$/.test(udid)) return json(res, 400, { error: 'UDID invalide.' });
      ST.devices = ST.devices.filter(x => x.udid.toLowerCase() !== udid.toLowerCase());
      ST.devices.push({ id: crypto.randomBytes(4).toString('hex'), name, udid }); saveState();
      return json(res, 200, { ok: true, devices: ST.devices });
    }
    if (req.method === 'POST' && url.pathname === '/api/devices/delete') {
      const b = parseJson(await readBody(req));
      ST.devices = ST.devices.filter(x => x.id !== b.id); saveState(); return json(res, 200, { ok: true, devices: ST.devices });
    }
    if (req.method === 'POST' && url.pathname === '/api/favorites') {
      const b = parseJson(await readBody(req)); const v = String(b.bundleId || '').trim();
      if (!/^[A-Za-z0-9.-]{3,100}$/.test(v)) return json(res, 400, { error: 'Bundle ID invalide.' });
      if (!ST.favorites.includes(v)) ST.favorites.push(v); ST.favorites = ST.favorites.slice(-30); saveState();
      return json(res, 200, { ok: true, favorites: ST.favorites });
    }
    if (req.method === 'POST' && url.pathname === '/api/favorites/delete') {
      const b = parseJson(await readBody(req)); ST.favorites = ST.favorites.filter(x => x !== b.bundleId); saveState();
      return json(res, 200, { ok: true, favorites: ST.favorites });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/bundle/random') return json(res, 200, { bundleId: randomBundleId() });
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/log') return json(res, 200, { lines: translateLog(job.log.slice(-60)), state: job.state });

    // renouveler : réglages du dernier succès ; mot de passe redemandé
    if (req.method === 'POST' && url.pathname === '/api/renew') {
      const b = parseJson(await readBody(req));
      if (!ST.last) return json(res, 400, { error: 'Aucune génération précédente.' });
      const password = String(b.password || '');
      if (!password) return json(res, 400, { error: 'Mot de passe Apple requis pour renouveler.' });
      const p12Password = String(b.p12Password || '');
      try { startJob({ appleId: ST.last.appleId, password, udid: ST.last.udid, bundleId: ST.last.bundleId, force: false, revoke: !!b.revoke, p12Password }); }
      catch (e) { return json(res, 409, { error: e.message }); }
      return json(res, 200, { ok: true });
    }

    // téléchargements depuis l'historique
    let mh = url.pathname.match(/^\/history\/([0-9a-z-]+)\/(esign|alt)\.zip$/);
    if ((req.method === 'GET' || req.method === 'HEAD') && mh) {
      const h = histEntry(mh[1]); const f = h && histFile(h, mh[2]);
      if (!f || !fs.existsSync(f)) return send(res, 404, 'text/plain; charset=utf-8', 'Introuvable.');
      return send(res, 200, 'application/zip', fs.readFileSync(f), { 'Content-Disposition': 'attachment; filename="' + (mh[2] === 'alt' ? 'sideloadly-altstore-' : 'esign-') + h.id + '.zip"' });
    }
    if (req.method === 'POST' && url.pathname === '/api/history/delete') {
      const b = parseJson(await readBody(req)); const h = histEntry(b.id);
      if (h) { fs.rmSync(path.join(HIST_DIR, h.id), { recursive: true, force: true }); ST.history = ST.history.filter(x => x.id !== h.id); saveState(); }
      return json(res, 200, { ok: true });
    }
    // QR : lien signé de téléchargement (15 min, usage unique) ou lien du site avec accès
    if (req.method === 'POST' && url.pathname === '/api/qr/download') {
      const b = parseJson(await readBody(req));
      const id = b.id || job.histId || (ST.history[0] && ST.history[0].id);
      const h = id && histEntry(id);
      if (!h) return json(res, 404, { error: 'Aucun zip disponible.' });
      const link = publicBase(req) + makeDlLink(h.id, b.fmt === 'alt' ? 'alt' : 'esign');
      return json(res, 200, { url: link, expiresInMin: 15 });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/qr/download.svg') {
      const id = url.searchParams.get('id') || job.histId || (ST.history[0] && ST.history[0].id);
      const h = id && histEntry(id);
      if (!h) return send(res, 404, 'text/plain', 'none');
      return send(res, 200, 'image/svg+xml', qrSvg(publicBase(req) + makeDlLink(h.id, url.searchParams.get('fmt') === 'alt' ? 'alt' : 'esign')));
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/qr/site.svg') {
      return send(res, 200, 'image/svg+xml', qrSvg(publicBase(req) + '/?k=' + encodeURIComponent(TOKEN)));
    }

    // outils : lecture profil / vérif p12 (upload en JSON base64)
    if (req.method === 'POST' && url.pathname === '/api/tools/provision') {
      const b = parseJson(await readBodyBuf(req, 5e6).then(x => x.toString('utf8')));
      try { return json(res, 200, readProvision(Buffer.from(String(b.file || ''), 'base64'))); }
      catch (e) { return json(res, 400, { error: e.message || 'Lecture impossible.' }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/tools/p12') {
      const b = parseJson(await readBodyBuf(req, 5e6).then(x => x.toString('utf8')));
      const r = await inspectP12(Buffer.from(String(b.file || ''), 'base64'), String(b.password || ''));
      return json(res, r.ok ? 200 : 400, r);
    }

    // réglages
    if (req.method === 'POST' && url.pathname === '/api/settings') {
      const b = parseJson(await readBody(req));
      if (b.idleMinutes !== undefined) { const n = parseInt(b.idleMinutes, 10); if (!(n >= 1 && n <= 1440)) return json(res, 400, { error: 'Durée entre 1 et 1440 minutes.' }); ST.settings.idleMinutes = n; }
      if (b.telegram) {
        const t = b.telegram;
        if (typeof t.botToken === 'string' && t.botToken.trim()) { if (!/^\d{5,}:[\w-]{20,}$/.test(t.botToken.trim())) return json(res, 400, { error: 'Format du token de bot invalide.' }); ST.settings.telegram.botToken = t.botToken.trim(); }
        if (typeof t.chatId === 'string' && t.chatId.trim()) { if (!/^-?\d{3,20}$|^@\w{3,}$/.test(t.chatId.trim())) return json(res, 400, { error: 'chat_id invalide.' }); ST.settings.telegram.chatId = t.chatId.trim(); }
        if (typeof t.enabled === 'boolean') ST.settings.telegram.enabled = t.enabled;
        if (t.clear) ST.settings.telegram = { botToken: '', chatId: '', enabled: false };
      }
      saveState(); return json(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/telegram/test') {
      const r = await tgSend('✅ Test : les notifications de ton outil ESign fonctionnent.');
      return json(res, r.ok ? 200 : 400, r);
    }

    // App IDs : liste seulement (lecture), suppression non exposée par plumesign
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/appids') {
      try {
        const out = execFileSync(BIN, ['account', 'app-ids'], { env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: DATA, RUST_LOG: 'error' }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
        return json(res, 200, { ok: true, text: out.slice(0, 4000) });
      } catch (e) { return json(res, 200, { ok: false, error: 'Liste indisponible (aucune session Apple enregistrée sur le serveur, ou erreur).' }); }
    }


    // ===================== nouvelles routes =====================
    const JSONB = async () => parseJson((await readBodyBuf(req, 30e6)).toString('utf8'));
    const sendBuf = (buf, type, name) => send(res, 200, type, buf, { 'Content-Disposition': 'attachment; filename="' + safeName(name) + '"' });

    // ---- Apps / IPA ----
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/ipa/list') {
      const lim = appIdLimits();
      return json(res, 200, { items: LIB.items.map(x => ({ id: x.id, kind: x.kind, name: x.name, origName: x.origName, size: x.size, date: x.date, dateParis: parisDate(x.date), bundleId: x.bundleId || null, expiresParis: x.expires ? parisDate(x.expires) : null, changes: x.changes || [] })),
        certs: ST.history.map(h => ({ id: h.id, bundleId: h.bundleId, dateParis: parisDate(h.date), expiresParis: h.expires ? parisDate(h.expires) : null, hasP12Password: h.hasP12Password })), limits: lim });
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/upload') {
      const orig = safeName(decodeURIComponent(String(req.headers['x-filename'] || 'app.ipa')));
      const id = nid(); const file = id + '.ipa';
      const dest = path.join(IPAS, file);
      try { await recvToFile(req, dest, MAX_IPA); } catch (e) { return json(res, 413, { error: e.message }); }
      let info;
      try { info = pyTool(['analyze', dest]); } catch (e) { fs.rmSync(dest, { force: true }); return json(res, 400, { error: "Ce fichier n'est pas une IPA lisible." }); }
      const rec = { id, kind: 'original', file, name: info.name || orig, origName: orig, size: fs.statSync(dest).size, date: new Date().toISOString(), bundleId: info.bundleId };
      LIB.items.unshift(rec); saveLib();
      return json(res, 200, { ok: true, item: rec, info });
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/upload-dylib') {
      const orig = safeName(decodeURIComponent(String(req.headers['x-filename'] || 'tweak.dylib')));
      const id = nid();
      const tmp = path.join(IPAS, id + '-' + orig);
      let nbytes = 0;
      try { nbytes = await recvToFile(req, tmp, 500 * 1024 * 1024); } catch (e) { return json(res, 413, { error: e.message }); }
      if (!nbytes) { fs.rmSync(tmp, { force: true }); return json(res, 400, { error: 'Fichier vide : choisis un .dylib ou un .deb.' }); }
      const added = [];
      try {
        if (/\.deb$/i.test(orig)) {
          const found = pyTool(['deb', tmp, IPAS]);
          fs.rmSync(tmp, { force: true });
          if (!found.length) return json(res, 400, { error: 'Aucun .dylib trouvé dans ce .deb.' });
          for (const f of found) { const did = nid(); const nf = did + '-' + safeName(path.basename(f)); fs.renameSync(f, path.join(IPAS, nf)); const rec = { id: did, kind: 'dylib', file: nf, name: path.basename(f), origName: path.basename(f), size: fs.statSync(path.join(IPAS, nf)).size, date: new Date().toISOString() }; LIB.items.unshift(rec); added.push(rec); }
        } else if (/\.dylib$/i.test(orig)) {
          const rec = { id, kind: 'dylib', file: path.basename(tmp), name: orig, origName: orig, size: fs.statSync(tmp).size, date: new Date().toISOString() };
          LIB.items.unshift(rec); added.push(rec);
        } else { fs.rmSync(tmp, { force: true }); return json(res, 400, { error: 'Envoie un .dylib ou un .deb.' }); }
      } catch (e) { return json(res, 400, { error: 'Lecture impossible : ' + e.message }); }
      saveLib();
      return json(res, 200, { ok: true, added });
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/upload-icon') {
      const id = nid(); const file = id + '-icon.png'; const dest = path.join(IPAS, file);
      try { await recvToFile(req, dest, 20 * 1024 * 1024); } catch (e) { return json(res, 413, { error: e.message }); }
      const b = fs.readFileSync(dest);
      if (!(b[0] === 0x89 && b[1] === 0x50)) { fs.rmSync(dest, { force: true }); return json(res, 400, { error: 'Ce fichier n\'est pas un PNG.' }); }
      const rec = { id, kind: 'icon', file, name: 'icône', origName: 'icon.png', size: b.length, date: new Date().toISOString() };
      LIB.items.unshift(rec); saveLib();
      return json(res, 200, { ok: true, id });
    }
    let mi = url.pathname.match(/^\/api\/ipa\/analyze\/([a-z0-9-]+)$/);
    if ((req.method === 'GET' || req.method === 'HEAD') && mi) {
      const it = libItem(mi[1]); if (!it) return json(res, 404, { error: 'Introuvable.' });
      try { return json(res, 200, pyTool(['analyze', libPath(it)])); } catch (e) { return json(res, 400, { error: 'Analyse impossible.' }); }
    }
    mi = url.pathname.match(/^\/api\/ipa\/download\/([a-z0-9-]+)$/);
    if ((req.method === 'GET' || req.method === 'HEAD') && mi) {
      const it = libItem(mi[1]); if (!it || !fs.existsSync(libPath(it))) return send(res, 404, 'text/plain', 'Introuvable.');
      return send(res, 200, 'application/octet-stream', fs.readFileSync(libPath(it)), { 'Content-Disposition': 'attachment; filename="' + safeName((it.kind === 'signed' ? 'signed-' : '') + (it.origName || 'app.ipa').replace(/\.ipa$/i, '') + '.ipa') + '"' });
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/delete') {
      const b = await JSONB(); const it = libItem(b.id);
      if (it) { fs.rmSync(libPath(it), { force: true }); LIB.items = LIB.items.filter(x => x.id !== it.id); saveLib(); }
      return json(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/sign') {
      const b = await JSONB();
      const opts = b.opts || {};
      if (opts.iconId) { const ic = libItem(opts.iconId); if (ic) opts.icon = libPath(ic); }
      delete opts.iconId;
      try {
        if (b.bundleMode === 'random') b.bundleId = randomBundleId();
        if (b.bundleId && !/^[A-Za-z0-9.-]{3,100}$/.test(b.bundleId)) return json(res, 400, { error: 'Bundle ID invalide.' });
        const rec = await signOne({ ipaId: b.ipaId, histId: b.histId, opts, bundleId: b.bundleId || null });
        const warn = b.bundleId && histEntry(rec.histId) && b.bundleId !== histEntry(rec.histId).bundleId ? 'Attention : le Bundle ID demandé diffère de celui du profil (' + histEntry(rec.histId).bundleId + '). iOS refusera l\'installation si les deux ne correspondent pas.' : null;
        return json(res, 200, { ok: true, item: rec, warning: warn });
      } catch (e) { return json(res, 400, { error: e.message }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/ipa/sign-batch') {
      const b = await JSONB(); const ids = Array.isArray(b.ipaIds) ? b.ipaIds : [];
      if (!ids.length) return json(res, 400, { error: 'Choisis au moins une IPA.' });
      const results = [];
      for (const id of ids) {
        // Bundle ID distinct : on garde celui du profil n'est pas possible pour tous -> chaque IPA reçoit un Bundle ID aléatoire,
        // mais le profil est lié à UN Bundle ID : voir avertissement.
        try { const rec = await signOne({ ipaId: id, histId: b.histId, opts: b.opts || {}, bundleId: null }); results.push({ ipaId: id, ok: true, id: rec.id, bundleId: rec.bundleId }); }
        catch (e) { results.push({ ipaId: id, ok: false, error: e.message }); }
      }
      return json(res, 200, { ok: true, results, note: "Toutes les IPA du lot sont signées avec le Bundle ID du profil choisi : un profil de développement est lié à un seul Bundle ID, donc donner un Bundle ID aléatoire différent à chacune empêcherait l'installation. Pour des Bundle ID distincts, il faut un profil par Bundle ID, et chaque nouveau Bundle ID compte dans la limite des 10 App IDs par semaine." , limits: appIdLimits() });
    }
    // installation OTA : lien signé temporaire -> itms-services
    if (req.method === 'POST' && url.pathname === '/api/ipa/install-link') {
      const b = await JSONB(); const it = libItem(b.id);
      if (!it || it.kind !== 'signed') return json(res, 404, { error: 'IPA signée introuvable.' });
      const base = publicBase(req);
      const manifestPath = makeTmpLink('manifest', it.id, 15, false);
      const itms = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(base + manifestPath);
      return json(res, 200, { itms, manifest: base + manifestPath, expiresInMin: 15 });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/ipa/install-qr.svg') {
      const it = libItem(url.searchParams.get('id'));
      if (!it || it.kind !== 'signed') return send(res, 404, 'text/plain', 'none');
      const manifestPath = makeTmpLink('manifest', it.id, 15, false);
      const itms = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(publicBase(req) + manifestPath);
      return send(res, 200, 'image/svg+xml', qrSvg(itms));
    }

    // ---- profil : vérif UDID, QR profil UDID ----
    if (req.method === 'POST' && url.pathname === '/api/profile/check-udid') {
      const b = await JSONB();
      const hid = b.histId || job.histId || (ST.history[0] && ST.history[0].id);
      const c = currentProfilePath(hid);
      if (!c) return json(res, 404, { error: 'Aucun profil généré.' });
      const udid = String(b.udid || '').trim();
      if (!udid) return json(res, 400, { error: 'Indique l\'UDID à vérifier.' });
      try { const p = profileFromZip(c.zip); const ok = (p.devices || []).some(d => d.toLowerCase() === udid.toLowerCase());
        return json(res, 200, { ok, devices: p.devices, expiresParis: p.expiresParis }); }
      catch (e) { return json(res, 400, { error: 'Lecture du profil impossible.' }); }
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/qr/udid-profile.svg') {
      const link = publicBase(req) + makeTmpLink('udidprofile', null, 15, false);
      return send(res, 200, 'image/svg+xml', qrSvg(link));
    }

    // ---- outils fichiers ----
    if (req.method === 'POST' && url.pathname === '/api/tools/p12-to-pem') {
      const b = await JSONB();
      try {
        const out = withP12Pem(Buffer.from(String(b.file || ''), 'base64'), String(b.password || ''), x => x.pem);
        return sendBuf(Buffer.from(out), 'application/x-pem-file', 'cert-et-cle.pem');
      } catch (e) { return json(res, 400, { error: e.message }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/tools/p12-password') {
      const b = await JSONB();
      try {
        const newPw = String(b.newPassword || '');
        if (/[\r\n]/.test(newPw) || newPw.length > 64) return json(res, 400, { error: 'Nouveau mot de passe invalide.' });
        const out = withP12Pem(Buffer.from(String(b.file || ''), 'base64'), String(b.password || ''), x => {
          const pem = path.join(x.dir, 'in.pem'); fs.writeFileSync(pem, x.pem, { mode: 0o600 });
          const dst = path.join(x.dir, 'out.p12');
          const np = path.join(x.dir, 'np'); fs.writeFileSync(np, newPw, { mode: 0o600 });
          execFileSync('openssl', ['pkcs12', '-export', '-in', pem, '-out', dst, '-name', 'iPhone Developer', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', newPw ? 'file:' + np : 'pass:'], { stdio: 'ignore' });
          return fs.readFileSync(dst);
        });
        return sendBuf(out, 'application/x-pkcs12', newPw ? 'cert-nouveau-mdp.p12' : 'cert-sans-mdp.p12');
      } catch (e) { return json(res, 400, { error: e.message }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/tools/merge') {
      const b = await JSONB();
      try {
        const p12 = Buffer.from(String(b.p12 || ''), 'base64'), prov = Buffer.from(String(b.prov || ''), 'base64');
        const a = pubkeyOfP12(p12, String(b.password || ''));
        const c = pubkeyOfProvision(prov);
        if (a.trim() !== c.trim()) return json(res, 400, { error: 'La clé publique du certificat ne correspond pas à celle du profil. Ces deux fichiers ne vont pas ensemble.' });
        return sendBuf(zipBuffers([{ name: 'cert.p12', buf: p12 }, { name: 'profile.mobileprovision', buf: prov }]), 'application/zip', 'esign-fusion.zip');
      } catch (e) { return json(res, 400, { error: e.message }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/tools/compare') {
      const b = await JSONB();
      try {
        const A = readProvision(Buffer.from(String(b.a || ''), 'base64')), B = readProvision(Buffer.from(String(b.b || ''), 'base64'));
        const diffArr = (x, y) => ({ onlyA: x.filter(v => !y.includes(v)), onlyB: y.filter(v => !x.includes(v)), common: x.filter(v => y.includes(v)) });
        const keys = [...new Set([...Object.keys(A.entitlements || {}), ...Object.keys(B.entitlements || {})])];
        const ent = keys.map(k => ({ key: k, a: A.entitlements[k], b: B.entitlements[k], same: JSON.stringify(A.entitlements[k]) === JSON.stringify(B.entitlements[k]) }));
        return json(res, 200, { a: { name: A.name, team: A.team, appId: A.appId, expires: A.expiresParis, created: A.created }, b: { name: B.name, team: B.team, appId: B.appId, expires: B.expiresParis, created: B.created },
          sameTeam: A.team === B.team, devices: diffArr(A.devices || [], B.devices || []), entitlements: ent });
      } catch (e) { return json(res, 400, { error: 'Comparaison impossible : ' + e.message }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/backup/export') {
      const b = await JSONB(); const pw = String(b.password || '');
      if (pw.length < 6) return json(res, 400, { error: 'Choisis un mot de passe d\'au moins 6 caractères.' });
      const dest = path.join(DATA, 'backup-' + nid() + '.enc');
      try { backupCreate(pw, dest); const buf = fs.readFileSync(dest); return sendBuf(buf, 'application/octet-stream', 'sauvegarde-esign.enc'); }
      catch (e) { return json(res, 500, { error: 'Sauvegarde impossible.' }); }
      finally { fs.rmSync(dest, { force: true }); }
    }
    if (req.method === 'POST' && url.pathname === '/api/backup/restore') {
      const b = await JSONB(); const pw = String(b.password || '');
      const dest = path.join(DATA, 'restore-' + nid() + '.enc');
      try { fs.writeFileSync(dest, Buffer.from(String(b.file || ''), 'base64'), { mode: 0o600 }); backupRestore(dest, pw); return json(res, 200, { ok: true }); }
      catch (e) { return json(res, 400, { error: e.message }); }
      finally { fs.rmSync(dest, { force: true }); }
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/export/history.csv') {
      const esc2 = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
      const rows = [['date', 'appleId', 'udid', 'bundleId', 'expiration'].map(esc2).join(',')].concat(ST.history.map(h => [h.date, h.appleId, h.udid, h.bundleId, h.expires].map(esc2).join(',')));
      return send(res, 200, 'text/csv; charset=utf-8', '\uFEFF' + rows.join('\n'), { 'Content-Disposition': 'attachment; filename="historique.csv"' });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/export/history.json') {
      return send(res, 200, 'application/json; charset=utf-8', JSON.stringify(ST.history.map(h => ({ date: h.date, appleId: h.appleId, udid: h.udid, bundleId: h.bundleId, expires: h.expires })), null, 1), { 'Content-Disposition': 'attachment; filename="historique.json"' });
    }

    // ---- tableau de bord / limites / comptes ----
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/dashboard') {
      const now = Date.now();
      const active = ST.history.filter(h => h.expires && Date.parse(h.expires) > now).map(h => ({ id: h.id, bundleId: h.bundleId, udid: h.udid, date: h.date, expires: h.expires, expiresParis: parisDate(h.expires), remainingMs: Date.parse(h.expires) - now }));
      const signed = LIB.items.filter(x => x.kind === 'signed').map(x => ({ id: x.id, name: x.name, bundleId: x.bundleId, expiresParis: x.expires ? parisDate(x.expires) : null, active: x.expires ? Date.parse(x.expires) > now : null }));
      return json(res, 200, { active, signed, limits: appIdLimits(), apps: activeApps(), detectedDevice: detected.udid ? { product: detected.product, version: detected.version } : null });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/accounts') {
      const saved = savedAccounts();
      const known = [...new Set([...(ST.accounts || []), ...saved, ...ST.history.map(h => String(h.appleId || '').toLowerCase()).filter(Boolean)])];
      return json(res, 200, { accounts: known.map(e => ({ email: e, session: saved.includes(e) })), anySession: saved.length > 0 });
    }
    if (req.method === 'POST' && url.pathname === '/api/accounts/forget') {
      // Oublier la session Apple : supprime les fichiers de session plumesign (jamais de mot de passe ici)
      try { fs.rmSync(path.join(DATA, 'PlumeImpactor'), { recursive: true, force: true }); } catch (_) {}
      const b = await JSONB();
      if (b.email) ST.accounts = (ST.accounts || []).filter(e => e !== String(b.email).toLowerCase());
      if (b.all) ST.accounts = [];
      saveState();
      return json(res, 200, { ok: true });
    }
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/apple-status') return json(res, 200, await appleStatus());
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/appids/limits') {
      const lim = appIdLimits();
      let apple = null;
      try {
        if (savedAccounts().length) {
          const out = execFileSync(BIN, ['account', 'app-ids'], { env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: DATA, RUST_LOG: 'error' }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
          apple = { count: (out.match(/com\.[A-Za-z0-9.-]+/g) || []).length };
        }
      } catch (_) {}
      return json(res, 200, Object.assign(lim, { apple }));
    }

    // ---- réglages : auto resign, push ----
    if (req.method === 'POST' && url.pathname === '/api/settings/auto') {
      const b = await JSONB(); ST.settings.autoResign = !!b.enabled; saveState();
      return json(res, 200, { ok: true, enabled: ST.settings.autoResign });
    }
    if (req.method === 'POST' && url.pathname === '/api/auto/run') return json(res, 200, await autoResignTick(true));
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/push/key') return json(res, 200, { key: vapid().publicKey });
    if (req.method === 'POST' && url.pathname === '/api/push/subscribe') {
      const b = await JSONB();
      if (!b.subscription || !b.subscription.endpoint) return json(res, 400, { error: 'Abonnement invalide.' });
      ST.pushSubs = (ST.pushSubs || []).filter(s => s.endpoint !== b.subscription.endpoint); ST.pushSubs.push(b.subscription); saveState();
      return json(res, 200, { ok: true, count: ST.pushSubs.length });
    }
    if (req.method === 'POST' && url.pathname === '/api/push/test') {
      if (!(ST.pushSubs || []).length) return json(res, 400, { error: 'Aucun appareil abonné. Active d\'abord les notifications.' });
      return json(res, 200, await pushAll('Test', 'Les notifications de ton outil ESign fonctionnent.'));
    }

    // ---- sécurité : changer le lien d'accès ----
    if (req.method === 'POST' && url.pathname === '/api/access/rotate') {
      const nt = crypto.randomBytes(24).toString('base64url');
      fs.writeFileSync(TOKEN_FILE, nt + '\n', { mode: 0o600 }); fs.chmodSync(TOKEN_FILE, 0o600);
      TOKEN = nt; COOKIE_VAL = crypto.createHash('sha256').update('esign:' + TOKEN).digest('hex');
      sessions.clear(); dlLinks.clear(); tmpLinks.clear();
      return send(res, 200, 'application/json', JSON.stringify({ ok: true, link: publicBase(req) + '/?k=' + nt }), { 'Set-Cookie': clearCookies });
    }

    // ---- état ----
    if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/api/health') {
      let pub = publicBase(req);
      try { const u = fs.readFileSync(path.join(__dirname, 'logs', 'url.txt'), 'utf8').trim(); if (/^https:\/\//.test(u) && /127\.0\.0\.1|localhost/.test(pub)) pub = u; } catch (_) {}
      if (/127\.0\.0\.1/.test(pub)) pub = process.env.PUBLIC_URL || 'https://esign-proxy.sarhan85.workers.dev';
      let tunnel = { ok: false };
      try { const r = await fetch(pub + '/', { headers: { 'ngrok-skip-browser-warning': '1' }, redirect: 'manual', signal: AbortSignal.timeout(10000) }); tunnel = { ok: [200, 302, 401].includes(r.status), status: r.status }; }
      catch (e) { tunnel = { ok: false, error: 'injoignable' }; }
      let wd = false; try { wd = execFileSync('pgrep', ['-f', 'watchdog.sh'], { encoding: 'utf8' }).trim().length > 0; } catch (_) {}
      let disk = null; try { const s = fs.statfsSync(DATA); disk = { freeGo: +(s.bavail * s.bsize / 1e9).toFixed(1), totalGo: +(s.blocks * s.bsize / 1e9).toFixed(1) }; } catch (_) {}
      const tg = ST.settings.telegram;
      return json(res, 200, { server: { ok: true, uptimeSec: Math.round(process.uptime()), pid: process.pid }, tunnel, watchdog: wd, appleSession: savedAccounts().length > 0, appleAccounts: savedAccounts().length,
        telegram: { configured: !!(tg.botToken && tg.chatId), botRunning: botState.running }, push: { subscriptions: (ST.pushSubs || []).length }, disk, autoResign: { enabled: !!ST.settings.autoResign, last: ST.settings.autoLast || null } });
    }

    send(res, 404, 'text/plain; charset=utf-8', 'Page introuvable.');
  } catch (e) {
    console.error('Erreur requête', req.method, url.pathname, e.message); // jamais le corps
    if (res.headersSent) { try { res.end(); } catch (_) {} return; }
    if (e && (e.status === 400 || e.status === 413)) return json(res, e.status, { error: e.message });
    json(res, 500, { error: 'Erreur du serveur. Réessaie ; si ça recommence, regarde « Journal en direct » dans Plus d\'outils.' });
  }
});

// ======================= Nouvelle série de fonctions =======================
const IPAS = path.join(DATA, 'ipas');
const SIGNED = path.join(DATA, 'signed');
const LIBF = path.join(DATA, 'ipa-library.json');
const VENV_PY = path.join(__dirname, 'venv', 'bin', 'python');
const PY = process.env.PYTHON || (fs.existsSync(VENV_PY) ? VENV_PY : 'python3');
const IPATOOL = path.join(__dirname, 'ipatool.py');
const MAX_IPA = 2 * 1024 * 1024 * 1024;
for (const d of [IPAS, SIGNED]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
let LIB = { items: [] };
try { LIB = JSON.parse(fs.readFileSync(LIBF, 'utf8')); } catch (_) {}
function saveLib() { fs.writeFileSync(LIBF, JSON.stringify(LIB, null, 1), { mode: 0o600 }); fs.chmodSync(LIBF, 0o600); }
function libItem(id) { return LIB.items.find(x => x.id === id); }
function libPath(it) { return path.join(it.kind === 'signed' ? SIGNED : IPAS, it.file); }
function nid() { return Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex'); }
function pyTool(args, timeout) {
  return JSON.parse(execFileSync(PY, [IPATOOL, ...args], { encoding: 'utf8', timeout: timeout || 300000, maxBuffer: 20e6 }));
}
function runAsync(cmd, args, opts) {
  return new Promise((resolve) => {
    const p = spawn(cmd, args, Object.assign({ stdio: ['ignore', 'pipe', 'pipe'] }, opts || {}));
    let out = ''; p.stdout.on('data', d => out += d); p.stderr.on('data', d => out += d);
    p.on('close', code => resolve({ code, out })); p.on('error', e => resolve({ code: -1, out: String(e.message) }));
  });
}
function safeName(s) { return String(s || 'fichier').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 80) || 'fichier'; }

// réception d'un flux brut vers un fichier
function recvToFile(req, dest, max) {
  return new Promise((resolve, reject) => {
    let n = 0; const ws = fs.createWriteStream(dest, { mode: 0o600 });
    req.on('data', c => { n += c.length; if (n > max) { req.destroy(); ws.destroy(); try { fs.unlinkSync(dest); } catch (_) {} reject(new Error('Fichier trop volumineux.')); } });
    req.pipe(ws);
    ws.on('finish', () => resolve(n)); ws.on('error', reject); req.on('error', reject);
  });
}

// ---------- liens signés génériques (temporaires) ----------
const tmpLinks = new Map(); // id -> { exp, kind, ref, used, once }
function makeTmpLink(kind, ref, mins, once) {
  const id = crypto.randomBytes(12).toString('base64url'); const exp = Date.now() + (mins || 15) * 60 * 1000;
  tmpLinks.set(id, { exp, kind, ref, used: false, once: !!once });
  for (const [k, v] of tmpLinks) if (v.exp < Date.now()) tmpLinks.delete(k);
  return '/t/' + id + '/' + exp + '/' + crypto.createHmac('sha256', TOKEN).update('t.' + id + '.' + exp).digest('base64url');
}
function checkTmpLink(parts) {
  const id = parts[2] || '', exp = parts[3] || '', sig = parts[4] || '';
  const L = tmpLinks.get(id);
  if (!L || !/^\d+$/.test(exp) || Number(exp) !== L.exp || L.exp < Date.now() || (L.once && L.used)) return null;
  if (!safeEq(sig, crypto.createHmac('sha256', TOKEN).update('t.' + id + '.' + exp).digest('base64url'))) return null;
  return L;
}

// ---------- comptes Apple enregistrés (email seulement) ----------
function savedAccounts() {
  try {
    const out = execFileSync(BIN, ['account', 'list'], { env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: DATA, RUST_LOG: 'error' }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000 });
    return [...new Set((out.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).map(s => s.toLowerCase()))];
  } catch (_) { return []; }
}
function rememberAccount(email) {
  if (!email) return;
  ST.accounts = ST.accounts || [];
  email = email.toLowerCase();
  if (!ST.accounts.includes(email)) { ST.accounts.push(email); saveState(); }
}

// ---------- profil : appareils ----------
function profileInfoFromFile(f) {
  return readProvision(fs.readFileSync(f));
}
function currentProfilePath(histId) {
  if (histId) { const h = histEntry(histId); if (h) { const z = path.join(HIST_DIR, h.id, 'esign.zip'); if (fs.existsSync(z)) return { zip: z, hist: h }; } }
  return null;
}
function profileFromZip(zip) {
  const d = fs.mkdtempSync(path.join(OUT, 'pz-'));
  try {
    execFileSync('unzip', ['-o', '-q', zip, 'profile.mobileprovision', '-d', d], { stdio: 'ignore' });
    return readProvision(fs.readFileSync(path.join(d, 'profile.mobileprovision')));
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
}
function p12FromZip(zip, destDir) {
  const names = execFileSync('unzip', ['-Z1', zip], { encoding: 'utf8' }).split('\n').map(x => x.trim()).filter(x => /\.p12$/i.test(x));
  if (!names.length) throw new Error('Aucun .p12 dans le zip.');
  const pick = names.includes('cert.p12') ? 'cert.p12' : names[0];
  execFileSync('unzip', ['-o', '-q', zip, pick, '-d', destDir], { stdio: 'ignore' });
  return path.join(destDir, pick);
}

// ---------- signature ----------
async function pemFromHistoryP12(histId, dir) {
  const h = histEntry(histId); if (!h) throw new Error('Certificat introuvable dans l\'historique.');
  if (h.hasP12Password) throw new Error('Ce .p12 a un mot de passe choisi : la signature sur le serveur ne sait utiliser que les .p12 sans mot de passe. Régénère sans mot de passe de .p12.');
  const zip = path.join(HIST_DIR, h.id, 'esign.zip');
  const p12 = p12FromZip(zip, dir);
  const pem = path.join(dir, 'cert.pem');
  let ok = true;
  try { execFileSync('openssl', ['pkcs12', '-legacy', '-in', p12, '-passin', 'pass:', '-nodes', '-out', pem], { stdio: 'ignore' }); }
  catch (_) { try { execFileSync('openssl', ['pkcs12', '-in', p12, '-passin', 'pass:', '-nodes', '-out', pem], { stdio: 'ignore' }); } catch (_) { ok = false; } }
  if (!ok) throw new Error('Lecture du .p12 impossible.');
  fs.chmodSync(pem, 0o600);
  execFileSync('unzip', ['-o', '-q', zip, 'profile.mobileprovision', '-d', dir], { stdio: 'ignore' });
  return { pem, prov: path.join(dir, 'profile.mobileprovision'), hist: h };
}

async function signOne({ ipaId, histId, opts, bundleId }) {
  const it = libItem(ipaId); if (!it) throw new Error('IPA introuvable.');
  const work = fs.mkdtempSync(path.join(DATA, 'work-'));
  try {
    const { pem, prov, hist } = await pemFromHistoryP12(histId || (ST.history[0] && ST.history[0].id), work);
    let src = libPath(it);
    let changes = [];
    const o = Object.assign({}, opts || {});
    if (o.dylibId) { const dl = libItem(o.dylibId); if (dl) { const dd = fs.mkdtempSync(path.join(DATA, 'dl-')); const np = path.join(dd, safeName(dl.origName || 'tweak.dylib')); fs.copyFileSync(libPath(dl), np); o.dylibs = [np]; o._dd = dd; } }
    delete o.dylibId;
    const wantsMod = o.name || o.icon || o.shortVersion || o.buildVersion || o.removeExtensions || o.removeSupportedDevices || o.minOS || (o.dylibs && o.dylibs.length);
    if (wantsMod) {
      const mod = path.join(work, 'mod.ipa');
      const r = pyTool(['modify', src, mod, JSON.stringify(o)], 600000);
      changes = r.changes; src = mod;
    }
    const bid = bundleId || hist.bundleId;
    const outFile = nid() + '.ipa';
    const outPath = path.join(SIGNED, outFile);
    const args = ['sign', '-p', src, '--pem', pem, '--provision', prov, '--custom-identifier', bid, '-o', outPath];
    if (o.name) args.push('--custom-name', o.name);
    // --custom-version écrase aussi CFBundleVersion : on ne l'utilise pas, les versions sont déjà écrites dans Info.plist avant signature
    const r = await runAsync(BIN, args, { env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_CONFIG_HOME: DATA, RUST_LOG: 'error' } });
    if (r.code !== 0 || !fs.existsSync(outPath)) throw new Error('Signature échouée : ' + r.out.split('\n').filter(Boolean).slice(-3).join(' ').slice(0, 300));
    fs.chmodSync(outPath, 0o600);
    let info = {}; try { info = pyTool(['analyze', outPath]); } catch (_) {}
    const rec = { id: nid(), kind: 'signed', file: outFile, name: (o.name || it.name || it.origName) + ' (signé)', origName: it.origName,
      size: fs.statSync(outPath).size, date: new Date().toISOString(), bundleId: bid, histId: hist.id, expires: hist.expires, udid: hist.udid,
      sourceId: it.id, changes, info: { name: info.name, shortVersion: info.shortVersion } };
    LIB.items.unshift(rec); saveLib();
    return rec;
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

// ---------- manifest itms-services ----------
function installManifest(ipaUrl, bundleId, title, version) {
  const x = (s) => xmlEsc(s == null ? '' : s);
  return '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>items</key><array><dict>' +
    '<key>assets</key><array><dict><key>kind</key><string>software-package</string><key>url</key><string>' + x(ipaUrl) + '</string></dict></array>' +
    '<key>metadata</key><dict><key>bundle-identifier</key><string>' + x(bundleId) + '</string><key>bundle-version</key><string>' + x(version || '1.0') + '</string><key>kind</key><string>software</string><key>title</key><string>' + x(title) + '</string></dict>' +
    '</dict></array></dict></plist>\n'.replace('', '');
}

// ---------- sauvegarde chiffrée ----------
function backupCreate(password, dest) {
  const stage = fs.mkdtempSync(path.join(DATA, 'bk-'));
  const tar = path.join(DATA, 'bk-' + nid() + '.tar');
  try {
    const items = [];
    if (fs.existsSync(STATE_FILE)) { fs.copyFileSync(STATE_FILE, path.join(stage, 'state.json')); items.push('state.json'); }
    if (fs.existsSync(HIST_DIR)) { fs.cpSync(HIST_DIR, path.join(stage, 'history'), { recursive: true }); items.push('history'); }
    execFileSync('tar', ['-cf', tar, '-C', stage, ...items]);
    const pf = path.join(DATA, '.bkpw'); fs.writeFileSync(pf, password, { mode: 0o600 });
    try { execFileSync('openssl', ['enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-salt', '-in', tar, '-out', dest, '-pass', 'file:' + pf], { stdio: 'ignore' }); }
    finally { fs.rmSync(pf, { force: true }); }
    fs.chmodSync(dest, 0o600);
  } finally { fs.rmSync(stage, { recursive: true, force: true }); fs.rmSync(tar, { force: true }); }
}
function backupRestore(src, password) {
  const tar = path.join(DATA, 'rs-' + nid() + '.tar');
  const stage = fs.mkdtempSync(path.join(DATA, 'rs-'));
  const pf = path.join(DATA, '.bkpw'); fs.writeFileSync(pf, password, { mode: 0o600 });
  try {
    try { execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-in', src, '-out', tar, '-pass', 'file:' + pf], { stdio: 'ignore' }); }
    catch (_) { throw new Error('Mot de passe incorrect ou sauvegarde invalide.'); }
    const list = execFileSync('tar', ['-tf', tar], { encoding: 'utf8' }).split('\n').filter(Boolean);
    if (list.some(n => n.startsWith('/') || n.split('/').includes('..'))) throw new Error('Sauvegarde suspecte.');
    execFileSync('tar', ['-xf', tar, '-C', stage]);
    if (fs.existsSync(path.join(stage, 'state.json'))) {
      const j = JSON.parse(fs.readFileSync(path.join(stage, 'state.json'), 'utf8'));
      // on garde la config Telegram actuelle si la sauvegarde n'en a pas
      ST = Object.assign(defaultState(), j); ST.settings = Object.assign(defaultState().settings, j.settings || {});
      ST.settings.telegram = Object.assign(defaultState().settings.telegram, (j.settings || {}).telegram || {}); ST.settings.tgSent = ST.settings.tgSent || {};
      saveState();
    }
    if (fs.existsSync(path.join(stage, 'history'))) { fs.mkdirSync(HIST_DIR, { recursive: true, mode: 0o700 }); fs.cpSync(path.join(stage, 'history'), HIST_DIR, { recursive: true }); }
    return true;
  } finally { fs.rmSync(pf, { force: true }); fs.rmSync(tar, { force: true }); fs.rmSync(stage, { recursive: true, force: true }); }
}

// ---------- p12 helpers (outils fichiers) ----------
function withP12Pem(buf, pw, fn) {
  const x = p12Extract(buf, pw);
  if (!x) throw new Error('Impossible d\'ouvrir le .p12 : mot de passe incorrect ou fichier invalide.');
  try { return fn(x); } finally { fs.rmSync(x.dir, { recursive: true, force: true }); }
}
function pubkeyOfCertPem(pem) {
  return execFileSync('openssl', ['x509', '-pubkey', '-noout'], { input: pem, encoding: 'utf8' });
}
function pubkeyOfP12(buf, pw) { return withP12Pem(buf, pw, x => pubkeyOfCertPem(x.certs[0])); }
function pubkeyOfProvision(buf) {
  const xml = provisionPlist(buf).toString('latin1');
  const m = xml.match(/<key>DeveloperCertificates<\/key>\s*<array>\s*<data>([\s\S]*?)<\/data>/);
  if (!m) throw new Error('Aucun certificat dans le profil.');
  const der = Buffer.from(m[1].replace(/\s+/g, ''), 'base64');
  return execFileSync('openssl', ['x509', '-inform', 'der', '-pubkey', '-noout'], { input: der, encoding: 'utf8' });
}
function zipBuffers(files) { // [{name, buf}]
  const d = fs.mkdtempSync(path.join(OUT, 'zb-'));
  try {
    const names = files.map(f => { fs.writeFileSync(path.join(d, f.name), f.buf); return path.join(d, f.name); });
    const out = path.join(d, 'out.zip');
    execFileSync('zip', ['-q', '-j', out, ...names]);
    return fs.readFileSync(out);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
}

// ---------- Web push ----------
const webpush = require('web-push');
function vapid() {
  const f = path.join(DATA, 'vapid.json');
  if (fs.existsSync(f)) return JSON.parse(fs.readFileSync(f, 'utf8'));
  const k = webpush.generateVAPIDKeys();
  fs.writeFileSync(f, JSON.stringify(k), { mode: 0o600 }); fs.chmodSync(f, 0o600);
  return k;
}
async function pushAll(title, body) {
  const subs = ST.pushSubs || []; if (!subs.length) return { sent: 0, failed: 0 };
  const k = vapid(); webpush.setVapidDetails('mailto:admin@example.com', k.publicKey, k.privateKey);
  let sent = 0, failed = 0; const keep = [];
  for (const s of subs) {
    try { await webpush.sendNotification(s, JSON.stringify({ title, body })); sent++; keep.push(s); }
    catch (e) { failed++; if (!(e.statusCode === 404 || e.statusCode === 410)) keep.push(s); }
  }
  ST.pushSubs = keep; saveState();
  return { sent, failed };
}
async function pushTick() {
  if (!(ST.pushSubs || []).length) return;
  ST.settings.pushSent = ST.settings.pushSent || {};
  let changed = false;
  for (const h of ST.history) {
    if (!h.expires) continue;
    const left = Date.parse(h.expires) - Date.now();
    if (left > 0 && left <= 24 * 3600 * 1000 && !ST.settings.pushSent[h.id]) {
      await pushAll('Certificat ESign', 'Ton profil expire le ' + parisDate(h.expires) + '.');
      ST.settings.pushSent[h.id] = Date.now(); changed = true;
    }
  }
  if (changed) saveState();
}
setInterval(() => { pushTick().catch(() => {}); }, 15 * 60 * 1000).unref();

// ---------- re-signature auto (6 jours) ----------
async function tgSendDoc(file, caption) {
  const tg = ST.settings.telegram;
  if (!tg.botToken || !tg.chatId) return { ok: false };
  try {
    const fd = new FormData();
    fd.append('chat_id', tg.chatId); fd.append('caption', caption || '');
    fd.append('document', new Blob([fs.readFileSync(file)]), path.basename(file));
    const r = await fetch('https://api.telegram.org/bot' + tg.botToken + '/sendDocument', { method: 'POST', body: fd, signal: AbortSignal.timeout(60000) });
    const j = await r.json().catch(() => ({}));
    return { ok: !!j.ok };
  } catch (_) { return { ok: false }; }
}
let autoBusy = false;
async function autoResignTick(manual) {
  if (autoBusy) return { ok: false, error: 'Déjà en cours.' };
  if (!manual && !ST.settings.autoResign) return null;
  const last = ST.history[0];
  if (!last) return { ok: false, error: 'Aucune génération précédente.' };
  if (!ST.last) ST.last = { appleId: last.appleId, udid: last.udid, bundleId: last.bundleId };
  if (!manual) {
    const age = Date.now() - Date.parse(last.date);
    if (age < 6 * 24 * 3600 * 1000) return null;
  }
  if (job.proc) return { ok: false, error: 'Une génération est déjà en cours.' };
  const acct = ST.last.appleId;
  if (!savedAccounts().includes(String(acct).toLowerCase())) {
    if (ST.settings.telegram.botToken && ST.settings.telegram.chatId) await tgSend('🔑 Reconnexion nécessaire : la session Apple n\'est plus enregistrée. Ouvre le site pour régénérer ton certificat.');
    ST.settings.autoLast = { at: new Date().toISOString(), result: 'reconnexion nécessaire' }; saveState();
    return { ok: false, error: 'Reconnexion nécessaire : aucune session Apple enregistrée.' };
  }
  autoBusy = true;
  try {
    const before = ST.history.length;
    startJob({ appleId: acct, password: '', udid: ST.last.udid, bundleId: ST.last.bundleId, force: false, revoke: false, p12Password: '' });
    const t0 = Date.now();
    while (job.proc && Date.now() - t0 < 180000) await new Promise(r => setTimeout(r, 1500));
    if (job.state === 'need2fa') { try { job.proc && job.proc.kill('SIGTERM'); } catch (_) {} }
    const ok = job.state === 'done' && ST.history.length > before;
    let sent = false;
    if (ok && ST.settings.telegram.botToken && ST.settings.telegram.chatId) {
      const h = ST.history[0];
      sent = (await tgSendDoc(path.join(HIST_DIR, h.id, 'esign.zip'), 'Nouveau certificat ESign (expire le ' + parisDate(h.expires) + ')')).ok;
    } else if (!ok && ST.settings.telegram.botToken && ST.settings.telegram.chatId) {
      await tgSend('⚠️ La re-signature automatique a échoué' + (job.state === 'need2fa' ? ' (code 2FA demandé)' : '') + '. Ouvre le site.');
    }
    ST.settings.autoLast = { at: new Date().toISOString(), result: ok ? ('ok' + (sent ? ', zip envoyé sur Telegram' : '')) : 'échec' }; saveState();
    return { ok, state: job.state, telegram: sent };
  } finally { autoBusy = false; }
}
setInterval(() => { autoResignTick(false).catch(() => {}); }, 60 * 60 * 1000).unref();

// ---------- Bot Telegram (long polling) ----------
let botState = { running: false, offset: 0, lastError: null };
function botConfigured() { const t = ST.settings.telegram; return !!(t.botToken && t.chatId); }
async function tgApi(method, payload) {
  const t = ST.settings.telegram;
  const r = await fetch('https://api.telegram.org/bot' + t.botToken + '/' + method, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload || {}), signal: AbortSignal.timeout(40000) });
  return r.json();
}
function statusText() {
  const h = ST.history[0];
  if (!h) return 'Aucun certificat généré.';
  const left = h.expires ? Date.parse(h.expires) - Date.now() : null;
  return 'Dernier certificat : ' + h.bundleId + '\nCréé : ' + parisDate(h.date) + (h.expires ? '\nExpire : ' + parisDate(h.expires) + (left > 0 ? ' (dans ' + Math.round(left / 3600000) + ' h)' : ' (expiré)') : '');
}
async function handleBotMessage(m) {
  const chatId = String(m.chat && m.chat.id);
  if (chatId !== String(ST.settings.telegram.chatId)) return; // uniquement le chat configuré
  const text = String(m.text || '').trim().split('@')[0].toLowerCase();
  const reply = (t) => tgApi('sendMessage', { chat_id: chatId, text: t });
  if (/pass|mdp|mot de passe/i.test(text) && !text.startsWith('/')) return reply("Je n'accepte jamais de mot de passe par Telegram. Utilise le site.");
  if (text === '/status') return reply(statusText() + '\nSession Apple enregistrée : ' + (ST.last && savedAccounts().includes(String(ST.last.appleId).toLowerCase()) ? 'oui' : 'non'));
  if (text === '/expire') { const h = ST.history[0]; return reply(h && h.expires ? 'Expiration : ' + parisDate(h.expires) : 'Aucun certificat.'); }
  if (text === '/zip') {
    const h = ST.history[0]; if (!h) return reply('Aucun zip.');
    const f = path.join(HIST_DIR, h.id, 'esign.zip'); if (!fs.existsSync(f)) return reply('Zip introuvable.');
    const r = await tgSendDoc(f, 'Dernier zip ESign'); if (!r.ok) return reply('Envoi impossible.');
    return;
  }
  if (text === '/renew') {
    if (!ST.last || !savedAccounts().includes(String(ST.last.appleId).toLowerCase())) return reply('Aucune session Apple valide. Va sur le site pour te reconnecter (ne m\'envoie pas ton mot de passe).');
    await reply('Renouvellement en cours…');
    const r = await autoResignTick(true);
    return reply(r && r.ok ? 'C\'est fait. Envoie /zip pour recevoir le nouveau zip.' : 'Échec : ' + ((r && r.error) || 'voir le site'));
  }
  return reply('Commandes : /status, /expire, /zip, /renew. Je ne demande jamais de mot de passe.');
}
async function botLoop() {
  if (botState.running) return;
  botState.running = true;
  while (botConfigured()) {
    try {
      const j = await tgApi('getUpdates', { offset: botState.offset, timeout: 25, allowed_updates: ['message'] });
      if (j.ok) for (const u of j.result) { botState.offset = u.update_id + 1; if (u.message) await handleBotMessage(u.message).catch(() => {}); }
      else { botState.lastError = j.description || 'erreur'; await new Promise(r => setTimeout(r, 30000)); }
    } catch (e) { botState.lastError = 'réseau'; await new Promise(r => setTimeout(r, 15000)); }
  }
  botState.running = false;
}
setInterval(() => { if (botConfigured() && !botState.running) botLoop().catch(() => {}); }, 60 * 1000).unref();
setTimeout(() => { if (botConfigured() && !botState.running) botLoop().catch(() => {}); }, 5000).unref();

// ---------- limites App IDs / apps actives ----------
function appIdLimits() {
  const since = Date.now() - 7 * 24 * 3600 * 1000;
  const recent = ST.history.filter(h => Date.parse(h.date) >= since);
  const ids = new Map();
  for (const h of recent) { const k = h.bundleId; if (!ids.has(k) || Date.parse(h.date) < ids.get(k)) ids.set(k, Date.parse(h.date)); }
  const releases = [...ids.values()].map(t => t + 7 * 24 * 3600 * 1000).sort((a, b) => a - b);
  return { used: ids.size, max: 10, remaining: Math.max(0, 10 - ids.size), nextRelease: releases.length ? new Date(releases[0]).toISOString() : null,
    nextReleaseParis: releases.length ? parisDate(new Date(releases[0]).toISOString()) : null, source: 'historique local' };
}
function activeApps() {
  const now = Date.now();
  const seen = new Map();
  for (const h of ST.history) {
    if (!h.expires || Date.parse(h.expires) <= now) continue;
    const k = h.bundleId + '|' + h.udid;
    if (!seen.has(k)) seen.set(k, h);
  }
  const list = [...seen.values()].map(h => ({ id: h.id, bundleId: h.bundleId, udid: h.udid, date: h.date, expires: h.expires, expiresParis: parisDate(h.expires) }));
  const byOld = [...list].sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
  return { active: list, count: list.length, max: 3, suggestion: list.length >= 3 ? byOld[0] : null };
}

// ---------- état Apple / système ----------
async function appleStatus() {
  try {
    const r = await fetch('https://www.apple.com/support/systemstatus/data/developer/system_status_en_US.js', { signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    let txt = await r.text();
    txt = txt.replace(/^\uFEFF/, '').trim().replace(/^jsonCallback\(/, '').replace(/\);?$/, '');
    const j = JSON.parse(txt);
    const svc = (j.services || []).map(s => ({ name: s.serviceName, events: (s.events || []).filter(e => !e.epochEndDate || e.epochEndDate > Date.now()).map(e => e.statusType + ' : ' + e.message) }));
    return { ok: true, services: svc };
  } catch (e) {
    try {
      const r = await fetch('https://www.apple.com/support/systemstatus/', { method: 'HEAD', signal: AbortSignal.timeout(10000) });
      return { ok: false, reachable: r.ok, error: 'Données détaillées indisponibles (' + e.message + ').' };
    } catch (_) { return { ok: false, reachable: false, error: 'Page de statut Apple injoignable depuis ce serveur.' }; }
  }
}

server.listen(PORT, HOST, () => console.log('Outil ESign sur http://' + HOST + ':' + PORT));
