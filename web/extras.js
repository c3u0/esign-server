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
function sessionState(req) {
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
    const j = JSON.parse(execFileSync('plutil', ['-convert', 'json', '-o', '-', f], { encoding: 'utf8' }));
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
    for (const legacy of [[], ['-legacy']]) {
      try {
        const pem = execFileSync('openssl', ['pkcs12', ...legacy, '-in', f, '-passin', 'file:' + pf, '-nodes'], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).toString();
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
async function inspectP12(buf, pw) {
  const x = p12Extract(buf, pw);
  if (!x) return { ok: false, error: 'Impossible d\'ouvrir le .p12 : mot de passe incorrect ou fichier invalide.' };
  try {
    const leaf = x.certs[0];
    const info = execFileSync('openssl', ['x509', '-noout', '-subject', '-issuer', '-startdate', '-enddate', '-serial'], { input: leaf, encoding: 'utf8' });
    const g = (k) => { const m = info.match(new RegExp('^' + k + '=(.*)$', 'm')); return m ? m[1].trim() : null; };
    const end = g('notAfter'); const endMs = end ? Date.parse(end + ' UTC') || Date.parse(end) : null;
    let ocsp = { status: 'unknown', detail: 'Émetteur absent du fichier, OCSP impossible.' };
    if (x.certs[1]) ocsp = await ocspCheck(leaf, x.certs[1]);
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
