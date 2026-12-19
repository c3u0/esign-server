// Outils cert.fish intégrés à WVX Cert :
// 1) Inspecteur de certificat (.p12 / .mobileprovision / .zip) + vérification OCSP Apple en direct
// 2) Signeur d'IPA (.p12 + .mobileprovision ou .zip + .ipa -> IPA signée + lien OTA itms-services://)
// Hygiène stricte : aucune clé privée (.p12 / key.pem) ni mot de passe n'est jamais journalisé ou conservé.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const SIGNED_TTL_MS = 15 * 60 * 1000; // Les IPA signées temporaires expirent après 15 min
const MAX_SIGNED_FILES = 6;

// ---- Parseur multipart/form-data sans dépendance externe ----
function parseMultipart(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const ct = String(req.headers['content-type'] || '');
    const bm = ct.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
    if (!bm) {
      const err = new Error('En-tête multipart/form-data invalide (boundary manquant).');
      err.status = 400;
      return reject(err);
    }
    const boundary = Buffer.from('--' + (bm[1] || bm[2]));
    const chunks = [];
    let total = 0;
    let failed = false;

    req.on('data', (c) => {
      if (failed) return;
      total += c.length;
      if (total > maxBytes) {
        failed = true;
        const err = new Error('Fichier trop volumineux (limite : ' + Math.round(maxBytes / (1024 * 1024)) + ' Mo).');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(c);
    });

    req.on('error', (e) => { if (!failed) { failed = true; reject(e); } });
    req.on('end', () => {
      if (failed) return;
      try {
        const buf = Buffer.concat(chunks);
        const fields = {};
        const files = {};
        const sep = Buffer.from('\r\n\r\n');
        let pos = buf.indexOf(boundary);
        while (pos >= 0) {
          pos += boundary.length;
          if (buf[pos] === 0x2d && buf[pos + 1] === 0x2d) break; // -- final
          if (buf[pos] === 0x0d && buf[pos + 1] === 0x0a) pos += 2;
          const nextPos = buf.indexOf(boundary, pos);
          if (nextPos < 0) break;
          let partEnd = nextPos;
          if (buf[partEnd - 2] === 0x0d && buf[partEnd - 1] === 0x0a) partEnd -= 2;
          const hdrEnd = buf.indexOf(sep, pos);
          if (hdrEnd < 0 || hdrEnd >= partEnd) { pos = nextPos; continue; }
          const hdrStr = buf.subarray(pos, hdrEnd).toString('utf8');
          const body = buf.subarray(hdrEnd + 4, partEnd);
          const nm = hdrStr.match(/name="([^"]+)"/i);
          const fnm = hdrStr.match(/filename="([^"]*)"/i);
          if (nm) {
            const key = nm[1];
            if (fnm) {
              if (body.length > 0) {
                files[key] = { filename: path.basename(fnm[1] || 'file'), buffer: body };
              }
            } else {
              fields[key] = body.toString('utf8');
            }
          }
          pos = nextPos;
        }
        resolve({ fields, files });
      } catch (e) {
        const err = new Error('Impossible de lire les fichiers envoyés.');
        err.status = 400;
        reject(err);
      }
    });
  });
}

function xmlUnesc(s) {
  return String(s || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function xmlEsc(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function normalizeSerial(raw) {
  const s = String(raw || '').trim().replace(/^serial=/i, '').replace(/[:\s]/g, '').toUpperCase().replace(/^0+/, '');
  return s || '0';
}

function parseSubjectField(subject, key) {
  const re = new RegExp('(?:^|\\n)' + key + '=([^\\n]+)');
  const m = String(subject || '').match(re);
  return m ? m[1].replace(/\\,/g, ',').trim() : null;
}

// Exécute openssl pkcs12 avec -legacy puis sans -legacy (OpenSSL 3 / Debian 13), mot de passe via env: ou pass:
function runOpensslPkcs12(args, password) {
  const pw = String(password || '');
  const env = Object.assign({}, process.env, { WVX_TOOL_PW: pw });
  const passArg = pw ? 'env:WVX_TOOL_PW' : 'pass:';
  const fullArgs = args.map((a) => (a === '__PASS__' ? passArg : a));
  const tries = [['pkcs12', '-legacy'].concat(fullArgs), ['pkcs12'].concat(fullArgs)];
  let lastErr = '';
  for (const a of tries) {
    try {
      return execFileSync('openssl', a, { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000, maxBuffer: 4 * 1024 * 1024 });
    } catch (e) {
      lastErr = (e.stderr && e.stderr.toString().trim()) || e.message;
    }
  }
  const err = new Error(lastErr || 'Échec lecture .p12');
  err.isPasswordError = /mac verify error|invalid password|bad decrypt|wrong password|pkcs12/i.test(lastErr);
  throw err;
}

function extractP12AndProfileFromZip(zipBuf, tmpDir) {
  const zipPath = path.join(tmpDir, 'input.zip');
  const extDir = path.join(tmpDir, 'unzipped');
  fs.writeFileSync(zipPath, zipBuf, { mode: 0o600 });
  fs.mkdirSync(extDir, { recursive: true, mode: 0o700 });
  execFileSync('unzip', ['-q', '-o', zipPath, '-d', extDir], { timeout: 15000, stdio: 'ignore' });

  let p12Buf = null;
  let profileBuf = null;
  let pwHint = null;

  function walk(dir, depth) {
    if (depth > 4) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '__MACOSX' || ent.name.startsWith('._')) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        const low = ent.name.toLowerCase();
        if (!p12Buf && low.endsWith('.p12')) {
          p12Buf = fs.readFileSync(full);
        } else if (!profileBuf && low.endsWith('.mobileprovision')) {
          profileBuf = fs.readFileSync(full);
        } else if (!pwHint && (low.includes('password') || low.includes('mot-de-passe') || low === 'pass.txt')) {
          try {
            const txt = fs.readFileSync(full, 'utf8').trim();
            if (txt.length > 0 && txt.length <= 64 && !/pas de mot de passe|laisse le champ vide/i.test(txt)) {
              const m = txt.match(/:\s*(\S+)$/);
              pwHint = m ? m[1] : (txt.includes(' ') ? null : txt);
            }
          } catch (_) {}
        }
      }
    }
  }
  walk(extDir, 0);
  return { p12Buf, profileBuf, pwHint };
}

function inspectCertPem(certPem) {
  const x509 = new crypto.X509Certificate(certPem);
  const commonName = parseSubjectField(x509.subject, 'CN');
  const organization = parseSubjectField(x509.subject, 'O');
  const ou = parseSubjectField(x509.subject, 'OU');
  const serial = normalizeSerial(x509.serialNumber);
  const notBefore = new Date(x509.validFrom).toISOString();
  const notAfter = new Date(x509.validTo).toISOString();
  const isExpired = new Date(notAfter).getTime() < Date.now();

  let certType = 'Inconnu';
  if (/Apple Development|iPhone Developer/i.test(commonName || '')) certType = 'Development';
  else if (/Apple Distribution|iPhone Distribution/i.test(commonName || '')) certType = 'Distribution';

  let ocspUri = null;
  let caIssuerUri = null;
  try {
    const u = execFileSync('openssl', ['x509', '-noout', '-ocsp_uri'], {
      input: certPem, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'], timeout: 8000,
    }).trim();
    if (/^https?:\/\//i.test(u)) ocspUri = u.split(/\r?\n/)[0].trim();
  } catch (_) {}

  try {
    const txt = execFileSync('openssl', ['x509', '-noout', '-text'], {
      input: certPem, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'], timeout: 8000, maxBuffer: 2 * 1024 * 1024,
    });
    const cm = txt.match(/CA Issuers\s*-\s*URI:(https?:\/\/\S+)/i);
    if (cm) caIssuerUri = cm[1].trim();
  } catch (_) {}

  return { commonName, organization, teamIdFromCert: ou, serial, notBefore, notAfter, isExpired, certType, ocspUri, caIssuerUri };
}

async function queryAppleOcspForPem(certPem, ocspUri, caIssuerUri, caCacheDir, tmpDir) {
  if (!ocspUri || !caIssuerUri) {
    return { status: 'unknown', revokedAt: null, reason: 'URI OCSP Apple absente (certificat non-Apple ou auto-signé)' };
  }
  fs.mkdirSync(caCacheDir, { recursive: true, mode: 0o700 });
  const hash = crypto.createHash('sha256').update(caIssuerUri).digest('hex').slice(0, 12);
  const issuerPath = path.join(caCacheDir, hash + '.pem');
  if (!fs.existsSync(issuerPath) || fs.statSync(issuerPath).size < 100) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 12000);
    try {
      const res = await fetch(caIssuerUri, { signal: ctrl.signal });
      if (!res.ok) throw new Error('CA Apple HTTP ' + res.status);
      const buf = Buffer.from(await res.arrayBuffer());
      const pem = buf.toString('utf8', 0, 32).includes('-----BEGIN CERTIFICATE-----')
        ? buf.toString('utf8')
        : execFileSync('openssl', ['x509', '-inform', 'DER', '-outform', 'PEM'], {
            input: buf, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 8000,
          });
      const tmp = issuerPath + '.tmp.' + process.pid;
      fs.writeFileSync(tmp, pem, { mode: 0o600 });
      fs.renameSync(tmp, issuerPath);
    } finally {
      clearTimeout(t);
    }
  }

  const certFile = path.join(tmpDir, 'ocsp-cert.pem');
  fs.writeFileSync(certFile, certPem, { mode: 0o600 });
  try {
    const out = execFileSync(
      'openssl',
      ['ocsp', '-issuer', issuerPath, '-cert', certFile, '-url', ocspUri, '-noverify', '-no_nonce', '-timeout', '10'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000 }
    );
    if (/:\s*good\b/i.test(out)) return { status: 'signed', revokedAt: null, reason: null };
    if (/:\s*revoked\b/i.test(out)) {
      let revokedAt = null;
      const rm = out.match(/Revocation Time:\s*(.+)/i);
      if (rm) {
        const d = new Date(rm[1].trim());
        if (!isNaN(d.getTime())) revokedAt = d.toISOString();
      }
      return { status: 'revoked', revokedAt, reason: null };
    }
    return { status: 'unknown', revokedAt: null, reason: 'Réponse OCSP inattendue' };
  } catch (e) {
    const msg = ((e.stdout && e.stdout.toString()) || '') + ' ' + ((e.stderr && e.stderr.toString()) || '');
    if (/:\s*revoked\b/i.test(msg)) {
      let revokedAt = null;
      const rm = msg.match(/Revocation Time:\s*(.+)/i);
      if (rm) {
        const d = new Date(rm[1].trim());
        if (!isNaN(d.getTime())) revokedAt = d.toISOString();
      }
      return { status: 'revoked', revokedAt, reason: null };
    }
    return { status: 'unknown', revokedAt: null, reason: 'Serveur OCSP Apple injoignable' };
  }
}

function parseMobileprovisionFull(profileBuf, tmpDir) {
  let xml = '';
  const sIdx = profileBuf.indexOf(Buffer.from('<plist'));
  const eIdx = profileBuf.indexOf(Buffer.from('</plist>'));
  if (sIdx >= 0 && eIdx > sIdx) {
    xml = profileBuf.subarray(sIdx, eIdx + 8).toString('utf8');
  } else {
    const profPath = path.join(tmpDir, 'in.mobileprovision');
    fs.writeFileSync(profPath, profileBuf, { mode: 0o600 });
    try {
      const out = execFileSync('openssl', ['smime', '-inform', 'DER', '-verify', '-noverify', '-in', profPath], {
        stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000, maxBuffer: 4 * 1024 * 1024,
      });
      const si = out.indexOf(Buffer.from('<plist'));
      const ei = out.indexOf(Buffer.from('</plist>'));
      if (si >= 0 && ei > si) xml = out.subarray(si, ei + 8).toString('utf8');
    } catch (_) {}
  }
  if (!xml) throw new Error('Fichier .mobileprovision invalide (plist introuvable).');

  const str = (k) => {
    const m = xml.match(new RegExp('<key>' + k + '<\\/key>\\s*<string>([\\s\\S]*?)<\\/string>'));
    return m ? xmlUnesc(m[1]).trim() : null;
  };
  const date = (k) => {
    const m = xml.match(new RegExp('<key>' + k + '<\\/key>\\s*<date>([^<]+)<\\/date>'));
    return m ? m[1].trim() : null;
  };
  const strArray = (k) => {
    const m = xml.match(new RegExp('<key>' + k + '<\\/key>\\s*<array>([\\s\\S]*?)<\\/array>'));
    if (!m) return [];
    const out = [];
    for (const sm of m[1].matchAll(/<string>([^<]+)<\/string>/g)) out.push(xmlUnesc(sm[1]).trim());
    return out;
  };

  const name = str('Name');
  const teamName = str('TeamName');
  const teamIds = strArray('TeamIdentifier');
  const teamId = teamIds[0] || null;
  const creationDate = date('CreationDate');
  const expirationDate = date('ExpirationDate');
  const isExpired = expirationDate ? (new Date(expirationDate).getTime() < Date.now()) : false;
  const provisionsAllDevices = /<key>ProvisionsAllDevices<\/key>\s*<true\s*\/>/.test(xml);
  const devices = strArray('ProvisionedDevices');
  const ppqCheck = /<key>PPQCheck<\/key>\s*<true\s*\/>/.test(xml);

  // Entitlements
  const entMatch = xml.match(/<key>Entitlements<\/key>\s*<dict>([\s\S]*?)<\/dict>/);
  const entitlements = [];
  let appId = null;
  let getTaskAllow = false;
  if (entMatch) {
    const entXml = entMatch[1];
    const aid = entXml.match(/<key>application-identifier<\/key>\s*<string>([^<]+)<\/string>/);
    if (aid) appId = xmlUnesc(aid[1]).trim();
    getTaskAllow = /<key>get-task-allow<\/key>\s*<true\s*\/>/.test(entXml);
    for (const km of entXml.matchAll(/<key>([^<]+)<\/key>/g)) {
      const k = km[1].trim();
      if (!entitlements.includes(k)) entitlements.push(k);
    }
  }

  let profileType = 'App Store';
  if (provisionsAllDevices) profileType = 'Enterprise';
  else if (devices.length > 0 && getTaskAllow) profileType = 'Development';
  else if (devices.length > 0) profileType = 'Ad-Hoc';

  // Certificats embarqués (DeveloperCertificates)
  const embeddedCerts = [];
  const dcMatch = xml.match(/<key>DeveloperCertificates<\/key>\s*<array>([\s\S]*?)<\/array>/);
  if (dcMatch) {
    for (const dm of dcMatch[1].matchAll(/<data>([\s\S]*?)<\/data>/g)) {
      const b64 = dm[1].replace(/\s+/g, '');
      if (!b64) continue;
      const pem = '-----BEGIN CERTIFICATE-----\n' + b64.replace(/(.{64})/g, '$1\n').trim() + '\n-----END CERTIFICATE-----\n';
      try {
        const info = inspectCertPem(pem);
        embeddedCerts.push({ pem, info });
      } catch (_) {}
    }
  }

  return {
    name,
    teamName,
    teamId,
    appId,
    bundleId: appId && teamId && appId.startsWith(teamId + '.') ? appId.slice(teamId.length + 1) : appId,
    profileType,
    creationDate,
    expirationDate,
    isExpired,
    provisionsAllDevices,
    ppqCheck,
    deviceCount: devices.length,
    devices,
    entitlements,
    embeddedCerts,
  };
}

// ---- OUTIL 1 : Inspection complète .p12 / .mobileprovision / .zip + OCSP Apple ----
async function inspectCertificateFiles({ p12Buf, profileBuf, zipBuf, password, persistDir }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wvx-inspect-'));
  const caCacheDir = path.join(persistDir, 'apple-ca-cache');
  try {
    let pw = String(password || '');
    if (zipBuf) {
      const ex = extractP12AndProfileFromZip(zipBuf, tmpDir);
      if (!p12Buf && ex.p12Buf) p12Buf = ex.p12Buf;
      if (!profileBuf && ex.profileBuf) profileBuf = ex.profileBuf;
      if (!pw && ex.pwHint) pw = ex.pwHint;
    }

    if (!p12Buf && !profileBuf) {
      const err = new Error('Envoie au moins un fichier .p12, un .mobileprovision, ou un .zip contenant les deux.');
      err.status = 400;
      throw err;
    }

    let p12Result = null;
    if (p12Buf) {
      const p12Path = path.join(tmpDir, 'cert.p12');
      fs.writeFileSync(p12Path, p12Buf, { mode: 0o600 });
      try {
        const certsPem = runOpensslPkcs12(['-in', p12Path, '-passin', '__PASS__', '-clcerts', '-nokeys'], pw);
        const cm = certsPem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
        if (!cm) throw new Error('Aucun certificat X.509 trouvé dans ce fichier .p12.');
        const certPem = cm[0] + '\n';
        const info = inspectCertPem(certPem);
        const ocsp = await queryAppleOcspForPem(certPem, info.ocspUri, info.caIssuerUri, caCacheDir, tmpDir);
        let status = ocsp.status;
        if (status !== 'revoked' && info.isExpired) status = 'expired';
        p12Result = {
          validPassword: true,
          commonName: info.commonName,
          organization: info.organization,
          teamId: info.teamIdFromCert,
          serial: info.serial,
          notBefore: info.notBefore,
          notAfter: info.notAfter,
          isExpired: info.isExpired,
          certType: info.certType,
          status,
          revokedAt: ocsp.revokedAt,
          ocspReason: ocsp.reason,
        };
      } catch (e) {
        if (e.isPasswordError) {
          p12Result = {
            validPassword: false,
            error: pw
              ? 'Mot de passe .p12 incorrect.'
              : 'Ce fichier .p12 est protégé par un mot de passe : saisis-le ci-dessus.',
          };
        } else {
          throw e;
        }
      }
    }

    let profileResult = null;
    if (profileBuf) {
      const prof = parseMobileprovisionFull(profileBuf, tmpDir);
      let profOcsp = null;
      if (!p12Result && prof.embeddedCerts.length > 0) {
        const first = prof.embeddedCerts[0];
        const o = await queryAppleOcspForPem(first.pem, first.info.ocspUri, first.info.caIssuerUri, caCacheDir, tmpDir);
        let st = o.status;
        if (st !== 'revoked' && (first.info.isExpired || prof.isExpired)) st = 'expired';
        profOcsp = {
          status: st,
          revokedAt: o.revokedAt,
          reason: o.reason,
          commonName: first.info.commonName,
          serial: first.info.serial,
          certExpires: first.info.notAfter,
        };
      }
      profileResult = {
        name: prof.name,
        teamName: prof.teamName,
        teamId: prof.teamId,
        appId: prof.appId,
        bundleId: prof.bundleId,
        profileType: prof.profileType,
        creationDate: prof.creationDate,
        expirationDate: prof.expirationDate,
        isExpired: prof.isExpired,
        provisionsAllDevices: prof.provisionsAllDevices,
        ppqCheck: prof.ppqCheck,
        deviceCount: prof.deviceCount,
        devices: prof.devices,
        entitlements: prof.entitlements,
        embeddedCertSerials: prof.embeddedCerts.map((c) => c.info.serial),
        ocsp: profOcsp,
      };
    }

    let pairMatch = null;
    if (p12Result && p12Result.validPassword && profileResult) {
      pairMatch = profileResult.embeddedCertSerials.includes(p12Result.serial);
    }

    return {
      ok: true,
      checkedAt: new Date().toISOString(),
      p12: p12Result,
      profile: profileResult,
      pairMatch,
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

// ---- OUTIL 2 : Signeur d'IPA temporaire (plumesign) + manifest OTA ----
function createSignedStore() {
  const dir = path.join(os.tmpdir(), 'wvx-signed-ipas');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const entries = new Map(); // token -> { ipaPath, bundleId, name, version, createdAt }

  function prune() {
    const now = Date.now();
    for (const [tok, ent] of entries) {
      if (now - ent.createdAt > SIGNED_TTL_MS || !fs.existsSync(ent.ipaPath)) {
        try { fs.unlinkSync(ent.ipaPath); } catch (_) {}
        entries.delete(tok);
      }
    }
    while (entries.size > MAX_SIGNED_FILES) {
      const oldestKey = entries.keys().next().value;
      const old = entries.get(oldestKey);
      if (old) { try { fs.unlinkSync(old.ipaPath); } catch (_) {} }
      entries.delete(oldestKey);
    }
  }

  setInterval(prune, 5 * 60 * 1000).unref();

  function put(srcIpaPath, meta) {
    prune();
    const token = crypto.randomBytes(16).toString('hex');
    const dstPath = path.join(dir, token + '.ipa');
    fs.copyFileSync(srcIpaPath, dstPath);
    fs.chmodSync(dstPath, 0o600);
    const entry = {
      token,
      ipaPath: dstPath,
      bundleId: meta.bundleId || 'app.wvx.signed',
      name: meta.name || 'App signée',
      version: meta.version || '1.0',
      sizeBytes: fs.statSync(dstPath).size,
      createdAt: Date.now(),
      expiresAt: new Date(Date.now() + SIGNED_TTL_MS).toISOString(),
    };
    entries.set(token, entry);
    return entry;
  }

  function get(token) {
    if (!/^[0-9a-f]{32}$/.test(String(token || ''))) return null;
    const ent = entries.get(token);
    if (!ent) return null;
    if (Date.now() - ent.createdAt > SIGNED_TTL_MS || !fs.existsSync(ent.ipaPath)) {
      try { fs.unlinkSync(ent.ipaPath); } catch (_) {}
      entries.delete(token);
      return null;
    }
    return ent;
  }

  function buildOtaManifest(entry, ipaDownloadUrl) {
    return '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
      '<plist version="1.0"><dict>\n' +
      '<key>items</key><array><dict>\n' +
      '  <key>assets</key><array><dict>\n' +
      '    <key>kind</key><string>software-package</string>\n' +
      '    <key>url</key><string>' + xmlEsc(ipaDownloadUrl) + '</string>\n' +
      '  </dict></array>\n' +
      '  <key>metadata</key><dict>\n' +
      '    <key>bundle-identifier</key><string>' + xmlEsc(entry.bundleId) + '</string>\n' +
      '    <key>bundle-version</key><string>' + xmlEsc(entry.version) + '</string>\n' +
      '    <key>kind</key><string>software</string>\n' +
      '    <key>title</key><string>' + xmlEsc(entry.name) + '</string>\n' +
      '  </dict>\n' +
      '</dict></array>\n' +
      '</dict></plist>\n';
  }

  return { put, get, buildOtaManifest };
}

// Parseur minimal de plist binaire (bplist00) : chaînes, entiers, booléens, tableaux, dictionnaires.
function parseBinaryPlist(buf) {
  if (buf.length < 40 || buf.toString('latin1', 0, 8) !== 'bplist00') return null;
  const t = buf.length - 32;
  const offSize = buf[t + 6];
  const refSize = buf[t + 7];
  const numObjects = Number(buf.readBigUInt64BE(t + 8));
  const topObject = Number(buf.readBigUInt64BE(t + 16));
  const offTable = Number(buf.readBigUInt64BE(t + 24));
  const readN = (pos, n) => { let v = 0; for (let i = 0; i < n; i++) v = v * 256 + buf[pos + i]; return v; };
  const offsets = [];
  for (let i = 0; i < numObjects; i++) offsets.push(readN(offTable + i * offSize, offSize));
  const depthGuard = { n: 0 };
  function lenAt(pos, info) {
    if (info !== 0x0f) return { len: info, start: pos + 1 };
    const ib = buf[pos + 1];
    const n = 1 << (ib & 0x0f);
    return { len: readN(pos + 2, n), start: pos + 2 + n };
  }
  function obj(ref) {
    if (++depthGuard.n > 200000) throw new Error('bplist trop complexe');
    const pos = offsets[ref];
    const marker = buf[pos];
    const type = marker >> 4, info = marker & 0x0f;
    if (marker === 0x08) return false;
    if (marker === 0x09) return true;
    if (type === 0x1) return readN(pos + 1, 1 << info);
    if (type === 0x5) { const { len, start } = lenAt(pos, info); return buf.toString('latin1', start, start + len); }
    if (type === 0x6) {
      const { len, start } = lenAt(pos, info);
      const b = Buffer.from(buf.subarray(start, start + len * 2));
      b.swap16();
      return b.toString('utf16le');
    }
    if (type === 0xa) {
      const { len, start } = lenAt(pos, info);
      const arr = [];
      for (let i = 0; i < len; i++) arr.push(obj(readN(start + i * refSize, refSize)));
      return arr;
    }
    if (type === 0xd) {
      const { len, start } = lenAt(pos, info);
      const d = {};
      for (let i = 0; i < len; i++) {
        const k = obj(readN(start + i * refSize, refSize));
        d[String(k)] = obj(readN(start + (len + i) * refSize, refSize));
      }
      return d;
    }
    return null;
  }
  return obj(topObject);
}

function readIpaAppMeta(ipaPath, tmpDir) {
  try {
    const listOut = execFileSync('unzip', ['-Z1', ipaPath], { encoding: 'utf8', timeout: 10000 });
    const infoEntry = listOut.split(/\r?\n/).find((l) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(l.trim()));
    if (!infoEntry) return {};
    const plistBuf = execFileSync('unzip', ['-p', ipaPath, infoEntry.trim()], { timeout: 10000, maxBuffer: 2 * 1024 * 1024 });
    const bp = parseBinaryPlist(plistBuf);
    if (bp && typeof bp === 'object') {
      const s = (k) => (typeof bp[k] === 'string' && bp[k].trim() ? bp[k].trim() : null);
      return {
        bundleId: s('CFBundleIdentifier'),
        name: s('CFBundleDisplayName') || s('CFBundleName'),
        version: s('CFBundleShortVersionString') || s('CFBundleVersion'),
      };
    }
    const xml = plistBuf.toString('utf8');
    if (!xml.includes('<plist')) return {};
    const str = (k) => {
      const m = xml.match(new RegExp('<key>' + k + '<\\/key>\\s*<string>([^<]+)<\\/string>'));
      return m ? xmlUnesc(m[1]).trim() : null;
    };
    return {
      bundleId: str('CFBundleIdentifier'),
      name: str('CFBundleDisplayName') || str('CFBundleName'),
      version: str('CFBundleShortVersionString') || str('CFBundleVersion'),
    };
  } catch (_) {
    return {};
  }
}

async function signIpaWithCert({ p12Buf, profileBuf, zipBuf, ipaBuf, password, customBundleId, customName, binPath, signedStore }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wvx-sign-'));
  try {
    let pw = String(password || '');
    if (zipBuf) {
      const ex = extractP12AndProfileFromZip(zipBuf, tmpDir);
      if (!p12Buf && ex.p12Buf) p12Buf = ex.p12Buf;
      if (!profileBuf && ex.profileBuf) profileBuf = ex.profileBuf;
      if (!pw && ex.pwHint) pw = ex.pwHint;
    }
    if (!p12Buf || !profileBuf) {
      const err = new Error('Fournis un .zip contenant .p12 + .mobileprovision, ou les deux fichiers séparément.');
      err.status = 400;
      throw err;
    }
    if (!ipaBuf || ipaBuf.length < 100) {
      const err = new Error('Fichier .ipa manquant ou invalide.');
      err.status = 400;
      throw err;
    }

    const p12Path = path.join(tmpDir, 'cert.p12');
    const profPath = path.join(tmpDir, 'profile.mobileprovision');
    const certPemPath = path.join(tmpDir, 'cert.pem');
    const keyPemPath = path.join(tmpDir, 'key.pem');
    const inIpaPath = path.join(tmpDir, 'in.ipa');
    const outIpaPath = path.join(tmpDir, 'signed.ipa');

    fs.writeFileSync(p12Path, p12Buf, { mode: 0o600 });
    fs.writeFileSync(profPath, profileBuf, { mode: 0o600 });
    fs.writeFileSync(inIpaPath, ipaBuf, { mode: 0o600 });

    // Extrait cert.pem et key.pem (OpenSSL 3 -legacy + env/pass)
    let certPem, keyPem;
    try {
      certPem = runOpensslPkcs12(['-in', p12Path, '-passin', '__PASS__', '-clcerts', '-nokeys'], pw);
      keyPem = runOpensslPkcs12(['-in', p12Path, '-passin', '__PASS__', '-nocerts', '-nodes'], pw);
    } catch (e) {
      const err = new Error(e.isPasswordError ? 'Mot de passe .p12 incorrect.' : ('Impossible de lire le .p12 : ' + e.message));
      err.status = 400;
      throw err;
    }

    const cm = certPem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    const km = keyPem.match(/-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA )?PRIVATE KEY-----/);
    if (!cm || !km) {
      const err = new Error('Le fichier .p12 ne contient pas de paire certificat + clé privée valide.');
      err.status = 400;
      throw err;
    }
    fs.writeFileSync(certPemPath, cm[0] + '\n', { mode: 0o600 });
    fs.writeFileSync(keyPemPath, km[0] + '\n', { mode: 0o600 });

    // Vérifie la correspondance .p12 <-> .mobileprovision avant de signer
    const certInfo = inspectCertPem(cm[0] + '\n');
    const profInfo = parseMobileprovisionFull(profileBuf, tmpDir);
    if (profInfo.embeddedCerts.length > 0 && !profInfo.embeddedCerts.some((c) => c.info.serial === certInfo.serial)) {
      const err = new Error('Le certificat .p12 ne correspond pas au fichier .mobileprovision fourni.');
      err.status = 400;
      throw err;
    }

    // Type de profil / OTA / Bundle ID explicite du profil
    const profileType = profInfo.profileType;
    const otaSupported = profileType === 'Ad-Hoc' || profileType === 'Enterprise';
    const profileAppId = profInfo.appId || null;
    const profileBundleId = profInfo.bundleId && !profInfo.bundleId.includes('*') ? profInfo.bundleId : null;

    // Lance plumesign sign
    const args = ['sign', '-p', inIpaPath, '--pem', certPemPath, '--pem', keyPemPath, '--provision', profPath, '-o', outIpaPath];
    let cleanBid = String(customBundleId || '').trim();
    let autoBundleIdApplied = false;
    if (!cleanBid && profileBundleId && /^[A-Za-z0-9.-]{3,100}$/.test(profileBundleId)) {
      cleanBid = profileBundleId;
      autoBundleIdApplied = true;
    }
    const cleanName = String(customName || '').trim();
    if (cleanBid && /^[A-Za-z0-9.-]{3,100}$/.test(cleanBid)) {
      args.push('--custom-identifier', cleanBid);
    }
    if (cleanName && cleanName.length <= 60 && !/[\r\n<>]/.test(cleanName)) {
      args.push('--custom-name', cleanName);
    }

    try {
      execFileSync(binPath, args, {
        env: { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: 'error' },
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 120000,
        maxBuffer: 4 * 1024 * 1024,
      });
    } catch (e) {
      const detail = ((e.stderr && e.stderr.toString().trim()) || (e.stdout && e.stdout.toString().trim()) || e.message).slice(0, 240);
      throw new Error('Signature IPA échouée : ' + detail);
    }

    if (!fs.existsSync(outIpaPath) || fs.statSync(outIpaPath).size < 100) {
      throw new Error('Le fichier IPA signé est manquant.');
    }

    const appMeta = readIpaAppMeta(outIpaPath, tmpDir);
    const stored = signedStore.put(outIpaPath, {
      bundleId: cleanBid || appMeta.bundleId || profInfo.bundleId || 'app.wvx.signed',
      name: cleanName || appMeta.name || 'App signée',
      version: appMeta.version || '1.0',
    });

    return {
      ok: true,
      token: stored.token,
      bundleId: stored.bundleId,
      name: stored.name,
      version: stored.version,
      sizeBytes: stored.sizeBytes,
      expiresAt: stored.expiresAt,
      teamName: profInfo.teamName || certInfo.organization || null,
      profileType,
      otaSupported,
      profileAppId,
      profileBundleId,
      autoBundleIdApplied,
    };
  } finally {
    // Suppression systématique de tous les fichiers temporaires (.p12, key.pem, cert.pem, input IPA)
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

module.exports = {
  parseBinaryPlist,
  parseMultipart,
  inspectCertificateFiles,
  createSignedStore,
  signIpaWithCert,
};
