// Vérificateur multi-portails en direct (lecture seule) du statut OCSP Apple des certificats publics.
// Ne stocke, n'héberge ni ne redistribue aucune clé privée (.p12) : inspecte uniquement les certificats
// X.509 publics (embedded.mobileprovision) + APIs publiques de statut, et interroge OCSP Apple.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { execFileSync } = require('child_process');

const APPS_JS_URL = 'https://website.khoindvn.io.vn/apps.js';
const WSF_PORTAL_URL = 'https://wsfteam.xyz/portal.html';
const SIDELOADING_API_URL = 'https://sideloading.net/api/certificates/list/all';
const CERTNEW_FREE_URL = 'https://certnew.com/free';
const MOBILE_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15';

const CACHE_TTL_MS = 15 * 60 * 1000;      // 15 minutes
const MANUAL_COOLDOWN_MS = 60 * 1000;     // 60 secondes entre deux rafraîchissements manuels
const CONCURRENCY = 4;
const REQ_TIMEOUT_MS = 15000;
const MAX_IPA_STREAM_BYTES = 25 * 1024 * 1024;

function writeJsonAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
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

async function fetchWithTimeout(url, opts, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || REQ_TIMEOUT_MS);
  const headers = Object.assign({ 'User-Agent': MOBILE_UA }, (opts && opts.headers) || {});
  try {
    const res = await fetch(url, Object.assign({ redirect: 'follow', signal: ctrl.signal }, opts || {}, { headers }));
    return { res, clear: () => clearTimeout(timer), abort: () => ctrl.abort() };
  } catch (e) {
    clearTimeout(timer);
    throw e;
  }
}

function xmlUnesc(s) {
  return String(s || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function plistString(xml, key) {
  const m = xml.match(new RegExp('<key>' + key + '<\\/key>\\s*<string>([\\s\\S]*?)<\\/string>'));
  return m ? xmlUnesc(m[1]).trim() : null;
}

function plistDate(xml, key) {
  const m = xml.match(new RegExp('<key>' + key + '<\\/key>\\s*<date>([^<]+)<\\/date>'));
  return m ? m[1].trim() : null;
}

function isEmbeddedProvisionPath(name) {
  return /^Payload\/[^/]+\.app\/embedded\.mobileprovision$/i.test(name);
}

function decompressZipEntry(compBuf, method) {
  if (method === 0) return compBuf;
  if (method === 8) return zlib.inflateRawSync(compBuf);
  throw new Error('Méthode ZIP non supportée : ' + method);
}

function findProvisionInZipTail(tailBuf, totalSize) {
  let eocdPos = -1;
  for (let i = tailBuf.length - 22; i >= 0; i--) {
    if (tailBuf.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) return null;
  const cdSize = tailBuf.readUInt32LE(eocdPos + 12);
  const cdOffset = tailBuf.readUInt32LE(eocdPos + 16);
  const tailStart = totalSize - tailBuf.length;
  if (cdOffset >= tailStart && cdOffset + cdSize <= totalSize) {
    const cdBuf = tailBuf.subarray(cdOffset - tailStart, cdOffset - tailStart + cdSize);
    return scanCentralDirectory(cdBuf);
  }
  return { needCdRange: { start: cdOffset, end: cdOffset + cdSize - 1 } };
}

function scanCentralDirectory(cdBuf) {
  let pos = 0;
  while (pos + 46 <= cdBuf.length) {
    if (cdBuf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = cdBuf.readUInt16LE(pos + 10);
    const compSize = cdBuf.readUInt32LE(pos + 20);
    const nameLen = cdBuf.readUInt16LE(pos + 28);
    const extraLen = cdBuf.readUInt16LE(pos + 30);
    const commentLen = cdBuf.readUInt16LE(pos + 32);
    const localOffset = cdBuf.readUInt32LE(pos + 42);
    const name = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    if (isEmbeddedProvisionPath(name)) {
      return { found: { name, method, compSize, localOffset } };
    }
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return null;
}

function extractEntryFromLocalHeader(buf, offset, compSizeHint, methodHint) {
  if (offset + 30 > buf.length || buf.readUInt32LE(offset) !== 0x04034b50) {
    throw new Error('En-tête local ZIP invalide');
  }
  const method = methodHint != null ? methodHint : buf.readUInt16LE(offset + 8);
  const compSize = compSizeHint != null ? compSizeHint : buf.readUInt32LE(offset + 18);
  const nameLen = buf.readUInt16LE(offset + 26);
  const extraLen = buf.readUInt16LE(offset + 28);
  const dataStart = offset + 30 + nameLen + extraLen;
  if (dataStart + compSize > buf.length) {
    throw new Error('Plage de données ZIP incomplète');
  }
  return decompressZipEntry(buf.subarray(dataStart, dataStart + compSize), method);
}

function extractProvisionFromFullZip(zipBuf) {
  const info = findProvisionInZipTail(zipBuf, zipBuf.length);
  if (info && info.found) {
    return extractEntryFromLocalHeader(zipBuf, info.found.localOffset, info.found.compSize, info.found.method);
  }
  let pos = 0;
  while (pos + 30 <= zipBuf.length) {
    if (zipBuf.readUInt32LE(pos) !== 0x04034b50) break;
    const flags = zipBuf.readUInt16LE(pos + 6);
    const method = zipBuf.readUInt16LE(pos + 8);
    const compSize = zipBuf.readUInt32LE(pos + 18);
    const nameLen = zipBuf.readUInt16LE(pos + 26);
    const extraLen = zipBuf.readUInt16LE(pos + 28);
    const name = zipBuf.subarray(pos + 30, pos + 30 + nameLen).toString('utf8');
    const dataStart = pos + 30 + nameLen + extraLen;
    if ((flags & 0x08) !== 0 || compSize === 0) break;
    if (isEmbeddedProvisionPath(name) && dataStart + compSize <= zipBuf.length) {
      return decompressZipEntry(zipBuf.subarray(dataStart, dataStart + compSize), method);
    }
    pos = dataStart + compSize;
  }
  throw new Error('embedded.mobileprovision introuvable dans l\'IPA');
}

async function fetchEmbeddedProvision(ipaUrl) {
  const { res, clear, abort } = await fetchWithTimeout(ipaUrl, {
    headers: { Range: 'bytes=-65536' },
  }, REQ_TIMEOUT_MS);

  try {
    if (res.status === 206) {
      const tailBuf = Buffer.from(await res.arrayBuffer());
      clear();
      const cr = String(res.headers.get('content-range') || '');
      const mTotal = cr.match(/\/(\d+)$/);
      const totalSize = mTotal ? Number(mTotal[1]) : tailBuf.length;

      let cdInfo = findProvisionInZipTail(tailBuf, totalSize);
      if (cdInfo && cdInfo.needCdRange) {
        const { res: cdRes, clear: cdClear } = await fetchWithTimeout(ipaUrl, {
          headers: { Range: 'bytes=' + cdInfo.needCdRange.start + '-' + cdInfo.needCdRange.end },
        }, REQ_TIMEOUT_MS);
        try {
          if (cdRes.status !== 206) throw new Error('Plage CD refusée (' + cdRes.status + ')');
          const cdBuf = Buffer.from(await cdRes.arrayBuffer());
          cdInfo = scanCentralDirectory(cdBuf);
        } finally {
          cdClear();
        }
      }
      if (!cdInfo || !cdInfo.found) {
        throw new Error('embedded.mobileprovision introuvable dans le Central Directory');
      }
      const entry = cdInfo.found;
      const rangeEnd = Math.min(totalSize - 1, entry.localOffset + 30 + 256 + entry.compSize + 512);
      const { res: eRes, clear: eClear } = await fetchWithTimeout(ipaUrl, {
        headers: { Range: 'bytes=' + entry.localOffset + '-' + rangeEnd },
      }, REQ_TIMEOUT_MS);
      try {
        if (eRes.status !== 206 && eRes.status !== 200) throw new Error('Plage entrée refusée (' + eRes.status + ')');
        const entryBuf = Buffer.from(await eRes.arrayBuffer());
        return {
          etag: res.headers.get('etag') || null,
          provision: extractEntryFromLocalHeader(entryBuf, 0, entry.compSize, entry.method),
        };
      } finally {
        eClear();
      }
    }

    if (!res.ok) throw new Error('Téléchargement IPA HTTP ' + res.status);

    const etag = res.headers.get('etag') || null;
    const chunks = [];
    let total = 0;
    let scanPos = 0;
    let linearOk = true;
    const reader = res.body.getReader();

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      total += chunk.length;
      if (total > MAX_IPA_STREAM_BYTES) {
        abort();
        throw new Error('IPA trop volumineux (> 25 Mo sans support Range)');
      }
      chunks.push(chunk);

      if (linearOk && total - scanPos >= 64) {
        const cur = Buffer.concat(chunks);
        chunks.length = 0;
        chunks.push(cur);
        while (scanPos + 30 <= cur.length) {
          if (cur.readUInt32LE(scanPos) !== 0x04034b50) {
            linearOk = false;
            break;
          }
          const flags = cur.readUInt16LE(scanPos + 6);
          const method = cur.readUInt16LE(scanPos + 8);
          const compSize = cur.readUInt32LE(scanPos + 18);
          const nameLen = cur.readUInt16LE(scanPos + 26);
          const extraLen = cur.readUInt16LE(scanPos + 28);
          if ((flags & 0x08) !== 0 || compSize === 0) {
            linearOk = false;
            break;
          }
          const dataStart = scanPos + 30 + nameLen + extraLen;
          if (dataStart + compSize > cur.length) break;
          const name = cur.subarray(scanPos + 30, scanPos + 30 + nameLen).toString('utf8');
          if (isEmbeddedProvisionPath(name)) {
            abort();
            return {
              etag,
              provision: decompressZipEntry(cur.subarray(dataStart, dataStart + compSize), method),
            };
          }
          scanPos = dataStart + compSize;
        }
      }
    }

    const fullBuf = Buffer.concat(chunks);
    return { etag, provision: extractProvisionFromFullZip(fullBuf) };
  } finally {
    clear();
  }
}

function parseMobileprovision(buf) {
  const sIdx = buf.indexOf(Buffer.from('<plist'));
  const eIdx = buf.indexOf(Buffer.from('</plist>'));
  if (sIdx < 0 || eIdx <= sIdx) throw new Error('Plist introuvable dans embedded.mobileprovision');
  const xml = buf.subarray(sIdx, eIdx + 8).toString('utf8');

  const dcMatch = xml.match(/<key>DeveloperCertificates<\/key>\s*<array>([\s\S]*?)<\/array>/);
  if (!dcMatch) throw new Error('DeveloperCertificates absent du profil');
  const dataMatch = dcMatch[1].match(/<data>([\s\S]*?)<\/data>/);
  if (!dataMatch) throw new Error('Certificat DER absent du profil');

  const b64 = dataMatch[1].replace(/\s+/g, '');
  const certPem = '-----BEGIN CERTIFICATE-----\n' +
    b64.replace(/(.{64})/g, '$1\n').trim() +
    '\n-----END CERTIFICATE-----\n';

  const isEnterprise = /<key>ProvisionsAllDevices<\/key>\s*<true\s*\/>/.test(xml);
  return {
    certPem,
    teamName: plistString(xml, 'TeamName'),
    profileName: plistString(xml, 'Name'),
    profileExpires: plistDate(xml, 'ExpirationDate'),
    isEnterprise,
  };
}

function parseSubjectField(subject, key) {
  const re = new RegExp('(?:^|\\n)' + key + '=([^\\n]+)');
  const m = String(subject || '').match(re);
  return m ? m[1].replace(/\\,/g, ',').trim() : null;
}

function inspectPublicCert(certPem) {
  const x509 = new crypto.X509Certificate(certPem);
  const commonName = parseSubjectField(x509.subject, 'CN');
  const organization = parseSubjectField(x509.subject, 'O');
  const serial = String(x509.serialNumber || '').replace(/[:\s]/g, '').toUpperCase().replace(/^0+/, '') || '0';
  const notBefore = new Date(x509.validFrom).toISOString();
  const notAfter = new Date(x509.validTo).toISOString();

  let ocspUri = null;
  let caIssuerUri = null;
  try {
    const u = execFileSync('openssl', ['x509', '-noout', '-ocsp_uri'], {
      input: certPem,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'ignore'],
      timeout: 8000,
    }).trim();
    if (/^https?:\/\//i.test(u)) ocspUri = u.split(/\r?\n/)[0].trim();
  } catch (_) {}

  try {
    const txt = execFileSync('openssl', ['x509', '-noout', '-text'], {
      input: certPem,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'ignore'],
      timeout: 8000,
      maxBuffer: 2 * 1024 * 1024,
    });
    const cm = txt.match(/CA Issuers\s*-\s*URI:(https?:\/\/\S+)/i);
    if (cm) caIssuerUri = cm[1].trim();
  } catch (_) {}

  return { commonName, organization, serial, notBefore, notAfter, ocspUri, caIssuerUri };
}

function normName(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/^iphone distribution:\s*/i, '')
    .replace(/\([^)]*\)/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function createKhoindvnChecker({ persistDir }) {
  const caCacheDir = path.join(persistDir, 'apple-ca-cache');
  const resultsCachePath = path.join(persistDir, 'khoindvn-certs.json');
  const publicCertCachePath = path.join(persistDir, 'khoindvn-cert-cache.json');
  fs.mkdirSync(caCacheDir, { recursive: true, mode: 0o700 });

  let cachedResult = readJsonSafe(resultsCachePath, null);
  let publicCertCache = readJsonSafe(publicCertCachePath, {});
  if (!publicCertCache || typeof publicCertCache !== 'object') publicCertCache = {};
  let refreshPromise = null;
  let lastManualRefreshAt = 0;

  async function ensureAppleCaPem(caIssuerUri) {
    const hash = crypto.createHash('sha256').update(caIssuerUri).digest('hex').slice(0, 12);
    const pemPath = path.join(caCacheDir, hash + '.pem');
    if (fs.existsSync(pemPath) && fs.statSync(pemPath).size > 100) return pemPath;
    const { res, clear } = await fetchWithTimeout(caIssuerUri, {}, 12000);
    try {
      if (!res.ok) throw new Error('Téléchargement CA Apple HTTP ' + res.status);
      const buf = Buffer.from(await res.arrayBuffer());
      const pem = buf.toString('utf8', 0, 32).includes('-----BEGIN CERTIFICATE-----')
        ? buf.toString('utf8')
        : execFileSync('openssl', ['x509', '-inform', 'DER', '-outform', 'PEM'], {
            input: buf,
            encoding: 'utf8',
            stdio: ['pipe', 'pipe', 'pipe'],
            timeout: 8000,
          });
      const tmp = pemPath + '.tmp.' + process.pid;
      fs.writeFileSync(tmp, pem, { mode: 0o600 });
      fs.renameSync(tmp, pemPath);
      return pemPath;
    } finally {
      clear();
    }
  }

  async function queryAppleOcsp(certPem, ocspUri, caIssuerUri) {
    if (!ocspUri || !caIssuerUri) {
      return { ocspStatus: 'unknown', revokedAt: null, reason: 'URI OCSP ou CA absente' };
    }
    const issuerPath = await ensureAppleCaPem(caIssuerUri);
    const tmpCert = path.join(caCacheDir, '.cert-' + process.pid + '-' + crypto.randomBytes(4).toString('hex') + '.pem');
    fs.writeFileSync(tmpCert, certPem, { mode: 0o600 });
    try {
      const out = execFileSync(
        'openssl',
        ['ocsp', '-issuer', issuerPath, '-cert', tmpCert, '-url', ocspUri, '-noverify', '-no_nonce', '-timeout', '10'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000 }
      );
      if (/:\s*good\b/i.test(out)) return { ocspStatus: 'good', revokedAt: null, reason: null };
      if (/:\s*revoked\b/i.test(out)) {
        let revokedAt = null;
        const rm = out.match(/Revocation Time:\s*(.+)/i);
        if (rm) {
          const d = new Date(rm[1].trim());
          if (!isNaN(d.getTime())) revokedAt = d.toISOString();
        }
        return { ocspStatus: 'revoked', revokedAt, reason: null };
      }
      return { ocspStatus: 'unknown', revokedAt: null, reason: 'Réponse OCSP inattendue' };
    } catch (e) {
      const msg = ((e.stdout && e.stdout.toString()) || '') + ' ' + ((e.stderr && e.stderr.toString()) || '');
      if (/:\s*revoked\b/i.test(msg)) {
        let revokedAt = null;
        const rm = msg.match(/Revocation Time:\s*(.+)/i);
        if (rm) {
          const d = new Date(rm[1].trim());
          if (!isNaN(d.getTime())) revokedAt = d.toISOString();
        }
        return { ocspStatus: 'revoked', revokedAt, reason: null };
      }
      return { ocspStatus: 'unknown', revokedAt: null, reason: 'Échec OCSP Apple' };
    } finally {
      try { fs.unlinkSync(tmpCert); } catch (_) {}
    }
  }

  async function extractPublicCertFromManifest(plistUrl) {
    const { res: pRes, clear: pClear } = await fetchWithTimeout(plistUrl, {}, 12000);
    let plistXml;
    try {
      if (!pRes.ok) throw new Error('Manifest HTTP ' + pRes.status);
      plistXml = await pRes.text();
    } finally {
      pClear();
    }

    const ipaMatch =
      plistXml.match(/<key>url<\/key>\s*<string>(https?:\/\/[^<]+\.ipa[^<]*)<\/string>/i) ||
      plistXml.match(/<string>(https?:\/\/[^<]+\.ipa[^<]*)<\/string>/i);
    if (!ipaMatch) throw new Error('URL IPA absente du manifest');
    const ipaUrl = xmlUnesc(ipaMatch[1]).trim();

    let etag = null;
    try {
      const { res: hRes, clear: hClear } = await fetchWithTimeout(ipaUrl, { method: 'HEAD' }, 8000);
      try {
        if (hRes.ok) etag = hRes.headers.get('etag') || null;
      } finally {
        hClear();
      }
    } catch (_) {}

    let cached = publicCertCache[ipaUrl];
    if (!cached || (etag && cached.etag && cached.etag !== etag) || !cached.certPem) {
      const extracted = await fetchEmbeddedProvision(ipaUrl);
      const mp = parseMobileprovision(extracted.provision);
      cached = {
        etag: extracted.etag || etag || null,
        certPem: mp.certPem,
        teamName: mp.teamName,
        profileName: mp.profileName,
        profileExpires: mp.profileExpires,
        isEnterprise: mp.isEnterprise,
      };
      publicCertCache[ipaUrl] = cached;
    }

    const meta = inspectPublicCert(cached.certPem);
    return {
      certPem: cached.certPem,
      meta,
      teamName: cached.teamName,
      profileExpires: cached.profileExpires,
      isEnterprise: !!cached.isEnterprise,
    };
  }

  // ---- Adaptateur 1 : khoindvn.io.vn ----
  async function discoverKhoindvn() {
    const { res, clear } = await fetchWithTimeout(APPS_JS_URL, {}, 12000);
    let body;
    try {
      if (!res.ok) throw new Error('apps.js HTTP ' + res.status);
      body = await res.text();
    } finally {
      clear();
    }
    const m = body.match(/window\.apps\s*=\s*(\{[\s\S]*?\})\s*;\s*\}\)\(\)/);
    if (!m) throw new Error('Format window.apps inattendu');
    const apps = JSON.parse(m[1]);
    const byLabel = new Map();
    for (const listName of ['esign', 'ksign']) {
      for (const item of (apps[listName] || [])) {
        const label = String(item.descriptions || item.name || '').trim();
        const pm = String(item.url || '').match(/url=(https?:\/\/[^\s&]+)/i);
        if (!label || !pm) continue;
        const key = label.toLowerCase();
        if (!byLabel.has(key)) {
          byLabel.set(key, { kind: 'manifest', sourceId: 'khoindvn.io.vn', label, plistUrl: pm[1] });
        }
      }
    }
    return Array.from(byLabel.values());
  }

  // ---- Adaptateur 2 : wsfteam.xyz (WSF Team) ----
  async function discoverWsfTeam() {
    const { res, clear } = await fetchWithTimeout(WSF_PORTAL_URL, {}, 12000);
    let body;
    try {
      if (!res.ok) throw new Error('portal.html HTTP ' + res.status);
      body = await res.text();
    } finally {
      clear();
    }
    const out = [];
    const seen = new Set();
    for (const m of body.matchAll(/triggerInstall\(['"]([^'"]+)['"]\)[^>]*>([^<]+)/g)) {
      const plistUrl = m[1].trim();
      const label = m[2].replace(/^Portal\s*-\s*/i, '').trim();
      if (!/^https?:\/\//.test(plistUrl) || seen.has(plistUrl)) continue;
      seen.add(plistUrl);
      out.push({ kind: 'manifest', sourceId: 'wsfteam.xyz', label: label || 'WSF', plistUrl });
    }
    return out;
  }

  // ---- Adaptateur 3 : sideloading.net (NexSideloading API publique lecture seule) ----
  async function discoverSideloading() {
    const { res, clear } = await fetchWithTimeout(SIDELOADING_API_URL, {}, 12000);
    let data;
    try {
      if (!res.ok) throw new Error('API HTTP ' + res.status);
      data = await res.json();
    } finally {
      clear();
    }
    if (!Array.isArray(data)) throw new Error('Format JSON inattendu');
    const nowMs = Date.now();
    return data.map((item) => {
      const label = String(item.nickname || item.name || 'Certificat').trim();
      const rawStatus = String(item.status || '').toLowerCase();
      const nb = item.valid_from ? new Date(item.valid_from) : null;
      const na = item.valid_to ? new Date(item.valid_to) : null;
      const notBefore = nb && !isNaN(nb.getTime()) ? nb.toISOString() : null;
      const notAfter = na && !isNaN(na.getTime()) ? na.toISOString() : null;
      const isExpired = notAfter ? (new Date(notAfter).getTime() < nowMs) : false;

      let status = 'unknown';
      if (/revok/.test(rawStatus)) status = 'revoked';
      else if (isExpired || /expir/.test(rawStatus)) status = 'expired';
      else if (/sign|valid|good|active/.test(rawStatus)) status = 'signed';

      return {
        kind: 'api',
        sourceId: 'sideloading.net',
        label,
        commonName: item.name ? ('iPhone Distribution: ' + item.name) : null,
        organization: item.name || null,
        teamName: item.name || null,
        notBefore,
        notAfter,
        isEnterprise: true,
        status,
      };
    });
  }

  // ---- Adaptateur 4 : certnew.com/free (Next.js RSC lecture seule) ----
  async function discoverCertnew() {
    const { res, clear } = await fetchWithTimeout(CERTNEW_FREE_URL, {}, 12000);
    let body;
    try {
      if (!res.ok) throw new Error('certnew.com/free HTTP ' + res.status);
      body = await res.text();
    } finally {
      clear();
    }
    // Extrait le tableau JSON "certs":[...] depuis le payload RSC Next.js
    const m = body.match(/\\"certs\\":(\[[\s\S]*?\])(?:,\\"apps\\"|,\})/) || body.match(/"certs":(\[[\s\S]*?\])(?:,"apps"|,})/);
    if (!m) return [];
    let rawJson = m[1];
    if (rawJson.includes('\\"')) rawJson = rawJson.replace(/\\"/g, '"');
    let arr = [];
    try { arr = JSON.parse(rawJson); } catch (_) { return []; }
    if (!Array.isArray(arr)) return [];
    const nowMs = Date.now();
    return arr.map((item) => {
      const label = String(item.name || item.title || 'CertNew').trim();
      const na = item.expiresAt || item.validTo ? new Date(item.expiresAt || item.validTo) : null;
      const notAfter = na && !isNaN(na.getTime()) ? na.toISOString() : null;
      const rawStatus = String(item.status || '').toLowerCase();
      let status = 'unknown';
      if (/revok/.test(rawStatus)) status = 'revoked';
      else if (notAfter && new Date(notAfter).getTime() < nowMs) status = 'expired';
      else if (/sign|active|live|good/.test(rawStatus)) status = 'signed';
      return {
        kind: 'api',
        sourceId: 'certnew.com',
        label,
        commonName: item.commonName || null,
        organization: item.organization || label,
        teamName: item.teamName || null,
        notBefore: null,
        notAfter,
        isEnterprise: true,
        status,
      };
    });
  }

  async function runWithConcurrency(items, limit, fn) {
    const out = new Array(items.length);
    let next = 0;
    async function worker() {
      while (true) {
        const idx = next++;
        if (idx >= items.length) return;
        out[idx] = await fn(items[idx]);
      }
    }
    const workers = [];
    for (let i = 0; i < Math.min(limit, items.length); i++) workers.push(worker());
    await Promise.all(workers);
    return out;
  }

  function sortCerts(certs) {
    const order = { signed: 0, revoked: 1, expired: 2, unknown: 3 };
    return certs.slice().sort((a, b) => {
      const oa = order[a.status] != null ? order[a.status] : 9;
      const ob = order[b.status] != null ? order[b.status] : 9;
      if (oa !== ob) return oa - ob;
      // Pour les révoqués : les plus récemment révoqués en premier
      if (a.status === 'revoked' && b.status === 'revoked') {
        const ra = a.revokedAt ? new Date(a.revokedAt).getTime() : 0;
        const rb = b.revokedAt ? new Date(b.revokedAt).getTime() : 0;
        if (ra !== rb) return rb - ra;
      }
      return String(a.label || '').localeCompare(String(b.label || ''), 'fr');
    });
  }

  function buildSummary(certs) {
    const summary = { total: certs.length, signed: 0, revoked: 0, expired: 0, unknown: 0 };
    for (const c of certs) {
      if (c.status === 'signed') summary.signed++;
      else if (c.status === 'revoked') summary.revoked++;
      else if (c.status === 'expired') summary.expired++;
      else summary.unknown++;
    }
    return summary;
  }

  async function refreshNow() {
    if (refreshPromise) return refreshPromise;
    refreshPromise = (async () => {
      const checkedAt = new Date().toISOString();
      const adapters = [
        { id: 'khoindvn.io.vn', name: 'khoindvn', fn: discoverKhoindvn },
        { id: 'wsfteam.xyz', name: 'WSF Team', fn: discoverWsfTeam },
        { id: 'sideloading.net', name: 'NexSideloading', fn: discoverSideloading },
        { id: 'certnew.com', name: 'CertNew', fn: discoverCertnew },
      ];

      // 1. Découverte parallèle isolée par source
      const sourceStatuses = [];
      const manifestTasks = [];
      const apiItems = [];

      await Promise.all(
        adapters.map(async (ad) => {
          try {
            const items = await ad.fn();
            sourceStatuses.push({ id: ad.id, name: ad.name, count: items.length, ok: true, error: null });
            for (const it of items) {
              if (it.kind === 'manifest') manifestTasks.push(it);
              else apiItems.push(it);
            }
          } catch (e) {
            sourceStatuses.push({
              id: ad.id,
              name: ad.name,
              count: 0,
              ok: false,
              error: e && e.message ? e.message.slice(0, 120) : 'Erreur réseau',
            });
          }
        })
      );

      // Ordre stable des sources
      const srcOrder = { 'khoindvn.io.vn': 0, 'wsfteam.xyz': 1, 'sideloading.net': 2, 'certnew.com': 3 };
      sourceStatuses.sort((a, b) => (srcOrder[a.id] ?? 9) - (srcOrder[b.id] ?? 9));

      // 2. Extraction des certificats X.509 publics depuis les manifests (concurrence 4)
      const extractedList = await runWithConcurrency(manifestTasks, CONCURRENCY, async (task) => {
        try {
          const ex = await extractPublicCertFromManifest(task.plistUrl);
          return { ok: true, task, ex };
        } catch (e) {
          return { ok: false, task, error: e && e.message ? e.message.slice(0, 120) : 'Extraction échouée' };
        }
      });

      // 3. Déduplication par numéro de série X.509 avant d'interroger OCSP Apple
      const bySerial = new Map();
      const failedManifests = [];
      for (const r of extractedList) {
        if (!r.ok) {
          failedManifests.push({
            label: r.task.label,
            commonName: null,
            organization: null,
            teamName: null,
            serial: null,
            notBefore: null,
            notAfter: null,
            profileExpires: null,
            isEnterprise: false,
            status: 'unknown',
            revokedAt: null,
            reason: r.error,
            sources: [r.task.sourceId],
            checkedAt,
          });
          continue;
        }
        const serial = r.ex.meta.serial;
        if (bySerial.has(serial)) {
          const existing = bySerial.get(serial);
          if (!existing.sources.includes(r.task.sourceId)) {
            existing.sources.push(r.task.sourceId);
          }
        } else {
          bySerial.set(serial, {
            label: r.task.label,
            ex: r.ex,
            sources: [r.task.sourceId],
          });
        }
      }

      // 4. Requête OCSP Apple en direct pour chaque certificat X.509 unique (concurrence 4)
      const uniqueEntries = Array.from(bySerial.values());
      const ocspChecked = await runWithConcurrency(uniqueEntries, CONCURRENCY, async (u) => {
        const meta = u.ex.meta;
        const ocsp = await queryAppleOcsp(u.ex.certPem, meta.ocspUri, meta.caIssuerUri);
        const isExpired = new Date(meta.notAfter).getTime() < Date.now();
        let status = 'unknown';
        if (ocsp.ocspStatus === 'revoked') status = 'revoked';
        else if (isExpired) status = 'expired';
        else if (ocsp.ocspStatus === 'good') status = 'signed';

        return {
          label: u.label,
          commonName: meta.commonName,
          organization: meta.organization,
          teamName: u.ex.teamName,
          serial: meta.serial,
          notBefore: meta.notBefore,
          notAfter: meta.notAfter,
          profileExpires: u.ex.profileExpires,
          isEnterprise: u.ex.isEnterprise,
          status,
          revokedAt: ocsp.revokedAt,
          reason: status === 'unknown' ? (ocsp.reason || 'Indisponible') : null,
          sources: u.sources,
          checkedAt,
        };
      });

      // 5. Fusion des entrées API lecture seule (ex. NexSideloading) sans créer de doublon exact
      const merged = ocspChecked.slice();
      for (const apiItem of apiItems) {
        const nApi = normName(apiItem.organization || apiItem.label);
        const apiExpMs = apiItem.notAfter ? new Date(apiItem.notAfter).getTime() : 0;
        const match = merged.find((c) => {
          const nC = normName(c.organization || c.commonName || c.label);
          if (!nApi || !nC || nApi !== nC) return false;
          // Fusionne seulement si le label exact correspond (ou même date d'expiration à 48h près)
          const sameLabel = c.label.toLowerCase() === apiItem.label.toLowerCase();
          const cExpMs = c.notAfter ? new Date(c.notAfter).getTime() : 0;
          const sameExp = apiExpMs > 0 && cExpMs > 0 && Math.abs(apiExpMs - cExpMs) < 48 * 3600 * 1000;
          return sameLabel && sameExp;
        });
        if (match) {
          if (!match.sources.includes(apiItem.sourceId)) match.sources.push(apiItem.sourceId);
        } else {
          merged.push({
            label: apiItem.label,
            commonName: apiItem.commonName,
            organization: apiItem.organization,
            teamName: apiItem.teamName,
            serial: null,
            notBefore: apiItem.notBefore,
            notAfter: apiItem.notAfter,
            profileExpires: null,
            isEnterprise: !!apiItem.isEnterprise,
            status: apiItem.status,
            revokedAt: null,
            reason: null,
            sources: [apiItem.sourceId],
            checkedAt,
          });
        }
      }

      const allCerts = sortCerts(merged.concat(failedManifests));
      const payload = {
        ok: true,
        source: 'multi',
        checkedAt,
        refreshing: false,
        summary: buildSummary(allCerts),
        sources: sourceStatuses,
        certs: allCerts,
      };
      cachedResult = payload;
      try { writeJsonAtomic(resultsCachePath, payload); } catch (_) {}
      try { writeJsonAtomic(publicCertCachePath, publicCertCache); } catch (_) {}
      return payload;
    })();
    try {
      return await refreshPromise;
    } finally {
      refreshPromise = null;
    }
  }

  async function getStatus(forceRefresh) {
    const now = Date.now();
    const cacheAge = cachedResult && cachedResult.checkedAt
      ? (now - new Date(cachedResult.checkedAt).getTime())
      : Infinity;

    if (forceRefresh) {
      if (now - lastManualRefreshAt < MANUAL_COOLDOWN_MS && cachedResult) {
        return Object.assign({}, cachedResult, {
          refreshing: !!refreshPromise,
          cooldownSec: Math.ceil((MANUAL_COOLDOWN_MS - (now - lastManualRefreshAt)) / 1000),
        });
      }
      lastManualRefreshAt = now;
      return await refreshNow();
    }

    if (cachedResult && cacheAge < CACHE_TTL_MS) {
      return Object.assign({}, cachedResult, { refreshing: !!refreshPromise });
    }

    return await refreshNow();
  }

  return {
    getStatus,
    refreshNow,
    resultsCachePath,
  };
}

module.exports = { createKhoindvnChecker };
