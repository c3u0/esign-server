// Vérificateur en direct (lecture seule) du statut OCSP Apple des certificats publics khoindvn.io.vn.
// Ne stocke ni ne redistribue aucune clé privée (.p12) : inspecte uniquement le certificat X.509 public
// embarqué dans embedded.mobileprovision et interroge le répondeur OCSP officiel d'Apple.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { execFileSync } = require('child_process');

const APPS_JS_URL = 'https://website.khoindvn.io.vn/apps.js';
const CACHE_TTL_MS = 15 * 60 * 1000;      // 15 minutes
const MANUAL_COOLDOWN_MS = 60 * 1000;     // 60 secondes entre deux rafraîchissements manuels
const CONCURRENCY = 4;
const REQ_TIMEOUT_MS = 15000;
const MAX_IPA_STREAM_BYTES = 25 * 1024 * 1024; // 25 Mo max si le serveur ignore Range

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
  try {
    const res = await fetch(url, Object.assign({ redirect: 'follow', signal: ctrl.signal }, opts || {}));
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

// Parse le Central Directory depuis la fin d'un fichier ZIP (buffer contenant l'EOCD)
function findProvisionInZipTail(tailBuf, totalSize) {
  // Cherche signature EOCD 0x06054b50 en remontant depuis la fin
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

// Extraction depuis un buffer complet ou un stream ZIP (fallback quand le serveur renvoie 200 au lieu de 206)
function extractProvisionFromFullZip(zipBuf) {
  const info = findProvisionInZipTail(zipBuf, zipBuf.length);
  if (info && info.found) {
    return extractEntryFromLocalHeader(zipBuf, info.found.localOffset, info.found.compSize, info.found.method);
  }
  // Scan linéaire de secours des en-têtes locaux PK\x03\x04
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
  // 1. Tente HTTP Range sur les derniers 64 Ko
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
          usedRange: true,
        };
      } finally {
        eClear();
      }
    }

    if (!res.ok) {
      throw new Error('Téléchargement IPA HTTP ' + res.status);
    }

    // 2. Fallback 200 OK : lecture en flux avec arrêt immédiat dès que embedded.mobileprovision est trouvé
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

      // Tente une extraction anticipée via les en-têtes locaux PK\x03\x04 pour couper le flux au plus tôt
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
          if (dataStart + compSize > cur.length) break; // Attend la suite du flux
          const name = cur.subarray(scanPos + 30, scanPos + 30 + nameLen).toString('utf8');
          if (isEmbeddedProvisionPath(name)) {
            abort();
            return {
              etag,
              provision: decompressZipEntry(cur.subarray(dataStart, dataStart + compSize), method),
              usedRange: false,
              earlyAbortBytes: total,
            };
          }
          scanPos = dataStart + compSize;
        }
      }
    }

    const fullBuf = Buffer.concat(chunks);
    return {
      etag,
      provision: extractProvisionFromFullZip(fullBuf),
      usedRange: false,
    };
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
  const serial = String(x509.serialNumber || '').replace(/[:\s]/g, '').toUpperCase();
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
    if (fs.existsSync(pemPath) && fs.statSync(pemPath).size > 100) {
      return pemPath;
    }
    const { res, clear } = await fetchWithTimeout(caIssuerUri, {}, 12000);
    try {
      if (!res.ok) throw new Error('Téléchargement CA Apple HTTP ' + res.status);
      const buf = Buffer.from(await res.arrayBuffer());
      let pem;
      if (buf.toString('utf8', 0, 32).includes('-----BEGIN CERTIFICATE-----')) {
        pem = buf.toString('utf8');
      } else {
        pem = execFileSync('openssl', ['x509', '-inform', 'DER', '-outform', 'PEM'], {
          input: buf,
          encoding: 'utf8',
          stdio: ['pipe', 'pipe', 'pipe'],
          timeout: 8000,
        });
      }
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
      return { ocspStatus: 'unknown', revokedAt: null, reason: 'URI OCSP ou CA absente du certificat' };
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
      if (/:\s*good\b/i.test(out)) {
        return { ocspStatus: 'good', revokedAt: null, reason: null };
      }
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

  async function discoverEntries() {
    const { res, clear } = await fetchWithTimeout(APPS_JS_URL, {}, 12000);
    let body;
    try {
      if (!res.ok) throw new Error('apps.js HTTP ' + res.status);
      body = await res.text();
    } finally {
      clear();
    }

    const m = body.match(/window\.apps\s*=\s*(\{[\s\S]*?\})\s*;\s*\}\)\(\)/);
    if (!m) throw new Error('Format window.apps inattendu dans apps.js');
    const apps = JSON.parse(m[1]);

    const byLabel = new Map();
    for (const listName of ['esign', 'ksign']) {
      for (const item of (apps[listName] || [])) {
        const label = String(item.descriptions || item.name || '').trim();
        const pm = String(item.url || '').match(/url=(https?:\/\/[^\s&]+)/i);
        if (!label || !pm) continue;
        const key = label.toLowerCase();
        if (!byLabel.has(key)) {
          byLabel.set(key, { label, plistUrl: pm[1] });
        }
      }
    }
    return Array.from(byLabel.values());
  }

  async function checkOneEntry(entry) {
    const checkedAt = new Date().toISOString();
    try {
      // 1. Lire le manifest .plist pour obtenir l'URL .ipa
      const { res: pRes, clear: pClear } = await fetchWithTimeout(entry.plistUrl, {}, 12000);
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

      // 2. Vérifie via HEAD ETag si le certificat public X.509 est déjà en cache local
      let etag = null;
      try {
        const { res: hRes, clear: hClear } = await fetchWithTimeout(ipaUrl, { method: 'HEAD' }, 8000);
        try {
          if (hRes.ok) etag = hRes.headers.get('etag') || null;
        } finally {
          hClear();
        }
      } catch (_) {}

      const cacheKey = ipaUrl;
      let cached = publicCertCache[cacheKey];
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
        publicCertCache[cacheKey] = cached;
      }

      // 3. Inspection X.509 + requête OCSP Apple en direct
      const meta = inspectPublicCert(cached.certPem);
      const ocsp = await queryAppleOcsp(cached.certPem, meta.ocspUri, meta.caIssuerUri);
      const nowMs = Date.now();
      const isExpired = new Date(meta.notAfter).getTime() < nowMs;

      let status = 'unknown';
      if (ocsp.ocspStatus === 'revoked') {
        status = 'revoked';
      } else if (isExpired) {
        status = 'expired';
      } else if (ocsp.ocspStatus === 'good') {
        status = 'signed';
      }

      return {
        label: entry.label,
        commonName: meta.commonName,
        organization: meta.organization,
        teamName: cached.teamName,
        serial: meta.serial,
        notBefore: meta.notBefore,
        notAfter: meta.notAfter,
        profileExpires: cached.profileExpires,
        isEnterprise: !!cached.isEnterprise,
        status,
        revokedAt: ocsp.revokedAt,
        reason: status === 'unknown' ? (ocsp.reason || 'Indisponible') : null,
        checkedAt,
      };
    } catch (e) {
      return {
        label: entry.label,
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
        reason: e && e.message ? e.message.slice(0, 120) : 'Erreur lors de la vérification',
        checkedAt,
      };
    }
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
      const entries = await discoverEntries();
      const checked = await runWithConcurrency(entries, CONCURRENCY, checkOneEntry);
      const sorted = sortCerts(checked);
      const payload = {
        ok: true,
        source: 'khoindvn.io.vn',
        checkedAt: new Date().toISOString(),
        refreshing: false,
        summary: buildSummary(sorted),
        certs: sorted,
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
