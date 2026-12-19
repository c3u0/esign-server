// Gestionnaire automatique de certificat Let's Encrypt (ACME v2 HTTP-01)
// + signature CMS/PKCS#7 DER des profils .mobileconfig pour le badge vert "Vérifié" sur iOS.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const acme = require('acme-client');

const RENEW_BEFORE_MS = 21 * 24 * 60 * 60 * 1000; // Renouvelle 21 jours avant expiration

function splitFullchainPem(fullchain) {
  const certs = String(fullchain || '').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  if (certs.length === 0) throw new Error('Certificat PEM vide');
  return {
    certPem: certs[0] + '\n',
    chainPem: certs.length > 1 ? certs.slice(1).join('\n') + '\n' : certs[0] + '\n',
  };
}

function inspectCert(certPem, expectedDomain) {
  try {
    const x509 = new crypto.X509Certificate(certPem);
    const validTo = new Date(x509.validTo);
    const msLeft = validTo.getTime() - Date.now();
    const matchesDomain = expectedDomain ? Boolean(x509.checkHost(expectedDomain)) : true;
    const cnMatch = String(x509.subject || '').match(/CN=([^\n,]+)/);
    return {
      valid: msLeft > 0 && matchesDomain,
      needsRenewal: msLeft < RENEW_BEFORE_MS || !matchesDomain,
      expiresAt: validTo.toISOString(),
      cn: cnMatch ? cnMatch[1].trim() : expectedDomain || null,
      issuer: x509.issuer,
    };
  } catch (_) {
    return { valid: false, needsRenewal: true, expiresAt: null, cn: null, issuer: null };
  }
}

function signMobileconfigWithFiles(xmlString, certPath, keyPath, chainPath) {
  const args = [
    'smime', '-sign',
    '-signer', certPath,
    '-inkey', keyPath,
    '-nodetach',
    '-outform', 'der',
  ];
  if (chainPath && fs.existsSync(chainPath)) {
    args.push('-certfile', chainPath);
  }
  return execFileSync('openssl', args, {
    input: Buffer.from(xmlString, 'utf8'),
    stdio: ['pipe', 'pipe', 'pipe'],
    timeout: 15000,
    maxBuffer: 2 * 1024 * 1024,
  });
}

function createAcmeManager({ rootDir, acmeDir } = {}) {
  const disabled = process.env.ACME_DISABLE === '1';
  let domain = (process.env.ACME_DOMAIN || '').trim();
  if (!domain && process.env.PUBLIC_URL) {
    try {
      const h = new URL(process.env.PUBLIC_URL).hostname;
      if (h && !/^(127\.0\.0\.1|localhost)$/i.test(h)) domain = h;
    } catch (_) {}
  }
  const email = (process.env.ACME_EMAIL || 'sarhan85@mail.grokbot.com').trim();
  const dir = process.env.ACME_DIR || acmeDir || path.join(rootDir, 'data', 'acme');
  const useStaging = process.env.ACME_STAGING === '1';

  const accountKeyPath = path.join(dir, 'account.key');
  const certKeyPath = path.join(dir, 'cert.key');
  const certPemPath = path.join(dir, 'cert.pem');
  const chainPemPath = path.join(dir, 'chain.pem');

  const challenges = new Map(); // token -> keyAuthorization
  let state = disabled || !domain ? 'disabled' : 'initializing';
  let ready = false;
  let signerCn = null;
  let certExpires = null;
  let lastError = null;
  let running = false;
  let retryAttempt = 0;

  function loadExistingCert() {
    try {
      if (!fs.existsSync(certPemPath) || !fs.existsSync(certKeyPath)) return null;
      const certPem = fs.readFileSync(certPemPath, 'utf8');
      const info = inspectCert(certPem, domain);
      if (info.valid) {
        ready = true;
        signerCn = info.cn || domain;
        certExpires = info.expiresAt;
        state = 'ready';
        lastError = null;
        return info;
      }
      return info;
    } catch (_) {
      return null;
    }
  }

  async function ensureCert() {
    if (disabled || !domain || running) return;
    running = true;
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const existing = loadExistingCert();
      if (existing && existing.valid && !existing.needsRenewal) {
        console.log('[acme] Certificat existant valide pour ' + domain + ' (expire le ' + existing.expiresAt + ')');
        retryAttempt = 0;
        return;
      }

      state = 'requesting';
      console.log('[acme] Demande de certificat Let’s Encrypt HTTP-01 pour ' + domain + (useStaging ? ' (staging)' : '') + '...');

      let accountKey;
      if (fs.existsSync(accountKeyPath)) {
        accountKey = fs.readFileSync(accountKeyPath);
      } else {
        accountKey = await acme.crypto.createPrivateKey();
        fs.writeFileSync(accountKeyPath, accountKey, { mode: 0o600 });
      }

      const client = new acme.Client({
        directoryUrl: useStaging ? acme.directory.letsencrypt.staging : acme.directory.letsencrypt.production,
        accountKey,
      });

      const [key, csr] = await acme.crypto.createCsr({
        commonName: domain,
      });

      const fullchain = await client.auto({
        csr,
        email,
        termsOfServiceAgreed: true,
        challengePriority: ['http-01'],
        skipChallengeVerification: false,
        challengeCreateFn: async (_authz, challenge, keyAuthorization) => {
          if (challenge.type === 'http-01') {
            challenges.set(challenge.token, keyAuthorization);
          }
        },
        challengeRemoveFn: async (_authz, challenge) => {
          if (challenge.type === 'http-01') {
            challenges.delete(challenge.token);
          }
        },
      });

      const { certPem, chainPem } = splitFullchainPem(fullchain);
      fs.writeFileSync(certKeyPath, key, { mode: 0o600 });
      fs.writeFileSync(certPemPath, certPem, { mode: 0o600 });
      fs.writeFileSync(chainPemPath, chainPem, { mode: 0o600 });

      const info = inspectCert(certPem, domain);
      ready = info.valid;
      signerCn = info.cn || domain;
      certExpires = info.expiresAt;
      state = ready ? 'ready' : 'error';
      lastError = null;
      retryAttempt = 0;
      console.log('[acme] Certificat Let’s Encrypt prêt pour ' + signerCn + ' (expire le ' + certExpires + ')');
    } catch (e) {
      lastError = e && e.message ? e.message : String(e);
      if (!ready) state = 'retrying';
      retryAttempt++;
      const delaysSec = [15, 45, 120, 600, 3600];
      const delay = delaysSec[Math.min(retryAttempt - 1, delaysSec.length - 1)];
      console.warn('[acme] Échec obtention certificat pour ' + domain + ': ' + lastError + ' (nouvel essai dans ' + delay + 's)');
      setTimeout(() => {
        ensureCert().catch(() => {});
      }, delay * 1000).unref();
    } finally {
      running = false;
    }
  }

  // Charge immédiatement un certificat Let's Encrypt déjà présent sur le volume persistant
  if (!disabled && domain) {
    loadExistingCert();
  }

  function startBackground() {
    if (disabled || !domain) return;
    const existing = loadExistingCert();
    if (existing && existing.valid && !existing.needsRenewal) {
      console.log('[acme] Certificat persistant réutilisé pour ' + domain + ' (expire le ' + existing.expiresAt + ')');
    } else {
      // Laisse 3s au serveur HTTP / Railway pour router le trafic avant le challenge HTTP-01
      setTimeout(() => {
        ensureCert().catch(() => {});
      }, 3000).unref();
    }

    // Vérification de renouvellement toutes les 12 heures
    setInterval(() => {
      ensureCert().catch(() => {});
    }, 12 * 60 * 60 * 1000).unref();
  }

  function getChallenge(token) {
    return challenges.get(token) || null;
  }

  function signMobileconfig(xmlString) {
    if (!ready) return { signed: false, body: xmlString };
    try {
      const der = signMobileconfigWithFiles(xmlString, certPemPath, certKeyPath, chainPemPath);
      return { signed: true, body: der };
    } catch (e) {
      console.warn('[acme] Échec signature mobileconfig, bascule non signée:', e.message);
      return { signed: false, body: xmlString };
    }
  }

  function getHealth() {
    return {
      mobileconfigSigned: ready,
      mobileconfigSigner: ready ? signerCn : null,
      mobileconfigCertExpires: ready ? certExpires : null,
      acmeState: state,
      acmeDomain: domain || null,
      acmeError: ready ? null : lastError,
    };
  }

  return {
    dir,
    startBackground,
    ensureCert,
    getChallenge,
    signMobileconfig,
    getHealth,
  };
}

module.exports = {
  createAcmeManager,
  signMobileconfigWithFiles,
  splitFullchainPem,
  inspectCert,
};
