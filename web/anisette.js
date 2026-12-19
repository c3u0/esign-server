// Gestionnaire du pool de serveurs Anisette v3 + pré-chauffage sécurisé de state.plist
// Aucune donnée de compte Apple n'est jamais stockée ou partagée : state.plist ne contient
// que l'identifiant technique machine Anisette (keychain_identifier + adi_pb).
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { spawn } = require('child_process');

const DEFAULT_POOL = [
  'https://anisette.lillq.me',
  'https://ani.xu30.top',
  'https://ani.idevicehacked.com',
  'https://anisette.wedotstud.io',
  'https://ani.sidestore.io',
  'https://new.ani.sidestore.io',
  'https://ani.846969.xyz',
  'https://mac-ani.jkcoxson.com',
];

const PROVISION_FAIL_TTL_MS = 15 * 60 * 1000;

function normalizeUrl(u) {
  return String(u || '').trim().replace(/\/+$/, '');
}

function serverHash(url) {
  return crypto.createHash('sha256').update(normalizeUrl(url)).digest('hex').slice(0, 12);
}

function createAnisetteManager({ rootDir, binPath, cacheDir }) {
  const CACHE_DIR = cacheDir || process.env.ANISETTE_CACHE_DIR || path.join(rootDir, 'cache', 'anisette');
  fs.mkdirSync(CACHE_DIR, { recursive: true, mode: 0o700 });

  const envPool = (process.env.ANISETTE_POOL || '')
    .split(',')
    .map(normalizeUrl)
    .filter((u) => /^https?:\/\//.test(u));

  let pool = envPool.length ? [...new Set(envPool)] : [...DEFAULT_POOL];
  let ranked = []; // [{ url, ms, ok }]
  let lastProbeAt = 0;
  let probing = null;
  const warming = new Set(); // serverHash currently being pre-warmed
  const provisionFailed = new Map(); // url -> failedAt timestamp

  function statePathFor(url) {
    return path.join(CACHE_DIR, serverHash(url), 'state.plist');
  }

  function hasValidState(url) {
    try {
      const p = statePathFor(url);
      if (!fs.existsSync(p)) return false;
      const content = fs.readFileSync(p, 'utf8');
      return content.includes('<key>adi_pb</key>') && content.includes('<data>');
    } catch (_) {
      return false;
    }
  }

  function isProvisionFailed(url) {
    const ts = provisionFailed.get(url);
    if (!ts) return false;
    if (Date.now() - ts > PROVISION_FAIL_TTL_MS) {
      provisionFailed.delete(url);
      return false;
    }
    return true;
  }

  async function refreshPoolFromSideStore() {
    if (envPool.length) return;
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4000);
      const r = await fetch('https://servers.sidestore.io/servers.json', { signal: ctrl.signal });
      clearTimeout(t);
      if (!r.ok) return;
      const data = await r.json();
      if (data && Array.isArray(data.servers)) {
        const discovered = data.servers
          .filter((s) => s && s.kind === 2 && typeof s.address === 'string')
          .map((s) => normalizeUrl(s.address))
          .filter((u) => /^https:\/\//.test(u));
        pool = [...new Set([...DEFAULT_POOL, ...discovered])];
      }
    } catch (_) {}
  }

  async function probeOne(url) {
    const t0 = Date.now();
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 2500);
    try {
      const r = await fetch(url + '/v3/client_info', {
        signal: ctrl.signal,
        headers: { 'Accept': 'application/json' },
      });
      clearTimeout(t);
      if (!r.ok) return { url, ok: false, ms: Date.now() - t0 };
      const txt = await r.text();
      if (!txt.includes('client_info')) return { url, ok: false, ms: Date.now() - t0 };
      return { url, ok: true, ms: Date.now() - t0 };
    } catch (_) {
      clearTimeout(t);
      return { url, ok: false, ms: Date.now() - t0 };
    }
  }

  async function probeAll() {
    if (probing) return probing;
    probing = (async () => {
      await refreshPoolFromSideStore();
      const results = await Promise.all(pool.map(probeOne));
      const healthy = results.filter((r) => r.ok).sort((a, b) => a.ms - b.ms);
      ranked = healthy;
      lastProbeAt = Date.now();
      if (healthy.length > 0) {
        console.log(
          '[anisette] Serveurs v3 actifs (' + healthy.length + '/' + results.length + '): ' +
          healthy.slice(0, 4).map((h) => h.url + ' (' + h.ms + 'ms)').join(', ')
        );
      } else {
        console.warn('[anisette] Aucun serveur v3 n’a répondu au probe (<2.5s), utilisation du pool par défaut.');
      }
      probing = null;
      return ranked;
    })();
    return probing;
  }

  // Pré-chauffe state.plist (sans aucun compte Apple) pour un serveur Anisette sain
  function prewarmServer(url) {
    const h = serverHash(url);
    if (hasValidState(url)) {
      provisionFailed.delete(url);
      return Promise.resolve(true);
    }
    if (warming.has(h)) return Promise.resolve(false);
    if (!fs.existsSync(binPath)) return Promise.resolve(false);
    warming.add(h);

    return new Promise((resolve) => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'esign-prewarm-'));
      const cleanup = () => {
        warming.delete(h);
        try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {}
      };

      const env = {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        LANG: 'C.UTF-8',
        XDG_CONFIG_HOME: tmp,
        ANISETTE_URL: url,
        RUST_LOG: 'error',
      };

      const child = spawn(binPath, ['account', 'login', '-u', 'prewarm-noreply@invalid.local'], {
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      let stderrBuf = '';
      child.stderr.on('data', (d) => {
        if (stderrBuf.length < 600) stderrBuf += d.toString();
      });

      const killTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch (_) {}
      }, 20000);

      try {
        child.stdin.write('PrewarmDummyPass123!\n');
        child.stdin.end();
      } catch (_) {}

      child.on('error', () => {
        clearTimeout(killTimer);
        provisionFailed.set(url, Date.now());
        cleanup();
        resolve(false);
      });

      child.on('close', () => {
        clearTimeout(killTimer);
        let ok = false;
        try {
          const src = path.join(tmp, 'PlumeImpactor', 'state.plist');
          if (fs.existsSync(src)) {
            const content = fs.readFileSync(src, 'utf8');
            if (content.includes('<key>adi_pb</key>') && content.includes('<data>')) {
              const dstDir = path.join(CACHE_DIR, h);
              fs.mkdirSync(dstDir, { recursive: true, mode: 0o700 });
              const tmpDst = path.join(dstDir, 'state.plist.tmp.' + process.pid);
              fs.writeFileSync(tmpDst, content, { mode: 0o600 });
              fs.renameSync(tmpDst, path.join(dstDir, 'state.plist'));
              ok = true;
              provisionFailed.delete(url);
              console.log('[anisette] Cache technique state.plist pré-chauffé pour ' + url);
            }
          }
        } catch (e) {
          console.warn('[anisette] Échec pré-chauffage ' + url + ':', e.message);
        }
        if (!ok) {
          provisionFailed.set(url, Date.now());
          const reason = stderrBuf.replace(/\s+/g, ' ').trim().slice(0, 180);
          console.warn('[anisette] Provisioning échoué (serveur rétrogradé) ' + url + (reason ? ' — ' + reason : ''));
        }
        cleanup();
        resolve(ok);
      });
    });
  }

  async function probeAndPrewarm() {
    const healthy = await probeAll();
    const targetWarmed = 2;
    let warmedNow = pool.filter((u) => hasValidState(u)).length;

    // Essaie les serveurs ayant répondu au probe jusqu'à en avoir au moins 2 réellement pré-chauffés
    for (const entry of healthy) {
      if (warmedNow >= targetWarmed) break;
      if (hasValidState(entry.url)) continue;
      if (isProvisionFailed(entry.url)) continue;
      const ok = await prewarmServer(entry.url);
      if (ok) warmedNow += 1;
    }

    // Si aucun serveur du probe rapide n'a réussi le provisioning, tente les autres serveurs du pool
    if (warmedNow === 0) {
      const healthySet = new Set(healthy.map((h) => h.url));
      for (const url of pool) {
        if (healthySet.has(url) || hasValidState(url) || isProvisionFailed(url)) continue;
        const ok = await prewarmServer(url);
        if (ok) {
          warmedNow += 1;
          break;
        }
      }
    }
  }

  function startBackground() {
    if (process.env.ANISETTE_DISABLE_PREWARM === '1') return;
    setTimeout(() => {
      probeAndPrewarm().catch((e) => console.warn('[anisette] init:', e.message));
    }, 1000).unref();

    setInterval(() => {
      probeAndPrewarm().catch((e) => console.warn('[anisette] refresh:', e.message));
    }, 10 * 60 * 1000).unref();
  }

  function rankServers() {
    const latencyMap = new Map(ranked.map((r) => [r.url, r.ms]));
    const healthySet = new Set(ranked.map((r) => r.url));
    const allUrls = [...new Set([...ranked.map((r) => r.url), ...pool])];

    const byLatency = (a, b) => {
      const ma = latencyMap.has(a) ? latencyMap.get(a) : 999999;
      const mb = latencyMap.has(b) ? latencyMap.get(b) : 999999;
      return ma - mb;
    };

    // Priorité 1 : serveurs ayant réussi le provisioning complet (state.plist valide)
    const tierWarmed = allUrls.filter((u) => hasValidState(u) && !isProvisionFailed(u)).sort(byLatency);
    // Priorité 2 : serveurs ayant répondu au probe et non échoués en provisioning
    const tierHealthyUntested = allUrls.filter((u) => !hasValidState(u) && healthySet.has(u) && !isProvisionFailed(u)).sort(byLatency);
    // Priorité 3 : autres serveurs du pool non échoués
    const tierUntested = allUrls.filter((u) => !hasValidState(u) && !healthySet.has(u) && !isProvisionFailed(u));
    // Priorité 4 : serveurs ayant échoué au provisioning (rétrogradés en dernier recours)
    const tierDemoted = allUrls.filter((u) => isProvisionFailed(u)).sort(byLatency);

    return {
      ordered: [...tierWarmed, ...tierHealthyUntested, ...tierUntested, ...tierDemoted],
      warmed: tierWarmed,
      demoted: tierDemoted,
      latencyMap,
    };
  }

  // Retourne la liste ordonnée des serveurs à essayer (pré-chauffés d'abord, puis sains, puis fallback)
  function getOrderedServers() {
    if (Date.now() - lastProbeAt > 3 * 60 * 1000 && !probing && process.env.ANISETTE_DISABLE_PREWARM !== '1') {
      probeAll().catch(() => {});
    }
    return rankServers().ordered;
  }

  function getHealth() {
    const { ordered, warmed, demoted, latencyMap } = rankServers();
    const active = warmed[0] || ordered[0] || null;
    return {
      healthyCount: ranked.length,
      activeServer: active,
      activeLatencyMs: active && latencyMap.has(active) ? latencyMap.get(active) : null,
      warmedCount: warmed.length,
      warmedServers: warmed,
      failedProvisionCount: demoted.length,
      cacheDir: CACHE_DIR,
    };
  }

  return {
    cacheDir: CACHE_DIR,
    startBackground,
    probeAll,
    prewarmServer,
    getOrderedServers,
    getHealth,
    hasValidState,
  };
}

module.exports = { createAnisetteManager, serverHash, DEFAULT_POOL };
