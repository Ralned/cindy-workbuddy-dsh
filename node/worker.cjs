'use strict';

/**
 * WorkBuddy main JSON-RPC stdio worker for Cindy.
 *
 * Handles:
 *  - Cindy Harness account lifecycle: accountStatus, accountLogin, accountLoginCancel, usage
 *  - Agent tools & Settings UI RPCs: wb/status, wb/quota, wb/checkin, wb/models,
 *    wb/dshPatch, wb/harnessState, wb/importDesktop, wb/signOut, wb/saveSettings
 *
 * stdout carries strictly one JSON-RPC 2.0 message per line; logs go to stderr.
 */

const readline = require('node:readline');
const core = require('./wb-core.cjs');

const USAGE_ACTIVE_TTL_MS = 15 * 1000;
const USAGE_IDLE_TTL_MS = 5 * 60 * 1000;
const CATALOG_TTL_MS = 6 * 60 * 60 * 1000;
const LOGIN_MAX_MS = 10 * 60 * 1000;
const LOGIN_POLL_MS = 2500;
const LOGIN_HEARTBEAT_MS = 10_000;

const client = new core.WorkBuddyUpstreamClient();
const loginClient = new core.WorkBuddyLoginClient();

// Track active browser login sessions keyed by accountKey.
const activeLogins = new Map();
// Coalesce concurrent usage fetches keyed by accountKey.
const inflightUsage = new Map();
// Cached dsh runtime + version (refreshed on explicit probe or custom path change).
let cachedDsh = { key: null, info: null, at: 0 };

const ACCOUNT_METHODS = [
  { id: 'browser-cn', label: '国内版浏览器登录', kind: 'browser' },
  { id: 'browser-global', label: '国际版浏览器登录', kind: 'browser' },
  { id: 'token-cn', label: '国内版 Access Token', kind: 'secret', secretLabel: 'Access Token' },
  { id: 'token-global', label: '国际版 Access Token', kind: 'secret', secretLabel: 'Access Token' },
];

const path = require('node:path');
const fs = require('node:fs');

function knownAccountsFilePath() {
  return path.join(core.defaultDataDir(), 'known-accounts.json');
}

function readKnownAccountDirs() {
  const doc = core.readJsonFile(knownAccountsFilePath());
  if (!doc || !Array.isArray(doc.dirs)) return [];
  return doc.dirs.filter((d) => typeof d === 'string' && d.trim() !== '');
}

function rememberAccountDir(accountDir) {
  if (!accountDir || !String(accountDir).trim()) return;
  const resolved = path.resolve(String(accountDir).trim());
  const existing = readKnownAccountDirs();
  if (existing.includes(resolved)) return;
  const next = [resolved, ...existing].slice(0, 32);
  try {
    core.writeJsonAtomic(knownAccountsFilePath(), { dirs: next });
  } catch (err) {
    logErr(`failed to record known accountDir: ${err.message}`);
  }
}

function listSignedInAccounts() {
  const seen = new Set();
  const out = [];
  const candidates = [undefined, ...readKnownAccountDirs()];
  for (const dir of candidates) {
    const key = dir ? path.resolve(dir) : '__default__';
    if (seen.has(key)) continue;
    seen.add(key);
    if (dir && !fs.existsSync(dir)) continue;
    const store = getStore(dir);
    const cred = store.readRaw();
    if (!cred) continue;
    const summary = store.identitySummary(cred);
    const usageCache = readUsageCache(dir);
    const planLabel = usageCache?.credits?.plan
      ? `${summary.plan} · ${usageCache.credits.plan}`
      : summary.plan;
    out.push({
      accountDir: dir || null,
      managed: Boolean(dir),
      region: core.realmOf(cred),
      account: { ...summary, plan: planLabel },
      lastQuota: usageCache && usageCache.updatedAt ? {
        credits: usageCache.credits || null,
        checkIn: usageCache.checkIn || null,
        updatedAt: usageCache.updatedAt,
      } : null,
    });
  }
  return out;
}

function resolveEffectiveAccountDir(explicitAccountDir) {
  if (explicitAccountDir && String(explicitAccountDir).trim()) {
    return String(explicitAccountDir).trim();
  }
  // Default store wins if signed in.
  if (getStore(undefined).readRaw()) return undefined;
  // Otherwise fall back to the first signed-in Cindy-managed account for plugin UI/tools.
  const accounts = listSignedInAccounts();
  if (accounts.length > 0 && accounts[0].accountDir) return accounts[0].accountDir;
  return undefined;
}

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function reply(id, result) {
  send({ jsonrpc: '2.0', id, result });
}

function replyError(id, code, message, data) {
  const err = { code, message: String(message || 'Internal error') };
  if (data !== undefined) err.data = data;
  send({ jsonrpc: '2.0', id, error: err });
}

function notify(method, params) {
  send({ jsonrpc: '2.0', method, params });
}

function logErr(msg) {
  process.stderr.write(`[workbuddy-worker] ${String(msg)}\n`);
}

function accountKeyFor(accountDir) {
  return accountDir && String(accountDir).trim() ? String(accountDir).trim() : '__default__';
}

function getStore(accountDir) {
  return new core.WorkBuddyStore({
    accountDir: accountDir && String(accountDir).trim() ? String(accountDir).trim() : undefined,
    client,
  });
}

function loadSettings() {
  const saved = core.readJsonFile(core.settingsFilePath()) || {};
  return {
    region: core.normalizeRegion(saved.region || 'cn'),
    dshPath: typeof saved.dshPath === 'string' ? saved.dshPath.trim() : '',
    onlyDeepSeek: saved.onlyDeepSeek === true,
  };
}

function saveSettings(patch = {}) {
  const current = loadSettings();
  const next = {
    region: patch.region !== undefined ? core.normalizeRegion(patch.region) : current.region,
    dshPath: patch.dshPath !== undefined ? String(patch.dshPath || '').trim() : current.dshPath,
    onlyDeepSeek: patch.onlyDeepSeek !== undefined ? Boolean(patch.onlyDeepSeek) : current.onlyDeepSeek,
  };
  core.writeJsonAtomic(core.settingsFilePath(), next);
  cachedDsh = { key: null, info: null, at: 0 };
  return next;
}

function getDshInfo(customPath, force = false) {
  const settings = loadSettings();
  const effectivePath = customPath !== undefined ? String(customPath || '').trim() : settings.dshPath;
  const now = Date.now();
  if (!force && cachedDsh.key === effectivePath && cachedDsh.info && now - cachedDsh.at < 60_000) {
    return cachedDsh.info;
  }
  const runtime = core.findDshRuntime(effectivePath || undefined);
  const version = runtime.available ? core.detectDshVersion(runtime) : undefined;
  const info = { ...runtime, ...(version ? { version } : {}) };
  cachedDsh = { key: effectivePath, info, at: now };
  return info;
}

function sortModelsDeepSeekFirst(models) {
  return [...models].sort((a, b) => {
    const aDs = /deepseek/i.test(a.id) || /deepseek/i.test(a.name || '') ? 0 : 1;
    const bDs = /deepseek/i.test(b.id) || /deepseek/i.test(b.name || '') ? 0 : 1;
    if (aDs !== bDs) return aDs - bDs;
    if (aDs === 0) {
      const rank = (id) => {
        const s = String(id).toLowerCase();
        if (s === 'deepseek-v4.1-flash') return 0;
        if (s === 'deepseek-v4-pro') return 1;
        if (s.includes('flash')) return 2;
        return 3;
      };
      const diff = rank(a.id) - rank(b.id);
      if (diff !== 0) return diff;
    }
    return String(a.id).localeCompare(String(b.id));
  });
}

async function resolveModels(params = {}) {
  const store = getStore(params.accountDir);
  const rawCred = store.readRaw();
  const settings = loadSettings();
  const region = params.region ? core.normalizeRegion(params.region) : (rawCred ? core.realmOf(rawCred) : settings.region);
  const cached = core.loadCachedCatalog(region);
  const stale = !cached.fetchedAt || (Date.now() - cached.fetchedAt > CATALOG_TTL_MS);

  let models = cached.models;
  let source = cached.source;
  let fetchedAt = cached.fetchedAt;
  let warning;

  if ((params.refresh === true || stale) && rawCred) {
    try {
      const cred = await store.resolve();
      if (cred && core.realmOf(cred) === region) {
        const live = await client.fetchModels(cred);
        if (Array.isArray(live) && live.length > 0) {
          models = live;
          source = client.lastCatalog?.source || 'live';
          fetchedAt = Date.now();
          core.saveCachedCatalog(region, live, source);
        }
      }
    } catch (err) {
      warning = String(err?.message || err);
    }
  }

  let ordered = sortModelsDeepSeekFirst(models).map((m) => core.modelWithCurrentPromotion(core.applyMeasuredWindow(m)));
  if (params.onlyDeepSeek === true || params.filter === 'deepseek') {
    ordered = ordered.filter((m) => /deepseek/i.test(m.id) || /deepseek/i.test(m.name || ''));
  } else if (typeof params.filter === 'string' && params.filter.trim() !== '') {
    const q = params.filter.trim().toLowerCase();
    ordered = ordered.filter((m) => m.id.toLowerCase().includes(q) || String(m.name || '').toLowerCase().includes(q));
  }

  return {
    region,
    source,
    fetchedAt,
    ...(warning ? { warning } : {}),
    models: ordered,
    cindyModels: ordered.map((m) => {
      const formatted = core.formatModelForCindy(m);
      return { ...formatted, id: JSON.stringify(['workbuddy', m.id]) };
    }),
  };
}

function readUsageCache(accountDir) {
  return core.readJsonFile(core.usageCacheFileFor(accountDir)) || null;
}

function writeUsageCache(accountDir, entry) {
  try {
    core.writeJsonAtomic(core.usageCacheFileFor(accountDir), entry);
  } catch (err) {
    logErr(`failed to persist usage cache: ${err.message}`);
  }
}

async function fetchQuotaSnapshot(params = {}, requestMeta = {}) {
  const accountDir = params.accountDir;
  const store = getStore(accountDir);
  const rawCred = store.readRaw();
  if (!rawCred) return { signedIn: false, usage: null, credits: null, checkIn: null };

  const key = accountKeyFor(accountDir);
  const cache = readUsageCache(accountDir);
  const now = Date.now();
  const force = params.force === true || requestMeta?.retryTimedOutUsage === true;
  const ttl = params.active !== false ? USAGE_ACTIVE_TTL_MS : USAGE_IDLE_TTL_MS;
  const fp = store.identitySummary(rawCred).fingerprint;

  if (!force && cache && cache.fingerprint === fp && cache.updatedAt && (now - cache.updatedAt < ttl)) {
    return {
      signedIn: true,
      cached: true,
      region: core.realmOf(rawCred),
      credits: cache.credits || null,
      usage: cache.usage || null,
      checkIn: cache.checkIn || null,
      updatedAt: cache.updatedAt,
    };
  }

  if (inflightUsage.has(key)) return inflightUsage.get(key);

  const task = (async () => {
    try {
      const cred = await store.resolve();
      if (!cred) return { signedIn: false, usage: null, credits: null, checkIn: null };
      const credits = await client.fetchCredits(cred);
      const checkIn = await client.checkInStatus(cred).catch(() => null);
      const updatedAt = Date.now();
      const usage = core.creditsToCindyUsage(credits, updatedAt);
      writeUsageCache(accountDir, { fingerprint: fp, updatedAt, credits, usage, checkIn });
      return {
        signedIn: true,
        cached: false,
        region: core.realmOf(cred),
        credits,
        usage,
        checkIn,
        updatedAt,
      };
    } catch (err) {
      if (cache && cache.fingerprint === fp && cache.usage) {
        return {
          signedIn: true,
          cached: true,
          stale: true,
          error: String(err?.message || err),
          region: core.realmOf(rawCred),
          credits: cache.credits || null,
          usage: cache.usage || null,
          checkIn: cache.checkIn || null,
          updatedAt: cache.updatedAt,
        };
      }
      throw err;
    } finally {
      inflightUsage.delete(key);
    }
  })();

  inflightUsage.set(key, task);
  return task;
}

async function handleAccountStatus(params = {}) {
  if (params.accountDir) rememberAccountDir(params.accountDir);
  const store = getStore(params.accountDir);
  const cred = store.readRaw();
  if (!cred) return { state: 'signed-out' };
  const summary = store.identitySummary(cred);
  const cache = readUsageCache(params.accountDir);
  if (cache?.credits?.plan) {
    summary.plan = `${summary.plan} · ${cache.credits.plan}`;
  }
  return summary;
}

async function runBrowserLogin(region, accountDir, progressCb) {
  const key = accountKeyFor(accountDir);
  if (activeLogins.has(key)) {
    return { ok: false, error: 'busy', message: '当前已有一个登录流程正在进行中。' };
  }
  const token = { cancelled: false, state: null, region };
  activeLogins.set(key, token);
  try {
    const attempt = await loginClient.begin(region);
    token.state = attempt.state;
    const opened = core.openExternalUrl(attempt.authUrl);
    progressCb?.({ phase: 'opened', region: attempt.region, authUrl: attempt.authUrl, opened });
    logErr(`browser login started (${attempt.region}); opened=${opened}`);

    const deadline = Date.now() + LOGIN_MAX_MS;
    let lastHeartbeat = Date.now();
    while (Date.now() < deadline) {
      if (token.cancelled) {
        return { ok: false, error: 'cancelled', message: '已取消登录。' };
      }
      await new Promise((r) => setTimeout(r, LOGIN_POLL_MS));
      if (token.cancelled) {
        return { ok: false, error: 'cancelled', message: '已取消登录。' };
      }
      let outcome;
      try {
        outcome = await loginClient.poll(attempt);
      } catch (err) {
        logErr(`login poll transient error: ${err.message}`);
        outcome = { status: 'pending' };
      }
      if (outcome.status === 'complete' && outcome.credential) {
        const store = getStore(accountDir);
        store.save(outcome.credential);
        // Clear old usage cache so the next query reads the fresh account.
        writeUsageCache(accountDir, { fingerprint: null, updatedAt: 0 });
        return { ok: true, account: store.identitySummary(outcome.credential) };
      }
      if (Date.now() - lastHeartbeat >= LOGIN_HEARTBEAT_MS) {
        lastHeartbeat = Date.now();
        progressCb?.({ phase: 'waiting', region: attempt.region, remainingSec: Math.max(0, Math.round((deadline - Date.now()) / 1000)) });
      }
    }
    return { ok: false, error: 'timeout', message: '浏览器登录超时，请重试。' };
  } catch (err) {
    return { ok: false, error: 'failed', message: String(err?.message || err) };
  } finally {
    if (token.state) loginClient.forget(token.state);
    if (activeLogins.get(key) === token) activeLogins.delete(key);
  }
}

async function handleAccountLogin(params = {}) {
  const methodId = String(params.methodId || '').trim();
  const accountDir = params.accountDir;
  if (accountDir) rememberAccountDir(accountDir);

  if (methodId === 'browser-cn' || methodId === 'browser-global') {
    const region = methodId === 'browser-global' ? 'global' : 'cn';
    return runBrowserLogin(region, accountDir, (progress) => {
      notify('login/progress', { harnessId: params.harnessId || 'workbuddy', ...progress });
    });
  }

  if (methodId === 'token-cn' || methodId === 'token-global') {
    const region = methodId === 'token-global' ? 'global' : 'cn';
    const parsed = core.parseSecretTokenInput(params.secret, region);
    if (!parsed) {
      return { ok: false, error: 'invalid-secret', message: '未能识别有效的 Access Token 或 WorkBuddy JSON 凭据。' };
    }
    const store = getStore(accountDir);
    store.save(parsed);
    writeUsageCache(accountDir, { fingerprint: null, updatedAt: 0 });
    return { ok: true };
  }

  return { ok: false, error: 'unsupported', message: `不支持的登录方式: ${methodId}` };
}

function handleAccountLoginCancel(params = {}) {
  const key = accountKeyFor(params.accountDir);
  const active = activeLogins.get(key);
  if (active) {
    active.cancelled = true;
    if (active.state) loginClient.forget(active.state);
  }
  return { ok: true };
}

async function buildHarnessState(params = {}) {
  const settings = loadSettings();
  const dsh = getDshInfo(params.dshPath, params.force === true);
  const catalog = await resolveModels({
    region: params.region || settings.region,
    onlyDeepSeek: params.onlyDeepSeek ?? settings.onlyDeepSeek,
    refresh: params.refresh === true,
    accountDir: params.accountDir,
  });

  const entry = {
    id: 'workbuddy',
    // Keep available=true so Cindy exposes accounts & quota in Settings -> Model Providers
    // even if dsh is not yet installed on this machine. wb-dsh-acp.cjs reports a clear
    // action-required error when launching a session without dsh.
    available: true,
    ...(dsh.version ? { version: dsh.version } : {}),
    ...(!dsh.available ? { message: dsh.message } : {}),
    modes: ['default', 'acceptEdits', 'auto'],
    defaultMode: 'default',
    reportsUsage: true,
    accounts: {
      methods: ACCOUNT_METHODS,
    },
    models: catalog.cindyModels.slice(0, 200),
  };
  return { harnesses: [entry], dsh, catalogSource: catalog.source, catalogFetchedAt: catalog.fetchedAt };
}

async function handleCheckIn(params = {}) {
  const store = getStore(params.accountDir);
  const cred = await store.resolve();
  if (!cred) return { ok: false, error: 'signed-out', message: 'WorkBuddy 未登录，请先登录账号。' };
  const result = await client.checkIn(cred);
  // Invalidate usage cache after successful claim so quota refreshes immediately.
  if (result.status === 'claimed') {
    writeUsageCache(params.accountDir, { fingerprint: null, updatedAt: 0 });
  }
  return { ok: true, region: core.realmOf(cred), result };
}

async function handleImportDesktop(params = {}) {
  const region = core.normalizeRegion(params.region || loadSettings().region);
  const cred = await core.readDesktopCredential(region);
  if (!cred) {
    return { ok: false, message: `未找到本机 WorkBuddy ${region === 'global' ? 'AI' : 'CN'} 桌面客户端登录凭据，请改用浏览器登录。` };
  }
  const store = getStore(params.accountDir);
  store.save(cred);
  writeUsageCache(params.accountDir, { fingerprint: null, updatedAt: 0 });
  return { ok: true, account: store.identitySummary(cred) };
}

async function handleDispatch(request) {
  const method = request.method;
  const params = request.params || {};
  const requestMeta = request.cindy || {};

  switch (method) {
    case 'usage': {
      if (params.accountDir) rememberAccountDir(params.accountDir);
      const snap = await fetchQuotaSnapshot({ accountDir: params.accountDir, active: true }, requestMeta);
      return snap.signedIn ? snap.usage : null;
    }
    case 'accountStatus':
      return handleAccountStatus(params);
    case 'accountLogin':
      return handleAccountLogin(params);
    case 'accountLoginCancel':
      return handleAccountLoginCancel(params);
    case 'wb/status': {
      const settings = loadSettings();
      const effectiveDir = resolveEffectiveAccountDir(params.accountDir);
      const store = getStore(effectiveDir);
      const cred = store.readRaw();
      const dsh = getDshInfo(params.dshPath, params.force === true);
      const region = cred ? core.realmOf(cred) : settings.region;
      const cached = core.loadCachedCatalog(region);
      const usageCache = readUsageCache(effectiveDir);
      const accounts = listSignedInAccounts();
      const summary = store.identitySummary(cred);
      if (usageCache?.credits?.plan && summary.state === 'signed-in') {
        summary.plan = `${summary.plan} · ${usageCache.credits.plan}`;
      }
      return {
        signedIn: Boolean(cred),
        account: summary,
        accountDir: effectiveDir || null,
        managed: Boolean(effectiveDir),
        accounts,
        region,
        settings,
        dsh,
        modelsCount: cached.models.length,
        deepSeekCount: cached.models.filter((m) => /deepseek/i.test(m.id) || /deepseek/i.test(m.name || '')).length,
        catalogSource: cached.source,
        catalogFetchedAt: cached.fetchedAt,
        lastQuota: usageCache && usageCache.updatedAt ? {
          credits: usageCache.credits || null,
          checkIn: usageCache.checkIn || null,
          updatedAt: usageCache.updatedAt,
        } : null,
      };
    }
    case 'wb/quota': {
      const effectiveDir = resolveEffectiveAccountDir(params.accountDir);
      const res = await fetchQuotaSnapshot({ ...params, accountDir: effectiveDir }, requestMeta);
      return { ...res, accountDir: effectiveDir || null };
    }
    case 'wb/checkin': {
      const effectiveDir = resolveEffectiveAccountDir(params.accountDir);
      return handleCheckIn({ ...params, accountDir: effectiveDir });
    }
    case 'wb/models': {
      const effectiveDir = resolveEffectiveAccountDir(params.accountDir);
      return resolveModels({ ...params, accountDir: effectiveDir });
    }
    case 'wb/dshPatch': {
      const settings = loadSettings();
      const region = params.region ? core.normalizeRegion(params.region) : settings.region;
      const catalog = await resolveModels({
        region,
        onlyDeepSeek: params.onlyDeepSeek !== false,
        refresh: params.refresh === true,
        accountDir: params.accountDir,
      });
      const yaml = core.buildCordisPatchYaml({
        baseUrl: params.baseUrl || `http://127.0.0.1:${core.DEFAULT_SHIM_PORT}/v1`,
        apiKeyEnv: params.apiKeyEnv || 'WORKBUDDY_SHIM_KEY',
        providerId: params.providerId || 'workbuddy',
        mode: params.mode === 'insert' ? 'insert' : 'update',
        displayName: region === 'global' ? 'WorkBuddy AI' : 'WorkBuddy',
        models: catalog.models,
        region,
      });
      return {
        region,
        providerId: params.providerId || 'workbuddy',
        models: catalog.models.map((m) => ({ id: m.id, name: m.name, contextWindow: m.contextWindow, maxTokens: m.maxTokens, billing: m.billing })),
        yaml,
        dsh: getDshInfo(params.dshPath),
      };
    }
    case 'wb/harnessState':
      return buildHarnessState(params);
    case 'wb/importDesktop':
      return handleImportDesktop(params);
    case 'wb/signOut': {
      const store = getStore(params.accountDir);
      store.clear();
      writeUsageCache(params.accountDir, { fingerprint: null, updatedAt: 0 });
      return { ok: true };
    }
    case 'wb/saveSettings': {
      const settings = saveSettings(params);
      const state = await buildHarnessState({ region: settings.region, dshPath: settings.dshPath, onlyDeepSeek: settings.onlyDeepSeek });
      return { ok: true, settings, ...state };
    }
    case 'wb/startLogin': {
      const region = core.normalizeRegion(params.region || loadSettings().region);
      // Fire-and-forget notification-driven browser login for Settings UI.
      const key = accountKeyFor(params.accountDir);
      if (activeLogins.has(key)) return { ok: false, error: 'busy', message: '登录流程已在进行中。' };
      void runBrowserLogin(region, params.accountDir, (progress) => {
        notify('wb/login-progress', progress);
      }).then((result) => {
        notify('wb/login-done', result);
      });
      return { ok: true, started: true, region };
    }
    case 'wb/cancelLogin':
      return handleAccountLoginCancel(params);
    case 'echo':
      return { text: String(params.text || '') };
    default: {
      const err = new Error(`Method not found: ${method}`);
      err.code = -32601;
      throw err;
    }
  }
}

readline.createInterface({ input: process.stdin }).on('line', async (line) => {
  if (!line || !line.trim()) return;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    replyError(null, -32700, 'Parse error');
    return;
  }
  const hasId = Object.prototype.hasOwnProperty.call(request, 'id') && request.id !== undefined;
  try {
    const result = await handleDispatch(request);
    if (hasId) reply(request.id, result);
  } catch (err) {
    if (!hasId) {
      logErr(err?.message || err);
      return;
    }
    const code = Number.isInteger(err?.code) ? err.code : -32603;
    const data = err?.name === 'TimeoutError' ? { reason: 'usage-timeout' } : undefined;
    replyError(request.id, code, err?.message || String(err), data);
  }
});
