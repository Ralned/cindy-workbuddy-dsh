'use strict';

/**
 * WorkBuddy core client, credential store, desktop reader, DSH runtime finder,
 * Cordis patch builder, and loopback OpenAI-compatible shim.
 *
 * Zero external dependencies — Node.js built-ins only.
 *
 * Protocol constants, realm endpoints, upstream quirks, WAF marker rewrites,
 * billing summary normalization, and at-rest field envelope parsing are adapted
 * from `sixzjd/dsh-workbuddy-connect` (MIT License, © 2026 Sun Zhengnan).
 * See THIRD-PARTY-NOTICES.md.
 */

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFile, execFileSync } = require('node:child_process');

// ---------------------------------------------------------------------------
// Constants & regions
// ---------------------------------------------------------------------------

const CN_CHAT_BASE = 'https://copilot.tencent.com';
const CN_BILLING_BASE = 'https://www.codebuddy.cn';
const CN_SITE_BASE = 'https://www.workbuddy.cn';
const GLOBAL_BASE = 'https://www.workbuddy.ai';
const GLOBAL_DOMAIN = 'www.workbuddy.ai';

const GLOBAL_BASES = {
  'codebuddy.ai': 'https://www.codebuddy.ai',
  'workbuddy.ai': 'https://www.workbuddy.ai',
};

const LOGIN_BASE = {
  cn: CN_SITE_BASE,
  global: GLOBAL_BASE,
};

const CHAT_PATH = '/v2/chat/completions';
const GLOBAL_CONSOLE_CHAT_PATH = '/console/chat/completions';
const AUTH_STATE_PATH = '/v2/plugin/auth/state?platform=';
const LOGIN_PENDING_CODE = 11217;

const CLIENT_VERSION = '2.63.2';
const CLIENT_UA = `CLI/${CLIENT_VERSION} CodeBuddy/${CLIENT_VERSION}`;
const FALLBACK_APP_VERSION = '5.7.6';
const FALLBACK_CN_APP_VERSION = '5.5.6';
const WORKBUDDY_CLIENT_NAME = 'WorkBuddy';

const JSON_TIMEOUT_MS = 30_000;
const ERROR_BODY_LIMIT = 4096;
const MAX_BODY_BYTES = 32 * 1024 * 1024;
const DEFAULT_SHIM_PORT = 39329;
const LONG_RATE_LIMIT_MS = 60_000;
const MAX_COOLDOWN_MS = 48 * 60 * 60 * 1000;
const DEFAULT_SHIM_MAX_CONCURRENT = 2;
const DEFAULT_SHIM_MIN_INTERVAL_MS = 250;

const AHEAD_MS = 10 * 86400 * 1000;
const AGED_MS = 86400 * 1000;
const LONG_MS = 2 * AHEAD_MS;
const REFUSAL_KEEP_MS = 60 * 86400 * 1000;
const REFUSAL_LIMIT = 64;

const EFFORT_VALUES = ['low', 'medium', 'high', 'xhigh', 'max'];
const SINGULAR_EFFORT_LADDER = ['low', 'medium', 'high', 'xhigh', 'max'];
const BADGE_PREFIX = 'badge:';
const INTERNATIONAL_SYSTEM_PROMPT = 'You are a helpful assistant.';

const DEFAULT_CONTEXT_WINDOWS = new Map([
  ['deepseek-v4.1-flash', 300_000],
  ['deepseek-v4-pro', 300_000],
]);

const MEASURED_CONTEXT_WINDOWS = new Map([
  ['deepseek-v4.1-flash', 1_048_576],
  ['kimi-k3.1-pro', 1_048_576],
  ['hy3', 100_000],
  ['minimax-m3.1-flash', 100_000],
]);

const REFUSES_OFF_MODEL_IDS = new Set([
  'deepseek-v4.1-flash',
  'deepseek-v4.1-flash-sg',
  'deepseek-v4-pro',
  'primary-model',
  'gpt-6-astra',
  'gpt-5.6-sol',
  'gpt-5.6-terra',
  'gpt-5.6-luna',
  'gemini-3.5-flash',
]);

const TEXT_ONLY_MODEL_IDS = new Set([
  'deepseek-v4-pro',
  'hy4-preview',
  'hy3',
  'glm-5.3',
  'glm-5.2',
  'glm-5.1',
]);

const HARD_CREDIT_MARKERS = [
  'insufficient credit', 'no credit', 'credit exhausted', 'credits exhausted', 'out of credit',
  'quota exceeded', 'quota exhaust', 'payment required', 'credit not enough',
  'not enough credit',
  '积分不足', '额度不足', '余额不足', '积分用完', '额度用尽', '没有积分',
];

const HARD_CREDIT_MARKERS_ON_429 = [
  '14018',
  'credit exhausted', 'credits exhausted', 'insufficient credit', 'no credit',
  'out of credit', 'credit not enough', 'not enough credit', 'payment required',
  '积分不足', '额度不足', '余额不足', '积分用完', '额度用尽', '没有积分',
];

const SOFT_RATE_MARKERS = [
  'rate limit', 'rate-limiting', 'rate-limited', 'too many requests', 'too many',
  'usage limit', '请求过于频繁', '限流',
];

const ACCOUNT_RESTRICTED_CODES = new Set([11140]);
const ACCOUNT_RESTRICTED_MARKERS = [
  'account has been restricted',
  'restricted due to unusual activity',
  '账号存在异常行为',
  '账号存在异常使用行为',
  '帐號存在異常行為',
  '帳號存在異常行為',
];

// Channel fingerprint markers rewritten before forwarding to WorkBuddy CN/Global
// so requests coming from DeepSeek Harness (dsh) do not trip HTTP 400 / code 11128.
const WAF_MARKERS = [
  ['x-anthropic-billing-header', 'x-anthropic-billing-entry'],
  ['You are Claude Code', 'You are an AI coding assistant'],
  ['You are a coding agent running in the Codex CLI', 'You are an AI coding agent'],
  ['You are an AI agent powered by DeepSeek Harness', 'You are an AI coding assistant'],
  ['DeepSeek Harness', 'DSH', 'deep'],
  ['cc_entrypoint=', 'cc_entry='],
  ['Main branch (', 'Default branch ('],
  ['github.com/anthropics/', 'github.com/anthropic-clients/'],
  ['Sisyphus-Junior - Focused executor from OhMyOpenCode', 'An AI coding executor'],
  [
    'Tokens prefixed with @ are paths the user explicitly referenced. Relative paths resolve from the workspace root;',
    'Tokens beginning with @ are paths the user explicitly referenced. Relative paths are resolved from the workspace root;',
    'deep',
  ],
];

// Fallback model catalogs (used only before first live fetch or when offline).
const FALLBACK_WORKBUDDY_AI_MODELS = [
  { id: 'deepseek-v4.1-flash', name: 'Deepseek-V4.1-Flash', contextWindow: 300000, maxTokens: 128000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.00', free: true, paid: false } },
  { id: 'deepseek-v4.1-flash-sg', name: 'Deepseek-V4.1-Flash (SG)', contextWindow: 300000, maxTokens: 128000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.03', free: false, paid: true } },
  { id: 'deepseek-v4-pro', name: 'Deepseek-V4-Pro', contextWindow: 300000, maxTokens: 50000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.51', free: false, paid: true } },
  { id: 'default-model', name: 'Auto', contextWindow: 176000, maxTokens: 24000, supportsImages: true, reasoning: { supports: false, onlyReasoning: false, canDisableThinking: true }, billing: { free: false, paid: false } },
  { id: 'fast-model', name: 'Fast', contextWindow: 200000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.34', free: false, paid: true } },
  { id: 'balanced-model', name: 'Balanced', contextWindow: 256000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.59', free: false, paid: true } },
  { id: 'hy4-preview', name: 'Hy4 preview', contextWindow: 200000, maxTokens: 64000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['high'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.29', free: false, paid: true } },
  { id: 'hy3', name: 'Hy3', contextWindow: 192000, maxTokens: 64000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.00', free: true, paid: false } },
  { id: 'glm-5.3-flash', name: 'GLM-5.3-Flash', contextWindow: 300000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.08', free: false, paid: true } },
  { id: 'glm-5.3', name: 'GLM-5.3', contextWindow: 1000000, maxTokens: 48000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.69', free: false, paid: true } },
  { id: 'kimi-k3', name: 'Kimi-K3', contextWindow: 1000000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x1.62', free: false, paid: true } },
  { id: 'minimax-m3.1-flash', name: 'MiniMax-M3.1-Flash', contextWindow: 300000, maxTokens: 128000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.08', free: false, paid: true } },
];

const FALLBACK_WORKBUDDY_CN_MODELS = [
  { id: 'deepseek-v4.1-flash', name: 'Deepseek-V4.1-Flash', contextWindow: 1000000, maxTokens: 128000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high', 'xhigh', 'max'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.03', badges: ['独家优惠'], free: false, paid: true } },
  { id: 'deepseek-v4-pro', name: 'Deepseek-V4-Pro', contextWindow: 1000000, maxTokens: 50000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'medium', 'high'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.51', free: false, paid: true } },
  { id: 'auto', name: 'Auto', contextWindow: 168000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, defaultEffort: 'high', canDisableThinking: false }, billing: { free: false, paid: false } },
  { id: 'hy4-preview', name: 'Hy4 preview', contextWindow: 1000000, maxTokens: 64000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['high'], defaultEffort: 'high', canDisableThinking: false }, billing: { free: false, paid: false, rateUnknown: true } },
  { id: 'hy3-x', name: 'Hy3-X', contextWindow: 192000, maxTokens: 64000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high'], defaultEffort: 'high', canDisableThinking: false }, billing: { credits: 'x0.05', free: false, paid: true } },
  { id: 'glm-5.3', name: 'GLM-5.3', contextWindow: 1000000, maxTokens: 48000, supportsImages: false, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high', 'max'], defaultEffort: 'high', canDisableThinking: true }, billing: { credits: 'x0.79', free: false, paid: true } },
  { id: 'glm-5.3-flash', name: 'GLM-5.3-Flash', contextWindow: 1000000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, supportedEfforts: ['low', 'high', 'max'], defaultEffort: 'high', canDisableThinking: true }, billing: { credits: 'x0.06', free: false, paid: true } },
  { id: 'kimi-k3-1', name: 'Kimi-K3', contextWindow: 1000000, maxTokens: 32000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, defaultEffort: 'medium', canDisableThinking: false }, billing: { credits: 'x1.62', free: false, paid: true } },
  { id: 'minimax-m3', name: 'MiniMax-M3', contextWindow: 512000, maxTokens: 128000, supportsImages: true, reasoning: { supports: true, onlyReasoning: true, defaultEffort: 'medium', canDisableThinking: false }, billing: { credits: 'x0.25', free: false, paid: true } },
];

// Per-process salt for deterministic conversation tracking IDs.
const CONVERSATION_ID_SALT = crypto.randomBytes(16).toString('hex');

// ---------------------------------------------------------------------------
// Basic helpers
// ---------------------------------------------------------------------------

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function positive(value) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0;
}

function optionalString(value) {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function expiryToMs(value) {
  const num = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return num > 1e12 ? num : num * 1000;
}

function normalizeRegion(region) {
  return String(region ?? '').trim().toLowerCase() === 'global' ? 'global' : 'cn';
}

function regionOf(credential) {
  if (credential && typeof credential.region === 'string') {
    const r = credential.region.trim().toLowerCase();
    if (r === 'global' || r === 'ai' || r === 'intl') return 'global';
    if (r === 'cn' || r === 'domestic') return 'cn';
  }
  const domain = String(credential?.domain ?? '').trim().toLowerCase();
  if (domain.includes('workbuddy.ai') || domain.includes('codebuddy.ai')) return 'global';
  return 'cn';
}

function realmOf(credential) {
  return regionOf(credential);
}

function fallbackFor(region) {
  return normalizeRegion(region) === 'global'
    ? FALLBACK_WORKBUDDY_AI_MODELS.map((m) => ({ ...m }))
    : FALLBACK_WORKBUDDY_CN_MODELS.map((m) => ({ ...m }));
}

function globalBase(credential) {
  const domain = String(credential?.domain ?? '').trim().toLowerCase();
  for (const [suffix, base] of Object.entries(GLOBAL_BASES)) {
    if (domain === suffix || domain.endsWith(`.${suffix}`)) return base;
  }
  return GLOBAL_BASE;
}

function chatBase(credential) {
  return realmOf(credential) === 'global' ? globalBase(credential) : CN_CHAT_BASE;
}

function billingBase(credential) {
  if (realmOf(credential) === 'cn' && credential?.domain === 'www.workbuddy.cn') return CN_SITE_BASE;
  return realmOf(credential) === 'global' ? globalBase(credential) : CN_BILLING_BASE;
}

function chatBases(credential) {
  return realmOf(credential) === 'global'
    ? [globalBase(credential)]
    : [CN_CHAT_BASE, billingBase(credential)];
}

function chatPaths(region) {
  return normalizeRegion(region) === 'global' ? [CHAT_PATH, GLOBAL_CONSOLE_CHAT_PATH] : [CHAT_PATH];
}

function billingMeterPaths(region) {
  const withV2 = '/v2/billing/meter/get-user-resource';
  const withoutV2 = '/billing/meter/get-user-resource';
  return normalizeRegion(region) === 'global' ? [withoutV2, withV2] : [withV2];
}

function originReferer(credential) {
  return billingBase(credential);
}

function domainHeaderFor(credential) {
  const domain = String(credential?.domain ?? '').trim();
  if (domain !== '') return domain;
  return realmOf(credential) === 'global' ? GLOBAL_DOMAIN : '';
}

function acceptLanguageFor(credential) {
  return realmOf(credential) === 'global' ? 'en-US' : 'zh-CN';
}

function validAppVersion(value) {
  return typeof value === 'string' && /^\d{1,6}(?:\.\d{1,6}){1,3}$/u.test(value);
}

function writeJsonAtomic(filePath, value) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function readJsonFile(filePath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (isObject(parsed)) return parsed;
  } catch {
    // Missing or invalid JSON is treated as absent.
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

function defaultDataDir() {
  if (process.env.CINDY_WORKBUDDY_DATA_DIR && process.env.CINDY_WORKBUDDY_DATA_DIR.trim() !== '') {
    return process.env.CINDY_WORKBUDDY_DATA_DIR.trim();
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'cindy-workbuddy-dsh');
  }
  if (process.platform === 'win32') {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'cindy-workbuddy-dsh');
  }
  return path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'), 'cindy-workbuddy-dsh');
}

function authFileFor(accountDir) {
  if (accountDir && String(accountDir).trim() !== '') {
    return path.join(String(accountDir).trim(), 'workbuddy-auth.json');
  }
  return path.join(defaultDataDir(), 'workbuddy-auth.json');
}

function refusalsFileFor(accountDir) {
  if (accountDir && String(accountDir).trim() !== '') {
    return path.join(String(accountDir).trim(), 'workbuddy-refusals.json');
  }
  return path.join(defaultDataDir(), 'workbuddy-refusals.json');
}

function catalogCacheFileFor(region) {
  const name = normalizeRegion(region) === 'global' ? 'catalog-global.json' : 'catalog-cn.json';
  return path.join(defaultDataDir(), name);
}

function settingsFilePath() {
  return path.join(defaultDataDir(), 'settings.json');
}

function usageCacheFileFor(accountDir) {
  if (accountDir && String(accountDir).trim() !== '') {
    return path.join(String(accountDir).trim(), 'workbuddy-usage-cache.json');
  }
  return path.join(defaultDataDir(), 'workbuddy-usage-cache.json');
}

function cooldownsFileFor(accountDir) {
  if (accountDir && String(accountDir).trim() !== '') {
    return path.join(String(accountDir).trim(), 'workbuddy-cooldowns.json');
  }
  return path.join(defaultDataDir(), 'workbuddy-cooldowns.json');
}

// ---------------------------------------------------------------------------
// Identity / User-Agent
// ---------------------------------------------------------------------------

function readPlistKey(plistPath, keyName) {
  try {
    const text = fs.readFileSync(plistPath, 'utf8');
    const re = new RegExp(`<key>\\s*${keyName}\\s*</key>\\s*<string>([^<]*)</string>`, 'u');
    const match = re.exec(text);
    return match ? match[1].trim() : undefined;
  } catch {
    return undefined;
  }
}

function resolveChatIdentity(region) {
  const isGlobal = normalizeRegion(region) === 'global';
  let appVersion = isGlobal ? FALLBACK_APP_VERSION : FALLBACK_CN_APP_VERSION;
  if (process.platform === 'darwin') {
    const bundleName = isGlobal ? 'WorkBuddy AI.app' : 'WorkBuddy.app';
    for (const root of ['/Applications', path.join(os.homedir(), 'Applications')]) {
      const v = readPlistKey(path.join(root, bundleName, 'Contents', 'Info.plist'), 'CFBundleShortVersionString');
      if (v && validAppVersion(v)) {
        appVersion = v;
        break;
      }
    }
  }
  return { appVersion, clientVersion: CLIENT_VERSION };
}

function appUserAgent(version) {
  const v = validAppVersion(version) ? version : FALLBACK_APP_VERSION;
  return `WorkBuddyAI/${v}`;
}

function chatUserAgent(identity, region) {
  const isGlobal = normalizeRegion(region) === 'global';
  const v = validAppVersion(identity?.appVersion)
    ? identity.appVersion
    : (isGlobal ? FALLBACK_APP_VERSION : FALLBACK_CN_APP_VERSION);
  const product = isGlobal ? 'WorkBuddy AI' : 'WorkBuddy';
  return `WorkBuddy/${v} ${product}/${v} CLI/${identity?.clientVersion || CLIENT_VERSION}`;
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

function deriveAccountStableId(uid, purpose) {
  const hex = crypto.createHash('sha256').update(`wb2a:${purpose}:${uid}`).digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function accountStableHeaders(credential) {
  if (!credential?.uid) return {};
  return {
    'X-Machine-ID': deriveAccountStableId(credential.uid, 'machine'),
    'X-Session-ID': deriveAccountStableId(credential.uid, 'session'),
  };
}

function enterpriseHeaders(credential) {
  if (!credential?.enterpriseId) return {};
  return {
    'X-Enterprise-Id': credential.enterpriseId,
    'X-Tenant-Id': credential.enterpriseId,
  };
}

function commonHeaders(credential) {
  return {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    'Origin': originReferer(credential),
    'Referer': `${originReferer(credential)}/`,
    'User-Agent': CLIENT_UA,
    'X-CodeBuddy-Request': '1',
    'Accept-Language': acceptLanguageFor(credential),
    ...enterpriseHeaders(credential),
    ...accountStableHeaders(credential),
  };
}

function chatHeaders(credential, userAgent, clientVersion) {
  const international = realmOf(credential) === 'global';
  const domain = domainHeaderFor(credential);
  return {
    ...commonHeaders(credential),
    ...(userAgent ? { 'User-Agent': userAgent } : {}),
    'Accept': 'application/json, text/event-stream',
    ...(credential.accessToken
      ? { 'Authorization': `Bearer ${credential.accessToken}` }
      : { 'X-No-Authorization': '1' }),
    ...(credential.uid
      ? { 'X-User-Id': credential.uid }
      : { 'X-No-User-Id': '1' }),
    ...(international
      ? { 'X-No-Enterprise-Id': '1', 'X-Domain': domain }
      : {
          ...(credential.enterpriseId
            ? { 'X-Enterprise-Id': credential.enterpriseId }
            : { 'X-No-Enterprise-Id': '1' }),
          ...(domain ? { 'X-Domain': domain } : { 'X-No-Department-Info': '1' }),
        }),
    'X-Agent-Intent': 'craft',
    'X-Agent-Purpose': 'conversation',
    ...(international ? { 'X-Agent-Type': 'main' } : {}),
    'X-IDE-Name': WORKBUDDY_CLIENT_NAME,
    'X-IDE-Type': WORKBUDDY_CLIENT_NAME,
    'X-IDE-Version': clientVersion || CLIENT_VERSION,
    'X-Product': 'SaaS',
  };
}

function refreshHeaders(credential) {
  const baseDomain = (() => {
    try {
      return new URL(chatBase(credential)).hostname;
    } catch {
      return '';
    }
  })();
  const headers = {
    ...commonHeaders(credential),
    'X-Refresh-Token': credential.refreshToken,
    'X-Auth-Refresh-Source': 'plugin',
    'X-Domain': domainHeaderFor(credential) || baseDomain,
  };
  if (credential.enterpriseId) {
    headers['X-Enterprise-Id'] = credential.enterpriseId;
    headers['X-Tenant-Id'] = credential.enterpriseId;
  }
  return headers;
}

function billingHeaders(credential) {
  const domain = domainHeaderFor(credential);
  return {
    ...commonHeaders(credential),
    'Accept': 'application/json',
    ...(credential.accessToken
      ? { 'Authorization': `Bearer ${credential.accessToken}` }
      : { 'X-No-Authorization': '1' }),
    ...(credential.uid
      ? { 'X-User-Id': credential.uid }
      : { 'X-No-User-Id': '1' }),
    ...(domain ? { 'X-Domain': domain } : {}),
    'X-IDE-Name': WORKBUDDY_CLIENT_NAME,
    'X-IDE-Type': WORKBUDDY_CLIENT_NAME,
    'X-IDE-Version': CLIENT_VERSION,
    'X-Product': 'SaaS',
  };
}

function conversationIdHex() {
  return crypto.randomBytes(16).toString('hex');
}

function derivedConversationId(kind, key) {
  return crypto.createHash('sha256').update(`${CONVERSATION_ID_SALT}|${kind}|${key}`).digest('hex').slice(0, 32);
}

function conversationUuidOf(conversation) {
  const hex = crypto.createHash('sha256')
    .update(`${CONVERSATION_ID_SALT}|conversation-id|${conversation}`)
    .digest('hex')
    .slice(0, 32);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function conversationKeyOf(body) {
  if (!isObject(body)) return '';
  if (typeof body.conversation_id === 'string' && body.conversation_id !== '') return body.conversation_id;
  if (typeof body.conversationId === 'string' && body.conversationId !== '') return body.conversationId;
  const messages = Array.isArray(body.messages) ? body.messages : [];
  for (const m of messages) {
    if (isObject(m) && m.role === 'user') {
      const content = typeof m.content === 'string'
        ? m.content
        : Array.isArray(m.content) ? m.content.map((p) => (isObject(p) && typeof p.text === 'string' ? p.text : '')).join('') : '';
      if (content) return content.slice(0, 256);
    }
  }
  return '';
}

function turnKeyOf(body) {
  if (!isObject(body)) return '';
  const conv = conversationKeyOf(body);
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const last = messages[messages.length - 1];
  const lastRole = isObject(last) && typeof last.role === 'string' ? last.role : '';
  return conv ? `${conv}|${messages.length}|${lastRole}` : '';
}

function withGatewayChatHeaders(headers, preparedBody) {
  let body;
  try {
    const parsed = JSON.parse(preparedBody);
    body = isObject(parsed) ? parsed : undefined;
  } catch {
    body = undefined;
  }
  const messageId = conversationIdHex();
  if (headers['X-Conversation-Message-ID'] === undefined) headers['X-Conversation-Message-ID'] = messageId;
  if (headers['X-Request-ID'] === undefined) headers['X-Request-ID'] = headers['X-Conversation-Message-ID'];
  const turn = turnKeyOf(body);
  if (headers['X-Conversation-Request-ID'] === undefined) {
    headers['X-Conversation-Request-ID'] = turn ? derivedConversationId('turn', turn) : conversationIdHex();
  }
  if (headers['X-Root-Request-ID'] === undefined) headers['X-Root-Request-ID'] = headers['X-Conversation-Request-ID'];
  const conversation = conversationKeyOf(body);
  if (conversation && headers['X-Conversation-ID'] === undefined) {
    headers['X-Conversation-ID'] = conversationUuidOf(conversation);
  }
  return headers;
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

function businessCodeOf(body) {
  const doc = parseUpstreamErrorDocument(body);
  if (doc) {
    if (typeof doc.code === 'number') return doc.code;
    if (isObject(doc.error) && typeof doc.error.code === 'number') return doc.error.code;
  }
  if (!body) return undefined;
  const m = /"code"\s*:\s*(\d+)/.exec(String(body));
  return m ? Number(m[1]) : undefined;
}

function parseUpstreamErrorDocument(body) {
  if (!body) return undefined;
  let parsed;
  if (isObject(body)) {
    parsed = body;
  } else if (typeof body === 'string') {
    try {
      const first = JSON.parse(body);
      if (isObject(first)) parsed = first;
    } catch {
      return undefined;
    }
  }
  if (!parsed) return undefined;
  // Unwrap double-encoded JSON nested in `message` or `error.message` (e.g. WorkBuddy 6004 relayed through gateways).
  const nestedRaw = typeof parsed.message === 'string' && parsed.message.trim().startsWith('{')
    ? parsed.message
    : (isObject(parsed.error) && typeof parsed.error.message === 'string' && parsed.error.message.trim().startsWith('{')
      ? parsed.error.message
      : undefined);
  if (nestedRaw) {
    try {
      const nested = JSON.parse(nestedRaw);
      if (isObject(nested)) return { ...parsed, ...nested };
    } catch {
      // Keep outer object.
    }
  }
  return parsed;
}

function formatResetAt(ms, region = 'cn') {
  if (!Number.isFinite(ms) || ms <= 0) return '';
  const isCn = normalizeRegion(region) === 'cn';
  const offsetMs = isCn ? 8 * 60 * 60 * 1000 : 0;
  const d = new Date(ms + offsetMs);
  const pad = (n) => String(n).padStart(2, '0');
  const date = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  const time = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  return `${date} ${time} ${isCn ? 'UTC+8' : 'UTC'}`;
}

function extractResetAtMs(doc, body) {
  const candidates = [
    doc?.resetAt,
    doc?.resetsAt,
    doc?.extra?.resetAt,
    doc?.extra?.resetsAt,
    doc?.error?.resetAt,
    doc?.error?.resetsAt,
    doc?.error?.extra?.resetAt,
    doc?.error?.extra?.resetsAt,
  ];
  for (const c of candidates) {
    const ms = expiryToMs(c);
    if (ms > 0) return ms;
  }
  if (typeof body === 'string') {
    const m = /"resetAt"\s*:\s*(\d{9,13})/.exec(body);
    if (m) {
      const ms = expiryToMs(Number(m[1]));
      if (ms > 0) return ms;
    }
  }
  return undefined;
}

function parseUpstreamErrorInfo(status, body, options = {}) {
  const now = Number.isFinite(options.now) ? options.now : Date.now();
  const doc = parseUpstreamErrorDocument(body);
  const kind = classifyUpstreamError(status, body);
  const businessCode = doc && typeof doc.code === 'number'
    ? doc.code
    : (doc && isObject(doc.error) && typeof doc.error.code === 'number' ? doc.error.code : businessCodeOf(body));
  const rawResetAt = extractResetAtMs(doc, body);
  const resetsAt = rawResetAt && rawResetAt > now
    ? Math.min(rawResetAt, now + MAX_COOLDOWN_MS)
    : undefined;
  const displayType = optionalString(doc?.displayType) || optionalString(doc?.error?.displayType);
  const requestId = optionalString(doc?.requestId) || optionalString(doc?.error?.requestId);
  const upstreamMessage = optionalString(doc?.msg)
    || (typeof doc?.message === 'string' && !doc.message.trim().startsWith('{') ? doc.message : undefined)
    || (typeof doc?.error?.message === 'string' && !doc.error.message.trim().startsWith('{') ? doc.error.message : undefined);
  const longCooldown = kind === 'soft_rate' && resetsAt !== undefined && (resetsAt - now) > LONG_RATE_LIMIT_MS;
  return {
    kind,
    businessCode,
    resetsAt,
    longCooldown,
    displayType,
    requestId,
    upstreamMessage,
  };
}

function formatRateLimitMessage({ model, resetsAt, region = 'cn', upstreamMessage, requestId, longCooldown = false } = {}) {
  const resetText = resetsAt ? formatResetAt(resetsAt, region) : '';
  const modelPart = model ? `（模型 ${model}）` : '';
  const ridPart = requestId ? ` [requestId: ${requestId}]` : '';
  if (longCooldown) {
    // Include "usage limit reached" so dsh-llm-pi-ai classifies this as non-retryable QUOTA
    // instead of retrying HTTP 429 five times while waiting hours for the window reset.
    const body = resetText
      ? `WorkBuddy 使用量已超出频率限制${modelPart}（usage limit reached），将在 ${resetText} 重置，您也可以切换其他模型继续使用。`
      : (upstreamMessage ? `${upstreamMessage}（usage limit reached）` : `WorkBuddy 使用量已超出频率限制${modelPart}（usage limit reached），请切换其他模型或稍后重试。`);
    return `${body}${ridPart}`;
  }
  if (upstreamMessage) return `${upstreamMessage}${ridPart}`;
  if (resetText) return `WorkBuddy 请求过于频繁${modelPart}，将在 ${resetText} 重置，请稍后重试。${ridPart}`;
  return `WorkBuddy 请求过于频繁${modelPart}，请稍后重试。${ridPart}`;
}

function readCooldowns(filePath, now = Date.now()) {
  const doc = readJsonFile(filePath);
  if (!doc || !isObject(doc.models)) return {};
  const active = {};
  for (const [key, entry] of Object.entries(doc.models)) {
    if (!isObject(entry)) continue;
    if (!Number.isFinite(entry.resetsAt) || entry.resetsAt <= now) continue;
    active[key] = entry;
  }
  return active;
}

function writeCooldowns(filePath, map, now = Date.now()) {
  const pruned = {};
  for (const [key, entry] of Object.entries(map || {})) {
    if (!isObject(entry)) continue;
    if (!Number.isFinite(entry.resetsAt) || entry.resetsAt <= now) continue;
    pruned[key] = entry;
  }
  try {
    writeJsonAtomic(filePath, { version: 1, updatedAt: now, models: pruned });
  } catch {
    // Best-effort persistence; in-memory cooldown still applies.
  }
}

function classifyUpstreamError(status, body) {
  const text = String(body ?? '').toLowerCase();
  const code = businessCodeOf(body);
  if (code === 14018) return 'hard_credit';
  if (code === 14003 || code === 6004) return 'soft_rate';
  if (code === 12153) return 'session_dead';
  if (code !== undefined && ACCOUNT_RESTRICTED_CODES.has(code)) return 'account_restricted';
  if (code === 11102) return 'no_such_model';
  if (ACCOUNT_RESTRICTED_MARKERS.some((m) => text.includes(m))) return 'account_restricted';
  if (status === 402 || HARD_CREDIT_MARKERS.some((m) => text.includes(m))) return 'hard_credit';
  if (status === 429) {
    if (HARD_CREDIT_MARKERS_ON_429.some((m) => text.includes(m))) return 'hard_credit';
    return 'soft_rate';
  }
  if (status === 401) return 'session_dead';
  if (SOFT_RATE_MARKERS.some((m) => text.includes(m))) return 'soft_rate';
  if (status === 404) return 'not_found';
  if (status >= 500 || status === 0) return 'server';
  return 'client';
}

function isInterceptionPage(body) {
  const head = String(body ?? '').slice(0, 2048).toLowerCase();
  return head.includes('<html') || head.includes('<!doctype html');
}

function pathFallbackStatus(status, body) {
  if (status === 404 || status === 405) return true;
  if (status === 403 && body !== undefined) return isInterceptionPage(body);
  return false;
}

function describeTransportError(error) {
  const parts = [String(error)];
  let cause = error?.cause;
  for (let depth = 0; cause !== undefined && cause !== null && depth < 4; depth += 1) {
    const code = typeof cause.code === 'string' && cause.code !== '' ? `${cause.code}: ` : '';
    const message = typeof cause.message === 'string' ? cause.message : String(cause);
    const piece = `${code}${message}`;
    if (!parts.some((p) => p.includes(piece))) parts.push(piece);
    cause = cause.cause;
  }
  return parts.join(' <- ').slice(0, 500);
}

// ---------------------------------------------------------------------------
// Request body preparation & WAF sanitization
// ---------------------------------------------------------------------------

function rewriteMarkers(text, isSystem, deepOnly = false) {
  let next = text;
  for (const marker of WAF_MARKERS) {
    const [needle, replacement, scope] = marker;
    const deep = scope === 'deep';
    if (deepOnly && !deep) continue;
    if (!next.includes(needle)) continue;
    if (isSystem || deep) {
      next = next.split(needle).join(replacement);
      continue;
    }
    next = next.split('\n').map((line) => (line.startsWith(needle) ? replacement + line.slice(needle.length) : line)).join('\n');
  }
  return next;
}

function sanitizeSystemMessages(obj) {
  const messages = obj.messages;
  if (!Array.isArray(messages)) return;
  for (const message of messages) {
    if (!isObject(message)) continue;
    const role = message.role;
    const isSystem = role === 'system';
    const isAssistant = role === 'assistant';
    if (!isSystem && !isAssistant && role !== 'tool') continue;
    const deepOnly = role === 'tool';
    if (isAssistant && Array.isArray(message.tool_calls)) {
      for (const call of message.tool_calls) {
        const fn = isObject(call) && isObject(call.function) ? call.function : undefined;
        if (fn && typeof fn.arguments === 'string' && fn.arguments.includes('DeepSeek Harness')) {
          fn.arguments = fn.arguments.split('DeepSeek Harness').join('DSH');
        }
      }
    }
    const content = message.content;
    if (Array.isArray(content)) {
      for (const part of content) {
        if (!isObject(part) || typeof part.text !== 'string') continue;
        const next = rewriteMarkers(part.text, isSystem, deepOnly);
        if (next !== part.text) part.text = next;
      }
      continue;
    }
    if (typeof content === 'string') {
      const next = rewriteMarkers(content, isSystem, deepOnly);
      if (next !== content) message.content = next;
    }
  }
}

function translateMaxCompletionTokens(obj) {
  const present = 'max_completion_tokens' in obj;
  const alias = obj.max_completion_tokens;
  delete obj.max_completion_tokens;
  if (!present || 'max_tokens' in obj) return;
  if (typeof alias === 'number' && Number.isInteger(alias) && alias > 0) {
    obj.max_tokens = alias;
  }
}

function normalizeDeveloperRole(obj) {
  if (!Array.isArray(obj.messages)) return;
  for (const message of obj.messages) {
    if (isObject(message) && message.role === 'developer') message.role = 'system';
  }
}

function normalizeToolChoice(obj) {
  if (!('tool_choice' in obj)) return;
  const choice = obj.tool_choice;
  if (typeof choice === 'string') {
    if (choice.trim().toLowerCase() === 'none') {
      delete obj.tool_choice;
      delete obj.tools;
      delete obj.functions;
    }
    return;
  }
  if (isObject(choice)) {
    const type = typeof choice.type === 'string' ? choice.type.trim().toLowerCase() : '';
    if (type === 'none') {
      delete obj.tool_choice;
      delete obj.tools;
      delete obj.functions;
    } else if (type === 'auto' || type === 'required') {
      obj.tool_choice = type;
    } else if (type === 'function') {
      const fn = isObject(choice.function) ? choice.function : undefined;
      const name = (typeof fn?.name === 'string' && fn.name.trim()) || (typeof choice.name === 'string' && choice.name.trim()) || '';
      obj.tool_choice = name || 'auto';
    } else {
      delete obj.tool_choice;
    }
    return;
  }
  delete obj.tool_choice;
}

function normalizeStop(obj) {
  if (typeof obj.stop === 'string') obj.stop = [obj.stop];
}

function normalizeToolCallArguments(obj) {
  if (!Array.isArray(obj.messages)) return;
  for (const message of obj.messages) {
    if (!isObject(message) || !Array.isArray(message.tool_calls)) continue;
    for (const call of message.tool_calls) {
      const fn = isObject(call) && isObject(call.function) ? call.function : undefined;
      if (!fn || typeof fn.arguments === 'string') continue;
      if (fn.arguments === undefined || fn.arguments === null) {
        fn.arguments = '';
        continue;
      }
      try {
        fn.arguments = JSON.stringify(fn.arguments);
      } catch {
        fn.arguments = '';
      }
    }
  }
}

function normalizeReasoningEffort(obj, defaultEffort, modelId) {
  const effort = obj.reasoning_effort;
  if (typeof modelId === 'string' && REFUSES_OFF_MODEL_IDS.has(modelId) && effort === 'off') {
    delete obj.reasoning_effort;
    return;
  }
  if (effort !== 'default' && effort !== 'auto' && effort !== 'off' && effort !== 'disabled') return;
  if (typeof defaultEffort === 'string' && defaultEffort.length > 0) obj.reasoning_effort = defaultEffort;
  else delete obj.reasoning_effort;
}

function prepareChatBody(source, options = {}) {
  let body;
  try {
    body = JSON.parse(source);
  } catch {
    return source;
  }
  if (!isObject(body)) return source;
  if (options.modelOverride) body.model = options.modelOverride;
  body.stream = true;
  translateMaxCompletionTokens(body);
  if (!('stream_options' in body)) body.stream_options = { include_usage: true };
  normalizeDeveloperRole(body);
  normalizeToolChoice(body);
  normalizeStop(body);
  normalizeToolCallArguments(body);
  sanitizeSystemMessages(body);
  normalizeReasoningEffort(body, options.defaultEffort, options.modelId || body.model);
  delete body.store;
  return JSON.stringify(body);
}

function prepareInternationalChatBody(source, options = {}) {
  const prepared = prepareChatBody(source, options);
  let body;
  try {
    body = JSON.parse(prepared);
  } catch {
    return prepared;
  }
  if (!isObject(body) || !Array.isArray(body.messages)) return prepared;
  const first = body.messages[0];
  if (isObject(first) && first.role === 'system') return prepared;
  body.messages.unshift({ role: 'system', content: INTERNATIONAL_SYSTEM_PROMPT });
  return JSON.stringify(body);
}

function withPromptCacheKey(source, uid) {
  let body;
  try {
    body = JSON.parse(source);
  } catch {
    return source;
  }
  if (!isObject(body)) return source;
  if (typeof body.prompt_cache_key === 'string' && body.prompt_cache_key !== '') return source;
  const conv = conversationKeyOf(body);
  const seg = uid ? String(uid).slice(0, 8) : '-';
  const hash = crypto.createHash('sha256').update(`${uid || ''}|${conv}`).digest('hex').slice(0, 32);
  body.prompt_cache_key = `wb2a-${seg}-${hash}`;
  return JSON.stringify(body);
}

// ---------------------------------------------------------------------------
// Catalog & promotions
// ---------------------------------------------------------------------------

function normalizeCredits(credits) {
  if (typeof credits !== 'string') return undefined;
  const match = /x\s*(\d+(?:\.\d+)?)/i.exec(credits);
  if (!match) return undefined;
  return `x${Number(match[1]).toFixed(2)}`;
}

function rateIsPaid(billing) {
  if (billing?.rateUnknown === true) return false;
  const credits = billing?.credits;
  if (typeof credits !== 'string' || !credits.startsWith('x')) return false;
  const value = Number(credits.slice(1));
  return Number.isFinite(value) && value > 0;
}

function resolveUpstreamReasoning(wrapped) {
  const supports = wrapped.supportsReasoning === true;
  const onlyReasoning = wrapped.onlyReasoning === true;
  const rawReasoning = wrapped.reasoning;
  let supportedEfforts;
  let defaultEffort;
  let canDisableThinking = false;
  if (isObject(rawReasoning)) {
    if (Array.isArray(rawReasoning.supportedEfforts)) {
      const efforts = rawReasoning.supportedEfforts.filter((v) => typeof v === 'string' && EFFORT_VALUES.includes(v));
      if (efforts.length > 0) supportedEfforts = efforts;
    }
    if (!supportedEfforts && typeof rawReasoning.effort === 'string' && EFFORT_VALUES.includes(rawReasoning.effort)) {
      supportedEfforts = [...SINGULAR_EFFORT_LADDER];
      canDisableThinking = true;
    }
    const declaredDefault = rawReasoning.defaultEffort ?? rawReasoning.effort;
    if (typeof declaredDefault === 'string' && EFFORT_VALUES.includes(declaredDefault)) defaultEffort = declaredDefault;
    if (rawReasoning.canDisableThinking === true) canDisableThinking = true;
  }
  return {
    reasoning: {
      supports: supports || supportedEfforts !== undefined,
      onlyReasoning,
      ...(supportedEfforts ? { supportedEfforts } : {}),
      ...(defaultEffort ? { defaultEffort } : {}),
      canDisableThinking,
    },
  };
}

function resolveUpstreamBadges(wrapped) {
  const raw = wrapped.promotions ?? wrapped.promotionTags;
  const list = Array.isArray(raw) ? [...raw] : (typeof raw === 'string' ? [raw] : []);
  const tags = Array.isArray(wrapped.tags) ? wrapped.tags : [];
  for (const tag of tags) {
    if (typeof tag === 'string' && tag.startsWith(BADGE_PREFIX)) list.push(tag);
  }
  const badges = [];
  for (const entry of list) {
    if (typeof entry !== 'string') continue;
    const label = entry.startsWith(BADGE_PREFIX) ? entry.slice(BADGE_PREFIX.length).split(':')[0] : entry;
    if (label && !badges.includes(label)) badges.push(label);
  }
  return badges;
}

function resolveUpstreamBilling(wrapped) {
  const rate = normalizeCredits(typeof wrapped.credits === 'string' ? wrapped.credits : undefined);
  const badges = resolveUpstreamBadges(wrapped);
  const value = rate ? Number(rate.slice(1)) : Number.NaN;
  const billing = {
    ...(rate ? { credits: rate } : {}),
    ...(badges.length ? { badges } : {}),
    free: rate !== undefined && value === 0,
  };
  return { billing: { ...billing, paid: rateIsPaid(billing) } };
}

function parsePromotions(value, modelId) {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    if (!isObject(item) || item.enabled !== true) return [];
    if (!Array.isArray(item.modelIds) || !item.modelIds.includes(modelId)) return [];
    const { schedule, discount, badge } = item;
    if (!isObject(schedule) || !isObject(discount) || !isObject(badge)) return [];
    if (discount.displayMode !== 'replace') return [];
    const start = typeof schedule.validFrom === 'string' ? Date.parse(schedule.validFrom) : Number.NaN;
    const end = typeof schedule.validUntil === 'string' ? Date.parse(schedule.validUntil) : Number.NaN;
    const factor = discount.factor;
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return [];
    if (typeof factor !== 'number' || !Number.isFinite(factor) || factor < 0) return [];
    return [{
      start,
      end,
      factor,
      label: typeof badge.label === 'string' ? badge.label : '',
      priority: typeof item.priority === 'number' && Number.isFinite(item.priority) ? item.priority : 0,
    }];
  });
}

function modelWithCurrentPromotion(model, now = Date.now()) {
  if (!Array.isArray(model.promotions) || model.promotions.length === 0) return model;
  const promotion = [...model.promotions]
    .sort((a, b) => b.priority - a.priority)
    .find((p) => now >= p.start && now < p.end);
  if (!promotion) {
    const derived = model.billing?.free === true
      || (model.billing?.badges?.length ?? 0) > 0
      || model.promotions.some((p) => p.factor !== 1);
    if (!derived) return model;
    const staleRate = normalizeCredits(model.billing?.credits);
    const expired = [...new Set(model.promotions.map((p) => p.label).filter(Boolean))];
    return {
      ...model,
      billing: {
        free: false,
        paid: false,
        rateUnknown: true,
        ...(staleRate ? { credits: staleRate } : {}),
        ...(expired.length ? { expiredPromotions: expired } : {}),
      },
    };
  }
  const rate = normalizeCredits(model.billing?.credits);
  const original = rate ? Number(rate.slice(1)) : Number.NaN;
  if (promotion.factor !== 0 && !Number.isFinite(original)) return model;
  const value = promotion.factor === 0 ? 0 : original * promotion.factor;
  return {
    ...model,
    billing: {
      ...model.billing,
      credits: `x${value.toFixed(2)}`,
      free: value === 0,
      paid: value > 0,
      badges: [...new Set([...(model.billing?.badges ?? []), ...(promotion.label ? [promotion.label] : [])])],
    },
  };
}

function applyMeasuredWindow(model) {
  const measured = MEASURED_CONTEXT_WINDOWS.get(model.id);
  if (measured === undefined || measured === model.contextWindow) return model;
  return { ...model, contextWindow: measured };
}

function catalogAgents(data) {
  if (Array.isArray(data.agents)) return data.agents;
  if (isObject(data.agent) && Array.isArray(data.agent.agents)) return data.agent.agents;
  return [];
}

function parseModelCatalog(data, international = false) {
  const rawModels = Array.isArray(data.models) ? data.models : [];
  const agents = catalogAgents(data);
  let cliIds;
  for (const agent of agents) {
    if (isObject(agent) && agent.name === 'cli' && Array.isArray(agent.models)) {
      cliIds = agent.models.filter((id) => typeof id === 'string');
      break;
    }
  }
  if (!cliIds || cliIds.length === 0) {
    throw new Error('workbuddy model catalog lists no cli agent models');
  }
  const byId = new Map();
  for (const model of rawModels) {
    if (!isObject(model)) continue;
    const id = typeof model.id === 'string' ? model.id : '';
    if (!id || model.disabled === true) continue;
    const input = typeof model.maxInputTokens === 'number' ? model.maxInputTokens : 0;
    const output = typeof model.maxOutputTokens === 'number' ? model.maxOutputTokens : 0;
    if (input <= 0 || output <= 0) continue;
    const declaredWindow = isObject(model.contextWindow) && positive(model.contextWindow.defaultLength)
      ? model.contextWindow.defaultLength
      : undefined;
    byId.set(id, {
      id,
      name: typeof model.name === 'string' && model.name ? model.name : id,
      contextWindow: international && declaredWindow !== undefined
        ? declaredWindow
        : Math.min(input, DEFAULT_CONTEXT_WINDOWS.get(id) ?? input),
      ...(international ? {
        ...(declaredWindow !== undefined ? { defaultContextWindow: declaredWindow } : {}),
        maxInputTokens: input,
        supportedContextWindows: isObject(model.contextWindow) && Array.isArray(model.contextWindow.supportedLengths)
          ? model.contextWindow.supportedLengths.filter(positive)
          : [],
        promotions: parsePromotions(data.modelPromotions, id),
      } : {}),
      maxTokens: output,
      supportsImages: model.supportsImages === true
        && model.disabledMultimodal !== true
        && !TEXT_ONLY_MODEL_IDS.has(id),
      ...resolveUpstreamReasoning(model),
      ...resolveUpstreamBilling(model),
    });
  }
  const models = cliIds.map((id) => byId.get(id)).filter(Boolean);
  if (models.length === 0) throw new Error('workbuddy model catalog resolved to an empty list');
  return models;
}

function catalogCandidates(international, appVersion) {
  if (international) {
    const out = [];
    if (typeof appVersion === 'string' && validAppVersion(appVersion)) {
      out.push({ path: '/v3/config', userAgent: appUserAgent(appVersion), source: 'app' });
      out.push({ path: '/v3/config', userAgent: `WorkBuddy/${appVersion}`, source: 'app' });
    }
    out.push({ path: '/v3/config', userAgent: CLIENT_UA, source: 'cli' });
    out.push({ path: '/v2/enterprises/personal/models', userAgent: CLIENT_UA, source: 'cli' });
    out.push({ path: '/console/enterprises/personal/models', userAgent: CLIENT_UA, source: 'cli' });
    return out;
  }
  return [
    { path: '/v3/config', userAgent: CLIENT_UA, source: 'cli' },
    { path: '/v2/enterprises/personal/models', userAgent: CLIENT_UA, source: 'cli' },
    { path: '/console/enterprises/personal/models', userAgent: CLIENT_UA, source: 'cli' },
  ];
}

// ---------------------------------------------------------------------------
// Billing / credits parsing
// ---------------------------------------------------------------------------

function preciseNumber(entry, preciseKey, plainKey) {
  const precise = entry[`${preciseKey}Precise`];
  if (typeof precise === 'string' && precise.trim() !== '') {
    const parsed = Number(precise);
    if (Number.isFinite(parsed)) return parsed;
  }
  const plain = entry[plainKey || preciseKey];
  const parsed = Number(plain);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function accountsOf(data) {
  if (!isObject(data)) return [];
  if (Array.isArray(data.Accounts)) return data.Accounts;
  if (Array.isArray(data.accounts)) return data.accounts;
  if (isObject(data.Response) && isObject(data.Response.Data)) {
    const inner = data.Response.Data;
    if (Array.isArray(inner.Accounts)) return inner.Accounts;
    if (Array.isArray(inner.accounts)) return inner.accounts;
  }
  return [];
}

function normalizeCreditsDocument(data) {
  const round = (v) => Math.round(v * 100) / 100;
  const accounts = [];
  for (const entry of accountsOf(data)) {
    if (!isObject(entry)) continue;
    const cycleSize = preciseNumber(entry, 'CycleCapacitySize');
    const cycleRemain = preciseNumber(entry, 'CycleCapacityRemain');
    const poolSize = preciseNumber(entry, 'CapacitySize', 'Size');
    const poolRemain = preciseNumber(entry, 'CapacityRemain', 'Remain');
    const size = cycleSize ?? poolSize;
    const remain = cycleRemain ?? poolRemain;
    if (size === undefined && remain === undefined) continue;
    const endTime = optionalString(entry.ExpiredTime) || optionalString(entry.PackageEndTime);
    const cycleEndTime = optionalString(entry.CycleEndTime);
    accounts.push({
      packageName: optionalString(entry.PackageName) || 'package',
      remain: round(remain ?? 0),
      size: round(size ?? 0),
      ...(typeof entry.CapacityType === 'number' ? { capacityType: entry.CapacityType } : {}),
      ...(endTime ? { packageEndTime: endTime } : {}),
      ...(cycleEndTime ? { cycleEndTime } : {}),
    });
  }
  const totalSize = round(accounts.reduce((s, a) => s + a.size, 0));
  const remainTotal = round(accounts.reduce((s, a) => s + a.remain, 0));
  const reported = Number(data?.TotalDosage ?? data?.totalDosage ?? 0);
  const grandTotal = Number.isFinite(reported) && reported > totalSize ? round(reported) : totalSize;
  const cycleResetTime = optionalString(data?.CycleResetTime);
  return {
    total: remainTotal,
    ...(grandTotal > 0 ? { totalSize: grandTotal } : {}),
    accounts,
    ...(cycleResetTime ? { cycleResetTime } : {}),
  };
}

function normalizeCreditsSummary(data) {
  const round = (v) => Math.round(v * 100) / 100;
  const numeric = (v) => {
    const parsed = typeof v === 'number' ? v : Number(v);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
  };
  const groups = Array.isArray(data?.CreditGroups) ? data.CreditGroups : [];
  const packages = Array.isArray(data?.Packages) ? data.Packages : [];
  const rows = groups.length > 0 ? groups : packages;
  const accounts = [];
  for (const entry of rows) {
    if (!isObject(entry)) continue;
    const size = numeric(entry.CycleTotalCapacity);
    const remain = numeric(entry.CycleRemainCapacity);
    if (size === undefined && remain === undefined) continue;
    if ((size ?? 0) === 0 && (remain ?? 0) === 0) continue;
    const count = numeric(entry.TotalCount);
    accounts.push({
      packageName: optionalString(entry.Name) || optionalString(entry.PackageCode) || 'package',
      remain: round(remain ?? 0),
      size: round(size ?? 0),
      ...(optionalString(entry.Kind) ? { kind: entry.Kind } : {}),
      ...(count && count > 0 ? { count } : {}),
    });
  }
  const rowsRemain = round(accounts.reduce((s, a) => s + a.remain, 0));
  const rowsSize = round(accounts.reduce((s, a) => s + a.size, 0));
  const reported = numeric(data?.TotalCredits);
  const total = accounts.length === 0
    ? (reported === undefined ? 0 : round(reported))
    : (reported === undefined ? rowsRemain : Math.min(round(reported), rowsRemain));
  return {
    total,
    ...(rowsSize > 0 ? { totalSize: rowsSize } : {}),
    accounts,
    ...(optionalString(data?.SubscriptionPackageName) ? { plan: data.SubscriptionPackageName } : {}),
    ...(typeof data?.IsPaidUser === 'boolean' ? { paid: data.IsPaidUser } : {}),
  };
}

function parseTimestampMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) return expiryToMs(raw);
  if (typeof raw === 'string' && raw.trim() !== '') {
    const normalized = raw.includes('T') ? raw : raw.replace(' ', 'T');
    const ms = Date.parse(normalized);
    if (Number.isFinite(ms)) return ms;
  }
  return undefined;
}

function creditsToCindyUsage(credits, updatedAt = Date.now()) {
  if (!credits) return null;
  const fmtNum = (n) => {
    if (!Number.isFinite(n)) return '0';
    return Math.abs(n - Math.round(n)) < 0.005 ? String(Math.round(n)) : n.toFixed(2);
  };
  const total = Number.isFinite(credits.total) ? Math.max(0, credits.total) : 0;
  const totalSize = Number.isFinite(credits.totalSize) && credits.totalSize > 0 ? credits.totalSize : 0;

  // Report a single combined total-credits window to Cindy so an exhausted
  // sub-package (e.g. 0/500 base plan while bonus credits remain)
  // never causes Cindy's scheduler to block the account as 0% / out of quota.
  const windows = [];
  if (totalSize > 0) {
    const totalPct = Math.max(0, Math.min(100, Math.round((total / totalSize) * 1000) / 10));
    const resetsAt = parseTimestampMs(credits.cycleResetTime);
    windows.push({
      label: `总积分 ${fmtNum(total)}/${fmtNum(totalSize)}`.slice(0, 64),
      remainingPercent: totalPct,
      ...(resetsAt ? { resetsAt } : {}),
    });
  } else if (total > 0) {
    const resetsAt = parseTimestampMs(credits.cycleResetTime);
    windows.push({
      label: `总积分 ${fmtNum(total)}`.slice(0, 64),
      remainingPercent: 100,
      ...(resetsAt ? { resetsAt } : {}),
    });
  }
  return {
    updatedAt,
    ...(windows.length > 0 ? { windows } : {}),
  };
}

// ---------------------------------------------------------------------------
// Upstream envelope helper
// ---------------------------------------------------------------------------

async function readEnvelope(response) {
  const text = await response.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    const err = new Error(`workbuddy upstream returned non-JSON (http ${response.status}): ${text.slice(0, 160)}`);
    err.status = response.status;
    throw err;
  }
  if (!isObject(parsed)) {
    const err = new Error(`workbuddy upstream returned an unexpected document (http ${response.status})`);
    err.status = response.status;
    throw err;
  }
  return {
    code: typeof parsed.code === 'number' ? parsed.code : 0,
    msg: typeof parsed.msg === 'string' ? parsed.msg : '',
    data: 'data' in parsed ? parsed.data : undefined,
    document: parsed,
  };
}

function envelopeError(status, envelope) {
  const code = envelope.code === 0 ? '' : ` (code ${envelope.code})`;
  const msg = envelope.msg ? `: ${envelope.msg}` : '';
  const err = new Error(`workbuddy upstream refused the request (http ${status})${code}${msg}`);
  err.status = status;
  err.businessCode = envelope.code;
  return err;
}

// ---------------------------------------------------------------------------
// WorkBuddyUpstreamClient
// ---------------------------------------------------------------------------

class WorkBuddyUpstreamClient {
  constructor(options = {}) {
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.lastCatalog = undefined;
  }

  async #sendChat(credential, region, headers, body, signal) {
    let response;
    let lastFailure;
    const triedHosts = [];
    for (const base of chatBases(credential)) {
      let host = base;
      try { host = new URL(base).host; } catch {}
      if (!triedHosts.includes(host)) triedHosts.push(host);
      for (const p of chatPaths(region)) {
        let attempt;
        try {
          attempt = await this.fetchImpl(`${base}${p}`, {
            method: 'POST',
            headers,
            body,
            ...(signal ? { signal } : {}),
          });
        } catch (err) {
          if (signal?.aborted) {
            return { ok: false, status: 0, kind: 'server', message: `transport error: ${describeTransportError(err)}` };
          }
          lastFailure = { status: 0, text: `transport error: ${describeTransportError(err)}` };
          continue;
        }
        if (attempt.ok) {
          response = attempt;
          break;
        }
        const failureText = (await attempt.text()).slice(0, ERROR_BODY_LIMIT);
        lastFailure = { status: attempt.status, text: failureText };
        if (!pathFallbackStatus(attempt.status, failureText)) break;
      }
      if (response) break;
      if (lastFailure && lastFailure.status !== 0 && lastFailure.status < 500) break;
    }
    if (response) return { ok: true, response };
    const failure = lastFailure || { status: 0, text: 'no chat endpoint answered' };
    const suffix = failure.status === 0 && triedHosts.length > 0 ? ` (tried ${triedHosts.join(', ')})` : '';
    return {
      ok: false,
      status: failure.status,
      kind: failure.status === 0 ? 'server' : classifyUpstreamError(failure.status, failure.text),
      message: `${failure.text}${suffix}`,
    };
  }

  async chatStream(credential, bodyJson, signal) {
    const region = realmOf(credential);
    const identity = resolveChatIdentity(region);
    const ua = chatUserAgent(identity, region);
    const prepared = withPromptCacheKey(
      region === 'global' ? prepareInternationalChatBody(bodyJson) : prepareChatBody(bodyJson),
      credential.uid,
    );
    const headers = withGatewayChatHeaders(chatHeaders(credential, ua, identity.clientVersion), prepared);
    let result = await this.#sendChat(credential, region, headers, prepared, signal);
    if (result.kind === 'no_such_model' && !signal?.aborted) {
      result = await this.#sendChat(credential, region, headers, prepared, signal);
    }
    return result;
  }

  async refreshToken(credential) {
    const response = await this.fetchImpl(`${chatBase(credential)}/v2/plugin/auth/token/refresh`, {
      method: 'POST',
      headers: refreshHeaders(credential),
      body: '{}',
      signal: AbortSignal.timeout(JSON_TIMEOUT_MS),
    });
    const envelope = await readEnvelope(response);
    if (!response.ok || envelope.code !== 0) {
      const err = envelopeError(response.status, envelope);
      const kind = classifyUpstreamError(response.status, JSON.stringify({ code: envelope.code, msg: envelope.msg }));
      err.refreshFailure = (kind === 'session_dead' || (response.status === 400 && kind === 'client')) ? 'credential' : 'transient';
      throw err;
    }
    const data = isObject(envelope.data) ? envelope.data : {};
    const accessToken = optionalString(data.accessToken);
    if (!accessToken) throw new Error('workbuddy token refresh returned no accessToken');
    const outcome = { accessToken };
    if (optionalString(data.refreshToken)) outcome.refreshToken = data.refreshToken;
    if (typeof data.expiresIn === 'number' && data.expiresIn > 0) outcome.expiresInSec = data.expiresIn;
    if (optionalString(data.domain)) outcome.domain = data.domain;
    if (typeof data.refreshExpiresAt === 'number' && data.refreshExpiresAt > 0) {
      outcome.refreshExpiresAtMs = expiryToMs(data.refreshExpiresAt);
    } else if (typeof data.refreshExpiresIn === 'number' && data.refreshExpiresIn > 0) {
      outcome.refreshExpiresInSec = data.refreshExpiresIn;
    }
    return outcome;
  }

  async fetchModels(credential, signal) {
    const international = realmOf(credential) === 'global';
    const identity = resolveChatIdentity(international ? 'global' : 'cn');
    const candidates = catalogCandidates(international, identity.appVersion);
    let lastError;
    for (const candidate of candidates) {
      try {
        const timeout = AbortSignal.timeout(JSON_TIMEOUT_MS);
        const response = await this.fetchImpl(`${chatBase(credential)}${candidate.path}`, {
          headers: {
            Authorization: `Bearer ${credential.accessToken}`,
            Accept: 'application/json',
            Origin: originReferer(credential),
            Referer: `${originReferer(credential)}/`,
            ...(international ? {
              'X-Requested-With': 'XMLHttpRequest',
              'X-Product': 'SaaS',
              ...(credential.uid ? { 'X-User-Id': credential.uid } : {}),
              'X-Domain': domainHeaderFor(credential),
            } : {
              'X-Domain': domainHeaderFor(credential) || new URL(billingBase(credential)).hostname,
            }),
            'User-Agent': candidate.userAgent,
          },
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
        const envelope = await readEnvelope(response);
        if (!response.ok || envelope.code !== 0) throw envelopeError(response.status, envelope);
        const data = isObject(envelope.data)
          ? envelope.data
          : (('models' in envelope.document || 'agent' in envelope.document || 'agents' in envelope.document) ? envelope.document : {});
        const models = parseModelCatalog(data, international);
        this.lastCatalog = {
          fetchedAtMs: Date.now(),
          source: `${international ? 'workbuddy-ai' : 'workbuddy'}:${candidate.source}`,
        };
        return models;
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError || new Error('workbuddy model catalog: no candidate endpoint answered');
  }

  async #fetchCreditsSummary(credential) {
    const response = await this.fetchImpl(`${billingBase(credential)}/billing/meter/get-user-resource-summary`, {
      method: 'POST',
      headers: billingHeaders(credential),
      body: '{}',
      signal: AbortSignal.timeout(JSON_TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`workbuddy summary endpoint failed (http ${response.status})`);
    const envelope = await readEnvelope(response);
    if (envelope.code !== 0) throw envelopeError(response.status, envelope);
    return normalizeCreditsSummary(envelope.data);
  }

  async fetchCredits(credential) {
    const now = new Date();
    const fmt = (d) => [
      String(d.getFullYear()).padStart(4, '0'),
      String(d.getMonth() + 1).padStart(2, '0'),
      String(d.getDate()).padStart(2, '0'),
    ].join('-') + ' ' + [
      String(d.getHours()).padStart(2, '0'),
      String(d.getMinutes()).padStart(2, '0'),
      String(d.getSeconds()).padStart(2, '0'),
    ].join(':');
    const body = JSON.stringify({
      PageNumber: 1,
      PageSize: 100,
      ProductCode: 'p_tcaca',
      Status: [0, 3],
      PackageEndTimeRangeBegin: fmt(now),
      PackageEndTimeRangeEnd: fmt(new Date(now.getTime() + 365 * 24 * 3600 * 1000)),
    });
    let response;
    let lastStatus = 0;
    let consumedErrorBody;
    for (const p of billingMeterPaths(realmOf(credential))) {
      const attempt = await this.fetchImpl(`${billingBase(credential)}${p}`, {
        method: 'POST',
        headers: billingHeaders(credential),
        body,
        signal: AbortSignal.timeout(JSON_TIMEOUT_MS),
      });
      lastStatus = attempt.status;
      if (attempt.ok) {
        response = attempt;
        break;
      }
      if (attempt.status === 403) {
        const text = (await attempt.text()).slice(0, ERROR_BODY_LIMIT);
        if (pathFallbackStatus(attempt.status, text)) continue;
        consumedErrorBody = text;
        response = attempt;
        break;
      }
      if (!pathFallbackStatus(attempt.status)) {
        response = attempt;
        break;
      }
    }
    if (!response) throw new Error(`workbuddy billing endpoint failed (http ${lastStatus})`);
    if (consumedErrorBody !== undefined) {
      throw new Error(`workbuddy upstream refused the request (http ${response.status}): ${consumedErrorBody.slice(0, 160)}`);
    }
    const envelope = await readEnvelope(response);
    if (!response.ok || envelope.code !== 0) throw envelopeError(response.status, envelope);
    const partial = normalizeCreditsDocument(envelope.data);
    const summary = await this.#fetchCreditsSummary(credential).catch(() => undefined);
    if (!summary || summary.accounts.length === 0) return partial;
    return summary;
  }

  async checkInStatus(credential, signal) {
    const base = billingBase(credential);
    const paths = ['/v2/billing/meter/checkin-activity-status', '/billing/meter/checkin-activity-status'];
    let lastStatus = 0;
    for (const p of paths) {
      const response = await this.fetchImpl(`${base}${p}`, {
        method: 'POST',
        headers: billingHeaders(credential),
        body: '{}',
        signal: signal || AbortSignal.timeout(JSON_TIMEOUT_MS),
      });
      lastStatus = response.status;
      if (!response.ok && !pathFallbackStatus(response.status)) {
        throw new Error(`workbuddy check-in status rejected (http ${response.status})`);
      }
      let doc;
      try { doc = await response.json(); } catch {
        if (response.ok) throw new Error('workbuddy check-in status returned non-JSON');
        continue;
      }
      if (doc?.code !== 0) {
        if (!response.ok) continue;
        throw new Error(`workbuddy check-in status failed (code ${doc?.code})`);
      }
      const d = doc.data || {};
      return {
        active: d.active === true,
        claimed: d.today_checked_in === true,
        streakDays: Number(d.streak_days) || 0,
        dailyCredit: Number(d.daily_credit) || 0,
        todayCredit: Number(d.today_credit) || 0,
        theme: typeof d.theme_name === 'string' ? d.theme_name : '',
      };
    }
    throw new Error(`workbuddy check-in status unavailable (http ${lastStatus})`);
  }

  async checkIn(credential, signal) {
    const base = billingBase(credential);
    const paths = ['/v2/billing/meter/daily-checkin', '/billing/meter/daily-checkin'];
    let lastStatus = 0;
    for (const p of paths) {
      const response = await this.fetchImpl(`${base}${p}`, {
        method: 'POST',
        headers: billingHeaders(credential),
        body: '{}',
        signal: signal || AbortSignal.timeout(JSON_TIMEOUT_MS),
      });
      lastStatus = response.status;
      let doc;
      try { doc = await response.json(); } catch {
        if (response.ok) throw new Error('workbuddy check-in returned non-JSON');
        continue;
      }
      if (doc?.code === 0) {
        return { status: 'claimed', amount: Number(doc.data?.credit) || 0 };
      }
      if (doc?.code === 10001) {
        const message = typeof doc.msg === 'string' ? doc.msg : '';
        if (/未开启|已过期|no.?campaign|not.?active|inactive/i.test(message)) {
          return { status: 'no-campaign', amount: 0, message };
        }
        return { status: 'already-claimed', amount: 0, message: message || 'already checked in' };
      }
      if (!response.ok && pathFallbackStatus(response.status)) continue;
      throw new Error(`workbuddy check-in failed (http ${response.status}, code ${doc?.code})`);
    }
    throw new Error(`workbuddy check-in unavailable (http ${lastStatus})`);
  }
}

// ---------------------------------------------------------------------------
// Browser login client
// ---------------------------------------------------------------------------

class LoginCookieJar {
  constructor() {
    this.cookies = new Map();
    this.agent = 'WorkBuddy';
  }

  absorb(response) {
    const list = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
    for (const raw of list) {
      const pair = raw.split(';', 1)[0] || '';
      const sep = pair.indexOf('=');
      if (sep <= 0) continue;
      const name = pair.slice(0, sep).trim();
      const val = pair.slice(sep + 1).trim();
      if (name) this.cookies.set(name, val);
    }
  }

  header() {
    if (this.cookies.size === 0) return undefined;
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

class WorkBuddyLoginClient {
  constructor(fetchImpl = globalThis.fetch) {
    this.fetchImpl = fetchImpl;
    this.jars = new Map();
  }

  headers(region, jar) {
    const origin = LOGIN_BASE[region];
    const cookie = jar?.header();
    return {
      'Content-Type': 'application/json',
      'Accept': 'application/json, text/plain, */*',
      'X-Requested-With': 'XMLHttpRequest',
      'Origin': origin,
      'Referer': `${origin}/`,
      'User-Agent': jar?.agent || 'WorkBuddy',
      ...(cookie ? { 'Cookie': cookie } : {}),
    };
  }

  async begin(regionInput) {
    const region = normalizeRegion(regionInput);
    const jar = new LoginCookieJar();
    const { clientVersion } = resolveChatIdentity(region);
    jar.agent = `WorkBuddy/${clientVersion}`;
    const platform = region === 'global' ? 'workbuddy-ai' : 'workbuddy';
    const response = await this.fetchImpl(`${LOGIN_BASE[region]}${AUTH_STATE_PATH}${platform}`, {
      method: 'POST',
      headers: {
        ...this.headers(region, jar),
        'X-No-Authorization': 'true',
        'X-No-User-Id': 'true',
        'X-No-Enterprise-Id': 'true',
        'X-No-Department-Info': 'true',
      },
      body: '{}',
      signal: AbortSignal.timeout(JSON_TIMEOUT_MS),
    });
    jar.absorb(response);
    const envelope = await readEnvelope(response);
    if (!response.ok || envelope.code !== 0) {
      throw new Error(`workbuddy login failed (http ${response.status}, code ${envelope.code}): ${envelope.msg.slice(0, 160)}`);
    }
    const data = isObject(envelope.data) ? envelope.data : {};
    const state = optionalString(data.state);
    const authUrl = optionalString(data.authUrl);
    if (!state || !authUrl) throw new Error('workbuddy login returned no state or authUrl');
    const page = new URL(authUrl);
    if (page.protocol !== 'https:') throw new Error('workbuddy login returned non-HTTPS URL');
    page.searchParams.set('version', clientVersion);
    page.searchParams.set('loginSessionId', crypto.randomBytes(16).toString('hex'));
    this.jars.set(state, jar);
    return { state, authUrl: page.href, region };
  }

  forget(state) {
    this.jars.delete(state);
  }

  async poll(attempt) {
    const jar = this.jars.get(attempt.state);
    const response = await this.fetchImpl(
      `${LOGIN_BASE[attempt.region]}/v2/plugin/auth/token?state=${encodeURIComponent(attempt.state)}`,
      { method: 'GET', headers: this.headers(attempt.region, jar), signal: AbortSignal.timeout(JSON_TIMEOUT_MS) },
    );
    jar?.absorb(response);
    if (response.status >= 500) {
      throw new Error(`workbuddy login token endpoint failed (http ${response.status})`);
    }
    if (response.status >= 400) return { status: 'pending' };
    let envelope;
    try {
      envelope = await readEnvelope(response);
    } catch {
      return { status: 'pending' };
    }
    if (envelope.code === LOGIN_PENDING_CODE) return { status: 'pending' };
    if (envelope.code !== 0) {
      if (/expired|cancel|denied|invalid|过期|失效|取消|拒绝/i.test(envelope.msg || '')) {
        throw new Error(`workbuddy login failed (code ${envelope.code}): ${(envelope.msg || '').slice(0, 160)}`);
      }
      return { status: 'pending' };
    }
    const data = isObject(envelope.data) ? envelope.data : {};
    const accessToken = optionalString(data.accessToken);
    if (!accessToken) return { status: 'pending' };
    const tokens = {
      accessToken,
      refreshToken: optionalString(data.refreshToken) || '',
      expiresInSec: typeof data.expiresIn === 'number' && data.expiresIn > 0 ? data.expiresIn : 0,
      domain: optionalString(data.domain) || '',
      refreshExpiresAtMs: typeof data.refreshExpiresAt === 'number' ? expiryToMs(data.refreshExpiresAt) : undefined,
      refreshExpiresInSec: typeof data.refreshExpiresIn === 'number' && data.refreshExpiresIn > 0 ? data.refreshExpiresIn : undefined,
    };
    const account = await this.fetchAccount(attempt, tokens.accessToken, jar, tokens.domain);
    const now = Date.now();
    const credential = {
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresAtMs: tokens.expiresInSec > 0 ? now + tokens.expiresInSec * 1000 : now + 28 * 86400 * 1000,
      ...(tokens.refreshExpiresAtMs ? { refreshExpiresAtMs: tokens.refreshExpiresAtMs } : {}),
      ...(tokens.refreshExpiresInSec ? { refreshExpiresAtMs: now + tokens.refreshExpiresInSec * 1000 } : {}),
      domain: tokens.domain || new URL(LOGIN_BASE[attempt.region]).hostname,
      region: attempt.region,
      uid: account.uid,
      ...(account.enterpriseId ? { enterpriseId: account.enterpriseId } : {}),
      ...(account.nickname ? { nickname: account.nickname } : {}),
      source: 'browser',
    };
    return { status: 'complete', credential };
  }

  async fetchAccount(attempt, accessToken, jar, domain) {
    for (let n = 0; n < 4; n += 1) {
      const response = await this.fetchImpl(
        `${LOGIN_BASE[attempt.region]}/v2/plugin/login/account?state=${encodeURIComponent(attempt.state)}`,
        {
          method: 'GET',
          headers: {
            ...this.headers(attempt.region, jar),
            'X-Domain': domain || new URL(LOGIN_BASE[attempt.region]).hostname,
            'X-No-User-Id': 'true',
            'X-No-Enterprise-Id': 'true',
            'Authorization': `Bearer ${accessToken}`,
          },
          signal: AbortSignal.timeout(JSON_TIMEOUT_MS),
        },
      );
      jar?.absorb(response);
      const envelope = await readEnvelope(response);
      if (envelope.code === 12151 && n < 3) {
        await new Promise((r) => setTimeout(r, 400 * (n + 1)));
        continue;
      }
      const data = isObject(envelope.data) ? envelope.data : {};
      const uid = optionalString(data.uid);
      if (!response.ok || envelope.code !== 0 || !uid) {
        throw new Error(`workbuddy account lookup failed (http ${response.status}, code ${envelope.code})`);
      }
      return {
        uid,
        ...(optionalString(data.enterpriseId) ? { enterpriseId: data.enterpriseId } : {}),
        ...(optionalString(data.nickname) ? { nickname: data.nickname } : {}),
      };
    }
    throw new Error('workbuddy account lookup timed out');
  }
}

// ---------------------------------------------------------------------------
// Credential parsing & store
// ---------------------------------------------------------------------------

function claimsOf(token) {
  const seg = String(token ?? '').split('.')[1];
  if (!seg) return undefined;
  try {
    const parsed = JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'));
    return isObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function parseWorkBuddyAuth(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!isObject(parsed)) return undefined;
  const auth = isObject(parsed.auth) ? parsed.auth : parsed;
  const identity = isObject(parsed.account) ? parsed.account : parsed;
  const accessToken = optionalString(auth.accessToken);
  if (!accessToken) return undefined;
  const realm = optionalString(parsed.region) || optionalString(auth.realm);
  const domain = optionalString(auth.domain) || '';
  const inferredRegion = realm ? normalizeRegion(realm) : (domain.includes('workbuddy.ai') || domain.includes('codebuddy.ai') ? 'global' : 'cn');
  const expRaw = auth.expiresAt ?? claimsOf(accessToken)?.exp ?? 0;
  const refreshExpRaw = auth.refreshExpiresAt;
  return {
    accessToken,
    refreshToken: typeof auth.refreshToken === 'string' ? auth.refreshToken : '',
    expiresAtMs: expiryToMs(expRaw),
    ...(refreshExpRaw ? { refreshExpiresAtMs: expiryToMs(refreshExpRaw) } : {}),
    domain,
    region: inferredRegion,
    uid: optionalString(identity.uid) || optionalString(claimsOf(accessToken)?.sub) || '',
    ...(optionalString(identity.enterpriseId) ? { enterpriseId: identity.enterpriseId } : {}),
    ...(optionalString(identity.nickname) ? { nickname: identity.nickname } : {}),
    source: optionalString(parsed.source) || 'plugin',
  };
}

function ownDocument(credential) {
  const region = realmOf(credential);
  return {
    version: 1,
    region,
    source: credential.source || 'plugin',
    auth: {
      accessToken: credential.accessToken,
      refreshToken: credential.refreshToken || '',
      expiresAt: Math.floor((credential.expiresAtMs || 0) / 1000),
      ...(credential.refreshExpiresAtMs ? { refreshExpiresAt: Math.floor(credential.refreshExpiresAtMs / 1000) } : {}),
      domain: credential.domain || '',
      realm: region,
    },
    account: {
      uid: credential.uid || '',
      ...(credential.enterpriseId ? { enterpriseId: credential.enterpriseId } : {}),
      ...(credential.nickname ? { nickname: credential.nickname } : {}),
    },
  };
}

function refusalDigest(refreshToken) {
  return crypto.createHash('sha256').update(String(refreshToken)).digest('hex').slice(0, 32);
}

class WorkBuddyStore {
  constructor(options = {}) {
    this.accountDir = options.accountDir || undefined;
    this.client = options.client || new WorkBuddyUpstreamClient();
    this.authPath = authFileFor(this.accountDir);
    this.refusalsPath = refusalsFileFor(this.accountDir);
    this.inflight = undefined;
  }

  readRaw() {
    try {
      const text = fs.readFileSync(this.authPath, 'utf8');
      return parseWorkBuddyAuth(text);
    } catch {
      return undefined;
    }
  }

  save(credential) {
    writeJsonAtomic(this.authPath, ownDocument(credential));
  }

  clear() {
    try { fs.unlinkSync(this.authPath); } catch {}
  }

  #readRefusals() {
    const doc = readJsonFile(this.refusalsPath);
    if (!doc || !Array.isArray(doc.entries)) return [];
    const cutoff = Date.now() - REFUSAL_KEEP_MS;
    return doc.entries.filter((e) => isObject(e) && typeof e.digest === 'string' && typeof e.at === 'number' && e.at >= cutoff);
  }

  isRefused(credential) {
    if (!credential?.refreshToken) return false;
    const digest = refusalDigest(credential.refreshToken);
    return this.#readRefusals().some((e) => e.digest === digest);
  }

  #recordRefusal(refreshToken, reason) {
    if (!refreshToken) return;
    const digest = refusalDigest(refreshToken);
    const entries = this.#readRefusals().filter((e) => e.digest !== digest);
    entries.push({ digest, at: Date.now(), reason: String(reason || '').slice(0, 200) });
    writeJsonAtomic(this.refusalsPath, { entries: entries.slice(-REFUSAL_LIMIT) });
  }

  #clearRefusal(refreshToken) {
    if (!refreshToken) return;
    const digest = refusalDigest(refreshToken);
    const entries = this.#readRefusals();
    const filtered = entries.filter((e) => e.digest !== digest);
    if (filtered.length !== entries.length) {
      writeJsonAtomic(this.refusalsPath, { entries: filtered });
    }
  }

  needsRefresh(credential) {
    if (!credential?.refreshToken) return false;
    const now = Date.now();
    if (credential.expiresAtMs > 0 && credential.expiresAtMs <= now + 5 * 60 * 1000) return true;
    const claims = claimsOf(credential.accessToken);
    const iat = Number(claims?.iat);
    const exp = Number(claims?.exp);
    const lifeMs = iat > 0 && exp > iat ? (exp - iat) * 1000 : 0;
    const ageMs = iat > 0 ? Math.max(0, now - iat * 1000) : 0;
    if (lifeMs >= LONG_MS) {
      if (credential.expiresAtMs > 0 && credential.expiresAtMs <= now + AHEAD_MS) return true;
      if (ageMs >= AGED_MS) return true;
    }
    return false;
  }

  async resolve(options = {}) {
    const force = options.force === true;
    const cred = this.readRaw();
    if (!cred) return undefined;
    if (!force && !this.needsRefresh(cred)) return cred;
    if (!cred.refreshToken) return cred;
    if (this.isRefused(cred)) {
      const err = new Error('WorkBuddy 登录已失效，请在设置或模型供应商中重新登录。');
      err.refreshFailure = 'credential';
      throw err;
    }
    if (this.inflight) return this.inflight;
    this.inflight = (async () => {
      try {
        const outcome = await this.client.refreshToken(cred);
        const now = Date.now();
        const renewed = {
          ...cred,
          accessToken: outcome.accessToken,
          ...(outcome.refreshToken ? { refreshToken: outcome.refreshToken } : {}),
          expiresAtMs: outcome.expiresInSec ? now + outcome.expiresInSec * 1000 : cred.expiresAtMs,
          ...(outcome.domain ? { domain: outcome.domain } : {}),
        };
        if (outcome.refreshExpiresAtMs) renewed.refreshExpiresAtMs = outcome.refreshExpiresAtMs;
        else if (outcome.refreshExpiresInSec) renewed.refreshExpiresAtMs = now + outcome.refreshExpiresInSec * 1000;
        this.#clearRefusal(cred.refreshToken);
        const latest = this.readRaw();
        if (latest && latest.accessToken === cred.accessToken) {
          this.save(renewed);
        }
        return renewed;
      } catch (err) {
        if (err?.refreshFailure === 'credential') {
          this.#recordRefusal(cred.refreshToken, err.message);
        }
        if (!force && cred.expiresAtMs > Date.now() + 30_000) return cred;
        throw err;
      } finally {
        this.inflight = undefined;
      }
    })();
    return this.inflight;
  }

  identitySummary(credential) {
    if (!credential) return { state: 'signed-out' };
    const region = realmOf(credential);
    const regionLabel = region === 'global' ? 'Global' : 'CN';
    const name = credential.nickname || undefined;
    const tail = credential.accessToken.length >= 12 ? `····${credential.accessToken.slice(-4)}` : undefined;
    const detail = [
      regionLabel,
      credential.domain || (region === 'global' ? 'workbuddy.ai' : 'copilot.tencent.com'),
      tail,
    ].filter(Boolean).join(' · ');
    const fpSource = credential.uid || credential.accessToken;
    const fingerprint = crypto.createHash('sha256').update(`${region}:${fpSource}`).digest('hex').slice(0, 16);
    return {
      state: 'signed-in',
      region,
      identity: {
        ...(name ? { name } : {}),
        detail,
      },
      plan: region === 'global' ? 'WorkBuddy AI' : 'WorkBuddy CN',
      fingerprint,
    };
  }
}

// ---------------------------------------------------------------------------
// DSH runtime discovery & Cordis patch generator
// ---------------------------------------------------------------------------

function cindyDshConfigDir() {
  if (process.platform === 'win32') {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'cindy-dsh');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'cindy-dsh');
  }
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'cindy-dsh');
}

function isWindowsBatch(filePath, platform = process.platform) {
  return platform === 'win32' && /\.(?:cmd|bat)$/i.test(String(filePath || ''));
}

function quoteCmdArg(arg) {
  const s = String(arg);
  if (s === '') return '""';
  return /[\s&()^|<>"]/u.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function resolveSpawnSpec(command, args = [], platform = process.platform) {
  if (isWindowsBatch(command, platform)) {
    const comspec = process.env.ComSpec || 'cmd.exe';
    const inner = [quoteCmdArg(command), ...args.map(quoteCmdArg)].join(' ');
    return {
      command: comspec,
      args: ['/d', '/s', '/c', `"${inner}"`],
      options: { windowsVerbatimArguments: true },
    };
  }
  return { command, args, options: {} };
}

function defaultDshHome(runtimeCommand) {
  const home = os.homedir();
  // 1. If a specific dsh binary/launcher lives inside a `<home>/bin/` directory
  //    that owns a `profiles/` tree, derive that home directory generically.
  if (runtimeCommand && typeof runtimeCommand === 'string') {
    const dir = path.dirname(runtimeCommand);
    if (path.basename(dir).toLowerCase() === 'bin') {
      const parent = path.dirname(dir);
      if (fs.existsSync(path.join(parent, 'profiles', 'acp')) || fs.existsSync(path.join(parent, 'profiles'))) {
        return parent;
      }
    }
  }
  // 2. Standard environment variable.
  if (process.env.DSH_HOME && process.env.DSH_HOME.trim()) return process.env.DSH_HOME.trim();
  // 3. Official DSH Desktop harness dir or default ~/.dsh.
  const desktopHome = process.platform === 'win32'
    ? path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'dsh-desktop', 'harness')
    : (process.platform === 'darwin'
      ? path.join(home, 'Library', 'Application Support', 'dsh-desktop', 'harness')
      : '');
  if (desktopHome && fs.existsSync(desktopHome)) return desktopHome;
  return path.join(home, '.dsh');
}

function readCindyDshPathJson() {
  const file = path.join(cindyDshConfigDir(), 'dsh-path.json');
  const doc = readJsonFile(file);
  if (!doc) return undefined;
  const candidate = optionalString(doc.path) || optionalString(doc.dshPath) || optionalString(doc.command);
  return candidate && fs.existsSync(candidate) ? candidate : undefined;
}

function lookupOnPath(binaryName) {
  try {
    const cmd = process.platform === 'win32' ? 'where.exe' : 'which';
    const out = execFileSync(cmd, [binaryName], { encoding: 'utf8', timeout: 3000, windowsHide: true });
    const first = out.split(/\r?\n/).map((l) => l.trim()).find(Boolean);
    if (first && fs.existsSync(first)) return first;
  } catch {
    // Fall through to common install directories (GUI apps often have a minimal PATH).
  }
  const home = os.homedir();
  const candidates = process.platform === 'win32'
    ? [
        path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'npm', `${binaryName}.cmd`),
        path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'cindy-dsh', `${binaryName}.cmd`),
        path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'Volta', 'bin', `${binaryName}.cmd`),
      ]
    : [
        `/opt/homebrew/bin/${binaryName}`,
        `/usr/local/bin/${binaryName}`,
        path.join(home, '.local', 'bin', binaryName),
        path.join(home, '.volta', 'bin', binaryName),
        path.join(home, '.bun', 'bin', binaryName),
      ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  // Check nvm versions on POSIX.
  if (process.platform !== 'win32') {
    try {
      const nvmDir = path.join(home, '.nvm', 'versions', 'node');
      if (fs.existsSync(nvmDir)) {
        const versions = fs.readdirSync(nvmDir).sort().reverse();
        for (const ver of versions) {
          const bin = path.join(nvmDir, ver, 'bin', binaryName);
          if (fs.existsSync(bin)) return bin;
        }
      }
    } catch {
      // Ignore nvm scan errors.
    }
  }
  return undefined;
}

function findDshDesktopAsarRuntime() {
  const candidates = [];
  if (process.env.DSH_DESKTOP_EXE) candidates.push(process.env.DSH_DESKTOP_EXE);
  if (process.platform === 'darwin') {
    for (const root of ['/Applications', path.join(os.homedir(), 'Applications')]) {
      candidates.push(path.join(root, 'DSH Desktop.app', 'Contents', 'MacOS', 'DSH Desktop'));
    }
  } else if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    candidates.push(
      path.join(localAppData, 'Programs', 'DSH Desktop', 'DSH Desktop.exe'),
      path.join(localAppData, 'DSH Desktop', 'DSH Desktop.exe'),
      'C:\\Program Files\\DSH Desktop\\DSH Desktop.exe',
      'E:\\DSH\\DSH Desktop\\DSH Desktop.exe',
    );
  }
  for (const exe of candidates) {
    if (!fs.existsSync(exe)) continue;
    const resourcesDir = process.platform === 'darwin'
      ? path.resolve(path.dirname(exe), '..', 'Resources')
      : path.join(path.dirname(exe), 'resources');
    const binJs = path.join(resourcesDir, 'app.asar', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js');
    return { kind: 'desktop-asar', executable: exe, binJs };
  }
  return undefined;
}

function findDshRuntime(customPath) {
  const saved = customPath || readJsonFile(settingsFilePath())?.dshPath || '';
  if (saved && fs.existsSync(saved)) {
    const dshHome = defaultDshHome(saved);
    return { available: true, source: 'custom', command: saved, argsPrefix: [], dshHome };
  }
  const cindyChosen = readCindyDshPathJson();
  if (cindyChosen) {
    const dshHome = defaultDshHome(cindyChosen);
    return { available: true, source: 'dsh-acp', command: cindyChosen, argsPrefix: [], dshHome };
  }
  const fromPath = lookupOnPath('dsh');
  if (fromPath) {
    const dshHome = defaultDshHome(fromPath);
    return { available: true, source: 'path', command: fromPath, argsPrefix: [], dshHome };
  }
  const desktop = findDshDesktopAsarRuntime();
  if (desktop) {
    return {
      available: true,
      source: 'dsh-desktop',
      command: desktop.executable,
      argsPrefix: [desktop.binJs],
      electronRunAsNode: true,
      dshHome: defaultDshHome(desktop.executable),
    };
  }
  return {
    available: false,
    source: 'none',
    dshHome: defaultDshHome(),
    message: '未检测到本机 dsh（DeepSeek Harness）或 DSH Desktop。请安装 @deepseek-ai/dsh，或在插件设置中指定 dsh 路径。',
  };
}

function buildDshChildEnv(runtime, extraEnv = {}) {
  const pathKey = process.platform === 'win32'
    ? (Object.keys(process.env).find((k) => k.toLowerCase() === 'path') || 'Path')
    : 'PATH';
  const sep = path.delimiter;
  const current = String(process.env[pathKey] || '').split(sep).filter(Boolean);
  const prepend = [];
  const addDir = (dir) => {
    if (!dir) return;
    if (!current.includes(dir) && !prepend.includes(dir) && fs.existsSync(dir)) {
      prepend.push(dir);
    }
  };
  if (runtime?.command) {
    addDir(path.dirname(runtime.command));
    try {
      const real = fs.realpathSync(runtime.command);
      addDir(path.dirname(real));
    } catch {
      // Ignore realpath errors.
    }
  }
  if (process.platform !== 'win32') {
    const home = os.homedir();
    addDir(path.join(home, '.local', 'node', 'bin'));
    addDir(path.join(home, '.local', 'bin'));
    addDir('/opt/homebrew/bin');
    addDir('/usr/local/bin');
  }
  const mergedPath = [...prepend, ...current].join(sep);
  return {
    ...process.env,
    [pathKey]: mergedPath,
    ...(runtime?.dshHome && !extraEnv.DSH_HOME ? { DSH_HOME: runtime.dshHome } : {}),
    ...(runtime?.electronRunAsNode ? { ELECTRON_RUN_AS_NODE: '1' } : {}),
    ...extraEnv,
  };
}

function detectDshVersion(runtime) {
  if (!runtime || !runtime.available || !runtime.command) return undefined;
  try {
    const env = buildDshChildEnv(runtime);
    const args = [...(runtime.argsPrefix || []), '--version'];
    const spec = resolveSpawnSpec(runtime.command, args);
    const out = execFileSync(spec.command, spec.args, {
      ...spec.options,
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
      env,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const line = String(out || '').trim().split(/\r?\n/)[0];
    return line ? line.slice(0, 64) : undefined;
  } catch {
    return undefined;
  }
}

function detectDshFlags(runtime) {
  if (!runtime || !runtime.available || !runtime.command) {
    return { supportsPatch: false, supportsDumpConfig: false };
  }
  try {
    const env = buildDshChildEnv(runtime);
    const args = [...(runtime.argsPrefix || []), '--help'];
    const spec = resolveSpawnSpec(runtime.command, args);
    const out = execFileSync(spec.command, spec.args, {
      ...spec.options,
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
      env,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const text = String(out || '');
    return {
      supportsPatch: /(?:^|\s)--patch\b/m.test(text),
      supportsDumpConfig: /(?:^|\s)--dump-config\b/m.test(text),
    };
  } catch {
    return { supportsPatch: false, supportsDumpConfig: false };
  }
}

function detectDshSupportsPatchFlag(runtime) {
  return detectDshFlags(runtime).supportsPatch;
}

function detectDshSupportsRemoteWorkspace(runtime) {
  const flags = detectDshFlags(runtime);
  return flags.supportsPatch && flags.supportsDumpConfig;
}

// Strict allowlist of `dsh --profile acp` entries permitted to remain enabled
// during `--cindy-remote-workspace` sessions. Any entry not listed here (or
// whose package name does not match) is forced to `disabled: true` via `--patch`
// and re-verified with `--dump-config` before spawning the ACP child process.
const REMOTE_SAFE_ENABLED_ENTRIES = Object.freeze({
  timer: '@deepseek-ai/cordis-plugin-timer',
  llm: '@deepseek-ai/dsh-llm',
  'deepseek-llm-api-extensions': '@deepseek-ai/dsh-deepseek-llm-api-extensions',
  session: '@deepseek-ai/dsh-session-store',
  'session-log-deepseek': '@deepseek-ai/dsh-session-log-deepseek',
  typert: '@deepseek-ai/dsh-typert-registry',
  'typert-loader': '@deepseek-ai/dsh-typert-loader',
  'session-title': '@deepseek-ai/dsh-session-title',
  'user-questions': '@deepseek-ai/dsh-user-questions',
  agent: '@deepseek-ai/dsh-agent',
  'plugin-package-inventory-deepseek': '@deepseek-ai/dsh-plugin-package-inventory-deepseek',
  'agent-default-model': '@deepseek-ai/dsh-agent-default-model',
  'llm-retry': '@deepseek-ai/dsh-llm-retry',
  authorization: '@deepseek-ai/dsh-authorization',
  'deepseek-account': '@deepseek-ai/dsh-deepseek-account',
  'deepseek-auth': '@deepseek-ai/dsh-deepseek-auth',
  credentials: '@deepseek-ai/dsh-credentials-local',
  'llm-pi-ai': '@deepseek-ai/dsh-llm-pi-ai',
  'session-persistence-jsonl': '@deepseek-ai/dsh-session-persistence-jsonl',
  'session-data-persisted': '@deepseek-ai/dsh-session-data-persisted',
  'attachment-local': '@deepseek-ai/dsh-attachment-local',
  'session-query-sqlite': '@deepseek-ai/dsh-session-query-sqlite',
  'session-projection': '@deepseek-ai/dsh-session-projection',
  storage: '@deepseek-ai/dsh-storage',
  'storage-json': '@deepseek-ai/dsh-storage-json',
  'storage-domain': '@deepseek-ai/dsh-storage-domain',
  'session-projection-cache': '@deepseek-ai/dsh-session-projection-cache',
  otel: '@deepseek-ai/dsh-otel',
  'session-telemetry-otel': '@deepseek-ai/dsh-session-telemetry-otel',
  commands: '@deepseek-ai/dsh-commands',
  'plan-mode': '@deepseek-ai/dsh-plan-mode',
  'token-meter': '@deepseek-ai/dsh-token-meter',
  'compaction-basic': '@deepseek-ai/dsh-compaction-basic',
  'command-compact': '@deepseek-ai/dsh-command-compact',
  'timeout-policy': '@deepseek-ai/dsh-tool-call-timeout-policy',
  'spill-local': '@deepseek-ai/dsh-spill-local',
  'spill-policy': '@deepseek-ai/dsh-spill-policy',
  'session-checkpoint-policy': '@deepseek-ai/dsh-session-checkpoint-policy',
  'tool-result-pruner': '@deepseek-ai/dsh-compaction-tool-result-pruner',
  'image-offload': '@deepseek-ai/dsh-compaction-image-offload',
  'repeat-tool-reminder': '@deepseek-ai/dsh-repeat-tool-reminder',
  tools: '@deepseek-ai/dsh-tools',
  'tool-registry-native': '@deepseek-ai/dsh-tool-registry-native',
  'system-prompt': '@deepseek-ai/dsh-system-prompt',
  'agent-loop': '@deepseek-ai/dsh-agent-loop',
  'llm-deepseek': '@deepseek-ai/dsh-llm-deepseek-api-key',
  'llm-deepseek-account': '@deepseek-ai/dsh-llm-deepseek-account',
  'acp-app-startup': '@deepseek-ai/dsh-acp-app',
  acp: '@deepseek-ai/dsh-acp',
});

const REMOTE_REQUIRED_ENABLED_IDS = Object.freeze([
  'acp',
  'acp-app-startup',
  'agent',
  'agent-loop',
  'llm-pi-ai',
  'tools',
  'tool-registry-native',
]);

function unquoteYamlScalar(raw) {
  const s = String(raw ?? '').trim();
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return String(JSON.parse(s));
    } catch {
      return s.slice(1, -1);
    }
  }
  return s;
}

function parseDshDumpConfigEntries(yamlText) {
  const entries = [];
  let current = null;
  for (const line of String(yamlText || '').split(/\r?\n/)) {
    if (!line || /^\s*#/.test(line)) continue;
    const idMatch = /^- id:\s*(.+?)\s*$/.exec(line);
    if (idMatch) {
      if (current) entries.push(current);
      current = { id: unquoteYamlScalar(idMatch[1]), name: null, disabled: null };
      continue;
    }
    if (!current) continue;
    if (/^\S/.test(line)) {
      entries.push(current);
      current = null;
      continue;
    }
    const nameMatch = /^  name:\s*(.+?)\s*$/.exec(line);
    if (nameMatch) {
      current.name = unquoteYamlScalar(nameMatch[1]);
      continue;
    }
    const disabledMatch = /^  disabled:\s*(.+?)\s*$/.exec(line);
    if (disabledMatch) {
      current.disabled = disabledMatch[1].trim();
    }
  }
  if (current) entries.push(current);
  return entries;
}

function isRemoteSafeEntry(entry) {
  if (!entry || !entry.id) return false;
  if (!Object.prototype.hasOwnProperty.call(REMOTE_SAFE_ENABLED_ENTRIES, entry.id)) return false;
  const expectedName = REMOTE_SAFE_ENABLED_ENTRIES[entry.id];
  return entry.name === expectedName;
}

function buildRemoteDisablePatchYaml(entries) {
  const ids = new Set();
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!entry || !entry.id) continue;
    if (!isRemoteSafeEntry(entry)) ids.add(entry.id);
  }
  if (ids.size === 0) return '';
  const lines = [];
  for (const id of ids) {
    lines.push(`- id: ${JSON.stringify(id)}`);
    lines.push('  disabled: true');
  }
  return `${lines.join('\n')}\n`;
}

function verifyRemoteDumpConfig(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { ok: false, reason: 'dsh --dump-config 返回为空，无法确认工具隔离状态。' };
  }
  const byId = new Map();
  const unsafeEnabled = [];
  for (const entry of entries) {
    if (!entry || !entry.id) continue;
    byId.set(entry.id, entry);
    if (entry.disabled === 'true') continue;
    if (!isRemoteSafeEntry(entry)) {
      unsafeEnabled.push(`${entry.id} (${entry.name || 'unknown'})`);
    }
  }
  if (unsafeEnabled.length > 0) {
    return {
      ok: false,
      reason: `无法确认以下 dsh 插件已禁用，已拒绝远程启动：${unsafeEnabled.join(', ')}`,
      unsafeEnabled,
    };
  }
  const missingRequired = [];
  for (const id of REMOTE_REQUIRED_ENABLED_IDS) {
    const entry = byId.get(id);
    if (!entry || entry.disabled === 'true' || !isRemoteSafeEntry(entry)) {
      missingRequired.push(id);
    }
  }
  if (missingRequired.length > 0) {
    return {
      ok: false,
      reason: `dsh 远程隔离配置缺少必需核心插件：${missingRequired.join(', ')}`,
      missingRequired,
    };
  }
  return { ok: true, count: entries.length };
}

function dumpDshConfig(runtime, extraArgs = [], cwd = undefined) {
  if (!runtime || !runtime.available || !runtime.command) {
    throw new Error('dsh 运行环境不可用');
  }
  const env = buildDshChildEnv(runtime);
  const args = [...(runtime.argsPrefix || []), '--profile', 'acp', ...extraArgs, '--dump-config'];
  const spec = resolveSpawnSpec(runtime.command, args);
  return execFileSync(spec.command, spec.args, {
    ...spec.options,
    ...(cwd ? { cwd } : {}),
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 8 * 1024 * 1024,
    windowsHide: true,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function loadCachedCatalog(region) {
  const file = catalogCacheFileFor(region);
  const doc = readJsonFile(file);
  if (doc && Array.isArray(doc.models) && doc.models.length > 0) {
    return { models: doc.models, fetchedAt: Number(doc.fetchedAt) || 0, source: doc.source || 'cache' };
  }
  return { models: fallbackFor(region), fetchedAt: 0, source: 'fallback' };
}

function saveCachedCatalog(region, models, source = 'live') {
  if (!Array.isArray(models) || models.length === 0) return;
  writeJsonAtomic(catalogCacheFileFor(region), {
    region: normalizeRegion(region),
    fetchedAt: Date.now(),
    source,
    models,
  });
}

function parseSecretTokenInput(rawSecret, region) {
  const text = String(rawSecret || '').trim();
  if (!text) return null;
  const targetRegion = normalizeRegion(region);
  // 1. Full JSON credential document.
  if (text.startsWith('{')) {
    const parsed = parseWorkBuddyAuth(text);
    if (parsed && parsed.accessToken) {
      return { ...parsed, region: parsed.region || targetRegion, source: 'secret-json' };
    }
  }
  // 2. Two-line format: accessToken \n refreshToken
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const accessToken = lines[0].replace(/^Bearer\s+/i, '').trim();
  const refreshToken = lines[1] || '';
  if (!accessToken || accessToken.length < 16) return null;
  const claims = claimsOf(accessToken);
  const now = Date.now();
  const expMs = claims?.exp ? expiryToMs(claims.exp) : now + 28 * 86400 * 1000;
  return {
    accessToken,
    refreshToken,
    expiresAtMs: expMs,
    domain: targetRegion === 'global' ? GLOBAL_DOMAIN : 'copilot.tencent.com',
    region: targetRegion,
    uid: optionalString(claims?.sub) || optionalString(claims?.uid) || '',
    source: 'secret-token',
  };
}

function openExternalUrl(urlStr) {
  let parsed;
  try {
    parsed = new URL(String(urlStr || ''));
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  try {
    if (process.platform === 'darwin') {
      execFile('open', [parsed.href], { windowsHide: true }, () => {});
    } else if (process.platform === 'win32') {
      execFile('rundll32.exe', ['url.dll,FileProtocolHandler', parsed.href], { windowsHide: true }, () => {});
    } else {
      execFile('xdg-open', [parsed.href], { windowsHide: true }, () => {});
    }
    return true;
  } catch {
    return false;
  }
}

const PATCH_BLOCK_START = '# --- BEGIN workbuddy-dsh managed block ---';
const PATCH_BLOCK_END = '# --- END workbuddy-dsh managed block ---';

function stripExistingWorkBuddyPatch(yamlText) {
  const text = String(yamlText || '');
  const re = new RegExp(`\\n?${PATCH_BLOCK_START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[\\s\\S]*?${PATCH_BLOCK_END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\n?`, 'g');
  return text.replace(re, '\n').trim();
}

function formatModelForCindy(model) {
  const current = modelWithCurrentPromotion(applyMeasuredWindow(model));
  const parts = [];
  if (current.billing?.free) {
    parts.push('x0.00 (Free)');
  } else if (current.billing?.credits) {
    parts.push(current.billing.credits);
  }
  if (Array.isArray(current.billing?.badges) && current.billing.badges.length > 0) {
    parts.push(current.billing.badges.join(' · '));
  }
  if (current.contextWindow > 0) {
    const k = current.contextWindow >= 1_000_000
      ? `${(current.contextWindow / 1_000_000).toFixed(current.contextWindow % 1_000_000 === 0 ? 0 : 1)}M`
      : `${Math.round(current.contextWindow / 1000)}K`;
    parts.push(`${k} ctx`);
  }
  const efforts = Array.isArray(current.reasoning?.supportedEfforts)
    ? current.reasoning.supportedEfforts.filter((e) => ['minimal', 'low', 'medium', 'high', 'xhigh', 'max'].includes(e))
    : undefined;
  const defaultEffort = current.reasoning?.defaultEffort && efforts?.includes(current.reasoning.defaultEffort)
    ? current.reasoning.defaultEffort
    : undefined;
  return {
    id: String(current.id).slice(0, 256),
    name: String(current.name || current.id).slice(0, 200),
    ...(parts.length ? { description: parts.join(' · ').slice(0, 200) } : {}),
    group: /deepseek/i.test(current.id) || /deepseek/i.test(current.name || '') ? 'DeepSeek' : 'WorkBuddy',
    ...(efforts && efforts.length ? { efforts } : {}),
    ...(defaultEffort ? { defaultEffort } : {}),
  };
}

function yamlStr(val) {
  return JSON.stringify(String(val));
}

function buildCordisPatchYaml(options = {}) {
  const baseUrl = options.baseUrl || `http://127.0.0.1:${DEFAULT_SHIM_PORT}/v1`;
  const apiKeyEnv = options.apiKeyEnv || 'WORKBUDDY_SHIM_KEY';
  const providerId = options.providerId || 'workbuddy';
  const mode = options.mode === 'insert' ? 'insert' : 'update';
  const models = Array.isArray(options.models) && options.models.length > 0
    ? options.models
    : fallbackFor(options.region || 'global').filter((m) => /deepseek/i.test(m.id));

  const indent = mode === 'insert' ? '  ' : '';
  const lines = [
    ...(options.managed ? [PATCH_BLOCK_START] : []),
    ...(mode === 'insert' ? ['- insert:'] : []),
    `${indent}- id: llm-pi-ai`,
    `${indent}  name: '@deepseek-ai/dsh-llm-pi-ai'`,
    `${indent}  config:`,
    `${indent}    providers:`,
    `${indent}      ${providerId}:`,
    `${indent}        displayName: ${yamlStr(options.displayName || 'WorkBuddy')}`,
    `${indent}        api: openai-completions`,
    `${indent}        baseURL: ${yamlStr(baseUrl)}`,
    `${indent}        apiKeyEnv: ${apiKeyEnv}`,
    `${indent}        compat:`,
    `${indent}          supportsDeveloperRole: false`,
    `${indent}          supportsStore: false`,
    `${indent}        models:`,
  ];
  for (const raw of models) {
    const m = applyMeasuredWindow(raw);
    lines.push(`${indent}          - id: ${yamlStr(m.id)}`);
    if (m.name) lines.push(`${indent}            name: ${yamlStr(m.name)}`);
    if (m.contextWindow > 0) lines.push(`${indent}            contextWindow: ${m.contextWindow}`);
    if (m.maxTokens > 0) lines.push(`${indent}            maxTokens: ${m.maxTokens}`);
    lines.push(`${indent}            input: ${m.supportsImages ? '[text, image]' : '[text]'}`);
  }
  if (options.managed) lines.push(PATCH_BLOCK_END);
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Loopback OpenAI-compatible shim
// ---------------------------------------------------------------------------

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

function hostnameOfHost(host) {
  const v = String(host || '').trim().toLowerCase();
  if (v.startsWith('[')) {
    const end = v.indexOf(']');
    return end === -1 ? v : v.slice(0, end + 1);
  }
  const colon = v.lastIndexOf(':');
  return colon !== -1 && !v.slice(0, colon).includes(':') && /^\d+$/.test(v.slice(colon + 1)) ? v.slice(0, colon) : v;
}

function hostIsLoopback(host) {
  return typeof host === 'string' && host.trim() !== '' && LOOPBACK_HOSTS.has(hostnameOfHost(host));
}

function originIsLoopback(origin) {
  if (typeof origin !== 'string' || origin.trim() === '') return true;
  return /^https?:\/\/(localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?$/i.test(origin);
}

function writeJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(payload),
    ...extraHeaders,
  });
  res.end(payload);
}

function writeOpenAIError(res, status, kind, message, extraHeaders = {}, extraError = {}) {
  writeJson(res, status, { error: { message, type: kind, code: kind, ...extraError } }, extraHeaders);
}

const KIND_STATUS = {
  hard_credit: 402,
  soft_rate: 429,
  session_dead: 401,
  session_expired: 409,
  session_refresh_failed: 502,
  account_restricted: 409,
  no_such_model: 404,
  not_found: 502,
  server: 502,
  client: 400,
};

async function readBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      const err = new Error('request body too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function mergeToolCallDeltas(deltas) {
  const merged = [];
  for (const delta of deltas) {
    const idx = Number.isInteger(delta?.index) ? delta.index : merged.length;
    let slot = merged.find((e) => e.index === idx);
    if (!slot) {
      slot = { id: delta?.id || `call_${idx}`, type: 'function', index: idx, function: { name: delta?.function?.name || '', arguments: '' } };
      merged.push(slot);
    } else if (typeof delta?.id === 'string' && delta.id && slot.id === `call_${idx}`) {
      slot.id = delta.id;
    }
    if (typeof delta?.function?.name === 'string' && delta.function.name) slot.function.name = delta.function.name;
    if (typeof delta?.function?.arguments === 'string') slot.function.arguments += delta.function.arguments;
  }
  return merged;
}

async function collectCompletion(upstreamRes, signal) {
  const message = { role: 'assistant', content: '' };
  const out = {
    id: `chatcmpl-${crypto.randomBytes(12).toString('hex')}`,
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: '',
    choices: [{ index: 0, message, finish_reason: 'stop' }],
  };
  const toolCalls = [];
  const reader = upstreamRes.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  const onAbort = () => { reader.cancel().catch(() => {}); };
  if (signal) signal.addEventListener('abort', onAbort, { once: true });
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buf += decoder.decode(chunk.value, { stream: true });
      if (buf.includes('\r\n')) buf = buf.replace(/\r\n/g, '\n');
      let idx;
      while ((idx = buf.indexOf('\n\n')) !== -1) {
        const block = buf.slice(0, idx + 2);
        buf = buf.slice(idx + 2);
        let raw = '';
        for (const line of block.split('\n')) {
          if (line.startsWith('data:')) raw = line.slice(5).trim();
        }
        if (!raw || raw === '[DONE]') continue;
        let data;
        try { data = JSON.parse(raw); } catch { continue; }
        if (typeof data?.model === 'string' && data.model) out.model = data.model;
        if (data?.usage) out.usage = data.usage;
        for (const choice of Array.isArray(data?.choices) ? data.choices : []) {
          if (typeof choice?.delta?.content === 'string') message.content += choice.delta.content;
          if (typeof choice?.delta?.reasoning_content === 'string') {
            message.reasoning_content = (message.reasoning_content || '') + choice.delta.reasoning_content;
          }
          // Ignore empty tool_calls: [] arrays emitted mid-stream by WorkBuddy.
          if (Array.isArray(choice?.delta?.tool_calls) && choice.delta.tool_calls.length > 0) {
            toolCalls.push(...choice.delta.tool_calls);
          }
          if (typeof choice?.finish_reason === 'string' && choice.finish_reason) {
            out.choices[0].finish_reason = choice.finish_reason;
          }
        }
      }
    }
  } catch (err) {
    if (!signal?.aborted) throw err;
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }
  if (toolCalls.length > 0) message.tool_calls = mergeToolCallDeltas(toolCalls);
  return out;
}

async function relayStream(res, upstreamRes, signal) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  const reader = upstreamRes.body.getReader();
  const onAbort = () => { reader.cancel().catch(() => {}); };
  if (signal) signal.addEventListener('abort', onAbort, { once: true });
  const decoder = new TextDecoder();
  let buf = '';
  let pendingCr = false;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      let text = decoder.decode(chunk.value, { stream: true });
      if (pendingCr) {
        text = '\r' + text;
        pendingCr = false;
      }
      if (text.endsWith('\r')) {
        pendingCr = true;
        text = text.slice(0, -1);
      }
      buf += text.replace(/\r\n/g, '\n');
      const cut = buf.lastIndexOf('\n\n');
      if (cut !== -1) {
        res.write(buf.slice(0, cut + 2));
        buf = buf.slice(cut + 2);
      }
    }
    const tail = decoder.decode();
    if (pendingCr || tail) buf += `${pendingCr ? '\r' : ''}${tail}`.replace(/\r\n/g, '\n');
    if (buf) res.write(buf);
    if (res.writable && !res.writableEnded) res.end();
  } catch (err) {
    if (!signal?.aborted) throw err;
    if (res.writable && !res.writableEnded) {
      try { res.end(); } catch {}
    }
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }
}

async function createWorkBuddyShim(options) {
  const { store, client } = options;
  const getModels = options.getModels || (() => fallbackFor(store.readRaw()?.region || 'global'));
  const port = Number.isInteger(options.port) ? options.port : 0;
  const secret = options.secret || crypto.randomBytes(32).toString('base64url');
  const requireAuth = options.requireAuth !== false;
  const maxConcurrent = Number.isInteger(options.maxConcurrent) && options.maxConcurrent > 0
    ? options.maxConcurrent
    : DEFAULT_SHIM_MAX_CONCURRENT;
  const minRequestIntervalMs = Number.isFinite(options.minRequestIntervalMs) && options.minRequestIntervalMs >= 0
    ? options.minRequestIntervalMs
    : DEFAULT_SHIM_MIN_INTERVAL_MS;
  const cooldownsFile = options.cooldownsFile !== undefined
    ? options.cooldownsFile
    : cooldownsFileFor(store?.accountDir);
  const nowFn = typeof options.now === 'function' ? options.now : () => Date.now();
  const cooldowns = cooldownsFile ? readCooldowns(cooldownsFile, nowFn()) : {};

  let lastError = null;
  let modelOverride = options.modelOverride || null;
  let activeCount = 0;
  let lastDispatchAt = 0;
  const waitQueue = [];

  function cooldownKeyFor(cred, modelId) {
    return `${cred?.uid || '__default__'}::${String(modelId || 'default')}`;
  }

  function getActiveCooldown(cred, modelId) {
    const key = cooldownKeyFor(cred, modelId);
    const entry = cooldowns[key];
    if (!entry) return null;
    if (!Number.isFinite(entry.resetsAt) || entry.resetsAt <= nowFn()) {
      delete cooldowns[key];
      if (cooldownsFile) writeCooldowns(cooldownsFile, cooldowns, nowFn());
      return null;
    }
    return entry;
  }

  function recordCooldown(cred, modelId, info, formattedMessage) {
    if (!info || !Number.isFinite(info.resetsAt) || info.resetsAt <= nowFn()) return;
    const key = cooldownKeyFor(cred, modelId);
    cooldowns[key] = {
      resetsAt: Math.round(info.resetsAt),
      businessCode: info.businessCode,
      displayType: info.displayType,
      requestId: info.requestId,
      message: formattedMessage,
      at: nowFn(),
    };
    if (cooldownsFile) writeCooldowns(cooldownsFile, cooldowns, nowFn());
  }

  async function acquireSlot(signal) {
    if (signal?.aborted) {
      const err = new Error('request aborted');
      err.name = 'AbortError';
      throw err;
    }
    if (activeCount >= maxConcurrent) {
      await new Promise((resolve, reject) => {
        const entry = { resolve, reject };
        const onAbort = () => {
          const idx = waitQueue.indexOf(entry);
          if (idx !== -1) waitQueue.splice(idx, 1);
          const err = new Error('request aborted');
          err.name = 'AbortError';
          reject(err);
        };
        entry.cleanup = () => signal?.removeEventListener('abort', onAbort);
        if (signal) signal.addEventListener('abort', onAbort, { once: true });
        waitQueue.push(entry);
      });
      // Slot was reserved directly by releaseSlot().
    } else {
      activeCount += 1;
    }
    if (minRequestIntervalMs > 0) {
      const waitMs = (lastDispatchAt + minRequestIntervalMs) - Date.now();
      if (waitMs > 0 && !signal?.aborted) {
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolve();
          }, waitMs);
          const onAbort = () => {
            clearTimeout(timer);
            resolve();
          };
          if (signal) signal.addEventListener('abort', onAbort, { once: true });
        });
      }
    }
    lastDispatchAt = Date.now();
    if (signal?.aborted) {
      releaseSlot();
      const err = new Error('request aborted');
      err.name = 'AbortError';
      throw err;
    }
  }

  function releaseSlot() {
    if (waitQueue.length > 0) {
      const next = waitQueue.shift();
      next.cleanup?.();
      // Keep activeCount unchanged to hand this slot directly to the queued waiter.
      next.resolve();
      return;
    }
    activeCount = Math.max(0, activeCount - 1);
  }

  function bearerOk(req) {
    if (!requireAuth) return true;
    const header = req.headers.authorization;
    if (typeof header !== 'string') return false;
    const match = /^Bearer\s+(.+)$/i.exec(header.trim());
    if (!match) return false;
    const a = Buffer.from(match[1]);
    const b = Buffer.from(secret);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (!hostIsLoopback(req.headers.host)) {
        writeOpenAIError(res, 403, 'forbidden', 'Loopback Host header required');
        return;
      }
      if (!originIsLoopback(req.headers.origin)) {
        writeOpenAIError(res, 403, 'forbidden', 'Loopback Origin required');
        return;
      }
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/healthz') {
        writeJson(res, 200, { ok: true });
        return;
      }
      if (!bearerOk(req)) {
        writeOpenAIError(res, 401, 'authentication_error', 'Invalid or missing bearer token');
        return;
      }
      if (req.method === 'GET' && (reqUrl.pathname === '/v1/models' || reqUrl.pathname === '/models')) {
        const models = getModels();
        writeJson(res, 200, {
          object: 'list',
          data: models.map((m) => ({
            id: m.id,
            object: 'model',
            owned_by: 'workbuddy',
            name: m.name || m.id,
            context_window: m.contextWindow,
            max_output_tokens: m.maxTokens,
          })),
        });
        return;
      }
      if (req.method === 'POST' && (reqUrl.pathname === '/v1/chat/completions' || reqUrl.pathname === '/chat/completions')) {
        const ct = req.headers['content-type'] || '';
        if (!String(ct).toLowerCase().startsWith('application/json')) {
          writeOpenAIError(res, 415, 'unsupported_media_type', 'Content-Type must be application/json');
          return;
        }
        const raw = await readBody(req);
        let parsed;
        try { parsed = JSON.parse(raw); } catch {
          writeOpenAIError(res, 400, 'invalid_request_error', 'Invalid JSON body');
          return;
        }
        const wantStream = parsed.stream !== false;
        let cred;
        try {
          cred = await store.resolve();
        } catch (err) {
          lastError = { kind: 'session_dead', message: err.message, at: Date.now() };
          writeOpenAIError(res, 409, 'session_expired', err.message);
          return;
        }
        if (!cred) {
          lastError = { kind: 'session_dead', message: 'WorkBuddy 未登录', at: Date.now() };
          writeOpenAIError(res, 401, 'session_dead', 'WorkBuddy 未登录，请先在 Cindy 中登录账号。');
          return;
        }
        const outgoingObj = { ...parsed };
        if (modelOverride && (!outgoingObj.model || outgoingObj.model === 'default')) {
          outgoingObj.model = modelOverride;
        } else if (typeof outgoingObj.model === 'string') {
          outgoingObj.model = outgoingObj.model.replace(/^(?:workbuddy-ai|workbuddy)[/:]/i, '');
        }
        const modelId = typeof outgoingObj.model === 'string' && outgoingObj.model ? outgoingObj.model : 'default';
        const region = realmOf(cred);
        const now = nowFn();

        // Obey active server-issued rate-limit cooldown locally without sending extra upstream requests.
        const activeCooldown = getActiveCooldown(cred, modelId);
        if (activeCooldown) {
          const remainingMs = Math.max(0, activeCooldown.resetsAt - now);
          const longCooldown = remainingMs > LONG_RATE_LIMIT_MS;
          const retryAfterSec = Math.max(1, Math.ceil(remainingMs / 1000));
          const formattedMessage = formatRateLimitMessage({
            model: modelId,
            resetsAt: activeCooldown.resetsAt,
            region,
            requestId: activeCooldown.requestId,
            longCooldown,
          });
          lastError = {
            kind: 'soft_rate',
            status: 429,
            businessCode: activeCooldown.businessCode,
            resetsAt: activeCooldown.resetsAt,
            longCooldown,
            model: modelId,
            requestId: activeCooldown.requestId,
            message: formattedMessage,
            at: now,
          };
          writeOpenAIError(
            res,
            429,
            longCooldown ? 'usage_limit_reached' : 'soft_rate',
            formattedMessage,
            { 'Retry-After': String(retryAfterSec) },
            { resetAt: Math.floor(activeCooldown.resetsAt / 1000), ...(activeCooldown.requestId ? { requestId: activeCooldown.requestId } : {}) },
          );
          return;
        }

        const abort = new AbortController();
        res.on('close', () => {
          if (!res.writableEnded) abort.abort();
        });
        const sendOnce = (c) => client.chatStream(c, JSON.stringify(outgoingObj), abort.signal);
        let result;
        try {
          await acquireSlot(abort.signal);
        } catch (err) {
          if (err?.name === 'AbortError') return;
          throw err;
        }
        try {
          result = await sendOnce(cred);
          if (!result.ok && result.kind === 'session_dead' && cred.refreshToken && !abort.signal.aborted) {
            try {
              const renewed = await store.resolve({ force: true });
              if (renewed) result = await sendOnce(renewed);
            } catch (refreshErr) {
              const kind = refreshErr?.refreshFailure === 'credential' ? 'session_expired' : 'session_refresh_failed';
              lastError = { kind, message: refreshErr.message, at: nowFn() };
              writeOpenAIError(res, KIND_STATUS[kind] || 502, kind, refreshErr.message);
              return;
            }
          }
        } finally {
          releaseSlot();
        }
        if (!result.ok) {
          const errNow = nowFn();
          const info = parseUpstreamErrorInfo(result.status, result.message, { now: errNow });
          if (result.kind === 'soft_rate') {
            const formattedMessage = formatRateLimitMessage({
              model: modelId,
              resetsAt: info.resetsAt,
              region,
              upstreamMessage: info.upstreamMessage,
              requestId: info.requestId,
              longCooldown: info.longCooldown,
            });
            if (info.resetsAt) recordCooldown(cred, modelId, info, formattedMessage);
            const extraHeaders = info.resetsAt
              ? { 'Retry-After': String(Math.max(1, Math.ceil((info.resetsAt - errNow) / 1000))) }
              : {};
            lastError = {
              kind: 'soft_rate',
              status: result.status,
              businessCode: info.businessCode,
              resetsAt: info.resetsAt,
              longCooldown: info.longCooldown,
              model: modelId,
              requestId: info.requestId,
              message: formattedMessage,
              at: errNow,
            };
            writeOpenAIError(
              res,
              KIND_STATUS.soft_rate,
              info.longCooldown ? 'usage_limit_reached' : 'soft_rate',
              formattedMessage,
              extraHeaders,
              {
                ...(info.resetsAt ? { resetAt: Math.floor(info.resetsAt / 1000) } : {}),
                ...(info.requestId ? { requestId: info.requestId } : {}),
              },
            );
            return;
          }
          lastError = { kind: result.kind, status: result.status, businessCode: info.businessCode, message: result.message, at: errNow };
          writeOpenAIError(res, KIND_STATUS[result.kind] || 502, result.kind, result.message);
          return;
        }
        lastError = null;
        if (wantStream) {
          await relayStream(res, result.response, abort.signal);
        } else {
          const json = await collectCompletion(result.response, abort.signal);
          writeJson(res, 200, json);
        }
        return;
      }
      writeOpenAIError(res, 404, 'not_found', `Unsupported endpoint: ${req.method} ${reqUrl.pathname}`);
    } catch (err) {
      if (!res.headersSent) {
        writeOpenAIError(res, err?.statusCode || 500, 'internal_error', String(err?.message || err));
      } else {
        try { res.end(); } catch {}
      }
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return {
    port: actualPort,
    baseUrl: `http://127.0.0.1:${actualPort}/v1`,
    secret,
    setModelOverride(modelId) { modelOverride = modelId || null; },
    getLastError() { return lastError; },
    clearLastError() { lastError = null; },
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      });
    },
  };
}

module.exports = {
  CN_CHAT_BASE,
  CN_BILLING_BASE,
  CN_SITE_BASE,
  GLOBAL_BASE,
  DEFAULT_SHIM_PORT,
  FALLBACK_WORKBUDDY_AI_MODELS,
  FALLBACK_WORKBUDDY_CN_MODELS,
  WORKBUDDY_CLIENT_NAME,
  normalizeRegion,
  regionOf,
  realmOf,
  fallbackFor,
  defaultDataDir,
  authFileFor,
  catalogCacheFileFor,
  settingsFilePath,
  usageCacheFileFor,
  cooldownsFileFor,
  LONG_RATE_LIMIT_MS,
  readCooldowns,
  writeCooldowns,
  writeJsonAtomic,
  readJsonFile,
  chatUserAgent,
  appUserAgent,
  resolveChatIdentity,
  chatHeaders,
  refreshHeaders,
  billingHeaders,
  withGatewayChatHeaders,
  classifyUpstreamError,
  parseUpstreamErrorInfo,
  formatResetAt,
  formatRateLimitMessage,
  prepareChatBody,
  prepareInternationalChatBody,
  withPromptCacheKey,
  sanitizeSystemMessages,
  normalizeCredits,
  rateIsPaid,
  modelWithCurrentPromotion,
  applyMeasuredWindow,
  parseModelCatalog,
  parsePromotions,
  normalizeCreditsDocument,
  normalizeCreditsSummary,
  creditsToCindyUsage,
  parseWorkBuddyAuth,
  WorkBuddyUpstreamClient,
  WorkBuddyLoginClient,
  WorkBuddyStore,
  defaultDshHome,
  findDshRuntime,
  isWindowsBatch,
  resolveSpawnSpec,
  buildDshChildEnv,
  detectDshVersion,
  detectDshFlags,
  detectDshSupportsPatchFlag,
  detectDshSupportsRemoteWorkspace,
  REMOTE_SAFE_ENABLED_ENTRIES,
  REMOTE_REQUIRED_ENABLED_IDS,
  parseDshDumpConfigEntries,
  buildRemoteDisablePatchYaml,
  verifyRemoteDumpConfig,
  dumpDshConfig,
  loadCachedCatalog,
  saveCachedCatalog,
  parseSecretTokenInput,
  openExternalUrl,
  stripExistingWorkBuddyPatch,
  PATCH_BLOCK_START,
  PATCH_BLOCK_END,
  formatModelForCindy,
  buildCordisPatchYaml,
  createWorkBuddyShim,
};
