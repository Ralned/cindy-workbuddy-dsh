'use strict';

/**
 * Cindy ACP Harness entry that runs WorkBuddy models (including DeepSeek)
 * inside the local DeepSeek Harness (dsh) runtime (`--profile acp`).
 *
 * Isolation guarantees:
 *  - Spawns a per-process ephemeral loopback OpenAI-compatible shim on 127.0.0.1:0
 *    protected by a random per-process bearer secret (passed via WORKBUDDY_SHIM_KEY).
 *  - Creates a temporary DSH_HOME overlay that symlinks the user's existing `acp`
 *    profile plugins/dependencies and writes a managed cordis.patch.yml ONLY inside
 *    that temp directory — never modifying the user's global DSH config.
 *  - Honors `--cindy-account-dir <path>` strictly without falling back to default login.
 *  - Supports `--cindy-remote-workspace` by disabling all non-allowlisted dsh plugins
 *    via `--patch`, re-verifying via `--dump-config`, running in an isolated empty cwd,
 *    blocking non-HTTP MCP servers, enforcing MCP-only tool calls at runtime, and
 *    restoring `cindy_exec` tool names/kinds/rawInput for Cindy approval cards.
 *  - Refuses `--cindy-guest-workspace` and `--cindy-host-tools-only`.
 *  - Waits for child stdout `close` (flushed) before closing the shim and exiting.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { spawn, execFileSync } = require('node:child_process');
const core = require('./wb-core.cjs');

function log(msg) {
  process.stderr.write(`[workbuddy-dsh-acp] ${String(msg)}\n`);
}

function parseArgs(argv) {
  const opts = {
    accountDir: undefined,
    remoteWorkspace: false,
    guestWorkspace: false,
    hostToolsOnly: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--cindy-remote-workspace') opts.remoteWorkspace = true;
    else if (arg === '--cindy-guest-workspace') opts.guestWorkspace = true;
    else if (arg === '--cindy-host-tools-only') opts.hostToolsOnly = true;
    else if (arg === '--cindy-account-dir') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('缺少 --cindy-account-dir 的目录参数');
      }
      opts.accountDir = path.resolve(next);
      i += 1;
    }
  }
  return opts;
}

function safeSymlink(target, linkPath, isDir) {
  try {
    const type = process.platform === 'win32'
      ? (isDir ? 'junction' : 'file')
      : (isDir ? 'dir' : 'file');
    fs.symlinkSync(target, linkPath, type);
    return;
  } catch (err) {
    // On Windows without Developer Mode / Admin privileges, file symlinks fail with EPERM.
    // Use copyFileSync (never hardlink) so writes inside the overlay cannot mutate real user files.
    if (!isDir) {
      try {
        fs.copyFileSync(target, linkPath);
        return;
      } catch (copyErr) {
        log(`file copy skipped (${path.basename(target)}): ${copyErr.message}`);
        return;
      }
    }
    log(`symlink skipped (${path.basename(target)}): ${err.message}`);
  }
}

function stripEmptyYamlArray(text) {
  const withoutComments = String(text || '')
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n')
    .trim();
  if (withoutComments === '' || withoutComments === '[]') return '';
  return String(text || '').trim();
}

function createTempDshOverlay(realDshHome, patchYaml) {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cindy-wb-dsh-'));
  const tmpProfiles = path.join(tmpHome, 'profiles');
  const tmpAcp = path.join(tmpProfiles, 'acp');
  fs.mkdirSync(tmpAcp, { recursive: true, mode: 0o700 });

  let existingPatch = '';
  if (realDshHome && fs.existsSync(realDshHome)) {
    // Symlink top-level items except `profiles`.
    try {
      for (const entry of fs.readdirSync(realDshHome, { withFileTypes: true })) {
        if (entry.name === 'profiles') continue;
        safeSymlink(
          path.join(realDshHome, entry.name),
          path.join(tmpHome, entry.name),
          entry.isDirectory(),
        );
      }
    } catch (err) {
      log(`top-level overlay skipped: ${err.message}`);
    }

    const realProfiles = path.join(realDshHome, 'profiles');
    if (fs.existsSync(realProfiles)) {
      try {
        for (const entry of fs.readdirSync(realProfiles, { withFileTypes: true })) {
          if (entry.name === 'acp') continue;
          safeSymlink(
            path.join(realProfiles, entry.name),
            path.join(tmpProfiles, entry.name),
            entry.isDirectory(),
          );
        }
      } catch (err) {
        log(`profiles overlay skipped: ${err.message}`);
      }
    }

    const realAcp = path.join(realProfiles, 'acp');
    if (fs.existsSync(realAcp)) {
      try {
        for (const entry of fs.readdirSync(realAcp, { withFileTypes: true })) {
          if (entry.name === 'cordis.patch.yml' || entry.name === 'cordis.patch.yaml') continue;
          safeSymlink(
            path.join(realAcp, entry.name),
            path.join(tmpAcp, entry.name),
            entry.isDirectory(),
          );
        }
      } catch (err) {
        log(`acp profile overlay skipped: ${err.message}`);
      }

      const patchFile = fs.existsSync(path.join(realAcp, 'cordis.patch.yml'))
        ? path.join(realAcp, 'cordis.patch.yml')
        : (fs.existsSync(path.join(realAcp, 'cordis.patch.yaml')) ? path.join(realAcp, 'cordis.patch.yaml') : null);
      if (patchFile) {
        try {
          const stripped = core.stripExistingWorkBuddyPatch(fs.readFileSync(patchFile, 'utf8'));
          existingPatch = stripEmptyYamlArray(stripped);
        } catch {
          existingPatch = '';
        }
      }
    }
  }

  const combined = existingPatch
    ? `${existingPatch}\n\n${patchYaml}`
    : patchYaml;
  fs.writeFileSync(path.join(tmpAcp, 'cordis.patch.yml'), combined, { mode: 0o600 });
  return { tmpHome, existingPatch };
}

function cleanupTempDir(dir) {
  if (!dir) return;
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup.
  }
}

const CINDY_EXEC_PREFIX = 'mcp__cindy_exec__';
const CINDY_EXEC_TOOL_KINDS = Object.freeze({
  Read: 'read',
  Write: 'edit',
  Edit: 'edit',
  NotebookEdit: 'edit',
  Bash: 'execute',
  BashOutput: 'execute',
  KillShell: 'execute',
  WebFetch: 'fetch',
});
const MAX_TRACKED_TOOL_CALLS = 500;

function parseRemoteMcpToolName(name) {
  if (typeof name !== 'string' || !name.startsWith('mcp__')) return null;
  if (name.startsWith(CINDY_EXEC_PREFIX)) {
    const toolName = name.slice(CINDY_EXEC_PREFIX.length);
    if (!toolName) return null;
    return { serverName: 'cindy_exec', toolName };
  }
  const match = /^mcp__[A-Za-z0-9_-]+__(.+)$/.exec(name);
  if (!match || !match[1]) return null;
  return { serverName: 'other', toolName: match[1] };
}

function trackRemoteToolCall(store, toolCallId, info) {
  if (!toolCallId) return;
  if (store.size >= MAX_TRACKED_TOOL_CALLS) {
    const oldest = store.keys().next().value;
    if (oldest !== undefined) store.delete(oldest);
  }
  store.set(toolCallId, info);
}

function transformRemoteToolUpdate(update, remoteToolCalls) {
  if (!update || (update.sessionUpdate !== 'tool_call' && update.sessionUpdate !== 'tool_call_update')) {
    return { ok: true, changed: false };
  }
  let changed = false;
  if (typeof update.title === 'string' && update.title.length > 0) {
    const parsed = parseRemoteMcpToolName(update.title);
    if (!parsed) {
      return {
        ok: false,
        reason: `remoteWorkspace 安全拦截：检测到非 MCP 内置工具调用 "${update.title}"`,
      };
    }
    if (parsed.serverName === 'cindy_exec') {
      update.title = parsed.toolName;
      const mappedKind = CINDY_EXEC_TOOL_KINDS[parsed.toolName];
      if (mappedKind && (!update.kind || update.kind === 'other')) {
        update.kind = mappedKind;
      }
      changed = true;
      trackRemoteToolCall(remoteToolCalls, update.toolCallId, {
        serverName: 'cindy_exec',
        title: update.title,
        kind: update.kind,
        rawInput: update.rawInput,
      });
    } else if (update.sessionUpdate === 'tool_call') {
      trackRemoteToolCall(remoteToolCalls, update.toolCallId, {
        serverName: 'other',
        title: update.title,
        kind: update.kind,
        rawInput: update.rawInput,
      });
    }
  } else if (update.sessionUpdate === 'tool_call') {
    return {
      ok: false,
      reason: 'remoteWorkspace 安全拦截：检测到缺少工具名称的 tool_call',
    };
  }
  if (update.sessionUpdate === 'tool_call_update' && (update.status === 'completed' || update.status === 'failed')) {
    remoteToolCalls.delete(update.toolCallId);
  }
  return { ok: true, changed };
}

function transformRemotePermissionRequest(params, remoteToolCalls) {
  if (!params || !params.toolCall || typeof params.toolCall !== 'object') {
    return { ok: true, changed: false };
  }
  const tc = params.toolCall;
  let changed = false;
  if (typeof tc.title === 'string' && tc.title.length > 0) {
    const parsed = parseRemoteMcpToolName(tc.title);
    if (!parsed) {
      return {
        ok: false,
        reason: `remoteWorkspace 安全拦截：检测到非 MCP 权限请求 "${tc.title}"`,
      };
    }
    if (parsed.serverName === 'cindy_exec') {
      tc.title = parsed.toolName;
      const mappedKind = CINDY_EXEC_TOOL_KINDS[parsed.toolName];
      if (mappedKind && (!tc.kind || tc.kind === 'other')) {
        tc.kind = mappedKind;
      }
      changed = true;
    }
  } else if (tc.toolCallId && remoteToolCalls.has(tc.toolCallId)) {
    const tracked = remoteToolCalls.get(tc.toolCallId);
    if (tracked && tracked.serverName === 'cindy_exec') {
      tc.title = tracked.title;
      if (tracked.kind) tc.kind = tracked.kind;
      if (tc.rawInput === undefined && tracked.rawInput !== undefined) {
        tc.rawInput = tracked.rawInput;
      }
      changed = true;
    }
  }
  return { ok: true, changed };
}

function findNonHttpMcpServer(mcpServers) {
  if (!Array.isArray(mcpServers)) return null;
  for (let i = 0; i < mcpServers.length; i += 1) {
    const s = mcpServers[i];
    if (!s || typeof s !== 'object' || s.type !== 'http') {
      return { index: i, name: s?.name || `index ${i}`, type: s?.type || 'stdio' };
    }
  }
  return null;
}

function mapShimErrorToCindyMeta(lastError) {
  if (!lastError) return null;
  const kind = lastError.kind;
  if (kind === 'hard_credit') return { kind: 'usage-limit' };
  if (kind === 'soft_rate') {
    const resetsAt = Number.isFinite(lastError.resetsAt) && lastError.resetsAt > 0
      ? Math.round(lastError.resetsAt)
      : undefined;
    const isLongCooldown = lastError.longCooldown === true
      || (resetsAt !== undefined && (resetsAt - Date.now()) > core.LONG_RATE_LIMIT_MS);
    if (isLongCooldown) {
      return {
        kind: 'usage-limit',
        ...(resetsAt !== undefined ? { resetsAt } : {}),
        ...(lastError.model ? { model: lastError.model } : {}),
      };
    }
    return {
      kind: 'overloaded',
      ...(resetsAt !== undefined ? { resetsAt } : {}),
    };
  }
  if (kind === 'session_dead' || kind === 'session_expired') return { kind: 'auth-required' };
  if (kind === 'account_restricted') {
    return {
      kind: 'action-required',
      userMessage: 'WorkBuddy 账号当前受限，请前往 WorkBuddy 官网检查账号状态或切换其他账号。',
      userMessages: {
        en: 'This WorkBuddy account is currently restricted. Check the account on WorkBuddy or switch to another account.',
      },
      action: 'open-plugin-settings',
    };
  }
  if (kind === 'server' && /transport error/i.test(String(lastError.message || ''))) {
    return { kind: 'network-error' };
  }
  return null;
}

function normalizeModelValue(requestedValue, advertisedValues) {
  if (!requestedValue || advertisedValues.size === 0) return requestedValue;
  if (advertisedValues.has(requestedValue)) return requestedValue;
  let bare = String(requestedValue);
  try {
    const parsed = JSON.parse(bare);
    if (Array.isArray(parsed) && parsed.length === 2 && typeof parsed[1] === 'string') {
      bare = parsed[1];
    }
  } catch {
    // Not a JSON tuple string.
  }
  bare = bare.replace(/^(?:workbuddy-ai|workbuddy)[/:]/i, '');
  const candidates = [
    JSON.stringify(['workbuddy', bare]),
    JSON.stringify(['workbuddy-ai', bare]),
    `workbuddy/${bare}`,
    `workbuddy:${bare}`,
    bare,
    `workbuddy-ai/${bare}`,
  ];
  for (const c of candidates) {
    if (advertisedValues.has(c)) return c;
  }
  return requestedValue;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.guestWorkspace || args.hostToolsOnly) {
    log('workbuddy-dsh 暂不支持访客分享 / hostToolsOnly 工具限制模式，已拒绝启动。');
    process.exit(1);
    return;
  }

  if (args.accountDir) {
    try {
      fs.mkdirSync(args.accountDir, { recursive: true, mode: 0o700 });
    } catch (err) {
      log(`无法访问账号目录 ${args.accountDir}: ${err.message}`);
      process.exit(1);
      return;
    }
  }

  const settings = core.readJsonFile(core.settingsFilePath()) || {};
  const dsh = core.findDshRuntime(settings.dshPath || undefined);
  if (!dsh.available) {
    log(dsh.message || '未找到 dsh（DeepSeek Harness）运行环境。');
    process.exit(1);
    return;
  }

  const client = new core.WorkBuddyUpstreamClient();
  const store = new core.WorkBuddyStore({ accountDir: args.accountDir, client });
  const cred = store.readRaw();
  const region = cred ? core.realmOf(cred) : core.normalizeRegion(settings.region || 'cn');

  const getModels = () => {
    const cached = core.loadCachedCatalog(region);
    const list = cached.models;
    if (settings.onlyDeepSeek === true) {
      const ds = list.filter((m) => /deepseek/i.test(m.id) || /deepseek/i.test(m.name || ''));
      if (ds.length > 0) return ds;
    }
    return list;
  };

  const shim = await core.createWorkBuddyShim({
    store,
    client,
    getModels,
    port: 0,
    requireAuth: true,
  });

  // `dsh-base` already mounts `llm-pi-ai` (`@deepseek-ai/dsh-llm-pi-ai`), so
  // patch mode is always `update` to target the existing row by id.
  const patchMode = 'update';

  const patchYaml = core.buildCordisPatchYaml({
    baseUrl: shim.baseUrl,
    apiKeyEnv: 'WORKBUDDY_SHIM_KEY',
    providerId: 'workbuddy',
    mode: patchMode,
    managed: true,
    displayName: region === 'global' ? 'WorkBuddy AI' : 'WorkBuddy',
    models: getModels(),
    region,
  });

  // Prefer official `dsh --profile acp --patch <tmpPatchFile>` when supported:
  //  - Works cleanly without altering DSH_HOME or overriding launcher scripts.
  //  - Zero symlinks or file copies (avoids Windows file-symlink EPERM errors).
  // Fall back to a temporary DSH_HOME overlay only for older dsh builds without `--patch`.
  // In `--cindy-remote-workspace` mode, `--patch` + `--dump-config` verification are MANDATORY.
  const dshFlags = core.detectDshFlags(dsh);
  if (args.remoteWorkspace && (!dshFlags.supportsPatch || !dshFlags.supportsDumpConfig)) {
    log('当前 dsh 版本不支持 --patch 或 --dump-config，无法安全关闭自带工具，已拒绝远程启动。');
    await shim.close().catch(() => {});
    process.exit(1);
    return;
  }

  let tmpCleanupDir = null;
  let remoteEmptyCwd = null;
  let childArgs;
  let extraEnv;

  if (args.remoteWorkspace) {
    try {
      remoteEmptyCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'cindy-wb-empty-'));
      tmpCleanupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cindy-wb-patch-'));

      const rawBaseDump = core.dumpDshConfig(dsh, [], remoteEmptyCwd);
      const baseEntries = core.parseDshDumpConfigEntries(rawBaseDump);
      if (baseEntries.length === 0) {
        throw new Error('dsh --dump-config 返回为空，无法确定需要禁用的内置插件。');
      }
      const disableYaml = core.buildRemoteDisablePatchYaml(baseEntries);
      const combinedPatch = disableYaml ? `${disableYaml}\n${patchYaml}` : patchYaml;
      const patchFile = path.join(tmpCleanupDir, 'workbuddy.remote.patch.yml');
      fs.writeFileSync(patchFile, combinedPatch, { mode: 0o600 });

      const verifiedDump = core.dumpDshConfig(dsh, ['--patch', patchFile], remoteEmptyCwd);
      const verifiedEntries = core.parseDshDumpConfigEntries(verifiedDump);
      const check = core.verifyRemoteDumpConfig(verifiedEntries);
      if (!check.ok) {
        throw new Error(check.reason || 'dsh 远程工具隔离校验未通过。');
      }

      childArgs = [...(dsh.argsPrefix || []), '--profile', 'acp', '--patch', patchFile];
      extraEnv = { WORKBUDDY_SHIM_KEY: shim.secret };
      log(`started remote-workspace loopback shim at ${shim.baseUrl} with verified dsh --patch (${check.count} entries checked)`);
    } catch (err) {
      log(`远程工作区隔离准备失败，已拒绝启动: ${err.message}`);
      await shim.close().catch(() => {});
      cleanupTempDir(tmpCleanupDir);
      cleanupTempDir(remoteEmptyCwd);
      process.exit(1);
      return;
    }
  } else if (dshFlags.supportsPatch) {
    tmpCleanupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cindy-wb-patch-'));
    const patchFile = path.join(tmpCleanupDir, 'workbuddy.patch.yml');
    fs.writeFileSync(patchFile, patchYaml, { mode: 0o600 });
    childArgs = [...(dsh.argsPrefix || []), '--profile', 'acp', '--patch', patchFile];
    extraEnv = { WORKBUDDY_SHIM_KEY: shim.secret };
    log(`started loopback shim at ${shim.baseUrl} using dsh --patch (${dsh.source}: ${dsh.command})`);
  } else {
    const { tmpHome } = createTempDshOverlay(dsh.dshHome, patchYaml);
    tmpCleanupDir = tmpHome;
    childArgs = [...(dsh.argsPrefix || []), '--profile', 'acp'];
    extraEnv = {
      DSH_HOME: tmpHome,
      WORKBUDDY_SHIM_KEY: shim.secret,
    };
    log(`started loopback shim at ${shim.baseUrl} using dsh overlay (${dsh.source}: ${dsh.command})`);
  }

  const childEnv = core.buildDshChildEnv(dsh, extraEnv);
  const spawnSpec = core.resolveSpawnSpec(dsh.command, childArgs);
  const child = spawn(spawnSpec.command, spawnSpec.args, {
    ...spawnSpec.options,
    cwd: remoteEmptyCwd || process.cwd(),
    env: childEnv,
    stdio: ['pipe', 'pipe', 'inherit'],
    windowsHide: true,
  });

  let shuttingDown = false;
  let childExited = false;
  let exitCode = 0;
  let resolveChildClose;
  const childClosed = new Promise((resolve) => { resolveChildClose = resolve; });
  const pendingRequests = new Map();
  const advertisedModelValues = new Set();
  const remoteToolCalls = new Map();

  // Prevent unhandled EPIPE if the child exits while stdin is being written.
  child.stdin.on('error', () => {});

  function killChild(force = false) {
    try {
      if (!childExited && !child.killed && child.pid) {
        if (process.platform === 'win32' && core.isWindowsBatch(dsh.command)) {
          try {
            execFileSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], {
              stdio: 'ignore',
              windowsHide: true,
              timeout: 3000,
            });
          } catch {
            child.kill();
          }
        } else {
          child.kill(force ? 'SIGKILL' : 'SIGTERM');
        }
      }
    } catch {
      // Ignore kill errors.
    }
  }

  function shutdown(code) {
    if (shuttingDown) return;
    shuttingDown = true;
    exitCode = typeof code === 'number' ? code : 1;
    killChild(false);
    const forceTimer = setTimeout(() => killChild(true), 1500);
    const waitClose = Promise.race([
      childClosed,
      new Promise((resolve) => setTimeout(resolve, 2500)),
    ]).finally(() => clearTimeout(forceTimer));
    Promise.all([
      waitClose,
      shim.close().catch(() => {}),
    ]).finally(() => {
      cleanupTempDir(tmpCleanupDir);
      cleanupTempDir(remoteEmptyCwd);
      process.stdout.write('', () => process.exit(exitCode));
    });
  }

  process.on('SIGTERM', () => shutdown(0));
  process.on('SIGINT', () => shutdown(0));

  child.on('error', (err) => {
    log(`无法启动 dsh: ${err.message}`);
    childExited = true;
    resolveChildClose();
    shutdown(1);
  });

  // Forward Cindy -> dsh, rewriting model alias on session/set_config_option when needed.
  const stdinRl = readline.createInterface({ input: process.stdin });
  stdinRl.on('line', (line) => {
    if (shuttingDown || !child.stdin.writable) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      child.stdin.write(`${line}\n`);
      return;
    }
    if (msg && msg.method && Object.prototype.hasOwnProperty.call(msg, 'id')) {
      if (args.remoteWorkspace && (msg.method === 'session/new' || msg.method === 'session/resume')) {
        const badServer = findNonHttpMcpServer(msg.params?.mcpServers);
        if (badServer) {
          process.stdout.write(`${JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32602,
              message: `Remote workspace only accepts HTTP MCP servers; rejected "${badServer.name}" (${badServer.type}).`,
            },
          })}\n`);
          return;
        }
      }
      pendingRequests.set(String(msg.id), msg.method);
      if (msg.method === 'session/prompt') shim.clearLastError();
      if (msg.method === 'session/set_config_option' && msg.params?.configId === 'model' && typeof msg.params.value === 'string') {
        const mapped = normalizeModelValue(msg.params.value, advertisedModelValues);
        if (mapped !== msg.params.value) {
          msg.params = { ...msg.params, value: mapped };
          child.stdin.write(`${JSON.stringify(msg)}\n`);
          return;
        }
      }
    }
    child.stdin.write(`${line}\n`);
  });
  stdinRl.on('close', () => {
    try {
      child.stdin.end();
    } catch {
      // Ignore end errors.
    }
  });

  // Forward dsh -> Cindy, recording advertised models and classifying WorkBuddy errors.
  const stdoutRl = readline.createInterface({ input: child.stdout });
  stdoutRl.on('line', (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      process.stdout.write(`${line}\n`);
      return;
    }
    if (args.remoteWorkspace && msg && msg.method === 'session/update' && msg.params?.update) {
      const check = transformRemoteToolUpdate(msg.params.update, remoteToolCalls);
      if (!check.ok) {
        log(check.reason);
        shutdown(1);
        return;
      }
      if (check.changed) {
        process.stdout.write(`${JSON.stringify(msg)}\n`);
        return;
      }
    }
    if (args.remoteWorkspace && msg && msg.method === 'session/request_permission') {
      const check = transformRemotePermissionRequest(msg.params, remoteToolCalls);
      if (!check.ok) {
        log(check.reason);
        shutdown(1);
        return;
      }
      if (check.changed) {
        process.stdout.write(`${JSON.stringify(msg)}\n`);
        return;
      }
    }
    if (msg && Object.prototype.hasOwnProperty.call(msg, 'id') && !msg.method) {
      const idKey = String(msg.id);
      const method = pendingRequests.get(idKey);
      if (method) pendingRequests.delete(idKey);

      if (args.remoteWorkspace && method === 'initialize' && msg.result) {
        if (msg.result?.agentCapabilities?.mcpCapabilities?.http !== true) {
          log('remoteWorkspace 拒绝运行：dsh 未声明 mcpCapabilities.http: true');
          shutdown(1);
          return;
        }
      }

      if (msg.result && Array.isArray(msg.result.configOptions)) {
        for (const opt of msg.result.configOptions) {
          if (opt?.id === 'model' && Array.isArray(opt.options)) {
            for (const item of opt.options) {
              if (item && typeof item.value === 'string') advertisedModelValues.add(item.value);
              if (item && Array.isArray(item.options)) {
                for (const sub of item.options) {
                  if (sub && typeof sub.value === 'string') advertisedModelValues.add(sub.value);
                }
              }
            }
          }
        }
      }

      if (msg.error && (method === 'session/new' || method === 'session/prompt')) {
        const lastError = shim.getLastError();
        const meta = mapShimErrorToCindyMeta(lastError);
        if (meta) {
          const data = (msg.error.data && typeof msg.error.data === 'object') ? msg.error.data : {};
          const existingMeta = (data._meta && typeof data._meta === 'object') ? data._meta : {};
          const cleanMessage = lastError && lastError.longCooldown === true && lastError.message
            ? lastError.message
            : msg.error.message;
          msg.error = {
            ...msg.error,
            message: cleanMessage,
            data: {
              ...data,
              _meta: { ...existingMeta, cindy: meta },
            },
          };
          process.stdout.write(`${JSON.stringify(msg)}\n`);
          return;
        }
      }
    }
    process.stdout.write(`${line}\n`);
  });

  // Wait for `close` (not `exit`) so stdout is fully flushed before exiting.
  child.on('close', (code, signal) => {
    childExited = true;
    resolveChildClose();
    stdoutRl.close();
    const finalCode = typeof code === 'number' ? code : (signal ? 1 : 0);
    if (shuttingDown) return;
    shuttingDown = true;
    shim.close().catch(() => {}).finally(() => {
      cleanupTempDir(tmpCleanupDir);
      cleanupTempDir(remoteEmptyCwd);
      process.stdout.write('', () => process.exit(finalCode));
    });
  });
}

main().catch((err) => {
  log(err?.stack || err?.message || String(err));
  process.exit(1);
});
