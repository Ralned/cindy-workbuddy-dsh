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
 *  - Refuses `--cindy-remote-workspace`, `--cindy-guest-workspace`, and
 *    `--cindy-host-tools-only` until built-in tool stripping is guaranteed.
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

function mapShimErrorToCindyMeta(lastError) {
  if (!lastError) return null;
  const kind = lastError.kind;
  if (kind === 'hard_credit') return { kind: 'usage-limit' };
  if (kind === 'soft_rate') return { kind: 'overloaded' };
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
  if (args.remoteWorkspace || args.guestWorkspace || args.hostToolsOnly) {
    log('workbuddy-dsh 暂不支持远程工作区 / 访客分享 / hostToolsOnly 工具限制模式，已拒绝启动。');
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
  const supportsPatchFlag = core.detectDshSupportsPatchFlag(dsh);
  let tmpCleanupDir = null;
  let childArgs;
  let extraEnv;

  if (supportsPatchFlag) {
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
    cwd: process.cwd(),
    env: childEnv,
    stdio: ['pipe', 'pipe', 'inherit'],
    windowsHide: true,
  });

  let shuttingDown = false;
  let exitCode = 0;
  const pendingRequests = new Map();
  const advertisedModelValues = new Set();

  function shutdown(code) {
    if (shuttingDown) return;
    shuttingDown = true;
    exitCode = typeof code === 'number' ? code : 1;
    try {
      if (!child.killed && child.pid) {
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
          child.kill('SIGTERM');
        }
      }
    } catch {
      // Ignore kill errors.
    }
    shim.close().catch(() => {}).finally(() => {
      cleanupTempDir(tmpCleanupDir);
      process.stdout.write('', () => process.exit(exitCode));
    });
  }

  process.on('SIGTERM', () => shutdown(0));
  process.on('SIGINT', () => shutdown(0));

  child.on('error', (err) => {
    log(`无法启动 dsh: ${err.message}`);
    shutdown(1);
  });

  // Forward Cindy -> dsh, rewriting model alias on session/set_config_option when needed.
  const stdinRl = readline.createInterface({ input: process.stdin });
  stdinRl.on('line', (line) => {
    if (!child.stdin.writable) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      child.stdin.write(`${line}\n`);
      return;
    }
    if (msg && msg.method && Object.prototype.hasOwnProperty.call(msg, 'id')) {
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
    if (msg && Object.prototype.hasOwnProperty.call(msg, 'id')) {
      const idKey = String(msg.id);
      const method = pendingRequests.get(idKey);
      if (method) pendingRequests.delete(idKey);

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
        const meta = mapShimErrorToCindyMeta(shim.getLastError());
        if (meta) {
          const data = (msg.error.data && typeof msg.error.data === 'object') ? msg.error.data : {};
          const existingMeta = (data._meta && typeof data._meta === 'object') ? data._meta : {};
          msg.error = {
            ...msg.error,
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
    stdoutRl.close();
    const finalCode = typeof code === 'number' ? code : (signal ? 1 : 0);
    if (shuttingDown) return;
    shuttingDown = true;
    shim.close().catch(() => {}).finally(() => {
      cleanupTempDir(tmpCleanupDir);
      process.stdout.write('', () => process.exit(finalCode));
    });
  });
}

main().catch((err) => {
  log(err?.stack || err?.message || String(err));
  process.exit(1);
});
