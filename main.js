'use strict';

/**
 * Cindy background sandbox entry (`main.js`) for WorkBuddy.
 *
 * Responsibilities:
 *  - Sync non-secret preferences from /kv into the Node worker.
 *  - Publish WorkBuddy harness status/models/accounts/usage to PUT /harnesses.
 *  - Handle Agent tool calls via cindy.node.request.
 *  - Bridge non-secret actions between settings.html and the Node worker via BroadcastChannel.
 */

const CHANNEL_NAME = 'workbuddy-dsh';
const bc = typeof BroadcastChannel === 'function' ? new BroadcastChannel(CHANNEL_NAME) : null;

async function readKv() {
  try {
    const res = await fetch('/kv');
    if (!res.ok) return {};
    const data = await res.json();
    return data && typeof data === 'object' && !Array.isArray(data) ? data : {};
  } catch {
    return {};
  }
}

async function publishHarnesses(options = {}) {
  try {
    const kv = await readKv();
    const res = await cindy.node.request({
      method: 'wb/harnessState',
      params: {
        ...(kv.region ? { region: kv.region } : {}),
        ...(typeof kv.dshPath === 'string' ? { dshPath: kv.dshPath } : {}),
        ...(typeof kv.onlyDeepSeek === 'boolean' ? { onlyDeepSeek: kv.onlyDeepSeek } : {}),
        refresh: options.refresh === true,
        force: options.force === true,
      },
      timeoutMs: 30000,
    });
    if (!res.ok || !res.result || !Array.isArray(res.result.harnesses)) return;
    await fetch('/harnesses', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ harnesses: res.result.harnesses }),
    });
  } catch {
    // Host older than PUT /harnesses or transient worker error; ignore quietly.
  }
}

async function syncSettingsToWorker() {
  const kv = await readKv();
  const res = await cindy.node.request({
    method: 'wb/saveSettings',
    params: {
      ...(kv.region ? { region: kv.region } : {}),
      ...(typeof kv.dshPath === 'string' ? { dshPath: kv.dshPath } : {}),
      ...(typeof kv.onlyDeepSeek === 'boolean' ? { onlyDeepSeek: kv.onlyDeepSeek } : {}),
    },
    timeoutMs: 30000,
  });
  if (res.ok && res.result && Array.isArray(res.result.harnesses)) {
    try {
      await fetch('/harnesses', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ harnesses: res.result.harnesses }),
      });
    } catch {
      // Ignore on unsupported host.
    }
  }
  return res;
}

const TOOL_METHOD_MAP = {
  workbuddy_status: (args) => ({
    method: 'wb/status',
    params: {
      ...(args.region ? { region: args.region } : {}),
      force: args.refresh_dsh === true,
    },
  }),
  workbuddy_quota: (args) => ({
    method: 'wb/quota',
    params: { force: args.force === true, active: true },
  }),
  workbuddy_checkin: () => ({
    method: 'wb/checkin',
    params: {},
  }),
  workbuddy_models: (args) => ({
    method: 'wb/models',
    params: {
      ...(args.region ? { region: args.region } : {}),
      ...(args.filter ? { filter: String(args.filter) } : {}),
      refresh: args.refresh === true,
    },
  }),
  workbuddy_dsh_config: (args) => ({
    method: 'wb/dshPatch',
    params: {
      ...(args.region ? { region: args.region } : {}),
      onlyDeepSeek: args.only_deepseek !== false,
      mode: args.mode === 'insert' ? 'insert' : 'update',
    },
  }),
};

cindy.onHostMessage(async function (msg) {
  if (!msg) return;

  if (msg.type === 'harnesses-refresh-requested') {
    await publishHarnesses({ refresh: true, force: true });
    return;
  }

  if (msg.type === 'event' && msg.name === 'node-notification') {
    if (bc && (msg.method === 'wb/login-progress' || msg.method === 'wb/login-done')) {
      bc.postMessage({ type: msg.method, data: msg.params || {} });
    }
    if (msg.method === 'wb/login-done' && msg.params && msg.params.ok) {
      await publishHarnesses({ refresh: true });
    }
    return;
  }

  if (msg.type !== 'tool-call') return;
  const builder = TOOL_METHOD_MAP[msg.tool];
  if (!builder) return;

  const spec = builder(msg.args || {});
  const response = await cindy.node.request({
    method: spec.method,
    params: spec.params,
    callId: msg.callId,
    cancelWithCall: true,
    timeoutMs: 35000,
  });

  if (!response.ok) {
    await cindy.send({
      type: 'tool-result',
      callId: msg.callId,
      ok: false,
      errorCode: 'NODE_REQUEST_FAILED',
      message: response.message || 'WorkBuddy worker request failed',
    });
    return;
  }

  await cindy.send({
    type: 'tool-result',
    callId: msg.callId,
    ok: true,
    result: response.result,
  });
});

if (bc) {
  bc.onmessage = async (event) => {
    const payload = event && event.data;
    if (!payload || !payload.type || payload.reply === true) return;
    const reply = (ok, data, error) => {
      bc.postMessage({
        reply: true,
        requestId: payload.requestId,
        type: payload.type,
        ok,
        ...(ok ? { data } : { error: String(error || 'Request failed') }),
      });
    };

    try {
      if (payload.type === 'settings-changed') {
        const res = await syncSettingsToWorker();
        reply(res.ok, res.result, res.message);
        return;
      }
      if (payload.type === 'publish-harnesses') {
        await publishHarnesses({ refresh: true, force: true });
        reply(true, { ok: true });
        return;
      }
      const allowed = {
        'get-status': 'wb/status',
        'refresh-quota': 'wb/quota',
        'checkin': 'wb/checkin',
        'get-models': 'wb/models',
        'get-patch': 'wb/dshPatch',
        'import-desktop': 'wb/importDesktop',
        'sign-out': 'wb/signOut',
        'start-login': 'wb/startLogin',
        'cancel-login': 'wb/cancelLogin',
      };
      const method = allowed[payload.type];
      if (!method) return;
      const res = await cindy.node.request({
        method,
        params: payload.params || {},
        timeoutMs: 35000,
      });
      if (!res.ok) {
        reply(false, null, res.message);
        return;
      }
      if (payload.type === 'import-desktop' || payload.type === 'sign-out') {
        await publishHarnesses({ refresh: payload.type === 'import-desktop' });
      }
      reply(true, res.result);
    } catch (err) {
      reply(false, null, err && err.message ? err.message : String(err));
    }
  };
}

// Initial publish when main.js boots.
void syncSettingsToWorker();
