'use strict';

(function () {
  const CHANNEL_NAME = 'workbuddy-dsh';
  const bc = typeof BroadcastChannel === 'function' ? new BroadcastChannel(CHANNEL_NAME) : null;
  const pending = new Map();
  let reqSeq = 1;
  let activeAccountDir = undefined;
  let activeManaged = false;

  const $ = (id) => document.getElementById(id);

  function fmtNum(n) {
    if (!Number.isFinite(n)) return '0';
    return Math.abs(n - Math.round(n)) < 0.005 ? String(Math.round(n)) : n.toFixed(2);
  }

  function callWorker(type, params = {}, timeoutMs = 35000) {
    if (!bc) return Promise.reject(new Error('BroadcastChannel unavailable'));
    const requestId = `wb-${Date.now()}-${reqSeq++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(requestId);
        reject(new Error('请求超时，请稍后重试'));
      }, timeoutMs);
      pending.set(requestId, { resolve, reject, timer });
      bc.postMessage({ type, requestId, params });
    });
  }

  function setStatus(id, text, isError = false) {
    const el = $(id);
    if (!el) return;
    el.hidden = !text;
    el.textContent = text || '';
    el.style.color = isError ? '#dc2626' : '';
  }

  function setBadge(id, text, ok) {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.classList.toggle('ok', Boolean(ok));
    el.classList.toggle('warn', !ok);
  }

  function renderStatus(status) {
    if (!status) return;
    const signedIn = Boolean(status.signedIn);
    const acc = status.account || {};
    activeAccountDir = status.accountDir || undefined;
    activeManaged = Boolean(status.managed);

    const accounts = Array.isArray(status.accounts) ? status.accounts : [];
    const wrap = $('accountSelectWrap');
    const sel = $('accountSelect');
    if (accounts.length > 1) {
      wrap.hidden = false;
      sel.innerHTML = '';
      for (const item of accounts) {
        const opt = document.createElement('option');
        opt.value = item.accountDir || '';
        const name = item.account?.identity?.name || item.account?.plan || 'WorkBuddy';
        const credits = item.lastQuota?.credits?.total;
        opt.textContent = Number.isFinite(credits) ? `${name} (${fmtNum(credits)})` : name;
        if ((item.accountDir || '') === (status.accountDir || '')) opt.selected = true;
        sel.appendChild(opt);
      }
    } else {
      wrap.hidden = true;
    }

    if (signedIn) {
      setBadge('accountBadge', activeManaged ? '已连接' : '已登录', true);
      const name = acc.identity?.name || 'WorkBuddy';
      const plan = acc.plan || '';
      $('accountDetail').textContent = plan ? `${name} · ${plan}` : name;
      $('signOutBtn').hidden = activeManaged;
      $('quickLoginRow').hidden = true;
      $('refreshQuotaBtn').disabled = false;
      $('checkInBtn').disabled = false;
    } else {
      setBadge('accountBadge', '未登录', false);
      $('accountDetail').textContent = '未检测到登录账号';
      $('signOutBtn').hidden = true;
      $('quickLoginRow').hidden = false;
      $('refreshQuotaBtn').disabled = true;
      $('checkInBtn').disabled = true;
    }

    const dsh = status.dsh || {};
    if (dsh.available) {
      setBadge('dshBadge', dsh.version ? `dsh ${dsh.version}` : 'dsh 就绪', true);
      $('dshDetail').textContent = `来源：${dsh.source} · ${dsh.command}`;
    } else {
      setBadge('dshBadge', 'dsh 未检测到', false);
      $('dshDetail').textContent = dsh.message || '未检测到本机 dsh 运行环境。';
    }

    if (status.lastQuota && status.lastQuota.credits) {
      renderQuota({
        signedIn,
        credits: status.lastQuota.credits,
        checkIn: status.lastQuota.checkIn,
        updatedAt: status.lastQuota.updatedAt,
        cached: true,
      });
    } else if (!signedIn) {
      renderQuota({ signedIn: false });
    }
  }

  function renderQuota(q) {
    const pkgList = $('pkgList');
    pkgList.innerHTML = '';
    if (!q || !q.signedIn) {
      $('creditsVal').textContent = '';
      pkgList.hidden = true;
      $('checkInBtn').textContent = '签到';
      setStatus('quotaDetail', '');
      return;
    }
    const credits = q.credits || {};
    if (typeof credits.total === 'number') {
      $('creditsVal').textContent = credits.totalSize
        ? `${fmtNum(credits.total)} / ${fmtNum(credits.totalSize)}`
        : fmtNum(credits.total);
    } else {
      $('creditsVal').textContent = '--';
    }

    if (q.checkIn) {
      if (q.checkIn.claimed) {
        $('checkInBtn').textContent = `已签(${q.checkIn.streakDays}天)`;
        $('checkInBtn').disabled = true;
      } else if (q.checkIn.active) {
        $('checkInBtn').textContent = `签到 +${q.checkIn.dailyCredit}`;
        $('checkInBtn').disabled = false;
      } else {
        $('checkInBtn').textContent = '无签到';
        $('checkInBtn').disabled = true;
      }
    } else {
      $('checkInBtn').textContent = '签到';
      $('checkInBtn').disabled = false;
    }

    const pkgs = Array.isArray(credits.accounts) ? credits.accounts : [];
    const total = Number.isFinite(credits.total) ? Math.max(0, credits.total) : 0;
    const totalSize = Number.isFinite(credits.totalSize) && credits.totalSize > 0 ? credits.totalSize : 0;
    if (totalSize > 0) {
      pkgList.hidden = false;
      const pct = Math.max(0, Math.min(100, Math.round((total / totalSize) * 1000) / 10));
      const row = document.createElement('div');
      row.className = 'pkg-row';
      const name = document.createElement('span');
      name.className = 'muted';
      name.textContent = '总积分';
      const bar = document.createElement('div');
      bar.className = 'pkg-bar';
      const fill = document.createElement('div');
      fill.className = 'pkg-fill' + (pct <= 0 ? ' empty' : (pct < 20 ? ' low' : ''));
      fill.style.width = `${pct}%`;
      bar.appendChild(fill);
      const val = document.createElement('span');
      val.style.fontVariantNumeric = 'tabular-nums';
      val.textContent = `${pct}%`;
      row.appendChild(name);
      row.appendChild(bar);
      row.appendChild(val);
      pkgList.appendChild(row);
    } else if (pkgs.length === 0) {
      pkgList.hidden = true;
    } else {
      pkgList.hidden = true;
    }

    const parts = [];
    if (q.updatedAt) parts.push(`更新于 ${new Date(q.updatedAt).toLocaleTimeString()}${q.stale ? '（缓存）' : ''}`);
    if (q.error) parts.push(q.error);
    setStatus('quotaDetail', parts.join(' · '), Boolean(q.error));
  }

  function renderModels(data) {
    const list = $('modelsList');
    list.innerHTML = '';
    const items = Array.isArray(data?.models) && data.models.length > 0
      ? data.models.map((m, idx) => ({
          id: m.id,
          name: m.name || m.id,
          description: data?.cindyModels?.[idx]?.description || '',
        }))
      : (Array.isArray(data?.cindyModels) ? data.cindyModels : []);
    $('modelsSummary').textContent = `模型列表 (${items.length}) 与 cordis.patch.yml`;
    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted';
      empty.textContent = '暂无模型数据';
      list.appendChild(empty);
      return;
    }
    for (const m of items) {
      const row = document.createElement('div');
      row.className = 'model-item';
      const left = document.createElement('span');
      left.textContent = `${m.name} (${m.id})`;
      const right = document.createElement('span');
      right.className = 'muted';
      right.textContent = m.description || '';
      row.appendChild(left);
      row.appendChild(right);
      list.appendChild(row);
    }
  }

  async function loadKv() {
    try {
      const res = await fetch('/kv');
      const kv = res.ok ? await res.json() : {};
      $('regionSelect').value = kv.region === 'global' ? 'global' : 'cn';
      $('dshPathInput').value = typeof kv.dshPath === 'string' ? kv.dshPath : '';
      $('onlyDeepSeekInput').checked = kv.onlyDeepSeek === true;
    } catch {
      // Ignore read errors.
    }
  }

  async function probeOpenSettings() {
    try {
      const res = await fetch('/harnesses/open-settings');
      if (res.status === 405) $('openProviderBtn').hidden = false;
      else $('providerHint').hidden = false;
    } catch {
      $('providerHint').hidden = false;
    }
  }

  async function wakeBackground() {
    try {
      await fetch('/wake', { method: 'POST' });
    } catch {
      // Older hosts may not expose /wake; ignore quietly.
    }
  }

  async function refreshAll(refreshModels = false) {
    let status = null;
    try {
      // Wake the on-demand background sandbox (`main.js`) if it is currently sleeping
      // (for example right after an app restart or plugin update).
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          status = await callWorker('get-status', {
            force: false,
            ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
          }, attempt === 0 ? 4000 : 12000);
          break;
        } catch (err) {
          if (attempt === 0) {
            await wakeBackground();
            await new Promise((r) => setTimeout(r, 400));
            continue;
          }
          if (attempt === 1) {
            await new Promise((r) => setTimeout(r, 800));
            continue;
          }
          throw err;
        }
      }
      renderStatus(status);
      if (status.signedIn && !status.lastQuota) {
        callWorker('refresh-quota', {
          force: false,
          ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
        }).then(renderQuota).catch(() => {});
      }
      const models = await callWorker('get-models', {
        refresh: refreshModels,
        ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
      });
      renderModels(models);
    } catch (err) {
      setBadge('accountBadge', '未连接', false);
      $('accountDetail').textContent = '插件后台未响应';
      setStatus('quotaDetail', `${err.message}（可关闭重开此页面重试）`, true);
    }
  }

  if (bc) {
    bc.onmessage = (event) => {
      const msg = event && event.data;
      if (!msg) return;
      if (msg.reply === true && msg.requestId && pending.has(msg.requestId)) {
        const entry = pending.get(msg.requestId);
        pending.delete(msg.requestId);
        clearTimeout(entry.timer);
        if (msg.ok) entry.resolve(msg.data);
        else entry.reject(new Error(msg.error || '操作失败'));
        return;
      }
      if (msg.type === 'wb/login-progress') {
        const d = msg.data || {};
        $('cancelLoginBtn').hidden = false;
        setStatus('loginStatus', d.phase === 'opened'
          ? (d.opened ? '已在浏览器打开登录页…' : `请打开：${d.authUrl || ''}`)
          : `等待授权…（剩余约 ${d.remainingSec || 0} 秒）`);
      } else if (msg.type === 'wb/login-done') {
        $('cancelLoginBtn').hidden = true;
        const d = msg.data || {};
        if (d.ok) {
          setStatus('loginStatus', '登录成功');
          refreshAll(true);
        } else {
          setStatus('loginStatus', d.message || '登录未完成', true);
        }
      }
    };
  }

  $('accountSelect').addEventListener('change', () => {
    activeAccountDir = $('accountSelect').value || undefined;
    refreshAll(false);
  });

  $('openProviderBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/harnesses/open-settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: 'workbuddy' }),
      });
      if (!res.ok) $('providerHint').hidden = false;
    } catch {
      $('providerHint').hidden = false;
    }
  });

  $('loginCnBtn').addEventListener('click', async () => {
    try {
      $('cancelLoginBtn').hidden = false;
      setStatus('loginStatus', '正在启动国内版登录…');
      await callWorker('start-login', { region: 'cn' });
    } catch (err) {
      $('cancelLoginBtn').hidden = true;
      setStatus('loginStatus', err.message, true);
    }
  });

  $('loginGlobalBtn').addEventListener('click', async () => {
    try {
      $('cancelLoginBtn').hidden = false;
      setStatus('loginStatus', '正在启动国际版登录…');
      await callWorker('start-login', { region: 'global' });
    } catch (err) {
      $('cancelLoginBtn').hidden = true;
      setStatus('loginStatus', err.message, true);
    }
  });

  $('cancelLoginBtn').addEventListener('click', async () => {
    await callWorker('cancel-login', {}).catch(() => {});
    $('cancelLoginBtn').hidden = true;
    setStatus('loginStatus', '已取消');
  });

  $('importDesktopBtn').addEventListener('click', async () => {
    try {
      const res = await callWorker('import-desktop', { region: $('regionSelect').value });
      if (res.ok) {
        setStatus('loginStatus', '已导入桌面登录');
        refreshAll(true);
      } else {
        setStatus('loginStatus', res.message || '未找到桌面凭据', true);
      }
    } catch (err) {
      setStatus('loginStatus', err.message, true);
    }
  });

  $('signOutBtn').addEventListener('click', async () => {
    try {
      await callWorker('sign-out', {});
      setStatus('loginStatus', '已退出');
      activeAccountDir = undefined;
      refreshAll(false);
    } catch (err) {
      setStatus('loginStatus', err.message, true);
    }
  });

  $('refreshQuotaBtn').addEventListener('click', async () => {
    $('refreshQuotaBtn').disabled = true;
    setStatus('quotaDetail', '刷新中…');
    try {
      const q = await callWorker('refresh-quota', {
        force: true,
        ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
      });
      renderQuota(q);
    } catch (err) {
      setStatus('quotaDetail', err.message, true);
    } finally {
      $('refreshQuotaBtn').disabled = false;
    }
  });

  $('checkInBtn').addEventListener('click', async () => {
    $('checkInBtn').disabled = true;
    try {
      const res = await callWorker('checkin', {
        ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
      });
      if (!res.ok) {
        setStatus('quotaDetail', res.message || '签到失败', true);
        return;
      }
      const r = res.result || {};
      const msg = r.status === 'claimed'
        ? `签到成功 +${r.amount} 积分`
        : (r.status === 'already-claimed' ? '今日已签到' : (r.message || '暂无活动'));
      const q = await callWorker('refresh-quota', {
        force: true,
        ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
      });
      renderQuota(q);
      setStatus('quotaDetail', msg);
    } catch (err) {
      setStatus('quotaDetail', err.message, true);
    }
  });

  $('saveSettingsBtn').addEventListener('click', async () => {
    const payload = {
      region: $('regionSelect').value,
      dshPath: $('dshPathInput').value.trim(),
      onlyDeepSeek: $('onlyDeepSeekInput').checked,
    };
    setStatus('settingsStatus', '保存中…');
    try {
      const res = await fetch('/kv', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await callWorker('settings-changed', payload);
      setStatus('settingsStatus', '已保存');
      refreshAll(false);
    } catch (err) {
      setStatus('settingsStatus', err.message, true);
    }
  });

  $('refreshModelsBtn').addEventListener('click', async () => {
    try {
      const data = await callWorker('get-models', {
        refresh: true,
        ...(activeAccountDir ? { accountDir: activeAccountDir } : {}),
      });
      renderModels(data);
      await callWorker('publish-harnesses', {});
    } catch (err) {
      setStatus('settingsStatus', err.message, true);
    }
  });

  $('copyPatchBtn').addEventListener('click', async () => {
    try {
      const data = await callWorker('get-patch', { onlyDeepSeek: true, mode: 'update' });
      const pre = $('patchPreview');
      pre.textContent = data.yaml || '';
      pre.hidden = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(data.yaml || '').catch(() => {});
      }
      setStatus('settingsStatus', '已生成并尝试复制配置');
    } catch (err) {
      setStatus('settingsStatus', err.message, true);
    }
  });

  probeOpenSettings();
  wakeBackground().finally(() => {
    loadKv().then(() => refreshAll(false));
  });
})();
