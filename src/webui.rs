use axum::response::{Html, IntoResponse};

pub async fn admin_ui_page() -> impl IntoResponse {
    Html(ADMIN_HTML)
}

const ADMIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>headscale-rs 管理コンソール</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --line: #cbd5e1;
    --text: #0f172a;
    --muted: #475569;
    --accent: #1d4ed8;
    --accent-soft: #eff6ff;
    --ok: #0f766e;
    --warn: #b45309;
    --danger: #b91c1c;
    --font-sans: "Segoe UI", "BIZ UDPGothic", "Meiryo", "Yu Gothic UI", sans-serif;
    --font-mono: "Cascadia Mono", "Consolas", "BIZ UDGothic", ui-monospace, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 8px 10px 24px;
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.5;
    background: var(--bg);
    color: var(--text);
  }
  main { width: 99%; max-width: 1320px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 10px;
  }
  header h1 { margin: 0; font-size: 18px; }
  .sub { color: var(--muted); font-size: 12px; }
  .auth-box { display: flex; gap: 6px; align-items: center; }
  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 10px;
  }
  .tab {
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--text);
    padding: 6px 12px;
    border-radius: 6px;
    cursor: pointer;
    font-weight: 600;
  }
  .tab.active {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }
  .panel { display: none; background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
  .panel.active { display: block; }
  .row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 10px; }
  input, select, button {
    font-family: inherit;
    font-size: 13px;
    padding: 5px 8px;
    border: 1px solid var(--line);
    border-radius: 5px;
  }
  input[type="text"], input[type="number"], input[type="password"] { min-width: 140px; }
  button { background: var(--surface); cursor: pointer; }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.ok { background: var(--ok); color: #fff; border-color: var(--ok); }
  button.danger { background: var(--danger); color: #fff; border-color: var(--danger); }
  button.sm { padding: 3px 7px; font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 700; white-space: nowrap; }
  code, pre { font-family: var(--font-mono); font-size: 12px; }
  pre {
    background: #f1f5f9;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 10px;
    overflow: auto;
    max-height: 360px;
    margin: 6px 0 0;
  }
  .badge {
    display: inline-block;
    padding: 1px 6px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .badge.ok { background: #ccfbf1; color: #0f766e; }
  .badge.off { background: #e2e8f0; color: #475569; }
  .badge.warn { background: #fef3c7; color: #92400e; }
  .toast {
    position: fixed;
    right: 16px;
    bottom: 16px;
    padding: 8px 14px;
    border-radius: 6px;
    color: #fff;
    background: #0f172a;
    font-size: 13px;
    display: none;
    max-width: 480px;
    word-break: break-all;
  }
  .toast.err { background: var(--danger); }
  .toast.ok { background: var(--ok); }
  .secret-box {
    background: #fffbeb;
    border: 1px solid #f59e0b;
    border-radius: 6px;
    padding: 8px 10px;
    margin-bottom: 10px;
    display: none;
    word-break: break-all;
  }
  .actions { display: flex; flex-wrap: wrap; gap: 4px; }
</style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>headscale-rs 管理コンソール</h1>
      <div class="sub" id="health-line">接続状態を読み込み中...</div>
    </div>
    <div class="auth-box">
      <input type="password" id="api-key-input" placeholder="Bearer API Key（任意）">
      <button onclick="saveApiKey()">保存</button>
      <button class="primary" onclick="refreshAll()">再読込</button>
    </div>
  </header>

  <div class="tabs">
    <button class="tab active" data-tab="nodes">Nodes</button>
    <button class="tab" data-tab="users">Users</button>
    <button class="tab" data-tab="routes">Routes / Exit Node</button>
    <button class="tab" data-tab="preauthkeys">PreAuthKeys</button>
    <button class="tab" data-tab="apikeys">API Keys</button>
    <button class="tab" data-tab="system">DERP / ACL Policy</button>
  </div>

  <div id="secret-banner" class="secret-box"></div>

  <!-- Nodes -->
  <section id="panel-nodes" class="panel active">
    <table>
      <thead>
        <tr>
          <th>ID</th><th>名前</th><th>User</th><th>IPv4 / IPv6</th><th>OS</th><th>Tags</th><th>状態</th><th>最終接続</th><th>操作</th>
        </tr>
      </thead>
      <tbody id="nodes-tbody"></tbody>
    </table>
  </section>

  <!-- Users -->
  <section id="panel-users" class="panel">
    <div class="row">
      <input type="text" id="new-user-name" placeholder="新規ユーザー名 (例: charlie)">
      <button class="primary" onclick="createUser()">ユーザー作成</button>
    </div>
    <table>
      <thead>
        <tr><th>ID</th><th>名前</th><th>作成日時</th><th>操作</th></tr>
      </thead>
      <tbody id="users-tbody"></tbody>
    </table>
  </section>

  <!-- Routes -->
  <section id="panel-routes" class="panel">
    <table>
      <thead>
        <tr><th>ID</th><th>Node</th><th>Prefix</th><th>Advertised</th><th>Enabled</th><th>操作</th></tr>
      </thead>
      <tbody id="routes-tbody"></tbody>
    </table>
  </section>

  <!-- PreAuthKeys -->
  <section id="panel-preauthkeys" class="panel">
    <div class="row">
      <select id="pak-user"></select>
      <label><input type="checkbox" id="pak-reusable"> reusable</label>
      <label><input type="checkbox" id="pak-ephemeral"> ephemeral</label>
      <input type="number" id="pak-exp-hours" placeholder="有効期限(時間・空=無期限)" min="1">
      <button class="primary" onclick="createPreAuthKey()">PreAuthKey 発行</button>
    </div>
    <table>
      <thead>
        <tr><th>ID</th><th>Key</th><th>User</th><th>属性</th><th>使用済</th><th>有効期限</th><th>操作</th></tr>
      </thead>
      <tbody id="paks-tbody"></tbody>
    </table>
  </section>

  <!-- API Keys -->
  <section id="panel-apikeys" class="panel">
    <div class="row">
      <input type="number" id="ak-exp-days" placeholder="有効期限(日・空=無期限)" min="1">
      <button class="primary" onclick="createApiKey()">API Key 発行</button>
    </div>
    <table>
      <thead>
        <tr><th>ID</th><th>Prefix</th><th>有効期限</th><th>作成日時</th><th>操作</th></tr>
      </thead>
      <tbody id="aks-tbody"></tbody>
    </table>
  </section>

  <!-- DERP / Policy -->
  <section id="panel-system" class="panel">
    <div class="row">
      <button class="primary" onclick="reloadDerp()">DERP マップ再読込</button>
      <button class="primary" onclick="reloadPolicy()">ACL ポリシー無停止リロード</button>
    </div>
    <h3>ACL Policy サマリー</h3>
    <pre id="policy-json">{}</pre>
    <h3>DERP Map</h3>
    <pre id="derp-json">{}</pre>
  </section>
</main>

<div id="toast" class="toast"></div>

<script>
const API_BASE = '/admin/api';
let state = { users: [], nodes: [], routes: [], paks: [], aks: [] };

function toast(msg, kind = 'ok') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast ' + (kind === 'err' ? 'err' : 'ok');
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3500);
}

function showSecret(label, value) {
  const b = document.getElementById('secret-banner');
  b.innerHTML = '';
  const strong = document.createElement('strong');
  strong.textContent = label + ': ';
  const code = document.createElement('code');
  code.textContent = value;
  const btn = document.createElement('button');
  btn.className = 'sm';
  btn.style.marginLeft = '8px';
  btn.textContent = 'コピー';
  btn.onclick = () => navigator.clipboard.writeText(value).then(() => toast('コピーしました'));
  b.append(strong, code, btn);
  b.style.display = 'block';
}

function saveApiKey() {
  const v = document.getElementById('api-key-input').value.trim();
  if (v) sessionStorage.setItem('hs_api_key', v);
  else sessionStorage.removeItem('hs_api_key');
  toast('API Key を保存しました');
  refreshAll();
}

async function api(path, opts = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  const key = sessionStorage.getItem('hs_api_key');
  if (key) headers['Authorization'] = 'Bearer ' + key;
  const res = await fetch(API_BASE + path, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

function userName(id) {
  const u = state.users.find(x => x.id === id);
  return u ? u.name : String(id);
}

async function refreshAll() {
  try {
    const health = await fetch('/health').then(r => r.json());
    document.getElementById('health-line').textContent =
      `${health.server_url} · domain: ${health.base_domain} · status: ${health.status}`;
    const [u, n, r, p, a, d, pol] = await Promise.all([
      api('/user'),
      api('/node'),
      api('/routes'),
      api('/preauthkey'),
      api('/apikey'),
      api('/derp'),
      api('/policy'),
    ]);
    state.users = u.users || [];
    state.nodes = n.nodes || [];
    state.routes = r.routes || [];
    state.paks = p.preAuthKeys || [];
    state.aks = a.apiKeys || [];
    renderUsers();
    renderNodes();
    renderRoutes();
    renderPaks();
    renderAks();
    document.getElementById('derp-json').textContent = JSON.stringify(d, null, 2);
    document.getElementById('policy-json').textContent = JSON.stringify(pol, null, 2);
  } catch (e) {
    toast('読込エラー: ' + e.message, 'err');
  }
}

function renderUsers() {
  const tb = document.getElementById('nodes-tbody'); // noop guard
  const tbody = document.getElementById('users-tbody');
  tbody.innerHTML = '';
  const sel = document.getElementById('pak-user');
  const prev = sel.value;
  sel.innerHTML = '';
  state.users.forEach(u => {
    const opt = document.createElement('option');
    opt.value = u.name;
    opt.textContent = `${u.name} (id=${u.id})`;
    sel.appendChild(opt);

    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${u.id}</td><td><strong>${esc(u.name)}</strong></td><td><code>${esc(u.created_at)}</code></td><td class="actions"></td>`;
    const act = tr.querySelector('.actions');
    const ren = mkBtn('リネーム', 'sm', async () => {
      const name = prompt('新しいユーザー名', u.name);
      if (!name) return;
      await run(() => api(`/user/${u.id}`, { method: 'PUT', body: JSON.stringify({ name }) }), 'ユーザー名を変更しました');
    });
    const del = mkBtn('削除', 'sm danger', async () => {
      if (!confirm(`ユーザー ${u.name} を削除しますか？`)) return;
      await run(() => api(`/user/${u.id}`, { method: 'DELETE' }), 'ユーザーを削除しました');
    });
    act.append(ren, del);
    tbody.appendChild(tr);
  });
  if (prev) sel.value = prev;
  void tb;
}

function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(0, 19);
  const pad = v => String(v).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function renderNodes() {
  const tbody = document.getElementById('nodes-tbody');
  tbody.innerHTML = '';
  state.nodes.forEach(n => {
    const tags = (() => { try { return JSON.parse(n.tags || '[]'); } catch { return []; } })();
    const flags = [];
    if (n.online) flags.push('<span class="badge ok">online</span>');
    else flags.push('<span class="badge off">offline</span>');
    if (n.ephemeral) flags.push('<span class="badge warn">ephemeral</span>');
    if (n.expiry) {
      const expired = new Date(n.expiry).getTime() <= Date.now();
      flags.push(`<span class="badge warn">${expired ? 'expired' : 'exp:' + esc(n.expiry.slice(0,10))}</span>`);
    }
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${n.id}</td>
      <td><strong>${esc(n.given_name)}</strong><div class="sub">${esc(n.hostname)}</div></td>
      <td>${esc(userName(n.user_id))}</td>
      <td><code>${esc(n.ipv4)}</code><div class="sub"><code>${esc(n.ipv6)}</code></div></td>
      <td>${esc(n.os || '-')}</td>
      <td><code>${esc(tags.join(', ') || '-')}</code></td>
      <td>${flags.join(' ')}</td>
      <td><code>${esc(fmtTime(n.last_seen))}</code></td>
      <td class="actions"></td>`;
    const act = tr.querySelector('.actions');
    act.append(
      mkBtn('リネーム', 'sm', async () => {
        const name = prompt('新しい表示名', n.given_name);
        if (!name) return;
        await run(() => api(`/node/${n.id}/rename`, { method: 'POST', body: JSON.stringify({ name }) }), 'ノード名を変更しました');
      }),
      mkBtn('User移動', 'sm', async () => {
        const user = prompt('移動先ユーザー名 (' + state.users.map(x => x.name).join(', ') + ')', userName(n.user_id));
        if (!user) return;
        await run(() => api(`/node/${n.id}/move`, { method: 'POST', body: JSON.stringify({ user }) }), 'ユーザーを移動しました');
      }),
      mkBtn('Tag設定', 'sm', async () => {
        const raw = prompt('タグをカンマ区切りで入力 (例: tag:exit,tag:server)', tags.join(','));
        if (raw === null) return;
        const list = raw.split(',').map(s => s.trim()).filter(Boolean);
        await run(() => api(`/node/${n.id}/tags`, { method: 'POST', body: JSON.stringify({ tags: list }) }), 'タグを更新しました');
      }),
      mkBtn('ルート承認', 'sm ok', async () => {
        await run(() => api(`/node/${n.id}/routes/enable`, { method: 'POST' }), 'ルートを一括承認しました');
      }),
      mkBtn('失効', 'sm', async () => {
        if (!confirm(`ノード ${n.given_name} の鍵を失効させますか？`)) return;
        await run(() => api(`/node/${n.id}/expire`, { method: 'POST' }), 'ノードを失効させました');
      }),
      mkBtn('削除', 'sm danger', async () => {
        if (!confirm(`ノード ${n.given_name} を削除しますか？`)) return;
        await run(() => api(`/node/${n.id}`, { method: 'DELETE' }), 'ノードを削除しました');
      }),
    );
    tbody.appendChild(tr);
  });
}

function renderRoutes() {
  const tbody = document.getElementById('routes-tbody');
  tbody.innerHTML = '';
  state.routes.forEach(r => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${r.id}</td>
      <td>${r.node_id}</td>
      <td><code>${esc(r.prefix)}</code></td>
      <td>${r.advertised ? '<span class="badge">yes</span>' : '<span class="badge off">no</span>'}</td>
      <td>${r.enabled ? '<span class="badge ok">enabled</span>' : '<span class="badge off">disabled</span>'}</td>
      <td class="actions"></td>`;
    const act = tr.querySelector('.actions');
    if (r.enabled) {
      act.append(mkBtn('無効化', 'sm danger', () => run(() => api(`/routes/${r.id}/disable`, { method: 'POST' }), 'ルートを無効化しました')));
    } else {
      act.append(mkBtn('承認', 'sm ok', () => run(() => api(`/routes/${r.id}/enable`, { method: 'POST' }), 'ルートを承認しました')));
    }
    tbody.appendChild(tr);
  });
}

function renderPaks() {
  const tbody = document.getElementById('paks-tbody');
  tbody.innerHTML = '';
  state.paks.forEach(p => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${p.id}</td>
      <td><code>${esc(p.key)}</code></td>
      <td>${esc(userName(p.user_id))}</td>
      <td>${p.reusable ? '<span class="badge">reusable</span> ' : ''}${p.ephemeral ? '<span class="badge warn">ephemeral</span>' : ''}</td>
      <td>${p.used ? 'yes' : 'no'}</td>
      <td><code>${esc(p.expiration || '-')}</code></td>
      <td class="actions"></td>`;
    tr.querySelector('.actions').append(
      mkBtn('失効', 'sm danger', () => run(() => api('/preauthkey/expire', { method: 'POST', body: JSON.stringify({ key: p.key }) }), 'PreAuthKey を失効させました'))
    );
    tbody.appendChild(tr);
  });
}

function renderAks() {
  const tbody = document.getElementById('aks-tbody');
  tbody.innerHTML = '';
  state.aks.forEach(a => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${a.id}</td>
      <td><code>${esc(a.prefix)}</code></td>
      <td><code>${esc(a.expiration || '-')}</code></td>
      <td><code>${esc(a.created_at)}</code></td>
      <td class="actions"></td>`;
    tr.querySelector('.actions').append(
      mkBtn('失効', 'sm danger', () => run(() => api('/apikey/expire', { method: 'POST', body: JSON.stringify({ prefix: a.prefix }) }), 'API Key を失効させました'))
    );
    tbody.appendChild(tr);
  });
}

async function createUser() {
  const name = document.getElementById('new-user-name').value.trim();
  if (!name) return;
  await run(() => api('/user', { method: 'POST', body: JSON.stringify({ name }) }), 'ユーザーを作成しました');
  document.getElementById('new-user-name').value = '';
}

async function createPreAuthKey() {
  const user = document.getElementById('pak-user').value;
  const reusable = document.getElementById('pak-reusable').checked;
  const ephemeral = document.getElementById('pak-ephemeral').checked;
  const hrs = document.getElementById('pak-exp-hours').value;
  const body = { user, reusable, ephemeral };
  if (hrs) body.expiration = new Date(Date.now() + Number(hrs) * 3600 * 1000).toISOString();
  try {
    const d = await api('/preauthkey', { method: 'POST', body: JSON.stringify(body) });
    showSecret('新規 PreAuthKey', d.preAuthKey.key);
    toast('PreAuthKey を発行しました');
    refreshAll();
  } catch (e) { toast(e.message, 'err'); }
}

async function createApiKey() {
  const days = document.getElementById('ak-exp-days').value;
  const body = {};
  if (days) body.expiration = new Date(Date.now() + Number(days) * 86400 * 1000).toISOString();
  try {
    const d = await api('/apikey', { method: 'POST', body: JSON.stringify(body) });
    showSecret('新規 API Key（1回のみ表示）', d.apiKey);
    toast('API Key を発行しました');
    refreshAll();
  } catch (e) { toast(e.message, 'err'); }
}

async function reloadDerp() {
  await run(() => api('/derp/reload', { method: 'POST' }), 'DERP マップを再読込しました');
}

async function reloadPolicy() {
  await run(() => api('/policy/reload', { method: 'POST' }), 'ACL ポリシーをリロードしました');
}

async function run(fn, okMsg) {
  try {
    await fn();
    toast(okMsg);
    await refreshAll();
  } catch (e) {
    toast(e.message, 'err');
  }
}

function mkBtn(label, cls, onclick) {
  const b = document.createElement('button');
  b.className = cls;
  b.textContent = label;
  b.onclick = onclick;
  return b;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + btn.dataset.tab));
  });
});

document.getElementById('api-key-input').value = sessionStorage.getItem('hs_api_key') || '';
refreshAll();
setInterval(() => { if (!document.hidden) refreshAll(); }, 15000);
</script>
</body>
</html>
"#;
