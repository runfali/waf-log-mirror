(() => {
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const state = {
  route: 'overview',
  range: 'all',
  filters: { host: '', attack_type: '', risk: '', action: '', src: '', q: '', start: '', end: '' },
  page: 1,
  pageSize: 50,
  rulesPage: 1,
  meta: null,
  sync: null,
  lastTrend: [],
  currentDetail: null,
  drawerOpen: false,
  wasRunning: false,
  loading: false,
  settings: null,
  aiRange: 'all',
  aiBusy: false,
  csrfToken: '',
};
let aiPollTimer = 0;
const COLORS = ['#0d9b86', '#3278d4', '#cf8d24', '#d95d55', '#7765c9', '#5f8496', '#a5b8c2'];
const dateShortFmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', month: '2-digit', day: '2-digit' });
const clockFmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const clockNoSecFmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hour12: false });
const fullFmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const aiDayFmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit' });
const numFmt = new Intl.NumberFormat('zh-CN');

const ICONS = {
  events: '<path d="M4 18V9m5 9V5m5 13v-7m5 7V7" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  ips: '<circle cx="12" cy="12" r="7.5" stroke="currentColor" stroke-width="1.7"/><path d="M4.8 9h14.4M4.8 15h14.4M12 4.5c2 2.2 3 4.8 3 7.5s-1 5.3-3 7.5c-2-2.2-3-4.8-3-7.5s1-5.3 3-7.5z" stroke="currentColor" stroke-width="1.3"/>',
  sites: '<path d="M4 20V6l8-3 8 3v14M9 20v-5h6v5M8 9h.01M16 9h.01M8 12h.01M16 12h.01" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
  high: '<path d="M12 3l9 17H3L12 3z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 9v4.5M12 16.5v.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  denied: '<path d="M12 3l7 3v5.2c0 4.5-2.9 8.3-7 9.8-4.1-1.5-7-5.3-7-9.8V6l7-3z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M9 12h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  clock: '<circle cx="12" cy="12" r="8" stroke="currentColor" stroke-width="1.7"/><path d="M12 7v5l3 2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>',
  shield: '<path d="M12 3l7 3v5.2c0 4.5-2.9 8.3-7 9.8-4.1-1.5-7-5.3-7-9.8V6l7-3z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>',
  search: '<circle cx="11" cy="11" r="6.5" stroke="currentColor" stroke-width="1.7"/><path d="M16 16l4 4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>',
  export: '<path d="M12 3v12m0 0l-4-4m4 4l4-4M4 17v3h16v-3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
  refresh: '<path d="M20 11a8 8 0 10-2.3 6.1M20 5v6h-6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
  empty: '<path d="M4 7h16v12H4V7zm3 0V5h10v2" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M8 12h8M8 15h5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  ai: '<path d="M12 3l1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7L12 3z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8.8-2.2z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/>',
  settings: '<circle cx="12" cy="12" r="3" stroke="currentColor" stroke-width="1.6"/><path d="M19 12a7 7 0 00-.1-1.3l2-1.6-2-3.4-2.4 1a7 7 0 00-2.2-1.3L14 3h-4l-.3 2.4a7 7 0 00-2.2 1.3l-2.4-1-2 3.4 2 1.6A7 7 0 005 12c0 .4 0 .9.1 1.3l-2 1.6 2 3.4 2.4-1a7 7 0 002.2 1.3L10 21h4l.3-2.4a7 7 0 002.2-1.3l2.4 1 2-3.4-2-1.6c.1-.4.1-.9.1-1.3z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  sun: '<circle cx="12" cy="12" r="4" stroke="currentColor" stroke-width="1.7"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  moon: '<path d="M20 15.2A8.5 8.5 0 018.8 4 8.5 8.5 0 1020 15.2z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>',
  monitor: '<rect x="3" y="4" width="18" height="13" rx="1.5" stroke="currentColor" stroke-width="1.6"/><path d="M9 21h6M12 17v4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  check: '<path d="M5 12.5l4.2 4.2L19 6.8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
};

function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}
function icon(name, cls = '') {
  return `<svg class="${cls}" viewBox="0 0 24 24" fill="none" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}
function fmtNum(value) { return numFmt.format(Number(value || 0)); }
function fmtPct(value) {
  const n = Number(value || 0);
  const rounded = Math.round(n * 10) / 10;
  if ((rounded === 100 && n < 100) || (rounded === 0 && n > 0)) return n.toFixed(2).replace(/0+$/, '').replace(/\.$/, '') + '%';
  return rounded.toFixed(1).replace('.0', '') + '%';
}
function fmtDate(ts) { return ts ? dateShortFmt.format(new Date(ts * 1000)) : '—'; }
function fmtClock(ts, seconds = true) { return ts ? (seconds ? clockFmt : clockNoSecFmt).format(new Date(ts * 1000)) : '—'; }
function fmtFull(ts) { return ts ? fullFmt.format(new Date(ts * 1000)).replace(/\//g, '-') : '—'; }
function fmtLag(seconds) {
  if (seconds == null) return '等待首次同步';
  if (seconds < 60) return '刚刚';
  if (seconds < 3600) return Math.floor(seconds / 60) + ' 分钟前';
  if (seconds < 86400) return Math.floor(seconds / 3600) + ' 小时前';
  return Math.floor(seconds / 86400) + ' 天前';
}
function typeName(value) {
  const found = (state.meta && state.meta.types || []).find(t => String(t.attack_type) === String(value));
  return found ? found.name : '其他';
}
function riskName(value) { return ({ 3: '高危', 2: '中危', 1: '低危' })[value] || '未知'; }
function actionName(value) { return Number(value) === 1 ? '拦截' : '放行'; }
function requestURL(e) {
  const raw = e.url_path || '';
  if (!e.query_string || raw.indexOf('?') !== -1) return raw;
  return raw + '?' + e.query_string;
}
function riskClass(value) { return ({ 3: 'high', 2: 'medium', 1: 'low' })[value] || 'neutral'; }
function rangeLabel() {
  if (state.range === '24h') return '最近 24 小时';
  if (state.range === '7d') return '最近 7 天';
  if (state.range === '30d') return '最近 30 天';
  if (state.range === 'custom') return (state.filters.start || '—') + ' 至 ' + (state.filters.end || '—');
  return '全部数据';
}
function rangeQuery() {
  const p = new URLSearchParams();
  p.set('range', state.range);
  if (state.range === 'custom') {
    if (state.filters.start) p.set('start', state.filters.start);
    if (state.filters.end) p.set('end', state.filters.end);
  }
  return p;
}
function activeFilters() {
  return ['host', 'attack_type', 'risk', 'action', 'src', 'q', 'start', 'end'].filter(k => state.filters[k]);
}
function toast(message, isError = false) {
  const el = $('#toast');
  el.textContent = message;
  el.className = 'toast show' + (isError ? ' err' : '');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => { el.className = 'toast'; }, 3200);
}
async function api(path, options = {}) {
  const opts = Object.assign({}, options);
  opts.headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  const res = await fetch(path, opts);
  if (res.status === 401) { location.href = '/login'; throw new Error('登录已过期'); }
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok) {
    const err = new Error((data && (data.message || data.error)) || ('HTTP ' + res.status));
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}
function postJSON(path, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (state.csrfToken) headers['X-CSRF-Token'] = state.csrfToken;
  return api(path, { method: 'POST', headers, body: JSON.stringify(body || {}) });
}

/* ---------------- theme ---------------- */
const THEME_MODES = ['light', 'dark', 'system'];
function applyTheme(mode, cache = true) {
  mode = THEME_MODES.includes(mode) ? mode : 'light';
  const systemDark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  const resolved = mode === 'system' ? (systemDark ? 'dark' : 'light') : mode;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themeMode = mode;
  if (cache) { try { localStorage.setItem('waf-theme', mode); } catch (e) {} }
  const btn = $('#theme-btn');
  if (btn) {
    btn.innerHTML = icon(resolved === 'dark' ? 'sun' : 'moon');
    btn.title = resolved === 'dark' ? '切换为日间主题' : '切换为夜间主题';
  }
}
async function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  try {
    const res = await postJSON('/api/settings', { theme: next });
    state.settings = res.settings;
    toast(next === 'dark' ? '已切换为夜间主题' : '已切换为日间主题');
  } catch (e) {
    toast('主题已在本机切换，保存到服务端失败', true);
  }
}
function loadingHTML() {
  return `<div class="loading"><span class="spinner"></span><span>正在读取本地镜像…</span></div>`;
}
function errorHTML(message) {
  return `<div class="panel"><div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>读取失败</strong><p>${esc(message)}</p><button class="btn primary" id="retry-btn" type="button" style="margin-top:14px">重新加载</button></div></div>`;
}

/* ---------------- shell ---------------- */
function setupShell() {
  const sidebar = $('#sidebar');
  const menu = $('#menu-btn');
  const setMenu = open => {
    sidebar.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', String(open));
  };
  menu.addEventListener('click', () => setMenu(!sidebar.classList.contains('open')));
  $('#overlay').addEventListener('click', closeDrawer);
  $('#drawer-close').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', evt => {
    if (evt.key === 'Escape') { closeDrawer(); setMenu(false); }
  });
  $('#refresh-btn').addEventListener('click', () => { if (!state.loading) renderRoute(); });
  $('#theme-btn')?.addEventListener('click', toggleTheme);
  if (window.matchMedia) {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => { if (document.documentElement.dataset.themeMode === 'system') applyTheme('system', false); };
    if (mq.addEventListener) mq.addEventListener('change', onChange);
    else if (mq.addListener) mq.addListener(onChange);
  }
  $('#sync-btn').addEventListener('click', triggerSync);
  $$('#range-pills button').forEach(btn => {
    btn.addEventListener('click', () => {
      state.range = btn.dataset.range || 'all';
      state.filters.start = '';
      state.filters.end = '';
      state.page = 1;
      paintRange();
      renderRoute();
    });
  });
  $('#view').addEventListener('click', evt => {
    const row = evt.target.closest('tr[data-event-id]');
    if (row) { openDetail(row.dataset.eventId); return; }
    const pageBtn = evt.target.closest('[data-page]');
    if (pageBtn && !pageBtn.disabled) {
      state.page = Number(pageBtn.dataset.page) || 1;
      renderRoute();
      return;
    }
    const retry = evt.target.closest('#retry-btn');
    if (retry) renderRoute();
    if (evt.target.closest('#export-btn')) exportLogs();
  });
  $('#view').addEventListener('keydown', evt => {
    const row = evt.target.closest('tr[data-event-id]');
    if (row && (evt.key === 'Enter' || evt.key === ' ')) { evt.preventDefault(); openDetail(row.dataset.eventId); }
  });
  document.addEventListener('click', async evt => {
    const btn = evt.target.closest('.copy-btn');
    if (!btn) return;
    const target = document.getElementById(btn.dataset.copyTarget || '');
    if (!target) return;
    const text = target.innerText || target.textContent || '';
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
      else {
        const ta = document.createElement('textarea');
        ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      }
      toast('已复制');
    } catch (e) { toast('复制失败，请手动选择', true); }
  });
  window.addEventListener('popstate', () => { readUrl(); renderRoute(); });
}

function paintRange() {
  $$('#range-pills button').forEach(btn => btn.classList.toggle('active', btn.dataset.range === state.range));
}
function setRouteChrome() {
  const config = {
    overview: ['安全总览', 'WAF 检测日志 · 本地只读镜像'],
    logs: ['攻击日志', '逐条查看检测事件、来源、规则与请求上下文'],
    rules: ['规则与情报', '命中规则分布、攻击类型字典与观测口径'],
    ai: ['AI 研判', '基于只读聚合统计的辅助分析'],
    settings: ['设置', '账号安全、外观主题、数据源与模型接口'],
    diagnostics: ['数据源诊断', '连接、schema 指纹、本地镜像与同步历史'],
  }[state.route] || ['安全总览', 'WAF 检测日志 · 本地只读镜像'];
  $('#page-title').textContent = config[0];
  $('#page-subtitle').textContent = config[1];
  $$('.nav-item').forEach(a => a.classList.toggle('active', a.dataset.nav === state.route));
  $('#range-pills').hidden = ['rules', 'ai', 'settings', 'diagnostics'].includes(state.route);
  document.title = config[0] + ' · WAF Log Mirror';
}

/* ---------------- sync ---------------- */
function paintSync(sync) {
  if (!sync) return;
  state.sync = sync;
  const last = sync.last || {};
  const running = sync.running || last.status === 'running';
  const failed = !running && last.status === 'error';
  const empty = !Number(sync.db_count || 0);
  const dot = $('#sync-dot');
  dot.className = 'dot ' + (running ? 'warn' : failed ? 'err' : 'ok');
  $('#sync-label').textContent = running ? '正在同步…' : failed ? '同步失败' : empty ? '暂无事件' : '镜像已同步';
  const count = fmtNum(sync.db_count) + ' 条事件';
  const lag = sync.lag_seconds == null ? (last.finished_at ? '暂无事件' : '等待首次同步') : '数据 ' + fmtLag(sync.lag_seconds);
  const lastTime = last.finished_at ? ' · 最近 ' + fmtClock(last.finished_at, false) : '';
  $('#sync-meta').textContent = count + ' · ' + lag + lastTime;
  if (failed && last.error) $('#sync-meta').title = last.error;
  else $('#sync-meta').removeAttribute('title');
  const btn = $('#sync-btn');
  btn.disabled = running;
  btn.textContent = running ? '同步中…' : '立即同步';
  $('#nav-log-count').textContent = fmtNum(sync.db_count);
  if (state.wasRunning && !running) {
    state.wasRunning = false;
    toast(failed ? '同步失败，请查看状态' : '同步完成，数据已刷新', failed);
    loadMeta().catch(() => {});
    if (state.route !== 'rules') setTimeout(() => renderRoute(), 250);
  }
  if (running) state.wasRunning = true;
}
async function pollSync() {
  try {
    const sync = await api('/api/sync/status');
    paintSync(sync);
  } catch (e) { /* keep existing status */ }
}
async function triggerSync() {
  const btn = $('#sync-btn');
  btn.disabled = true;
  try {
    const res = await postJSON('/api/sync', {});
    toast(res.message || '同步已开始');
    state.wasRunning = true;
    setTimeout(pollSync, 1200);
  } catch (e) {
    toast('启动同步失败：' + e.message, true);
    btn.disabled = false;
  }
}

/* ---------------- overview ---------------- */
async function renderOverview() {
  const q = rangeQuery().toString();
  const data = await api('/api/overview?' + q);
  paintSync(data.sync);
  const k = data.kpi;
  const topType = data.types[0];
  const topSite = data.sites[0];
  const topSource = data.sources[0];
  const rawSrcLabel = (state.meta && state.meta.source && state.meta.source.label) || '远端数据源';
  const srcLabel = neutralBrand(rawSrcLabel);
  const highFoot = k.events ? `<span class="tag-danger">${fmtPct(k.high_pct)}</span> 事件为高危` : '暂无事件';
  const deniedFoot = k.events ? (k.denied > 0 ? `<b>${fmtNum(k.denied)}</b> 起拦截 · ${fmtPct(k.allow_pct)} 放行` : `<b>${fmtPct(k.allow_pct)}</b> 放行`) : '暂无事件';
  const html = `<div class="fade">
    <div class="kpi-grid">
      ${kpiCard({ label: '检测事件', value: fmtNum(k.events), icon: 'events', tone: '', foot: '时间范围 · ' + rangeLabel() })}
      ${kpiCard({ label: '来源 IP', value: fmtNum(k.ips), icon: 'ips', tone: 'blue', foot: topSource ? '最高 ' + esc(topSource.src_ip) + ' · ' + fmtPct(data.notable.top_source_share) : '暂无来源' })}
      ${kpiCard({ label: '受影响站点', value: fmtNum(k.sites), icon: 'sites', tone: 'slate', foot: topSite ? '最高 ' + esc(topSite.host) + ' · ' + fmtPct(data.notable.top_site_share) : '暂无站点' })}
      ${kpiCard({ label: '高危事件', value: fmtNum(k.high), icon: 'high', tone: 'coral', foot: highFoot })}
      ${kpiCard({ label: '已拦截', value: fmtNum(k.denied), icon: 'denied', tone: 'amber', foot: deniedFoot })}
    </div>
    <div class="grid grid-2" style="margin-bottom:16px">
      <section class="panel">
        <div class="panel-head"><div><h2>攻击趋势</h2><p>按${data.trend.granularity === 'hour' ? '小时' : '天'}聚合 · 共 ${fmtNum(data.trend.points.length)} 个时间点</p></div><div class="side"><span class="legend"><span><i style="background:#0d9b86"></i>检测事件</span></span></div></div>
        <div class="panel-body tight">${trendChart(data.trend.points)}</div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>攻击类型</h2><p>按事件数排序 · 识别主要威胁面</p></div><div class="side"><span class="legend"><span><i style="background:#0d9b86"></i>占比</span></span></div></div>
        <div class="panel-body tight">${donut(data.types, k.events)}</div>
      </section>
    </div>
    <div class="grid grid-3" style="margin-bottom:16px">
      <section class="panel"><div class="panel-head"><div><h2>受攻击站点</h2><p>事件数 Top 8</p></div><div class="side"><a class="panel-link" href="/logs">查看日志</a></div></div><div class="panel-body tight">${barList(data.sites.map(x => ({ label: x.host, value: x.n })), 'teal')}</div></section>
      <section class="panel"><div class="panel-head"><div><h2>攻击来源</h2><p>来源 IP Top 8</p></div><div class="side"><span class="legend"><span><i style="background:#3278d4"></i>事件</span></span></div></div><div class="panel-body tight">${barList(data.sources.map(x => ({ label: x.src_ip, value: x.n, sub: [x.country, x.province].filter(Boolean).join(' · ') })), 'blue')}</div></section>
      <section class="panel"><div class="panel-head"><div><h2>本期摘要</h2><p>自动摘要，不替代人工研判</p></div></div><div class="panel-body tight">
        <div class="insight-grid" style="grid-template-columns:1fr">
          <div class="insight"><div class="k">主要攻击类型</div><div class="v">${topType ? esc(topType.name) + ' <em>' + fmtPct(topType.n * 100 / (k.events || 1)) + '</em>' : '暂无'}</div></div>
          <div class="insight"><div class="k">处置态势</div><div class="v">${'已拦截 <em>' + fmtNum(k.denied) + '</em> 起 · 放行 ' + fmtPct(k.allow_pct) + ' · 拦截率 ' + fmtPct(k.denied_pct)}</div></div>
        </div>
      </div></section>
    </div>
    <div class="note-box"><b>数据口径</b>：仅统计 WAF 检测事件（检测日志表），不含恶意 IP 情报命中；处置统计取自 action 字段，随 WAF 实际运行状态自动更新。<div class="dotline">时间范围：${esc(rangeLabel())}；数据来自 ${esc(srcLabel)} 的本地只读镜像，每 5 分钟增量同步，远端 WAF 与源站不受影响。</div></div>
  </div>`;
  $('#view').innerHTML = html;
  bindTrend(data.trend.points);
}

function kpiCard(o) {
  return `<div class="kpi ${o.tone || ''}">
    <div class="kpi-icon">${icon(o.icon)}</div>
    <div class="kpi-label">${esc(o.label)}</div>
    <div class="kpi-value">${o.value}${o.suffix ? `<small>${esc(o.suffix)}</small>` : ''}</div>
    <div class="kpi-foot">${o.foot || ''}</div>
  </div>`;
}

function niceMax(value) {
  if (!value) return 1;
  const mag = Math.pow(10, Math.floor(Math.log10(value)));
  const n = value / mag;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return step * mag;
}
function trendChart(points) {
  state.lastTrend = points || [];
  if (!points || !points.length) return `<div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>暂无趋势数据</strong><p>当前时间范围内没有检测事件。</p></div>`;
  const W = 820, H = 250, P = { l: 44, r: 18, t: 16, b: 28 };
  const pw = W - P.l - P.r, ph = H - P.t - P.b;
  const max = niceMax(Math.max(...points.map(p => p.n), 1));
  const n = points.length;
  const x = i => n === 1 ? P.l + pw / 2 : P.l + i * pw / (n - 1);
  const y = v => P.t + ph * (1 - v / max);
  const line = points.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(p.n).toFixed(1)).join(' ');
  const area = line + ' L' + x(n - 1).toFixed(1) + ',' + (P.t + ph) + ' L' + x(0).toFixed(1) + ',' + (P.t + ph) + ' Z';
  const ticks = [0, .25, .5, .75, 1].map(r => Math.round(max * r));
  const grid = ticks.map(v => `<g><line x1="${P.l}" y1="${y(v)}" x2="${W - P.r}" y2="${y(v)}" class="chart-grid"/><text x="${P.l - 9}" y="${y(v) + 3}" text-anchor="end" class="chart-axis">${fmtNum(v)}</text></g>`).join('');
  const labelIdx = Array.from(new Set([0, Math.round((n - 1) * .25), Math.round((n - 1) * .5), Math.round((n - 1) * .75), n - 1]));
  const xLabels = labelIdx.map(i => `<text x="${x(i)}" y="${H - 7}" text-anchor="${i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}" class="chart-axis">${esc(points[i].label.replace(' ', ' · '))}</text>`).join('');
  const dots = points.map((p, i) => `<circle cx="${x(i)}" cy="${y(p.n)}" r="3.5" class="chart-dot" data-dot="${i}"/>`).join('');
  const hits = points.map((p, i) => {
    const step = n === 1 ? pw : pw / (n - 1);
    const hx = Math.max(P.l, x(i) - step / 2);
    const hw = Math.min(W - P.r, x(i) + step / 2) - hx;
    return `<rect x="${hx}" y="${P.t}" width="${Math.max(2, hw)}" height="${ph}" class="chart-hit" data-hit="${i}" data-y="${y(p.n)}"/>`;
  }).join('');
  return `<div class="chart-wrap" id="trend-wrap">
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="攻击趋势折线图">
      <defs><linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0d9b86" stop-opacity=".20"/><stop offset="1" stop-color="#0d9b86" stop-opacity="0"/></linearGradient></defs>
      ${grid}
      <path d="${area}" class="chart-area"/>
      <path d="${line}" class="chart-line"/>
      ${dots}
      <g>${xLabels}</g>
      ${hits}
    </svg>
    <div class="chart-tip" id="trend-tip"><b></b><span></span></div>
  </div>`;
}
function bindTrend(points) {
  const wrap = $('#trend-wrap');
  if (!wrap || !points || !points.length) return;
  const tip = $('#trend-tip', wrap);
  const dots = $$('.chart-dot', wrap);
  const fmt = p => p.label + ' · ' + fmtNum(p.n) + ' 起';
  $$('.chart-hit', wrap).forEach(hit => {
    const i = Number(hit.dataset.hit);
    const p = points[i];
    hit.addEventListener('mouseenter', () => {
      dots.forEach(d => { d.style.opacity = d.dataset.dot === String(i) ? '1' : '0'; });
      const svg = wrap.querySelector('svg');
      const rect = svg.getBoundingClientRect();
      const x = Number(hit.getAttribute('x')) + Number(hit.getAttribute('width')) / 2;
      const y = Number(hit.getAttribute('data-y')) + 12;
      tip.style.left = (x / 820 * rect.width) + 'px';
      tip.style.top = (y / 250 * rect.height) + 'px';
      tip.querySelector('b').textContent = fmtNum(p.n) + ' 起';
      tip.querySelector('span').textContent = p.label;
      tip.style.opacity = '1';
    });
    hit.addEventListener('mouseleave', () => {
      dots.forEach(d => { d.style.opacity = '0'; });
      tip.style.opacity = '0';
    });
  });
}

function donut(types, total) {
  if (!types || !types.length) return `<div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>暂无类型数据</strong><p>当前范围内没有可归类的检测事件。</p></div>`;
  const top = types.slice(0, 6).map(x => ({ name: x.name, n: Number(x.n) }));
  const rest = types.slice(6).reduce((sum, x) => sum + Number(x.n), 0);
  if (rest) top.push({ name: '其他类型', n: rest });
  const sum = top.reduce((s, x) => s + x.n, 0) || 1;
  const R = 54, C = 2 * Math.PI * R;
  let acc = 0;
  const rings = top.map((x, i) => {
    const share = x.n / sum;
    const len = Math.max(0, share * C - 2);
    const ring = `<circle cx="74" cy="74" r="${R}" stroke="${COLORS[i % COLORS.length]}" stroke-width="15" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-acc}" />`;
    acc += share * C;
    return ring;
  }).join('');
  const legend = top.map((x, i) => `<div class="dl-row"><i style="background:${COLORS[i % COLORS.length]}"></i><span class="dl-name">${esc(x.name)}</span><span class="dl-n">${fmtNum(x.n)}</span><span class="dl-pct">${fmtPct(x.n * 100 / sum)}</span></div>`).join('');
  return `<div class="donut-layout">
    <div class="donut"><svg viewBox="0 0 148 148"><circle cx="74" cy="74" r="${R}" stroke="#eef3f6" stroke-width="15"/>${rings}</svg><div class="donut-center"><strong>${fmtNum(total || sum)}</strong><span>检测事件</span></div></div>
    <div class="donut-legend">${legend}</div>
  </div>`;
}

function barList(items, tone = 'teal') {
  if (!items || !items.length) return `<div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>暂无数据</strong><p>当前条件下没有记录。</p></div>`;
  const max = Math.max(...items.map(x => Number(x.value) || 0), 1);
  return `<div class="bar-list">${items.map(x => {
    const value = Number(x.value) || 0;
    return `<div class="bar-row"><div><div class="bar-top"><span class="bar-label" title="${esc(x.label)}">${esc(x.label || '未知')}</span>${x.sub ? `<span class="bar-sub">${esc(x.sub)}</span>` : ''}</div><span class="bar-track"><i class="bar-fill ${tone}" style="width:${Math.max(2, value / max * 100).toFixed(1)}%"></i></span></div><div class="bar-value">${fmtNum(value)}${x.foot ? `<small>${esc(x.foot)}</small>` : ''}</div></div>`;
  }).join('')}</div>`;
}

/* ---------------- logs ---------------- */
function logQuery(page) {
  const p = rangeQuery();
  ['host', 'attack_type', 'risk', 'action', 'src', 'q'].forEach(key => {
    if (state.filters[key]) p.set(key, state.filters[key]);
  });
  if (state.range === 'custom') {
    if (state.filters.start) p.set('start', state.filters.start);
    if (state.filters.end) p.set('end', state.filters.end);
  }
  p.set('page', String(page || state.page));
  p.set('page_size', String(state.pageSize));
  return p;
}
function writeUrl() {
  if (state.route !== 'logs') return;
  const p = logQuery(state.page);
  const query = p.toString();
  history.replaceState(null, '', '/logs' + (query ? '?' + query : ''));
}
function readUrl() {
  const p = new URLSearchParams(location.search);
  const range = p.get('range');
  if (['24h', '7d', '30d', 'all', 'custom'].includes(range)) state.range = range;
  ['host', 'attack_type', 'risk', 'action', 'src', 'q', 'start', 'end'].forEach(key => {
    state.filters[key] = p.get(key) || '';
  });
  if (p.get('page')) state.page = Math.max(1, Number(p.get('page')) || 1);
  if (p.get('page_size')) state.pageSize = Number(p.get('page_size')) || 50;
}
function selectOptions(items, selected, valueKey, labelKey) {
  return items.map(item => {
    const value = String(item[valueKey]);
    return `<option value="${esc(value)}" ${value === String(selected) ? 'selected' : ''}>${esc(item[labelKey])}</option>`;
  }).join('');
}
function renderLogs(data) {
  state.page = data.page;
  state.pageSize = data.page_size;
  paintSync(data.sync);
  const meta = state.meta || { sites: [], types: [], risk: [], actions: [] };
  const filterCount = activeFilters().length;
  const siteOptions = meta.sites || [];
  const typeOptions = meta.types || [];
  const rangeText = rangeLabel();
  const filterHTML = `<div class="filters">
    <form id="filter-form">
      <div class="filter-grid">
        <div class="field"><label for="f-host">站点</label><select id="f-host" name="host"><option value="">全部站点</option>${selectOptions(siteOptions, state.filters.host, 'host', 'host')}</select></div>
        <div class="field"><label for="f-type">攻击类型</label><select id="f-type" name="attack_type"><option value="">全部类型</option>${selectOptions(typeOptions, state.filters.attack_type, 'attack_type', 'name')}</select></div>
        <div class="field"><label for="f-risk">风险等级</label><select id="f-risk" name="risk"><option value="">全部等级</option>${selectOptions(meta.risk || [], state.filters.risk, 'value', 'name')}</select></div>
        <div class="field"><label for="f-action">处置</label><select id="f-action" name="action"><option value="">全部处置</option>${selectOptions(meta.actions || [], state.filters.action, 'value', 'name')}</select></div>
        <div class="field"><label for="f-src">来源 IP</label><input id="f-src" name="src" value="${esc(state.filters.src)}" placeholder="精确 IP" autocomplete="off"></div>
        <div class="field"><label for="f-q">关键词</label><input id="f-q" name="q" value="${esc(state.filters.q)}" placeholder="URL / payload / 规则" autocomplete="off"></div>
        <div class="field"><label for="f-start">开始日期</label><input id="f-start" type="date" name="start" value="${esc(state.filters.start)}"></div>
        <div class="field"><label for="f-end">结束日期</label><input id="f-end" type="date" name="end" value="${esc(state.filters.end)}"></div>
        <div class="filter-actions"><button class="btn primary" type="submit">${icon('search')}筛选</button><button class="btn ghost" type="reset">重置</button><button class="btn ghost" id="export-btn" type="button">${icon('export')}导出 CSV</button></div>
      </div>
      <div class="filter-meta"><span>时间：<b>${esc(rangeText)}</b></span><span>共 <b>${fmtNum(data.total)}</b> 条</span><span>当前页 <b>${data.page} / ${data.pages}</b></span>${filterCount ? `<span class="chip">${filterCount} 个筛选条件</span>` : ''}<span class="spacer"></span><span>点击任意行查看完整请求上下文</span></div>
    </form>
  </div>`;
  let rows = '';
  if (!data.rows.length) {
    rows = `<tr><td colspan="7"><div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>没有匹配的检测事件</strong><p>尝试放宽时间范围，或清除部分筛选条件。</p></div></td></tr>`;
  } else {
    rows = data.rows.map(row => {
      const url = row.url_path || '';
      const query = row.query_string && url.indexOf('?') === -1 ? '?' + row.query_string : '';
      const fullUrl = requestURL(row);
      const location = [row.country, row.province].filter(Boolean).join(' · ') || '未知来源';
      return `<tr data-event-id="${esc(row.event_id)}" tabindex="0">
        <td><div class="t-time">${fmtClock(row.created_at)}<span class="d">${fmtDate(row.created_at)}</span></div></td>
        <td><div class="t-host" title="${esc(row.host)}">${esc(row.host || '未知站点')}</div></td>
        <td><div class="t-ip">${esc(row.src_ip || '—')}<small>${esc(location)}</small></div></td>
        <td><span class="badge type">${esc(row.attack_type_name)}</span></td>
        <td><span class="badge ${riskClass(row.risk_level)}">${esc(row.risk_name)}</span></td>
        <td><span class="badge ${Number(row.action) === 1 ? 'deny' : 'allow'}">${esc(row.action_name)}</span></td>
        <td><div class="t-url" title="${esc(fullUrl)}"><span class="m">${esc((row.method || 'GET').toUpperCase())}</span>${esc(url)}<span class="s">${esc(query)}</span>${row.status_code ? `<span class="s st">· ${esc(row.status_code)}</span>` : ''}</div><div class="t-rule" title="${esc(row.rule_id)}">规则 ${esc(row.rule_id || '—')}</div></td>
      </tr>`;
    }).join('');
  }
  const pager = pagerHTML(data.page, data.pages);
  $('#view').innerHTML = `<div class="fade">${filterHTML}
    <section class="panel table-panel">
      <div class="table-scroll"><table class="logs"><thead><tr><th>时间</th><th>站点</th><th>来源 IP</th><th>类型</th><th>风险</th><th>处置</th><th>请求</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="table-foot"><div class="count">显示 <b>${fmtNum(data.total ? (data.page - 1) * data.page_size + 1 : 0)}</b>–<b>${fmtNum(Math.min(data.page * data.page_size, data.total))}</b>，共 <b>${fmtNum(data.total)}</b> 条</div><div class="page-size">每页 <select id="page-size">${[25, 50, 100, 200].map(n => `<option value="${n}" ${n === data.page_size ? 'selected' : ''}>${n}</option>`).join('')}</select> 条</div>${pager}</div>
    </section>
  </div>`;
  const form = $('#filter-form');
  form.addEventListener('submit', evt => {
    evt.preventDefault();
    const fd = new FormData(form);
    ['host', 'attack_type', 'risk', 'action', 'src', 'q', 'start', 'end'].forEach(key => { state.filters[key] = String(fd.get(key) || '').trim(); });
    state.range = (state.filters.start || state.filters.end) ? 'custom' : state.range;
    if (state.range !== 'custom') { state.filters.start = ''; state.filters.end = ''; }
    state.page = 1;
    paintRange();
    writeUrl();
    renderRoute();
  });
  form.addEventListener('reset', evt => {
    evt.preventDefault();
    ['host', 'attack_type', 'risk', 'action', 'src', 'q', 'start', 'end'].forEach(key => { state.filters[key] = ''; });
    if (state.range === 'custom') state.range = 'all';
    state.page = 1;
    paintRange();
    writeUrl();
    renderRoute();
  });
  $('#page-size').addEventListener('change', evt => {
    state.pageSize = Number(evt.target.value) || 50;
    state.page = 1;
    writeUrl();
    renderRoute();
  });
  writeUrl();
}
function pagerHTML(page, pages) {
  if (pages <= 1) return '';
  const nums = [];
  const add = n => { if (n >= 1 && n <= pages && !nums.includes(n)) nums.push(n); };
  add(1); add(page - 1); add(page); add(page + 1); add(pages);
  const sorted = nums.sort((a, b) => a - b);
  let out = '';
  let prev = 0;
  sorted.forEach(n => {
    if (n - prev > 1) out += `<span class="ell">…</span>`;
    out += `<button type="button" data-page="${n}" class="${n === page ? 'active' : ''}">${n}</button>`;
    prev = n;
  });
  return `<div class="pager"><button type="button" data-page="${page - 1}" ${page <= 1 ? 'disabled' : ''} aria-label="上一页">‹</button>${out}<button type="button" data-page="${page + 1}" ${page >= pages ? 'disabled' : ''} aria-label="下一页">›</button></div>`;
}
function exportLogs() {
  const p = logQuery(1);
  p.delete('page');
  p.delete('page_size');
  window.location.href = '/api/export?' + p.toString();
  toast('正在导出当前筛选结果…');
}
async function renderLogsRoute() {
  const data = await api('/api/logs?' + logQuery().toString());
  renderLogs(data);
}

/* ---------------- rules ---------------- */
async function renderRules() {
  const data = await api('/api/rules');
  paintSync(data.sync);
  const max = Math.max(...data.types.map(t => Number(t.n) || 0), 1);
  const types = data.types.map((t, i) => `<div class="type-card"><div class="n">${fmtNum(t.n)}</div><div class="t" title="${esc(t.name)}">${esc(t.name)}</div><div class="b"><i style="width:${Math.max(2, Number(t.n) / max * 100).toFixed(1)}%"></i></div></div>`).join('');
  const all = (data.rules || []).slice(0, 100);
  const perPage = 20;
  const pages = Math.max(1, Math.ceil(all.length / perPage));
  const page = Math.min(Math.max(1, state.rulesPage || 1), pages);
  state.rulesPage = page;
  const offset = (page - 1) * perPage;
  const rules = all.slice(offset, offset + perPage).map((r, i) => `<div class="rule-row"><span class="rule-rank">${offset + i + 1}</span><div class="rule-name"><strong title="${esc(r.name || r.policy_name || r.rule_id)}">${esc(r.name || r.policy_name || '未命名策略')}</strong><span>规则 ${esc(r.rule_id || '—')} · ${esc(r.attack_type_name || '其他')}</span></div><span class="rule-n">${fmtNum(r.n)}<small>${fmtNum(r.ips)} IP</small></span><span class="rule-n">${fmtNum(r.sites)}<small>站点</small></span></div>`).join('');
  const pager = pagerHTML(page, pages);
  const foot = all.length ? `<div class="rule-foot"><span>显示 <b>${fmtNum(offset + 1)}</b>–<b>${fmtNum(Math.min(offset + perPage, all.length))}</b>，共 <b>${fmtNum(all.length)}</b> 条</span><div id="rule-pager">${pager}</div></div>` : '';
  $('#view').innerHTML = `<div class="fade">
    <div class="rules-layout">
      <section class="panel"><div class="panel-head"><div><h2>规则命中 Top 100</h2><p>按事件数排序 · 每页 20 条 · 仅统计检测事件</p></div><div class="side"><span class="legend"><span><i style="background:#0d9b86"></i>命中</span></span></div></div><div class="panel-body tight">${rules ? `<div class="rule-list">${rules}</div>${foot}` : `<div class="empty-state"><div class="empty-icon">${icon('empty')}</div><strong>暂无规则命中</strong><p>当前镜像没有可展示的规则记录。</p></div>`}</div></section>
      <div class="stack">
        <section class="panel"><div class="panel-head"><div><h2>攻击类型字典</h2><p>按事件数排序</p></div></div><div class="panel-body tight"><div class="type-grid">${types || `<div class="empty-state"><strong>暂无数据</strong></div>`}</div></div></section>
        <section class="panel"><div class="panel-head"><div><h2>数据口径</h2><p>阅读数据前先看这里</p></div></div><div class="panel-body tight"><div class="note-box"><b>防御报告</b>由本地镜像生成，和 WAF 控制台的统计口径一致：检测事件取检测日志表，请求上下文取详情表。<div class="dotline">处置统计取自 action 字段；切换拦截模式后自动反映，无需修改工作台。</div><div class="dotline">恶意 IP 情报命中是独立口径（情报命中表），不与攻击事件相加。</div><div class="dotline">导出 CSV 会包含请求体与请求头，请按敏感数据处理。</div></div></div></section>
      </div>
    </div>
  </div>`;
  const pagerEl = $('#rule-pager');
  if (pagerEl) pagerEl.addEventListener('click', evt => {
    const btn = evt.target.closest('button[data-page]');
    if (!btn || btn.disabled) return;
    const next = Number(btn.dataset.page);
    if (!next || next === state.rulesPage) return;
    state.rulesPage = next;
    renderRules();
  });
}

/* ---------------- drawer ---------------- */
function detailItem(label, value, mono = false) {
  const empty = value == null || value === '';
  return `<div class="detail-item"><div class="k">${esc(label)}</div><div class="v ${mono ? 'mono' : ''}">${empty ? '—' : esc(value)}</div></div>`;
}
function copyBlock(key, label, value) {
  const empty = value == null || value === '';
  return `<div class="detail-section"><h3>${esc(label)}</h3><div class="detail-actions"><button class="copy-btn" type="button" data-copy-target="d-${key}">复制</button></div><pre class="code ${empty ? 'empty' : ''}" id="d-${key}">${empty ? '无记录' : esc(value)}</pre></div>`;
}
async function openDetail(eventId) {
  if (!eventId) return;
  state.currentDetail = eventId;
  state.drawerOpen = true;
  $('#overlay').classList.add('open');
  $('#drawer').classList.add('open');
  $('#drawer').setAttribute('aria-hidden', 'false');
  $('#drawer-title').textContent = '事件详情';
  $('#drawer-sub').textContent = '读取本地镜像…';
  $('#drawer-body').innerHTML = loadingHTML();
  try {
    const data = await api('/api/log/' + encodeURIComponent(eventId));
    if (state.currentDetail !== eventId) return;
    renderDetail(data.event);
  } catch (e) {
    $('#drawer-body').innerHTML = errorHTML(e.message);
  }
}
function closeDrawer() {
  state.drawerOpen = false;
  $('#overlay').classList.remove('open');
  $('#drawer').classList.remove('open');
  $('#drawer').setAttribute('aria-hidden', 'true');
}
function renderDetail(e) {
  const url = requestURL(e);
  $('#drawer-title').textContent = e.host || '攻击事件';
  $('#drawer-sub').textContent = fmtFull(e.created_at) + ' · ' + e.event_id;
  const header = e.req_header || '';
  $('#drawer-body').innerHTML = `<div class="detail-section"><h3>事件概览</h3><div class="detail-grid">
    ${detailItem('时间', fmtFull(e.created_at))}
    ${detailItem('站点', e.host)}
    ${detailItem('来源 IP', e.src_ip, true)}
    ${detailItem('来源地区', [...new Set([e.country, e.province, e.city].filter(Boolean))].join(' · '))}
    ${detailItem('攻击类型', e.attack_type_name)}
    ${detailItem('风险等级', e.risk_name)}
    ${detailItem('处置', e.action_name)}
    ${detailItem('规则 ID', e.rule_id, true)}
    ${detailItem('命中规则', e.rule_name || e.rule_id)}
    ${detailItem('Method / Status', (e.method || '—') + ' / ' + (e.status_code || '—'), true)}
    ${detailItem('ASN / 运营商', e.asn_org)}
    ${detailItem('JA4 指纹', e.ja4_fingerprint, true)}
  </div></div>
  <div class="detail-section"><h3>请求 URL</h3><div class="detail-actions"><button class="copy-btn" type="button" data-copy-target="d-url">复制</button></div><div class="detail-url" id="d-url"><span class="method">${esc((e.method || 'GET').toUpperCase())}</span>${esc(url || '—')}</div></div>
  ${copyBlock('query', '解码 Query', e.query_string)}
  ${copyBlock('payload', '命中内容 / Payload', e.payload)}
  ${copyBlock('reqbody', '请求体', e.req_body)}
  <div class="detail-section"><h3>请求头</h3><details class="raw"><summary>展开原始请求头（${fmtNum((header || '').length)} 字符）</summary><pre class="code">${header ? esc(header) : '无记录'}</pre></details></div>
  ${copyBlock('rspheader', '响应头', e.rsp_header)}
  ${copyBlock('rspbody', '响应体', e.rsp_body)}
  ${copyBlock('basicjson', '原始 basic 行 JSON', e.basic_json)}
  ${copyBlock('detailjson', '原始 detail 行 JSON', e.detail_json)}
  <div class="detail-section"><h3>定位与解码</h3><div class="detail-grid">
    ${detailItem('命中位置', e.location)}
    ${detailItem('解码路径', e.decode_path)}
    ${detailItem('Event ID', e.event_id, true)}
    ${detailItem('记录时间戳', e.created_at, true)}
  </div></div>
  <div class="note-box">该记录来自本地只读镜像，原始 basic / detail 行 JSON 已保存；即使生产端后续删除日志，镜像副本也不会随之消失。请求体与请求头可能包含业务敏感信息，导出或转发前请脱敏。</div>`;
}

/* ---------------- settings ---------------- */
function themeCard(mode, label, description, iconName, current) {
  return `<button type="button" class="theme-card ${mode === current ? 'active' : ''}" data-theme-choice="${mode}">
    <span class="theme-icon">${icon(iconName)}</span>
    <span class="theme-copy"><strong>${esc(label)}</strong><small>${esc(description)}</small></span>
    <span class="theme-check">${icon('check')}</span>
  </button>`;
}
function settingsMetaRow(label, value) {
  return `<div class="meta-row"><span>${esc(label)}</span><b>${esc(value)}</b></div>`;
}
function fmtBytes(value) {
  const n = Number(value || 0);
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}
function sourceModeName(mode) {
  return ({ ssh_docker: 'SSH + Docker', ssh_psql: 'SSH + psql', local_psql: '本机 psql' })[mode] || '未配置';
}
function neutralBrand(value) {
  return String(value == null ? '' : value).replace(/SafeLine/gi, 'WAF').replace(/雷池/g, 'WAF');
}
function sourceStatus(s) {
  if (s && s.credential_error) return { cls: 'err', text: '凭据异常' };
  if (!s || !s.configured) return { cls: 'warn', text: '未配置' };
  if (s.schema_warnings && s.schema_warnings.length) return { cls: 'warn', text: '已连接 · 有兼容提示' };
  return { cls: 'ok', text: '已连接' };
}
function sourceCardHTML(s) {
  const src = (s && s.source) || {};
  const status = sourceStatus(src);
  const mode = src.mode || 'ssh_docker';
  const auth = src.auth || 'key';
  const pasted = !!src.ssh_key_pasted;
  const pwdPlaceholder = src.ssh_password_set ? '已保存密码 · 留空不修改' : '输入 SSH 密码';
  const keyHelp = pasted ? '已保存粘贴的私钥（加密）；粘贴新内容可替换，留空保留' : '可粘贴 OpenSSH / PEM 私钥；内容加密保存，优先于路径';
  return `<section class="panel settings-card source-card">
    <div class="panel-head"><div><h2>数据源</h2><p>只读连接 WAF PostgreSQL；保存后立即生效，可随时切换</p></div><div class="panel-head-side"><span class="status-pill ${status.cls}">${status.text}</span><a class="panel-link" href="/diagnostics">数据源诊断</a></div></div>
    <div class="panel-body">
      ${src.credential_error ? `<div class="inline-result err" style="margin-bottom:12px">${esc(src.credential_error)}</div>` : ''}
      <form id="source-form" class="settings-form" autocomplete="off">
        <div class="form-row three">
          <div class="field"><label for="src-mode">连接方式</label><select id="src-mode"><option value="ssh_docker" ${mode === 'ssh_docker' ? 'selected' : ''}>SSH + Docker（容器内 psql）</option><option value="ssh_psql" ${mode === 'ssh_psql' ? 'selected' : ''}>SSH + 主机 psql</option><option value="local_psql" ${mode === 'local_psql' ? 'selected' : ''}>本机 psql</option></select><span class="field-help">推荐 SSH + Docker，与容器化 WAF 部署方式一致</span></div>
          <div class="field"><label for="src-label">显示名称</label><input id="src-label" value="${esc(neutralBrand(src.label || ''))}" placeholder="例如：生产 WAF"></div>
          <div class="field"><label for="src-initial-days">初始回溯（天）</label><input id="src-initial-days" type="number" min="0" max="3650" value="${esc(String(src.initial_days == null ? 30 : src.initial_days))}"><span class="field-help">首次同步向前取多少天；之后走增量</span></div>
        </div>
        <div class="source-group" data-src-ssh>
          <div class="form-row three">
            <div class="field"><label for="src-host">SSH 主机</label><input id="src-host" value="${esc(src.ssh_host || '')}" placeholder="10.0.0.10 或 waf.example.com" autocomplete="off"></div>
            <div class="field"><label for="src-port">SSH 端口</label><input id="src-port" type="number" min="1" max="65535" value="${esc(String(src.ssh_port || 22))}"></div>
            <div class="field"><label for="src-user">SSH 用户</label><input id="src-user" value="${esc(src.ssh_user || 'root')}" autocomplete="username"></div>
          </div>
          <div class="form-row three">
            <div class="field"><label for="src-auth">认证方式</label><select id="src-auth"><option value="key" ${auth === 'key' ? 'selected' : ''}>私钥</option><option value="password" ${auth === 'password' ? 'selected' : ''}>密码</option></select></div>
            <div class="field" data-src-key><label for="src-key">私钥路径</label><input id="src-key" value="${esc(src.ssh_key || '')}" placeholder="${pasted ? '已使用粘贴私钥；改用路径请先清除' : '~/.ssh/id_rsa'}" autocomplete="off"><span class="field-help">运行工作台的系统用户可读；与粘贴内容同时存在时优先使用粘贴内容</span></div>
            <div class="field" data-src-password><label for="src-password">SSH 密码</label><input id="src-password" type="password" value="" placeholder="${esc(pwdPlaceholder)}" autocomplete="new-password"><span class="field-help">加密保存在本机；留空保留已保存密码</span></div>
          </div>
          <div class="form-row single" data-src-key>
            <div class="field">
              <label for="src-key-text">粘贴私钥内容</label>
              <textarea id="src-key-text" class="source-key-textarea" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autocomplete="off" spellcheck="false"></textarea>
              <span class="field-help">${keyHelp}</span>
            </div>
          </div>
          <div class="form-row" data-src-key-clear data-pasted="${pasted ? '1' : '0'}" ${pasted ? '' : 'hidden'}>
            <label class="checkline"><input type="checkbox" id="src-key-clear"> 清除已保存的私钥内容，改用路径</label>
          </div>
        </div>
        <div class="form-row three">
          <div class="field" data-src-docker><label for="src-container">PostgreSQL 容器名</label><input id="src-container" value="${esc(src.container || 'safeline-pg')}" placeholder="safeline-pg"></div>
          <div class="field"><label for="src-psql">psql 路径</label><input id="src-psql" value="${esc(src.psql_path || 'psql')}" placeholder="psql"></div>
          <div class="field"><label for="src-timeout">查询超时（秒）</label><input id="src-timeout" type="number" min="10" max="600" value="${esc(String(src.timeout || 120))}"></div>
        </div>
        <div class="form-row">
          <div class="field"><label for="src-db-user">数据库用户</label><input id="src-db-user" value="${esc(src.db_user || 'safeline-ce')}" autocomplete="off"></div>
          <div class="field"><label for="src-db-name">数据库名</label><input id="src-db-name" value="${esc(src.db_name || 'safeline-ce')}" autocomplete="off"></div>
          <div class="field"><label for="src-db-host">数据库主机（可选）</label><input id="src-db-host" value="${esc(src.db_host || '')}" placeholder="留空走默认 socket / 容器内 localhost"></div>
          <div class="field"><label for="src-db-port">数据库端口（可选）</label><input id="src-db-port" type="number" min="0" max="65535" value="${esc(String(src.db_port || 0))}"></div>
        </div>
        <div class="source-status"><span class="inline-result" id="src-test-result"></span><span class="field-help">工作台只发只读查询，不修改 WAF 表、索引或配置；数据库密码不会保存。</span></div>
        <div class="settings-actions"><button class="btn primary" id="src-save" type="submit">测试并保存</button><button class="btn" id="src-test-btn" type="button">仅测试连接</button><span class="field-help">切换数据源会二次确认并清空本地镜像；远端库不受影响</span></div>
      </form>
    </div>
  </section>`;
}
function sourcePayload() {
  const val = id => ($(id)?.value || '').trim();
  return {
    mode: val('#src-mode'),
    label: val('#src-label'),
    ssh_host: val('#src-host'),
    ssh_port: Number(val('#src-port') || 22),
    ssh_user: val('#src-user'),
    auth: val('#src-auth'),
    ssh_key: val('#src-key'),
    ssh_key_text: $('#src-key-text')?.value || '',
    ssh_key_clear: !!$('#src-key-clear')?.checked,
    ssh_password: $('#src-password')?.value || '',
    container: val('#src-container'),
    psql_path: val('#src-psql') || 'psql',
    db_user: val('#src-db-user'),
    db_name: val('#src-db-name'),
    db_host: val('#src-db-host'),
    db_port: Number(val('#src-db-port') || 0),
    initial_days: Number(val('#src-initial-days') || 30),
    timeout: Number(val('#src-timeout') || 120),
  };
}
function bindSource() {
  const form = $('#source-form');
  if (!form) return;
  const syncVisibility = () => {
    const mode = $('#src-mode').value;
    const auth = $('#src-auth').value;
    $$('[data-src-ssh]').forEach(el => { el.hidden = mode === 'local_psql'; });
    $$('[data-src-docker]').forEach(el => { el.hidden = mode !== 'ssh_docker'; });
    $$('[data-src-key]').forEach(el => { el.hidden = auth !== 'key'; });
    $$('[data-src-key-clear]').forEach(el => { el.hidden = auth !== 'key' || el.dataset.pasted !== '1'; });
    $$('[data-src-password]').forEach(el => { el.hidden = auth !== 'password'; });
  };
  $('#src-mode').addEventListener('change', syncVisibility);
  $('#src-auth').addEventListener('change', syncVisibility);
  syncVisibility();
  const showResult = (ok, text) => {
    const el = $('#src-test-result');
    el.className = 'inline-result ' + (ok ? 'ok' : 'err');
    el.textContent = text;
  };
  async function save(confirmRebuild) {
    const btn = $('#src-save');
    btn.disabled = true;
    try {
      const res = await postJSON('/api/source', { source: sourcePayload(), confirm_rebuild: !!confirmRebuild });
      showResult(true, res.message || '已保存');
      toast(res.message || '数据源已保存');
      setTimeout(() => renderRoute(), 600);
    } catch (e) {
      const data = e.data || {};
      if (data.requires_rebuild && !confirmRebuild) {
        const ok = window.confirm('数据源发生变化。\n\n原数据源：' + (data.old_label || '未配置') + '\n新数据源：' + (data.new_label || '') + '\n\n保存后会清空本地镜像（当前 ' + fmtNum(data.local_count || 0) + ' 条）并重新全量同步。生产库不会被修改，但本地历史需要重新同步。\n\n确认切换吗？');
        if (ok) return save(true);
        showResult(false, '已取消切换');
        return;
      }
      showResult(false, e.message);
      toast(e.message, true);
    } finally {
      btn.disabled = false;
    }
  }
  form.addEventListener('submit', evt => { evt.preventDefault(); save(false); });
  $('#src-test-btn').addEventListener('click', async evt => {
    const btn = evt.currentTarget;
    btn.disabled = true;
    showResult(true, '连接中…');
    try {
      const res = await postJSON('/api/source/test', { source: sourcePayload() });
      const p = res.probe || {};
      showResult(true, '连接成功 · PostgreSQL ' + (p.server_version || '—') + ' · schema ' + (p.schema_fingerprint || '—') + ' · ' + (p.elapsed_ms || 0) + ' ms');
    } catch (e) {
      showResult(false, e.message);
    } finally { btn.disabled = false; }
  });
}
async function renderSettings() {
  const data = await api('/api/settings');
  state.settings = data.settings;
  const s = data.settings;
  const ai = s.ai;
  const sync = (state.meta && state.meta.sync) || state.sync || {};
  const range = (state.meta && state.meta.range) || {};
  const last = sync.last || {};
  paintSync(sync);
  const keyPlaceholder = ai.api_key_set ? '已保存 ' + ai.api_key_masked + ' · 留空不修改' : '输入模型服务的 API Key';
  const statusClass = ai.enabled && ai.configured ? 'ok' : 'warn';
  const statusText = ai.enabled ? (ai.configured ? '已启用' : '配置不完整') : '未启用';
  $('#view').innerHTML = `<div class="fade settings-page">
    <div class="settings-head">
      <div><div class="section-kicker">Workspace</div><h2>工作台设置</h2><p>账号、界面、数据源与 AI 模型接口。配置只保存在本机。</p></div>
      <div class="settings-head-meta"><span class="status-pill ok">只读镜像</span><span>v${esc(s.system.app_version || '')}</span></div>
    </div>
    ${sourceCardHTML(s)}
    <div class="settings-grid">
      <div class="stack">
        <section class="panel settings-card">
          <div class="panel-head"><div><h2>账号安全</h2><p>修改后其他已登录会话立即失效</p></div></div>
          <div class="panel-body">
            <form id="password-form" class="settings-form" autocomplete="off">
              <div class="form-row three">
                <div class="field"><label for="pw-current">当前密码</label><input id="pw-current" name="current" type="password" autocomplete="current-password" required></div>
                <div class="field"><label for="pw-new">新密码</label><input id="pw-new" name="new" type="password" autocomplete="new-password" minlength="10" required><span class="field-help">至少 10 个字符</span></div>
                <div class="field"><label for="pw-confirm">确认新密码</label><input id="pw-confirm" name="confirm" type="password" autocomplete="new-password" minlength="10" required></div>
              </div>
              <div class="settings-actions"><button class="btn primary" type="submit">更新密码</button><span class="field-help">账号 ${esc(s.account.username)}</span></div>
            </form>
          </div>
        </section>
        <section class="panel settings-card">
          <div class="panel-head"><div><h2>外观</h2><p>主题保存在服务端，并在本机缓存以避免闪烁</p></div></div>
          <div class="panel-body">
            <div class="theme-cards" id="theme-cards">
              ${themeCard('light', '日间', '浅色内容区，适合演示与打印', 'sun', s.theme)}
              ${themeCard('dark', '夜间', '深色界面，适合值班与长时间查看', 'moon', s.theme)}
              ${themeCard('system', '跟随系统', '随操作系统的深浅色设置切换', 'monitor', s.theme)}
            </div>
            <div class="settings-actions"><button class="btn" id="save-theme" type="button">保存外观</button><span class="field-help">顶部按钮可快速切换日间 / 夜间</span></div>
          </div>
        </section>
        <section class="panel settings-card">
          <div class="panel-head"><div><h2>系统信息</h2><p>本地镜像与运行状态</p></div></div>
          <div class="panel-body"><div class="meta-list">
            ${settingsMetaRow('应用版本', s.system.app_version || '—')}
            ${settingsMetaRow('镜像事件', fmtNum(sync.db_count || 0) + ' 条')}
            ${settingsMetaRow('最近同步', last.finished_at ? fmtFull(last.finished_at) : '等待首次同步')}
            ${settingsMetaRow('数据区间', (range.min_ts ? fmtFull(range.min_ts) : '—') + ' 至 ' + (range.max_ts ? fmtFull(range.max_ts) : '—'))}
            ${settingsMetaRow('同步方式', 'SSH + 只读 COPY，每 5 分钟增量')}
          </div></div>
        </section>
      </div>
      <div class="stack">
        <section class="panel settings-card">
          <div class="panel-head"><div><h2>AI 模型</h2><p>通用 OpenAI 兼容接口，用于生成安全研判</p></div><div class="panel-head-side"><span class="status-pill ${statusClass}">${statusText}</span></div></div>
          <div class="panel-body">
            <form id="ai-form" class="settings-form" autocomplete="off">
              <label class="switch-row"><span class="switch"><input id="ai-enabled" type="checkbox" ${ai.enabled ? 'checked' : ''}><i></i></span><span><b>启用 AI 研判</b><small>关闭后不会向模型发送任何数据</small></span></label>
              <div class="field"><label for="ai-base-url">模型地址</label><input id="ai-base-url" value="${esc(ai.base_url)}" placeholder="https://api.openai.com/v1" autocomplete="url"><span class="field-help">填到 /v1 即可，工作台会自动拼接 /chat/completions</span></div>
              <div class="field"><label for="ai-model">模型名</label><input id="ai-model" value="${esc(ai.model)}" placeholder="gpt-4o-mini / qwen-plus / 本地模型名"></div>
              <div class="field"><label for="ai-key">API Key</label><input id="ai-key" type="password" value="" placeholder="${esc(keyPlaceholder)}" autocomplete="new-password"><span class="field-help">留空保留已保存的 Key；服务端只回传掩码</span>${ai.api_key_error ? `<span class="inline-result err">${esc(ai.api_key_error)}</span>` : ''}</div>
              ${ai.api_key_set ? '<div class="field"><label class="checkline"><input id="ai-key-clear" type="checkbox"> 清除已保存的 API Key</label><span class="field-help">清除后 AI 研判会因缺少 Key 而停止</span></div>' : ''}
              <div class="form-row">
                <div class="field"><label for="ai-temperature">温度</label><input id="ai-temperature" type="number" min="0" max="2" step="0.1" value="${esc(String(ai.temperature))}"><span class="field-help">0–2，研判建议 0.2</span></div>
                <div class="field"><label for="ai-max-tokens">最大输出</label><input id="ai-max-tokens" type="number" min="64" max="${esc(String(ai.max_tokens_limit || 262144))}" step="1" value="${esc(String(ai.max_tokens))}"><span class="field-help">tokens，默认 16384，上限 262144</span></div>
              </div>
              <div class="form-row">
                <div class="field"><label for="ai-reasoning-effort">思考深度</label><select id="ai-reasoning-effort">
                  <option value="low" ${ai.reasoning_effort === 'low' ? 'selected' : ''}>low（默认，最快）</option>
                  <option value="medium" ${ai.reasoning_effort === 'medium' ? 'selected' : ''}>medium</option>
                  <option value="high" ${ai.reasoning_effort === 'high' ? 'selected' : ''}>high（最慢）</option>
                </select><span class="field-help">reasoning_effort；越高越慢，费用越高</span></div>
                <div class="field"><label for="ai-timeout">超时时间</label><input id="ai-timeout" type="number" min="${esc(String(ai.timeout_min || 5))}" max="${esc(String(ai.timeout_max || 1800))}" step="1" value="${esc(String(ai.timeout_seconds || 120))}"><span class="field-help">秒，默认 120；范围 5–1800</span></div>
              </div>
              <label class="switch-row"><span class="switch"><input id="ai-raw-samples" type="checkbox" ${ai.send_raw_samples ? 'checked' : ''}><i></i></span><span><b>发送原始请求样本（脱敏）</b><small>默认关闭。开启后最多 6 条高风险事件的 payload / 请求体 / 响应体片段会发送到外部模型，先脱敏再截断；只作线索，不作为证据。</small></span></label>
              <div class="settings-actions"><button class="btn primary" id="ai-save" type="submit">保存配置</button><button class="btn" id="ai-test-btn" type="button">测试连接</button><span class="inline-result" id="ai-test-result"></span></div>
            </form>
            <div class="note-box" id="ai-raw-note">${ai.send_raw_samples ? '已开启原始样本：最多 6 条脱敏片段会发送到外部模型，可能包含个人信息；仅在可信模型/合规环境使用。' : 'AI 研判只发送聚合统计（事件数、类型、站点、来源 IP、规则与趋势），不发送请求体、请求头或 payload。'}模型输出为辅助结论，需人工复核。</div>
          </div>
        </section>
      </div>
    </div>
  </div>`;
  bindSettings(s);
  bindSource();
}
function bindSettings(s) {
  let selectedTheme = s.theme;
  const rawToggle = $('#ai-raw-samples');
  if (rawToggle) {
    const refreshRawNote = () => {
      const note = $('#ai-raw-note');
      if (!note) return;
      note.textContent = rawToggle.checked
        ? '已开启原始样本：最多 6 条脱敏片段会发送到外部模型，可能包含个人信息；仅在可信模型/合规环境使用。模型输出为辅助结论，需人工复核。'
        : 'AI 研判只发送聚合统计（事件数、类型、站点、来源 IP、规则与趋势），不发送请求体、请求头或 payload。模型输出为辅助结论，需人工复核。';
    };
    rawToggle.addEventListener('change', refreshRawNote);
  }
  const cards = $$('#theme-cards [data-theme-choice]');
  cards.forEach(card => card.addEventListener('click', () => {
    selectedTheme = card.dataset.themeChoice;
    cards.forEach(c => c.classList.toggle('active', c === card));
  }));
  $('#save-theme').addEventListener('click', async evt => {
    const btn = evt.currentTarget;
    btn.disabled = true;
    try {
      const res = await postJSON('/api/settings', { theme: selectedTheme });
      state.settings = res.settings;
      applyTheme(res.settings.theme);
      toast('外观已保存');
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; }
  });
  $('#password-form').addEventListener('submit', async evt => {
    evt.preventDefault();
    const form = evt.currentTarget;
    const btn = form.querySelector('button[type=submit]');
    const fd = new FormData(form);
    btn.disabled = true;
    try {
      await postJSON('/api/settings/password', { current: String(fd.get('current') || ''), new: String(fd.get('new') || ''), confirm: String(fd.get('confirm') || '') });
      form.reset();
      toast('密码已更新，其他会话已失效');
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; }
  });
  $('#ai-form').addEventListener('submit', async evt => {
    evt.preventDefault();
    const btn = $('#ai-save');
    btn.disabled = true;
    try {
      const res = await postJSON('/api/settings', {
        theme: selectedTheme,
        ai: {
          enabled: $('#ai-enabled').checked,
          base_url: $('#ai-base-url').value.trim(),
          model: $('#ai-model').value.trim(),
          api_key: $('#ai-key').value.trim(),
          clear_api_key: !!$('#ai-key-clear')?.checked,
          temperature: Number($('#ai-temperature').value),
          max_tokens: Number($('#ai-max-tokens').value),
          reasoning_effort: $('#ai-reasoning-effort').value,
          timeout_seconds: Number($('#ai-timeout').value),
          send_raw_samples: $('#ai-raw-samples').checked,
        },
      });
      state.settings = res.settings;
      $('#ai-key').value = '';
      $('#ai-key').placeholder = res.settings.ai.api_key_set ? '已保存 ' + res.settings.ai.api_key_masked + ' · 留空不修改' : '输入模型服务的 API Key';
      $('#ai-max-tokens').value = res.settings.ai.max_tokens;
      $('#ai-reasoning-effort').value = res.settings.ai.reasoning_effort;
      $('#ai-timeout').value = res.settings.ai.timeout_seconds;
      $('#ai-raw-samples').checked = !!res.settings.ai.send_raw_samples;
      toast('AI 配置已保存');
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; }
  });
  $('#ai-test-btn').addEventListener('click', async evt => {
    const btn = evt.currentTarget;
    const result = $('#ai-test-result');
    btn.disabled = true;
    result.className = 'inline-result';
    result.textContent = '连接中…';
    try {
      const res = await postJSON('/api/ai/test', {
        base_url: $('#ai-base-url').value.trim(),
        model: $('#ai-model').value.trim(),
        api_key: $('#ai-key').value.trim(),
      });
      result.className = 'inline-result ok';
      result.textContent = '连接成功 · ' + res.model + ' · ' + res.latency_ms + ' ms';
    } catch (e) {
      result.className = 'inline-result err';
      result.textContent = e.message;
    } finally { btn.disabled = false; }
  });
}

/* ---------------- AI analysis ---------------- */
function aiMetaHTML(meta, base) {
  const m = meta || {};
  const b = base || {};
  const items = [
    ['模型', m.model || b.model || '—'],
    ['耗时', m.latency_ms ? fmtNum(m.latency_ms) + ' ms' : '—'],
    ['事件数', m.events != null ? fmtNum(m.events) : '—'],
    ['时间范围', m.range_label || b.range_label || '—'],
    ['生成时间', b.created_at ? fmtFull(b.created_at) : '—'],
  ];
  return '<div class="ai-meta-grid">' + items.map(x => `<div><span>${esc(x[0])}</span><b>${esc(String(x[1]))}</b></div>`).join('') + '</div>';
}
function aiEmptyHTML() {
  return `<div class="panel ai-empty"><div class="empty-icon">${icon('ai')}</div><strong>尚未生成研判</strong><p>选择一个时间范围，补充关注点，然后生成。结果只基于本地只读聚合统计；生成后会保存为按时间排列的历史卡片，可随时展开回看。</p></div>`;
}
function aiFactLabel(fact) {
  if (!fact) return '';
  const isList = Array.isArray(fact.value);
  const value = isList
    ? (fact.value.length + ' 项' + (fact.coverage != null ? '，覆盖 ' + (Math.round(fact.coverage * 1000) / 10) + '%' : ''))
    : (fact.value == null ? '' : String(fact.value));
  return (fact.label || fact.id) + (value ? ' = ' + value + (!isList && fact.unit ? ' ' + fact.unit : '') : '');
}
function aiEvidenceChips(ids, facts) {
  if (!ids) return '';
  const list = Array.isArray(ids) ? ids : [ids];
  return list.filter(Boolean).map(id => {
    const fact = (facts || []).find(x => x.id === id);
    const title = fact ? aiFactLabel(fact) : ('证据编号 ' + id + '（历史报告未保存事实快照）');
    return `<span class="evidence-chip" title="${esc(title)}">${esc(id)}</span>`;
  }).join('');
}
function aiCoverageHTML(meta) {
  meta = meta || {};
  const detail = meta.coverage_detail || {};
  const cov = meta.coverage || {};
  const order = [['attack_type', '类型'], ['host', '站点'], ['host_segment', '站点+首段'], ['src_ip', '来源'], ['rule', '规则'], ['url', 'URL'], ['url_template', 'URL模板']];
  const items = order.map(([key, label]) => {
    const d = detail[key] || {};
    const pct = d.coverage != null ? d.coverage : cov[key];
    if (pct == null) return '';
    const sample = d.denominator ? `<em>${fmtNum(d.n)}/${fmtNum(d.denominator)}</em>` : '';
    return `<span class="coverage-item"><b>${label}</b> ${Math.round(pct * 1000) / 10}%${sample}</span>`;
  }).filter(Boolean);
  if (!items.length) return '';
  return `<div class="coverage-strip"><span class="coverage-label">事实覆盖率</span>${items.join('')}</div>`;
}
function aiFreshnessHTML(meta) {
  meta = meta || {};
  const f = meta.freshness || {};
  const ts = f.last_ts || meta.data_end;
  if (!ts && f.data_age_seconds == null) return '';
  let age = f.data_age_seconds;
  if (age == null && ts) age = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  let ageText = '';
  if (age != null) {
    if (age < 60) ageText = Math.max(0, Math.round(age)) + ' 秒前';
    else if (age < 3600) ageText = Math.floor(age / 60) + ' 分钟前';
    else if (age < 86400) ageText = Math.floor(age / 3600) + ' 小时前';
    else ageText = Math.floor(age / 86400) + ' 天前';
  }
  const stale = !!(f.stale || (age != null && age > 1800));
  return `<div class="ai-freshness${stale ? ' warn' : ''}">数据截至：${esc(ts ? fmtFull(ts) : '—')}${ageText ? ' · ' + esc(ageText) : ''}${stale ? ' · 已超过 30 分钟' : ''}</div>`;
}
function aiBoundaryHTML(meta) {
  meta = meta || {};
  const baseline = meta.baseline || {};
  const novelty = meta.novelty || {};
  const bits = [];
  if (baseline.available) bits.push('环比可用');
  else if (baseline.reason) bits.push('环比不可用：' + baseline.reason);
  if (novelty.available) bits.push('新增实体可用');
  else if (novelty.reason) bits.push('新增实体不可用：' + novelty.reason);
  if (!bits.length) return '';
  return `<div class="ai-freshness">数据边界：${esc(bits.join(' · '))}</div>`;
}
function reportBodyHTML(report, meta, base, innerOnly = false) {
  report = report || {};
  meta = meta || {};
  base = base || {};
  const facts = meta.facts || [];
  const findings = (report.findings || []).map(item => {
    const ids = item.evidence_ids || [];
    const chips = aiEvidenceChips(ids, facts);
    const legacy = !item.kind && !ids.length;
    const kind = legacy ? '' : (item.kind === 'fact' ? '事实' : '推断');
    const strength = item.evidence_strength ? ({ high: '高', medium: '中', low: '低' }[item.evidence_strength] || item.evidence_strength) : '';
    const metrics = (item.metrics || []).map(m => {
      const fact = facts.find(x => x.id === m.fact_id);
      return `${aiEvidenceChips([m.fact_id], facts)}${fact ? ' ' + esc(aiFactLabel(fact)) : ''}`;
    }).filter(Boolean).join(' ');
    return `<article class="finding"><div class="finding-head"><span class="finding-mark"></span><h3>${esc(item.title || '发现')}</h3>${kind ? `<span class="kind-badge ${item.kind === 'fact' ? 'fact' : 'inference'}">${kind}</span>` : ''}${strength ? `<span class="strength-badge ${esc(item.evidence_strength)}">证据完整度 ${esc(strength)}</span>` : ''}</div>${item.detail ? `<p>${esc(item.detail)}</p>` : ''}${item.evidence || chips ? `<div class="evidence"><span>证据</span>${item.evidence ? esc(item.evidence) : ''}${chips ? ` <span class="evidence-chips">${chips}</span>` : ''}${legacy ? ' <span class="legacy-note">旧报告，无证据编号</span>' : ''}${metrics ? ` <span class="metric-line">指标：${metrics}</span>` : ''}</div>` : ''}</article>`;
  }).join('');
  const order = { P0: 0, P1: 1, P2: 2 };
  const recommendations = (report.recommendations || []).slice().sort((a, b) => (order[a.priority] ?? 9) - (order[b.priority] ?? 9)).map(item => `<div class="recommendation"><span class="priority ${String(item.priority || 'P2').toLowerCase()}">${esc(item.priority || 'P2')}</span><div><strong>${esc(item.action || '')}</strong>${item.reason ? `<p>${esc(item.reason)}</p>` : ''}${item.evidence ? `<div class="evidence-chips">${aiEvidenceChips(item.evidence, facts)}</div>` : ''}</div></div>`).join('');
  const caveats = (report.caveats || []).map(x => {
    const text = typeof x === 'string' ? x : (x && x.text) || '';
    const chips = x && x.evidence ? aiEvidenceChips(x.evidence, facts) : '';
    return `<li>${esc(text)}${chips ? ` <span class="evidence-chips">${chips}</span>` : ''}</li>`;
  }).join('');
  const summaryChips = aiEvidenceChips(report.summary_evidence, facts);
  const raw = report.raw_text ? `<details class="raw ai-raw"><summary>查看模型原文（非结构化）</summary><pre class="code">${esc(report.raw_text)}</pre></details>` : '';
  const body = `${aiMetaHTML(meta, base)}
    ${aiFreshnessHTML(meta)}
    ${aiBoundaryHTML(meta)}
    ${aiCoverageHTML(meta)}
    <div class="ai-summary"><div class="section-kicker">摘要</div><p>${esc(report.summary || '模型未给出摘要。')}</p>${summaryChips ? `<div class="summary-evidence">摘要证据 ${summaryChips}</div>` : ''}</div>
    <section class="ai-block"><div class="ai-block-head"><h3>发现</h3><span>${fmtNum((report.findings || []).length)} 条</span></div>${findings || '<div class="ai-none">模型未返回结构化发现。</div>'}</section>
    <section class="ai-block"><div class="ai-block-head"><h3>建议</h3><span>${fmtNum((report.recommendations || []).length)} 条</span></div>${recommendations || '<div class="ai-none">模型未返回结构化建议。</div>'}</section>
    ${caveats ? `<section class="ai-block"><div class="ai-block-head"><h3>不确定性</h3><p class="ai-caveat-intro">以下为模型对输入数据边界的说明，不是攻击结论。</p></div><ul class="caveat-list">${caveats}</ul></section>` : ''}
    ${raw}`;
  if (innerOnly) return body;
  return `<div class="panel ai-report">
    <div class="ai-report-head"><div><div class="section-kicker">Assisted analysis</div><h2>研判结果</h2><p>${esc(base.range_label || meta.range_label || '')}</p></div><span class="status-pill ok">${esc(meta.model || base.model || '模型')}</span></div>
    ${body}
  </div>`;
}
function aiRangeLabel(key) {
  return ({ '24h': '最近 24 小时', '7d': '最近 7 天', '30d': '最近 30 天', all: '全部数据' })[key] || '全部数据';
}
function fmtElapsed(ms) {
  const total = Math.max(0, Math.round((ms || 0) / 1000));
  return String(Math.floor(total / 60)).padStart(2, '0') + ':' + String(total % 60).padStart(2, '0');
}
function aiRunningHTML(st) {
  st = st || {};
  const label = st.range_label || aiRangeLabel(st.range_key);
  return `<div class="panel ai-running" id="ai-running-panel">
    <div class="ai-running-head"><span class="spinner"></span><div><strong>正在生成研判…</strong><p>开始于 ${esc(st.started_at ? fmtFull(st.started_at) : '刚刚')} · ${esc(label)}${st.events ? ' · ' + fmtNum(st.events) + ' 事件' : ''}</p></div><span class="ai-running-elapsed" id="ai-running-elapsed">${esc(fmtElapsed(st.elapsed_ms))}</span></div>
    ${st.focus ? `<div class="ai-running-focus">关注点：${esc(st.focus)}</div>` : ''}
    <p class="ai-running-hint">可以切换到其他页面，回来后仍会显示生成状态；完成后结果会保存为下方历史卡片。</p>
  </div>`;
}
function aiHistoryCardHTML(item, index) {
  const tags = [];
  if (item.findings) tags.push(`<span>${fmtNum(item.findings)} 条发现</span>`);
  if (item.recommendations) tags.push(`<span>${fmtNum(item.recommendations)} 条建议</span>`);
  if (item.caveats) tags.push(`<span>${fmtNum(item.caveats)} 条边界说明</span>`);
  const meta = [item.range_label || '', item.events != null ? fmtNum(item.events) + ' 事件' : ''].filter(Boolean).join(' · ');
  return `<details class="ai-history-card" data-report-id="${esc(String(item.id))}"${index === 0 ? ' open' : ''}>
    <summary class="ai-history-summary">
      <span class="ai-history-time"><strong>${esc(fmtFull(item.created_at))}</strong><em>${esc(meta)}</em></span>
      <span class="ai-history-main"><span class="ai-history-snippet">${esc((item.summary || '模型未给出摘要。').slice(0, 300))}</span><span class="ai-history-tags">${tags.join('')}${item.focus ? `<span class="ai-history-focus">关注：${esc(item.focus)}</span>` : ''}</span></span>
      <span class="ai-history-chevron" aria-hidden="true"></span>
    </summary>
    <div class="ai-history-body" data-loaded="0"><div class="ai-history-loading"><span class="spinner tiny"></span>展开后加载完整报告…</div></div>
  </details>`;
}
function aiHistoryHTML(reports) {
  reports = reports || [];
  if (!reports.length) return aiEmptyHTML();
  const groups = [];
  const byDay = new Map();
  reports.forEach(item => {
    const day = aiDayFmt.format(new Date(item.created_at * 1000));
    if (!byDay.has(day)) { byDay.set(day, []); groups.push(day); }
    byDay.get(day).push(item);
  });
  return `<section class="ai-history">
    <div class="ai-history-head"><div><div class="section-kicker">History</div><h2>历史研判</h2><p>每次点击生成都会保存一张卡片，按生成时间倒序排列。</p></div><span>${fmtNum(reports.length)} 条 · 保留最近 40 条</span></div>
    ${groups.map(day => `<div class="ai-history-group"><div class="ai-history-day"><span>${esc(day)}</span><em>${fmtNum(byDay.get(day).length)} 条</em></div>${byDay.get(day).map(aiHistoryCardHTML).join('')}</div>`).join('')}
  </section>`;
}
async function loadAIReport(card) {
  if (!card || !card.open) return;
  const body = $('.ai-history-body', card);
  if (!body || body.dataset.loaded === '1') return;
  body.dataset.loaded = '1';
  body.innerHTML = '<div class="ai-history-loading"><span class="spinner tiny"></span>加载完整报告…</div>';
  try {
    const res = await api('/api/ai/report/' + encodeURIComponent(card.dataset.reportId));
    const row = res.report || {};
    body.innerHTML = reportBodyHTML(row.report, row.meta || {}, row, true);
  } catch (e) {
    body.dataset.loaded = '0';
    body.innerHTML = `<div class="ai-none">加载失败：${esc(e.message)}</div>`;
  }
}
function bindAIHistory() {
  $$('.ai-history-card').forEach(card => {
    card.addEventListener('toggle', () => { if (card.open) loadAIReport(card); });
  });
  const first = $('.ai-history-card[open]');
  if (first) loadAIReport(first);
}
function stopAIPolling() {
  if (aiPollTimer) { clearTimeout(aiPollTimer); aiPollTimer = 0; }
}
function scheduleAIPoll() {
  stopAIPolling();
  if (state.route !== 'ai') return;
  aiPollTimer = setTimeout(pollAIStatus, 1800);
}
function updateAIRunning(st) {
  const box = $('#ai-running');
  if (box) box.innerHTML = aiRunningHTML(st);
  const btn = $('#ai-generate');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner tiny"></span>生成中…'; }
  const status = $('#ai-status');
  if (status) status.textContent = '正在生成…';
}
async function pollAIStatus() {
  aiPollTimer = 0;
  if (state.route !== 'ai') return;
  try {
    const res = await api('/api/ai/status');
    const st = res.status || {};
    if (st.running) {
      updateAIRunning(st);
      scheduleAIPoll();
      return;
    }
    if (state.aiBusy) { scheduleAIPoll(); return; }
    await renderAI();
  } catch (e) {
    if (state.route === 'ai') scheduleAIPoll();
  }
}
async function renderAI() {
  const [settingsRes, reportsRes, statusRes] = await Promise.all([
    api('/api/settings'), api('/api/ai/reports'), api('/api/ai/status')
  ]);
  state.settings = settingsRes.settings;
  const ai = state.settings.ai;
  const configured = !!(ai.enabled && ai.configured);
  const reports = reportsRes.reports || [];
  const status = statusRes.status || {};
  const running = !!status.running;
  const busy = running || state.aiBusy;
  paintSync((state.meta && state.meta.sync) || state.sync);
  const ranges = [['24h', '24 小时'], ['7d', '7 天'], ['30d', '30 天'], ['all', '全部']];
  const rangeButtons = ranges.map(x => `<button type="button" data-ai-range="${x[0]}" class="${state.aiRange === x[0] ? 'active' : ''}">${x[1]}</button>`).join('');
  const rawFoot = ai.send_raw_samples
    ? '已开启原始样本：最多 6 条脱敏片段会发送到外部模型'
    : '只发送聚合统计，不发送请求体、请求头或 payload';
  $('#view').innerHTML = `<div class="fade ai-page">
    <div class="ai-head"><div><div class="section-kicker">Assisted analysis</div><h2>辅助研判</h2><p>把当前范围的聚合统计交给已配置模型，生成风险摘要、发现与处置建议。每次生成都会保存到历史卡片。</p></div><div class="ai-head-side"><span class="status-pill ${configured ? 'ok' : 'warn'}">${configured ? '模型已就绪' : '模型未就绪'}</span>${configured ? `<span class="ai-model-name">${esc(ai.model)}</span>` : `<a class="panel-link" href="/settings">去设置</a>`}</div></div>
    ${configured ? '' : `<div class="panel ai-gate"><div class="ai-gate-icon">${icon('settings')}</div><div><strong>还没有可用的模型配置</strong><p>在设置中填写 OpenAI 兼容的模型地址、模型名和 API Key，并启用 AI 研判。未启用前不会发送任何数据。</p></div><a class="btn primary" href="/settings">配置模型</a></div>`}
    <section class="panel ai-controls">
      <div class="ai-control-row"><div class="ai-range" id="ai-range" role="group" aria-label="研判时间范围">${rangeButtons}</div><button class="btn primary" id="ai-generate" type="button" ${configured && !busy ? '' : 'disabled'}>${busy ? '<span class="spinner tiny"></span>生成中…' : icon('ai') + '生成研判'}</button></div>
      <div class="field"><label for="ai-focus">关注点（可选）</label><input id="ai-focus" maxlength="500" placeholder="例如：优先看高危来源、重复命中的站点，以及规则是否需要调整"></div>
      <div class="ai-control-foot"><span>${rawFoot}</span><span id="ai-status">${busy ? '正在生成…' : reports.length ? '最近生成 ' + fmtFull(reports[0].created_at) : '尚未生成'}</span></div>
    </section>
    <div id="ai-running">${running ? aiRunningHTML(status) : ''}</div>
    <div id="ai-history">${aiHistoryHTML(reports)}</div>
  </div>`;
  bindAI(configured, busy);
  bindAIHistory();
  if (running) scheduleAIPoll(); else stopAIPolling();
}
function bindAI(configured, busy) {
  $$('#ai-range [data-ai-range]').forEach(btn => btn.addEventListener('click', () => {
    state.aiRange = btn.dataset.aiRange;
    $$('#ai-range [data-ai-range]').forEach(b => b.classList.toggle('active', b === btn));
  }));
  const generate = $('#ai-generate');
  if (configured && !busy) generate.addEventListener('click', runAI);
}
async function runAI() {
  if (state.aiBusy) return;
  const btn = $('#ai-generate');
  const status = $('#ai-status');
  const focus = $('#ai-focus') ? $('#ai-focus').value.trim() : '';
  state.aiBusy = true;
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner tiny"></span>生成中…'; }
  if (status) status.textContent = '正在调用模型…';
  const box = $('#ai-running');
  if (box) box.innerHTML = aiRunningHTML({ started_at: Math.floor(Date.now() / 1000), range_key: state.aiRange, focus });
  scheduleAIPoll();
  try {
    await postJSON('/api/ai/analyze', { range: state.aiRange, focus });
    state.aiBusy = false;
    if (state.route === 'ai') { await renderAI(); toast('研判已生成'); }
  } catch (e) {
    state.aiBusy = false;
    if (state.route === 'ai') { toast(e.message, true); await renderAI(); }
  } finally {
    state.aiBusy = false;
    if (state.route === 'ai') {
      const b = $('#ai-generate');
      if (b && b.disabled) { b.disabled = false; b.innerHTML = icon('ai') + '生成研判'; }
    }
  }
}
/* ---------------- diagnostics ---------------- */
function diagColumns(cols) {
  const names = Object.entries(cols || {});
  if (!names.length) return '<span class="muted">未探测到列</span>';
  return '<details class="schema-details"><summary>查看列名与类型（' + names.length + ' 列）</summary><div class="schema-cols">' + names.map(([name, meta]) => '<span class="schema-col"><b>' + esc(name) + '</b><small>' + esc((meta && meta.type) || '') + '</small></span>').join('') + '</div></details>';
}
function diagSourceRow(label, value, mono) {
  return '<div class="meta-row"><span>' + esc(label) + '</span><b' + (mono ? ' class="mono"' : '') + '>' + esc(value == null || value === '' ? '—' : value) + '</b></div>';
}
async function renderDiagnostics() {
  const data = await api('/api/diagnostics');
  const src = data.source || {};
  const schema = data.schema || {};
  const local = data.local || {};
  const sync = data.sync || {};
  const st = sourceStatus(src);
  const warnings = data.warnings || [];
  const runs = (sync.runs || []).map(run => {
    const cls = run.status === 'success' ? 'ok' : run.status === 'error' ? 'err' : 'warn';
    return '<tr><td class="mono">' + esc(fmtFull(run.finished_at || run.started_at)) + '</td><td><span class="status-pill ' + cls + '">' + esc(run.status || '—') + '</span></td><td>' + fmtNum(run.rows || 0) + '</td><td class="mono">' + esc(run.max_source_id == null ? '—' : run.max_source_id) + '</td><td class="mono">' + esc(run.max_ts ? fmtFull(run.max_ts) : '—') + '</td><td class="diag-error" title="' + esc(run.error || '') + '">' + esc((run.error || '').slice(0, 120)) + '</td></tr>';
  }).join('');
  const types = (local.types || []).slice(0, 12).map(t => '<span class="chip">' + esc(t.name) + ' · ' + fmtNum(t.n) + '</span>').join('');
  const actions = (local.actions || []).map(a => '<span class="chip">' + esc(a.name) + ' · ' + fmtNum(a.n) + '</span>').join('');
  $('#view').innerHTML = '<div class="fade diagnostics-page">' +
    '<div class="settings-head"><div><div class="section-kicker">Data source</div><h2>数据源诊断</h2><p>确认连接、只读会话、schema 兼容性与本地镜像状态。</p></div><div class="settings-head-meta"><button class="btn" id="diag-rebuild" type="button">重建本地镜像</button><span class="status-pill ' + st.cls + '">' + st.text + '</span><span>v' + esc(data.app_version || '') + '</span></div></div>' +
    (warnings.length ? '<section class="panel diag-warnings"><div class="panel-head"><div><h2>需要注意</h2><p>不阻断使用，但会影响数据完整性或新鲜度</p></div><span class="status-pill warn">' + fmtNum(warnings.length) + ' 项</span></div><div class="panel-body"><ul class="caveat-list">' + warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div></section>' : '') +
    '<div class="grid grid-2">' +
      '<section class="panel"><div class="panel-head"><div><h2>连接</h2><p>只读会话 · ' + esc(sourceModeName(src.mode)) + '</p></div><div class="panel-head-side"><button class="btn" id="diag-probe" type="button">重新探测 schema</button></div></div><div class="panel-body"><div class="meta-list">' +
        diagSourceRow('名称', neutralBrand(src.label)) + diagSourceRow('SSH', src.ssh_host ? (src.ssh_user + '@' + src.ssh_host + ':' + src.ssh_port) : '—', true) + diagSourceRow('认证', src.auth === 'password' ? '密码（加密保存）' : '私钥') + diagSourceRow('SSH 私钥', (src.ssh_key_pasted ? '已粘贴（加密）' : src.ssh_key), true) + diagSourceRow('容器 / psql', src.mode === 'ssh_docker' ? ((src.container || 'safeline-pg') + ' / ' + (src.psql_path || 'psql')) : (src.psql_path || 'psql'), true) + diagSourceRow('数据库', src.db_user + ' @ ' + (src.db_host || '默认') + (src.db_port ? ':' + src.db_port : '') + ' / ' + src.db_name, true) + diagSourceRow('PostgreSQL', src.version || schema.server_version) + diagSourceRow('最近探测', src.tested_at ? fmtFull(src.tested_at) : '尚未探测') + diagSourceRow('数据源指纹', src.fingerprint, true) +
      '</div></div></section>' +
      '<section class="panel"><div class="panel-head"><div><h2>表结构</h2><p>schema 指纹 ' + esc(schema.fingerprint || src.schema_fingerprint || '—') + '</p></div></div><div class="panel-body"><div class="schema-block"><div class="schema-title"><b>检测日志表</b><span>' + esc(schema.tables && schema.tables.basic ? '存在' : '缺失') + '</span></div>' + diagColumns(schema.columns && schema.columns.basic) + '</div><div class="schema-block"><div class="schema-title"><b>请求上下文表</b><span>' + esc(schema.tables && schema.tables.detail ? '存在' : '缺失') + '</span></div>' + diagColumns(schema.columns && schema.columns.detail) + '</div><div class="note-box">可选列缺失会自动填空，不阻塞同步；必需列缺失会拒绝连接。schema 指纹会随数据源保存；重新探测会更新。</div></div></section>' +
    '</div>' +
    '<div class="grid grid-2">' +
      '<section class="panel"><div class="panel-head"><div><h2>本地镜像</h2><p>SQLite 只读镜像，不接触生产库</p></div></div><div class="panel-body"><div class="meta-list">' +
        diagSourceRow('事件数', fmtNum(local.events || 0)) + diagSourceRow('数据区间', (local.min_ts ? fmtFull(local.min_ts) : '—') + ' 至 ' + (local.max_ts ? fmtFull(local.max_ts) : '—')) + diagSourceRow('最新事件', local.lag_seconds == null ? '等待同步' : fmtLag(local.lag_seconds)) + diagSourceRow('响应头覆盖', fmtNum(local.rsp_header_rows || 0) + ' 条 · ' + fmtPct(local.rsp_header_pct || 0)) + diagSourceRow('响应体覆盖', fmtNum(local.rsp_body_rows || 0) + ' 条 · ' + fmtPct(local.rsp_body_pct || 0)) + diagSourceRow('本地数据库', fmtBytes(local.db_bytes || 0), true) +
      '</div><div class="chip-row">' + (types || '<span class="muted">暂无类型</span>') + '</div><div class="chip-row">' + (actions || '') + '</div></div></section>' +
      '<section class="panel"><div class="panel-head"><div><h2>同步历史</h2><p>最近 12 次 · 失败会保留错误</p></div></div><div class="panel-body tight"><div class="table-scroll"><table class="logs diag-table"><thead><tr><th>时间</th><th>状态</th><th>行数</th><th>游标</th><th>水位</th><th>错误</th></tr></thead><tbody>' + (runs || '<tr><td colspan="6" class="muted">暂无同步记录</td></tr>') + '</tbody></table></div></div></section>' +
    '</div>' +
    '<div class="note-box">工作台通过 SSH 进入 WAF 主机，以 <b>default_transaction_read_only=on</b> 会话执行 <b>COPY (SELECT …)</b>。它不会创建角色、索引、表或修改任何配置；生产数据库密码不会保存在工作台。</div>' +
  '</div>';
  const rebuild = $('#diag-rebuild');
  if (rebuild) rebuild.addEventListener('click', async evt => {
    const btn = evt.currentTarget;
    if (!window.confirm('重建会清空本地镜像（' + fmtNum(local.events || 0) + ' 条事件及 AI 报告），然后从远端重新同步。\n\n生产库不会被修改。确认继续吗？')) return;
    btn.disabled = true;
    btn.textContent = '重建中…';
    try {
      const res = await postJSON('/api/source/rebuild', { confirm_rebuild: true });
      toast(res.message || '本地镜像已清空');
      await renderRoute();
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = '重建本地镜像'; }
  });
  const probe = $('#diag-probe');
  if (probe) probe.addEventListener('click', async evt => {
    const btn = evt.currentTarget;
    btn.disabled = true;
    btn.textContent = '探测中…';
    try {
      const res = await postJSON('/api/diagnostics/probe', {});
      toast(res.message || 'schema 已更新');
      await renderRoute();
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = '重新探测 schema'; }
  });
}
/* ---------------- router ---------------- */
async function loadMeta() {
  try {
    state.meta = await api('/api/meta');
    state.csrfToken = state.meta.csrf_token || '';
    applyTheme(state.meta.theme || 'light');
    paintSync(state.meta.sync);
    $('#nav-log-count').textContent = fmtNum((state.meta.sync || {}).db_count || 0);
    const account = (state.meta.account || {}).username;
    if (account) { const el = $('#account-name'); if (el) el.textContent = account; }
    return state.meta;
  } catch (e) {
    if (e.message !== '登录已过期') toast('元数据读取失败：' + e.message, true);
    return null;
  }
}
async function renderRoute() {
  if (state.loading) return;
  state.loading = true;
  if (state.route !== 'ai') stopAIPolling();
  setRouteChrome();
  const view = $('#view');
  view.innerHTML = loadingHTML();
  try {
    if (state.route === 'overview') await renderOverview();
    else if (state.route === 'logs') await renderLogsRoute();
    else if (state.route === 'rules') await renderRules();
    else if (state.route === 'settings') await renderSettings();
    else if (state.route === 'diagnostics') await renderDiagnostics();
    else await renderAI();
  } catch (e) {
    if (e.message !== '登录已过期') view.innerHTML = errorHTML(e.message);
  } finally {
    state.loading = false;
    $('.sidebar')?.classList.remove('open');
    $('#menu-btn')?.setAttribute('aria-expanded', 'false');
  }
}
function routeFromPath() {
  return ({ '/logs': 'logs', '/rules': 'rules', '/ai': 'ai', '/settings': 'settings', '/diagnostics': 'diagnostics' })[location.pathname] || 'overview';
}
async function init() {
  state.route = routeFromPath();
  applyTheme(localStorage.getItem('waf-theme') || document.documentElement.dataset.themeMode || 'light', false);
  if (state.route === 'logs') readUrl();
  else {
    const p = new URLSearchParams(location.search);
    if (['24h', '7d', '30d'].includes(p.get('range'))) state.range = p.get('range');
  }
  paintRange();
  setRouteChrome();
  setupShell();
  await loadMeta();
  await renderRoute();
  setInterval(pollSync, 30000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollSync(); });
}

init();
})();
