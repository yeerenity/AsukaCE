import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const state = {
  connected: false,
  canMessage: false,
  busyCount: 0,
  autoPoll: false,
  pollTimer: null,
  status: null,
  processes: [],
  modules: [],
  scanResults: null,
  scanMeta: null,
  resultFilter: 'all',
  pageOffset: 0,
  pageLimit: 20,
  savedTables: [],
  tableDraft: [],
  lastHex: null,
  editTarget: null,
};

const $ = (id) => document.getElementById(id);

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtNum(n) {
  if (n === null || n === undefined) return '—';
  const num = Number(n);
  return Number.isFinite(num) ? num.toLocaleString('en-US') : String(n);
}

function setBusy(delta) {
  state.busyCount = Math.max(0, state.busyCount + delta);
  $('busyBar').classList.toggle('hidden', state.busyCount === 0);
}

function toast(msg, kind = 'info', ms = 3200) {
  const stack = $('toastStack');
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  stack.appendChild(el);
  while (stack.children.length > 4) stack.removeChild(stack.firstChild);
  setTimeout(() => el.remove(), ms);
}

function parseResultPayload(result) {
  if (!result) return null;
  if (result.structuredContent && typeof result.structuredContent === 'object') {
    return result.structuredContent;
  }
  const textPart = Array.isArray(result.content)
    ? result.content.find((c) => c && c.type === 'text' && c.text)
    : null;
  if (textPart) {
    try {
      return JSON.parse(textPart.text);
    } catch {
      return { ok: !result.isError, text: textPart.text };
    }
  }
  return null;
}

const app = new App({ name: 'CE-Agent', version: '0.1.0' }, {});

function applyHostCtx(ctx) {
  if (!ctx) return;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

function refreshCapabilities() {
  const caps = app.getHostCapabilities?.() || {};
  state.canMessage = Boolean(caps.message);
  $('sendResultsBtn').classList.toggle('hidden', !state.canMessage);
  $('sendMemBtn').classList.toggle('hidden', !state.canMessage);
}

async function callTool(name, args = {}, { silent = false } = {}) {
  if (!silent) setBusy(1);
  try {
    const res = await app.callServerTool({ name, arguments: args });
    const data = parseResultPayload(res) || {};
    if (res?.isError || data.ok === false) {
      const msg = data.error || '操作失败';
      const hint = data.hint ? `\n${data.hint}` : '';
      throw new Error(msg + hint);
    }
    return data;
  } catch (err) {
    if (!silent) toast(err.message || String(err), 'err', 4800);
    throw err;
  } finally {
    if (!silent) setBusy(-1);
  }
}

/* ---------- Renderers ---------- */

function switchTab(tabName) {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `tab-${tabName}`);
  });
}

function renderStatus(st) {
  if (!st) return;
  state.status = st;
  if (st.version) $('verPill').textContent = `v${st.version}`;

  const undoN = Number(st.undo_entries || 0);
  $('undoCountBadge').textContent = String(undoN);
  $('undoCountBadge').classList.toggle('hidden', undoN === 0);

  const attached = st.attached;
  const sub = $('statusSub');
  const summary = $('procSummary');
  const actions = $('procBarActions');

  if (attached && attached.alive) {
    const isRW = attached.access_mode === 'read_write';
    sub.textContent = `${st.is_admin ? 'ADMIN · ' : ''}UNIT-02 LINK ONLINE · ${attached.arch.toUpperCase()}`;
    summary.innerHTML = `
      <span class="status-led ${isRW ? 'rw' : 'ro'}"></span>
      <span class="proc-label" title="${esc(attached.exe_path || attached.name)}">${esc(attached.name)}</span>
      <span class="proc-meta">PID ${esc(attached.pid)}</span>
      <span class="tag arch">${esc(attached.arch)}</span>
      <span class="tag ${isRW ? 'rw' : 'ro'}">${isRW ? 'RW' : 'RO'}</span>
    `;
    actions.innerHTML = `<button class="chip-btn" id="detachBtn">断开</button>`;
    $('detachBtn').addEventListener('click', onDetach);
  } else {
    sub.textContent = `${st.is_admin ? 'ADMIN · ' : ''}STANDBY`;
    summary.innerHTML = `
      <span class="status-led off"></span>
      <span class="proc-label muted">未附加目标进程</span>
    `;
    actions.innerHTML = `<button class="chip-btn accent-soft" id="quickPickProcBtn">选择进程</button>`;
    $('quickPickProcBtn').addEventListener('click', () => {
      switchTab('process');
      loadProcesses();
    });
  }

  renderFreeze(st.freeze || { running: false, count: 0, entries: [] });
}

function renderProcesses() {
  const list = $('procList');
  const attachedPid = state.status?.attached?.pid;
  if (!state.processes.length) {
    list.innerHTML = `<div class="empty-state sm">未找到匹配的进程</div>`;
    return;
  }
  list.innerHTML = state.processes
    .map((p) => {
      const isAtt = Number(p.pid) === Number(attachedPid);
      const title = (p.window_titles || [])[0] || '';
      return `
        <div class="proc-item ${isAtt ? 'attached' : ''}">
          <div class="proc-item-info">
            <div class="proc-item-name">
              <span>${esc(p.name)}</span>
              ${p.arch ? `<span class="tag arch">${esc(p.arch)}</span>` : ''}
            </div>
            ${title ? `<div class="proc-item-title">${esc(title)}</div>` : ''}
            <div class="proc-item-meta">PID ${esc(p.pid)} · ${esc(p.memory_mb)} MB</div>
          </div>
          <button class="chip-btn ${isAtt ? '' : 'accent-soft'}" data-attach-pid="${esc(p.pid)}">
            ${isAtt ? '已附加' : '附加'}
          </button>
        </div>
      `;
    })
    .join('');

  list.querySelectorAll('[data-attach-pid]').forEach((btn) => {
    btn.addEventListener('click', () => onAttach(Number(btn.dataset.attachPid)));
  });
}

function renderModules() {
  const card = $('modulesCard');
  const attached = state.status?.attached?.alive;
  if (!attached || !state.modules.length) {
    card.classList.add('hidden');
    return;
  }
  card.classList.remove('hidden');
  const q = $('modSearch').value.trim().toLowerCase();
  const filtered = q
    ? state.modules.filter((m) => m.name.toLowerCase().includes(q))
    : state.modules;
  $('modulesCount').textContent = `${filtered.length} / ${state.modules.length}`;
  const el = $('modList');
  el.innerHTML = filtered
    .slice(0, 60)
    .map(
      (m) => `
      <div class="mod-item">
        <span class="mod-name" title="${esc(m.path)}">${esc(m.name)}</span>
        <div class="row-gap">
          <button class="addr-link" data-mod-dump="${esc(m.base)}">${esc(m.base)}</button>
          <button class="chip-btn" data-mod-scan="${esc(m.name)}" title="将扫描限定在此模块">限扫</button>
        </div>
      </div>
    `,
    )
    .join('');

  el.querySelectorAll('[data-mod-dump]').forEach((b) =>
    b.addEventListener('click', () => jumpToMemory(b.dataset.modDump)),
  );
  el.querySelectorAll('[data-mod-scan]').forEach((b) =>
    b.addEventListener('click', () => {
      $('scanModule').value = b.dataset.modScan;
      switchTab('scan');
      toast(`已限定模块: ${b.dataset.modScan}`, 'ok', 2000);
    }),
  );
}

function renderScanResults(res) {
  const wrap = $('scanResultsWrap');
  const badge = $('scanBadge');
  const pager = $('scanPager');

  if (!res) {
    wrap.innerHTML = `<div class="empty-state">先附加进程，然后执行首次扫描</div>`;
    badge.classList.add('hidden');
    pager.classList.add('hidden');
    return;
  }

  state.scanResults = res;
  const total = Number(res.total_count ?? res.count ?? 0);
  badge.textContent = total > 9999 ? `${(total / 1000).toFixed(1)}k` : String(total);
  badge.classList.toggle('hidden', total === 0 && res.stage !== 'snapshot');

  if (res.stage === 'snapshot') {
    wrap.innerHTML = `<div class="empty-state">已保存初始内存快照（${esc(res.snapshot_mb ?? '?')} MB）。请在目标程序中改变目标值后，切换模式为 <b>changed / increased / decreased</b> 点击「再次筛选」。</div>`;
    pager.classList.add('hidden');
    return;
  }

  const rows = res.results || [];
  if (!rows.length) {
    wrap.innerHTML = `<div class="empty-state sm">无匹配候选（可尝试「撤销」或放宽筛选条件）</div>`;
    pager.classList.add('hidden');
    return;
  }

  wrap.innerHTML = rows
    .map((r) => {
      const hasDelta = r.delta !== null && r.delta !== undefined && Number(r.delta) !== 0;
      const deltaClass = hasDelta ? (Number(r.delta) > 0 ? 'up' : 'down') : '';
      const deltaText = hasDelta ? `${Number(r.delta) > 0 ? '+' : ''}${esc(r.delta)}` : '';
      const labelAddr = r.symbol ? `${r.symbol}` : r.address;
      const changed = Boolean(r.changed || hasDelta);
      return `
        <div class="res-row ${changed ? 'changed' : ''}">
          <div class="res-top">
            <button class="addr-link" data-jump="${esc(r.address)}" title="点击查看 Hex Dump">${esc(labelAddr)}</button>
            <span class="res-val">${esc(r.value ?? 'N/A')}</span>
          </div>
          <div class="res-sub">
            <span>
              <span class="tag ${r.symbol ? 'static' : 'arch'}">${esc(r.type)}</span>
              ${r.symbol ? `<span>${esc(r.address)}</span>` : ''}
              ${r.prev !== undefined && r.prev !== null ? `<span>前: ${esc(r.prev)}</span>` : ''}
              ${r.ascii ? `<span>"${esc(r.ascii)}"</span>` : ''}
            </span>
            ${hasDelta ? `<span class="delta-pill ${deltaClass}">${deltaText}</span>` : ''}
          </div>
          <div class="res-actions">
            <button class="chip-btn accent-soft" data-edit="${esc(r.address)}" data-type="${esc(r.type)}" data-val="${esc(r.value ?? '')}">修改</button>
            <button class="chip-btn" data-pin="${esc(r.address)}" data-type="${esc(r.type)}" data-val="${esc(r.value ?? '')}">冻结</button>
            <button class="chip-btn" data-jump="${esc(r.address)}">Hex</button>
            <button class="chip-btn" data-inspect="${esc(r.address)}">拆解</button>
            <button class="chip-btn" data-ptrscan="${esc(r.address)}">指针</button>
            <button class="chip-btn cyan-soft" data-addtbl="${esc(r.symbol || r.address)}" data-type="${esc(r.type)}" data-val="${esc(r.value ?? '')}">存表</button>
          </div>
        </div>
      `;
    })
    .join('');

  wrap.querySelectorAll('[data-jump]').forEach((b) =>
    b.addEventListener('click', () => jumpToMemory(b.dataset.jump)),
  );
  wrap.querySelectorAll('[data-edit]').forEach((b) =>
    b.addEventListener('click', () => openEditModal(b.dataset.edit, b.dataset.type, b.dataset.val)),
  );
  wrap.querySelectorAll('[data-pin]').forEach((b) =>
    b.addEventListener('click', async () => {
      await quickFreeze(b.dataset.pin, b.dataset.val, b.dataset.type);
    }),
  );
  wrap.querySelectorAll('[data-inspect]').forEach((b) =>
    b.addEventListener('click', () => inspectAddress(b.dataset.inspect)),
  );
  wrap.querySelectorAll('[data-ptrscan]').forEach((b) =>
    b.addEventListener('click', () => {
      $('memExpr').value = b.dataset.ptrscan;
      switchTab('memory');
      runPointerScan();
    }),
  );
  wrap.querySelectorAll('[data-addtbl]').forEach((b) =>
    b.addEventListener('click', () => addTableEntry(b.dataset.addtbl, b.dataset.type, b.dataset.val)),
  );

  if (total > state.pageLimit) {
    const pages = Math.max(1, Math.ceil(total / state.pageLimit));
    const curPage = Math.floor(state.pageOffset / state.pageLimit) + 1;
    $('pageInfo').textContent = `${curPage} / ${pages} · 共 ${fmtNum(total)}`;
    $('prevPageBtn').disabled = state.pageOffset <= 0;
    $('nextPageBtn').disabled = state.pageOffset + state.pageLimit >= total;
    pager.classList.remove('hidden');
  } else {
    pager.classList.add('hidden');
  }
}

function renderScanStats(res) {
  const bar = $('scanStatsBar');
  if (!res) {
    bar.classList.add('hidden');
    return;
  }
  const bits = [];
  if (res.scan_num) bits.push(`第 <b>${esc(res.scan_num)}</b> 轮`);
  if (res.stage === 'snapshot') {
    bits.push(`快照 <b>${esc(res.snapshot_mb)} MB</b>`);
  } else {
    if (res.prev_count !== undefined) bits.push(`${fmtNum(res.prev_count)} → <b>${fmtNum(res.count)}</b>`);
    else bits.push(`匹配 <b>${fmtNum(res.count)}</b>`);
  }
  if (res.bytes_scanned_mb !== undefined) bits.push(`扫描 ${esc(res.bytes_scanned_mb)} MB`);
  if (res.elapsed_ms !== undefined) bits.push(`${esc(res.elapsed_ms)} ms`);
  if (res.capped) bits.push(`<span style="color:var(--warn)">已达上限</span>`);
  bar.innerHTML = bits.map((s) => `<span>${s}</span>`).join('');
  bar.classList.remove('hidden');
}

function renderHexDump(data) {
  state.lastHex = data;
  $('memHexCard').classList.remove('hidden');
  $('memHexTitle').textContent = `${data.address}${data.symbol ? ` (${data.symbol})` : ''} · ${data.bytes_read}B`;
  const view = $('memHexView');
  view.innerHTML = (data.rows || [])
    .map((r) => {
      const byteHtml = r.hex
        .split(' ')
        .map((hx) => (hx === '00' ? `<span class="z">00</span>` : hx))
        .join(' ');
      const ann = r.i32 !== undefined
        ? `i32=${r.i32} f32=${r.float}${r.ptr_symbol ? ` -> ${r.ptr_symbol}` : ''}`
        : '';
      return `
        <div class="hex-row">
          <span class="hex-addr">${esc(r.address)}</span>
          <span class="hex-bytes">${byteHtml}</span>
          <span class="hex-asc">${esc(r.ascii)}</span>
          <span class="hex-ann">${esc(ann)}</span>
        </div>
      `;
    })
    .join('');
}

function renderFreeze(frz) {
  const pill = $('freezeStatePill');
  const badge = $('freezeBadge');
  const list = $('freezeList');
  const entries = frz?.entries || [];

  pill.textContent = frz?.running && entries.length ? 'ACTIVE' : 'IDLE';
  pill.className = `state-pill ${frz?.running && entries.length ? 'on' : 'off'}`;
  $('frzCountText').textContent = `${entries.length} 项`;
  badge.textContent = String(entries.length);
  badge.classList.toggle('hidden', entries.length === 0);

  if (!entries.length) {
    list.innerHTML = `<div class="empty-state sm">暂无锁定值</div>`;
    return;
  }
  list.innerHTML = entries
    .map(
      (e) => `
      <div class="frz-item">
        <div class="proc-item-info">
          <div class="proc-item-name">
            <span>${esc(e.label || e.expr)}</span>
            <span class="tag arch">${esc(e.type)}</span>
            <span class="tag rw">${esc(e.value)}</span>
          </div>
          <div class="proc-item-meta">${esc(e.last_address || e.expr)} · ${esc(e.interval_ms)}ms · ticks ${esc(e.tick_count || 0)} · rewrites ${esc(e.rewrite_count || 0)}${e.last_error ? ` · <span style="color:var(--danger)">${esc(e.last_error)}</span>` : ''}</div>
        </div>
        <button class="chip-btn danger-soft" data-unfreeze="${esc(e.id)}">解除</button>
      </div>
    `,
    )
    .join('');

  list.querySelectorAll('[data-unfreeze]').forEach((b) =>
    b.addEventListener('click', async () => {
      await callTool('ce_freeze', { action: 'remove', freeze_id: b.dataset.unfreeze });
      toast(`已解除冻结 ${b.dataset.unfreeze}`, 'ok', 2000);
      await refreshDashboard({ silent: true });
    }),
  );
}

function renderSavedTables(tables) {
  state.savedTables = tables || [];
  const el = $('savedTablesList');
  if (!state.savedTables.length) {
    el.innerHTML = `<div class="empty-state sm">暂无已保存表格</div>`;
    return;
  }
  el.innerHTML = state.savedTables
    .map(
      (t) => `
      <div class="saved-tbl-row">
        <div class="proc-item-info">
          <div class="proc-item-name mono">${esc(t.name)}</div>
          <div class="proc-item-meta">${esc(t.size)} bytes</div>
        </div>
        <div class="row-gap">
          <button class="chip-btn" data-load-tbl="${esc(t.name)}">加载</button>
          <button class="chip-btn cyan-soft" data-apply-tbl="${esc(t.name)}">应用</button>
        </div>
      </div>
    `,
    )
    .join('');

  el.querySelectorAll('[data-load-tbl]').forEach((b) =>
    b.addEventListener('click', async () => {
      const res = await callTool('ce_table', { action: 'load', name: b.dataset.loadTbl });
      state.tableDraft = (res.entries || []).map((e) => ({
        name: e.name || '',
        address: e.address || '',
        type: e.type || 'int32',
        value: e.value ?? e.live_value ?? '',
        frozen: Boolean(e.frozen),
        live_value: e.live_value,
      }));
      $('tblSaveName').value = b.dataset.loadTbl;
      renderTableDraft();
      toast(`已加载 ${b.dataset.loadTbl}（${state.tableDraft.length} 条）`, 'ok', 2400);
    }),
  );
  el.querySelectorAll('[data-apply-tbl]').forEach((b) =>
    b.addEventListener('click', async () => {
      const res = await callTool('ce_table', { action: 'apply', name: b.dataset.applyTbl, apply_freeze: true });
      toast(`已应用 ${res.applied_count} 条记录`, 'ok', 2600);
      await refreshDashboard({ silent: true });
    }),
  );
}

function renderTableDraft() {
  const el = $('tableEntriesList');
  if (!state.tableDraft.length) {
    el.innerHTML = `<div class="empty-state sm">可从扫描结果点「存表」或手动添加</div>`;
    return;
  }
  el.innerHTML = state.tableDraft
    .map(
      (e, i) => `
      <div class="tbl-item" data-idx="${i}">
        <div class="res-top">
          <input type="text" value="${esc(e.name)}" placeholder="条目名称" data-field="name" style="height:26px;" />
          <div class="row-gap">
            <label class="toggle-chip" style="height:26px;">
              <input type="checkbox" ${e.frozen ? 'checked' : ''} data-field="frozen" />
              <span>冻</span>
            </label>
            <button class="chip-btn danger-soft" data-del-idx="${i}">删</button>
          </div>
        </div>
        <div class="tbl-row-grid">
          <input type="text" class="mono" value="${esc(e.address)}" placeholder="地址或指针链" data-field="address" style="height:26px;" />
          <select data-field="type" style="height:26px;">
            ${['int32', 'int64', 'uint32', 'float', 'double', 'int16', 'uint8', 'string_utf8', 'string_utf16', 'bytes']
              .map((t) => `<option value="${t}" ${t === e.type ? 'selected' : ''}>${t}</option>`)
              .join('')}
          </select>
          <input type="text" class="mono" value="${esc(e.value ?? '')}" placeholder="值" data-field="value" style="height:26px;" />
        </div>
        ${e.live_value !== undefined && e.live_value !== null ? `<div class="proc-item-meta">当前活体值: ${esc(e.live_value)}</div>` : ''}
      </div>
    `,
    )
    .join('');

  el.querySelectorAll('.tbl-item').forEach((card) => {
    const idx = Number(card.dataset.idx);
    card.querySelectorAll('[data-field]').forEach((inp) => {
      inp.addEventListener('change', () => {
        const f = inp.dataset.field;
        state.tableDraft[idx][f] = f === 'frozen' ? inp.checked : inp.value;
      });
    });
  });
  el.querySelectorAll('[data-del-idx]').forEach((b) =>
    b.addEventListener('click', () => {
      state.tableDraft.splice(Number(b.dataset.delIdx), 1);
      renderTableDraft();
    }),
  );
}

/* ---------- Actions ---------- */

function applyDashboardPayload(payload) {
  if (!payload || typeof payload !== 'object') return;
  if (payload.status) renderStatus(payload.status);
  if (Array.isArray(payload.processes)) {
    state.processes = payload.processes;
    renderProcesses();
  }
  if (Array.isArray(payload.modules)) {
    state.modules = payload.modules;
    renderModules();
  }
  if (payload.scan_results) {
    renderScanResults(payload.scan_results);
    if (payload.scan_results.scan_num) {
      renderScanStats({
        ...payload.scan_results,
        count: payload.scan_results.total_count ?? payload.scan_results.count ?? 0,
      });
    }
  }
  if (payload.tables && Array.isArray(payload.tables.tables)) {
    renderSavedTables(payload.tables.tables);
  }
}

async function refreshDashboard({ silent = false } = {}) {
  try {
    const sid = $('scanSession').value.trim() || 'default';
    const data = await callTool(
      'ce_app_dashboard',
      {
        session_id: sid,
        offset: state.pageOffset,
        limit: state.pageLimit,
        module_only: state.resultFilter === 'module',
        changed_only: state.resultFilter === 'changed',
      },
      { silent },
    );
    applyDashboardPayload(data);
  } catch {
    // Error toast already handled when not silent
  }
}

async function loadProcesses() {
  const res = await callTool('ce_list_processes', {
    name_filter: $('procSearch').value.trim(),
    only_with_windows: $('procWindowsOnly').checked,
    limit: 80,
  });
  state.processes = res.processes || [];
  renderProcesses();
}

async function onAttach(pid) {
  const res = await callTool('ce_attach', { pid });
  toast(`已附加 ${res.name} (PID ${res.pid} · ${res.access_mode})`, res.access_mode === 'read_write' ? 'ok' : 'warn');
  await refreshDashboard({ silent: true });
}

async function onDetach() {
  await callTool('ce_detach', { clear_freeze: false });
  state.modules = [];
  renderModules();
  toast('已断开目标进程', 'info', 2000);
  await refreshDashboard({ silent: true });
}

async function runScan(isNext) {
  const sid = $('scanSession').value.trim() || 'default';
  const mode = $('scanMode').value;
  const valType = $('scanType').value;
  const rawVal = $('scanValue').value.trim();
  const rawMax = $('scanValueMax').value.trim();
  const needsVal = !['unknown_initial', 'changed', 'unchanged', 'increased', 'decreased'].includes(mode);

  if (needsVal && rawVal === '') {
    toast('请输入目标数值或特征码', 'warn');
    return;
  }

  let res;
  if (!isNext) {
    state.pageOffset = 0;
    const args = {
      session_id: sid,
      value_type: valType,
      mode,
      epsilon: Number($('scanEpsilon').value) || 0.01,
      alignment: Number($('scanAlign').value) || 0,
      preview_limit: state.pageLimit,
    };
    if (mode !== 'unknown_initial') args.value = rawVal;
    if (mode === 'range') args.value_max = rawMax;
    const modFilter = $('scanModule').value.trim();
    if (modFilter) args.module_filter = modFilter;
    if (!$('scanWritableOnly').checked) args.writable_only = false;
    res = await callTool('ce_first_scan', args);
  } else {
    state.pageOffset = 0;
    const args = {
      session_id: sid,
      mode,
      epsilon: Number($('scanEpsilon').value) || 0.01,
      preview_limit: state.pageLimit,
    };
    if (needsVal) args.value = rawVal;
    if (mode === 'range') args.value_max = rawMax;
    res = await callTool('ce_next_scan', args);
  }

  renderScanStats(res);
  renderScanResults({
    ...res,
    total_count: res.count,
  });
  if (res.stage === 'snapshot') {
    toast(`快照已保存 (${res.snapshot_mb} MB)`, 'ok');
  } else {
    toast(`${isNext ? '筛选' : '扫描'}完成: ${fmtNum(res.count)} 条匹配`, res.count > 0 ? 'ok' : 'warn', 2400);
  }
}

async function fetchScanPage() {
  const sid = $('scanSession').value.trim() || 'default';
  const res = await callTool('ce_get_results', {
    session_id: sid,
    offset: state.pageOffset,
    limit: state.pageLimit,
    module_only: state.resultFilter === 'module',
    changed_only: state.resultFilter === 'changed',
  });
  renderScanResults(res);
}

async function jumpToMemory(addrExpr) {
  $('memExpr').value = addrExpr;
  switchTab('memory');
  await runHexDump();
}

async function runHexDump() {
  const expr = $('memExpr').value.trim();
  if (!expr) return toast('请输入地址或指针链', 'warn');
  const len = Number($('memLen').value) || 128;
  const res = await callTool('ce_hexdump', { address: expr, length: len });
  renderHexDump(res);
}

async function runPointerResolve() {
  const expr = $('memExpr').value.trim();
  if (!expr) return toast('请输入指针链表达式', 'warn');
  const vt = $('memWriteType').value;
  const res = await callTool('ce_pointer_resolve', { expressions: [expr], value_type: vt });
  const item = (res.results || [])[0];
  $('memExtraCard').classList.remove('hidden');
  $('memExtraTitle').textContent = '指针链解析路径';
  if (!item || !item.ok) {
    $('memExtraView').innerHTML = `<div class="empty-state sm">${esc(item?.error || '解析失败')}</div>`;
    return;
  }
  const steps = (item.trace || [])
    .map(
      (s) => `
      <div class="chain-item">
        <div class="chain-expr">#${esc(s.step)} ${esc(s.address)}${s.symbol ? ` (${esc(s.symbol)})` : ''}</div>
        <div class="chain-meta">${s.step === 0 ? esc(s.expr) : `[${esc(s.deref_from)}] = ${esc(s.pointer_value)} ${esc(s.offset)}`}</div>
      </div>`,
    )
    .join('');
  $('memExtraView').innerHTML = `
    ${steps}
    <div class="chain-item" style="border-color:var(--ok);">
      <div class="chain-expr">最终值 (${esc(item.type)}): ${esc(item.value)}</div>
      <div class="chain-meta"><span>${esc(item.address)}</span><button class="chip-btn cyan-soft" id="ptrSaveBtn">存表</button></div>
    </div>`;
  $('ptrSaveBtn')?.addEventListener('click', () => addTableEntry(expr, vt, item.value));
}

async function runPointerScan() {
  const expr = $('memExpr').value.trim();
  if (!expr) return toast('请输入目标地址', 'warn');
  const res = await callTool('ce_pointer_scan', {
    target: expr,
    max_depth: 2,
    max_offset: 0x400,
    max_results: 20,
    timeout_s: 12,
  });
  $('memExtraCard').classList.remove('hidden');
  $('memExtraTitle').textContent = `反向指针扫描 (${res.chains_found} 条 · ${res.elapsed_ms}ms)`;
  const chains = res.chains || [];
  if (!chains.length) {
    $('memExtraView').innerHTML = `<div class="empty-state sm">未在静态模块中找到 2 级以内指针链（已索引 ${esc(res.memory_indexed_mb)} MB）</div>`;
    return;
  }
  $('memExtraView').innerHTML = chains
    .map(
      (c) => `
      <div class="chain-item">
        <div class="chain-expr">${esc(c.expr)}</div>
        <div class="chain-meta">
          <span>${c.verified ? '✅ 已回验' : '⚠ 未通过'} · depth=${esc(c.depth)} · score=${esc(c.score)}</span>
          <div class="row-gap">
            <button class="chip-btn" data-use-chain="${esc(c.expr)}">解析</button>
            <button class="chip-btn cyan-soft" data-save-chain="${esc(c.expr)}">存表</button>
          </div>
        </div>
      </div>`,
    )
    .join('');
  $('memExtraView').querySelectorAll('[data-use-chain]').forEach((b) =>
    b.addEventListener('click', () => {
      $('memExpr').value = b.dataset.useChain;
      runPointerResolve();
    }),
  );
  $('memExtraView').querySelectorAll('[data-save-chain]').forEach((b) =>
    b.addEventListener('click', () => addTableEntry(b.dataset.saveChain, 'int32', '')),
  );
}

async function runWatch() {
  const expr = $('memExpr').value.trim();
  if (!expr) return toast('请输入要盯值的地址或表达式', 'warn');
  const vt = $('memWriteType').value;
  const res = await callTool('ce_watch', {
    addresses: [expr],
    value_type: vt,
    duration_ms: 2000,
    interval_ms: 80,
  });
  $('memExtraCard').classList.remove('hidden');
  $('memExtraTitle').textContent = `实时盯值 2s (${vt})`;
  $('memExtraView').innerHTML = (res.watched || [])
    .map(
      (w) => `
      <div class="watch-row ${w.change_count > 0 ? 'hot' : ''}">
        <div class="chain-expr">${esc(w.address)}${w.symbol ? ` (${esc(w.symbol)})` : ''}</div>
        <div class="chain-meta">
          <span>变化 ${esc(w.change_count)} 次</span>
          <span>首 ${esc(w.first)} → 末 ${esc(w.last)} (Δ ${esc(w.delta ?? 0)})</span>
          <span>[${esc(w.min)} ~ ${esc(w.max)}]</span>
        </div>
      </div>`,
    )
    .join('');
}

async function inspectAddress(addr) {
  const res = await callTool('ce_inspect_candidates', { addresses: [addr], window_bytes: 32 });
  const c = (res.candidates || [])[0];
  if (!c) return;
  switchTab('memory');
  $('memExpr').value = addr;
  $('memExtraCard').classList.remove('hidden');
  $('memExtraTitle').textContent = `候选拆解 · 评分 ${c.score}`;
  const interp = Object.entries(c.interpretations || {})
    .map(([k, v]) => `${k}=${v}`)
    .join(' · ');
  const nbr = (c.neighbors || [])
    .map((n) => `${n.offset}: ${n.i32 !== undefined ? `i32=${n.i32}` : `f32=${n.float}`}`)
    .join('<br/>');
  $('memExtraView').innerHTML = `
    <div class="chain-item">
      <div class="chain-expr">${esc(c.address)}${c.symbol ? ` (${esc(c.symbol)})` : ''}</div>
      <div class="chain-meta">${esc((c.notes || []).join(', ') || 'heap')}</div>
      <div class="proc-item-meta" style="margin-top:5px;">${esc(interp)}</div>
      ${nbr ? `<div class="proc-item-meta mono" style="margin-top:5px;">${nbr}</div>` : ''}
      ${(c.nearby_strings || []).length ? `<div class="proc-item-meta" style="margin-top:5px;">附近文本: ${c.nearby_strings.map((s) => `${esc(s.offset)} "${esc(s.text)}"`).join(', ')}</div>` : ''}
    </div>`;
}

async function quickFreeze(addr, val, vtype) {
  await callTool('ce_freeze', {
    action: 'add',
    address: addr,
    value: val,
    value_type: vtype || 'int32',
    interval_ms: 50,
    label: addr,
  });
  toast(`已冻结 ${addr} = ${val}`, 'ok', 2200);
  await refreshDashboard({ silent: true });
}

function addTableEntry(addr, vtype, val) {
  state.tableDraft.push({
    name: addr,
    address: addr,
    type: vtype || 'int32',
    value: val,
    frozen: false,
  });
  renderTableDraft();
  switchTab('table');
  toast('已加入作弊表工作台', 'ok', 1800);
}

function openEditModal(addr, vtype, val) {
  state.editTarget = { addr, vtype };
  $('editAddrDisplay').textContent = addr;
  $('editType').value = vtype || 'int32';
  $('editNewVal').value = val ?? '';
  $('editLabel').value = '';
  $('editFreezeAlso').checked = false;
  $('editModal').classList.remove('hidden');
  setTimeout(() => $('editNewVal').focus(), 40);
}

function closeEditModal() {
  $('editModal').classList.add('hidden');
  state.editTarget = null;
}

async function sendToConversation(text) {
  if (!state.canMessage) return;
  try {
    await app.sendMessage({ role: 'user', content: [{ type: 'text', text }] });
    toast('已发送给对话助手', 'ok', 1800);
  } catch (err) {
    toast(`发送失败: ${err.message || err}`, 'err');
  }
}

function toggleAutoPoll() {
  state.autoPoll = !state.autoPoll;
  $('autoPollBtn').classList.toggle('active', state.autoPoll);
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  if (state.autoPoll) {
    state.pollTimer = setInterval(() => {
      if (state.busyCount === 0 && state.status?.attached?.alive) {
        refreshDashboard({ silent: true });
      }
    }, 2000);
    toast('已开启 2s 实时刷新', 'ok', 1600);
  }
}

/* ---------- Event Wiring ---------- */

function bindEvents() {
  document.querySelectorAll('.tab').forEach((btn) =>
    btn.addEventListener('click', () => switchTab(btn.dataset.tab)),
  );

  $('refreshBtn').addEventListener('click', () => refreshDashboard());
  $('autoPollBtn').addEventListener('click', toggleAutoPoll);
  $('undoWriteBtn').addEventListener('click', async () => {
    const res = await callTool('ce_undo_write', { count: 1 });
    if (res.restored_count > 0) {
      toast(`已撤销写入: ${res.restored[0].address} → ${res.restored[0].restored_value}`, 'ok');
    } else {
      toast('没有可撤销的写入记录', 'info');
    }
    await refreshDashboard({ silent: true });
  });

  $('quickPickProcBtn')?.addEventListener('click', () => {
    switchTab('process');
    loadProcesses();
  });

  $('scanMode').addEventListener('change', () => {
    const m = $('scanMode').value;
    $('scanMaxWrap').classList.toggle('hidden', m !== 'range');
  });
  $('firstScanBtn').addEventListener('click', () => runScan(false));
  $('nextScanBtn').addEventListener('click', () => runScan(true));
  $('scanValue').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runScan(Boolean(state.scanResults?.scan_num));
  });
  $('undoScanBtn').addEventListener('click', async () => {
    const sid = $('scanSession').value.trim() || 'default';
    const res = await callTool('ce_undo_scan', { session_id: sid });
    renderScanStats(res);
    renderScanResults({ ...res, total_count: res.count });
    toast(`已回退到第 ${res.restored_scan_num} 轮`, 'info');
  });

  document.querySelectorAll('[data-rfilter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-rfilter]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.resultFilter = btn.dataset.rfilter;
      state.pageOffset = 0;
      fetchScanPage();
    });
  });

  $('prevPageBtn').addEventListener('click', () => {
    state.pageOffset = Math.max(0, state.pageOffset - state.pageLimit);
    fetchScanPage();
  });
  $('nextPageBtn').addEventListener('click', () => {
    state.pageOffset += state.pageLimit;
    fetchScanPage();
  });

  $('procRefreshBtn').addEventListener('click', loadProcesses);
  $('procWindowsOnly').addEventListener('change', loadProcesses);
  $('procSearch').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') loadProcesses();
  });
  $('modSearch').addEventListener('input', renderModules);

  $('memDumpBtn').addEventListener('click', runHexDump);
  $('memPtrResolveBtn').addEventListener('click', runPointerResolve);
  $('memPtrScanBtn').addEventListener('click', runPointerScan);
  $('memWatchBtn').addEventListener('click', runWatch);
  $('memExtraCloseBtn').addEventListener('click', () => $('memExtraCard').classList.add('hidden'));
  $('memWriteBtn').addEventListener('click', async () => {
    const expr = $('memExpr').value.trim();
    const val = $('memWriteVal').value;
    if (!expr || val === '') return toast('请填写地址和新值', 'warn');
    const res = await callTool('ce_write', {
      address: expr,
      value: val,
      value_type: $('memWriteType').value,
      unprotect: $('memUnprotect').checked,
      verify_delay_ms: 120,
    });
    if (res.verified) {
      toast(`✅ 校验通过: ${res.old_value} → ${res.verified_value}`, 'ok');
    } else {
      toast(`⚠ 写入后立即被改回 (${res.verified_value})，可尝试冻结`, 'warn', 4500);
    }
    await runHexDump();
    await refreshDashboard({ silent: true });
  });

  $('frzAddBtn').addEventListener('click', async () => {
    const addr = $('frzAddr').value.trim();
    const val = $('frzVal').value.trim();
    if (!addr || val === '') return toast('请填写地址和锁定值', 'warn');
    await callTool('ce_freeze', {
      action: 'add',
      address: addr,
      value: val,
      value_type: $('frzType').value,
      interval_ms: Number($('frzInterval').value) || 50,
      label: $('frzLabel').value.trim() || addr,
    });
    toast(`已锁定 ${addr} = ${val}`, 'ok');
    await refreshDashboard({ silent: true });
  });
  $('freezeClearBtn').addEventListener('click', async () => {
    await callTool('ce_freeze', { action: 'clear' });
    toast('已清空全部冻结项', 'info');
    await refreshDashboard({ silent: true });
  });

  $('tblListRefreshBtn').addEventListener('click', () => refreshDashboard());
  $('tblAddEmptyBtn').addEventListener('click', () => {
    state.tableDraft.push({ name: 'new_entry', address: '', type: 'int32', value: '', frozen: false });
    renderTableDraft();
  });
  $('tblSaveBtn').addEventListener('click', async () => {
    const name = $('tblSaveName').value.trim() || 'ce_table.json';
    const clean = state.tableDraft.filter((e) => e.address.trim());
    if (!clean.length) return toast('工作台没有有效地址条目', 'warn');
    const res = await callTool('ce_table', { action: 'save', name, entries: clean });
    toast(`已保存 ${res.format}: ${name} (${res.count} 条)`, 'ok');
    await refreshDashboard({ silent: true });
  });
  $('tblApplyBtn').addEventListener('click', async () => {
    const name = $('tblSaveName').value.trim();
    if (!name) return toast('请先保存或加载表格名称', 'warn');
    await callTool('ce_table', { action: 'apply', name, apply_freeze: true });
    toast(`已应用表格 ${name}`, 'ok');
    await refreshDashboard({ silent: true });
  });

  $('editCancelX').addEventListener('click', closeEditModal);
  $('editCancelBtn').addEventListener('click', closeEditModal);
  $('editConfirmBtn').addEventListener('click', async () => {
    if (!state.editTarget) return;
    const addr = state.editTarget.addr;
    const val = $('editNewVal').value;
    const vt = $('editType').value;
    const label = $('editLabel').value.trim();
    const freezeAlso = $('editFreezeAlso').checked;
    const res = await callTool('ce_write', {
      address: addr,
      value: val,
      value_type: vt,
      verify_delay_ms: 120,
      label,
    });
    if (freezeAlso) {
      await callTool('ce_freeze', { action: 'add', address: addr, value: val, value_type: vt, label: label || addr });
    }
    closeEditModal();
    if (res.verified) {
      toast(`✅ 已写入并校验: ${res.old_value} → ${res.verified_value}${freezeAlso ? '（已冻结）' : ''}`, 'ok');
    } else {
      toast(`⚠ 立即被改回 (${res.verified_value})，建议启用冻结`, 'warn', 4500);
    }
    await refreshDashboard({ silent: true });
  });

  $('sendResultsBtn').addEventListener('click', () => {
    const top = (state.scanResults?.results || []).slice(0, 8);
    const lines = top.map((r) => `- ${r.address}${r.symbol ? ` (${r.symbol})` : ''} [${r.type}] = ${r.value}`);
    sendToConversation(`这是当前 CE-Agent 扫描候选结果，请帮我分析或继续操作：\n${lines.join('\n')}`);
  });
  $('sendMemBtn').addEventListener('click', () => {
    if (!state.lastHex) return;
    sendToConversation(`这是 ${state.lastHex.address} 的 Hex Dump：\n\`\`\`\n${state.lastHex.dump_text}\n\`\`\``);
  });
}

/* ---------- Boot ---------- */

app.ontoolinput = () => {
  setBusy(1);
};
app.ontoolresult = (result) => {
  setBusy(-1);
  const data = parseResultPayload(result);
  if (data) applyDashboardPayload(data);
};
app.ontoolcancelled = () => {
  setBusy(-1);
};
app.onhostcontextchanged = applyHostCtx;

bindEvents();

(async () => {
  try {
    await app.connect();
    state.connected = true;
    applyHostCtx(app.getHostContext());
    refreshCapabilities();
    if (!state.status) {
      await refreshDashboard({ silent: true });
    }
  } catch (err) {
    toast(`MCP 连接失败: ${err.message || err}`, 'err', 6000);
  }
})();
