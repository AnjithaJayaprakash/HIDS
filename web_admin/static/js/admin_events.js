(function () {
  const tbody = document.getElementById('eventsTbody');
  const meta = document.getElementById('eventsMeta');
  const refreshBtn = document.getElementById('refreshBtn');
  const statusFilter = document.getElementById('statusFilter');

  function fmtTime(ts) {
    try {
      if (!ts) return '—';
      // stored as seconds
      return new Date(ts * 1000).toLocaleString();
    } catch {
      return '—';
    }
  }

  function statusBadge(status) {
    const s = String(status || '').toLowerCase();
    if (s === 'pending') return '<span class="badge bg-warning text-dark">pending</span>';
    if (s === 'approved') return '<span class="badge bg-success">approved</span>';
    if (s === 'rejected') return '<span class="badge bg-danger">rejected</span>';
    return `<span class="badge bg-secondary">${s || '—'}</span>`;
  }

  async function decide(id, decision, comment) {
    const payload = { decision };
    if (comment) payload.comment = comment;

    const res = await fetch(`/api/admin/events/${id}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `HTTP ${res.status}`);
    }

    return await res.json();
  }

  function rowHtml(ev) {
    const dst = ev.dst_domain || ev.dst_ip || '—';
    const cls = ev.anomaly_class || '—';

    const actions = (String(ev.status || '').toLowerCase() === 'pending')
      ? `
        <div class="d-flex gap-2 flex-wrap">
          <a class="btn btn-sm btn-outline-secondary" href="/admin/events/${ev.id}">View</a>
          <button class="btn btn-sm btn-success" data-action="approve" data-id="${ev.id}">Approve</button>
          <button class="btn btn-sm btn-danger" data-action="reject" data-id="${ev.id}">Reject</button>
        </div>
      `
      : `
        <div class="d-flex gap-2 flex-wrap">
          <a class="btn btn-sm btn-outline-secondary" href="/admin/events/${ev.id}">View</a>
          <span class="text-muted small">—</span>
        </div>
      `;

    return `
      <tr>
        <td><a href="/admin/events/${ev.id}">#${ev.id}</a></td>
        <td>${fmtTime(ev.timestamp)}</td>
        <td>${ev.device_id || '—'}</td>
        <td>${ev.event_type || '—'}</td>
        <td>${cls}</td>
        <td>${dst}</td>
        <td>${statusBadge(ev.status)}</td>
        <td>${actions}</td>
      </tr>
    `;
  }

  async function load() {
    tbody.innerHTML = '<tr><td colspan="8" class="text-muted">Loading…</td></tr>';

    const status = statusFilter.value;
    const qs = new URLSearchParams();
    if (status) qs.set('status', status);
    qs.set('limit', '200');

    const res = await fetch(`/api/admin/events?${qs.toString()}`);
    if (!res.ok) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-danger">Failed to load events (HTTP ${res.status})</td></tr>`;
      return;
    }

    const data = await res.json();
    const events = (data && data.events) ? data.events : [];

    if (!events.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-muted">No events found.</td></tr>';
      meta.textContent = '0 events';
      return;
    }

    tbody.innerHTML = events.map(rowHtml).join('');
    meta.textContent = `${events.length} event(s)`;

    tbody.querySelectorAll('button[data-action]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        const action = btn.getAttribute('data-action');
        if (!id || !action) return;

        const ok = confirm(`${action === 'approve' ? 'Approve' : 'Reject'} event #${id}?`);
        if (!ok) return;

        try {
          btn.disabled = true;
          const out = await decide(id, action === 'approve' ? 'approved' : 'rejected');
          if (window.Utils && Utils.showSuccess) {
            Utils.showSuccess(`Event #${id} marked ${out.decision}`);
          }
          await load();
        } catch (e) {
          if (window.Utils && Utils.showError) {
            Utils.showError(`Decision failed: ${e.message || e}`);
          }
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function init() {
    // Default from server (avoid inline template JS)
    const root = document.getElementById('admin-events-page');
    const defaultStatus = root ? (root.getAttribute('data-default-status') || '') : '';
    statusFilter.value = defaultStatus || 'pending';

    refreshBtn.addEventListener('click', () => load());
    statusFilter.addEventListener('change', () => load());
    load();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
