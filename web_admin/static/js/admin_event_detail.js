(function () {
  const root = document.getElementById('admin-event-detail-page');
  const eventId = root ? root.getAttribute('data-event-id') : null;

  const refreshBtn = document.getElementById('refreshBtn');
  const approveBtn = document.getElementById('approveBtn');
  const rejectBtn = document.getElementById('rejectBtn');
  const commentInput = document.getElementById('commentInput');

  const statusBadgeEl = document.getElementById('statusBadge');
  const deviceIdEl = document.getElementById('deviceId');
  const timestampEl = document.getElementById('timestamp');
  const eventTypeEl = document.getElementById('eventType');
  const anomalyClassEl = document.getElementById('anomalyClass');
  const srcEl = document.getElementById('src');
  const dstEl = document.getElementById('dst');
  const decisionMetaEl = document.getElementById('decisionMeta');

  const actionsListEl = document.getElementById('actionsList');
  const shapSummaryEl = document.getElementById('shapSummary');
  const shapTopEl = document.getElementById('shapTopFeatures');
  const rawPayloadEl = document.getElementById('rawPayload');

  function fmtTime(ts) {
    try {
      if (!ts) return '—';
      return new Date(ts * 1000).toLocaleString();
    } catch {
      return '—';
    }
  }

  function setStatusBadge(status) {
    const s = String(status || '').toLowerCase();
    statusBadgeEl.className = 'badge';
    if (s === 'pending') statusBadgeEl.classList.add('bg-warning', 'text-dark');
    else if (s === 'approved') statusBadgeEl.classList.add('bg-success');
    else if (s === 'rejected') statusBadgeEl.classList.add('bg-danger');
    else statusBadgeEl.classList.add('bg-secondary');
    statusBadgeEl.textContent = s || '—';

    // Only allow decisions while pending.
    const pending = s === 'pending';
    approveBtn.disabled = !pending;
    rejectBtn.disabled = !pending;
    commentInput.disabled = !pending;
  }

  function renderActions(actions) {
    if (!actions || !Array.isArray(actions) || actions.length === 0) {
      actionsListEl.innerHTML = '<span class="text-muted">No recommendations provided.</span>';
      return;
    }

    const items = actions.map(a => {
      const title = a.title || a.action || 'Action';
      const detail = a.detail || a.description || '';
      return `<li><strong>${title}</strong>${detail ? ` — <span class="text-muted">${detail}</span>` : ''}</li>`;
    }).join('');

    actionsListEl.innerHTML = `<ul class="mb-0">${items}</ul>`;
  }

  function renderShap(shap) {
    if (!shap) {
      shapSummaryEl.textContent = 'No SHAP stored yet. Approve the event to compute it.';
      shapTopEl.innerHTML = '';
      return;
    }

    shapSummaryEl.textContent = shap.summary || shap.method || 'SHAP explanation available.';

    const top = (shap.top_features || []);
    if (!top.length) {
      shapTopEl.innerHTML = '<div class="text-muted">No top features present.</div>';
      return;
    }

    const rows = top.slice(0, 8).map(f => {
      const name = f.name || 'feature';
      const sv = (typeof f.shap_value === 'number') ? f.shap_value.toFixed(6) : (f.shap_value ?? '—');
      const fv = (typeof f.feature_value === 'number') ? f.feature_value.toFixed(4) : (f.feature_value ?? '—');
      const dir = f.direction || '';
      return `<tr><td>${name}</td><td>${fv}</td><td>${sv}</td><td class="text-muted">${dir}</td></tr>`;
    }).join('');

    shapTopEl.innerHTML = `
      <div class="table-responsive">
        <table class="table table-sm">
          <thead><tr><th>Feature</th><th>Value</th><th>SHAP</th><th></th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  async function fetchEvent() {
    const res = await fetch(`/api/admin/events/${eventId}`);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    return data.event;
  }

  async function decide(decision) {
    const body = { decision };
    const comment = (commentInput.value || '').trim();
    if (comment) body.comment = comment;

    const res = await fetch(`/api/admin/events/${eventId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });

    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `HTTP ${res.status}`);
    }

    return await res.json();
  }

  function extractRecommendedActions(payload) {
    try {
      return payload?.payload?.recommended_actions || payload?.recommended_actions || [];
    } catch {
      return [];
    }
  }

  async function load() {
    const ev = await fetchEvent();

    setStatusBadge(ev.status);
    deviceIdEl.textContent = ev.device_id || '—';
    timestampEl.textContent = fmtTime(ev.timestamp);
    eventTypeEl.textContent = ev.event_type || '—';
    anomalyClassEl.textContent = ev.anomaly_class || '—';

    const src = ev.src_ip ? `${ev.src_ip}` : '—';
    const dst = ev.dst_domain || ev.dst_ip || '—';
    srcEl.textContent = src;
    dstEl.textContent = dst;

    decisionMetaEl.textContent = ev.admin_comment ? `Admin comment: ${ev.admin_comment}` : '—';

    // Raw payload
    try {
      rawPayloadEl.textContent = JSON.stringify(ev.payload || {}, null, 2);
    } catch {
      rawPayloadEl.textContent = 'Unable to render payload.';
    }

    renderActions(extractRecommendedActions(ev.payload));
    renderShap(ev.shap);
  }

  function init() {
    if (!eventId) {
      if (window.Utils && Utils.showError) Utils.showError('Missing event id for detail page.');
      return;
    }
    refreshBtn.addEventListener('click', async () => {
      try {
        await load();
      } catch (e) {
        if (window.Utils && Utils.showError) Utils.showError(`Load failed: ${e.message || e}`);
      }
    });

    approveBtn.addEventListener('click', async () => {
      if (!confirm('Approve this event and compute SHAP?')) return;
      approveBtn.disabled = true;
      rejectBtn.disabled = true;
      try {
        const out = await decide('approved');
        if (window.Utils && Utils.showSuccess) Utils.showSuccess(`Approved. SHAP: ${out.shap ? 'computed' : 'unavailable'}`);
        await load();
      } catch (e) {
        if (window.Utils && Utils.showError) Utils.showError(`Approve failed: ${e.message || e}`);
      } finally {
        approveBtn.disabled = false;
        rejectBtn.disabled = false;
      }
    });

    rejectBtn.addEventListener('click', async () => {
      if (!confirm('Reject this event?')) return;
      approveBtn.disabled = true;
      rejectBtn.disabled = true;
      try {
        await decide('rejected');
        if (window.Utils && Utils.showSuccess) Utils.showSuccess('Rejected.');
        await load();
      } catch (e) {
        if (window.Utils && Utils.showError) Utils.showError(`Reject failed: ${e.message || e}`);
      } finally {
        approveBtn.disabled = false;
        rejectBtn.disabled = false;
      }
    });

    load().catch(e => {
      if (window.Utils && Utils.showError) Utils.showError(`Load failed: ${e.message || e}`);
    });
  }

  document.addEventListener('DOMContentLoaded', init);
})();
