/*
 * Real-time dashboard polling.
 * Human-centered: updates the overall status bar and optional technical tables.
 */

(function () {
  const SNAPSHOT_URL = '/api/realtime/snapshot?history=60&flows=25&alerts=10';
  const REFRESH_MS = 5000;
  
  // Track alert count for detecting new alerts
  let lastAlertCount = -1;
  let audioContext = null;
  
  // Initialize audio context on user interaction (browser requirement)
  function initAudioContext() {
    if (!audioContext) {
      try {
        audioContext = new (window.AudioContext || window.webkitAudioContext)();
      } catch (e) {
        console.warn('Web Audio API not available');
      }
    }
    return audioContext;
  }
  
  // Play alert beep using Web Audio API
  function playAlertBeep(frequency = 800, duration = 0.3, type = 'sine') {
    const ctx = initAudioContext();
    if (!ctx) return;
    
    try {
      const oscillator = ctx.createOscillator();
      const gainNode = ctx.createGain();
      
      oscillator.connect(gainNode);
      gainNode.connect(ctx.destination);
      
      oscillator.frequency.value = frequency;
      oscillator.type = type;
      
      // Envelope: quick attack, sustain, quick release
      const now = ctx.currentTime;
      gainNode.gain.setValueAtTime(0, now);
      gainNode.gain.linearRampToValueAtTime(0.5, now + 0.01);  // Attack
      gainNode.gain.linearRampToValueAtTime(0.3, now + duration * 0.7);  // Sustain
      gainNode.gain.linearRampToValueAtTime(0, now + duration);  // Release
      
      oscillator.start(now);
      oscillator.stop(now + duration);
    } catch (e) {
      console.warn('Could not play alert sound:', e);
    }
  }
  
  // Play attack alert (distinct urgent sound)
  function playAttackAlert() {
    // Play two beeps for urgency
    playAlertBeep(880, 0.15, 'square');  // High beep
    setTimeout(() => playAlertBeep(660, 0.25, 'square'), 180);  // Lower beep
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function setText(id, text) {
    const el = byId(id);
    if (el) el.textContent = text;
  }

  function computeDeltas(series, key) {
    const deltas = [];
    for (let i = 0; i < series.length; i += 1) {
      const cur = Number(series[i]?.[key] ?? 0);
      const prev = i > 0 ? Number(series[i - 1]?.[key] ?? cur) : cur;
      deltas.push(Math.max(0, cur - prev));
    }
    return deltas;
  }

  function quantify(n) {
    const x = Number(n);
    if (!Number.isFinite(x) || x <= 0) return 'no';
    if (x <= 2) return 'a small number of';
    if (x <= 8) return 'several';
    return 'many';
  }

  function computeTrend(metricsHistory) {
    const series = Array.isArray(metricsHistory) ? metricsHistory : [];
    if (series.length < 6) return 'stable';
    // Prefer the stricter counter (rare/high-signal) when present.
    const key = Object.prototype.hasOwnProperty.call(series[series.length - 1] || {}, 'suspicious_flows_observed')
      ? 'suspicious_flows_observed'
      : 'anomalous_flows_observed';
    const deltas = computeDeltas(series, key);
    const mid = Math.floor(deltas.length / 2);
    const first = deltas.slice(0, mid).reduce((a, b) => a + b, 0);
    const second = deltas.slice(mid).reduce((a, b) => a + b, 0);
    if (second > first * 1.25 && second > 0) return 'increasing';
    if (first > second * 1.25 && first > 0) return 'decreasing';
    return 'stable';
  }

  function recentIncrease(metricsHistory, key, windowPoints) {
    const series = Array.isArray(metricsHistory) ? metricsHistory : [];
    if (series.length < 2) return 0;
    const deltas = computeDeltas(series, key);
    const w = Math.max(1, Number(windowPoints) || 10);
    return deltas.slice(Math.max(0, deltas.length - w)).reduce((a, b) => a + b, 0);
  }

  function updateSystemStatusBar(snapshot) {
    const status = snapshot.status || {};
    const statistics = snapshot.statistics || {};
    const alertsStats = statistics.alerts || {};

    const confirmed = Number(alertsStats.confirmed_attacks_detected ?? 0);
    const critical = Number(alertsStats.critical_attacks_detected ?? 0);

    const reviewFlows = Array.isArray(snapshot.review_flows) ? snapshot.review_flows : [];
    const trend = computeTrend(snapshot.metrics_history);

    const suspiciousBurst = recentIncrease(snapshot.metrics_history, 'suspicious_flows_observed', 15);

    setText('interface-name', status.interface ?? '—');
    setText('flows-active', String(status.flows_active ?? 0));

    const badge = byId('system-state-badge');
    const bar = byId('system-status-bar');
    const statusText = byId('system-status-text');
    const trendText = byId('system-trend-text');

    let state = 'Safe';
    if (critical > 0) state = 'Under Attack';
    else if (confirmed > 0 || suspiciousBurst >= 10) state = 'Needs Attention';
    else if (String(status.status || '').toLowerCase() === 'running') state = 'Monitoring';

    if (badge) {
      badge.textContent = state;
      badge.className = 'badge';
      if (state === 'Under Attack') badge.classList.add('bg-danger');
      else if (state === 'Needs Attention') badge.classList.add('bg-warning', 'text-dark');
      else if (state === 'Monitoring') badge.classList.add('bg-info', 'text-dark');
      else badge.classList.add('bg-success');
    }

    if (bar) {
      bar.classList.remove('status-bar-safe', 'status-bar-monitoring', 'status-bar-attention', 'status-bar-attack');
      if (state === 'Under Attack') bar.classList.add('status-bar-attack');
      else if (state === 'Needs Attention') bar.classList.add('status-bar-attention');
      else if (state === 'Monitoring') bar.classList.add('status-bar-monitoring');
      else bar.classList.add('status-bar-safe');
    }

    if (statusText) {
      const runningPhrase = String(status.status || '').toLowerCase() === 'running'
        ? 'The system is actively monitoring network activity.'
        : 'Monitoring is currently paused.';

      const reviewPhrase = reviewFlows.length
        ? `${quantify(reviewFlows.length)} connection(s) look unusual and may need review.`
        : 'No unusual connections need review right now.';

      const attackPhrase = (critical + confirmed) > 0
        ? 'Confirmed attack patterns have been detected. Review the alerts below.'
        : 'No confirmed attacks were detected recently.';

      statusText.textContent = `${runningPhrase} ${reviewPhrase} ${attackPhrase}`;
    }

    if (trendText) {
      trendText.textContent = `Trend: ${trend}`;
    }
  }

  function serviceLabel(proto, dport) {
    const p = Number(proto);
    const port = Number(dport);
    const protoName = p === 6 ? 'TCP' : p === 17 ? 'UDP' : p === 1 ? 'ICMP' : 'Other';
    if (port === 443) return 'HTTPS (secure web)';
    if (port === 80) return 'HTTP (web)';
    if (port === 53) return 'DNS (name lookup)';
    if (port === 22) return 'SSH (remote login)';
    if (port === 25) return 'SMTP (email)';
    return `${protoName} port ${Number.isFinite(port) ? port : '?'}`;
  }

  function updateFlowsTable(flows) {
    const tbody = byId('flows-table-body');
    if (!tbody) return;

    tbody.innerHTML = '';
    for (const f of (flows || []).slice(0, 25)) {
      const tr = document.createElement('tr');

      const src = `${f?.src_ip ?? '—'}${f?.src_port != null ? ':' + f.src_port : ''}`;
      const dstIp = f?.dst_ip ?? '—';
      const dstPort = f?.dst_port != null ? ':' + f.dst_port : '';
      const dstDomain = f?.dst_domain;
      const dstDisplay = dstDomain ? `${dstDomain} (${dstIp}${dstPort})` : `${dstIp}${dstPort}`;

      const packets = Number(f?.packets_count ?? 0);
      const lastSeenSec = Number(f?.last_seen_seconds ?? NaN);
      const lastSeenText = Number.isFinite(lastSeenSec) ? `${lastSeenSec}s ago` : '—';

      tr.innerHTML = `
        <td class="text-nowrap">${src}</td>
        <td>
          <div class="text-nowrap">${dstDisplay}</div>
          ${dstDomain ? `<div class="text-muted small">IP: ${dstIp}</div>` : ''}
        </td>
        <td class="text-nowrap">${serviceLabel(f?.protocol, f?.dst_port)}</td>
        <td class="text-end">${Number.isFinite(packets) ? packets : 0}</td>
        <td class="text-end">${lastSeenText}</td>
      `;
      tbody.appendChild(tr);
    }

    if (!flows || flows.length === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td colspan="5" class="text-muted">No active flows detected yet.</td>';
      tbody.appendChild(tr);
    }
  }

  function updatePacketsTable(packets) {
    const tbody = byId('packets-table-body');
    const status = byId('packets-status');
    if (!tbody || !status) return;

    tbody.innerHTML = '';

    if (!packets || packets.length === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td colspan="6" class="text-muted">No packets captured yet.</td>';
      tbody.appendChild(tr);
      status.textContent = 'No packets available.';
      return;
    }

    for (const packet of packets.slice(0, 50)) {
      const tr = document.createElement('tr');

      const timestamp = new Date((packet.timestamp || 0) * 1000);
      const timeText = timestamp.toLocaleTimeString();

      const src = packet.src_ip ? `${packet.src_ip}${packet.src_port ? ':' + packet.src_port : ''}` : '—';
      const dstIp = packet.dst_ip || '—';
      const dstPort = packet.dst_port ? ':' + packet.dst_port : '';
      const dstDomain = packet.dst_domain;
      const dst = dstDomain
        ? `${dstDomain} (${dstIp}${dstPort})`
        : `${dstIp}${dstPort}`;

      const protocolNum = packet.protocol || 0;
      const protocolName = protocolNum === 6
        ? 'TCP'
        : protocolNum === 17
          ? 'UDP'
          : protocolNum === 1
            ? 'ICMP'
            : protocolNum.toString();

      const size = packet.size || 0;
      const payloadSize = packet.payload_size || 0;

      tr.innerHTML = `
        <td class="text-nowrap">${timeText}</td>
        <td class="text-nowrap">${src}</td>
        <td class="text-nowrap">${dst}</td>
        <td class="text-nowrap">${protocolName}</td>
        <td class="text-end">${size} B</td>
        <td class="text-end">${payloadSize} B</td>
      `;
      tbody.appendChild(tr);
    }

    status.textContent = `Showing ${Math.min(packets.length, 50)} of ${packets.length} recent packets.`;
  }

  function updateSummaryCards(snapshot) {
    const metrics = snapshot.metrics || {};
    const statistics = snapshot.statistics || {};
    const alertsStats = (statistics.alerts || {});

    const pps = metrics.packets_per_sec;
    if (typeof pps === 'number' && Number.isFinite(pps)) {
      setText('packets-per-sec', pps.toFixed(1));
    } else {
      setText('packets-per-sec', '—');
    }

    setText('traffic-state', metrics.ae_last_traffic_state || '—');
    setText('traffic-band', metrics.ae_last_band || metrics.ae_last_traffic_band || '—');

    const lastAttack = metrics.last_attack_type || 'None';
    setText('last-attack', lastAttack);

    const conf = metrics.last_confidence;
    const confirmed = alertsStats.confirmed_attacks_detected;
    const critical = alertsStats.critical_attacks_detected;
    const parts = [];
    if (typeof conf === 'number' && Number.isFinite(conf)) parts.push(`confidence ${(conf * 100).toFixed(1)}%`);
    if (confirmed != null) parts.push(`confirmed: ${confirmed}`);
    if (critical != null) parts.push(`critical: ${critical}`);
    setText('last-attack-meta', parts.length ? parts.join(' • ') : '—');
  }

  function updateReviewSection(reviewFlows) {
    const section = byId('review-section');
    const countEl = byId('review-count');
    const container = byId('review-items-container');
    if (!section || !countEl || !container) return;

    const items = Array.isArray(reviewFlows) ? reviewFlows : [];
    countEl.textContent = String(items.length);

    if (!items.length) {
      section.classList.add('d-none');
      container.innerHTML = '<div class="text-muted">No review items right now.</div>';
      return;
    }

    section.classList.remove('d-none');
    const rows = items.slice(0, 8).map((item) => {
      const flow = item.flow || {};
      const det = item.detection || {};
      const dst = flow.dst_domain || flow.dst_ip || 'unknown destination';
      const band = det.anomaly_percentile_band || 'unusual';
      const ts = item.timestamp || '';
      return `
        <div class="list-group-item">
          <div class="d-flex justify-content-between align-items-start gap-2">
            <div>
              <div class="d-flex align-items-center gap-2 flex-wrap">
                <span class="badge bg-warning text-dark">Review</span>
                <strong>Unusual connection</strong>
                <span class="text-muted small">(${band})</span>
              </div>
              <div class="small text-muted mt-1">Destination: ${dst}</div>
            </div>
            <div class="text-muted small text-end">${ts}</div>
          </div>
        </div>
      `.trim();
    });

    container.innerHTML = `
      <div class="list-group">
        ${rows.join('\n')}
      </div>
    `;
  }

  function updateAlertsSection(alerts) {
    // Find the alerts container in the modern dashboard
    const alertsContainer = document.querySelector('#alertTimeline') || document.querySelector('#alerts-timeline') || document.querySelector('.accordion#alertTimeline');
    if (!alertsContainer) {
      console.warn('Alerts container not found');
      return;
    }

    const items = Array.isArray(alerts) ? alerts : [];
    
    // Play sound when new alerts arrive
    if (items.length > lastAlertCount && lastAlertCount >= 0) {
      const newAlerts = items.length - lastAlertCount;
      console.log(`🚨 ${newAlerts} new alert(s) detected! Playing sound...`);
      playAttackAlert();
    }
    lastAlertCount = items.length;
    
    if (!items.length) {
      alertsContainer.innerHTML = `
        <div class="text-center py-5" style="color: var(--text-muted, #64748b);">
          <i class="fas fa-shield-alt fa-4x mb-3" style="opacity: 0.3;"></i>
          <p class="mb-0">No confirmed attacks detected recently.</p>
          <p class="small">System is actively monitoring for threats.</p>
        </div>
      `;
      return;
    }

    // Render alerts
    const alertsHtml = items.slice(0, 10).map((alert, idx) => {
      const det = alert.detection || {};
      const exp = alert.explanation || {};
      const flow = alert.flow || {};
      const level = det.taxonomy_level || 'Confirmed Attack';
      const dst = flow.dst_domain || flow.dst_ip || 'unknown';
      const topf = (exp.top_features || []).slice(0, 3);
      const badgeClass = ['Critical Attack', 'Confirmed Attack'].includes(level) ? 'badge-danger' : 'badge-warning';
      const badgeText = ['Critical Attack', 'Confirmed Attack'].includes(level) ? 'HIGH' : 'MEDIUM';
      
      const featuresHtml = topf.length 
        ? `<ul class="mt-2 mb-0" style="color: var(--text-secondary, #cbd5e1);">${topf.map(f => `<li>${f.name || 'Unusual network behavior'}</li>`).join('')}</ul>`
        : '<p class="mt-2 mb-0" style="color: var(--text-muted, #64748b);">Analysis in progress...</p>';

      return `
        <div class="accordion-item" style="background: var(--bg-card, #16213e); border: 1px solid var(--border-color, rgba(255,255,255,0.1)); margin-bottom: 8px; border-radius: 12px !important; overflow: hidden;">
          <h2 class="accordion-header">
            <button class="accordion-button collapsed" type="button"
                    style="background: var(--bg-card, #16213e); color: var(--text-primary, white);"
                    data-bs-toggle="collapse" data-bs-target="#collapse-dyn-${idx}">
              <div class="w-100 d-flex justify-content-between align-items-center pe-3">
                <div class="d-flex align-items-center gap-3">
                  <span class="badge ${badgeClass}">${badgeText}</span>
                  <div>
                    <strong>${det.attack_type || 'Potential Attack'}</strong>
                    <div class="small" style="color: var(--text-muted, #64748b);">Target: ${dst}</div>
                  </div>
                </div>
                <span class="small" style="color: var(--text-muted, #64748b);">${alert.timestamp || ''}</span>
              </div>
            </button>
          </h2>
          <div id="collapse-dyn-${idx}" class="accordion-collapse collapse">
            <div class="accordion-body" style="background: var(--bg-primary, #0f0f23); border-top: 1px solid var(--border-color, rgba(255,255,255,0.1));">
              <div class="alert alert-info mb-3">
                <strong><i class="fas fa-info-circle me-2"></i>What happened:</strong>
                The system detected activity matching known attack patterns targeting ${dst}.
              </div>
              <div class="mb-3">
                <strong style="color: var(--text-primary, white);">Key Indicators:</strong>
                ${featuresHtml}
              </div>
              <div class="d-flex gap-2 flex-wrap">
                <button class="btn btn-sm" style="background: rgba(16, 185, 129, 0.15); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.3);"
                        data-action="mark-safe" data-alert-id="${alert.id}">
                  <i class="fas fa-check me-1"></i>Mark Safe
                </button>
                <a href="/alerts/${alert.id}" class="btn btn-secondary btn-sm">
                  <i class="fas fa-search me-1"></i>Investigate
                </a>
              </div>
            </div>
          </div>
        </div>
      `;
    }).join('');

    alertsContainer.innerHTML = alertsHtml;
    
    // Re-attach action handlers for new buttons
    attachActions();
  }

  async function fetchPackets() {
    try {
      const resp = await fetch('/api/realtime/packets?limit=100&resolve_dns=1', { headers: { 'Accept': 'application/json' } });
      if (!resp.ok) {
        throw new Error(`packets fetch failed (${resp.status})`);
      }
      const data = await resp.json();
      return data.packets || [];
    } catch (e) {
      console.error('Failed to fetch packets:', e);
      return [];
    }
  }

  function attachActions() {
    document.querySelectorAll('[data-action="mark-safe"]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const alertId = btn.getAttribute('data-alert-id');
        if (!alertId) return;
        try {
          const form = new FormData();
          form.append('label', 'FP');
          form.append('comment', 'Marked safe from dashboard');
          await fetch(`/alerts/${alertId}/feedback`, { method: 'POST', body: form });
          location.reload();
        } catch {
          alert('Could not submit feedback. Please try again.');
        }
      });
    });
  }

  async function fetchSnapshot() {
    const resp = await fetch(SNAPSHOT_URL, { headers: { 'Accept': 'application/json' } });
    if (!resp.ok) {
      const t = await resp.text();
      throw new Error(`snapshot failed (${resp.status}): ${t}`);
    }
    return await resp.json();
  }

  async function refreshOnce() {
    try {
      const snapshot = await fetchSnapshot();
      updateSystemStatusBar(snapshot);
      updateSummaryCards(snapshot);
      updateReviewSection(snapshot.review_flows || []);
      updateAlertsSection(snapshot.recent_alerts || []);
      updateFlowsTable(snapshot.flows || []);
      
      // Fetch and update packets
      const packets = await fetchPackets();
      updatePacketsTable(packets);
    } catch (e) {
      if (window.Utils && typeof window.Utils.showError === 'function') {
        window.Utils.showError('Real-time update failed. Check if the host agent is running.');
      }
      // Keep quiet after showing an error; next refresh may recover.
      console.error(e);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    // Only run on dashboard page
    if (!byId('system-status-bar') && !byId('flows-table-body')) return;

    attachActions();
    
    // Enable audio on first user interaction (browser requirement)
    document.addEventListener('click', function enableAudio() {
      initAudioContext();
      // Remove listener after first click
      document.removeEventListener('click', enableAudio);
    }, { once: true });

    // Prime from embedded JSON if present (no-op if missing)
    refreshOnce();
    setInterval(refreshOnce, REFRESH_MS);
  });
})();
