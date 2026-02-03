// ================ Audio Alert System ================
let audioContext = null;
let lastAlertCount = -1;

function initAudioContext() {
  if (!audioContext) {
    try {
      audioContext = new (window.AudioContext || window.webkitAudioContext)();
      console.log('🔊 Audio context initialized');
    } catch (e) {
      console.warn('Web Audio API not available:', e);
    }
  }
  return audioContext;
}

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
    
    const now = ctx.currentTime;
    gainNode.gain.setValueAtTime(0, now);
    gainNode.gain.linearRampToValueAtTime(0.5, now + 0.01);
    gainNode.gain.linearRampToValueAtTime(0.3, now + duration * 0.7);
    gainNode.gain.linearRampToValueAtTime(0, now + duration);
    
    oscillator.start(now);
    oscillator.stop(now + duration);
  } catch (e) {
    console.warn('Could not play alert sound:', e);
  }
}

function playAttackAlert() {
  console.log('🚨 Playing attack alert sound!');
  playAlertBeep(880, 0.15, 'square');
  setTimeout(() => playAlertBeep(660, 0.25, 'square'), 180);
}

// Initialize audio on first user interaction
document.addEventListener('click', initAudioContext, { once: true });

// ================ Utility Functions ================
function fmtTs(ts) {
  if (!ts) return '—';
  try { return new Date(ts * 1000).toLocaleTimeString(); } catch { return String(ts); }
}

function protoName(p) {
  if (p === 6) return 'TCP';
  if (p === 17) return 'UDP';
  if (p === 1) return 'ICMP';
  return String(p || '—');
}

function renderSpark(points) {
  const svg = document.getElementById('spark');
  svg.innerHTML = '';
  if (!points || points.length < 2) return;

  const w = 600, h = 120;
  const vals = points.map(p => (p.ae_last_reconstruction_error ?? null)).filter(v => typeof v === 'number');
  if (vals.length < 2) return;

  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const span = (max - min) || 1;

  const step = w / Math.max(1, points.length - 1);
  let d = '';
  points.forEach((p, i) => {
    const v = (typeof p.ae_last_reconstruction_error === 'number') ? p.ae_last_reconstruction_error : min;
    const x = i * step;
    const y = h - ((v - min) / span) * (h - 10) - 5;
    d += (i === 0 ? 'M' : 'L') + x.toFixed(2) + ' ' + y.toFixed(2) + ' ';
  });

  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', d.trim());
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', '#7aa2ff');
  path.setAttribute('stroke-width', '2');
  svg.appendChild(path);
}

function updateActionsFromLatestEvent(events) {
  const list = document.getElementById('actions');
  const status = document.getElementById('actions-status');
  list.innerHTML = '';
  if (!events || events.length === 0) {
    status.textContent = 'No local events yet.';
    return;
  }

  const latest = events[0];
  const acts = (((latest.payload || {}).recommended_actions) || []);
  if (!acts.length) {
    status.textContent = 'No actions attached to latest event.';
    return;
  }

  status.textContent = `Latest event #${latest.id} (${latest.event_type})`;
  acts.forEach(a => {
    const li = document.createElement('li');
    const sev = (a.severity || 'low').toLowerCase();
    li.className = 'sev-' + sev;
    li.textContent = `${a.title}: ${a.action}`;
    list.appendChild(li);
  });
}

async function fetchAndRender() {
  try {
    const [mRes, hRes, pRes, fRes, eRes] = await Promise.all([
      fetch('/api/realtime/metrics'),
      fetch('/api/realtime/metrics/history?count=120'),
      fetch('/api/realtime/packets?limit=50&resolve_dns=1'),
      fetch('/api/realtime/flows?limit=10&resolve_dns=1'),
      fetch('/api/local/events?limit=20'),
    ]);

    const metrics = await mRes.json();
    const hist = await hRes.json();
    const packets = await pRes.json();
    const flows = await fRes.json();
    const events = await eRes.json();

    document.getElementById('pps').textContent = (metrics.packets_per_sec != null)
      ? metrics.packets_per_sec.toFixed(1)
      : '—';
    document.getElementById('pps-meta').textContent = `captured: ${metrics.network_packets_captured || 0}`;

    document.getElementById('traffic').textContent = metrics.ae_last_traffic_state || '—';
    document.getElementById('band').textContent = metrics.ae_last_band || '—';

    // Prefer flow-level async reverse DNS (shows IP immediately, domain later when cached)
    let targetText = '';
    const flow0 = (flows.flows || [])[0] || {};
    const flowDomain = flow0.dst_domain;
    const flowIp = flow0.dst_ip;
    if (flowDomain) targetText = flowDomain;
    else if (flowIp) targetText = flowIp;
    else targetText = [metrics.last_dst_domain, metrics.last_dst_ip].filter(Boolean).join(' / ');
    document.getElementById('target').textContent = targetText || '—';

    const atk = metrics.last_attack_type ? `${metrics.last_attack_type} (${metrics.last_confidence ?? '—'})` : '—';
    document.getElementById('attack').textContent = atk;

    renderSpark((hist.history || []));

    // Packets
    const pb = document.getElementById('packets-body');
    const ps = document.getElementById('packets-status');
    pb.innerHTML = '';
    const rows = packets.packets || [];
    ps.textContent = `Loaded ${rows.length} packet(s).`;
    rows.slice(0, 50).forEach(pkt => {
      const tr = document.createElement('tr');
      const dstIp = pkt.dst_ip || '—';
      const dstPort = pkt.dst_port ? ':' + pkt.dst_port : '';
      const dstDomain = pkt.dst_domain;
      const dstText = dstDomain ? `${dstDomain} (${dstIp}${dstPort})` : `${dstIp}${dstPort}`;

      tr.innerHTML = `
        <td>${fmtTs(pkt.timestamp)}</td>
        <td>${pkt.src_ip || '—'}:${pkt.src_port || ''}</td>
        <td>${dstText}</td>
        <td>${protoName(pkt.protocol)}</td>
        <td>${pkt.size || '—'}</td>
      `;
      pb.appendChild(tr);
    });

    updateActionsFromLatestEvent(events.events || []);
    
    // Check for new alerts and play sound
    try {
      const alertRes = await fetch('/api/realtime/alerts?count=10');
      const alertData = await alertRes.json();
      const alertCount = alertData.total || (alertData.alerts || []).length;
      
      // Update alert display if element exists
      const alertElem = document.getElementById('alert-count');
      if (alertElem) {
        alertElem.textContent = alertCount;
      }
      
      // Play sound on new alerts
      if (alertCount > lastAlertCount && lastAlertCount >= 0) {
        console.log(`🚨 New alerts detected! (${lastAlertCount} -> ${alertCount})`);
        playAttackAlert();
      }
      lastAlertCount = alertCount;
    } catch (alertErr) {
      console.warn('Could not fetch alerts:', alertErr);
    }
    
  } catch (err) {
    const ps = document.getElementById('packets-status');
    ps.textContent = 'Error: ' + err;
  }
}

fetchAndRender();
setInterval(fetchAndRender, 2000);
