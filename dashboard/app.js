// Guardian IA demo dashboard. Served by the backend under /dashboard/, with a
// Content-Security-Policy that only allows this same-origin script.

const API = location.protocol.startsWith('http') ? location.origin : 'http://localhost:4000';
const tokenInput = document.getElementById('tokenInput');

// The token is typed by the user (or fetched in demo mode) and kept for this
// browser tab only; it is never written into the page source.
tokenInput.value = sessionStorage.getItem('guardianToken') || '';
tokenInput.addEventListener('change', () => {
  sessionStorage.setItem('guardianToken', tokenInput.value.trim());
  refresh();
});
document.getElementById('refreshBtn').addEventListener('click', () => refresh());

// Alert fields come from monitored machines and from the LLM: they are
// untrusted and must be escaped before being inserted as HTML.
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
}

function levelClass(lvl) {
  if (lvl >= 10) return 'high';
  if (lvl >= 6) return 'medium';
  return 'low';
}

function timeAgo(ts) {
  const diff = Math.floor((Date.now() - new Date(ts)) / 1000);
  if (!Number.isFinite(diff)) return '';
  if (diff < 60) return `il y a ${diff}s`;
  if (diff < 3600) return `il y a ${Math.floor(diff / 60)} min`;
  return `il y a ${Math.floor(diff / 3600)} h`;
}

// In demo mode the backend hands out a token for the sample customer.
async function loadDemoToken() {
  if (sessionStorage.getItem('guardianToken')) return;
  try {
    const res = await fetch(`${API}/demo/token`);
    if (!res.ok) return;
    const { token } = await res.json();
    sessionStorage.setItem('guardianToken', token);
    tokenInput.value = token;
    document.getElementById('demoBanner').style.display = 'block';
  } catch {
    // Not in demo mode: the user pastes a token instead.
  }
}

async function api(path) {
  const token = sessionStorage.getItem('guardianToken');
  if (!token) throw new Error('Saisissez un jeton JWT en haut à droite');
  const res = await fetch(`${API}${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 401) sessionStorage.removeItem('guardianToken');
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function setStatus(ok, text) {
  const dot = document.getElementById('statusDot');
  const color = ok ? '#10b981' : '#ef4444';
  dot.style.background = color;
  dot.style.boxShadow = `0 0 6px ${color}`;
  document.getElementById('statusText').textContent = text;
}

function renderScore({ score, explanation, summary }) {
  const deg = Math.round((score / 100) * 360);
  document.getElementById('scoreValue').textContent = score;
  document.getElementById('scoreRing').style.background =
    `conic-gradient(#6366f1 ${deg}deg, #2d3148 ${deg}deg)`;
  document.getElementById('scoreExpl').textContent = explanation;
  document.getElementById('countAgents').textContent = summary.agents;
}

function renderAlerts(alerts) {
  const list = document.getElementById('alertList');
  document.getElementById('countAlerts').textContent = alerts.length;
  document.getElementById('alertBadge').textContent = `${alerts.length} alerte${alerts.length > 1 ? 's' : ''}`;

  if (alerts.length === 0) {
    list.innerHTML = `
      <div class="empty-state">
        <div class="icon">✅</div>
        <div>Aucune alerte — tout semble calme</div>
      </div>`;
    return;
  }

  list.innerHTML = alerts.map((a) => {
    const level = Number(a.level) || 0;
    const cls = levelClass(level);
    return `
      <div class="alert-item level-${cls}">
        <div class="level-badge ${cls}">N${level}</div>
        <div class="alert-body">
          <div class="alert-fr">${escapeHtml(a.explanation || a.rule)}</div>
          ${a.explanation ? `<div class="alert-raw">${escapeHtml(a.rule)}</div>` : ''}
        </div>
        <div class="alert-meta">
          <div class="alert-agent">🖥 ${escapeHtml(a.agent)}</div>
          <div class="alert-time">${escapeHtml(timeAgo(a.timestamp))}</div>
        </div>
      </div>`;
  }).join('');
}

function percent(part, total) {
  return total ? `${Math.round((part / total) * 100)} %` : '—';
}

function renderPhishing(campaigns) {
  const body = document.getElementById('phishingBody');
  if (campaigns.length === 0) {
    body.innerHTML = '<tr><td colspan="6">Aucune campagne</td></tr>';
    return;
  }
  body.innerHTML = campaigns.map((c) => {
    const s = c.stats || {};
    return `
      <tr>
        <td>${escapeHtml(c.name)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td class="num">${Number(s.sent) || 0}</td>
        <td class="num">${percent(s.clicked, s.sent)}</td>
        <td class="num">${percent(s.submitted_data, s.sent)}</td>
        <td class="num">${percent(s.email_reported, s.sent)}</td>
      </tr>`;
  }).join('');
}

async function refresh(isRetry = false) {
  const box = document.getElementById('errorBox');
  const list = document.getElementById('alertList');
  list.innerHTML = '<div class="loading"><div class="spinner"></div> Chargement…</div>';
  box.style.display = 'none';

  try {
    const [alertsData, stats, phishing] = await Promise.all([api('/alerts'), api('/stats'), api('/phishing')]);
    setStatus(true, 'Backend connecté');
    renderAlerts(alertsData.alerts || []);
    renderScore(stats);
    renderPhishing(phishing.campaigns || []);
    document.getElementById('lastUpdate').textContent = new Date().toLocaleTimeString('fr-FR');
  } catch (err) {
    // An expired demo token (e.g. after a server restart) is replaced once.
    if (!isRetry && err.message === 'HTTP 401') {
      await loadDemoToken();
      if (sessionStorage.getItem('guardianToken')) return refresh(true);
    }
    setStatus(false, 'Backend déconnecté');
    box.style.display = 'block';
    box.textContent = `Erreur : ${err.message}`;
    list.innerHTML = '';
  }
}

loadDemoToken().then(() => refresh());
setInterval(() => refresh(), 30000);
