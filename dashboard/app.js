const $ = (id) => document.getElementById(id);

$('apiUrl').value = sessionStorage.getItem('tripwire_api') || '';
$('apiKey').value = sessionStorage.getItem('tripwire_key') || '';

function headers() {
  return {
    'Content-Type': 'application/json',
    'x-api-key': $('apiKey').value.trim(),
  };
}

function apiBase() {
  return $('apiUrl').value.trim().replace(/\/+$/, '');
}

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    ['skills', 'events', 'policy', 'xray'].forEach((t) => {
      $('tab-' + t).classList.toggle('hidden', btn.dataset.tab !== t);
    });
  });
});

$('connectBtn').addEventListener('click', async () => {
  sessionStorage.setItem('tripwire_api', apiBase());
  sessionStorage.setItem('tripwire_key', $('apiKey').value.trim());
  $('connStatus').textContent = 'Connected';
  await Promise.all([loadSkills(), loadEvents(), loadPolicy()]);
});

async function loadSkills() {
  if (!apiBase()) return;
  const r = await fetch(apiBase() + '/v1/skills', { headers: headers() });
  const data = await r.json();
  const body = $('skillsBody');
  body.innerHTML = '';
  (data.skills || []).forEach((s) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${s.skillId}</td><td>${s.sourceUrl}</td><td><code>${(s.pinnedTreeHash || '').slice(0, 18)}</code></td><td>${s.lastCheckedAt || ''}</td><td class="status-${s.status}">${s.status}</td>`;
    body.appendChild(tr);
  });
}

async function loadEvents() {
  if (!apiBase()) return;
  const q = new URLSearchParams({
    type: $('filterType').value,
    severity: $('filterSev').value,
  });
  const r = await fetch(apiBase() + '/v1/events?' + q.toString(), { headers: headers() });
  const data = await r.json();
  const body = $('eventsBody');
  body.innerHTML = '';
  (data.events || []).forEach((e) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${e.id}</td><td>${e.type}</td><td>${e.severity}</td><td><code>${e.details}</code></td>`;
    body.appendChild(tr);
  });
}

async function loadPolicy() {
  if (!apiBase()) return;
  const r = await fetch(apiBase() + '/v1/policy', { headers: headers() });
  $('policyText').value = await r.text();
}

$('savePolicy').addEventListener('click', async () => {
  const r = await fetch(apiBase() + '/v1/policy', {
    method: 'PUT',
    headers: { 'Content-Type': 'text/yaml', 'x-api-key': $('apiKey').value.trim() },
    body: $('policyText').value,
  });
  $('policyStatus').textContent = r.ok ? 'Saved!' : 'Error: ' + (await r.text());
});

$('refreshSkills').addEventListener('click', loadSkills);
$('refreshEvents').addEventListener('click', loadEvents);

function updateDoomsdayClock(events) {
  let seconds = 600; // 10:00 to midnight
  (events || []).forEach((e) => {
    if (e.type === 'rug_pull') seconds -= 180;
    else if (e.type === 'runtime_block') seconds -= 90;
    else if (e.type === 'drift') seconds -= 45;
  });
  if (seconds < 15) seconds = 15;
  const m = Math.floor(seconds / 60);
  const s = String(seconds % 60).padStart(2, '0');
  const el = $('clockVal');
  el.textContent = `${m}:${s}`;
  el.style.color = seconds <= 180 ? '#f87171' : seconds <= 360 ? '#facc15' : '#4ade80';
}

const origLoadEvents = loadEvents;
loadEvents = async function () {
  await origLoadEvents();
  const rows = $('eventsBody').querySelectorAll('tr');
  const evs = Array.from(rows).map((r) => ({ type: r.children[1].textContent }));
  updateDoomsdayClock(evs);
};

$('xrayBtn').addEventListener('click', () => {
  const raw = $('xrayInput').value;
  let visible = '';
  let tagDecoded = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xE0000 && cp <= 0xE007F) {
      tagDecoded += String.fromCodePoint(cp - 0xE0000);
      visible += `[U+${cp.toString(16).toUpperCase()}]`;
    } else if ((cp >= 0x200B && cp <= 0x200D) || cp === 0x2060 || cp === 0xFEFF || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) {
      visible += `[U+${cp.toString(16).toUpperCase()}]`;
    } else {
      visible += ch;
    }
  }
  $('xrayOutput').textContent = visible;
  const msgs = [];
  if (tagDecoded) msgs.push('Decoded Unicode Tag Smuggling: ' + tagDecoded);
  const b64Matches = raw.match(/[A-Za-z0-9+/]{40,}={0,2}/g) || [];
  b64Matches.forEach((m) => {
    try { msgs.push('Decoded Base64: ' + atob(m)); } catch (_) {}
  });
  $('xrayDecoded').textContent = msgs.join(' | ');
});

function downloadFile(name, content, mime) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([content], { type: mime }));
  a.download = name;
  a.click();
}

function currentEvents() {
  return Array.from($('eventsBody').querySelectorAll('tr')).map((r) => ({
    id: r.children[0].textContent,
    type: r.children[1].textContent,
    severity: r.children[2].textContent,
    details: r.children[3].textContent,
  }));
}

$('exportJson').addEventListener('click', () => {
  downloadFile('tripwire-events.json', JSON.stringify(currentEvents(), null, 2), 'application/json');
});

$('exportCsv').addEventListener('click', () => {
  const rows = [['id', 'type', 'severity', 'details'], ...currentEvents().map((e) => [e.id, e.type, e.severity, JSON.stringify(e.details)])];
  downloadFile('tripwire-events.csv', rows.map((r) => r.join(',')).join('\n'), 'text/csv');
});
