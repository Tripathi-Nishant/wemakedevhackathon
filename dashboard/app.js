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
    ['skills', 'events', 'policy'].forEach((t) => {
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
