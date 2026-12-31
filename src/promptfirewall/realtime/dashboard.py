"""Self-contained dashboard page (no external assets)."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>LLM Prompt-Injection Firewall - Real-Time Dashboard</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#0f172a;color:#e2e8f0}
h1{font-size:1.3rem} .cards{display:flex;gap:1rem;flex-wrap:wrap}
.card{background:#1e293b;border-radius:.6rem;padding:1rem 1.4rem;min-width:8rem}
.card b{font-size:1.6rem;display:block}
table{border-collapse:collapse;width:100%;margin-top:1.2rem;font-size:.85rem}
td,th{padding:.4rem .6rem;border-bottom:1px solid #334155;text-align:left}
.ALLOW{color:#4ade80}.FLAG{color:#facc15}.BLOCK{color:#f87171}
input,select,button{padding:.5rem;border-radius:.4rem;border:1px solid #334155;
background:#1e293b;color:#e2e8f0} button{cursor:pointer}
.note{color:#94a3b8;font-size:.8rem}
</style></head><body>
<h1>LLM Prompt-Injection Firewall - Real-Time Dashboard</h1>
<div class="cards" id="cards"></div>
<h2>Try a check</h2>
<input id="text" size="70" placeholder="Type a prompt to check">
<select id="source"><option>prompt</option><option>document</option>
<option>ticket</option><option>tool_result</option></select>
<button onclick="run()">Check</button>
<pre id="out"></pre>
<table><thead><tr><th>Time (UTC)</th><th>Session</th><th>Direction</th>
<th>Source</th><th>Verdict</th><th>Score</th><th>Reasons</th>
<th>Latency ms</th><th>Hash</th></tr></thead><tbody id="rows"></tbody></table>
<p class="note">History is in-memory and stores hashes/metadata only -
never message text or secrets. Refreshes every 3 seconds.</p>
<script>
async function refresh(){
  const s=await (await fetch('/v1/stats')).json();
  document.getElementById('cards').innerHTML=
    [['Checks',s.checks],['ALLOW',s.verdicts.ALLOW],['FLAG',s.verdicts.FLAG],
     ['BLOCK',s.verdicts.BLOCK],['Avg latency ms',s.avg_check_latency_ms]]
    .map(([k,v])=>`<div class="card"><b>${v}</b>${k}</div>`).join('');
  const h=await (await fetch('/v1/history?limit=50')).json();
  document.getElementById('rows').innerHTML=h.history.map(i=>
   `<tr><td>${i.time}</td><td>${i.session_id||'-'}</td><td>${i.direction}</td>
    <td>${i.source}</td><td class="${i.verdict}">${i.verdict}</td><td>${i.score}</td>
    <td>${i.reasons.join(', ')||'-'}</td><td>${i.latency_ms}</td>
    <td>${i.text_sha256_16}</td></tr>`).join('');
}
async function run(){
  const r=await fetch('/v1/check/input',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({text:document.getElementById('text').value,
      source:document.getElementById('source').value})});
  document.getElementById('out').textContent=
    JSON.stringify(await r.json(),null,2); refresh();
}
refresh(); setInterval(refresh,3000);
</script></body></html>
"""
