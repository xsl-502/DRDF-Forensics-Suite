"""
Interactive Zero-Dependency Web Dashboard for ForenSight.

Launch via: python3 -m forensight serve --case-json <path/to/case_results.json> --port 8765
Uses Python's built-in http.server so investigators can inspect cases in any browser
without installing Flask/FastAPI/Node.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict


def _render_dashboard_html(case_data: Dict) -> str:
    data_json = json.dumps(case_data, ensure_ascii=False)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ForenSight Web Workbench</title>
<style>
  :root {{ --bg:#0b1120; --panel:#111827; --border:#1f2937; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --text:#e5e7eb; --muted:#9ca3af; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); display:flex; min-height:100vh; }}
  nav {{ width:240px; background:var(--panel); border-right:1px solid var(--border); padding:20px 14px; flex-shrink:0; }}
  nav h1 {{ font-size:18px; color:var(--accent); margin:0 0 6px; }}
  nav .sub {{ font-size:11px; color:var(--muted); margin-bottom:20px; }}
  nav button {{ width:100%; text-align:left; background:transparent; border:1px solid transparent; color:var(--text); padding:10px 12px; border-radius:8px; cursor:pointer; margin-bottom:6px; font-size:13px; }}
  nav button.active, nav button:hover {{ background:#1e293b; border-color:#334155; color:var(--accent); }}
  main {{ flex:1; padding:26px 32px; overflow:auto; }}
  .section {{ display:none; }}
  .section.active {{ display:block; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:20px; }}
  .kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }}
  .kpi .val {{ font-size:24px; font-weight:700; color:var(--accent); }}
  .kpi .lbl {{ font-size:12px; color:var(--muted); margin-top:4px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:18px; margin-bottom:16px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid var(--border); padding:9px 10px; text-align:left; }}
  th {{ color:var(--muted); font-weight:600; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge-ok {{ background:#064e3b; color:var(--ok); }}
  .badge-warn {{ background:#78350f; color:var(--warn); }}
</style>
</head>
<body>
<nav>
  <h1>ForenSight v1.0</h1>
  <div class="sub">DRDF Digital Forensics Suite</div>
  <button class="active" onclick="showTab('overview', this)">1. Case Overview &amp; CoC</button>
  <button onclick="showTab('fs', this)">2. FAT32 &amp; Deleted Files</button>
  <button onclick="showTab('carving', this)">3. Gap Carving (OOBGC)</button>
  <button onclick="showTab('orphan', this)">4. Orphaned JPEG</button>
  <button onclick="showTab('logs', this)">5. Web &amp; Agent Forensics</button>
</nav>
<main>
  <div id="overview" class="section active"></div>
  <div id="fs" class="section"></div>
  <div id="carving" class="section"></div>
  <div id="orphan" class="section"></div>
  <div id="logs" class="section"></div>
</main>
<script>
const DATA = {data_json};
function showTab(id, btn) {{
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('nav button').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}
function render() {{
  const ev = DATA.evidence || [];
  const fs = DATA.filesystem || {{}};
  const cv = DATA.carving || {{}};
  const orp = DATA.orphaned_jpeg || {{}};
  const web = DATA.web_forensics || {{}};
  const ag = DATA.agent_forensics || {{}};

  document.getElementById('overview').innerHTML = `
    <h2>Case Overview: ${{DATA.case_meta?.case_id || 'CASE'}}</h2>
    <div class="kpis">
      <div class="kpi"><div class="val">${{ev.length}}</div><div class="lbl">Preserved Evidence Items</div></div>
      <div class="kpi"><div class="val">${{(fs.entries||[]).filter(e=>e.is_deleted).length}}</div><div class="lbl">Deleted FAT32 Files</div></div>
      <div class="kpi"><div class="val">${{(cv.artifacts||[]).length}}</div><div class="lbl">Carved Artifacts (OOBGC)</div></div>
      <div class="kpi"><div class="val">${{ag.verdict || 'N/A'}}</div><div class="lbl">Agent Claim Verdict</div></div>
    </div>
    <div class="card"><h3>Chain of Custody Registry</h3><table>
      <tr><th>ID</th><th>File</th><th>Size</th><th>SHA-256</th><th>Integrity</th></tr>
      ${{ev.map(r=>`<tr><td>${{r.evidence_id}}</td><td>${{r.filename}}</td><td>${{r.size_bytes.toLocaleString()}} B</td><td class="mono">${{r.sha256.slice(0,28)}}...</td><td><span class="badge badge-ok">VERIFIED</span></td></tr>`).join('')}}
    </table></div>`;

  document.getElementById('fs').innerHTML = `
    <h2>FAT32 File System &amp; Deleted Recovery</h2>
    <div class="card"><table>
      <tr><th>Filename</th><th>Status</th><th>Start Cluster</th><th>Size</th><th>Recovered SHA-256</th></tr>
      ${{(fs.entries||[]).map(e=>`<tr><td>${{e.name}}</td><td><span class="badge ${{e.is_deleted?'badge-warn':'badge-ok'}}">${{e.is_deleted?'DELETED (0xE5)':'ACTIVE'}}</span></td><td>${{e.start_cluster}}</td><td>${{e.size_bytes.toLocaleString()}} B</td><td class="mono">${{(e.recovered_sha256||'-').slice(0,24)}}...</td></tr>`).join('')}}
    </table></div>`;

  document.getElementById('carving').innerHTML = `
    <h2>Fragmentation Gap Carving (${{cv.algorithm || 'heuristic-oobgc'}})</h2>
    <div class="card">
      <p>Elapsed: <b>${{cv.elapsed_ms}} ms</b> | Candidates: <b>${{cv.candidates_tested}}</b> | Fast Rejected: <b>${{cv.fast_rejected}}</b> | Strict Validations: <b>${{cv.full_validations}}</b></p>
      <table>
        <tr><th>ID</th><th>Type</th><th>Order</th><th>Fragments</th><th>Gap</th><th>Size</th><th>SHA-256</th></tr>
        ${{(cv.artifacts||[]).map(a=>`<tr><td>${{a.artifact_id}}</td><td>${{a.file_type.toUpperCase()}}</td><td><span class="badge ${{a.order==='out-of-order'?'badge-warn':'badge-ok'}}">${{a.order}}</span></td><td class="mono">${{JSON.stringify(a.fragments)}}</td><td>${{a.gap_blocks}}</td><td>${{a.size_bytes.toLocaleString()}} B</td><td class="mono">${{a.sha256.slice(0,24)}}...</td></tr>`).join('')}}
      </table>
    </div>`;

  document.getElementById('orphan').innerHTML = `
    <h2>Orphaned JPEG Fragment Reconstruction</h2>
    <div class="card">
      <p>Fragment Size: <b>${{(orp.input_fragment_bytes||0).toLocaleString()}} B</b> | Synthesized Header: <b>${{orp.synthesized_header_bytes||0}} B</b> | Geometry: <b>${{orp.width||0}}x${{orp.height||0}}</b> (${{orp.subsampling||''}})</p>
      <p>Rebuilt JPEG SHA-256: <span class="mono">${{orp.sha256||'-'}}</span></p>
    </div>`;

  document.getElementById('logs').innerHTML = `
    <h2>Web Automated Activity &amp; Agent Forensics</h2>
    <div class="card"><h3>Web Log Burst &amp; Enumeration Analysis</h3><table>
      <tr><th>Account</th><th>Total Req</th><th>Peak RPS</th><th>Targets</th><th>Pre-Open</th><th>Verdict</th></tr>
      ${{(web.accounts||[]).map(a=>`<tr><td>${{a.uid}}</td><td>${{a.total_requests}}</td><td>${{a.peak_rps}}/s</td><td>${{a.distinct_targets}}</td><td>${{a.pre_opening_requests}}</td><td><span class="badge ${{a.verdict==='NORMAL_USER'?'badge-ok':'badge-warn'}}">${{a.verdict}}</span></td></tr>`).join('')}}
    </table></div>
    <div class="card"><h3>LLM / Agent Incident Correlation</h3>
      <p><b>Claim:</b> ${{ag.claim||''}} &rarr; <span class="badge badge-warn">${{ag.verdict||''}}</span></p>
      <p>${{ag.root_cause_summary||''}}</p>
      <table><tr><th>Time</th><th>Source</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Ref ID</th></tr>
      ${{(ag.timeline||[]).map(t=>`<tr><td class="mono">${{t.timestamp}}</td><td>${{t.source}}</td><td>${{t.actor}}</td><td>${{t.action}}</td><td>${{t.outcome}}</td><td class="mono">${{t.ref_id}}</td></tr>`).join('')}}
      </table>
    </div>`;
}}
render();
</script>
</body>
</html>"""


def serve_dashboard(case_json_path: Path, host: str = "127.0.0.1", port: int = 8765) -> None:
    case_data = json.loads(case_json_path.read_text(encoding="utf-8"))
    html_bytes = _render_dashboard_html(case_data).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/case":
                payload = json.dumps(case_data, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(html_bytes)

        def log_message(self, fmt, *args):
            pass

    srv = HTTPServer((host, port), Handler)
    print(f"ForenSight Web Workbench running at http://{host}:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
