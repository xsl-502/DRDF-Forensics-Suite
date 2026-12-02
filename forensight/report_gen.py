"""
Module 5: Automated HTML & JSON Forensic Case Report Generator.

Aggregates outputs from EvidenceVault, FAT32Analyzer, CarvingEngine,
Orphaned JPEG Reconstructor, and Timeline/Agent Forensics into a
self-contained, court-ready HTML report and machine-readable JSON bundle.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict


def generate_html_report(case_bundle: Dict, output_html: Path) -> Path:
    """Render a self-contained HTML forensic case report."""
    meta = case_bundle.get("case_meta", {})
    ev = case_bundle.get("evidence", [])
    fs = case_bundle.get("filesystem", {})
    carve = case_bundle.get("carving", {})
    orphan = case_bundle.get("orphaned_jpeg", {})
    web = case_bundle.get("web_forensics", {})
    agent = case_bundle.get("agent_forensics", {})

    ev_rows = "".join(
        f"<tr><td>{html.escape(r['evidence_id'])}</td><td>{html.escape(r['filename'])}</td>"
        f"<td>{r['size_bytes']:,} B</td><td class='mono'>{r['sha256'][:24]}...</td>"
        f"<td class='ok'>{'VERIFIED' if r.get('verified') else 'MISMATCH'}</td></tr>"
        for r in ev
    )

    fs_entries = fs.get("entries", [])
    fs_rows = "".join(
        f"<tr><td>{html.escape(e['name'])}</td>"
        f"<td class='{'warn' if e['is_deleted'] else 'ok'}'>{'DELETED (0xE5)' if e['is_deleted'] else 'ACTIVE'}</td>"
        f"<td>{e['start_cluster']}</td><td>{e['size_bytes']:,} B</td>"
        f"<td class='mono'>{(e.get('recovered_sha256') or '-')[:20]}...</td></tr>"
        for e in fs_entries
    )

    carve_rows = "".join(
        f"<tr><td>{a['artifact_id']}</td><td>{a['file_type'].upper()}</td>"
        f"<td>{a['order']}</td><td>{a['fragments']}</td><td>{a['gap_blocks']}</td>"
        f"<td>{a['size_bytes']:,} B</td><td class='mono'>{a['sha256'][:20]}...</td></tr>"
        for a in carve.get("artifacts", [])
    )

    web_rows = "".join(
        f"<tr><td>{a['uid']}</td><td>{a['total_requests']}</td><td>{a['peak_rps']}/s</td>"
        f"<td>{a['distinct_targets']}</td><td>{a['pre_opening_requests']}</td>"
        f"<td class='{'warn' if a['verdict'] != 'NORMAL_USER' else 'ok'}'>{a['verdict']}</td></tr>"
        for a in web.get("accounts", [])
    )

    agent_rows = "".join(
        f"<tr><td class='mono'>{t['timestamp']}</td><td>{t['source']}</td><td>{t['actor']}</td>"
        f"<td>{html.escape(t['action'])}</td><td>{html.escape(t['outcome'])}</td><td class='mono'>{t['ref_id']}</td></tr>"
        for t in agent.get("timeline", [])
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ForenSight Forensic Report — {html.escape(meta.get('case_id', 'CASE'))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:28px; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  h1 {{ color:#38bdf8; margin-bottom:4px; }}
  h2 {{ color:#7dd3fc; border-bottom:1px solid #334155; padding-bottom:6px; margin-top:28px; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px 20px; margin:14px 0; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid #334155; padding:8px 10px; text-align:left; }}
  th {{ color:#94a3b8; font-weight:600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; }}
  .ok {{ color:#34d399; font-weight:600; }}
  .warn {{ color:#fbbf24; font-weight:600; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:16px 0; }}
  .kpi {{ background:#1e293b; border:1px solid #334155; border-radius:8px; padding:14px; }}
  .kpi .v {{ font-size:22px; font-weight:700; color:#38bdf8; }}
  .kpi .l {{ font-size:12px; color:#94a3b8; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>ForenSight — Automated Digital Forensics Report</h1>
  <p style="color:#94a3b8;">Case ID: <b>{html.escape(meta.get('case_id',''))}</b> | Examiner: <b>{html.escape(meta.get('examiner',''))}</b> | Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}</p>

  <div class="grid">
    <div class="kpi"><div class="v">{len(ev)}</div><div class="l">Preserved Evidence Items</div></div>
    <div class="kpi"><div class="v">{sum(1 for e in fs_entries if e['is_deleted'])}</div><div class="l">FAT32 Deleted Files Recovered</div></div>
    <div class="kpi"><div class="v">{len(carve.get('artifacts', []))}</div><div class="l">Carved Artifacts (OOBGC)</div></div>
    <div class="kpi"><div class="v">{agent.get('verdict', 'N/A')}</div><div class="l">Agent Forensics Claim Verdict</div></div>
  </div>

  <h2>1. Evidence Preservation &amp; Chain of Custody</h2>
  <div class="card"><table><tr><th>ID</th><th>Filename</th><th>Size</th><th>SHA-256</th><th>Status</th></tr>{ev_rows}</table></div>

  <h2>2. FAT32 File System &amp; Deleted File Recovery</h2>
  <div class="card"><table><tr><th>Name</th><th>Status</th><th>Start Cluster</th><th>Size</th><th>Recovered SHA-256</th></tr>{fs_rows}</table></div>

  <h2>3. Advanced Fragmentation Gap Carving ({html.escape(carve.get('algorithm',''))})</h2>
  <div class="card">
    <p>Elapsed: <b>{carve.get('elapsed_ms', 0)} ms</b> | Candidates: <b>{carve.get('candidates_tested', 0)}</b> | Fast Rejected: <b>{carve.get('fast_rejected', 0)}</b> | Strict Validations: <b>{carve.get('full_validations', 0)}</b></p>
    <table><tr><th>ID</th><th>Type</th><th>Order</th><th>Block Fragments</th><th>Gap</th><th>Size</th><th>SHA-256</th></tr>{carve_rows}</table>
  </div>

  <h2>4. Orphaned JPEG Fragment Reconstruction</h2>
  <div class="card">
    <p>Input Fragment: <b>{orphan.get('input_fragment_bytes', 0):,} B</b> | Synthesized Header: <b>{orphan.get('synthesized_header_bytes', 0)} B</b> | Target Geometry: <b>{orphan.get('width',0)}x{orphan.get('height',0)}</b> ({html.escape(str(orphan.get('subsampling','')))}) | Rebuilt SHA-256: <span class="mono">{str(orphan.get('sha256',''))[:24]}...</span></p>
  </div>

  <h2>5. Web Log Automated-Activity Forensics</h2>
  <div class="card"><table><tr><th>Account</th><th>Total Req</th><th>Peak RPS</th><th>Distinct Targets</th><th>Pre-Opening</th><th>Verdict</th></tr>{web_rows}</table></div>

  <h2>6. LLM / Agent &amp; Database Audit Correlation</h2>
  <div class="card">
    <p><b>Claim:</b> {html.escape(agent.get('claim',''))} &rarr; <span class="warn">{html.escape(agent.get('verdict',''))}</span></p>
    <p><b>Root Cause:</b> {html.escape(agent.get('root_cause_summary',''))}</p>
    <table><tr><th>Time</th><th>Source</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Ref ID</th></tr>{agent_rows}</table>
  </div>
</div>
</body>
</html>"""

    output_html.parent.mkdir(parents=True, exist_ok=True)
    output_html.write_text(doc, encoding="utf-8")
    return output_html
