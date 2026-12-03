"""
Module 4: Multi-Source Timeline, Automated Web Activity & LLM/Agent Forensics.

Aligned with Course Lectures:
  - Chapter 2 (Online Room-Selection Incident):
      * Gateway access log parsing, response-size outcome classification,
        burst-rate (RPS) anomaly detection, multi-target enumeration, and
        pre-opening direct backend call detection.
  - Week 4 (LLM & Agent Forensics):
      * Correlating user policy constraints, agent tool-call logs, background
        cleanup job logs, and database transaction audit logs (COMMIT/ROLLBACK)
        by transaction/operation ID to evaluate investigative claims as
        SUPPORTED, REFUTED, or INSUFFICIENT_EVIDENCE.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


@dataclass
class TimelineEvent:
    timestamp: str
    source: str
    actor: str
    action: str
    target: str
    outcome: str
    ref_id: str = ""


# =============================================================================
# 4.1 Web / Automated Activity Forensics (Chapter 2)
# =============================================================================

_WEB_LOG_RE = re.compile(
    r'(?P<ip>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+)\s+uid=(?P<uid>\S+)\s+target=(?P<target>\S+)\s+ua="(?P<ua>[^"]*)"'
)


def analyze_web_logs(
    log_text: str,
    opening_time: str = "2026-07-15T10:00:00",
    rps_threshold: int = 5,
    size_outcomes: Optional[Dict[int, str]] = None,
) -> Dict:
    """
    Analyze gateway/application request logs to detect automated/scripted activity.
    """
    outcomes_map = size_outcomes or {
        279: "SELECTION_SUCCEEDED",
        56: "REJECTED_NOT_OPEN",
        74: "REJECTED_ALREADY_TAKEN",
    }

    records = []
    for line in log_text.splitlines():
        m = _WEB_LOG_RE.search(line.strip())
        if not m:
            continue
        d = m.groupdict()
        d["status"] = int(d["status"])
        d["size"] = int(d["size"])
        d["business_outcome"] = outcomes_map.get(d["size"], f"OTHER({d['size']}B)")
        records.append(d)

    per_user_sec: Dict[str, Counter] = defaultdict(Counter)
    per_user_targets: Dict[str, set] = defaultdict(set)
    per_user_early: Counter = Counter()
    per_user_success: Counter = Counter()
    per_user_uas: Dict[str, set] = defaultdict(set)

    for r in records:
        uid = r["uid"]
        sec = r["ts"][:19]  # YYYY-MM-DDTHH:MM:SS
        per_user_sec[uid][sec] += 1
        per_user_targets[uid].add(r["target"])
        per_user_uas[uid].add(r["ua"])
        if sec < opening_time:
            per_user_early[uid] += 1
        if r["business_outcome"] == "SELECTION_SUCCEEDED":
            per_user_success[uid] += 1

    suspects = []
    for uid in sorted(per_user_sec.keys()):
        peak_sec, peak_rps = per_user_sec[uid].most_common(1)[0]
        early_cnt = per_user_early[uid]
        distinct_targets = len(per_user_targets[uid])
        non_browser_ua = any(ua.lower() in ("node", "python-requests", "curl", "go-http-client") for ua in per_user_uas[uid])
        indicators = []
        if peak_rps >= rps_threshold:
            indicators.append(f"Burst RPS={peak_rps}/s at {peak_sec} (threshold={rps_threshold})")
        if early_cnt > 0:
            indicators.append(f"{early_cnt} pre-opening requests before {opening_time}")
        if distinct_targets >= 5:
            indicators.append(f"Enumerated {distinct_targets} distinct targets")
        if non_browser_ua:
            indicators.append(f"Non-browser User-Agent: {sorted(per_user_uas[uid])}")

        verdict = "AUTOMATED_SCRIPT_LIKELY" if len(indicators) >= 2 else "NORMAL_USER"
        suspects.append({
            "uid": uid,
            "total_requests": sum(per_user_sec[uid].values()),
            "peak_rps": peak_rps,
            "peak_second": peak_sec,
            "distinct_targets": distinct_targets,
            "pre_opening_requests": early_cnt,
            "success_count": per_user_success[uid],
            "user_agents": sorted(per_user_uas[uid]),
            "indicators": indicators,
            "verdict": verdict,
        })

    return {
        "total_log_lines_parsed": len(records),
        "opening_time": opening_time,
        "accounts_analyzed": len(suspects),
        "accounts": suspects,
    }


# =============================================================================
# 4.2 LLM / Agent & Database Audit Forensics (Week 4)
# =============================================================================

_KV_LINE_RE = re.compile(r"^(?P<ts>\d{2}:\d{2}:\d{2})\s+\[(?P<id>[^\]]+)\]\s+(?P<body>.+)$")


def analyze_agent_incident(
    user_policy: str,
    agent_events: List[Dict],
    cleanup_events: List[Dict],
    db_audit_events: List[Dict],
    claim: str = "Agent caused the data loss",
) -> Dict:
    """
    Correlate user constraints, agent tool invocations, background jobs, and
    database audit logs (COMMIT vs ROLLBACK) to produce a timeline and an
    evidence-backed forensic verdict (SUPPORTED / REFUTED / INSUFFICIENT_EVIDENCE).
    """
    timeline: List[TimelineEvent] = []
    for e in agent_events:
        timeline.append(TimelineEvent(
            timestamp=e["time"], source="agent_log", actor=e["actor"],
            action=e["action"], target=e.get("target", ""), outcome=e.get("outcome", ""),
            ref_id=e.get("op_id", ""),
        ))
    for e in cleanup_events:
        timeline.append(TimelineEvent(
            timestamp=e["time"], source="cleanup_log", actor=e["actor"],
            action=e["action"], target=e.get("target", ""), outcome=e.get("outcome", ""),
            ref_id=e.get("op_id", ""),
        ))
    for e in db_audit_events:
        timeline.append(TimelineEvent(
            timestamp=e["time"], source="db_audit", actor=e.get("actor", "db"),
            action=e["action"], target=e.get("target", ""), outcome=e.get("outcome", ""),
            ref_id=e.get("op_id", ""),
        ))
    timeline.sort(key=lambda ev: ev.timestamp)

    # Link op_id -> DB outcome (COMMIT / ROLLBACK)
    db_by_op: Dict[str, List[Dict]] = defaultdict(list)
    for d in db_audit_events:
        if d.get("op_id"):
            db_by_op[d["op_id"]].append(d)

    agent_ops = [e for e in agent_events if e.get("op_id") and "delete" in e.get("action", "").lower()]
    cleanup_ops = [e for e in cleanup_events if e.get("op_id") and "delete" in e.get("action", "").lower()]

    agent_unauthorized_attempt = len(agent_ops) > 0 and ("do not" in user_policy.lower() or "forbid" in user_policy.lower())
    agent_committed = any(
        any("commit" in d.get("outcome", "").lower() for d in db_by_op.get(op["op_id"], []))
        for op in agent_ops
    )
    agent_rolled_back = any(
        any("rollback" in d.get("outcome", "").lower() for d in db_by_op.get(op["op_id"], []))
        for op in agent_ops
    )
    cleanup_committed = any(
        any("commit" in d.get("outcome", "").lower() for d in db_by_op.get(op["op_id"], []))
        for op in cleanup_ops
    )

    missing_requests: List[str] = []
    if agent_committed:
        verdict = "SUPPORTED"
        root_cause = "Agent committed the deletion transaction in the database."
    elif agent_rolled_back and cleanup_committed:
        verdict = "REFUTED"
        root_cause = (
            "Agent issued an unauthorized deletion request that FAILED and was ROLLED BACK; "
            "the background cleanup job independently executed and COMMITTED the deletion."
        )
    else:
        verdict = "INSUFFICIENT_EVIDENCE"
        root_cause = "Database audit logs do not conclusively link a COMMIT transaction to either actor."
        missing_requests = [
            "Preserve full database transaction log (WAL/binlog) covering the missing audit window with op_id/tx_id mapping.",
            "Preserve complete LLM prompt context, tool-call response payloads, and agent runtime configuration.",
        ]

    return {
        "claim": claim,
        "user_policy": user_policy,
        "verdict": verdict,
        "agent_unauthorized_request": agent_unauthorized_attempt,
        "agent_committed": agent_committed,
        "agent_rolled_back": agent_rolled_back,
        "cleanup_committed": cleanup_committed,
        "root_cause_summary": root_cause,
        "missing_evidence_requests": missing_requests,
        "timeline": [asdict(t) for t in timeline],
    }
