"""
Module 1: Evidence Preservation, Cryptographic Hashing & Chain-of-Custody.

Implements ACPO / NIST SP 800-86 compliant evidence intake:
  - Computes MD5, SHA-1, and SHA-256 digests in streaming chunks.
  - Creates a verified read-only working copy (preserving original evidence).
  - Maintains a tamper-evident JSON Chain-of-Custody (CoC) manifest with UTC timestamps.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class EvidenceRecord:
    evidence_id: str
    filename: str
    original_path: str
    working_copy_path: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    acquired_utc: str
    examiner: str
    description: str = ""
    verified: bool = True


@dataclass
class CustodyEvent:
    timestamp_utc: str
    action: str
    actor: str
    target: str
    sha256: str
    note: str = ""


def compute_hashes(file_path: Path, chunk_size: int = 1 << 20) -> Dict[str, str]:
    """Compute MD5, SHA-1, and SHA-256 digests without loading entire image into RAM."""
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {
        "md5": h_md5.hexdigest(),
        "sha1": h_sha1.hexdigest(),
        "sha256": h_sha256.hexdigest(),
    }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EvidenceVault:
    """Manages forensic evidence acquisition, verification, and chain of custody."""

    def __init__(self, case_dir: Path, case_id: str = "CASE-DRDF-001", examiner: str = "Xu Shilin"):
        self.case_dir = Path(case_dir)
        self.work_dir = self.case_dir / "working_copies"
        self.manifest_path = self.case_dir / "chain_of_custody.json"
        self.case_id = case_id
        self.examiner = examiner
        self.records: List[EvidenceRecord] = []
        self.events: List[CustodyEvent] = []
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        if self.manifest_path.exists():
            self._load()

    def _load(self) -> None:
        raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.case_id = raw.get("case_id", self.case_id)
        self.examiner = raw.get("examiner", self.examiner)
        self.records = [EvidenceRecord(**r) for r in raw.get("records", [])]
        self.events = [CustodyEvent(**e) for e in raw.get("events", [])]

    def save(self) -> None:
        payload = {
            "case_id": self.case_id,
            "examiner": self.examiner,
            "updated_utc": utc_now_iso(),
            "records": [asdict(r) for r in self.records],
            "events": [asdict(e) for e in self.events],
        }
        self.manifest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def acquire(self, source_path: Path, evidence_id: str, description: str = "") -> EvidenceRecord:
        """Register an evidence item, create a read-only working copy, and verify bit-exact match."""
        src = Path(source_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Evidence source not found: {src}")

        src_hashes = compute_hashes(src)
        dst = self.work_dir / f"{evidence_id}_{src.name}"
        if dst.exists():
            os.chmod(dst, stat.S_IRUSR | stat.S_IWUSR)
        shutil.copy2(src, dst)
        dst_hashes = compute_hashes(dst)
        if src_hashes["sha256"] != dst_hashes["sha256"]:
            raise RuntimeError("Working copy SHA-256 mismatch during acquisition!")

        # Enforce read-only permissions on working copy (ACPO Principle 1)
        os.chmod(dst, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

        ts = utc_now_iso()
        rec = EvidenceRecord(
            evidence_id=evidence_id,
            filename=src.name,
            original_path=str(src),
            working_copy_path=str(dst),
            size_bytes=src.stat().st_size,
            md5=src_hashes["md5"],
            sha1=src_hashes["sha1"],
            sha256=src_hashes["sha256"],
            acquired_utc=ts,
            examiner=self.examiner,
            description=description,
            verified=True,
        )
        self.records.append(rec)
        self.events.append(CustodyEvent(
            timestamp_utc=ts,
            action="ACQUIRE_AND_HASH_VERIFY",
            actor=self.examiner,
            target=evidence_id,
            sha256=rec.sha256,
            note=f"Created read-only working copy ({rec.size_bytes} B); SHA-256 verified.",
        ))
        self.save()
        return rec

    def verify_all(self) -> List[Dict]:
        """Re-hash every working copy and verify integrity against registered SHA-256."""
        report = []
        for rec in self.records:
            p = Path(rec.working_copy_path)
            if not p.exists():
                ok = False
                current = "MISSING"
            else:
                current = compute_hashes(p)["sha256"]
                ok = (current == rec.sha256)
            rec.verified = ok
            self.events.append(CustodyEvent(
                timestamp_utc=utc_now_iso(),
                action="INTEGRITY_CHECK",
                actor=self.examiner,
                target=rec.evidence_id,
                sha256=current,
                note="PASS" if ok else "TAMPER_OR_MISMATCH",
            ))
            report.append({
                "evidence_id": rec.evidence_id,
                "filename": rec.filename,
                "expected_sha256": rec.sha256,
                "actual_sha256": current,
                "verified": ok,
            })
        self.save()
        return report
