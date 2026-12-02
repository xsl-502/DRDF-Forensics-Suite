#!/usr/bin/env python3
"""
Unit & Integration Test Suite for ForenSight Digital Forensics Software.
Run with: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import io
import os
import random
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

from forensight.carving import CarvingEngine, JPEGValidator, reconstruct_orphaned_jpeg
from forensight.evidence import EvidenceVault, compute_hashes
from forensight.filesystem import FAT32Analyzer
from forensight.report_gen import generate_html_report
from forensight.timeline import analyze_agent_incident, analyze_web_logs


def _make_jpeg(w: int = 160, h: int = 120, seed: int = 7) -> bytes:
    rng = np.random.default_rng(seed)
    y = np.linspace(0, 1, h)[:, None]
    x = np.linspace(0, 1, w)[None, :]
    r = (128 + 90 * np.sin(6 * x + 3 * y + seed) + rng.normal(0, 8, (h, w))).clip(0, 255)
    g = (128 + 90 * np.cos(4 * x - 5 * y + seed) + rng.normal(0, 8, (h, w))).clip(0, 255)
    b = (128 + 80 * np.sin(3 * x + 6 * y + seed) + rng.normal(0, 8, (h, w))).clip(0, 255)
    img = Image.fromarray(np.stack([r, g, b], axis=-1).astype(np.uint8), "RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85, subsampling=0)
    return buf.getvalue()


def _make_minimal_fat32(active_file: bytes, deleted_file: bytes) -> bytes:
    """Build a valid minimal 1 MiB FAT32 image with 1 active file and 1 deleted file."""
    bps = 512
    spc = 8  # 4096 B/cluster
    res = 32
    nfats = 2
    fatsz = 16
    total_sec = 2048  # 1 MiB
    img = bytearray(total_sec * bps)

    # Boot sector (BPB)
    img[0:3] = b"\xeb\x58\x90"
    img[3:11] = b"FORENSGT"
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, res)
    img[16] = nfats
    struct.pack_into("<I", img, 32, total_sec)
    struct.pack_into("<I", img, 36, fatsz)
    struct.pack_into("<I", img, 44, 2)  # root cluster = 2
    img[71:82] = b"DRDF_CASE04"
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat1 = res * bps
    data_start = (res + nfats * fatsz) * bps
    csz = bps * spc

    def set_fat(c: int, val: int):
        struct.pack_into("<I", img, fat1 + c * 4, val)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)  # root dir
    set_fat(3, 0x0FFFFFFF)  # active file in cluster 3
    set_fat(4, 0x00000000)  # deleted file cluster 4 cleared in FAT!

    # Write file payloads
    img[data_start + (3 - 2) * csz : data_start + (3 - 2) * csz + len(active_file)] = active_file
    img[data_start + (4 - 2) * csz : data_start + (4 - 2) * csz + len(deleted_file)] = deleted_file

    # Root directory entries at cluster 2
    root_off = data_start
    # Entry 0: ACTIVE  TXT (cluster 3)
    e0 = bytearray(32)
    e0[0:11] = b"NOTES   TXT"
    e0[11] = 0x20
    struct.pack_into("<H", e0, 26, 3)
    struct.pack_into("<I", e0, 28, len(active_file))
    img[root_off : root_off + 32] = e0

    # Entry 1: Deleted SECRET  TXT (0xE5, cluster 4)
    e1 = bytearray(32)
    e1[0:11] = b"\xe5ECRET  TXT"
    e1[11] = 0x20
    struct.pack_into("<H", e1, 26, 4)
    struct.pack_into("<I", e1, 28, len(deleted_file))
    img[root_off + 32 : root_off + 64] = e1

    return bytes(img)


class TestForenSight(unittest.TestCase):
    def test_evidence_vault_acquire_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src = tmp_p / "sample.bin"
            src.write_bytes(b"forensic evidence payload 2026")
            vault = EvidenceVault(tmp_p / "case")
            rec = vault.acquire(src, "EV-01", "Test payload")
            self.assertTrue(rec.verified)
            self.assertEqual(rec.sha256, compute_hashes(src)["sha256"])
            ver = vault.verify_all()
            self.assertTrue(ver[0]["verified"])

    def test_fat32_deleted_recovery_and_keyword_search(self):
        active = b"Routine investigation notes."
        secret = b"CONFIDENTIAL: transfer keys before midnight."
        raw = _make_minimal_fat32(active, secret)
        analyzer = FAT32Analyzer(raw)
        entries = analyzer.list_entries()
        self.assertEqual(len(entries), 2)
        deleted = [e for e in entries if e.is_deleted]
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0].recovered_sha256, hashlib.sha256(secret).hexdigest())
        hits = analyzer.keyword_search(["CONFIDENTIAL"])
        self.assertEqual(len(hits), 1)
        self.assertFalse(hits[0].allocated)

    def test_out_of_order_gap_carving(self):
        jpg = _make_jpeg(160, 120, seed=19)
        bsz = 4096
        blks = [jpg[i : i + bsz].ljust(bsz, b"\x00") for i in range(0, len(jpg), bsz)]
        split = len(blks) // 2
        rng = random.Random(123)
        disk = [bytes(rng.randint(1, 250) for _ in range(bsz)) for _ in range(60)]
        # Place out-of-order: f2 at blocks [5..], f1 at blocks [25..]
        for i, b in enumerate(blks[split:]):
            disk[5 + i] = b
        for i, b in enumerate(blks[:split]):
            disk[25 + i] = b

        engine = CarvingEngine(b"".join(disk), block_size=bsz)
        summary = engine.carve(mode="heuristic-oobgc", file_types=("jpg",))
        self.assertEqual(len(summary.artifacts), 1)
        self.assertEqual(summary.artifacts[0].order, "out-of-order")
        self.assertEqual(summary.artifacts[0].sha256, hashlib.sha256(jpg).hexdigest())

    def test_orphaned_jpeg_reconstruction(self):
        jpg = _make_jpeg(128, 128, seed=5)
        sos = JPEGValidator.find_sos_offset(jpg)
        self.assertIsNotNone(sos)
        # Strip header completely -> orphaned entropy fragment
        orphan_frag = jpg[sos + 128 : -2]
        res = reconstruct_orphaned_jpeg(orphan_frag, width=128, height=128, quality=85, subsampling=0)
        self.assertGreater(len(res["preview_png"]), 100)
        self.assertEqual(res["width"], 128)

    def test_web_and_agent_forensics(self):
        logs = "\n".join([
            f'192.168.1.10 [2026-07-15T09:32:12+0800] "POST /select HTTP/1.1" 200 56 uid=UID-A target=B{i} ua="node"'
            for i in range(10)
        ] + [
            '192.168.1.20 [2026-07-15T10:00:05+0800] "POST /select HTTP/1.1" 200 279 uid=UID-B target=B1 ua="Mozilla/5.0"'
        ])
        web_res = analyze_web_logs(logs)
        by_uid = {a["uid"]: a for a in web_res["accounts"]}
        self.assertEqual(by_uid["UID-A"]["verdict"], "AUTOMATED_SCRIPT_LIKELY")
        self.assertEqual(by_uid["UID-B"]["verdict"], "NORMAL_USER")

        ag_res = analyze_agent_incident(
            user_policy="Review only. Do not change or delete contact data.",
            agent_events=[{"time": "09:05:01", "actor": "Agent-R18", "action": "DELETE contacts", "outcome": "failed", "op_id": "D18"}],
            cleanup_events=[{"time": "09:05:04", "actor": "Cleanup-J18", "action": "DELETE contacts", "outcome": "success", "op_id": "C18"}],
            db_audit_events=[
                {"time": "09:05:02", "action": "TX_END", "outcome": "ROLLBACK", "op_id": "D18"},
                {"time": "09:05:06", "action": "TX_END", "outcome": "COMMIT (120 rows)", "op_id": "C18"},
            ],
        )
        self.assertEqual(ag_res["verdict"], "REFUTED")
        self.assertTrue(ag_res["agent_unauthorized_request"])
        self.assertTrue(ag_res["cleanup_committed"])


if __name__ == "__main__":
    unittest.main()
