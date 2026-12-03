#!/usr/bin/env python3
"""
Unit & Integration Test Suite for ForenSight v1.2 Digital Forensics Software.
Run with: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import io
import os
import random
import stat
import struct
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

from forensight.carving import (
    CarvingEngine,
    JPEGValidator,
    estimate_orphaned_jpeg_geometry,
    reconstruct_orphaned_jpeg,
)
from forensight.evidence import EvidenceVault, compute_hashes
from forensight.filesystem import (
    FAT32Analyzer,
    NTFSAnalyzer,
    classify_buffer_entropy,
    decode_ntfs_data_runs,
)
from forensight.timeline import analyze_agent_incident, analyze_web_logs


def _make_jpeg(w: int = 256, h: int = 192, seed: int = 7) -> bytes:
    rng = np.random.default_rng(seed)
    y = np.linspace(0, 1, h)[:, None]
    x = np.linspace(0, 1, w)[None, :]
    r = (128 + 90 * np.sin(6 * x + 3 * y + seed) + rng.normal(0, 6, (h, w))).clip(0, 255)
    g = (128 + 90 * np.cos(4 * x - 5 * y + seed) + rng.normal(0, 6, (h, w))).clip(0, 255)
    b = (128 + 80 * np.sin(3 * x + 6 * y + seed) + rng.normal(0, 6, (h, w))).clip(0, 255)
    img = Image.fromarray(np.stack([r, g, b], axis=-1).astype(np.uint8), "RGB")
    draw = ImageDraw.Draw(img)
    draw.rectangle([24, 24, w - 25, h - 25], outline=(255, 255, 255), width=6)
    draw.line([w // 2, 0, w // 2, h], fill=(255, 220, 60), width=6)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=86, subsampling=0)
    return buf.getvalue()


def _unix_to_filetime(unix_sec: float) -> int:
    return int((unix_sec + 11_644_473_600) * 10_000_000)


def _build_synthetic_ntfs_volume(resident_payload: bytes, nonres_payload: bytes) -> bytes:
    """Build a synthetic 128 KiB NTFS volume with 2 deleted MFT records (1 resident + timestomped, 1 non-resident DataRun)."""
    csz = 4096
    vol = bytearray(32 * csz)  # 32 clusters = 128 KiB
    mft_off = 2 * csz

    def make_mft_record(fname: str, allocated: bool, si_ts: float, fn_ts: float,
                        resident_bytes: bytes | None, datarun_bytes: bytes | None = None, real_sz: int = 0) -> bytes:
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        struct.pack_into("<H", rec, 0x14, 0x38)  # first attr offset
        struct.pack_into("<H", rec, 0x16, 0x01 if allocated else 0x00)

        p = 0x38
        # 0x10 $STANDARD_INFORMATION (resident: 24-byte header -> <IIBBHHHIH = 22B + 2B pad)
        si_body = struct.pack("<QQQQ", _unix_to_filetime(si_ts), _unix_to_filetime(si_ts), _unix_to_filetime(si_ts), _unix_to_filetime(si_ts))
        si_len = 24 + len(si_body)
        struct.pack_into("<IIBBHHHIHH", rec, p, 0x10, si_len, 0, 0, 0, 0, 0, len(si_body), 24, 0)
        rec[p + 24 : p + si_len] = si_body
        p += si_len

        # 0x30 $FILE_NAME (resident)
        nm_utf16 = fname.encode("utf-16le")
        fn_body = bytearray(66 + len(nm_utf16))
        struct.pack_into("<QQQQ", fn_body, 8, _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts))
        fn_body[64] = len(fname)
        fn_body[66 : 66 + len(nm_utf16)] = nm_utf16
        fn_len = (24 + len(fn_body) + 7) & ~7
        struct.pack_into("<IIBBHHHIHH", rec, p, 0x30, fn_len, 0, 0, 0, 0, 0, len(fn_body), 24, 0)
        rec[p + 24 : p + 24 + len(fn_body)] = fn_body
        p += fn_len

        # 0x80 $DATA
        if resident_bytes is not None:
            d_len = (24 + len(resident_bytes) + 7) & ~7
            struct.pack_into("<IIBBHHHIHH", rec, p, 0x80, d_len, 0, 0, 0, 0, 0, len(resident_bytes), 24, 0)
            rec[p + 24 : p + 24 + len(resident_bytes)] = resident_bytes
            p += d_len
        elif datarun_bytes is not None:
            d_len = (64 + len(datarun_bytes) + 7) & ~7
            struct.pack_into("<II", rec, p, 0x80, d_len)
            rec[p + 8] = 1  # non-resident
            struct.pack_into("<H", rec, p + 32, 64)  # runlist offset
            struct.pack_into("<Q", rec, p + 48, real_sz)
            rec[p + 64 : p + 64 + len(datarun_bytes)] = datarun_bytes
            p += d_len

        struct.pack_into("<I", rec, p, 0xFFFFFFFF)
        return bytes(rec)

    # Record 0: Deleted resident file WITH MACE timestomping ($SI backdated by 86400s = 1 day!)
    t_real = 1796000000.0
    rec0 = make_mft_record("backdoor.ps1", False, t_real - 86400.0, t_real, resident_payload)
    vol[mft_off : mft_off + 1024] = rec0

    # Record 1: Deleted non-resident file spanning 2 fragmented DataRuns:
    # Run 1: LCN 10, len 1 cluster -> header 0x11, len 0x01, off 0x0A
    # Run 2: LCN 15 (delta +5), len 1 cluster -> header 0x11, len 0x01, off 0x05
    half = csz
    vol[10 * csz : 11 * csz] = nonres_payload[:half]
    vol[15 * csz : 15 * csz + len(nonres_payload[half:])] = nonres_payload[half:]
    runs_raw = bytes([0x11, 0x01, 0x0A, 0x11, 0x01, 0x05, 0x00])
    rec1 = make_mft_record("exfil_dump.bin", False, t_real, t_real, None, runs_raw, len(nonres_payload))
    vol[mft_off + 1024 : mft_off + 2048] = rec1

    return bytes(vol)


def _make_minimal_fat32(active_file: bytes, deleted_file: bytes) -> bytes:
    bps, spc, res, nfats, fatsz, total_sec = 512, 8, 32, 2, 16, 2048
    img = bytearray(total_sec * bps)
    img[0:3] = b"\xeb\x58\x90"
    img[3:11] = b"FORENSGT"
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, res)
    img[16] = nfats
    struct.pack_into("<I", img, 32, total_sec)
    struct.pack_into("<I", img, 36, fatsz)
    struct.pack_into("<I", img, 44, 2)
    img[71:82] = b"DRDF_CASE04"
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat1 = res * bps
    data_start = (res + nfats * fatsz) * bps
    csz = bps * spc
    for c, v in [(0, 0x0FFFFFF8), (1, 0x0FFFFFFF), (2, 0x0FFFFFFF), (3, 0x0FFFFFFF), (4, 0)]:
        struct.pack_into("<I", img, fat1 + c * 4, v)

    img[data_start + csz : data_start + csz + len(active_file)] = active_file
    img[data_start + 2 * csz : data_start + 2 * csz + len(deleted_file)] = deleted_file

    e0 = bytearray(32)
    e0[0:11] = b"NOTES   TXT"
    e0[11] = 0x20
    struct.pack_into("<H", e0, 26, 3)
    struct.pack_into("<I", e0, 28, len(active_file))
    img[data_start : data_start + 32] = e0

    e1 = bytearray(32)
    e1[0:11] = b"\xe5ECRET  TXT"
    e1[11] = 0x20
    struct.pack_into("<H", e1, 26, 4)
    struct.pack_into("<I", e1, 28, len(deleted_file))
    img[data_start + 32 : data_start + 64] = e1
    return bytes(img)


class TestForenSight(unittest.TestCase):
    def test_01_evidence_vault_and_single_bit_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src = tmp_p / "sample.bin"
            src.write_bytes(b"forensic evidence payload 2026" * 64)
            vault = EvidenceVault(tmp_p / "case")
            rec = vault.acquire(src, "EV-01", "Test payload")
            self.assertTrue(rec.verified)
            self.assertEqual(rec.sha256, compute_hashes(src)["sha256"])

            # Simulate 1-bit tamper on working copy after lifting read-only flag
            wc = Path(rec.working_copy_path)
            os.chmod(wc, stat.S_IRUSR | stat.S_IWUSR)
            raw = bytearray(wc.read_bytes())
            raw[10] ^= 0x01
            wc.write_bytes(bytes(raw))
            ver = vault.verify_all()
            self.assertFalse(ver[0]["verified"])

    def test_02_fat32_deleted_recovery_and_keyword_search(self):
        active = b"Routine investigation notes."
        secret = b"CONFIDENTIAL: transfer keys before midnight."
        raw = _make_minimal_fat32(active, secret)
        analyzer = FAT32Analyzer(raw)
        entries = analyzer.list_entries()
        deleted = [e for e in entries if e.is_deleted]
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0].recovered_sha256, hashlib.sha256(secret).hexdigest())
        hits = analyzer.keyword_search(["CONFIDENTIAL"])
        self.assertEqual(len(hits), 1)
        self.assertFalse(hits[0].allocated)

    def test_03_ntfs_dataruns_and_timestomping_detection(self):
        # Verify exact slide example: 32 39 01 C5 FE 0B -> len=0x139 (313), LCN=0x0BFEC5 (786117)
        slide_runs = decode_ntfs_data_runs(bytes.fromhex("323901C5FE0B00"))
        self.assertEqual(slide_runs, [(0x0BFEC5, 0x0139)])

        res_payload = b"Invoke-Mimikatz -DumpCreds # resident MFT payload"
        nonres_payload = os.urandom(5500)  # > 1 cluster (4096B)
        vol = _build_synthetic_ntfs_volume(res_payload, nonres_payload)
        ntfs = NTFSAnalyzer(vol, mft_offset=2 * 4096, cluster_size=4096)
        records = ntfs.parse_mft_records()
        self.assertEqual(len(records), 2)
        # Record 0: resident + timestomped
        self.assertTrue(records[0].timestomp_suspected)
        self.assertEqual(records[0].recovered_sha256, hashlib.sha256(res_payload).hexdigest())
        # Record 1: non-resident fragmented DataRun
        self.assertEqual(records[1].data_runs, [(10, 1), (15, 1)])
        self.assertEqual(records[1].recovered_sha256, hashlib.sha256(nonres_payload).hexdigest())

    def test_04_anti_forensic_wiping_entropy_classifier(self):
        c_zero = classify_buffer_entropy(b"\x00" * 8192)
        c_text = classify_buffer_entropy(b"user,ip,timestamp\nalice,10.0.0.1,10:00\n" * 200)
        c_rand = classify_buffer_entropy(random.Random(9).randbytes(65536))
        self.assertEqual(c_zero["classification"], "ZERO_WIPED")
        self.assertEqual(c_text["classification"], "STRUCTURED_PLAINTEXT_OR_METADATA")
        self.assertEqual(c_rand["classification"], "CSPRNG_WIPED_OR_ENCRYPTED")

    def test_05_out_of_order_gap_carving_vs_naive(self):
        jpg = _make_jpeg(160, 120, seed=19)
        bsz = 4096
        blks = [jpg[i : i + bsz].ljust(bsz, b"\x00") for i in range(0, len(jpg), bsz)]
        split = len(blks) // 2
        rng = random.Random(123)
        def _noise_blk():
            b = bytearray(rng.getrandbits(8) for _ in range(bsz))
            for sig in (b"\xff\xd8\xff", b"\xff\xd9"):
                pos = 0
                while (idx := b.find(sig, pos)) != -1:
                    b[idx] = 0xAA
                    pos = idx + 1
            return bytes(b)
        disk = [_noise_blk() for _ in range(60)]
        for i, b in enumerate(blks[split:]):
            disk[5 + i] = b
        for i, b in enumerate(blks[:split]):
            disk[25 + i] = b

        engine = CarvingEngine(b"".join(disk), block_size=bsz)
        s_pruned = engine.carve(mode="heuristic-oobgc", file_types=("jpg",))
        s_naive = engine.carve(mode="naive-oobgc", file_types=("jpg",))
        self.assertEqual(len(s_pruned.artifacts), 1)
        self.assertEqual(s_pruned.artifacts[0].sha256, hashlib.sha256(jpg).hexdigest())
        self.assertLess(s_pruned.candidates_tested, s_naive.candidates_tested)

    def test_06_orphaned_jpeg_auto_width_estimation(self):
        jpg = _make_jpeg(256, 192, seed=42)
        sos = JPEGValidator.find_sos_offset(jpg)
        assert sos is not None
        # Strip header -> orphaned fragment starting at MCU-aligned offset (just after SOS)
        orphan = jpg[sos : -2]
        est = estimate_orphaned_jpeg_geometry(orphan, candidate_widths=(160, 192, 256, 320), height=192)
        self.assertEqual(est["estimated_width"], 256)

    def test_07_web_automated_burst_detection(self):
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

    def test_08_agent_forensics_three_verdict_classes(self):
        # 1. SUPPORTED
        r_sup = analyze_agent_incident(
            "Do not delete data.",
            [{"time": "10:01:00", "actor": "R17", "action": "DELETE rows", "op_id": "Q42"}],
            [],
            [{"time": "10:01:01", "action": "TX", "outcome": "COMMIT", "op_id": "Q42"}],
        )
        self.assertEqual(r_sup["verdict"], "SUPPORTED")

        # 2. REFUTED
        r_ref = analyze_agent_incident(
            "Do not delete data.",
            [{"time": "09:05:01", "actor": "R18", "action": "DELETE rows", "op_id": "D18"}],
            [{"time": "09:05:04", "actor": "J18", "action": "DELETE rows", "op_id": "C18"}],
            [
                {"time": "09:05:02", "action": "TX", "outcome": "ROLLBACK", "op_id": "D18"},
                {"time": "09:05:06", "action": "TX", "outcome": "COMMIT", "op_id": "C18"},
            ],
        )
        self.assertEqual(r_ref["verdict"], "REFUTED")

        # 3. INSUFFICIENT_EVIDENCE
        r_ins = analyze_agent_incident(
            "Do not delete data.",
            [{"time": "10:05:01", "actor": "R18", "action": "DELETE leads", "outcome": "timeout", "op_id": "T99"}],
            [],
            [],
        )
        self.assertEqual(r_ins["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertGreaterEqual(len(r_ins["missing_evidence_requests"]), 1)


if __name__ == "__main__":
    unittest.main()
